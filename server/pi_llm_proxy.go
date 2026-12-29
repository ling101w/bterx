package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"zhixu/agent"
	"zhixu/llmhttp"
	"zhixu/llmpool"
	"github.com/Autumn-27/norma/llm"
)

const (
	defaultPiLLMMaxConcurrency = 3
	maxPiLLMMaxConcurrency     = 32
	piProxyMaxRequestBytes     = 32 << 20 // 32 MiB request body cap
	piProxyMaxErrBodyBytes     = 64 << 10 // 64 KiB error response capture
	piProxyRateLimitRetries    = 4        // pre-stream retries on 429/4055
	piProxyRateLimitPaceWindow = 1500 * time.Millisecond
)

// llmConcurrencyGate coordinates in-flight LLM requests per upstream endpoint
// (baseURL + API key hash) across all concurrent workers in the server process,
// preventing burst concurrency spikes (e.g. Code 4055 "Too many requests").
type llmConcurrencyGate struct {
	limit int

	mu        sync.Mutex
	slots     map[string]chan struct{}
	paceUntil map[string]time.Time
}

func newLLMConcurrencyGate(limit int) *llmConcurrencyGate {
	if limit <= 0 {
		limit = resolvePiLLMMaxConcurrency()
	}
	if limit < 1 {
		limit = 1
	}
	if limit > maxPiLLMMaxConcurrency {
		limit = maxPiLLMMaxConcurrency
	}
	return &llmConcurrencyGate{
		limit:     limit,
		slots:     map[string]chan struct{}{},
		paceUntil: map[string]time.Time{},
	}
}

func resolvePiLLMMaxConcurrency() int {
	raw := strings.TrimSpace(os.Getenv("ARTEX_LLM_MAX_CONCURRENCY"))
	if raw == "" {
		return defaultPiLLMMaxConcurrency
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return defaultPiLLMMaxConcurrency
	}
	if n > maxPiLLMMaxConcurrency {
		return maxPiLLMMaxConcurrency
	}
	return n
}

func upstreamGateKey(baseURL, apiKey string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(apiKey)))
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(baseURL)), "/") + "|" + hex.EncodeToString(sum[:8])
}

// MarkRateLimited stamps a short adaptive cooldown on key so sibling workers do
// not immediately stampede the same upstream gateway after a 429/4055 response.
func (g *llmConcurrencyGate) MarkRateLimited(key string, d time.Duration) {
	if g == nil || key == "" || d <= 0 {
		return
	}
	until := time.Now().Add(d)
	g.mu.Lock()
	if until.After(g.paceUntil[key]) {
		g.paceUntil[key] = until
	}
	g.mu.Unlock()
}

// WaitPacing waits out any active 429 adaptive cooldown window on key without
// taking a slot from the legacy fixed-size gate semaphore.
func (g *llmConcurrencyGate) WaitPacing(ctx context.Context, key string) error {
	if g == nil || key == "" {
		return nil
	}
	for {
		g.mu.Lock()
		until := g.paceUntil[key]
		g.mu.Unlock()
		wait := time.Until(until)
		if wait <= 0 {
			return nil
		}
		if sleepCtx(ctx, wait) {
			return ctx.Err()
		}
	}
}

func (g *llmConcurrencyGate) Acquire(ctx context.Context, key string) (func(), error) {
	if g == nil || key == "" {
		return func() {}, nil
	}
	// Wait out any active rate-limit pacing window first.
	for {
		g.mu.Lock()
		until := g.paceUntil[key]
		sem := g.slots[key]
		if sem == nil {
			sem = make(chan struct{}, g.limit)
			g.slots[key] = sem
		}
		g.mu.Unlock()

		wait := time.Until(until)
		if wait <= 0 {
			select {
			case sem <- struct{}{}:
				var once sync.Once
				return func() { once.Do(func() { <-sem }) }, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if sleepCtx(ctx, wait) {
			return nil, ctx.Err()
		}
	}
}

type piProxyCandidate struct {
	profileID     int64
	name          string
	cfg           agent.Config
	isBackup      bool
	fromTaskChain bool
	task          *Task
	revision      int64
}

type piLLMProxy struct {
	label            string
	resolve          func(reqFormat llm.Format) ([]piProxyCandidate, error)
	advanceTaskChain func(cand piProxyCandidate, cause error) bool
	health           *llmpool.Registry
	gate             *llmConcurrencyGate
	limiterFor       func(profileID int64) *agent.RequestLimiter
	backoffFn        func(attempt int, rateLimited bool, retry agent.RetryConfig) time.Duration

	clientMu sync.Mutex
	clients  map[string]*http.Client
}

func (p *piLLMProxy) acquireSlot(ctx context.Context, cand piProxyCandidate, gateKey string) (func(), error) {
	usesProfileLimiter := p.limiterFor != nil && (cand.cfg.MaxConcurrency > 0 || cand.cfg.RatePerSecond > 0 || cand.cfg.RatePerMinute > 0)
	if !usesProfileLimiter {
		return p.gate.Acquire(ctx, gateKey)
	}
	lim := p.limiterFor(cand.profileID)
	if lim == nil {
		return p.gate.Acquire(ctx, gateKey)
	}
	if err := lim.Configure(cand.cfg.RatePerSecond, cand.cfg.RatePerMinute, cand.cfg.MaxConcurrency); err != nil {
		return nil, err
	}
	if cand.cfg.MaxConcurrency > 0 {
		// Profile's explicit max_concurrency is the single unified semaphore shared
		// with Go agents (Planner/Dreamer/Compactor/Norma), overriding the legacy
		// fixed 3-slot pi gate while still honoring adaptive 429 pacing.
		if err := p.gate.WaitPacing(ctx, gateKey); err != nil {
			return nil, err
		}
		return lim.Acquire(ctx)
	}
	// Profile only configured RPS/RPM without explicit max_concurrency: acquire
	// the legacy pi gate slot first (including pacing), then consume the rate
	// window right before dispatching the upstream request.
	gateRel, err := p.gate.Acquire(ctx, gateKey)
	if err != nil {
		return nil, err
	}
	limRel, err := lim.Acquire(ctx)
	if err != nil {
		gateRel()
		return nil, err
	}
	return func() {
		limRel()
		gateRel()
	}, nil
}

func (r *taskLLMRuntime) piLLMProxyHandler() http.Handler {
	if r == nil || r.s == nil {
		return nil
	}
	s := r.s
	s.cfgMu.Lock()
	if s.piLLMGate == nil {
		s.piLLMGate = newLLMConcurrencyGate(0)
	}
	gate := s.piLLMGate
	s.cfgMu.Unlock()
	return &piLLMProxy{
		label: fmt.Sprintf("task=%s agent=%s", r.taskID, r.agentKey),
		resolve: func(reqFormat llm.Format) ([]piProxyCandidate, error) {
			return r.resolvePiProxyCandidates(reqFormat)
		},
		advanceTaskChain: func(cand piProxyCandidate, cause error) bool {
			return r.advancePiTaskChain(cand, cause)
		},
		health:     s.llmHealth,
		gate:       gate,
		limiterFor: s.requestLimiterForProfile,
		clients:    map[string]*http.Client{},
	}
}

func normalizeLLMFormat(f llm.Format) llm.Format {
	if strings.EqualFold(strings.TrimSpace(string(f)), string(llm.FormatAnthropic)) {
		return llm.FormatAnthropic
	}
	return llm.FormatOpenAI
}

func detectWireFormat(req *http.Request) llm.Format {
	path := strings.ToLower(strings.TrimSpace(req.URL.Path))
	if strings.Contains(path, "/messages") || strings.TrimSpace(req.Header.Get("Anthropic-Version")) != "" {
		return llm.FormatAnthropic
	}
	return llm.FormatOpenAI
}

// resolvePiProxyCandidates mirrors taskLLMRuntime.current() precedence while
// returning an ordered list of healthy same-wire-format candidates (primary +
// failover backups) so Pi workers inherit multi-provider failover without
// restarting the subprocess or losing conversation context.
func (r *taskLLMRuntime) resolvePiProxyCandidates(reqFormat llm.Format) ([]piProxyCandidate, error) {
	s := r.s
	wantFmt := normalizeLLMFormat(reqFormat)
	seen := map[int64]bool{}
	var head []piProxyCandidate
	var backups []piProxyCandidate

	addProfile := func(id int64, name string, cfg agent.Config, isHead, fromTaskChain bool, task *Task, rev int64) {
		if id > 0 && seen[id] {
			return
		}
		if strings.TrimSpace(cfg.BaseURL) == "" || strings.TrimSpace(cfg.Model) == "" {
			return
		}
		if normalizeLLMFormat(cfg.Format) != wantFmt {
			return
		}
		if id > 0 {
			seen[id] = true
		}
		c := piProxyCandidate{
			profileID:     id,
			name:          name,
			cfg:           cfg,
			isBackup:      !isHead,
			fromTaskChain: fromTaskChain,
			task:          task,
			revision:      rev,
		}
		if isHead {
			head = append(head, c)
		} else {
			backups = append(backups, c)
		}
	}

	appendPoolBackups := func() {
		if s.m == nil || s.m.pg == nil || !s.m.LLMPoolEnabled() {
			return
		}
		profs, err := s.m.pg.PoolProfiles()
		if err != nil {
			return
		}
		for _, p := range profs {
			if p == nil || seen[p.ID] {
				continue
			}
			_, cfg, ok := s.providerForProfile(p.ID)
			if !ok {
				continue
			}
			addProfile(p.ID, p.Name, cfg, false, false, nil, 0)
		}
	}

	// 1. Pinned worker profile (exclusive unless bind-fallback is explicitly enabled).
	if r.pinProfileID != nil {
		id := *r.pinProfileID
		_, cfg, ok := s.providerForProfile(id)
		if !ok {
			return nil, fmt.Errorf("LLM profile #%d is missing or invalid", id)
		}
		name := cfg.Model
		if s.m != nil && s.m.pg != nil {
			if p, err := s.m.pg.ProfileByID(id); err == nil && p != nil {
				name = p.Name
			}
		}
		t, _ := s.m.Task(r.taskID)
		addProfile(id, name, cfg, true, false, t, 0)
		if s.m != nil && s.m.LLMPoolBindFallback() {
			appendPoolBackups()
		}
		return filterHealthyCandidates(head, backups, s.llmHealth), nil
	}

	// 2. Agent explicit binding.
	if boundID := s.effectiveProfileForAgent(r.agentKey, nil); boundID != nil {
		if _, cfg, ok := s.providerForProfile(*boundID); ok {
			name := cfg.Model
			if s.m != nil && s.m.pg != nil {
				if p, err := s.m.pg.ProfileByID(*boundID); err == nil && p != nil {
					name = p.Name
				}
			}
			t, _ := s.m.Task(r.taskID)
			addProfile(*boundID, name, cfg, true, false, t, 0)
			if s.m != nil && s.m.LLMPoolBindFallback() {
				appendPoolBackups()
			}
			return filterHealthyCandidates(head, backups, s.llmHealth), nil
		}
	}

	// 3. Explicit task failover chain.
	if taskNum, err := parseTaskID(r.taskID); err == nil && s.m != nil && s.m.pg != nil {
		if pt, err := s.m.pg.GetTask(taskNum); err == nil && pt != nil {
			s.syncTaskLLMState(pt)
			t, _ := s.m.Task(r.taskID)
			if len(pt.LLMProfileIDs) > 0 {
				if pt.ActiveLLMProfileID == nil {
					return nil, &taskLLMError{taskID: r.taskID, chainExhausted: true, cause: errors.New("task LLM profile chain exhausted")}
				}
				activeID := *pt.ActiveLLMProfileID
				if _, cfg, ok := s.providerForProfile(activeID); ok {
					name := cfg.Model
					if p, err := s.m.pg.ProfileByID(activeID); err == nil && p != nil {
						name = p.Name
					}
					addProfile(activeID, name, cfg, true, true, t, pt.LLMChainRevision)
				}
				for _, pid := range pt.LLMProfileIDs {
					if pid == activeID {
						continue
					}
					if _, cfg, ok := s.providerForProfile(pid); ok {
						name := cfg.Model
						if p, err := s.m.pg.ProfileByID(pid); err == nil && p != nil {
							name = p.Name
						}
						addProfile(pid, name, cfg, false, true, t, pt.LLMChainRevision)
					}
				}
				return filterHealthyCandidates(head, backups, s.llmHealth), nil
			}
		}
	}

	// 4. Global active profile + optional pool backups.
	if _, cfg, ok := s.globalProvider(); ok {
		var headID int64
		name := cfg.Model
		if s.m != nil && s.m.pg != nil {
			if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
				headID = p.ID
				name = p.Name
			}
		}
		t, _ := s.m.Task(r.taskID)
		addProfile(headID, name, cfg, true, false, t, 0)
		appendPoolBackups()
		return filterHealthyCandidates(head, backups, s.llmHealth), nil
	}

	return nil, errors.New("no active LLM profile configured")
}

// filterHealthyCandidates skips circuit-broken profiles while always keeping
// the head candidate as a last-resort probe if every candidate is tripped.
func filterHealthyCandidates(head, backups []piProxyCandidate, health *llmpool.Registry) []piProxyCandidate {
	var healthy []piProxyCandidate
	for _, c := range head {
		if health == nil || c.profileID <= 0 || !health.IsOpen(c.profileID) {
			healthy = append(healthy, c)
		}
	}
	for _, c := range backups {
		if health == nil || c.profileID <= 0 || !health.IsOpen(c.profileID) {
			healthy = append(healthy, c)
		}
	}
	if len(healthy) > 0 {
		return healthy
	}
	out := append([]piProxyCandidate(nil), head...)
	out = append(out, backups...)
	return out
}

func (r *taskLLMRuntime) advancePiTaskChain(cand piProxyCandidate, cause error) bool {
	if !cand.fromTaskChain || cand.profileID <= 0 || r.s == nil || r.s.m == nil || r.s.m.pg == nil {
		return false
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return false
	}
	transition, err := r.s.m.pg.MarkTaskLLMProfileQuotaExhaustedAtRevision(taskNum, cand.profileID, cand.revision, cause.Error())
	if err != nil {
		log.Printf("[pi-llm-proxy] task %s advance failover chain failed: %v", r.taskID, err)
		return false
	}
	if pt, err := r.s.m.pg.GetTask(taskNum); err == nil && pt != nil {
		r.s.syncTaskLLMState(pt)
	}
	if transition.Advanced && !transition.Stale {
		r.s.emitTaskLLMTransition(cand.task, transition, cause)
	}
	return transition.NextProfileID != nil
}

func (p *piLLMProxy) clientForProxy(proxyURL string) (*http.Client, error) {
	key := strings.TrimSpace(proxyURL)
	p.clientMu.Lock()
	if c := p.clients[key]; c != nil {
		p.clientMu.Unlock()
		return c, nil
	}
	p.clientMu.Unlock()

	c, err := llmhttp.NewClient(key)
	if err != nil {
		return nil, err
	}
	// Streaming LLM responses can run for several minutes; request ctx governs cancellation.
	c.Timeout = 0

	p.clientMu.Lock()
	if existing := p.clients[key]; existing != nil {
		p.clientMu.Unlock()
		return existing, nil
	}
	if p.clients == nil {
		p.clients = map[string]*http.Client{}
	}
	p.clients[key] = c
	p.clientMu.Unlock()
	return c, nil
}

// joinUpstreamLLMURL joins an upstream profile BaseURL and the proxy-stripped
// request path (e.g. "/chat/completions" or "/v1/messages") without duplicating
// an overlapping "/v1" path segment.
func joinUpstreamLLMURL(baseURL, subpath, rawQuery string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	sub := "/" + strings.TrimLeft(strings.TrimSpace(subpath), "/")
	if strings.HasSuffix(base, "/v1") && (sub == "/v1" || strings.HasPrefix(sub, "/v1/")) {
		sub = strings.TrimPrefix(sub, "/v1")
		if sub == "" {
			sub = "/"
		}
	}
	full := base + sub
	if strings.TrimSpace(rawQuery) != "" {
		full += "?" + rawQuery
	}
	return full
}

// rewriteRequestForCandidate adapts the forwarded JSON body to the candidate
// profile. For the primary candidate (failover=false), only the top-level
// "model" is reconciled and the client's reasoning_effort passes through
// untouched. On failover to a backup profile (failover=true), reasoning_effort
// (or Anthropic output_config.effort) is also aligned to the backup profile so
// an upstream-specific effort such as "max" does not cause 400 on a backup
// model that does not support it.
func rewriteRequestForCandidate(body []byte, target agent.Config, failover bool) []byte {
	if !failover {
		return rewriteRequestModelJSON(body, target.Model)
	}
	if len(body) == 0 {
		return body
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return body
	}
	changed := false
	if tm := strings.TrimSpace(target.Model); tm != "" {
		var cur string
		if rawCur, ok := obj["model"]; !ok || json.Unmarshal(rawCur, &cur) != nil || cur != tm {
			if enc, err := json.Marshal(tm); err == nil {
				obj["model"] = enc
				changed = true
			}
		}
	}
	effort := strings.TrimSpace(target.ReasoningEffort)
	if normalizeLLMFormat(target.Format) == llm.FormatAnthropic {
		if rawOC, ok := obj["output_config"]; ok {
			var oc map[string]json.RawMessage
			if json.Unmarshal(rawOC, &oc) == nil && oc != nil {
				if _, hasEffort := oc["effort"]; hasEffort || effort != "" {
					if effort == "" {
						delete(oc, "effort")
					} else if enc, err := json.Marshal(effort); err == nil {
						oc["effort"] = enc
					}
					if len(oc) == 0 {
						delete(obj, "output_config")
					} else if encOC, err := json.Marshal(oc); err == nil {
						obj["output_config"] = encOC
					}
					changed = true
				}
			}
		}
	} else {
		if effort == "" {
			if _, ok := obj["reasoning_effort"]; ok {
				delete(obj, "reasoning_effort")
				changed = true
			}
		} else {
			var cur string
			if rawCur, ok := obj["reasoning_effort"]; !ok || json.Unmarshal(rawCur, &cur) != nil || cur != effort {
				if enc, err := json.Marshal(effort); err == nil {
					obj["reasoning_effort"] = enc
					changed = true
				}
			}
		}
	}
	if !changed {
		return body
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

// rewriteRequestModelJSON rewrites only the top-level JSON "model" string when
// failing over to a backup profile with a different model ID.
func rewriteRequestModelJSON(body []byte, targetModel string) []byte {
	targetModel = strings.TrimSpace(targetModel)
	if targetModel == "" || len(body) == 0 {
		return body
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return body
	}
	if rawCur, ok := obj["model"]; ok {
		var cur string
		if json.Unmarshal(rawCur, &cur) == nil && cur == targetModel {
			return body
		}
	}
	encodedModel, err := json.Marshal(targetModel)
	if err != nil {
		return body
	}
	obj["model"] = encodedModel
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

func isHopByHopHeader(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailers", "transfer-encoding", "upgrade", "host", "content-length":
		return true
	default:
		return false
	}
}

func (p *piLLMProxy) computeBackoff(attempt int, rateLimited bool, retry agent.RetryConfig) time.Duration {
	if p.backoffFn != nil {
		return p.backoffFn(attempt, rateLimited, retry)
	}
	if rateLimited {
		base := 1500 * time.Millisecond
		d := base << attempt
		if d > 15*time.Second {
			d = 15 * time.Second
		}
		return d + time.Duration(rand.Int63n(int64(1500*time.Millisecond)))
	}
	_, fn := sameProviderRetryPolicy(retry)
	return fn(attempt)
}

func (p *piLLMProxy) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	reqBody, err := io.ReadAll(io.LimitReader(req.Body, piProxyMaxRequestBytes+1))
	if err != nil {
		http.Error(w, "read request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if len(reqBody) > piProxyMaxRequestBytes {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	reqFmt := detectWireFormat(req)
	candidates, err := p.resolve(reqFmt)
	if err != nil || len(candidates) == 0 {
		msg := "no active LLM provider available"
		if err != nil {
			msg = err.Error()
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": msg}})
		return
	}

	var (
		lastStatus  = http.StatusBadGateway
		lastHeaders http.Header
		lastBody    []byte
	)

	for idx, cand := range candidates {
		hasMore := idx < len(candidates)-1
		upURL := joinUpstreamLLMURL(cand.cfg.BaseURL, req.URL.Path, req.URL.RawQuery)
		sendBody := rewriteRequestForCandidate(reqBody, cand.cfg, idx > 0 || cand.isBackup)
		gateKey := upstreamGateKey(cand.cfg.BaseURL, cand.cfg.APIKey)

		client, cerr := p.clientForProxy(cand.cfg.Proxy)
		if cerr != nil {
			lastStatus = http.StatusBadGateway
			lastBody = []byte(fmt.Sprintf(`{"error":{"message":%q}}`, "invalid llm proxy: "+cerr.Error()))
			continue
		}

		baseRetries, _ := sameProviderRetryPolicy(cand.cfg.Retry)
		maxAttempts := baseRetries
		if maxAttempts < piProxyRateLimitRetries {
			maxAttempts = piProxyRateLimitRetries
		}

		for attempt := 0; attempt <= maxAttempts; attempt++ {
			if ctx.Err() != nil {
				return
			}
			release, acqErr := p.acquireSlot(ctx, cand, gateKey)
			if acqErr != nil {
				return
			}

			upReq, rerr := http.NewRequestWithContext(ctx, req.Method, upURL, bytes.NewReader(sendBody))
			if rerr != nil {
				release()
				lastStatus = http.StatusBadGateway
				lastBody = []byte(fmt.Sprintf(`{"error":{"message":%q}}`, rerr.Error()))
				break
			}
			for hk, vals := range req.Header {
				if isHopByHopHeader(hk) || strings.EqualFold(hk, "Authorization") || strings.EqualFold(hk, "X-Api-Key") || strings.EqualFold(hk, "Accept-Encoding") {
					continue
				}
				for _, v := range vals {
					upReq.Header.Add(hk, v)
				}
			}
			// Request uncompressed responses from upstream so neither SSE frames
			// nor non-2xx JSON error bodies (e.g. Zhipu 1310 quota reset) arrive
			// as unreadable gzip/br binary bytes.
			upReq.Header.Set("Accept-Encoding", "identity")
			if upReq.Header.Get("Content-Type") == "" {
				upReq.Header.Set("Content-Type", "application/json")
			}
			if normalizeLLMFormat(cand.cfg.Format) == llm.FormatAnthropic {
				if strings.TrimSpace(cand.cfg.APIKey) != "" {
					upReq.Header.Set("x-api-key", cand.cfg.APIKey)
				}
				if upReq.Header.Get("anthropic-version") == "" {
					upReq.Header.Set("anthropic-version", "2023-06-01")
				}
			} else if strings.TrimSpace(cand.cfg.APIKey) != "" {
				upReq.Header.Set("Authorization", "Bearer "+cand.cfg.APIKey)
			}

			resp, doErr := client.Do(upReq)
			if doErr != nil {
				release()
				if ctx.Err() != nil {
					return
				}
				lastStatus = http.StatusBadGateway
				lastHeaders = nil
				lastBody = []byte(fmt.Sprintf(`{"error":{"message":%q}}`, doErr.Error()))
				if hasMore && attempt >= 1 {
					if p.health != nil && cand.profileID > 0 {
						p.health.Trip(cand.profileID, doErr.Error(), false)
					}
					log.Printf("[pi-llm-proxy] %s profile=%s 传输异常，切换备用配置: %v", p.label, cand.name, doErr)
					break
				}
				if attempt < baseRetries {
					delay := p.computeBackoff(attempt, false, cand.cfg.Retry)
					log.Printf("[pi-llm-proxy] %s profile=%s 传输异常，%v 后重试 (%d/%d): %v",
						p.label, cand.name, delay.Round(100*time.Millisecond), attempt+1, baseRetries, doErr)
					if sleepCtx(ctx, delay) {
						return
					}
					continue
				}
				if p.health != nil && cand.profileID > 0 {
					p.health.Trip(cand.profileID, doErr.Error(), false)
				}
				break
			}

			// 2xx: stream immediately chunk-by-chunk and flush every SSE frame.
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if p.health != nil && cand.profileID > 0 {
					p.health.Pass(cand.profileID)
				}
				copyResponseHeaders(w.Header(), resp.Header)
				w.WriteHeader(resp.StatusCode)
				streamAndFlush(w, resp.Body)
				_ = resp.Body.Close()
				release()
				return
			}

			// Non-2xx: buffer error body before deciding retry vs failover vs passthrough.
			errBody, _ := io.ReadAll(io.LimitReader(resp.Body, piProxyMaxErrBodyBytes))
			_ = resp.Body.Close()
			release()

			lastStatus = resp.StatusCode
			lastHeaders = resp.Header.Clone()
			lastBody = errBody
			cleanErrBody := strings.ToValidUTF8(strings.ReplaceAll(string(errBody), "\x00", ""), "")
			statusErr := fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(cleanErrBody))

			// 1) Real quota/billing exhaustion → immediately trip & fail over.
			if isQuotaExhaustedError(statusErr) {
				if p.health != nil && cand.profileID > 0 {
					p.health.Trip(cand.profileID, statusErr.Error(), true)
				}
				if cand.fromTaskChain && p.advanceTaskChain != nil {
					_ = p.advanceTaskChain(cand, statusErr)
				}
				if hasMore {
					log.Printf("[pi-llm-proxy] %s profile=%s 额度耗尽，切换备用配置: status=%d", p.label, cand.name, resp.StatusCode)
					break
				}
				// No backup candidate left: rewrite 429 -> 402 (preserving original body)
				// so pi's built-in 429 retry loop stops immediately instead of hammering
				// an exhausted quota window.
				if lastStatus == http.StatusTooManyRequests {
					lastStatus = http.StatusPaymentRequired
				}
				log.Printf("[pi-llm-proxy] %s profile=%s 额度耗尽且无备用配置，立即终止重试(status=%d->%d)", p.label, cand.name, resp.StatusCode, lastStatus)
				writeBufferedResponse(w, lastStatus, lastHeaders, lastBody)
				return
			}

			// 2) Upstream auth/permission failure (401/403): hard-trip and try backup if available.
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				if p.health != nil && cand.profileID > 0 {
					p.health.Trip(cand.profileID, statusErr.Error(), true)
				}
				if hasMore {
					log.Printf("[pi-llm-proxy] %s profile=%s 鉴权拒绝(%d)，切换备用配置", p.label, cand.name, resp.StatusCode)
					break
				}
				writeBufferedResponse(w, lastStatus, lastHeaders, lastBody)
				return
			}

			// 3) Deterministic request rejection (400/404/413/422): do not retry or fail over.
			if resp.StatusCode == http.StatusBadRequest ||
				resp.StatusCode == http.StatusNotFound ||
				resp.StatusCode == http.StatusRequestEntityTooLarge ||
				resp.StatusCode == http.StatusUnprocessableEntity {
				writeBufferedResponse(w, lastStatus, lastHeaders, lastBody)
				return
			}

			// 4) Transient 429/4055 rate limit or 5xx/408 overload.
			rateLimited := resp.StatusCode == http.StatusTooManyRequests || isLLMRateLimitError(statusErr)
			if rateLimited {
				p.gate.MarkRateLimited(gateKey, piProxyRateLimitPaceWindow)
			}
			allowedRetries := baseRetries
			if rateLimited && allowedRetries < piProxyRateLimitRetries {
				allowedRetries = piProxyRateLimitRetries
			}
			// If backup providers exist and this provider failed twice, fail over early.
			if hasMore && attempt >= 1 {
				if p.health != nil && cand.profileID > 0 {
					p.health.Trip(cand.profileID, statusErr.Error(), false)
				}
				log.Printf("[pi-llm-proxy] %s profile=%s 连续瞬时失败(%d)，切换备用配置", p.label, cand.name, resp.StatusCode)
				break
			}
			if attempt < allowedRetries {
				delay := p.computeBackoff(attempt, rateLimited, cand.cfg.Retry)
				log.Printf("[pi-llm-proxy] %s profile=%s 收到 %d（rateLimit=%v），%v 后透明重试 (%d/%d)",
					p.label, cand.name, resp.StatusCode, rateLimited, delay.Round(100*time.Millisecond), attempt+1, allowedRetries)
				if sleepCtx(ctx, delay) {
					return
				}
				continue
			}
			if p.health != nil && cand.profileID > 0 {
				p.health.Trip(cand.profileID, statusErr.Error(), false)
			}
			break
		}
	}

	writeBufferedResponse(w, lastStatus, lastHeaders, lastBody)
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHopHeader(k) {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func writeBufferedResponse(w http.ResponseWriter, status int, hdr http.Header, body []byte) {
	if hdr != nil {
		copyResponseHeaders(w.Header(), hdr)
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func streamAndFlush(w http.ResponseWriter, src io.Reader) {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 4096)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

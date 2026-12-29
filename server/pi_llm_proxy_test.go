package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zhixu/agent"
	"zhixu/llmpool"
	"github.com/Autumn-27/norma/llm"
)

func TestJoinUpstreamLLMURLAndModelRewrite(t *testing.T) {
	cases := []struct {
		base, sub, q, want string
	}{
		{"https://api.example.com/v1", "/chat/completions", "", "https://api.example.com/v1/chat/completions"},
		{"https://api.example.com/v1/", "/chat/completions", "x=1", "https://api.example.com/v1/chat/completions?x=1"},
		{"https://api.anthropic.com", "/v1/messages", "", "https://api.anthropic.com/v1/messages"},
		{"https://proxy.corp/v1", "/v1/messages", "", "https://proxy.corp/v1/messages"},
		{"https://ark.cn-beijing.volces.com/api/v3", "/chat/completions", "", "https://ark.cn-beijing.volces.com/api/v3/chat/completions"},
	}
	for _, tc := range cases {
		if got := joinUpstreamLLMURL(tc.base, tc.sub, tc.q); got != tc.want {
			t.Fatalf("joinUpstreamLLMURL(%q, %q, %q) = %q, want %q", tc.base, tc.sub, tc.q, got, tc.want)
		}
	}

	orig := []byte(`{"model":"primary-model","messages":[{"role":"user","content":"hi"}],"stream":true}`)
	same := rewriteRequestModelJSON(orig, "primary-model")
	if string(same) != string(orig) {
		t.Fatalf("expected identical bytes when model unchanged")
	}
	rewritten := rewriteRequestModelJSON(orig, "backup-model")
	var parsed map[string]any
	if err := json.Unmarshal(rewritten, &parsed); err != nil {
		t.Fatalf("unmarshal rewritten: %v", err)
	}
	if parsed["model"] != "backup-model" || parsed["stream"] != true {
		t.Fatalf("unexpected rewritten payload: %s", string(rewritten))
	}
}

func TestLLMConcurrencyGateEnforcesLimit(t *testing.T) {
	gate := newLLMConcurrencyGate(2)
	key := upstreamGateKey("https://api.example.com/v1", "sk-shared-key")

	var inFlight int32
	var maxObserved int32
	var wg sync.WaitGroup

	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := gate.Acquire(context.Background(), key)
			if err != nil {
				t.Errorf("Acquire failed: %v", err)
				return
			}
			cur := atomic.AddInt32(&inFlight, 1)
			for {
				prev := atomic.LoadInt32(&maxObserved)
				if cur <= prev || atomic.CompareAndSwapInt32(&maxObserved, prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			atomic.AddInt32(&inFlight, -1)
			release()
		}()
	}
	wg.Wait()
	if maxObserved > 2 {
		t.Fatalf("max in-flight concurrency = %d, exceeded gate limit 2", maxObserved)
	}
}

func TestPiLLMProxyTransparentPreStreamRetryOn429Code4055(t *testing.T) {
	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer sk-real-secret" {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		n := atomic.AddInt32(&hits, 1)
		if n <= 2 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"code":4055,"error":"Code 4055: Too many requests were sent in a short period."}`))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\n"))
		if fl != nil {
			fl.Flush()
		}
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
		if fl != nil {
			fl.Flush()
		}
	}))
	defer upstream.Close()

	health := llmpool.NewRegistry(nil, nil)
	proxy := &piLLMProxy{
		label: "test-retry",
		resolve: func(llm.Format) ([]piProxyCandidate, error) {
			return []piProxyCandidate{{
				profileID: 1,
				name:      "primary-flash",
				cfg: agent.Config{
					Format:  llm.FormatOpenAI,
					BaseURL: upstream.URL + "/v1",
					APIKey:  "sk-real-secret",
					Model:   "deepseek-v4.1-flash",
				},
			}}, nil
		},
		health:    health,
		gate:      newLLMConcurrencyGate(3),
		backoffFn: func(int, bool, agent.RetryConfig) time.Duration { return time.Millisecond },
		clients:   map[string]*http.Client{},
	}
	// Shorten adaptive pacing for deterministic fast unit test.
	proxy.gate.paceUntil = map[string]time.Time{}

	req := httptest.NewRequest(http.MethodPost, "/chat/completions", strings.NewReader(`{"model":"deepseek-v4.1-flash","stream":true}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	// Disable real 1.5s MarkRateLimited sleep by passing nil gate for retry-only timing check?
	// Instead, keep gate active and assert recovery works within a couple seconds.
	proxy.ServeHTTP(rec, req)

	resp := rec.Result()
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected transparent 200 after 4055 retries, got %d: %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), `"content":"OK"`) {
		t.Fatalf("unexpected streamed body: %s", string(body))
	}
	if got := atomic.LoadInt32(&hits); got != 3 {
		t.Fatalf("expected 3 upstream hits (2x 4055 + 1x 200), got %d", got)
	}
	if health.IsOpen(1) {
		t.Fatalf("profile #1 should remain healthy after transparent recovery")
	}
}

func TestPiLLMProxyQuotaFailoverRewritesModelAndTripsPrimary(t *testing.T) {
	var primaryHits, backupHits int32
	var backupSeenModel string

	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&primaryHits, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"type":"insufficient_quota","message":"You exceeded your current quota, please check your plan and billing details."}}`))
	}))
	defer primary.Close()

	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&backupHits, 1)
		if r.Header.Get("Authorization") != "Bearer sk-backup" {
			http.Error(w, "wrong backup key", http.StatusUnauthorized)
			return
		}
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		backupSeenModel, _ = payload["model"].(string)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"served-by-backup"}}]}`))
	}))
	defer backup.Close()

	health := llmpool.NewRegistry(nil, nil)
	advanced := false
	proxy := &piLLMProxy{
		label: "test-failover",
		resolve: func(llm.Format) ([]piProxyCandidate, error) {
			return []piProxyCandidate{
				{
					profileID:     10,
					name:          "primary",
					fromTaskChain: true,
					cfg: agent.Config{
						Format:  llm.FormatOpenAI,
						BaseURL: primary.URL + "/v1",
						APIKey:  "sk-primary",
						Model:   "model-primary",
					},
				},
				{
					profileID:     20,
					name:          "backup",
					fromTaskChain: true,
					cfg: agent.Config{
						Format:  llm.FormatOpenAI,
						BaseURL: backup.URL + "/v1",
						APIKey:  "sk-backup",
						Model:   "model-backup",
					},
				},
			}, nil
		},
		advanceTaskChain: func(cand piProxyCandidate, cause error) bool {
			advanced = (cand.profileID == 10 && cause != nil)
			return true
		},
		health:    health,
		gate:      newLLMConcurrencyGate(3),
		backoffFn: func(int, bool, agent.RetryConfig) time.Duration { return time.Millisecond },
		clients:   map[string]*http.Client{},
	}

	req := httptest.NewRequest(http.MethodPost, "/chat/completions", strings.NewReader(`{"model":"model-primary","messages":[]}`))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)

	resp := rec.Result()
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "served-by-backup") {
		t.Fatalf("expected backup 200 response, got %d: %s", resp.StatusCode, string(body))
	}
	if backupSeenModel != "model-backup" {
		t.Fatalf("expected rewritten backup model 'model-backup', got %q", backupSeenModel)
	}
	if !advanced {
		t.Fatalf("expected task failover chain advance callback on quota exhaustion")
	}
	if !health.IsOpen(10) {
		t.Fatalf("expected primary profile #10 to be hard-tripped in health registry")
	}
	if atomic.LoadInt32(&primaryHits) != 1 || atomic.LoadInt32(&backupHits) != 1 {
		t.Fatalf("expected primary=1 backup=1, got primary=%d backup=%d", primaryHits, backupHits)
	}
}

func TestPiLLMProxyFailoverAlignsReasoningEffort(t *testing.T) {
	var primaryEffort, backupEffort string
	var backupHasEffort bool

	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		primaryEffort, _ = payload["reasoning_effort"].(string)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"type":"insufficient_quota","message":"quota exceeded"}}`))
	}))
	defer primary.Close()

	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		v, ok := payload["reasoning_effort"]
		backupHasEffort = ok
		if s, ok2 := v.(string); ok2 {
			backupEffort = s
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer backup.Close()

	proxy := &piLLMProxy{
		label: "test-effort-failover",
		resolve: func(llm.Format) ([]piProxyCandidate, error) {
			return []piProxyCandidate{
				{
					profileID: 1,
					name:      "deepseek-max",
					cfg: agent.Config{
						Format:          llm.FormatOpenAI,
						BaseURL:         primary.URL + "/v1",
						APIKey:          "sk-p",
						Model:           "deepseek-v4.1-flash",
						ReasoningEffort: "max",
					},
				},
				{
					profileID: 2,
					name:      "glm-high",
					cfg: agent.Config{
						Format:          llm.FormatOpenAI,
						BaseURL:         backup.URL + "/v1",
						APIKey:          "sk-b",
						Model:           "glm-5.4",
						ReasoningEffort: "high",
					},
				},
			}, nil
		},
		health:    llmpool.NewRegistry(nil, nil),
		gate:      newLLMConcurrencyGate(2),
		backoffFn: func(int, bool, agent.RetryConfig) time.Duration { return time.Millisecond },
		clients:   map[string]*http.Client{},
	}

	req := httptest.NewRequest(http.MethodPost, "/chat/completions", strings.NewReader(`{"model":"deepseek-v4.1-flash","reasoning_effort":"max","messages":[]}`))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if primaryEffort != "max" {
		t.Fatalf("expected primary to preserve reasoning_effort=max, got %q", primaryEffort)
	}
	if !backupHasEffort || backupEffort != "high" {
		t.Fatalf("expected backup failover to align reasoning_effort=high, got present=%v val=%q", backupHasEffort, backupEffort)
	}

	// Backup without reasoning_effort strips inherited "max" instead of risking 400.
	stripped := rewriteRequestForCandidate(
		[]byte(`{"model":"deepseek-v4.1-flash","reasoning_effort":"max","messages":[]}`),
		agent.Config{Format: llm.FormatOpenAI, Model: "plain-model", ReasoningEffort: ""},
		true,
	)
	var parsed map[string]any
	if err := json.Unmarshal(stripped, &parsed); err != nil {
		t.Fatalf("unmarshal stripped: %v", err)
	}
	if _, exists := parsed["reasoning_effort"]; exists {
		t.Fatalf("expected reasoning_effort stripped for empty backup effort, got %s", string(stripped))
	}
	if parsed["model"] != "plain-model" {
		t.Fatalf("expected model rewritten to plain-model, got %v", parsed["model"])
	}
}

func TestPiLLMProxySharesProfileMaxConcurrencyLimiter(t *testing.T) {
	var inFlight int32
	var peak int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := atomic.AddInt32(&inFlight, 1)
		for {
			prev := atomic.LoadInt32(&peak)
			if cur <= prev || atomic.CompareAndSwapInt32(&peak, prev, cur) {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
		atomic.AddInt32(&inFlight, -1)
	}))
	defer upstream.Close()

	// Shared profile limiter configured to 5 overrides the legacy 2-slot pi gate
	// AND coordinates with a Go caller occupying 1 slot simultaneously.
	shared := &agent.RequestLimiter{}
	if err := shared.Configure(0, 0, 5); err != nil {
		t.Fatal(err)
	}
	goSlotRelease, err := shared.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer goSlotRelease()

	proxy := &piLLMProxy{
		label: "test-shared-limiter",
		resolve: func(llm.Format) ([]piProxyCandidate, error) {
			return []piProxyCandidate{{
				profileID: 42,
				name:      "glm-5.4",
				cfg: agent.Config{
					Format:         llm.FormatOpenAI,
					BaseURL:        upstream.URL + "/v1",
					APIKey:         "sk-test",
					Model:          "glm-5.4",
					MaxConcurrency: 5,
				},
			}}, nil
		},
		health:     llmpool.NewRegistry(nil, nil),
		gate:       newLLMConcurrencyGate(2), // smaller than profile's 5 to prove profile wins
		limiterFor: func(int64) *agent.RequestLimiter { return shared },
		backoffFn:  func(int, bool, agent.RetryConfig) time.Duration { return time.Millisecond },
		clients:    map[string]*http.Client{},
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/chat/completions", strings.NewReader(`{"model":"glm-5.4","messages":[]}`))
			rec := httptest.NewRecorder()
			proxy.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("expected 200, got %d", rec.Code)
			}
		}()
	}
	wg.Wait()

	// 1 slot held by goSlotRelease + up to 4 slots for pi proxy = peak must be <= 4
	// and > 2 (proving profile max_concurrency=5 overrode legacy gate=2).
	if got := atomic.LoadInt32(&peak); got > 4 || got < 3 {
		t.Fatalf("peak upstream concurrency = %d, want 3..4 (shared cap 5 with 1 Go slot held, overriding legacy gate 2)", got)
	}
}

func TestPiLLMProxyZhipu1310QuotaExhaustionNoRetryAnd402Rewrite(t *testing.T) {
	var hits int32
	future := time.Now().Add(4 * time.Hour).Truncate(time.Second)
	errBody := `{"error":{"code":"1310","message":"您已达到每周/每月使用上限，您的限额将在 ` + future.Format("2006-01-02 15:04:05") + ` 重置。"}}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(errBody))
	}))
	defer upstream.Close()

	health := llmpool.NewRegistry(nil, nil)
	proxy := &piLLMProxy{
		label: "test-1310",
		resolve: func(llm.Format) ([]piProxyCandidate, error) {
			return []piProxyCandidate{{
				profileID: 1,
				name:      "glm",
				cfg: agent.Config{
					Format:  llm.FormatOpenAI,
					BaseURL: upstream.URL + "/v1",
					APIKey:  "sk-test",
					Model:   "glm-5.4",
				},
			}}, nil
		},
		health:    health,
		gate:      newLLMConcurrencyGate(2),
		backoffFn: func(int, bool, agent.RetryConfig) time.Duration { return time.Millisecond },
		clients:   map[string]*http.Client{},
	}

	req := httptest.NewRequest(http.MethodPost, "/chat/completions", strings.NewReader(`{"model":"glm-5.4","messages":[]}`))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)

	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("expected 1 upstream attempt (0 retries) on Zhipu 1310 quota exhaustion, got %d", got)
	}
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("expected 429->402 rewrite when no backup exists so Pi CLI stops retrying, got %d", rec.Code)
	}
	if strings.TrimSpace(rec.Body.String()) != errBody {
		t.Fatalf("expected original body preserved, got %q", rec.Body.String())
	}
	if !health.IsOpen(1) {
		t.Fatal("expected profile 1 breaker to be open")
	}
	if rem := time.Until(health.Get(1).OpenUntil); rem < 3*time.Hour {
		t.Fatalf("expected OpenUntil honored from reset timestamp (~4h), got %v", rem)
	}
}

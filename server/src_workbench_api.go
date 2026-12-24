package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/connectors"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/vault"
)

// registerV28SRCWorkbenchRoutes mounts all Muteki-absorbed SRC endpoints
// (excluding the 2 user-skipped network-scope-gate & scope-fuse items).
func (s *Server) registerV28SRCWorkbenchRoutes(mux *http.ServeMux) {
	// 1. Sealed Identity Vault & Dynamic Request Mutators
	mux.HandleFunc("GET /api/tasks/{id}/identities", s.v28ListIdentities)
	mux.HandleFunc("POST /api/tasks/{id}/identities", s.v28SaveIdentity)
	mux.HandleFunc("POST /api/tasks/{id}/identities/diff", s.v28ActiveIdentityDiff)
	mux.HandleFunc("POST /api/tasks/{id}/identities/{ctx}/reauth", s.v28ReplayLoginRecipe)
	mux.HandleFunc("GET /api/tasks/{id}/mutators", s.v28ListMutators)
	mux.HandleFunc("POST /api/tasks/{id}/mutators", s.v28SaveMutator)
	mux.HandleFunc("POST /api/tasks/{id}/mutators/{mid}/test", s.v28TestMutator)

	// 2. OAST, Race Probe, Managed HTTP Send & WS/SSE Stream Probe
	mux.HandleFunc("POST /api/tasks/{id}/oast/allocate", s.v28OASTAllocate)
	mux.HandleFunc("GET /api/tasks/{id}/oast/events/{token}", s.v28OASTEvents)
	mux.HandleFunc("POST /api/oast/callback/{token}", s.v28OASTCallback)
	mux.HandleFunc("POST /api/tasks/{id}/race-probe", s.v28RaceProbe)
	mux.HandleFunc("POST /api/tasks/{id}/http-send", s.v28HTTPSend)
	mux.HandleFunc("POST /api/tasks/{id}/stream/probe", s.v28StreamProbe)

	// 3. OpenAPI Shadow-API Diff, GraphQL/gRPC BFLA & Unified Connectors
	mux.HandleFunc("POST /api/tasks/{id}/ingest/openapi", s.v28IngestOpenAPI)
	mux.HandleFunc("POST /api/tasks/{id}/ingest/graphql-grpc", s.v28IngestGraphQLGRPC)
	mux.HandleFunc("GET /api/connectors/manifests", s.v28ConnectorManifests)
	mux.HandleFunc("POST /api/tasks/{id}/connectors/import", s.v28ConnectorImport)
	mux.HandleFunc("POST /api/tasks/{id}/connectors/verify", s.v28ConnectorVerify)
	mux.HandleFunc("POST /api/tasks/{id}/connectors/query", s.v28ConnectorQuery)

	// 4. Coverage Audit, Object Leases, Project Memory, Suggestions & Todos
	mux.HandleFunc("GET /api/tasks/{id}/coverage/audit", s.v28CoverageAudit)
	mux.HandleFunc("POST /api/tasks/{id}/coverage/items", s.v28SaveCoverageItem)
	mux.HandleFunc("POST /api/tasks/{id}/coverage/blockers", s.v28SaveTargetBlocker)
	mux.HandleFunc("GET /api/tasks/{id}/object-experiments", s.v28ListObjectExperiments)
	mux.HandleFunc("POST /api/tasks/{id}/object-experiments/acquire", s.v28AcquireObjectLease)
	mux.HandleFunc("POST /api/tasks/{id}/object-experiments/restore", s.v28RestoreObjectExperiment)
	mux.HandleFunc("GET /api/project-memory", s.v28GetProjectMemory)
	mux.HandleFunc("POST /api/project-memory", s.v28SaveProjectMemory)
	mux.HandleFunc("GET /api/tasks/{id}/suggestions", s.v28ListSuggestions)
	mux.HandleFunc("POST /api/tasks/{id}/suggestions", s.v28CreateSuggestion)
	mux.HandleFunc("POST /api/tasks/{id}/suggestions/{sid}/resolve", s.v28ResolveSuggestion)
	mux.HandleFunc("GET /api/tasks/{id}/todos", s.v28ListTodos)
	mux.HandleFunc("POST /api/tasks/{id}/todos", s.v28SaveTodo)

	// 5. Enterprise SRC Reporting (CVSS, Lint, 6 Templates, Versions, Diff, Feedback, DOCX/HAR/Raw/Handoff)
	mux.HandleFunc("GET /api/report/templates", s.v28ListReportTemplates)
	mux.HandleFunc("POST /api/findings/{id}/cvss", s.v28EvaluateFindingCVSS)
	mux.HandleFunc("POST /api/findings/{id}/lint", s.v28LintFinding)
	mux.HandleFunc("GET /api/findings/{id}/versions", s.v28ListFindingVersions)
	mux.HandleFunc("POST /api/findings/{id}/versions", s.v28CreateFindingVersion)
	mux.HandleFunc("POST /api/findings/{id}/submissions", s.v28AddFindingSubmission)
	mux.HandleFunc("GET /api/findings/{id}/feedback", s.v28ListFindingFeedback)
	mux.HandleFunc("POST /api/findings/{id}/feedback", s.v28AddFindingFeedback)
	mux.HandleFunc("POST /api/findings/{id}/export-src", s.v28ExportFindingSRC)
	mux.HandleFunc("GET /api/tasks/{id}/handoff-archive", s.v28ExportHandoffArchive)
	mux.HandleFunc("POST /api/tasks/{id}/handoff-archive/preview", s.v28PreviewHandoffArchive)

	// 6. Continuous ASM Monitors, Bidirectional Workbench Focus Sync & Scrubbed Debug Log Export
	mux.HandleFunc("GET /api/tasks/{id}/monitors", s.v28ListMonitors)
	mux.HandleFunc("POST /api/tasks/{id}/monitors", s.v28CreateMonitor)
	mux.HandleFunc("POST /api/tasks/{id}/monitors/{mid}/run", s.v28RunMonitor)
	mux.HandleFunc("POST /api/tasks/{id}/workbench/focus", s.v28WorkbenchFocus)
	mux.HandleFunc("GET /api/tasks/{id}/debug-logs", s.v28ExportDebugLogs)

	// 7. Read-Only Host-Shared Offline Knowledge Base Browser
	mux.HandleFunc("GET /api/knowledge/browse", s.v28BrowseKnowledge)
	mux.HandleFunc("GET /api/knowledge/doc", s.v28ReadKnowledgeDoc)
}

func parsePathTaskID(r *http.Request) (int64, error) {
	raw := strings.TrimSpace(r.PathValue("id"))
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid numeric id %q", raw)
	}
	return id, nil
}

func (s *Server) resolveTaskJar(ctx context.Context, taskID int64, contextID string) (*vault.SessionJar, error) {
	if s.m == nil || s.m.pg == nil || s.vaultKeyring == nil {
		return nil, fmt.Errorf("vault unavailable")
	}
	row, err := s.m.pg.GetTaskIdentity(ctx, taskID, contextID)
	if err != nil {
		return nil, err
	}
	if row == nil || row.SealedJar == "" {
		return nil, fmt.Errorf("identity %q not found", contextID)
	}
	return vault.UnmarshalSealed(s.vaultKeyring, row.SealedJar)
}

func (s *Server) resolveTaskMutator(ctx context.Context, taskID int64, mutatorID string) (*vault.RequestMutator, error) {
	if s.m == nil || s.m.pg == nil || s.vaultKeyring == nil {
		return nil, fmt.Errorf("vault unavailable")
	}
	rows, err := s.m.pg.ListTaskMutators(ctx, taskID)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r.MutatorID != mutatorID {
			continue
		}
		var m vault.RequestMutator
		_ = json.Unmarshal(r.Config, &m)
		m.ID = r.MutatorID
		m.Name = r.Name
		m.Mode = r.Mode
		if r.SealedSecrets != "" {
			if raw, derr := s.vaultKeyring.Decrypt(r.SealedSecrets); derr == nil {
				var sec struct {
					Primary string            `json:"primary"`
					Extra   map[string]string `json:"extra"`
				}
				if json.Unmarshal(raw, &sec) == nil {
					m.PrimarySecret = sec.Primary
					m.ExtraSecrets = sec.Extra
				}
			}
		}
		return &m, nil
	}
	return nil, fmt.Errorf("mutator %q not found", mutatorID)
}

// --- 1. Identity Vault & Mutators ---

func (s *Server) v28ListIdentities(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rows, err := s.m.pg.ListTaskIdentities(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	summaries := make([]vault.IdentitySummary, 0, len(rows))
	for _, row := range rows {
		var jar *vault.SessionJar
		if s.vaultKeyring != nil && row.SealedJar != "" {
			jar, _ = vault.UnmarshalSealed(s.vaultKeyring, row.SealedJar)
		}
		summaries = append(summaries, jar.Summary(row.ContextID, row.Role, row.Tenant, row.AccountLabel, row.ProbeStatus, time.Now()))
	}
	writeJSON(w, 200, map[string]any{"identities": summaries})
}

func (s *Server) v28SaveIdentity(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		ContextID    string            `json:"context_id"`
		Role         string            `json:"role"`
		Tenant       string            `json:"tenant"`
		AccountLabel string            `json:"account_label"`
		TargetURL    string            `json:"target_url"`
		CookieString string            `json:"cookie_string"`
		CookiesJSON  json.RawMessage   `json:"cookies_json"`
		Headers      map[string]string `json:"headers"`
		HeaderDomain string            `json:"header_domain"`
		TOTPSecret   string            `json:"totp_secret"`
		ProbeStatus  string            `json:"probe_status"`
		LoginRecipe  json.RawMessage   `json:"login_recipe"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.ContextID) == "" {
		writeErr(w, 400, "context_id is required")
		return
	}
	jar := &vault.SessionJar{HeaderDomain: strings.ToLower(strings.TrimSpace(req.HeaderDomain))}
	if existing, _ := s.resolveTaskJar(r.Context(), taskID, req.ContextID); existing != nil {
		jar = existing
	}
	if strings.TrimSpace(req.CookieString) != "" {
		if err := jar.ImportCookieString(req.CookieString, req.TargetURL); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if len(req.CookiesJSON) > 0 && string(req.CookiesJSON) != "null" {
		if _, err := jar.ImportCookiesJSON(req.CookiesJSON, req.HeaderDomain); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	for k, v := range req.Headers {
		jar.SetHeader(k, v, req.HeaderDomain)
	}
	if strings.TrimSpace(req.TOTPSecret) != "" {
		jar.TOTPSecret = strings.TrimSpace(req.TOTPSecret)
	}

	sealed, err := jar.MarshalSealed(s.vaultKeyring)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sum := jar.Summary(req.ContextID, req.Role, req.Tenant, req.AccountLabel, req.ProbeStatus, time.Now())
	row := &db.TaskIdentityRow{
		TaskID:             taskID,
		ContextID:          req.ContextID,
		Role:               req.Role,
		Tenant:             req.Tenant,
		AccountLabel:       req.AccountLabel,
		SealedJar:          sealed,
		HeaderDomain:       sum.HeaderDomain,
		CookieCount:        sum.CookieCount,
		ExpiredCookieCount: sum.ExpiredCookieCount,
		TOTPConfigured:     sum.TOTPConfigured,
		ProbeStatus:        sum.EffectiveStatus,
		LoginRecipe:        req.LoginRecipe,
	}
	if err := s.m.pg.UpsertTaskIdentity(r.Context(), row); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.emitWorkbenchDomainChanged(taskID, "identities")
	writeJSON(w, 200, map[string]any{"identity": sum})
}

// bridgeMaterialCredentialToVault deterministically bridges Worker-saved HTTP
// credentials (save_material / task_intelligence kind="credential") into the
// AES-256-GCM sealed task_identities vault with zero LLM calls, closing the gap
// where autonomous Workers saved credentials into task_intelligence while
// task_identities stayed empty.
func (s *Server) bridgeMaterialCredentialToVault(ctx context.Context, taskID, intelID int64, summary, content string) {
	if s == nil || s.m == nil || s.m.pg == nil || s.vaultKeyring == nil || taskID <= 0 {
		return
	}
	jar, host, ok := vault.ExtractSessionFromCredentialText(summary, content)
	if !ok || jar == nil {
		return
	}
	ctxID := fmt.Sprintf("mat_%d", intelID)
	if intelID <= 0 {
		ctxID = "mat_auto"
	}
	if existing, _ := s.resolveTaskJar(ctx, taskID, ctxID); existing != nil {
		for k, v := range jar.Headers {
			existing.SetHeader(k, v, host)
		}
		existing.Cookies = append(existing.Cookies, jar.Cookies...)
		if existing.HeaderDomain == "" {
			existing.HeaderDomain = host
		}
		jar = existing
	}
	sealed, err := jar.MarshalSealed(s.vaultKeyring)
	if err != nil {
		log.Printf("[vault] auto-bridge material#%d seal failed: %v", intelID, err)
		return
	}
	label := strings.TrimSpace(summary)
	if len(label) > 80 {
		label = label[:80]
	}
	sum := jar.Summary(ctxID, "worker_captured", "", label, "unverified", time.Now())
	row := &db.TaskIdentityRow{
		TaskID:             taskID,
		ContextID:          ctxID,
		Role:               "worker_captured",
		AccountLabel:       label,
		SealedJar:          sealed,
		HeaderDomain:       sum.HeaderDomain,
		CookieCount:        sum.CookieCount,
		ExpiredCookieCount: sum.ExpiredCookieCount,
		TOTPConfigured:     sum.TOTPConfigured,
		ProbeStatus:        sum.EffectiveStatus,
	}
	if err := s.m.pg.UpsertTaskIdentity(ctx, row); err != nil {
		log.Printf("[vault] auto-bridge material#%d upsert failed: %v", intelID, err)
		return
	}
	s.emitWorkbenchDomainChanged(taskID, "identities")
}

func (s *Server) v28ActiveIdentityDiff(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		Method         string            `json:"method"`
		URL            string            `json:"url"`
		Headers        map[string]string `json:"headers"`
		Body           string            `json:"body"`
		Identities     []string          `json:"identities"`
		MutatorID      string            `json:"mutator_id"`
		IgnorePointers []string          `json:"ignore_pointers"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var mut *vault.RequestMutator
	if strings.TrimSpace(req.MutatorID) != "" {
		mut, err = s.resolveTaskMutator(r.Context(), taskID, req.MutatorID)
		if err != nil {
			writeErr(w, 404, err.Error())
			return
		}
	}
	rep, err := traffic.RunActiveIdentityDiff(r.Context(), nil, traffic.ActiveIdentityProbeRequest{
		Method:         req.Method,
		URL:            req.URL,
		Headers:        req.Headers,
		Body:           []byte(req.Body),
		Identities:     req.Identities,
		Mutator:        mut,
		IgnorePointers: req.IgnorePointers,
	}, func(ctxID string) (*vault.SessionJar, error) {
		return s.resolveTaskJar(r.Context(), taskID, ctxID)
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, rep)
}

func (s *Server) v28ReplayLoginRecipe(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ctxID := strings.TrimSpace(r.PathValue("ctx"))
	row, err := s.m.pg.GetTaskIdentity(r.Context(), taskID, ctxID)
	if err != nil || row == nil {
		writeErr(w, 404, "identity not found")
		return
	}
	recipe, err := s.resolveTaskLoginRecipe(r.Context(), taskID, ctxID)
	if err != nil || recipe == nil || strings.TrimSpace(recipe.URL) == "" {
		writeErr(w, 400, "identity has no configured login_recipe")
		return
	}
	jar, err := vault.UnmarshalSealed(s.vaultKeyring, row.SealedJar)
	if err != nil {
		jar = &vault.SessionJar{}
	}
	res := vault.ExecuteLoginRecipe(r.Context(), nil, *recipe, jar)
	if res.Success {
		if sealed, serr := jar.MarshalSealed(s.vaultKeyring); serr == nil {
			row.SealedJar = sealed
			row.ProbeStatus = "verified"
			if uerr := s.m.pg.UpsertTaskIdentity(r.Context(), row); uerr != nil {
				log.Printf("[vault] persist reauth identity %s failed: %v", ctxID, uerr)
			}
		}
	}
	writeJSON(w, 200, res)
}

func (s *Server) resolveTaskLoginRecipe(ctx context.Context, taskID int64, contextID string) (*vault.LoginRecipe, error) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 || strings.TrimSpace(contextID) == "" {
		return nil, nil
	}
	row, err := s.m.pg.GetTaskIdentity(ctx, taskID, contextID)
	if err != nil || row == nil || len(row.LoginRecipe) == 0 {
		return nil, err
	}
	var recipe vault.LoginRecipe
	if uerr := json.Unmarshal(row.LoginRecipe, &recipe); uerr != nil || strings.TrimSpace(recipe.URL) == "" {
		return nil, nil
	}
	recipe.ContextID = strings.TrimSpace(contextID)
	return &recipe, nil
}

func (s *Server) v28ListMutators(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rows, err := s.m.pg.ListTaskMutators(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"mutators": rows})
}

func (s *Server) v28SaveMutator(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		Mutator       vault.RequestMutator `json:"mutator"`
		PrimarySecret string               `json:"primary_secret"`
		ExtraSecrets  map[string]string    `json:"extra_secrets"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.Mutator.ID) == "" {
		req.Mutator.ID = fmt.Sprintf("mut_%d", time.Now().UnixNano()%1000000)
	}
	cfgJSON, _ := json.Marshal(req.Mutator)
	secJSON, _ := json.Marshal(map[string]any{"primary": req.PrimarySecret, "extra": req.ExtraSecrets})
	sealed, err := s.vaultKeyring.Encrypt(secJSON)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	row := &db.TaskMutatorRow{
		TaskID:        taskID,
		MutatorID:     req.Mutator.ID,
		Name:          req.Mutator.Name,
		Mode:          req.Mutator.Mode,
		Config:        cfgJSON,
		SealedSecrets: sealed,
	}
	if err := s.m.pg.UpsertTaskMutator(r.Context(), row); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.emitWorkbenchDomainChanged(taskID, "mutators")
	writeJSON(w, 200, map[string]any{"mutator": row})
}

func (s *Server) v28TestMutator(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	mid := strings.TrimSpace(r.PathValue("mid"))
	mut, err := s.resolveTaskMutator(r.Context(), taskID, mid)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	var req struct {
		Method  string            `json:"method"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	res, err := mut.DryRunTest(r.Context(), req.Method, req.URL, req.Headers, []byte(req.Body))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// --- 2. OAST, Race Probe, HTTP Send & WS/SSE ---

func (s *Server) v28OASTAllocate(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if s.oastMgr == nil {
		writeErr(w, 503, "OAST manager unavailable")
		return
	}
	var req struct {
		TTLSeconds        int               `json:"ttl_seconds"`
		TriggerExchangeID string            `json:"trigger_exchange_id"`
		Correlation       map[string]string `json:"correlation"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
	ttl := time.Duration(req.TTLSeconds) * time.Second
	alloc := s.oastMgr.Allocate(taskID, ttl, req.TriggerExchangeID, req.Correlation)
	writeJSON(w, 200, alloc)
}

func (s *Server) v28OASTEvents(w http.ResponseWriter, r *http.Request) {
	if s.oastMgr == nil {
		writeErr(w, 503, "OAST manager unavailable")
		return
	}
	token := strings.TrimSpace(r.PathValue("token"))
	afterSeq, _ := strconv.ParseInt(r.URL.Query().Get("after_seq"), 10, 64)
	waitSec, _ := strconv.Atoi(r.URL.Query().Get("wait_seconds"))
	if waitSec > 15 {
		waitSec = 15
	}
	evs := s.oastMgr.Poll(r.Context(), token, afterSeq, time.Duration(waitSec)*time.Second)
	writeJSON(w, 200, map[string]any{"token": token, "events": evs})
}

func (s *Server) v28OASTCallback(w http.ResponseWriter, r *http.Request) {
	if s.oastMgr == nil {
		writeErr(w, 503, "OAST manager unavailable")
		return
	}
	token := strings.TrimSpace(r.PathValue("token"))
	body, _ := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	ev, err := s.oastMgr.IngestExternalCallback(token, r.RemoteAddr, "http", fmt.Sprintf("HTTP %s %s", r.Method, r.URL.RequestURI()), string(body), r.Header.Get("X-OAST-Signature"), false)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "seq": ev.Seq})
}

func (s *Server) v28RaceProbe(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		evidence.RaceProbeSpec
		IdentityID string `json:"identity_id"`
		MutatorID  string `json:"mutator_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	spec := req.RaceProbeSpec
	spec.IdentityID = req.IdentityID
	if strings.TrimSpace(req.IdentityID) != "" {
		jar, jerr := s.resolveTaskJar(r.Context(), taskID, req.IdentityID)
		if jerr != nil {
			writeErr(w, 404, jerr.Error())
			return
		}
		spec.Identity = jar
	}
	if strings.TrimSpace(req.MutatorID) != "" {
		mut, merr := s.resolveTaskMutator(r.Context(), taskID, req.MutatorID)
		if merr != nil {
			writeErr(w, 404, merr.Error())
			return
		}
		spec.Mutator = mut
	}
	res, err := evidence.RunRaceProbe(r.Context(), spec)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) v28HTTPSend(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		Method          string            `json:"method"`
		URL             string            `json:"url"`
		Headers         map[string]string `json:"headers"`
		Body            string            `json:"body"`
		IdentityID      string            `json:"identity_id"`
		MutatorID       string            `json:"mutator_id"`
		FollowRedirects bool              `json:"follow_redirects"`
		TimeoutMs       int               `json:"timeout_ms"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	deps := agent.HTTPSendDeps{
		ResolveIdentity: func(cid string) (*vault.SessionJar, error) { return s.resolveTaskJar(r.Context(), taskID, cid) },
		SaveIdentity: func(cid string, jar *vault.SessionJar) {
			s.saveProxyIdentityBySpec(fmt.Sprintf("%d:%s", taskID, cid), jar)
		},
		ResolveMutator:     func(mid string) (*vault.RequestMutator, error) { return s.resolveTaskMutator(r.Context(), taskID, mid) },
		ReauthTracker:      s.reauthTracker,
		ResolveLoginRecipe: func(cid string) (*vault.LoginRecipe, error) { return s.resolveTaskLoginRecipe(r.Context(), taskID, cid) },
	}
	res, err := agent.ExecuteManagedHTTPSend(r.Context(), deps, req.Method, req.URL, req.Headers, []byte(req.Body), req.IdentityID, req.MutatorID, req.FollowRedirects, req.TimeoutMs)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) v28StreamProbe(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		traffic.StreamProbeRequest
		IdentityID string `json:"identity_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sReq := req.StreamProbeRequest
	sReq.IdentityID = req.IdentityID
	if strings.TrimSpace(req.IdentityID) != "" {
		jar, jerr := s.resolveTaskJar(r.Context(), taskID, req.IdentityID)
		if jerr != nil {
			writeErr(w, 404, jerr.Error())
			return
		}
		sReq.Identity = jar
	}
	res, err := traffic.ProbeProtocolStream(r.Context(), sReq)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// --- 3. OpenAPI, GraphQL/gRPC & Unified Connectors ---

func (s *Server) v28IngestOpenAPI(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		SpecText     string                       `json:"spec_text"`
		Observed     []agent.ObservedHTTPExchange `json:"observed"`
		SeedCoverage bool                         `json:"seed_coverage"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	doc, err := agent.ParseOpenAPISpec([]byte(req.SpecText))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	seeded := 0
	if req.SeedCoverage && s.m != nil && s.m.pg != nil {
		for _, op := range doc.Operations {
			it := &db.CoverageItem{
				TaskID:        taskID,
				Method:        op.Method,
				RouteTemplate: op.PathTemplate,
				State:         "pending",
				SourceKind:    "openapi",
			}
			if s.m.pg.UpsertCoverageItem(r.Context(), it) == nil {
				seeded++
			}
		}
	}
	var diff *agent.OpenAPIComparisonReport
	if len(req.Observed) > 0 {
		diff = agent.CompareOpenAPIWithTraffic(doc, req.Observed)
	}
	writeJSON(w, 200, map[string]any{"document": doc, "comparison": diff, "seeded_coverage": seeded})
}

func (s *Server) v28IngestGraphQLGRPC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Protocol string                      `json:"protocol"` // graphql | grpc
		Payload  string                      `json:"payload"`
		Calls    []agent.GraphQLObservedCall `json:"calls"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var (
		ops []agent.GraphQLGRPCOperation
		err error
	)
	if strings.EqualFold(req.Protocol, "grpc") {
		ops = agent.ParseProtoText(req.Payload)
	} else {
		ops, err = agent.ParseGraphQLIntrospection([]byte(req.Payload))
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	var matrix []agent.BFLAMatrixRow
	if len(req.Calls) > 0 {
		matrix = agent.BuildGraphQLGRPCBFLAMatrix(ops, req.Calls)
	}
	writeJSON(w, 200, map[string]any{"operations": ops, "bfla_matrix": matrix})
}

func (s *Server) v28ConnectorManifests(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"manifests": connectors.ListManifests()})
}

func (s *Server) v28ConnectorImport(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		ConnectorID string `json:"connector_id"`
		Content     string `json:"content"`
		PreviewOnly bool   `json:"preview_only"`
		OnlyRows    []int  `json:"only_rows"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var only map[int]bool
	if len(req.OnlyRows) > 0 {
		only = make(map[int]bool, len(req.OnlyRows))
		for _, idx := range req.OnlyRows {
			only[idx] = true
		}
	}
	res, err := connectors.ParseFile(req.ConnectorID, []byte(req.Content), only)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	seeded := 0
	if !req.PreviewOnly && s.m != nil && s.m.pg != nil {
		for _, ex := range res.Exchanges {
			it := &db.CoverageItem{
				TaskID:        taskID,
				Method:        ex.Method,
				RouteTemplate: ex.URL,
				State:         "claimed", // imported traffic NEVER marks verified
				SourceKind:    "import",
			}
			if s.m.pg.UpsertCoverageItem(r.Context(), it) == nil {
				seeded++
			}
		}
		s.emitWorkbenchDomainChanged(taskID, "assets")
	}
	writeJSON(w, 200, map[string]any{"result": res, "preview_only": req.PreviewOnly, "claimed_coverage": seeded})
}

func (s *Server) v28ConnectorVerify(w http.ResponseWriter, r *http.Request) {
	var cfg connectors.OnlineQueryConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, connectors.VerifyConnectivity(r.Context(), nil, cfg))
}

func (s *Server) v28ConnectorQuery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IdempotencyKey string                       `json:"idempotency_key"`
		Config         connectors.OnlineQueryConfig `json:"config"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	res, err := connectors.QueryOnline(r.Context(), nil, s.connectorGuard, req.IdempotencyKey, req.Config)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// --- 4. Coverage, Objects, Project Memory, Suggestions & Todos ---

func (s *Server) v28CoverageAudit(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rep, err := s.m.pg.AuditTaskCoverage(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rep)
}

func (s *Server) v28SaveCoverageItem(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var item db.CoverageItem
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&item); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	item.TaskID = taskID
	if err := s.m.pg.UpsertCoverageItem(r.Context(), &item); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.emitWorkbenchDomainChanged(taskID, "coverage")
	writeJSON(w, 200, item)
}

func (s *Server) v28SaveTargetBlocker(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var b db.TargetBlocker
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&b); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	b.TaskID = taskID
	if err := s.m.pg.UpsertTargetBlocker(r.Context(), &b); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.emitWorkbenchDomainChanged(taskID, "coverage")
	writeJSON(w, 200, b)
}

func (s *Server) v28ListObjectExperiments(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	list, err := s.m.pg.ListUncleanedObjectExperiments(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"uncleaned": list, "uncleaned_count": len(list)})
}

func (s *Server) v28AcquireObjectLease(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		ObjectType     string          `json:"object_type"`
		ObjectID       string          `json:"object_id"`
		OwnerWorker    string          `json:"owner_worker"`
		TTLSeconds     int             `json:"ttl_seconds"`
		BeforeSnapshot json.RawMessage `json:"before_snapshot"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	lease, err := s.m.pg.AcquireObjectLease(r.Context(), taskID, req.ObjectType, req.ObjectID, req.OwnerWorker, time.Duration(req.TTLSeconds)*time.Second, req.BeforeSnapshot)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, lease)
}

func (s *Server) v28RestoreObjectExperiment(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		ObjectType    string          `json:"object_type"`
		ObjectID      string          `json:"object_id"`
		FencingToken  int64           `json:"fencing_token"`
		Status        string          `json:"status"`
		Note          string          `json:"note"`
		WaiverReason  string          `json:"waiver_reason"`
		AfterSnapshot json.RawMessage `json:"after_snapshot"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Status == "" {
		req.Status = "restored"
	}
	if err := s.m.pg.RestoreObjectExperiment(r.Context(), taskID, req.ObjectType, req.ObjectID, req.FencingToken, req.Status, req.Note, req.WaiverReason, req.AfterSnapshot); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	s.emitWorkbenchDomainChanged(taskID, "objects")
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) v28GetProjectMemory(w http.ResponseWriter, r *http.Request) {
	scopeKey := strings.TrimSpace(r.URL.Query().Get("scope_key"))
	if scopeKey == "" {
		writeErr(w, 400, "scope_key is required")
		return
	}
	mem, err := s.m.pg.GetProjectMemory(r.Context(), scopeKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"memory": mem, "reference_only": true})
}

func (s *Server) v28SaveProjectMemory(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ScopeKey     string `json:"scope_key"`
		CompanyID    *int64 `json:"company_id"`
		TaskID       *int64 `json:"task_id"`
		Mode         string `json:"mode"`
		Preferences  string `json:"preferences"`
		Notes        string `json:"notes"`
		UpdatedBy    string `json:"updated_by"`
		BaseRevision int64  `json:"base_revision"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	mem, err := s.m.pg.SaveProjectMemory(r.Context(), req.ScopeKey, req.CompanyID, req.TaskID, req.Mode, req.Preferences, req.Notes, req.UpdatedBy, req.BaseRevision)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, mem)
}

func (s *Server) v28ListSuggestions(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	list, err := s.m.pg.ListWorkbenchSuggestions(r.Context(), taskID, r.URL.Query().Get("state"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"suggestions": list})
}

func (s *Server) v28CreateSuggestion(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var sug db.WorkbenchSuggestion
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&sug); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sug.TaskID = taskID
	if err := s.m.pg.CreateWorkbenchSuggestion(r.Context(), &sug); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.emitWorkbenchDomainChanged(taskID, "suggestions")
	writeJSON(w, 200, sug)
}

func (s *Server) v28ResolveSuggestion(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sid, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("sid")), 10, 64)
	if err != nil || sid <= 0 {
		writeErr(w, 400, "invalid suggestion id")
		return
	}
	var req struct {
		Decision     string `json:"decision"`
		AppliedRef   string `json:"applied_ref"`
		BaseRevision int64  `json:"base_revision"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	out, err := s.m.pg.ResolveWorkbenchSuggestion(r.Context(), sid, req.Decision, req.AppliedRef, req.BaseRevision)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	s.emitWorkbenchDomainChanged(taskID, "suggestions")
	writeJSON(w, 200, out)
}

func (s *Server) v28ListTodos(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	list, err := s.m.pg.ListWorkbenchTodos(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"todos": list})
}

func (s *Server) v28SaveTodo(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var td db.WorkbenchTodo
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&td); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	td.TaskID = taskID
	if err := s.m.pg.SaveWorkbenchTodo(r.Context(), &td); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.emitWorkbenchDomainChanged(taskID, "todos")
	writeJSON(w, 200, td)
}

// --- 5. Enterprise SRC Reporting ---

func (s *Server) v28ListReportTemplates(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"templates": report.BuiltinTemplates})
}

func (s *Server) v28EvaluateFindingCVSS(w http.ResponseWriter, r *http.Request) {
	findingID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		evidence.CVSSInput
		CWEID      string `json:"cwe_id"`
		VulnClass  string `json:"vulnclass"`
		RouteOrURL string `json:"route_or_url"`
		Param      string `json:"param"`
		Status     string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	res, err := evidence.EvaluateCVSS31(req.CVSSInput)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sig := db.ComputeStrongFindingSignature(req.VulnClass, req.RouteOrURL, req.Param)
	if err := s.m.pg.UpdateFindingCVSS(r.Context(), findingID, res.Vector, res.BaseScore, res.MetricReasons, req.CWEID, sig); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	collisions, _ := s.m.pg.FindStrongSignatureCollisions(r.Context(), sig, findingID, 10)
	eff := evidence.EffectiveSeverityCap(res.BaseScore, req.Status)
	writeJSON(w, 200, map[string]any{
		"cvss":               res,
		"effective_severity": eff,
		"strong_signature":   sig,
		"cross_task_dups":    collisions,
	})
}

func (s *Server) v28LintFinding(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Doc     report.CanonicalFindingDoc `json:"doc"`
		Profile string                     `json:"profile"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, report.LintFindingForFreeze(req.Doc, req.Profile))
}

func (s *Server) v28ListFindingVersions(w http.ResponseWriter, r *http.Request) {
	findingID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	list, err := s.m.pg.ListFindingReportVersions(r.Context(), findingID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"versions": list})
}

func (s *Server) v28CreateFindingVersion(w http.ResponseWriter, r *http.Request) {
	findingID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		TemplateID string                     `json:"template_id"`
		State      string                     `json:"state"` // draft | frozen
		Profile    string                     `json:"profile"`
		Doc        report.CanonicalFindingDoc `json:"doc"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Doc.FindingID = findingID
	if req.State == "frozen" {
		lr := report.LintFindingForFreeze(req.Doc, req.Profile)
		if !lr.Passed {
			writeJSON(w, 409, map[string]any{"error": "freeze_lint_failed", "lint": lr})
			return
		}
	}
	md := report.RenderFindingTemplate(req.TemplateID, req.Doc)
	canon, _ := json.Marshal(req.Doc)
	ver := &db.FindingReportVersion{
		FindingID:       findingID,
		TemplateID:      report.NormalizeTemplateID(req.TemplateID),
		State:           req.State,
		ContentMD:       md,
		CanonicalJSON:   canon,
		EvidenceVersion: req.Doc.EvidenceVersion,
		CVSSVector:      req.Doc.CVSSVector,
		CVSSScore:       req.Doc.CVSSScore,
	}
	if err := s.m.pg.CreateFindingReportVersion(r.Context(), ver); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, ver)
}

func (s *Server) v28AddFindingSubmission(w http.ResponseWriter, r *http.Request) {
	findingID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var sub db.FindingSubmission
	if err := json.NewDecoder(io.LimitReader(r.Body, 128*1024)).Decode(&sub); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sub.FindingID = findingID
	if err := s.m.pg.AddFindingSubmission(r.Context(), &sub); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, sub)
}

func (s *Server) v28ListFindingFeedback(w http.ResponseWriter, r *http.Request) {
	findingID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	list, err := s.m.pg.ListFindingFeedback(r.Context(), findingID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"feedback": list})
}

func (s *Server) v28AddFindingFeedback(w http.ResponseWriter, r *http.Request) {
	findingID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var fb db.FindingPlatformFeedback
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&fb); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	fb.FindingID = findingID
	if err := s.m.pg.AddFindingFeedback(r.Context(), &fb); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, fb)
}

func (s *Server) v28ExportFindingSRC(w http.ResponseWriter, r *http.Request) {
	findingID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		Format       string                     `json:"format"` // md | docx | docx_zip | har | raw
		TemplateID   string                     `json:"template_id"`
		RedactAuth   bool                       `json:"redact_auth"`
		Rules        []report.RedactionRule     `json:"redactions"`
		HasRawImages bool                       `json:"has_raw_images"`
		Doc          report.CanonicalFindingDoc `json:"doc"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Doc.FindingID = findingID
	switch strings.ToLower(strings.TrimSpace(req.Format)) {
	case "docx":
		raw, err := report.BuildFindingDOCX(req.Doc, report.DOCXExportOptions{
			TemplateID: req.TemplateID, RedactAuth: req.RedactAuth, Rules: req.Rules, HasRawImages: req.HasRawImages,
		})
		if err != nil {
			writeErr(w, 409, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"finding-%d.docx\"", findingID))
		_, _ = w.Write(raw)
	case "docx_zip":
		raw, err := report.BuildPerFindingDOCXZip([]report.CanonicalFindingDoc{req.Doc}, report.DOCXExportOptions{
			TemplateID: req.TemplateID, RedactAuth: req.RedactAuth, Rules: req.Rules, HasRawImages: req.HasRawImages,
		})
		if err != nil {
			writeErr(w, 409, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"finding-%d-docx.zip\"", findingID))
		_, _ = w.Write(raw)
	case "har":
		raw, err := report.BuildHAR12(req.Doc.Exchanges, req.RedactAuth)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	case "raw":
		txt := report.BuildRawHTTP(req.Doc.Exchanges, req.RedactAuth)
		w.Header().Set("Content-Type", "message/http; charset=utf-8")
		_, _ = w.Write([]byte(txt))
	default:
		md := report.RenderFindingTemplate(req.TemplateID, req.Doc)
		red, err := report.RedactReportFailClosed(md, req.Doc, req.Rules, req.RedactAuth)
		if err != nil {
			writeErr(w, 409, err.Error())
			return
		}
		writeJSON(w, 200, red)
	}
}

func (s *Server) v28ExportHandoffArchive(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	audit, _ := s.m.pg.AuditTaskCoverage(r.Context(), taskID)
	sugs, _ := s.m.pg.ListWorkbenchSuggestions(r.Context(), taskID, "")
	todos, _ := s.m.pg.ListWorkbenchTodos(r.Context(), taskID)
	records := map[string][]any{}
	if audit != nil {
		records["coverage_items"] = []any{audit}
	}
	for _, sg := range sugs {
		records["workbench_suggestions"] = append(records["workbench_suggestions"], sg)
	}
	for _, td := range todos {
		records["workbench_todos"] = append(records["workbench_todos"], td)
	}
	raw, sha, err := report.ExportHandoffArchive(taskID, map[string]any{"task_id": taskID}, records)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/zstd")
	w.Header().Set("X-Bterx-Archive-SHA256", sha)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"task-%d-handoff.tar.zst\"", taskID))
	_, _ = w.Write(raw)
}

func (s *Server) v28PreviewHandoffArchive(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	bundle, err := report.ImportHandoffArchive(raw)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"manifest": bundle.Manifest, "sha256": bundle.SHA256})
}

// --- 6. Continuous Monitors, Bidirectional Focus Sync & Scrubbed Debug Logs ---

func (s *Server) v28ListMonitors(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rows, err := s.m.pg.QueryContext(r.Context(), `
SELECT id, name, connector_id, definition_version, interval_minutes, state, last_run_at, next_run_at
FROM asset_monitors WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var (
			id, defVer, interval int64
			name, connID, state  string
			lastRun, nextRun     *time.Time
		)
		if err := rows.Scan(&id, &name, &connID, &defVer, &interval, &state, &lastRun, &nextRun); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		list = append(list, map[string]any{
			"id": id, "name": name, "connector_id": connID, "definition_version": defVer,
			"interval_minutes": interval, "state": state, "last_run_at": lastRun, "next_run_at": nextRun,
		})
	}
	writeJSON(w, 200, map[string]any{"monitors": list})
}

func (s *Server) v28CreateMonitor(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		Name            string          `json:"name"`
		ConnectorID     string          `json:"connector_id"`
		Config          json.RawMessage `json:"config"`
		DenoiseRules    json.RawMessage `json:"denoise_rules"`
		IntervalMinutes int             `json:"interval_minutes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.IntervalMinutes < 5 {
		req.IntervalMinutes = 60
	}
	if len(req.Config) == 0 {
		req.Config = json.RawMessage("{}")
	}
	if len(req.DenoiseRules) == 0 {
		req.DenoiseRules = json.RawMessage("{}")
	}
	defSig := ComputeMonitorDefinitionSig(req.ConnectorID, req.Config, req.DenoiseRules)
	var id int64
	if err := s.m.pg.QueryRowContext(r.Context(), `
INSERT INTO asset_monitors(task_id, name, connector_id, definition_sig, config, denoise_rules, interval_minutes)
VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
		taskID, req.Name, req.ConnectorID, defSig, string(req.Config), string(req.DenoiseRules), req.IntervalMinutes).Scan(&id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "definition_sig": defSig})
}

func (s *Server) v28RunMonitor(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	mid, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("mid")), 10, 64)
	if err != nil || mid <= 0 {
		writeErr(w, 400, "invalid monitor id")
		return
	}
	var creds connectors.OnlineQueryConfig
	_ = json.NewDecoder(io.LimitReader(r.Body, 128*1024)).Decode(&creds)
	diff, err := s.RunAssetMonitorOnce(r.Context(), taskID, mid, creds)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, diff)
}

func (s *Server) v28WorkbenchFocus(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req struct {
		Tab      string `json:"tab"`      // overview | assets | findings | reports | traffic | coverage
		RefKind  string `json:"ref_kind"` // finding | asset | traffic | report | coverage
		RefID    string `json:"ref_id"`
		Maximize bool   `json:"maximize"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	payload, _ := json.Marshal(req)
	focusText := fmt.Sprintf("Tab=%s", strings.TrimSpace(req.Tab))
	if strings.TrimSpace(req.RefKind) != "" || strings.TrimSpace(req.RefID) != "" {
		focusText += fmt.Sprintf(" (%s:%s)", strings.TrimSpace(req.RefKind), strings.TrimSpace(req.RefID))
	}
	s.workbenchFocus.Store(taskID, focusText)
	if s.engine != nil && s.engine.Broadcaster() != nil {
		s.engine.Broadcaster().Publish(strconv.FormatInt(taskID, 10), db.Activity{
			Kind:    "workbench_focus",
			Worker:  "workbench",
			Summary: fmt.Sprintf("focus %s:%s", req.Tab, req.RefID),
			Detail:  string(payload),
		})
	}
	writeJSON(w, 200, map[string]any{"ok": true, "focus": req})
}

func (s *Server) emitWorkbenchDomainChanged(taskID int64, domain string) {
	if s == nil || s.engine == nil || s.engine.Broadcaster() == nil {
		return
	}
	payload, _ := json.Marshal(map[string]any{"task_id": taskID, "domain": domain})
	s.engine.Broadcaster().Publish(strconv.FormatInt(taskID, 10), db.Activity{
		Kind:    "workbench_changed",
		Worker:  "workbench",
		Summary: "domain changed: " + domain,
		Detail:  string(payload),
	})
}

var (
	reDebugBearer = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	reDebugKey    = regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b`)
	reDebugPEM    = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]+PRIVATE KEY-----.*?-----END [A-Z ]+PRIVATE KEY-----`)
)

func scrubDebugText(s string) string {
	s = reDebugPEM.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = reDebugBearer.ReplaceAllString(s, "${1}[REDACTED]")
	s = reDebugKey.ReplaceAllString(s, "[REDACTED_KEY]")
	return s
}

func (s *Server) v28ExportDebugLogs(w http.ResponseWriter, r *http.Request) {
	taskID, err := parsePathTaskID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	audit, _ := s.m.pg.AuditTaskCoverage(r.Context(), taskID)
	sugs, _ := s.m.pg.ListWorkbenchSuggestions(r.Context(), taskID, "")
	todos, _ := s.m.pg.ListWorkbenchTodos(r.Context(), taskID)

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	var writeErrAcc error
	writeFile := func(name string, obj any) {
		if writeErrAcc != nil {
			return
		}
		raw, err := json.MarshalIndent(obj, "", "  ")
		if err != nil {
			writeErrAcc = err
			return
		}
		scrubbed := []byte(scrubDebugText(string(raw)))
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(scrubbed)),
			Typeflag: tar.TypeReg,
			ModTime:  time.Now().UTC(),
		}); err != nil {
			writeErrAcc = err
			return
		}
		if _, err := tw.Write(scrubbed); err != nil {
			writeErrAcc = err
		}
	}
	writeFile("debug/summary.json", map[string]any{
		"task_id":     taskID,
		"exported_at": time.Now().UTC(),
		"scrubbed":    true,
		"suggestions": len(sugs),
		"todos":       len(todos),
	})
	writeFile("debug/coverage_audit.json", audit)
	writeFile("debug/suggestions.json", sugs)
	writeFile("debug/todos.json", todos)
	if err := tw.Close(); err != nil && writeErrAcc == nil {
		writeErrAcc = err
	}
	if err := gw.Close(); err != nil && writeErrAcc == nil {
		writeErrAcc = err
	}
	if writeErrAcc != nil {
		writeErr(w, 500, "build debug log archive failed: "+writeErrAcc.Error())
		return
	}

	meta, _ := json.Marshal(map[string]any{
		"filename":    fmt.Sprintf("bterx-task-%d-debug.tar.gz", taskID),
		"bytes":       buf.Len(),
		"suggestions": len(sugs),
		"todos":       len(todos),
	})
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("X-Bterx-Export-Metadata", string(meta))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"bterx-task-%d-debug.tar.gz\"", taskID))
	_, _ = w.Write(buf.Bytes())
}

// --- 7. Read-Only Host-Shared Offline Knowledge Base Browser ---

func (s *Server) v28BrowseKnowledge(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	resp := agent.BrowseKnowledgeBase(r.Context(), s.m.dir, q.Get("q"), q.Get("bucket"), offset, limit)
	writeJSON(w, 200, resp)
}

func (s *Server) v28ReadKnowledgeDoc(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	doc, err := agent.ReadKnowledgeDoc(s.m.dir, q.Get("root"), q.Get("path"))
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, doc)
}

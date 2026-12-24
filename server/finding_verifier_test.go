package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

func TestParseVerifierVerdictJSONAndAntiFalseNegativeGuard(t *testing.T) {
	// Valid confirmed verdict with exploit primitive and chaining hint.
	raw := "```json\n{\"verdict\":\"confirmed\",\"reason\":\"重放 /api/export 稳定返回他方记录且负对照 403\",\"primitive\":\"idor_data\",\"chain_opportunity\":\"结合已确认的 finding#2 SSRF 尝试读取内网接口\"}\n```"
	got := parseVerifierVerdictJSON(raw)
	if got.Verdict != db.FindingConfirmed || got.Primitive != "idor_data" || got.ChainOpportunity == "" {
		t.Fatalf("unexpected confirmed parse: %+v", got)
	}

	// Anti-false-negative guard: false_positive without an objective reason MUST downgrade to inconclusive.
	noReason := parseVerifierVerdictJSON(`{"verdict":"false_positive","reason":"   "}`)
	if noReason.Verdict != "inconclusive" {
		t.Fatalf("false_positive without reason must downgrade to inconclusive, got %+v", noReason)
	}

	// Valid false_positive with objective disproof reason stays false_positive.
	fp := parseVerifierVerdictJSON(`{"verdict":"false_positive","reason":"不存在的 ID=9999999 返回完全相同的 SPA 200 壳页面"}`)
	if fp.Verdict != db.FindingFalsePositive {
		t.Fatalf("expected false_positive, got %+v", fp)
	}

	// Garbage output falls back safely to inconclusive.
	garbage := parseVerifierVerdictJSON("not json at all")
	if garbage.Verdict != "inconclusive" {
		t.Fatalf("expected inconclusive fallback, got %+v", garbage)
	}

	// Prose containing stray braces like "/api/{id}" BEFORE the real JSON verdict must still parse cleanly!
	withBraces := `我先检查了路径 /api/v1/users/{id} 和参数 {role}，核验完毕：{"verdict":"confirmed","reason":"重放 /api/v1/users/2 返回他方敏感信息且负对照 403","primitive":"idor_data","chain_opportunity":"结合已确认 SSRF 进一步读取内部接口"}`
	parsedBraces := parseVerifierVerdictJSON(withBraces)
	if parsedBraces.Verdict != db.FindingConfirmed || parsedBraces.Primitive != "idor_data" {
		t.Fatalf("stray braces in prose broke verdict parse: %+v", parsedBraces)
	}
}

func TestFindingOriginSignatureAndPrimitiveChaining(t *testing.T) {
	f1 := &db.DBFinding{
		ID:        10,
		VulnClass: "IDOR",
		Summary:   "越权读取 https://api.example.test/v1/orders/?id=42",
	}
	f2 := &db.DBFinding{
		ID:        11,
		VulnClass: "idor",
		Summary:   "另一个 worker 报告 https://api.example.test/v1/orders?id=99",
	}
	s1 := findingOriginSignature(f1)
	s2 := findingOriginSignature(f2)
	if s1 != s2 || s1.origin != "api.example.test" || s1.endpoint != "/v1/orders" {
		t.Fatalf("expected matching normalized origin signatures, got s1=%+v s2=%+v", s1, s2)
	}

	if !isHighValuePrimitivePair("arbitrary_file_read", "ssrf_internal") {
		t.Fatal("expected arbitrary_file_read + ssrf_internal to be a high-value chain pair")
	}
	if isHighValuePrimitivePair("none", "idor_data") {
		t.Fatal("none must not form a chain pair")
	}
}

func TestShouldSkipPlannerRoundWakesOnVerifierTriggers(t *testing.T) {
	if shouldSkipPlannerRound("event", []agent.TriggerEvent{{Kind: "verifier_chain_hint", Detail: "chain"}}, true) {
		t.Fatal("Planner must wake on verifier_chain_hint")
	}
	if shouldSkipPlannerRound("event", []agent.TriggerEvent{{Kind: "verifier_disproved", Detail: "fp"}}, true) {
		t.Fatal("Planner must wake on verifier_disproved")
	}
}

func TestDreamerShouldSkipShortSingleTargetWhenVerifierActive(t *testing.T) {
	t.Setenv("ARTEX_DREAMER_ENABLED", "")
	t.Setenv("ARTEX_DREAMER_MODE", "auto")

	shortSingle := &Task{
		Description:    "测试 https://app.example.test 登录越权",
		Goal:           "验证越权",
		TimeoutSeconds: 1800,
	}
	if !dreamerShouldSkipForTask(shortSingle, true) {
		t.Fatal("short single-target task should skip Dreamer when auto_verify_findings is active")
	}
	if dreamerShouldSkipForTask(shortSingle, false) {
		t.Fatal("short single-target task should keep Dreamer when auto_verify_findings is off")
	}

	multiHost := &Task{
		Description:    "测试 https://a.example.test 和 https://b.example.test",
		Goal:           "跨资产排查",
		TimeoutSeconds: 1800,
	}
	if dreamerShouldSkipForTask(multiHost, true) {
		t.Fatal("multi-host task must keep Dreamer active even when verifier is enabled")
	}

	longSingle := &Task{
		Description:    "长跑 https://app.example.test",
		Goal:           "深度审计",
		TimeoutSeconds: 7200,
	}
	if dreamerShouldSkipForTask(longSingle, true) {
		t.Fatal("long-running task (>45m) must keep Dreamer active")
	}
}

func TestFindingVerifierDeterministicPipelinePG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	s := New(context.Background(), m, "", t.TempDir(), t.TempDir())
	t.Cleanup(func() { s.Close() })

	// Target server for pure-Go deterministic verify_poc http_replay checks.
	tsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vuln":
			if r.URL.Query().Get("probe") == "CANARY-REAL" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("secret-echo: CANARY-REAL"))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("denied"))
		case "/spa-fp":
			// Identical 200 SPA shell for both positive and negative controls -> deterministic reject!
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body><div id='app'>SPA Shell</div></body></html>"))
		}
	}))
	defer tsrv.Close()

	task, err := m.CreateTask("Finding Verifier PG test", "verify findings", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	t.Cleanup(func() { m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true, DeleteFindings: true}) })

	// 1. Confirmed finding via deterministic verify_poc (http_replay positive != negative).
	specOK := &evidence.VerifySpec{
		Mode:        evidence.VerifyModeHTTPReplay,
		PositiveReq: &evidence.ReplayHTTPRequest{Method: "GET", URL: tsrv.URL + "/vuln?probe=CANARY-REAL"},
		NegativeReq: &evidence.ReplayHTTPRequest{Method: "GET", URL: tsrv.URL + "/vuln?probe=BENIGN"},
		Canary:      "CANARY-REAL",
	}
	n1, err := task.Store.AddNode("finding", map[string]any{
		"vulnclass":   "ssrf",
		"severity":    "high",
		"summary":     "SSRF at " + tsrv.URL + "/vuln",
		"verify_spec": specOK,
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f1ID, err := m.pg.AddFinding(taskID, n1, "ssrf", "SSRF", "high", "SSRF at "+tsrv.URL+"/vuln", "canary echoed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.verifyFindingOnce(context.Background(), taskID, f1ID); err != nil {
		t.Fatalf("verifyFindingOnce f1: %v", err)
	}
	got1, err := m.pg.GetFinding(f1ID)
	if err != nil || got1 == nil || got1.Status != db.FindingConfirmed {
		t.Fatalf("f1 expected status=confirmed, got %+v (err=%v)", got1, err)
	}

	// 2. Same-origin duplicate finding -> Stage 1 deterministic_dedup marks duplicate without LLM.
	nDup, err := task.Store.AddNode("finding", map[string]any{
		"vulnclass": "ssrf",
		"severity":  "high",
		"summary":   "Second worker SSRF at " + tsrv.URL + "/vuln?probe=other",
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fDupID, err := m.pg.AddFinding(taskID, nDup, "ssrf", "SSRF dup", "high", "Second worker SSRF at "+tsrv.URL+"/vuln?probe=other", "dup", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.verifyFindingOnce(context.Background(), taskID, fDupID); err != nil {
		t.Fatalf("verifyFindingOnce fDup: %v", err)
	}
	gotDup, err := m.pg.GetFinding(fDupID)
	if err != nil || gotDup == nil || gotDup.Status != db.FindingDuplicate {
		t.Fatalf("fDup expected status=duplicate, got %+v (err=%v)", gotDup, err)
	}

	// 3. Deterministic SPA false positive -> Stage 1 deterministic_poc marks false_positive + notifies Planner!
	specFP := &evidence.VerifySpec{
		Mode:        evidence.VerifyModeHTTPReplay,
		PositiveReq: &evidence.ReplayHTTPRequest{Method: "GET", URL: tsrv.URL + "/spa-fp?id=1"},
		NegativeReq: &evidence.ReplayHTTPRequest{Method: "GET", URL: tsrv.URL + "/spa-fp?id=999999"},
		Canary:      "MISSING-CANARY",
	}
	nFP, err := task.Store.AddNode("finding", map[string]any{
		"vulnclass":   "idor",
		"severity":    "high",
		"summary":     "Fake IDOR at " + tsrv.URL + "/spa-fp",
		"verify_spec": specFP,
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fFPID, err := m.pg.AddFinding(taskID, nFP, "idor", "Fake IDOR", "high", "Fake IDOR at "+tsrv.URL+"/spa-fp", "200 ok", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.verifyFindingOnce(context.Background(), taskID, fFPID); err != nil {
		t.Fatalf("verifyFindingOnce fFP: %v", err)
	}
	gotFP, err := m.pg.GetFinding(fFPID)
	if err != nil || gotFP == nil || gotFP.Status != db.FindingFalsePositive {
		t.Fatalf("fFP expected status=false_positive, got %+v (err=%v)", gotFP, err)
	}
	// Verify exploration node payload carries verification metadata cleanly.
	nodeFP, err := task.Store.GetNode(nFP)
	if err != nil || nodeFP == nil {
		t.Fatalf("reload nodeFP: %v", err)
	}
	var pl map[string]any
	if err := json.Unmarshal(nodeFP.Payload, &pl); err != nil {
		t.Fatal(err)
	}
	if pl["verification_verdict"] != db.FindingFalsePositive {
		t.Fatalf("node payload verification_verdict=%v, want false_positive", pl["verification_verdict"])
	}
	if gotFP.Verification == nil || gotFP.Verification.Verdict != db.FindingFalsePositive || gotFP.Verification.Stage != "deterministic_poc" {
		t.Fatalf("GetFinding expected verification metadata, got %+v", gotFP.Verification)
	}
	dtoFP := findingDTO(nodeFP)
	if dtoFP.Verification == nil || dtoFP.Verification.Verdict != db.FindingFalsePositive {
		t.Fatalf("findingDTO expected verification metadata, got %+v", dtoFP.Verification)
	}
}

func TestFindingVerifierStage2AsyncReporterGateAndPlannerTriggersPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	s := New(context.Background(), m, "", t.TempDir(), t.TempDir())
	t.Cleanup(func() { s.Close() })

	// 1. Toggle auto_verify_findings via HTTP /api/settings round-trip and restore cleanly.
	prevAutoVerify := m.pg.GetBool(settingAutoVerifyFindings, false)
	t.Cleanup(func() { _ = m.pg.SetBool(settingAutoVerifyFindings, prevAutoVerify) })

	setReq := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(`{"auto_verify_findings":true}`)))
	setW := httptest.NewRecorder()
	s.putSettings(setW, setReq)
	if setW.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings auto_verify_findings failed: code=%d body=%s", setW.Code, setW.Body.String())
	}
	var setResp map[string]any
	if err := json.Unmarshal(setW.Body.Bytes(), &setResp); err != nil {
		t.Fatalf("decode settings payload: %v", err)
	}
	rtInfo, ok := setResp["runtime_info"].(map[string]any)
	if !ok || rtInfo["worker_runtime"] == "" {
		t.Fatalf("expected runtime_info in settings payload, got %#v", setResp["runtime_info"])
	}
	if !s.autoVerifyFindingsEnabled() {
		t.Fatal("expected auto_verify_findings to be enabled after POST /api/settings")
	}

	// 1b. Dynamic runtime & container isolation settings validation + persistence.
	prevRT := m.WorkerRuntimeSetting()
	t.Cleanup(func() { _ = m.SetWorkerRuntimeSetting(prevRT) })
	badNetW := httptest.NewRecorder()
	s.putSettings(badNetW, httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(`{"worker_container_enabled":true,"worker_container_network":"host"}`))))
	if badNetW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for forbidden host network, got %d %s", badNetW.Code, badNetW.Body.String())
	}
	badCVEW := httptest.NewRecorder()
	s.putSettings(badCVEW, httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(`{"cve_db_path":"/nonexistent/path/cve-index.db"}`))))
	if badCVEW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing cve_db_path, got %d %s", badCVEW.Code, badCVEW.Body.String())
	}
	prevKBDir := m.KBDirSetting()
	t.Cleanup(func() {
		_ = m.SetKBDirSetting(prevKBDir)
		agent.InvalidateKBIndexCache("")
	})
	badKBW := httptest.NewRecorder()
	s.putSettings(badKBW, httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(`{"kb_dir":"/nonexistent/kb-pack-dir"}`))))
	if badKBW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing kb_dir, got %d %s", badKBW.Code, badKBW.Body.String())
	}
	kbDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(kbDir, "sample-card.md"), []byte("# Sample KB\nCheck SSRF redirects.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	kbPayload, _ := json.Marshal(map[string]any{"kb_dir": kbDir})
	okKBW := httptest.NewRecorder()
	s.putSettings(okKBW, httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader(kbPayload)))
	if okKBW.Code != http.StatusOK {
		t.Fatalf("PUT kb_dir failed: %d %s", okKBW.Code, okKBW.Body.String())
	}
	reindexW := httptest.NewRecorder()
	s.reindexKnowledgeBase(reindexW, httptest.NewRequest(http.MethodPost, "/api/settings/kb-reindex", nil))
	if reindexW.Code != http.StatusOK {
		t.Fatalf("POST /api/settings/kb-reindex failed: %d %s", reindexW.Code, reindexW.Body.String())
	}
	if _, err := os.Stat(filepath.Join(kbDir, agent.KnowledgeIndexFileName)); err != nil {
		t.Fatalf("expected KNOWLEDGE_INDEX.txt generated by reindex endpoint: %v", err)
	}
	rtW := httptest.NewRecorder()
	s.putSettings(rtW, httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(`{"worker_runtime":"norma","worker_container_enabled":false,"worker_container_memory":"2g","worker_container_cpus":"2","worker_container_pids":512,"worker_container_network":"bridge"}`))))
	if rtW.Code != http.StatusOK {
		t.Fatalf("PUT runtime settings failed: %d %s", rtW.Code, rtW.Body.String())
	}
	if got := agent.WorkerRuntimeMode(); got != "norma" {
		t.Fatalf("expected WorkerRuntimeMode() == norma after settings update, got %q", got)
	}
	if cfg := s.workerContainers.Config(); cfg.Memory != "2g" || cfg.CPUs != "2" || cfg.PidsLimit != 512 {
		t.Fatalf("expected hot-updated container config, got %+v", cfg)
	}
	// Restore runtime to default.
	_ = m.SetWorkerRuntimeSetting("")

	// 2. Verify raw unverified reporter trigger is suppressed while auto_verify_findings is enabled.
	s.StartTriggeredRun("reporter", "raw finding", "unverified report trigger", 1, true, "", "")
	s.queueMu.Lock()
	rawQueued := len(s.triggerQ["reporter"])
	s.queueMu.Unlock()
	if rawQueued != 0 {
		t.Fatalf("raw unverified reporter trigger should be suppressed when auto_verify_findings=true, got %d", rawQueued)
	}

	task, err := m.CreateTask("Stage2 Verifier E2E", "verify stage2 flow", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	t.Cleanup(func() { m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true, DeleteFindings: true}) })

	// Drain any initial task-creation triggers.
	_ = task.drainTriggers()

	// 3. Stage 2 confirmed + chain_opportunity -> updates status, enqueues verifier_chain_hint to Planner, and deduplicates repeat.
	nC, err := task.Store.AddNode("finding", map[string]any{"vulnclass": "lfi", "severity": "high", "summary": "Arbitrary file read in /export"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fCID, err := m.pg.AddFinding(taskID, nC, "lfi", "LFI", "high", "Arbitrary file read in /export", "read /etc/hosts", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fC, err := m.pg.GetFinding(fCID)
	if err != nil || fC == nil {
		t.Fatal(err)
	}
	resConfirmed := parseVerifierVerdictJSON(`Checked path /api/{id}. {"verdict":"confirmed","reason":"读取配置文件并对比不存在路径返回 404","primitive":"arbitrary_file_read","chain_opportunity":"读取应用 JWT 签名密钥后可伪造管理员会话"}`)
	if err := s.applyFindingVerificationResult(context.Background(), taskID, fC, resConfirmed); err != nil {
		t.Fatalf("apply confirmed: %v", err)
	}
	reloadedC, err := m.pg.GetFinding(fCID)
	if err != nil || reloadedC.Status != db.FindingConfirmed {
		t.Fatalf("expected confirmed status, got %+v (err=%v)", reloadedC, err)
	}
	if reloadedC.Verification == nil || reloadedC.Verification.Verdict != db.FindingConfirmed ||
		reloadedC.Verification.Stage != "adversarial_llm" ||
		reloadedC.Verification.Primitive != "arbitrary_file_read" ||
		!strings.Contains(reloadedC.Verification.ChainOpportunity, "JWT") {
		t.Fatalf("expected Stage2 verification metadata with chain_opportunity, got %+v", reloadedC.Verification)
	}
	dtoC := findingFromDB(reloadedC, nil)
	if dtoC.Verification == nil || dtoC.Verification.Verdict != db.FindingConfirmed {
		t.Fatalf("findingFromDB expected verification metadata, got %+v", dtoC.Verification)
	}
	triggers := task.drainTriggers()
	foundChainHint := false
	for _, ev := range triggers {
		if ev.Kind == "verifier_chain_hint" && strings.Contains(ev.Detail, "JWT") {
			foundChainHint = true
		}
	}
	if !foundChainHint {
		t.Fatalf("expected verifier_chain_hint trigger for Planner, got %+v", triggers)
	}

	// Re-applying identical chain hint must be deduplicated cleanly.
	if err := s.applyFindingVerificationResult(context.Background(), taskID, fC, resConfirmed); err != nil {
		t.Fatalf("repeat apply confirmed: %v", err)
	}
	if dupTrigs := task.drainTriggers(); len(dupTrigs) != 0 {
		t.Fatalf("expected deduplicated verifier_chain_hint, got %+v", dupTrigs)
	}

	// 4. Stage 2 false_positive -> marks false_positive and wakes Planner via verifier_disproved.
	nFP, err := task.Store.AddNode("finding", map[string]any{"vulnclass": "sqli", "severity": "high", "summary": "Suspected time blind on /search"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fFPID, err := m.pg.AddFinding(taskID, nFP, "sqli", "Suspected SQLi", "high", "Suspected time blind on /search", "latency spike", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fFP, err := m.pg.GetFinding(fFPID)
	if err != nil || fFP == nil {
		t.Fatal(err)
	}
	resFP := parseVerifierVerdictJSON(`{"verdict":"false_positive","reason":"交错正负对照延时均在 120ms 内，纯网络波动"}`)
	if err := s.applyFindingVerificationResult(context.Background(), taskID, fFP, resFP); err != nil {
		t.Fatalf("apply false_positive: %v", err)
	}
	reloadedFP, err := m.pg.GetFinding(fFPID)
	if err != nil || reloadedFP.Status != db.FindingFalsePositive {
		t.Fatalf("expected false_positive status, got %+v (err=%v)", reloadedFP, err)
	}
	fpTrigs := task.drainTriggers()
	foundDisproved := false
	for _, ev := range fpTrigs {
		if ev.Kind == "verifier_disproved" && strings.Contains(ev.Detail, "纯网络波动") {
			foundDisproved = true
		}
	}
	if !foundDisproved {
		t.Fatalf("expected verifier_disproved trigger for Planner, got %+v", fpTrigs)
	}

	// 5. Async EnqueueFindingVerification exercises the bounded async worker pool + Server.Close() drain cleanly.
	s.EnqueueFindingVerification(taskID, nC) // already confirmed -> fast no-op under async pool
}

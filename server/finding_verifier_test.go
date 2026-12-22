package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
}

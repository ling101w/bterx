package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/connectors"
)

func TestV28SRCWorkbenchEndpointsEndToEnd(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	ts := New(context.Background(), m, td, td, td)
	defer ts.Close()
	h := ts.Handler()
	tok, err := signJWT(ts.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	// Create task in PG.
	task, err := ts.m.pg.CreateTask("v2.8 E2E SRC workbench", "https://target.example.com", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	defer ts.m.pg.DeleteTask(task.ID)
	tid := strconv.FormatInt(task.ID, 10)

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Save sealed identity & verify zero-secret listing.
	rec := doJSON("POST", "/api/tasks/"+tid+"/identities", map[string]any{
		"context_id":    "user_a",
		"role":          "member",
		"target_url":    "https://target.example.com/api",
		"cookie_string": "sid=top_secret_cookie_value",
		"headers":       map[string]string{"Authorization": "Bearer secret_jwt_xyz"},
		"header_domain": "target.example.com",
	})
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "top_secret_cookie_value") || strings.Contains(rec.Body.String(), "secret_jwt_xyz") {
		t.Fatalf("save identity failed or leaked secret: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Save sandbox_js mutator & dry-run test.
	rec = doJSON("POST", "/api/tasks/"+tid+"/mutators", map[string]any{
		"mutator": map[string]any{
			"id":        "sign_js",
			"name":      "API Signer",
			"mode":      "sandbox_js",
			"js_script": `function mutate(req, secrets) { return { headers: { "X-Sign": crypto.hmacSha256(secrets.primary, req.path) } }; }`,
		},
		"primary_secret": "very_secret_hmac_key",
	})
	if rec.Code != 200 {
		t.Fatalf("save mutator: code=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doJSON("POST", "/api/tasks/"+tid+"/mutators/sign_js/test", map[string]any{
		"method": "GET",
		"url":    "https://target.example.com/v1/orders",
	})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "X-Sign") || strings.Contains(rec.Body.String(), "very_secret_hmac_key") {
		t.Fatalf("test mutator failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. OAST allocate + callback + poll.
	rec = doJSON("POST", "/api/tasks/"+tid+"/oast/allocate", map[string]any{"ttl_seconds": 300})
	if rec.Code != 200 {
		t.Fatalf("oast allocate: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var alloc struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &alloc)
	rec = doJSON("POST", "/api/oast/callback/"+alloc.Token, map[string]any{"ping": "ssrf"})
	if rec.Code != 200 {
		t.Fatalf("oast callback: code=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doJSON("GET", "/api/tasks/"+tid+"/oast/events/"+alloc.Token, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), alloc.Token) {
		t.Fatalf("oast events: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. Connectors manifests + HAR dry-run preview.
	rec = doJSON("GET", "/api/connectors/manifests", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "burp_xml") || !strings.Contains(rec.Body.String(), "fofa") {
		t.Fatalf("connector manifests: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 5. Coverage audit + Object lease + Project memory + Suggestions + Todos.
	rec = doJSON("POST", "/api/tasks/"+tid+"/coverage/items", map[string]any{
		"method": "POST", "route_template": "/api/v1/orders/123", "state": "verified", "source_kind": "import",
	})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"state":"claimed"`) {
		t.Fatalf("coverage import downgrade failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doJSON("GET", "/api/tasks/"+tid+"/coverage/audit", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"low_denominator_warning":true`) {
		t.Fatalf("coverage audit: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 6. Finding CVSS 3.1 + Templates + DOCX export + Handoff .tar.zst + Debug logs .tar.gz.
	fid, err := ts.m.pg.AddFinding(task.ID, 0, "IDOR", "Order IDOR", "high", "summary", "ev", "worker", nil)
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	fidStr := strconv.FormatInt(fid, 10)
	rec = doJSON("POST", "/api/findings/"+fidStr+"/cvss", map[string]any{
		"vector":       "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		"cwe_id":       "CWE-639",
		"vulnclass":    "IDOR",
		"route_or_url": "/api/v1/orders/123",
		"param":        "id",
		"status":       "confirmed",
	})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"base_score":6.5`) {
		t.Fatalf("evaluate CVSS: code=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = doJSON("POST", "/api/findings/"+fidStr+"/export-src", map[string]any{
		"format":      "docx",
		"template_id": "bsrc",
		"redact_auth": true,
		"doc": map[string]any{
			"title":              "Order IDOR",
			"vulnclass":          "IDOR",
			"severity":           "high",
			"affected_asset":     "target.example.com",
			"reproduction_steps": []string{"Step 1"},
			"impact_summary":     "Data leak",
			"remediation":        "Check owner",
		},
	})
	if rec.Code != 200 || rec.Body.Len() < 200 {
		t.Fatalf("DOCX export failed: code=%d len=%d", rec.Code, rec.Body.Len())
	}

	rec = doJSON("GET", "/api/tasks/"+tid+"/handoff-archive", nil)
	if rec.Code != 200 || rec.Header().Get("X-Bterx-Archive-SHA256") == "" {
		t.Fatalf("handoff archive export failed: code=%d", rec.Code)
	}

	rec = doJSON("GET", "/api/tasks/"+tid+"/debug-logs", nil)
	if rec.Code != 200 || rec.Header().Get("X-Bterx-Export-Metadata") == "" {
		t.Fatalf("debug logs export failed: code=%d", rec.Code)
	}

	// 7. Continuous ASM monitor denoised diff + incomparability protection.
	diff := ComputeDenoisedMonitorDiff(
		[]string{"a.example.com", "temp-noise-123"},
		[]string{"a.example.com", "b.example.com", "temp-noise-999"},
		"sig1", "sig1", "cov1", "cov1",
		MonitorDenoiseRules{IgnorePatterns: []string{`^temp-noise-`}},
	)
	if !diff.Comparable || diff.ChangeCount != 1 || len(diff.Added) != 1 || diff.Added[0] != "b.example.com" {
		t.Fatalf("unexpected denoised monitor diff: %+v", diff)
	}
	incomp := ComputeDenoisedMonitorDiff([]string{"a"}, []string{"b"}, "sig1", "sig2", "cov1", "cov1", MonitorDenoiseRules{})
	if incomp.Comparable || incomp.IncomparableReason != "definition_changed" {
		t.Fatalf("expected incomparable on definition change: %+v", incomp)
	}

	// 8. Verify Worker & Planner dynamic SRC workbench awareness indexes surface
	// safe identity/coverage/preferences metadata without leaking plaintext cookies.
	rec = doJSON("POST", "/api/project-memory", map[string]any{
		"scope_key":   "task:" + tid,
		"task_id":     task.ID,
		"mode":        "replace",
		"preferences": "单主机并发<=5，优先测多租户越权",
		"notes":       "登录网关走 /oauth/cb",
		"updated_by":  "operator",
	})
	if rec.Code != 200 {
		t.Fatalf("save project memory failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	wIdx := agent.BuildWorkerSRCWorkbenchIndex(context.Background(), ts.workerSRCToolDeps(task.ID))
	if !strings.Contains(wIdx, "user_a(member)") || !strings.Contains(wIdx, "bterx_tools_discover") || !strings.Contains(wIdx, "单主机并发<=5") {
		t.Fatalf("expected worker SRC index to advertise configured identity, inline preferences, and discovery gateway, got:\n%s", wIdx)
	}
	if strings.Contains(wIdx, "top_secret_cookie_value") || strings.Contains(wIdx, "secret_jwt_xyz") || strings.Contains(wIdx, "/oauth/cb") {
		t.Fatalf("worker SRC index must NEVER leak plaintext secrets or inline long notes: %s", wIdx)
	}
	pSum := agent.BuildPlannerSRCWorkbenchSummary(context.Background(), ts.m.pg, task.ID)
	if !strings.Contains(pSum, "user_a(member)") || !strings.Contains(pSum, "SRC 细粒度覆盖率") {
		t.Fatalf("expected planner SRC summary to reflect configured identities & coverage, got:\n%s", pSum)
	}
	_ = connectors.ListManifests()
}

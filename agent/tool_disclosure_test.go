package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zhixu/db"
	"zhixu/vault"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/gorilla/websocket"
)

func dummyTool(name, desc string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        name,
		Description: desc,
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"x": map[string]any{"type": "string"}}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision { return permission.Allowed() },
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok:" + name + ":" + string(in)), nil
		},
	})
}

func TestProgressiveToolDisclosurePartitionAndGuardrailEnforcement(t *testing.T) {
	all := []actool.CoreTool{
		dummyTool("insert_assets", "core asset insert"),
		dummyTool("report_finding", "core finding"),
		dummyTool("race_probe", "concurrent race probe"),
		dummyTool("ws_probe", "stream probe"),
		dummyTool("identity_diff", "multi-role diff"),
		dummyTool("openapi_compare", "shadow API compare"),
	}
	eager, gw := PartitionToolsForDisclosure(all)
	if len(eager) != 2 {
		t.Fatalf("expected 2 eager core tools, got %d", len(eager))
	}
	if gw == nil || !gw.HasTools() {
		t.Fatalf("expected non-empty disclosure gateway")
	}

	var preHookCalled, postHookCalled bool
	gw.OnBeforeCall = func(_ context.Context, toolName string, input json.RawMessage) (bool, string, json.RawMessage) {
		preHookCalled = true
		if toolName == "race_probe" {
			return true, "blocked by policy", nil
		}
		return false, "", nil
	}
	gw.OnAfterCall = func(_ context.Context, toolName string, _ json.RawMessage, _ string, _ bool) string {
		postHookCalled = true
		return "art-0001-deadbeef"
	}

	gwTools := gw.GatewayTools()
	discover, call := gwTools[0], gwTools[1]

	// 1. Overview mode returns compact subdomains without full schemas.
	ovRes, err := discover.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || ovRes.IsError {
		t.Fatalf("discover overview failed: %v / %s", err, ovRes.Flatten())
	}
	if !strings.Contains(ovRes.Flatten(), "traffic-exploit") || !strings.Contains(ovRes.Flatten(), "surface-ingest") {
		t.Fatalf("unexpected overview: %s", ovRes.Flatten())
	}

	// 2. Domain filter returns exact schema.
	domRes, err := discover.Call(context.Background(), json.RawMessage(`{"domain":"identity"}`), nil)
	if err != nil || domRes.IsError || !strings.Contains(domRes.Flatten(), "identity_diff") {
		t.Fatalf("discover domain failed: %v / %s", err, domRes.Flatten())
	}

	// 3. PreToolUse block enforced on bterx_tools_call.
	blkRes, err := call.Call(context.Background(), json.RawMessage(`{"tool":"race_probe","arguments":{"x":"1"}}`), nil)
	if err != nil || !blkRes.IsError || !preHookCalled || !strings.Contains(blkRes.Flatten(), "blocked by policy") {
		t.Fatalf("expected PreToolUse block, got err=%v isErr=%v text=%s", err, blkRes.IsError, blkRes.Flatten())
	}

	// 4. Allowed call runs through PostToolUse and appends host artifact_id.
	okRes, err := call.Call(context.Background(), json.RawMessage(`{"tool":"identity_diff","arguments":{"x":"ok"}}`), nil)
	if err != nil || okRes.IsError || !postHookCalled || !strings.Contains(okRes.Flatten(), "art-0001-deadbeef") {
		t.Fatalf("expected allowed call + artifact_id, got err=%v isErr=%v text=%s", err, okRes.IsError, okRes.Flatten())
	}

	// 5. Unknown/out-of-role tool rejected (INV-001).
	unkRes, err := call.Call(context.Background(), json.RawMessage(`{"tool":"bash","arguments":{}}`), nil)
	if err != nil || !unkRes.IsError {
		t.Fatalf("expected unknown tool rejection, got %+v", unkRes)
	}
}

func TestWorkerLazySRCToolsRegistrationAndExecution(t *testing.T) {
	mut := &vault.RequestMutator{
		ID:            "hmac-sign",
		Name:          "Demo HMAC Signer",
		Mode:          vault.MutatorModeDeclarative,
		Algorithm:     "hmac_sha256",
		OutputHeader:  "X-Api-Sign",
		PrimarySecret: "SUPER_TOP_SECRET_999",
	}
	tools := NewWorkerSRCTools(SRCToolDeps{
		TaskID: 1,
		ResolveMutator: func(_ context.Context, mid string) (*vault.RequestMutator, error) {
			if mid == "hmac-sign" {
				return mut, nil
			}
			return nil, fmt.Errorf("not found")
		},
	})
	eager, gw := PartitionToolsForDisclosure(tools)
	if len(eager) != 0 {
		names := make([]string, 0, len(eager))
		for _, et := range eager {
			names = append(names, et.Name())
		}
		t.Fatalf("all Worker SRC tools must be lazy (0 eager), leaked: %v", names)
	}
	gwTools := gw.GatewayTools()
	discover, call := gwTools[0], gwTools[1]

	// Verify all newly wired lazy tools appear in overview.
	ovRes, err := discover.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || ovRes.IsError {
		t.Fatalf("discover overview failed: %v / %s", err, ovRes.Flatten())
	}
	ov := ovRes.Flatten()
	for _, want := range []string{"ws_probe", "mutator_test", "openapi_ingest", "openapi_compare", "graphql_grpc_ingest", "graphql_bfla_matrix"} {
		if !strings.Contains(ov, want) {
			t.Fatalf("lazy tool %q missing from bterx_tools_discover overview:\n%s", want, ov)
		}
	}

	// 1. ws_probe SSE test (verifying Last-Event-ID + frame capture).
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "id: evt-2\nevent: notice\ndata: resume=%s\n\n", r.Header.Get("Last-Event-ID"))
	}))
	defer sseSrv.Close()
	sseArgs, _ := json.Marshal(map[string]any{
		"tool": "ws_probe",
		"arguments": map[string]any{
			"protocol":        "sse",
			"url":             sseSrv.URL,
			"last_event_id":   "evt-1",
			"max_frames":      4,
			"timeout_seconds": 3,
		},
	})
	sseRes, err := call.Call(context.Background(), sseArgs, nil)
	if err != nil || sseRes.IsError || !strings.Contains(sseRes.Flatten(), "resume=evt-1") {
		t.Fatalf("ws_probe SSE failed: err=%v isErr=%v out=%s", err, sseRes.IsError, sseRes.Flatten())
	}

	// 2. ws_probe WebSocket echo test.
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		mt, msg, err := c.ReadMessage()
		if err == nil {
			_ = c.WriteMessage(mt, append([]byte("echo:"), msg...))
		}
	}))
	defer wsSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	wsArgs, _ := json.Marshal(map[string]any{
		"tool": "ws_probe",
		"arguments": map[string]any{
			"protocol":        "ws",
			"url":             wsURL,
			"send_messages":   []string{"hello-bterx"},
			"max_frames":      4,
			"timeout_seconds": 3,
		},
	})
	wsRes, err := call.Call(context.Background(), wsArgs, nil)
	if err != nil || wsRes.IsError || !strings.Contains(wsRes.Flatten(), "echo:hello-bterx") {
		t.Fatalf("ws_probe WS failed: err=%v isErr=%v out=%s", err, wsRes.IsError, wsRes.Flatten())
	}

	// 3. mutator_test dry-run must work and redact sealed secret values.
	mutArgs, _ := json.Marshal(map[string]any{
		"tool": "mutator_test",
		"arguments": map[string]any{
			"mutator_id": "hmac-sign",
			"method":     "POST",
			"url":        "https://api.corp.test/v1/pay",
		},
	})
	mutRes, err := call.Call(context.Background(), mutArgs, nil)
	if err != nil || mutRes.IsError {
		t.Fatalf("mutator_test failed: err=%v isErr=%v out=%s", err, mutRes.IsError, mutRes.Flatten())
	}
	if strings.Contains(mutRes.Flatten(), "SUPER_TOP_SECRET_999") {
		t.Fatalf("mutator_test leaked plaintext secret:\n%s", mutRes.Flatten())
	}

	// 4. openapi_ingest & openapi_compare shadow API detection.
	spec := `{"openapi":"3.0.0","info":{"title":"Orders","version":"1.0"},"paths":{"/api/orders":{"get":{"responses":{"200":{"description":"ok"}}}}}}`
	oaArgs, _ := json.Marshal(map[string]any{
		"tool": "openapi_compare",
		"arguments": map[string]any{
			"spec_text": spec,
			"observed": []map[string]any{
				{"id": "ex-1", "method": "GET", "url": "https://api.corp.test/api/shadow-admin", "status_code": 200},
			},
		},
	})
	oaRes, err := call.Call(context.Background(), oaArgs, nil)
	if err != nil || oaRes.IsError || !strings.Contains(oaRes.Flatten(), "/api/shadow-admin") {
		t.Fatalf("openapi_compare failed: err=%v isErr=%v out=%s", err, oaRes.IsError, oaRes.Flatten())
	}

	// 5. graphql_grpc_ingest (.proto) & graphql_bfla_matrix.
	protoSrc := "service AdminService {\n  rpc DeleteUser(DelReq) returns (DelResp);\n}\n"
	gqlArgs, _ := json.Marshal(map[string]any{
		"tool": "graphql_bfla_matrix",
		"arguments": map[string]any{
			"protocol": "grpc",
			"payload":  protoSrc,
			"calls": []map[string]any{
				{"exchange_id": "e1", "identity_id": "admin", "url": "https://api.corp.test/AdminService/DeleteUser", "status_code": 200, "response_body": `{"ok":true}`},
				{"exchange_id": "e2", "identity_id": "lowpriv", "url": "https://api.corp.test/AdminService/DeleteUser", "status_code": 200, "response_body": `{"ok":true}`},
			},
		},
	})
	gqlRes, err := call.Call(context.Background(), gqlArgs, nil)
	if err != nil || gqlRes.IsError || !strings.Contains(gqlRes.Flatten(), `"bfla_candidate": true`) {
		t.Fatalf("graphql_bfla_matrix failed: err=%v isErr=%v out=%s", err, gqlRes.IsError, gqlRes.Flatten())
	}
}

func TestCVSSEvaluateToolPersistsToFindingPG(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("cvss-persist-test", "CVSS 工具自动落库与强签名碰撞测试", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	es := d.Exploration(task.ExplorationID)
	node1, err := es.AddNode(db.KindFinding, map[string]any{"summary": "org-management 越权", "severity": "low"}, 5, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	f1ID, err := d.AddFinding(task.ID, node1, "broken_access_control", "org-management 存在性 oracle", "low", "空列表存在性 oracle", "ev1", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	node2, err := es.AddNode(db.KindFinding, map[string]any{"summary": "重复 org-management", "severity": "low"}, 5, "confirmed", "work#2", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2ID, err := d.AddFinding(task.ID, node2, "broken_access_control", "org-management 重复测试", "low", "重复提交", "ev2", "work#2", nil)
	if err != nil {
		t.Fatal(err)
	}

	tool := NewCVSSEvaluateToolWithPG(d)
	reasons := map[string]string{
		"AV": "Network API reachable over HTTPS",
		"AC": "Low complexity single request",
		"PR": "Low privilege authenticated user",
		"UI": "No user interaction required",
		"S":  "Unchanged scope",
		"C":  "Low confidentiality existence oracle only",
		"I":  "No integrity impact",
		"A":  "No availability impact",
	}

	// 1. Persist by independent finding_id.
	args1, _ := json.Marshal(map[string]any{
		"finding_id":      f1ID,
		"vector":          "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
		"metric_reasons":  reasons,
		"cwe_id":          "CWE-639",
		"vuln_class":      "broken_access_control",
		"route":           "https://api.eudi-hub.gov.de/api/v1/orgs/12345/verifications",
		"param":           "org_id",
		"evidence_status": "confirmed",
	})
	res1, err := tool.Call(context.Background(), args1, nil)
	if err != nil || res1.IsError {
		t.Fatalf("cvss_evaluate persist #1 failed: err=%v out=%s", err, res1.Flatten())
	}
	if !strings.Contains(res1.Flatten(), `"persisted": true`) || !strings.Contains(res1.Flatten(), `"base_score": 4.3`) {
		t.Fatalf("unexpected cvss_evaluate result #1:\n%s", res1.Flatten())
	}
	var gotVec, gotCWE, gotSig, gotSeverity string
	var gotScore float64
	if err := d.QueryRow(`SELECT COALESCE(cvss_vector,''), COALESCE(cvss_score,0), COALESCE(cwe_id,''), COALESCE(strong_signature,''), COALESCE(severity,'') FROM findings WHERE id=$1`, f1ID).
		Scan(&gotVec, &gotScore, &gotCWE, &gotSig, &gotSeverity); err != nil {
		t.Fatalf("query persisted finding CVSS: %v", err)
	}
	if gotVec != "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N" || gotScore != 4.3 || gotCWE != "CWE-639" || gotSig == "" || gotSeverity != "medium" {
		t.Fatalf("persisted CVSS mismatch: vec=%q score=%v cwe=%q sig=%q severity=%q", gotVec, gotScore, gotCWE, gotSig, gotSeverity)
	}

	// 2. Persist #2 using finding_node_id fallback AND verify cross-finding duplicate_collisions returned.
	args2, _ := json.Marshal(map[string]any{
		"finding_id":      node2,
		"vector":          "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
		"metric_reasons":  reasons,
		"cwe_id":          "CWE-639",
		"vuln_class":      "broken_access_control",
		"route":           "https://api.eudi-hub.gov.de/api/v1/orgs/99999/verifications",
		"param":           "org_id",
		"evidence_status": "pending",
	})
	res2, err := tool.Call(context.Background(), args2, nil)
	if err != nil || res2.IsError {
		t.Fatalf("cvss_evaluate persist #2 failed: err=%v out=%s", err, res2.Flatten())
	}
	if !strings.Contains(res2.Flatten(), `"duplicate_collisions"`) || !strings.Contains(res2.Flatten(), fmt.Sprintf(`"finding_id": %d`, f2ID)) {
		t.Fatalf("expected resolved finding_id=%d and duplicate_collisions:\n%s", f2ID, res2.Flatten())
	}
}

func TestSubdomainForToolHasNoGhostNames(t *testing.T) {
	ghosts := []string{
		"mutator_save", "identity_import_session", "login_recipe_save", "login_recipe_replay",
		"connector_list", "connector_import", "connector_query",
		"coverage_seed", "object_lease_list",
		"report_lint", "report_freeze", "report_diff", "retest_record",
	}
	for _, g := range ghosts {
		if dom, _ := SubdomainForTool(g); dom != "" {
			t.Fatalf("unregistered ghost tool %q still mapped to subdomain %q", g, dom)
		}
	}
	// Spot-check real registered tools still resolve to their subdomains.
	for name, wantDom := range map[string]string{
		"http_send":           "traffic-exploit",
		"ws_probe":            "traffic-exploit",
		"identity_diff":       "identity",
		"diff_identity":       "identity",
		"openapi_compare":     "surface-ingest",
		"coverage_audit":      "coverage-objects",
		"project_memory_read": "memory-intel",
		"cvss_evaluate":       "reports-retest",
	} {
		if got, _ := SubdomainForTool(name); got != wantDom {
			t.Fatalf("SubdomainForTool(%q) = %q, want %q", name, got, wantDom)
		}
	}
	// list_asset_notes is explicitly referenced in Worker prompts and resource
	// indexes as a direct tool alongside kb_query / list_materials, so it must
	// remain eager (never hidden behind bterx_tools_call).
	if dom, _ := SubdomainForTool("list_asset_notes"); dom != "" {
		t.Fatalf("list_asset_notes must stay eager, got lazy subdomain %q", dom)
	}
	tsx := NewToolSet(nil, "work#1")
	eager, _ := PartitionToolsForDisclosure(tsx.WorkerTools())
	found := false
	for _, tl := range eager {
		if tl.Name() == "list_asset_notes" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("list_asset_notes missing from eager WorkerTools after PartitionToolsForDisclosure")
	}
}

package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"zhixu/db"
)

func TestSRCPlannerUnifiedContractAndNoTodoWrite(t *testing.T) {
	if plannerToolNames["TodoWrite"] {
		t.Fatal("TodoWrite must be removed from plannerToolNames (in-memory todos retired)")
	}
	if plannerToolNames[TriageAssetsToolName] {
		t.Fatalf("%s must be removed from plannerToolNames (semantic S/A/B/C funnel retired)", TriageAssetsToolName)
	}
	if plannerToolAllowed(TriageAssetsToolName, false) || plannerToolAllowed(TriageAssetsToolName, true) {
		t.Fatal("triage_assets must not be exposed to planner")
	}
	for _, pruned := range []string{"get_worker_output", "list_worker_traces", "list_companies", "diff_identity", "update_playbook", "get_worker_workpad", "request_goal_review", "reject_goal_review"} {
		if plannerToolNames[pruned] || plannerToolAllowed(pruned, false) || plannerToolAllowed(pruned, true) {
			t.Fatalf("pruned redundant planner tool %q must not be allowed", pruned)
		}
	}
	if !plannerToolAllowed("prove_goal", false) || !plannerToolAllowed("prove_goal", true) {
		t.Fatal("planner must directly own prove_goal after retiring experimental Reviewer")
	}
	for _, tool := range NewToolSet(nil, "planner").PlannerTools() {
		if tool.Name() == "get_worker_output" || tool.Name() == "list_companies" || tool.Name() == "update_playbook" || tool.Name() == "get_worker_workpad" || tool.Name() == "goal_met" {
			t.Fatalf("pruned redundant tool %q still in PlannerTools()", tool.Name())
		}
		if tool.Name() == EscalateWorkToolName && strings.Contains(tool.Description(), "WORKPAD") {
			t.Fatalf("escalate_work description still references retired WORKPAD: %s", tool.Description())
		}
	}
	for _, tool := range NewToolSet(nil, "worker").WorkerTools() {
		if tool.Name() == "update_workpad" || tool.Name() == "delegate_subtask" || tool.Name() == "record_intelligence" || tool.Name() == "search_all_worker_traces" {
			t.Fatalf("retired/pruned tool %q still in WorkerTools()", tool.Name())
		}
	}
	if len([]rune(plannerDefaultTmpl+plannerDispatchInstruction+plannerCommanderInstruction)) > 2200 {
		t.Fatalf("planner system prompt regressed above compact budget: %d runes", len([]rune(plannerDefaultTmpl+plannerDispatchInstruction+plannerCommanderInstruction)))
	}
	for _, forbidden := range []string{"用 Bash", "1–2 次 curl", "TodoWrite", TriageAssetsToolName, "unscored_inbox"} {
		if strings.Contains(plannerDefaultTmpl, forbidden) {
			t.Fatalf("plannerDefaultTmpl still contains retired phrase %q", forbidden)
		}
	}
	for _, want := range []string{"cross_asset_clues", "planner_memo", "PARKED:", EscalateWorkToolName, "reasoning_effort", "max"} {
		if !strings.Contains(plannerDefaultTmpl, want) {
			t.Fatalf("plannerDefaultTmpl missing guidance %q", want)
		}
	}
	profJSON, err := json.Marshal(PlannerLLMProfile{ID: 6, Name: "DeepSeek MAX", Model: "deepseek-v4.1-flash", Format: "openai", ReasoningEffort: "max"})
	if err != nil || !strings.Contains(string(profJSON), `"reasoning_effort":"max"`) {
		t.Fatalf("PlannerLLMProfile must serialize reasoning_effort for planner tiering: %s (err=%v)", string(profJSON), err)
	}
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == TriageAssetsToolName {
			t.Fatalf("%s must not be exposed in BuiltinToolSeeds", TriageAssetsToolName)
		}
	}
}

func TestNormalizeCheckInMinutes(t *testing.T) {
	if m, err := NormalizeCheckInMinutes(0); err != nil || m != 0 {
		t.Fatalf("check_in_minutes=0 failed: %d %v", m, err)
	}
	if m, err := NormalizeCheckInMinutes(20); err != nil || m != 20 {
		t.Fatalf("valid check_in_minutes=20 failed: %d %v", m, err)
	}
	if m, err := NormalizeCheckInMinutes(2); err != nil || m != MinCheckInMinutes {
		t.Fatalf("expected check_in_minutes=2 to clamp to %d, got %d %v", MinCheckInMinutes, m, err)
	}
	if m, err := NormalizeCheckInMinutes(120); err != nil || m != MaxCheckInMinutes {
		t.Fatalf("expected check_in_minutes=120 to clamp to %d, got %d %v", MaxCheckInMinutes, m, err)
	}
	if _, err := NormalizeCheckInMinutes(-3); err == nil {
		t.Fatal("expected negative check_in_minutes to fail")
	}
}

func TestBuildLayeredChainViewSemanticTriageAndCrossAssetClues(t *testing.T) {
	facts := []*db.Node{
		// Newer low-value static page (higher node ID = 50)
		{ID: 50, Kind: db.KindFact, State: db.StateFactConfirmed, Payload: json.RawMessage(`{"summary":"静态营销页 200"}`)},
		// Older high-value S-tier business API (lower node ID = 10)
		{ID: 10, Kind: db.KindFact, State: db.StateFactConfirmed, Payload: json.RawMessage(`{"summary":"发现订单越权参数 order_id 与 Bearer JWT 会话"}`)},
		// Ignored CDN noise
		{ID: 60, Kind: db.KindFact, State: db.StateFactConfirmed, Payload: json.RawMessage(`{"summary":"CDN 静态资源节点"}`)},
		// Triage internal node (must never leak into RecentFacts or cross_asset_clues)
		{ID: 61, Kind: db.KindFact, State: db.StateFactConfirmed, Payload: json.RawMessage(`{"asset_triage":true,"asset_id":101,"tier":"S","summary":"[triage:S] asset #101"}`)},
		// Cross-asset WAF note
		{ID: 70, Kind: db.KindFact, State: db.StateFactConfirmed, Payload: json.RawMessage(`{"summary":"WAF 绕过：JSON Content-Type 跳过规则","asset_note":true}`)},
	}
	anchors := map[int64][]int64{
		50: {102},
		10: {101},
		60: {103},
		61: {101},
		70: {101, 102},
	}
	assetMeta := map[int64]chainAssetMeta{
		101: {ID: 101, Label: "https://m.corp.test/api/order", StatusCode: 200, Technologies: []string{"Go"}},
		102: {ID: 102, Label: "https://www.corp.test", StatusCode: 200, Technologies: []string{"Nginx"}},
		103: {ID: 103, Label: "https://cdn.corp.test", StatusCode: 200},
		104: {ID: 104, Label: "https://gw-v2.corp.test", StatusCode: 401},
	}
	untested := []chainAssetMeta{assetMeta[104]}
	triage := map[int64]db.AssetTriage{
		101: {AssetID: 101, Tier: AssetTierS, Reason: "核心订单与多租户接口"},
		102: {AssetID: 102, Tier: AssetTierC, Reason: "公开静态官网"},
		103: {AssetID: 103, Tier: AssetTierIgnore, Reason: "纯静态 CDN 噪音"},
	}

	chain, inbox := buildLayeredChainView(nil, facts, nil, nil, anchors, nil, assetMeta, untested, triage)

	// Semantic triage funnel is retired: unscored_inbox is always empty and chain_view
	// preserves untested assets alongside active/fact branches without S/A/B/C gating.
	if len(inbox) != 0 {
		t.Fatalf("expected empty unscored_inbox after funnel retirement, got %+v", inbox)
	}
	// Legacy ignored assets remain pruned from chain_view for backward compatibility.
	for _, b := range chain {
		if b.AssetID == 103 {
			t.Fatalf("ignored asset #103 leaked into chain_view: %+v", b)
		}
	}
	found101, found104 := false, false
	for _, b := range chain {
		if b.AssetID == 101 {
			found101 = true
			for _, rf := range b.RecentFacts {
				if strings.Contains(rf, "[triage:") {
					t.Fatalf("triage internal node leaked into RecentFacts: %v", b.RecentFacts)
				}
			}
		}
		if b.AssetID == 104 && b.Stage == "untested" && b.StatusCode == 401 {
			found104 = true
		}
	}
	if !found101 || !found104 {
		t.Fatalf("expected assets #101 and untested #104 in chain_view: %+v", chain)
	}

	// Cross-asset clues must pin #10 (JWT/order_id) and #70 (WAF note), skipping #61 (triage).
	clues := extractCrossAssetClues(facts, anchors, 8)
	ids := map[int64]bool{}
	for _, c := range clues {
		ids[c["id"].(int64)] = true
	}
	if !ids[10] || !ids[70] || ids[61] || ids[60] {
		t.Fatalf("unexpected cross_asset_clues IDs: %+v (clues=%+v)", ids, clues)
	}
}

func TestTriageAssetsAndGoalProofGuardPG(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("src-triage-test", "SRC 语义评级与证明隔离测试", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	as := d.Assets()
	aHigh, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://m.corp.test/api/pay", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	aNoise, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://static.corp.test", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}

	es := d.Exploration(task.ExplorationID)
	ts := NewToolSet(es, "planner")
	ts.SetAssetStore(as, as.Companies())
	ts.SetTaskID(task.ID)

	// 1. Batch triage via triage_assets: aHigh=S, aNoise=ignore.
	res, err := ts.triageAssetsTool().Call(t.Context(), json.RawMessage(fmt.Sprintf(
		`{"updates":[{"asset_id":%d,"tier":"S","reason":"支付核心接口"},{"asset_id":%d,"tier":"ignore","reason":"纯静态官网"}]}`,
		aHigh, aNoise,
	)), nil)
	if err != nil || res.IsError {
		t.Fatalf("triage_assets failed: err=%v res=%+v", err, res)
	}

	// 2. Re-rating aHigh updates in-place without duplicating triage nodes.
	id1, err := es.UpsertAssetTriage(aHigh, AssetTierA, "降为 A", "planner")
	if err != nil {
		t.Fatal(err)
	}
	id2, err := es.UpsertAssetTriage(aHigh, AssetTierS, "升级回 S", "planner")
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Fatalf("expected in-place triage update (same node id), got %d then %d", id1, id2)
	}

	// 3. ProveGoal MUST reject an asset_triage fact as goal proof (integrity guard).
	goalID, err := es.AddGoal(map[string]any{"text": "确认高危越权"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	proofRes, err := ts.proveGoal().Call(t.Context(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d}`, goalID, id2)), nil)
	if err != nil || !proofRes.IsError {
		t.Fatalf("ProveGoal must reject asset_triage node #%d, got err=%v res=%+v", id2, err, proofRes)
	}

	// 4. add_intent persists budget_tier + check_in_minutes and ignores retired lock/lane fields cleanly.
	addRes, err := ts.addIntent().Call(t.Context(), json.RawMessage(fmt.Sprintf(
		`{"summary":"深度测试支付接口越权","asset_ids":[%d],"lane":"deep","host_lock":true,"resource_key":"Session:PayAdmin","budget_tier":"deep","check_in_minutes":20}`,
		aHigh,
	)), nil)
	if err != nil || addRes.IsError {
		t.Fatalf("add_intent failed: err=%v res=%+v", err, addRes)
	}
	var intentID int64
	if _, err := fmt.Sscanf(addRes.Flatten(), "intent created: %d", &intentID); err != nil || intentID <= 0 {
		t.Fatalf("failed to parse intent id from %q", addRes.Flatten())
	}
	node, err := es.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("GetNode(%d): %v", intentID, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["budget_tier"] != BudgetTierDeep || int(payload["check_in_minutes"].(float64)) != 20 {
		t.Fatalf("unexpected persisted SRC intent payload: %+v", payload)
	}
	for _, retired := range []string{"host_lock", "resource_key", "lane"} {
		if _, exists := payload[retired]; exists {
			t.Fatalf("retired scheduling field %q should not be persisted: %+v", retired, payload)
		}
	}

	// 5. unexploredBacklogHints ignores aNoise (tier=ignore).
	_ = as.AddAutoScope(task.ID, "service", "", "https://static.corp.test", "")
	for _, h := range ts.unexploredBacklogHints() {
		if strings.Contains(h, "static.corp.test") {
			t.Fatalf("ignored asset leaked into unexploredBacklogHints: %s", h)
		}
	}

	// 6. Empty intents:[] array returns actionable guidance instead of misleading "summary 不能为空".
	emptyRes, err := ts.addIntent().Call(t.Context(), json.RawMessage(`{"intents":[]}`), nil)
	if err != nil || !emptyRes.IsError || !strings.Contains(emptyRes.Flatten(), "intents 不能为空数组") {
		t.Fatalf("expected clear empty-intents error, got err=%v res=%+v", err, emptyRes)
	}
	emptyFactRes, err := ts.recordFact().Call(t.Context(), json.RawMessage(`{"facts":[]}`), nil)
	if err != nil || !emptyFactRes.IsError || !strings.Contains(emptyFactRes.Flatten(), "facts 不能为空数组") {
		t.Fatalf("expected clear empty-facts error, got err=%v res=%+v", err, emptyFactRes)
	}
	if isSettlementAllowedTool("list_facts", nil) {
		t.Fatal("worker settlement allowlist must not include retired worker tool list_facts")
	}
}

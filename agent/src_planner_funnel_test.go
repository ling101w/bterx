package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSRCPlannerUnifiedContractAndNoTodoWrite(t *testing.T) {
	if plannerToolNames["TodoWrite"] {
		t.Fatal("TodoWrite must be removed from plannerToolNames (in-memory todos retired)")
	}
	if !plannerToolNames[TriageAssetsToolName] {
		t.Fatalf("%s missing from plannerToolNames", TriageAssetsToolName)
	}
	if !plannerToolAllowed(TriageAssetsToolName, false) || plannerToolAllowed(TriageAssetsToolName, true) {
		t.Fatal("triage_assets must be allowed in normal rounds and blocked in final review")
	}
	for _, forbidden := range []string{"用 Bash", "1–2 次 curl", "TodoWrite"} {
		if strings.Contains(plannerDefaultTmpl, forbidden) {
			t.Fatalf("plannerDefaultTmpl still contains contradictory legacy phrase %q", forbidden)
		}
	}
	for _, want := range []string{TriageAssetsToolName, "unscored_inbox", "cross_asset_clues", "revisit_condition"} {
		if !strings.Contains(plannerDefaultTmpl, want) {
			t.Fatalf("plannerDefaultTmpl missing SRC funnel guidance %q", want)
		}
	}
	// Verify BuiltinToolSeeds exposes triage_assets.
	found := false
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == TriageAssetsToolName {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("%s missing from BuiltinToolSeeds", TriageAssetsToolName)
	}
}

func TestNormalizeIntentLaneAndCheckInMinutes(t *testing.T) {
	lane, lock, err := NormalizeIntentLane("", BudgetTierDeep, nil)
	if err != nil || lane != LaneDeep || !lock {
		t.Fatalf("deep tier default = (%q,%v,%v), want (deep,true,nil)", lane, lock, err)
	}
	lane, lock, err = NormalizeIntentLane("", BudgetTierQuick, nil)
	if err != nil || lane != LaneRecon || lock {
		t.Fatalf("quick tier default = (%q,%v,%v), want (recon,false,nil)", lane, lock, err)
	}
	f := false
	lane, lock, err = NormalizeIntentLane(LaneDeep, "", &f)
	if err != nil || lane != LaneDeep || lock {
		t.Fatalf("explicit host_lock=false override = (%q,%v,%v), want (deep,false,nil)", lane, lock, err)
	}
	if _, _, err := NormalizeIntentLane("invalid", "", nil); err == nil {
		t.Fatal("expected invalid lane to error")
	}
	if m, err := NormalizeCheckInMinutes(20); err != nil || m != 20 {
		t.Fatalf("valid check_in_minutes=20 failed: %d %v", m, err)
	}
	if _, err := NormalizeCheckInMinutes(2); err == nil {
		t.Fatal("expected check_in_minutes=2 below floor to fail")
	}
	if _, err := NormalizeCheckInMinutes(120); err == nil {
		t.Fatal("expected check_in_minutes=120 above cap to fail")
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

	// Unscored asset 104 lands in unscored_inbox; triaged assets do not.
	if len(inbox) != 1 || inbox[0].AssetID != 104 || inbox[0].StatusCode != 401 {
		t.Fatalf("unexpected unscored_inbox: %+v", inbox)
	}
	// Ignored asset 103 must be pruned from chain_view.
	for _, b := range chain {
		if b.AssetID == 103 {
			t.Fatalf("ignored asset #103 leaked into chain_view: %+v", b)
		}
	}
	// S-tier asset 101 must outrank newer C-tier asset 102 inside chain_view.
	pos101, pos102 := -1, -1
	for i, b := range chain {
		if b.AssetID == 101 {
			pos101 = i
			if b.ValueTier != AssetTierS || b.ValueReason != "核心订单与多租户接口" {
				t.Fatalf("missing semantic tier on branch #101: %+v", b)
			}
			for _, rf := range b.RecentFacts {
				if strings.Contains(rf, "[triage:") {
					t.Fatalf("triage internal node leaked into RecentFacts: %v", b.RecentFacts)
				}
			}
		}
		if b.AssetID == 102 {
			pos102 = i
		}
	}
	if pos101 < 0 || pos102 < 0 || pos101 >= pos102 {
		t.Fatalf("expected S-tier #101 (pos=%d) ranked ahead of C-tier #102 (pos=%d): %+v", pos101, pos102, chain)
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

func TestPlaybookParkedRevisitConditionValidationAndMatching(t *testing.T) {
	// Parked without revisit_condition must be rejected.
	bad := Playbook{
		Hypotheses: []PlaybookHypothesis{
			{TargetID: "admin.corp.test", Path: "role escalation", Status: HypothesisParked},
		},
	}
	if err := ValidatePlaybook(&bad); err == nil {
		t.Fatal("expected parked hypothesis without revisit_condition to fail validation")
	}

	pb := Playbook{
		Hypotheses: []PlaybookHypothesis{
			{
				TargetID:         "admin.corp.test",
				Path:             "cross-tenant export BOLA",
				Status:           HypothesisParked,
				Checkpoint:       "endpoint /api/export confirmed, returns 401 anon",
				RevisitCondition: "valid_session / second_account",
			},
			{
				TargetID:         "internal.corp.test",
				Path:             "metadata token read",
				Status:           HypothesisParked,
				RevisitCondition: "internal_ssrf",
			},
		},
	}
	if err := ValidatePlaybook(&pb); err != nil {
		t.Fatalf("valid parked playbook rejected: %v", err)
	}

	hits := MatchParkedRevisitConditions(pb, "在测试环境拿到有效登录态 Cookie 和账号B凭据")
	if len(hits) != 1 || hits[0].TargetID != "admin.corp.test" {
		t.Fatalf("expected admin.corp.test matched by valid_session/second_account, got %+v", hits)
	}
	hits2 := MatchParkedRevisitConditions(pb, "图片代理接口存在 SSRF 可访问 127.0.0.1")
	if len(hits2) != 1 || hits2[0].TargetID != "internal.corp.test" {
		t.Fatalf("expected internal.corp.test matched by internal_ssrf, got %+v", hits2)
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

	// 4. add_intent with lane=deep, check_in_minutes=20, and inline asset_value_tier persists all fields.
	addRes, err := ts.addIntent().Call(t.Context(), json.RawMessage(fmt.Sprintf(
		`{"summary":"深度测试支付接口越权","asset_ids":[%d],"lane":"deep","budget_tier":"deep","check_in_minutes":20,"asset_value_tier":"S","asset_value_reason":"支付主链路"}`,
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
	if payload["lane"] != LaneDeep || payload["host_lock"] != true || int(payload["check_in_minutes"].(float64)) != 20 {
		t.Fatalf("unexpected persisted SRC intent payload: %+v", payload)
	}

	// 5. unexploredBacklogHints ignores aNoise (tier=ignore).
	_ = as.AddAutoScope(task.ID, "service", "", "https://static.corp.test", "")
	for _, h := range ts.unexploredBacklogHints() {
		if strings.Contains(h, "static.corp.test") {
			t.Fatalf("ignored asset leaked into unexploredBacklogHints: %s", h)
		}
	}
}

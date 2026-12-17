package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type staticCompleteProvider struct {
	text string
}

func (p staticCompleteProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{{Type: llm.BlockText, Text: p.text}},
	}, "end_turn", llm.Usage{}, nil
}

func (p staticCompleteProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestV2DreamerExpandedProposalsAndCitationVerification(t *testing.T) {
	snap := DreamerSnapshot{
		TaskID: 10,
		Status: "running",
		Sources: []DreamerSource{
			{TaskID: 10, Kind: "fact", ID: 101, Origin: "work#1", Text: "a.corp.test /api/export 忽略 X-Tenant-Id 校验（SpringBoot 2.7）"},
			{TaskID: 10, Kind: "asset", ID: 201, Origin: "assets", Text: "asset#201 [service] https://b.corp.test | tech=SpringBoot,Nginx | status=200"},
			{TaskID: 10, Kind: "intent", ID: 301, Origin: "scheduler", Text: "stalled_asset#201 (2轮已结) intent#301 [exhausted]: 首轮常规目录扫描无突破"},
		},
	}

	reply := `{
  "proposals": [
    {
      "kind": "cross_subdomain_transfer",
      "text": "将 a.corp.test 上已确认的 X-Tenant-Id 鉴权缺失手法迁移复测到同技术栈子域 b.corp.test",
      "evidence": [
        {"kind": "fact", "id": 101, "quote": "忽略 X-Tenant-Id 校验"},
        {"kind": "asset", "id": 201, "quote": "https://b.corp.test | tech=SpringBoot"}
      ]
    },
    {
      "kind": "chain_gap_diagnosis",
      "text": "已证实导出接口缺租户校验，仅缺第二个低权限测试账号 B 即可形成跨租户高危 IDOR 闭环",
      "evidence": [
        {"kind": "fact", "id": 101, "quote": "a.corp.test /api/export"}
      ]
    },
    {
      "kind": "stalled_pivot_advice",
      "text": "asset#201 常规目录扫描已 2 轮无果，建议改从 JS 隐藏 GraphQL/Webhook 路由切入",
      "evidence": [
        {"kind": "intent", "id": 301, "quote": "stalled_asset#201 (2轮已结)"}
      ]
    }
  ]
}`

	review, _, err := (Dreamer{Enabled: true, Provider: staticCompleteProvider{text: reply}}).Reflect(t.Context(), snap)
	if err != nil {
		t.Fatalf("Dreamer.Reflect failed: %v", err)
	}
	if review == nil || len(review.Proposals) != 3 {
		t.Fatalf("expected 3 verified proposals, got %+v", review)
	}

	// Verify fabricated quote is still deterministically rejected.
	badReply := `{"proposals":[{"kind":"cross_subdomain_transfer","text":"bad","evidence":[{"kind":"asset","id":201,"quote":"NOT_IN_SOURCE_TEXT"}]}]}`
	if _, _, err := (Dreamer{Enabled: true, Provider: staticCompleteProvider{text: badReply}}).Reflect(t.Context(), snap); err == nil {
		t.Fatal("expected fabricated quote to fail verbatim citation validation")
	}
}

func TestV2GoalsHelperToolsWithExclusionsPG(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("goals-tools-v2", "挖掘高危漏洞", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	desc := strings.Join([]string{
		"约束：禁止测试 ban.corp.test",
		"api1.corp.test",
		"api2.corp.test",
		"ban.corp.test",
		"10.20.0.5",
	}, "\n")
	tsx := &ToolSet{as: d.Assets(), ts: d.Exploration(task.ExplorationID), taskID: task.ID, worker: "goals"}

	// 1. parse_scope_targets reads desc without mutating DB.
	parseRes, err := tsx.parseScopeTargetsTool(desc).Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil || parseRes.IsError {
		t.Fatalf("parse_scope_targets failed: err=%v res=%+v", err, parseRes)
	}
	if !strings.Contains(parseRes.Flatten(), `"count":4`) || !strings.Contains(parseRes.Flatten(), "禁止测试 ban.corp.test") {
		t.Fatalf("unexpected parse_scope_targets output: %s", parseRes.Flatten())
	}
	beforeScopes, _ := d.Assets().ListTaskScope(task.ID)
	if len(beforeScopes) != 0 {
		t.Fatalf("parse_scope_targets must not mutate DB, got %d scopes", len(beforeScopes))
	}

	// 2. batch_import_scope excludes ban.corp.test when passed exclude_hosts.
	impRes, err := tsx.batchImportScopeTool(desc).Call(t.Context(), json.RawMessage(`{"exclude_hosts":["ban.corp.test"],"reason":"排除禁止测试域"}`), nil)
	if err != nil || impRes.IsError {
		t.Fatalf("batch_import_scope failed: err=%v res=%+v", err, impRes)
	}
	if !strings.Contains(impRes.Flatten(), `"registered":3`) || !strings.Contains(impRes.Flatten(), `"skipped_excluded":1`) {
		t.Fatalf("unexpected batch_import_scope output: %s", impRes.Flatten())
	}
	afterScopes, _ := d.Assets().ListTaskScope(task.ID)
	if len(afterScopes) != 3 {
		t.Fatalf("DB scopes = %d, want 3", len(afterScopes))
	}
	for _, sc := range afterScopes {
		if sc.Domain == "ban.corp.test" {
			t.Fatal("excluded host ban.corp.test was imported into task_scope")
		}
	}
}

func TestV2PlannerExplicitToolBudgetAndIndependentReviewerContractPG(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("v2-review-budget", "独立验收与 Planner 自定预算测试", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	es := d.Exploration(task.ExplorationID)
	goalID, err := es.AddGoal(map[string]any{"text": "发现至少 1 个高危越权漏洞"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	findID, err := es.AddNode(db.KindFinding, map[string]any{"summary": "实锤高危越权导出", "severity": "high"}, 8, db.StateFactConfirmed, "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Planner add_intent with explicit tool_budget persists and resolves cleanly.
	plannerTS := NewToolSet(es, "planner")
	plannerTS.SetTaskID(task.ID)
	addRes, err := plannerTS.addIntent().Call(t.Context(), json.RawMessage(`{"summary":"深挖支付越权","tool_budget":240,"lane":"deep"}`), nil)
	if err != nil || addRes.IsError {
		t.Fatalf("add_intent with tool_budget failed: err=%v res=%+v", err, addRes)
	}
	intents, _ := es.ListByKind(db.KindIntent, 10)
	if len(intents) != 1 {
		t.Fatalf("expected 1 intent, got %d", len(intents))
	}
	calls, grace, _ := IntentToolCallBudget(intents[0])
	if calls != 240 || grace != 15 {
		t.Fatalf("IntentToolCallBudget = (%d,%d), want (240,15)", calls, grace)
	}

	// 2. When independent Reviewer is active, Planner cannot self-approve prove_goal and must call request_goal_review.
	var captured GoalReviewRequest
	plannerTS.requireIndependentReview = true
	plannerTS.requestGoalReview = func(req GoalReviewRequest) error {
		captured = req
		return nil
	}
	selfProve, _ := plannerTS.proveGoal().Call(t.Context(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"自批"}`, goalID, findID)), nil)
	if !selfProve.IsError || !strings.Contains(selfProve.Flatten(), RequestGoalReviewToolName) {
		t.Fatalf("expected planner self prove_goal blocked, got: %+v", selfProve)
	}
	reqRes, err := plannerTS.requestGoalReviewTool().Call(t.Context(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"extra_evidence_ids":[%d],"summary":"已核对高危实锤并覆盖目标范围，申请关任务"}`, goalID, findID, findID)), nil)
	if err != nil || reqRes.IsError || captured.GoalID != goalID || captured.EvidenceID != findID {
		t.Fatalf("request_goal_review failed: err=%v res=%+v captured=%+v", err, reqRes, captured)
	}

	// 3. Independent task-closing Reviewer is strictly read-only + verdict-only (zero Bash/verify_poc/dispatch/material tools, includes list_untested_assets).
	revTS := NewToolSet(es, "reviewer")
	seenTools := map[string]bool{}
	for _, tool := range revTS.ReviewerTools() {
		seenTools[tool.Name()] = true
		switch tool.Name() {
		case "Bash", "bash", VerifyPoCToolName, "add_intent", "kill_work", "steer_work", EscalateWorkToolName, "report_finding", "record_fact", GetMaterialToolName, SaveMaterialToolName:
			t.Fatalf("ReviewerTools must not include execution/dispatch/secret tool %q", tool.Name())
		}
	}
	if !seenTools["list_untested_assets"] || !seenTools["expand_digest"] || !seenTools["prove_goal"] || !seenTools[RejectGoalReviewToolName] {
		t.Fatalf("ReviewerTools missing expected read-only/verdict tools: %+v", seenTools)
	}
	// Hard PreToolUse allowlist blocks execution tools like Bash & verify_poc, permits read-only traffic_get.
	hooks := reviewerReadOnlyHooks()
	for _, blocked := range []string{"Bash", VerifyPoCToolName, "add_intent", GetMaterialToolName} {
		isBlocked, msg, _ := hooks.PreToolUse(t.Context(), blocked, []byte(`{}`))
		if !isBlocked {
			t.Fatalf("expected reviewerReadOnlyHooks to block %q, got msg=%q", blocked, msg)
		}
	}
	for _, allowed := range []string{"list_untested_assets", "traffic_get", "get_worker_trace", "prove_goal", RejectGoalReviewToolName} {
		isBlocked, msg, _ := hooks.PreToolUse(t.Context(), allowed, []byte(`{}`))
		if isBlocked {
			t.Fatalf("expected reviewerReadOnlyHooks to allow %q, got blocked=%v msg=%q", allowed, isBlocked, msg)
		}
	}
	rejRes, err := revTS.rejectGoalReviewTool().Call(t.Context(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"reason":"缺少跨账号读回流量","missing_evidence":"账号B越权响应包"}`, goalID)), nil)
	if err != nil || rejRes.IsError || !revTS.ReviewRejected || revTS.ReviewMissing != "账号B越权响应包" {
		t.Fatalf("reject_goal_review failed: err=%v res=%+v", err, rejRes)
	}
	// Goal must remain open after rejection.
	gAfterRej, _ := es.GetNode(goalID)
	if gAfterRej.State != "open" {
		t.Fatalf("goal state after rejection = %q, want open", gAfterRej.State)
	}
	// Reviewer approves via prove_goal -> marks goal met & sets GoalProven + GoalMet.
	appRes, err := revTS.proveGoal().Call(t.Context(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"独立复现证实高危越权"}`, goalID, findID)), nil)
	if err != nil || appRes.IsError || !revTS.GoalProven || !revTS.GoalMet {
		t.Fatalf("reviewer prove_goal failed: err=%v res=%+v proven=%v met=%v", err, appRes, revTS.GoalProven, revTS.GoalMet)
	}
	gAfterApp, _ := es.GetNode(goalID)
	if gAfterApp.State != "met" {
		t.Fatalf("goal state after reviewer approval = %q, want met", gAfterApp.State)
	}
}

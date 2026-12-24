package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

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

	// 2. Planner directly owns prove_goal (experimental independent Reviewer retired in v2.2).
	appRes, err := plannerTS.proveGoal().Call(t.Context(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"已核对高危实锤满足目标"}`, goalID, findID)), nil)
	if err != nil || appRes.IsError || !plannerTS.GoalProven || !plannerTS.GoalMet {
		t.Fatalf("planner prove_goal failed: err=%v res=%+v proven=%v met=%v", err, appRes, plannerTS.GoalProven, plannerTS.GoalMet)
	}
	gAfterApp, _ := es.GetNode(goalID)
	if gAfterApp.State != "met" {
		t.Fatalf("goal state after planner prove_goal = %q, want met", gAfterApp.State)
	}

	// 3. Same-origin multi-host finding soft hint reminds Worker without blocking ingestion (INV-009).
	workerTS := NewToolSet(es, "work#1")
	workerTS.SetTaskID(task.ID)
	r1, err := workerTS.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"ato","name":"bma-ato-ns1","severity":"high","summary":"ns1.corp.test /webapi.phtml 经源站 31.222.67.112 存在账号接管","evidence":"POST /webapi.phtml -> 200"}`), nil)
	if err != nil || r1.IsError {
		t.Fatalf("first report_finding failed: err=%v res=%+v", err, r1)
	}
	r2, err := workerTS.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"ato","name":"bma-ato-ns2","severity":"high","summary":"ns2.corp.test /webapi.phtml 经源站 31.222.67.112 存在账号接管","evidence":"POST /webapi.phtml -> 200"}`), nil)
	if err != nil || r2.IsError {
		t.Fatalf("second report_finding must still succeed (non-blocking): err=%v res=%+v", err, r2)
	}
	if !strings.Contains(r2.Flatten(), "possible_same_origin_hint") || !strings.Contains(r2.Flatten(), "31.222.67.112") {
		t.Fatalf("expected non-blocking same-origin hint on second finding, got: %s", r2.Flatten())
	}
}

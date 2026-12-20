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

type dreamerEscalatingProvider struct {
	reqs []llm.CompletionRequest
}

func (p *dreamerEscalatingProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.reqs = append(p.reqs, req)
	if len(p.reqs) == 1 {
		// Simulate an always-thinking gateway hitting max_tokens on the first 4096 pass.
		return llm.Message{
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{{Type: llm.BlockThinking, Thinking: "long reasoning..."}},
		}, "max_tokens", llm.Usage{InputTokens: 100, OutputTokens: 4096}, nil
	}
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{{Type: llm.BlockText, Text: `{"proposals":[]}`}},
	}, "end_turn", llm.Usage{InputTokens: 100, OutputTokens: 20}, nil
}

func (p *dreamerEscalatingProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestV2DreamerDisablesThinkingAndEscalatesOnMaxTokens(t *testing.T) {
	snap := DreamerSnapshot{
		TaskID: 10,
		Status: "running",
		Sources: []DreamerSource{
			{TaskID: 10, Kind: "fact", ID: 101, Origin: "work#1", Text: "a.corp.test /api/export 忽略 X-Tenant-Id 校验"},
		},
	}
	prov := &dreamerEscalatingProvider{}
	rev, usage, err := (Dreamer{Enabled: true, Provider: prov}).Reflect(t.Context(), snap)
	if err != nil {
		t.Fatalf("expected Dreamer to escalate 4096->8192 and succeed, got err=%v", err)
	}
	if rev == nil || len(prov.reqs) != 2 {
		t.Fatalf("expected 2 requests (4096 then 8192), got %d", len(prov.reqs))
	}
	if prov.reqs[0].Thinking != "disabled" || prov.reqs[0].MaxTokens != 4096 {
		t.Fatalf("req[0] = (thinking=%q, max_tokens=%d), want (disabled, 4096)", prov.reqs[0].Thinking, prov.reqs[0].MaxTokens)
	}
	if prov.reqs[1].Thinking != "disabled" || prov.reqs[1].MaxTokens != 8192 {
		t.Fatalf("req[1] = (thinking=%q, max_tokens=%d), want (disabled, 8192)", prov.reqs[1].Thinking, prov.reqs[1].MaxTokens)
	}
	if usage.OutputTokens != 4116 {
		t.Fatalf("accumulated output tokens = %d, want 4116", usage.OutputTokens)
	}
}

func TestV2DreamerPerProposalTolerantFiltering(t *testing.T) {
	snap := DreamerSnapshot{
		TaskID: 10,
		Status: "running",
		Sources: []DreamerSource{
			{TaskID: 10, Kind: "fact", ID: 101, Origin: "work#1", Text: "a.corp.test /api/export 忽略 X-Tenant-Id 校验（SpringBoot 2.7）"},
			{TaskID: 10, Kind: "asset", ID: 202, Origin: "assets", Text: "subdomain=b.corp.test url=https://b.corp.test"},
		},
	}
	// Mixed batch: 2 valid proposals + 3 malformed ones (bad kind, candidate_fact without activity, non-verbatim quote)
	// + 2 extra proposals beyond ceiling 6. Must keep the 2 valid proposals instead of failing the whole batch.
	mixed := `{"proposals":[
		{"kind":"cross_subdomain_transfer","text":"把 /api/export 校验缺陷迁移到 b.corp.test","evidence":[{"kind":"fact","id":101,"quote":"/api/export 忽略 X-Tenant-Id 校验"},{"kind":"asset","id":202,"quote":"b.corp.test"}]},
		{"kind":"duplicate_relation","text":"非法 kind","evidence":[{"kind":"fact","id":101,"quote":"SpringBoot 2.7"}]},
		{"kind":"candidate_fact","text":"缺少 activity 引用的 candidate_fact","evidence":[{"kind":"fact","id":101,"quote":"SpringBoot 2.7"}]},
		{"kind":"chain_gap_diagnosis","text":"伪造引用原文","evidence":[{"kind":"fact","id":101,"quote":"不存在的原文片段"}]},
		{"kind":"chain_gap_diagnosis","text":"补齐第二租户身份即可确认跨租户越权导出","evidence":[{"kind":"fact","id":101,"quote":"忽略 X-Tenant-Id 校验"}]},
		{"kind":"chain_upgrade_advice","text":"合法第 6 条位置占位校验失败项","evidence":[{"kind":"fact","id":9999,"quote":"out of window"}]},
		{"kind":"chain_upgrade_advice","text":"超过 6 条上限应被截断","evidence":[{"kind":"fact","id":101,"quote":"SpringBoot 2.7"}]}
	]}`
	rev, _, err := (Dreamer{Enabled: true, Provider: staticCompleteProvider{text: mixed}}).Reflect(t.Context(), snap)
	if err != nil {
		t.Fatalf("expected mixed batch to keep valid proposals, got err=%v", err)
	}
	if rev == nil || len(rev.Proposals) != 2 {
		t.Fatalf("expected 2 surviving valid proposals, got %+v", rev)
	}
	if rev.DroppedCount != 5 {
		t.Fatalf("expected DroppedCount=5 (1 truncation + 4 invalid), got %d (%v)", rev.DroppedCount, rev.DroppedReasons)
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

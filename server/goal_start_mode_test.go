package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestResolvePostGoalSeedIntentDecisions(t *testing.T) {
	workDir := t.TempDir()
	uploadDir := filepath.Join(workDir, "drafts", "d001", "uploads")
	if err := os.MkdirAll(uploadDir, 0o755); err != nil {
		t.Fatal(err)
	}
	targetsFile := filepath.Join(uploadDir, "targets.txt")
	if err := os.WriteFile(targetsFile, []byte("a.corp.test\nb.corp.test\nc.corp.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{dir: workDir}}
	yes := true
	no := false

	// 1. Single target + Goal chose worker_first -> worker_first (true).
	singleTask := &Task{ID: "1", Description: "测试 https://app.example.com 登录接口", Goal: "发现高危漏洞"}
	useW, reason := s.resolvePostGoalSeedIntent(singleTask, agent.GoalDecomposeResult{
		Goals:           []agent.GoalSpec{{Text: "发现高危漏洞"}},
		StartMode:       agent.StartModeWorkerFirst,
		StartModeReason: "单一登录入口目标",
	})
	if !useW || !strings.Contains(reason, "单一登录入口目标") {
		t.Fatalf("case 1 want worker_first=true, got (%v, %q)", useW, reason)
	}

	// 2. Single target + Goal chose planner_first -> honors Goal semantic decision (false).
	useW, reason = s.resolvePostGoalSeedIntent(singleTask, agent.GoalDecomposeResult{
		Goals:           []agent.GoalSpec{{Text: "全面评估多模块业务"}},
		StartMode:       agent.StartModePlannerFirst,
		StartModeReason: "需拆分为鉴权/支付/管理端多条路线",
	})
	if useW || !strings.Contains(reason, "Planner") {
		t.Fatalf("case 2 want planner_first=false, got (%v, %q)", useW, reason)
	}

	// 3. File-uploaded multi-asset list (description only has path, 0 inline hosts!) ->
	// hard guardrail forces planner_first even if Goal left start_mode=worker_first!
	fileTask := &Task{
		ID:          "2",
		Description: "评估附件里的全部资产\n\n[附件] worker 可用 Read/Bash 按路径打开：\n- " + targetsFile + "（64 B）\n",
		Goal:        "挖高危漏洞",
	}
	useW, reason = s.resolvePostGoalSeedIntent(fileTask, agent.GoalDecomposeResult{
		Goals:     []agent.GoalSpec{{Text: "挖高危漏洞"}},
		StartMode: agent.StartModeWorkerFirst,
	})
	if useW || !strings.Contains(reason, "上传文本附件") {
		t.Fatalf("case 3 want planner_first due to uploaded file hosts, got (%v, %q)", useW, reason)
	}

	// 4. Multiple independent decomposed goals -> planner_first.
	useW, reason = s.resolvePostGoalSeedIntent(singleTask, agent.GoalDecomposeResult{
		Goals: []agent.GoalSpec{
			{Text: "获取管理员权限"},
			{Text: "验证支付越权"},
		},
		StartMode: agent.StartModeWorkerFirst,
	})
	if useW || !strings.Contains(reason, "2 条独立目标") {
		t.Fatalf("case 4 want planner_first for >=2 goals, got (%v, %q)", useW, reason)
	}

	// 5. Explicit user overrides always win (true on multi-asset, false on single-asset).
	s.storeSeedFirstIntentOverride(fileTask, &yes)
	useW, reason = s.resolvePostGoalSeedIntent(fileTask, agent.GoalDecomposeResult{
		Goals:     []agent.GoalSpec{{Text: "挖高危漏洞"}},
		StartMode: agent.StartModePlannerFirst,
	})
	if !useW || !strings.Contains(reason, "用户显式强制先跑 Worker") {
		t.Fatalf("case 5a explicit true override failed: (%v, %q)", useW, reason)
	}

	s.storeSeedFirstIntentOverride(singleTask, &no)
	useW, reason = s.resolvePostGoalSeedIntent(singleTask, agent.GoalDecomposeResult{
		Goals:     []agent.GoalSpec{{Text: "发现高危漏洞"}},
		StartMode: agent.StartModeWorkerFirst,
	})
	if useW || !strings.Contains(reason, "用户显式强制先跑 Planner") {
		t.Fatalf("case 5b explicit false override failed: (%v, %q)", useW, reason)
	}
}

func TestPostGoalSeedIntentPersistenceAndPGScopeGuardrail(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	s := New(t.Context(), m, "", t.TempDir(), t.TempDir())
	t.Cleanup(func() { s.Close() })

	task, err := m.CreateTask("仅给描述无内联域名", "全面排查", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true, DeleteFindings: true}) })

	// 1. Persisted explicit override survives in-memory reset (queued/scheduled restart safety).
	no := false
	s.storeSeedFirstIntentOverride(task, &no)
	task.lifecycleMu.Lock()
	task.seedFirstIntent = nil
	task.lifecycleMu.Unlock()
	loaded := s.loadSeedFirstIntentOverride(task)
	if loaded == nil || *loaded {
		t.Fatalf("expected persisted override=false from origin node payload, got %v", loaded)
	}

	// 2. Fresh auto task with >=2 PG task_scope rows (e.g. batch_import_scope from uploaded file) -> planner_first.
	task2, err := m.CreateTask("测试上传清单", "挖高危", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	task2ID := mustTaskID(t, task2.ID)
	t.Cleanup(func() { m.DeleteTask(task2.ID, DeleteTaskOptions{DeleteAssets: true, DeleteFindings: true}) })
	if _, err := m.Assets().AddAgentScope(task2ID, "subdomain", "a.scope.test", "test", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Assets().AddAgentScope(task2ID, "subdomain", "b.scope.test", "test", "agent"); err != nil {
		t.Fatal(err)
	}
	useW, reason := s.resolvePostGoalSeedIntent(task2, agent.GoalDecomposeResult{
		Goals:     []agent.GoalSpec{{Text: "挖高危"}},
		StartMode: agent.StartModeWorkerFirst,
	})
	if useW || !strings.Contains(reason, "独立目标") {
		t.Fatalf("expected planner_first when PG task_scope has 2 hosts, got (%v, %q)", useW, reason)
	}
}

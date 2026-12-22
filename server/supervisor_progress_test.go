package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSupervisorProgressNoteLastToolAndBudget(t *testing.T) {
	eng := &Engine{}
	tm := eng.beginIntentTelemetryWithMeta("task-progress-1", 42, "work#1", 0, "deep", true, "api.corp.test", 15, 0)
	tm.setToolBudget(200)

	// Worker emits a 1-sentence progress note before calling Bash.
	tm.observe(db.Activity{Kind: "text", Summary: "已定位 /api/v2/export 鉴权缺失，下一步构造跨租户导出 PoC"})
	// System escalation banner must NOT overwrite Worker's real progress note.
	tm.observe(db.Activity{Kind: "text", Summary: "[Escalation] 强模型原地接力"})
	// Worker calls Bash.
	tm.observe(db.Activity{Kind: "tool_use", Tool: "Bash", Summary: "curl -i https://api.corp.test/api/v2/export"})

	got := eng.RunningIntentTelemetryForPlanner("task-progress-1")
	if len(got) != 1 {
		t.Fatalf("expected 1 telemetry entry, got %d", len(got))
	}
	info := got[0]
	if info.IntentID != 42 {
		t.Fatalf("IntentID = %d, want 42", info.IntentID)
	}
	if info.ToolCalls != 1 || info.ToolBudget != 200 {
		t.Fatalf("tool calls/budget = (%d/%d), want (1/200)", info.ToolCalls, info.ToolBudget)
	}
	if info.LastTool != "Bash" {
		t.Fatalf("LastTool = %q, want Bash", info.LastTool)
	}
	if info.LastProgressNote != "已定位 /api/v2/export 鉴权缺失，下一步构造跨租户导出 PoC" {
		t.Fatalf("unexpected LastProgressNote: %q", info.LastProgressNote)
	}
}

func TestReconcileZombieIntentsStartupPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	defer s.Close()

	task, err := m.CreateTask("zombie-reconcile-test", "重启孤儿 running 意图对账测试", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	defer func() {
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()

	// Orphan 1: stuck in 'running' with NO persisted facts/findings -> should reopen to 'open'.
	idOpen, err := task.Store.AddNode("intent", map[string]any{"summary": "未产出孤儿意图"}, 5, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Orphan 2: stuck in 'running' AFTER persisting a confirmed fact -> should settle to 'done'.
	idDone, err := task.Store.AddNode("intent", map[string]any{"summary": "已产出孤儿意图"}, 5, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	factID, err := task.Store.AddNode("fact", map[string]any{"summary": "已确认事实", "confidence": "observed"}, 5, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(idDone, db.RelYields, factID); err != nil {
		t.Fatal(err)
	}

	reopened, closed := s.engine.ReconcileZombieIntents(task, 0)
	if reopened != 1 || closed != 1 {
		t.Fatalf("ReconcileZombieIntents(0) = (reopened=%d, closed=%d), want (1, 1)", reopened, closed)
	}
	nOpen, _ := task.Store.GetNode(idOpen)
	nDone, _ := task.Store.GetNode(idDone)
	if nOpen == nil || nOpen.State != "open" {
		t.Fatalf("unfinished orphan state = %v, want open", nOpen)
	}
	if nDone == nil || nDone.State != "done" {
		t.Fatalf("completed orphan state = %v, want done", nDone)
	}
}

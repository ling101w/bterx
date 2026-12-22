package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestPlannerCompactOverviewPreservesWorkerSlots(t *testing.T) {
	raw := map[string]any{
		"frontier_open": 0,
		"worker_slots": map[string]any{
			"total": 3,
			"busy":  1,
			"idle":  2,
		},
	}
	compact := plannerCompactOverview(raw)
	slots, ok := compact["worker_slots"].(map[string]any)
	if !ok {
		t.Fatalf("worker_slots missing from compacted overview: %+v", compact)
	}
	if slots["total"] != 3 || slots["busy"] != 1 || slots["idle"] != 2 {
		t.Fatalf("unexpected worker_slots: %+v", slots)
	}
}

func TestCommanderAndWorkerEfficiencyGuidance(t *testing.T) {
	plannerPrompt := plannerDefaultTmpl + plannerCommanderInstruction
	if !strings.Contains(plannerPrompt, "worker_slots.idle") {
		t.Fatal("planner prompt missing idle worker slot guidance")
	}
	if !strings.Contains(plannerPrompt, "直接静默结束") && !strings.Contains(plannerPrompt, "已预取态势") {
		t.Fatal("planner prompt missing reduced trace-polling / quiet-idle guidance")
	}
	if !strings.Contains(plannerPrompt, ExtendTaskDeadlineToolName) {
		t.Fatal("planner prompt missing extend_task_deadline guidance")
	}
	if !strings.Contains(workerDefaultTmpl, "批量化脚本验证") {
		t.Fatal("workerDefaultTmpl missing batched script execution guidance")
	}
}

func TestExtendTaskDeadlineToolPolicyAndExecution(t *testing.T) {
	if !plannerToolNames[ExtendTaskDeadlineToolName] {
		t.Fatalf("%s missing from plannerToolNames", ExtendTaskDeadlineToolName)
	}
	foundSeed := false
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == ExtendTaskDeadlineToolName {
			foundSeed = true
			break
		}
	}
	if !foundSeed {
		t.Fatalf("%s missing from BuiltinToolSeeds", ExtendTaskDeadlineToolName)
	}

	ts := &ToolSet{ts: &db.ExplorationStore{}}
	var gotAdd int
	var gotReason string
	newDL := time.Now().Add(15 * time.Minute).Unix()
	ts.SetExtendDeadline(func(addSeconds int, reason string) (DeadlineExtensionResult, error) {
		gotAdd = addSeconds
		gotReason = reason
		return DeadlineExtensionResult{
			AddedSeconds:              addSeconds,
			NewDeadlineUnix:           newDL,
			RemainingSeconds:          900,
			RemainingAllowanceSeconds: 1200,
		}, nil
	})
	tool := ts.extendTaskDeadlineTool()

	// Final round must reject deadline extension.
	finalCtx := WithTaskClock(context.Background(), TaskClock{DeadlineUnix: time.Now().Unix(), Final: true})
	res, err := tool.Call(finalCtx, json.RawMessage(`{"add_seconds":300,"reason":"dumping final flag"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("expected error in Final mode, got res=%+v err=%v", res, err)
	}

	// Empty reason must reject.
	res, err = tool.Call(context.Background(), json.RawMessage(`{"add_seconds":300,"reason":"   "}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("expected error on empty reason, got res=%+v err=%v", res, err)
	}

	// Valid call succeeds with default 300s when add_seconds omitted.
	res, err = tool.Call(context.Background(), json.RawMessage(`{"reason":"dumping secret_flag rows"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("expected valid extend_task_deadline call to succeed, got res=%+v err=%v", res, err)
	}
	if gotAdd != 300 || gotReason != "dumping secret_flag rows" {
		t.Fatalf("unexpected callback args: add=%d reason=%q", gotAdd, gotReason)
	}
}

func TestPreDeadlineTriggerAndInheritedPoisonGuard(t *testing.T) {
	trig := renderTriggers(&db.ExplorationStore{}, []TriggerEvent{
		{Kind: "pre_deadline", Detail: "距离任务截止仅剩约 175 秒"},
	})
	if !strings.Contains(trig, "终局前续时检查") || !strings.Contains(trig, ExtendTaskDeadlineToolName) {
		t.Fatalf("pre_deadline trigger missing expected guidance: %s", trig)
	}

	plannerPrompt := plannerDefaultTmpl + plannerCommanderInstruction
	if !strings.Contains(plannerPrompt, "inherited=true") || !strings.Contains(plannerPrompt, "inconclusive") {
		t.Fatal("planner prompt missing cross-pass inherited negative-conclusion guard")
	}

	withoutRelated := renderGraphOverview(map[string]any{"frontier_open": 0})
	if strings.Contains(withoutRelated, "跨轮继承防毒提示") {
		t.Fatalf("did not expect inherited warning without related_tasks: %s", withoutRelated)
	}
	withRelated := renderGraphOverview(map[string]any{
		"frontier_open": 0,
		"related_tasks": []map[string]any{{"source_task_id": int64(7), "inherited": true}},
	})
	if !strings.Contains(withRelated, "跨轮继承防毒提示") || !strings.Contains(withRelated, "inconclusive") {
		t.Fatalf("expected inherited anti-poison note when related_tasks present: %s", withRelated)
	}

	escTrig := renderTriggers(&db.ExplorationStore{}, []TriggerEvent{
		{Kind: "progress_checkin", IntentID: 88, Summary: "primary audit", Detail: "第 1 次复查闹钟：默认快模型 已运行 15 分钟"},
	})
	if !strings.Contains(escTrig, "无进展复查闹钟") || !strings.Contains(escTrig, "escalate_work") || !strings.Contains(escTrig, "NO_CHANGE") {
		t.Fatalf("progress_checkin trigger missing expected guidance: %s", escTrig)
	}
	if !strings.Contains(plannerPrompt, "端到端长命攻坚") || !strings.Contains(plannerPrompt, "progress_checkin") {
		t.Fatal("planner prompt missing end-to-end mission & progress_checkin guidance")
	}
}

func TestObserverFirstAndAntiFalseNegativeDiscipline(t *testing.T) {
	plannerPrompt := plannerDefaultTmpl + plannerCommanderInstruction
	for _, want := range []string{"NO_CHANGE", "首棒保护期", "平衡克制", "escalate_work", "≤900 字", "此路不通"} {
		if !strings.Contains(plannerPrompt, want) {
			t.Fatalf("planner prompt missing %q", want)
		}
	}
	for _, want := range []string{"Bootstrap", "已试 X、观察到 Y、未达成 Z", "此路不通"} {
		if !strings.Contains(workerDefaultTmpl, want) {
			t.Fatalf("workerDefaultTmpl missing %q", want)
		}
	}
	spec := workerArtifactSpec("/tmp/run")
	for _, want := range []string{"中间产物输出规约", "隔离红线", ".tool-results/", "delegate_subtask"} {
		if !strings.Contains(spec, want) {
			t.Fatalf("workerArtifactSpec missing %q", want)
		}
	}
	fanout := renderTriggers(&db.ExplorationStore{}, []TriggerEvent{
		{Kind: "fact_fanout", IntentID: 12, Detail: "当前仍有 1 个空闲 Worker 槽位"},
	})
	if !strings.Contains(fanout, "NO_CHANGE") || !strings.Contains(fanout, "物理/机理完全独立") {
		t.Fatalf("fact_fanout trigger missing multi-asset-only guard: %s", fanout)
	}
}

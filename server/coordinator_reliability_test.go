package server

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func newTestDocumentTask(id, goal string) *Task {
	return &Task{
		ID:                   id,
		Name:                 "普通文档校对任务-" + id,
		Description:          "校验内部文档目录、章节编号与交叉引用一致性",
		Goal:                 goal,
		PlanHeartbeatSeconds: 60,
		notify:               make(chan struct{}, 1),
	}
}

func newLightweightTestEngine(t *testing.T, task *Task) (*Engine, *Manager) {
	t.Helper()
	m := &Manager{
		tasks: map[string]*Task{task.ID: task},
	}
	e := NewEngine(m)
	e.debounce = 15 * time.Millisecond
	return e, m
}

// TestDocumentTaskDuplicateProbeEventDoesNotDoubleDispatch verifies on a plain
// documentation task that repeated delivery of the same zero-cost probe alert
// (both in-burst before drain and re-delivered after the first round finishes,
// even with permuted alert order) wakes the coordinator once and never dispatches
// duplicate work.
func TestDocumentTaskDuplicateProbeEventDoesNotDoubleDispatch(t *testing.T) {
	task := newTestDocumentTask("doc-dedup-1", "校对季度研发文档目录与章节链接完整性")
	e, _ := newLightweightTestEngine(t, task)

	var (
		mu             sync.Mutex
		planRounds     int
		dispatchedKeys = map[string]int{}
		seenTriggerCnt []int
		roundCh        = make(chan int, 8)
	)
	e.planRunner = func(_ context.Context, _ *Task, _ *agent.Planner, triggers []agent.TriggerEvent, _ func(db.Activity)) (bool, string, error) {
		mu.Lock()
		planRounds++
		round := planRounds
		seenTriggerCnt = append(seenTriggerCnt, len(triggers))
		for _, ev := range triggers {
			key := ev.Kind + ":" + ev.Detail
			dispatchedKeys[key]++
		}
		mu.Unlock()
		roundCh <- round
		return false, "", nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.plannerLoop(ctx, task)

	// Deliver the exact same anomaly 3 times in a burst (including reversed alert order).
	task.NotifyProbeAlert(101, []string{"repeated_tool_loop", "consecutive_errors"}, "检查 README 链接持续超时")
	task.NotifyProbeAlert(101, []string{"consecutive_errors", "repeated_tool_loop"}, "检查 README 链接持续超时")
	task.NotifyProbeAlert(101, []string{"repeated_tool_loop", "consecutive_errors"}, "检查 README 链接持续超时")

	select {
	case r := <-roundCh:
		if r != 1 {
			t.Fatalf("expected first round=1, got %d", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first coordinator round")
	}

	// Re-deliver the same anomaly 2 more times AFTER round 1 already drained triggers.
	task.NotifyProbeAlert(101, []string{"repeated_tool_loop", "consecutive_errors"}, "重复投递同一探针告警")
	task.NotifyProbeAlert(101, []string{"consecutive_errors", "repeated_tool_loop"}, "再次重复投递同一探针告警")

	select {
	case r := <-roundCh:
		t.Fatalf("duplicate probe_alert within dedup window unexpectedly woke coordinator for round %d", r)
	case <-time.After(120 * time.Millisecond):
		// Good: duplicate deliveries absorbed idempotently.
	}

	mu.Lock()
	if planRounds != 1 {
		t.Fatalf("expected exactly 1 coordinator round for 5 identical alerts, got %d", planRounds)
	}
	if len(seenTriggerCnt) != 1 || seenTriggerCnt[0] != 1 {
		t.Fatalf("expected 1 deduplicated trigger in round 1, got %v", seenTriggerCnt)
	}
	if len(dispatchedKeys) != 1 {
		t.Fatalf("expected 1 unique dispatch, got %v", dispatchedKeys)
	}
	for k, c := range dispatchedKeys {
		if c != 1 {
			t.Fatalf("dispatch %q executed %d times, want 1", k, c)
		}
	}
	mu.Unlock()

	// A distinct intent's anomaly MUST still wake the coordinator cleanly.
	task.NotifyProbeAlert(102, []string{"consecutive_errors"}, "另一章节目录解析失败")
	select {
	case r := <-roundCh:
		if r != 2 {
			t.Fatalf("expected distinct alert to trigger round 2, got %d", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for distinct intent probe alert")
	}
}

// TestDocumentTaskLateResultsAfterInterruptionDoNotMutateTerminalState verifies
// that once a plain document task is interrupted/finalized into a terminal state
// ("timeout" or "done"), late in-flight results, late worker notifications, and
// late failure callbacks cannot overwrite the terminal state or re-open planning.
func TestDocumentTaskLateResultsAfterInterruptionDoNotMutateTerminalState(t *testing.T) {
	// Case A: Task interrupted and finalized as "timeout" while a coordinator round is in-flight.
	taskTimeout := newTestDocumentTask("doc-late-timeout", "归档并校验产品手册 v3.2 章节编号")
	e, _ := newLightweightTestEngine(t, taskTimeout)

	started := make(chan struct{})
	release := make(chan struct{})
	var planCalls atomic.Int32
	e.planRunner = func(_ context.Context, _ *Task, _ *agent.Planner, _ []agent.TriggerEvent, _ func(db.Activity)) (bool, string, error) {
		if planCalls.Add(1) == 1 {
			close(started)
			<-release
			// Return a late "goal met" result AFTER the task has already timed out.
			return true, "迟到完成判定", nil
		}
		return false, "", nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.plannerLoop(ctx, taskTimeout)

	taskTimeout.NotifyDone(201)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight coordinator round to start")
	}

	// Simulate task interruption transitioning to terminal "timeout".
	taskTimeout.updateLifecycle(func(s *taskLifecycleState) {
		s.Status = "timeout"
	})
	close(release)
	time.Sleep(80 * time.Millisecond)

	// Late worker/probe events arriving after terminal state must be dropped.
	taskTimeout.NotifyDone(202)
	taskTimeout.NotifyFinding(202, "迟到的断链报告")
	taskTimeout.NotifyProbeAlert(202, []string{"consecutive_errors"}, "迟到的探针告警")
	time.Sleep(80 * time.Millisecond)

	if st := taskTimeout.lifecycleSnapshot().Status; st != "timeout" {
		t.Fatalf("terminal status 'timeout' was mutated by late result to %q", st)
	}
	if pending := taskTimeout.drainTriggers(); len(pending) != 0 {
		t.Fatalf("late runtime triggers after terminal state should be dropped, got %+v", pending)
	}
	if got := planCalls.Load(); got != 1 {
		t.Fatalf("expected no additional planning rounds after terminal state, got %d", got)
	}

	// Case B: Completed "done" task must ignore late coordinator failure pause attempts.
	taskDone := newTestDocumentTask("doc-late-done", "核对发布说明文档")
	taskDone.updateLifecycle(func(s *taskLifecycleState) {
		s.Status = "done"
	})
	e2, _ := newLightweightTestEngine(t, taskDone)
	e2.pauseTaskForCoordinatorFailure(taskDone, 4, errors.New("late model error"))
	e2.completePlannerTask(taskDone.ID, "late completion")

	snap := taskDone.lifecycleSnapshot()
	if snap.Status != "done" || snap.Paused || snap.PauseReason != "" {
		t.Fatalf("terminal 'done' task mutated by late failure/completion: %+v", snap)
	}
}

// TestDocumentTaskCoordinatorConsecutiveFailuresExplicitlyPause verifies that
// when the coordinator fails consecutively past its retry budget on a plain
// document task, the engine explicitly pauses the task with a clear diagnostic
// pause_reason and stops spinning instead of silently stalling.
func TestDocumentTaskCoordinatorConsecutiveFailuresExplicitlyPause(t *testing.T) {
	task := newTestDocumentTask("doc-fail-pause", "整理年度 API 变更说明文档")
	e, _ := newLightweightTestEngine(t, task)
	// Fast deterministic backoffs: 1 initial attempt + 2 retries = 3 consecutive failures -> explicit pause.
	e.plannerRetryBackoffs = []time.Duration{20 * time.Millisecond, 20 * time.Millisecond}

	var attempts atomic.Int32
	pausedCh := make(chan string, 1)
	e.onCoordinatorPaused = func(taskID string, consecutiveErrs int, reason string) {
		if taskID == task.ID && consecutiveErrs == 3 {
			pausedCh <- reason
		}
	}
	e.planRunner = func(_ context.Context, _ *Task, _ *agent.Planner, _ []agent.TriggerEvent, _ func(db.Activity)) (bool, string, error) {
		attempts.Add(1)
		return false, "", errors.New("upstream model 503 unavailable")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.plannerLoop(ctx, task)

	// Trigger initial round for the plain document task.
	task.Notify()

	var pauseMsg string
	select {
	case pauseMsg = <-pausedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("expected coordinator to explicitly pause after consecutive failures (attempts=%d, paused=%v)",
			attempts.Load(), e.IsPaused(task.ID))
	}

	if attempts.Load() != 3 {
		t.Fatalf("expected exactly 3 consecutive attempts before explicit pause, got %d", attempts.Load())
	}
	if !e.IsPaused(task.ID) {
		t.Fatal("expected engine.IsPaused(task.ID) == true")
	}
	snap := task.lifecycleSnapshot()
	if !snap.Paused || snap.PauseReason != "paused_by_coordinator_failure" {
		t.Fatalf("expected explicit pause_reason='paused_by_coordinator_failure', got paused=%v reason=%q",
			snap.Paused, snap.PauseReason)
	}
	if isTerminalStatus(snap.Status) {
		t.Fatalf("coordinator failure pause should keep task resumable (non-terminal), got status=%q", snap.Status)
	}
	if pauseMsg == "" {
		t.Fatal("expected non-empty pause diagnostic message")
	}

	// Further nudges while explicitly paused must NOT keep silently failing/looping.
	task.Notify()
	task.NotifyProbeAlert(301, []string{"consecutive_errors"}, "暂停后的告警")
	time.Sleep(100 * time.Millisecond)
	if attempts.Load() != 3 {
		t.Fatalf("paused coordinator kept executing after explicit pause: attempts=%d", attempts.Load())
	}
}

func TestResolveSeedFirstIntentDefaultsTrue(t *testing.T) {
	if !resolveSeedFirstIntent(nil) {
		t.Fatal("omitted seed_first_intent must default to true")
	}
	yes, no := true, false
	if !resolveSeedFirstIntent(&yes) {
		t.Fatal("explicit true must return true")
	}
	if resolveSeedFirstIntent(&no) {
		t.Fatal("explicit false must return false")
	}
}

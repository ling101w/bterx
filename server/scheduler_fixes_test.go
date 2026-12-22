package server

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestPlannerHeartbeatIntervalFloorAndDefault(t *testing.T) {
	cases := []struct {
		sec  int
		want time.Duration
	}{
		{0, time.Duration(db.DefaultPlanHeartbeatSeconds) * time.Second},
		{-30, time.Duration(db.DefaultPlanHeartbeatSeconds) * time.Second},
		{15, time.Duration(db.MinPlanHeartbeatSeconds) * time.Second},
		{60, 60 * time.Second},
		{120, 120 * time.Second},
		{900, 900 * time.Second},
	}
	for _, tc := range cases {
		got := plannerHeartbeatInterval(&Task{PlanHeartbeatSeconds: tc.sec})
		if got != tc.want {
			t.Fatalf("plannerHeartbeatInterval(%d) = %v, want %v", tc.sec, got, tc.want)
		}
	}
}

func TestWorkerSlotCountAndNotifyFactFanout(t *testing.T) {
	e := NewEngine(nil)
	if got := e.WorkerSlotCount("42"); got != 0 {
		t.Fatalf("unregistered WorkerSlotCount = %d, want 0", got)
	}
	e.slotPlans.Store("42", map[string]int64{
		"work#1": 0,
		"work#2": 0,
		"work#3": 0,
	})
	if got := e.WorkerSlotCount("42"); got != 3 {
		t.Fatalf("WorkerSlotCount = %d, want 3", got)
	}

	task := &Task{ID: "42", notify: make(chan struct{}, 1)}
	task.NotifyFactFanout(0, 2)
	task.NotifyFactFanout(10, 0)
	if evs := task.drainTriggers(); len(evs) != 0 {
		t.Fatalf("invalid fanout args should be no-op, got %+v", evs)
	}

	task.NotifyFactFanout(101, 2)
	select {
	case <-task.notify:
	default:
		t.Fatal("expected NotifyFactFanout to signal task.notify")
	}
	evs := task.drainTriggers()
	if len(evs) != 1 || evs[0].Kind != "fact_fanout" || evs[0].IntentID != 101 || !strings.Contains(evs[0].Detail, "2") {
		t.Fatalf("unexpected fanout trigger: %+v", evs)
	}
	if strings.Contains(evs[0].Detail, "队列为空") {
		t.Fatal("spare capacity does not imply an empty queue")
	}
}

func TestPausedTaskDoesNotSettleOnTimeout(t *testing.T) {
	e := NewEngine(nil)
	task := &Task{ID: "77", TimeoutSeconds: 60}
	e.Pause(task.ID, agent.AbortWorkPausedByUser)
	e.deadline.Store(task.ID, time.Now().Add(-time.Minute).Unix())

	if settled := e.settleTask(context.Background(), task); settled {
		t.Fatal("settleTask returned true for paused task; expected deferral")
	}
	if e.isSettling(task.ID) {
		t.Fatal("paused task must not enter settling state")
	}
	if met := e.runFinalPlannerRound(context.Background(), task); met {
		t.Fatal("runFinalPlannerRound must not run on paused task")
	}
}

func TestReporterAutoTriggerDisabledEnv(t *testing.T) {
	t.Setenv("ARTEX_DISABLE_REPORTER", "")
	if reporterAutoTriggerDisabled() {
		t.Fatal("expected unset ARTEX_DISABLE_REPORTER to be false")
	}
	for _, val := range []string{"0", "false", "no", "off"} {
		t.Setenv("ARTEX_DISABLE_REPORTER", val)
		if reporterAutoTriggerDisabled() {
			t.Fatalf("expected ARTEX_DISABLE_REPORTER=%q to be false", val)
		}
	}
	for _, val := range []string{"1", "true", "TRUE", "yes", "on"} {
		t.Setenv("ARTEX_DISABLE_REPORTER", val)
		if !reporterAutoTriggerDisabled() {
			t.Fatalf("expected ARTEX_DISABLE_REPORTER=%q to be true", val)
		}
	}

	// Verify startTriggeredRun suppresses automatic reporter triggers (conversationID==0)
	// even before dereferencing pg/chatAgent.
	t.Setenv("ARTEX_DISABLE_REPORTER", "1")
	s := &Server{triggerQ: map[string][]triggeredRun{}}
	s.startTriggeredRun("reporter", "工具触发 · report_finding", "body", 1, true, "desc", "goal", 0)
	if len(s.triggerQ["reporter"]) != 0 {
		t.Fatalf("expected reporter triggerQ to stay empty when ARTEX_DISABLE_REPORTER=1, got %d", len(s.triggerQ["reporter"]))
	}
}

func TestEngineExtendTaskDeadlineGuardsAndClamp(t *testing.T) {
	e := NewEngine(nil)
	var seenStep int
	baseDL := time.Now().Add(5 * time.Minute).Unix()
	e.deadline.Store("88", baseDL)
	e.deadlineExtender = func(taskID string, addSeconds int) (int64, int, int, error) {
		seenStep = addSeconds
		return baseDL + int64(addSeconds), addSeconds, 1800 - addSeconds, nil
	}

	// Empty reason rejected.
	if _, err := e.ExtendTaskDeadline("88", 300, "  "); err == nil {
		t.Fatal("expected empty reason to fail")
	}
	// Clamps <60 -> 60 and updates in-memory e.deadline.
	res, err := e.ExtendTaskDeadline("88", 15, "dumping table rows")
	if err != nil {
		t.Fatalf("expected small step to clamp to 60s and succeed, got %v", err)
	}
	if seenStep != db.MinDeadlineExtensionSeconds || res.AddedSeconds != db.MinDeadlineExtensionSeconds {
		t.Fatalf("expected clamped step %d, got seen=%d res=%+v", db.MinDeadlineExtensionSeconds, seenStep, res)
	}
	if v, ok := e.deadline.Load("88"); !ok || v.(int64) != baseDL+int64(db.MinDeadlineExtensionSeconds) {
		t.Fatalf("expected in-memory deadline updated to %d, got %v", baseDL+int64(db.MinDeadlineExtensionSeconds), v)
	}
	// Clamps >600 -> 600 (2nd allowed extension call).
	res, err = e.ExtendTaskDeadline("88", 3600, "final exploit chain")
	if err != nil {
		t.Fatalf("expected large step to clamp to 600s and succeed, got %v", err)
	}
	if seenStep != db.MaxDeadlineExtensionStepSeconds || res.AddedSeconds != db.MaxDeadlineExtensionStepSeconds {
		t.Fatalf("expected clamped step %d, got seen=%d res=%+v", db.MaxDeadlineExtensionStepSeconds, seenStep, res)
	}
	// 3rd extension call rejected by maxDeadlineExtensionsPerTask=2.
	if _, err := e.ExtendTaskDeadline("88", 300, "third extension should be blocked"); err == nil {
		t.Fatal("expected 3rd deadline extension call to be rejected")
	}
	// Paused task rejected (test on fresh task 89).
	e.deadline.Store("89", baseDL)
	e.Pause("89", agent.AbortWorkPausedByUser)
	if _, err := e.ExtendTaskDeadline("89", 300, "paused"); err == nil {
		t.Fatal("expected paused task to reject deadline extension")
	}
	e.paused.Delete("89")
	// Settling task rejected.
	e.markSettling("89")
	if _, err := e.ExtendTaskDeadline("89", 300, "settling"); err == nil {
		t.Fatal("expected settling task to reject deadline extension")
	}
}

func TestTaskDTOIncludesDeadlineAtAndTimeout(t *testing.T) {
	dl := time.Now().Add(20 * time.Minute).Unix()
	task := &Task{
		ID:             "99",
		TimeoutSeconds: 1500,
		DeadlineAt:     dl,
	}
	dto := taskDTO(task, "running")
	if dto.TimeoutSeconds != 1500 || dto.DeadlineAt != dl {
		t.Fatalf("expected TimeoutSeconds=1500 DeadlineAt=%d, got %+v", dl, dto)
	}
}

func TestPreDeadlineWakeLeadAndOncePerDeadline(t *testing.T) {
	if got := preDeadlineWakeLeadFor(60); got != 0 {
		t.Fatalf("short task (<120s) lead = %v, want 0", got)
	}
	if got := preDeadlineWakeLeadFor(240); got != 60*time.Second {
		t.Fatalf("240s task lead = %v, want 60s", got)
	}
	if got := preDeadlineWakeLeadFor(1800); got != preDeadlineMaxLead {
		t.Fatalf("1800s task lead = %v, want %v", got, preDeadlineMaxLead)
	}

	e := NewEngine(nil)
	task := &Task{ID: "105", TimeoutSeconds: 1800, notify: make(chan struct{}, 2)}
	dl1 := time.Now().Add(2 * time.Minute).Unix()

	// No active inflight work -> no pre-deadline wake.
	if e.maybeNotifyPreDeadline(task, dl1, 2*time.Minute) {
		t.Fatal("expected no pre-deadline wake when inflight == 0")
	}

	// Register active work; outside lead window -> no wake.
	if !e.beginTaskOperation(task.ID) {
		t.Fatal("beginTaskOperation failed")
	}
	defer e.decInflight(task.ID)
	if e.maybeNotifyPreDeadline(task, dl1, 5*time.Minute) {
		t.Fatal("expected no pre-deadline wake outside 3m lead window")
	}

	// The planner alone counts as in-flight. Neither it nor another task's
	// worker is evidence of active work on this task.
	e.beginIntentTelemetry("other", 81, "worker", 0)
	defer e.endIntentTelemetry(81)
	if e.maybeNotifyPreDeadline(task, dl1, 2*time.Minute) {
		t.Fatal("planner-only activity incorrectly counted as a worker")
	}
	e.beginIntentTelemetry(task.ID, 82, "worker", 0)
	defer e.endIntentTelemetry(82)

	// Inside lead window -> fires once for dl1.
	if !e.maybeNotifyPreDeadline(task, dl1, 2*time.Minute) {
		t.Fatal("expected pre-deadline wake inside 3m lead window")
	}
	if e.maybeNotifyPreDeadline(task, dl1, 90*time.Second) {
		t.Fatal("expected duplicate pre-deadline wake for same deadline to be suppressed")
	}
	evs := task.drainTriggers()
	if len(evs) != 1 || evs[0].Kind != "pre_deadline" {
		t.Fatalf("unexpected triggers: %+v", evs)
	}

	// After deadline extension to dl2 -> fires fresh pre-deadline wake once for dl2.
	dl2 := dl1 + 600
	if !e.maybeNotifyPreDeadline(task, dl2, 2*time.Minute) {
		t.Fatal("expected fresh pre-deadline wake for extended deadline dl2")
	}
	if evs2 := task.drainTriggers(); len(evs2) != 1 || evs2[0].Kind != "pre_deadline" {
		t.Fatalf("unexpected triggers after extension: %+v", evs2)
	}
}

func TestEscalationLadderStageAndWatchdogWake(t *testing.T) {
	if got := escalationStageFor(5*time.Minute, 0, 0, 0); got != "" {
		t.Fatalf("5m stage = %q, want empty", got)
	}
	if got := escalationStageFor(10*time.Minute, 0, 0, 0); got != EscalationStage1Nudge {
		t.Fatalf("10m zero-fact stage = %q, want %q", got, EscalationStage1Nudge)
	}
	if got := escalationStageFor(10*time.Minute, 1, 0, 0); got != "" {
		t.Fatalf("10m with facts stage = %q, want empty", got)
	}
	if got := escalationStageFor(15*time.Minute, 2, 0, 0); got != EscalationStage2Orthogonal {
		t.Fatalf("15m zero-finding stage = %q, want %q", got, EscalationStage2Orthogonal)
	}
	if got := escalationStageFor(20*time.Minute, 2, 0, 0); got != EscalationStage3Flagship {
		t.Fatalf("20m unpinned stage = %q, want %q", got, EscalationStage3Flagship)
	}
	if got := escalationStageFor(25*time.Minute, 2, 0, 2); got != EscalationStage2Orthogonal {
		t.Fatalf("25m already-pinned stage = %q, want %q", got, EscalationStage2Orthogonal)
	}
	if got := escalationStageFor(25*time.Minute, 2, 1, 0); got != "" {
		t.Fatalf("with finding stage = %q, want empty", got)
	}

	// Verify watchdogTick rings the zero-policy progress_checkin alarm once per checkInInterval
	// and suppresses duplicate alarms within the same interval.
	e := NewEngine(nil)
	task := &Task{ID: "120", notify: make(chan struct{}, 4)}
	now := time.Now()
	tm := &intentTelemetry{
		taskID:          task.ID,
		intentID:        501,
		worker:          "work#1",
		startedAt:       now.Add(-16 * time.Minute),
		lastActAt:       now.Add(-10 * time.Second),
		lastProgressAt:  now.Add(-16 * time.Minute),
		checkInInterval: 15 * time.Minute,
	}
	e.telemetry.Store(int64(501), tm)
	e.watchdogTick(task, now)
	evs := task.drainTriggers()
	if len(evs) != 1 || evs[0].Kind != "progress_checkin" || !strings.Contains(evs[0].Detail, "第 1 次复查闹钟") {
		t.Fatalf("expected 1st progress_checkin trigger at 16m, got %+v", evs)
	}
	// Repeat tick at +1m -> suppressed within interval.
	e.watchdogTick(task, now.Add(time.Minute))
	if evs := task.drainTriggers(); len(evs) != 0 {
		t.Fatalf("expected duplicate progress_checkin trigger suppressed, got %+v", evs)
	}
	// Advance +15m with worker still calling tools (not silent-idle) but still no new progress -> fires 2nd check-in alarm.
	now2 := now.Add(15 * time.Minute)
	tm.mu.Lock()
	tm.lastActAt = now2.Add(-5 * time.Second)
	tm.mu.Unlock()
	e.watchdogTick(task, now2)
	evs2 := task.drainTriggers()
	if len(evs2) != 1 || evs2[0].Kind != "progress_checkin" || !strings.Contains(evs2[0].Detail, "第 2 次复查闹钟") {
		t.Fatalf("expected 2nd progress_checkin trigger at +15m, got %+v", evs2)
	}
}

func TestDeadlineExtensionsResetOnRevivalRollbackAndConcurrency(t *testing.T) {
	e := NewEngine(nil)
	var failNext atomic.Bool
	var calls atomic.Int32
	e.deadlineExtender = func(taskID string, addSeconds int) (int64, int, int, error) {
		time.Sleep(5 * time.Millisecond)
		if failNext.Load() {
			return 0, 0, 0, errors.New("db transient error")
		}
		calls.Add(1)
		return time.Now().Add(time.Duration(addSeconds) * time.Second).Unix(), addSeconds, 300, nil
	}

	// Failed extender must roll back the reserved slot so it does not consume quota.
	failNext.Store(true)
	if _, err := e.ExtendTaskDeadline("88", 300, "transient failure"); err == nil {
		t.Fatal("expected error when extender fails")
	}
	failNext.Store(false)

	// 6 concurrent callers racing on task "88" must allow at most maxDeadlineExtensionsPerTask (2).
	var okCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.ExtendTaskDeadline("88", 300, "concurrent extend"); err == nil {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != maxDeadlineExtensionsPerTask {
		t.Fatalf("concurrent successes = %d, want %d", okCount.Load(), maxDeadlineExtensionsPerTask)
	}
	if calls.Load() != maxDeadlineExtensionsPerTask {
		t.Fatalf("extender calls = %d, want %d", calls.Load(), maxDeadlineExtensionsPerTask)
	}

	// Reviving the timed-out task must clear its extension count for the fresh run.
	e.resetTimeoutRevival("88")
	if _, err := e.ExtendTaskDeadline("88", 300, "after revival"); err != nil {
		t.Fatalf("expected extension allowed after resetTimeoutRevival, got: %v", err)
	}

	// Cleanup helper removes the entry from deadlineExtCount.
	e.clearDeadlineExtensions("88")
	e.deadlineExtMu.Lock()
	_, exists := e.deadlineExtCount["88"]
	e.deadlineExtMu.Unlock()
	if exists {
		t.Fatal("expected clearDeadlineExtensions to delete task entry")
	}
}

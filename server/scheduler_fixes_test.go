package server

import (
	"context"
	"strings"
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

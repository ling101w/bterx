package server

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"zhixu/db"
)

func TestCHG042ProbeRecentStepsRingBufferAndErrorTag(t *testing.T) {
	e := &Engine{}
	tm := e.beginIntentTelemetry("task-1", 101, "w1", 0)
	defer e.endIntentTelemetry(101)

	for i := 1; i <= 7; i++ {
		summary := fmt.Sprintf("step %d\nwith newline and %s", i, strings.Repeat("x", 90))
		tm.observe(db.Activity{Kind: "tool_use", Tool: "bash", Summary: summary})
		if i == 6 {
			tm.observe(db.Activity{Kind: "tool_result", Tool: "bash", IsError: true, Summary: "exit status 1"})
		} else {
			tm.observe(db.Activity{Kind: "tool_result", Tool: "bash", IsError: false, Summary: "ok"})
		}
	}

	snap := tm.snapshot(time.Now())
	if len(snap.RecentSteps) != probeRecentStepsCap {
		t.Fatalf("expected %d recent_steps, got %d: %#v", probeRecentStepsCap, len(snap.RecentSteps), snap.RecentSteps)
	}
	if !strings.Contains(snap.RecentSteps[0], "step 3") || !strings.Contains(snap.RecentSteps[4], "step 7") {
		t.Fatalf("expected ring buffer to retain steps 3..7, got %#v", snap.RecentSteps)
	}
	if !strings.HasSuffix(snap.RecentSteps[3], " [ERR]") {
		t.Fatalf("expected failing step 6 to carry [ERR] suffix, got %q", snap.RecentSteps[3])
	}
	for i, s := range snap.RecentSteps {
		if strings.ContainsAny(s, "\r\n") {
			t.Fatalf("recent_steps[%d] must be single-line: %q", i, s)
		}
		if len([]rune(s)) > probeRecentStepMaxRunes {
			t.Fatalf("recent_steps[%d] exceeded %d runes (%d): %q", i, probeRecentStepMaxRunes, len([]rune(s)), s)
		}
	}

	// Verify Planner projection clones the slice so external mutation is race-safe.
	infos := e.RunningIntentTelemetryForPlanner("task-1")
	if len(infos) != 1 || len(infos[0].RecentSteps) != probeRecentStepsCap {
		t.Fatalf("unexpected planner telemetry projection: %+v", infos)
	}
	infos[0].RecentSteps[0] = "mutated"
	snap2 := tm.snapshot(time.Now())
	if snap2.RecentSteps[0] == "mutated" {
		t.Fatal("mutating projected RecentSteps leaked back into internal intentTelemetry")
	}
}

func TestCHG042ChallengerWindowFallbackAndIndependentCooldown(t *testing.T) {
	// 1. Primary barren_streak trigger.
	if ok, reason := shouldTriggerChallenger(
		db.BarrenStreakReport{BarrenStreak: 3, TotalConcluded: 3},
		challengerTaskState{},
	); !ok || reason != "barren_streak" {
		t.Fatalf("expected barren_streak trigger, got ok=%v reason=%q", ok, reason)
	}

	// 2. Below findingsless window threshold (11 < 12) -> no trigger.
	if ok, _ := shouldTriggerChallenger(
		db.BarrenStreakReport{BarrenStreak: 0, FindingslessTrailing: 11, TotalConcluded: 11},
		challengerTaskState{},
	); ok {
		t.Fatal("did not expect trigger below findingsless_window threshold")
	}

	// 3. Reaches findingsless_window threshold (12) -> triggers fallback even when barren_streak=0.
	if ok, reason := shouldTriggerChallenger(
		db.BarrenStreakReport{BarrenStreak: 0, FindingslessTrailing: 12, TotalConcluded: 12},
		challengerTaskState{},
	); !ok || reason != "findingsless_window" {
		t.Fatalf("expected findingsless_window trigger, got ok=%v reason=%q", ok, reason)
	}

	// 4. Independent cooldown (<10 new concluded intents since last window run) blocks spinning.
	prevWin := challengerTaskState{lastConcluded: 12, lastWindowConcluded: 12}
	if ok, _ := shouldTriggerChallenger(
		db.BarrenStreakReport{BarrenStreak: 0, FindingslessTrailing: 21, TotalConcluded: 21},
		prevWin,
	); ok {
		t.Fatal("expected findingsless_window cooldown to prevent re-trigger at delta=9")
	}
	if ok, reason := shouldTriggerChallenger(
		db.BarrenStreakReport{BarrenStreak: 0, FindingslessTrailing: 22, TotalConcluded: 22},
		prevWin,
	); !ok || reason != "findingsless_window" {
		t.Fatalf("expected findingsless_window trigger after delta=10, got ok=%v reason=%q", ok, reason)
	}

	// 5. After a recent barren_streak run at total=15, window fallback also waits >=10 new concluded intents.
	prevBarren := challengerTaskState{lastConcluded: 15, lastWindowConcluded: 0}
	if ok, _ := shouldTriggerChallenger(
		db.BarrenStreakReport{BarrenStreak: 0, FindingslessTrailing: 24, TotalConcluded: 24},
		prevBarren,
	); ok {
		t.Fatal("expected window fallback to respect >=10 concluded gap after barren_streak run")
	}
	if ok, reason := shouldTriggerChallenger(
		db.BarrenStreakReport{BarrenStreak: 0, FindingslessTrailing: 25, TotalConcluded: 25},
		prevBarren,
	); !ok || reason != "findingsless_window" {
		t.Fatalf("expected window fallback to fire at delta=10 after barren_streak run, got ok=%v reason=%q", ok, reason)
	}
}

func TestCHG042ChallengerSkipsOnlyClosedExplicitGoals(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTask("chg042-goals-guard", "verify goal guard", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	defer d.DeleteTask(task.ID)
	es := d.Exploration(task.ExplorationID)

	// Goalless exploration -> must NOT skip Challenger.
	if hasOnlyClosedExplicitGoals(es) {
		t.Fatal("goalless task must not be skipped by explicit-goal guard")
	}

	// Explicit open goal -> must NOT skip Challenger.
	g1, err := es.AddNode(db.KindGoal, map[string]any{"text": "find high vuln"}, 0, "open", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	if hasOnlyClosedExplicitGoals(es) {
		t.Fatal("task with open explicit goal must not be skipped")
	}

	// All explicit goals closed (met) -> skip Challenger.
	if err := es.SetNodeState(g1, "met"); err != nil {
		t.Fatal(err)
	}
	if !hasOnlyClosedExplicitGoals(es) {
		t.Fatal("task whose explicit goals are all closed must skip Challenger")
	}
}

package db

import (
	"errors"
	"testing"
	"time"
)

func TestTaskTerminalRespectsPauseAndQueue(t *testing.T) {
	d, task, _ := proofFixture(t)
	for _, hold := range []string{"paused", "queued"} {
		if _, err := d.Exec("UPDATE tasks SET paused=($2='paused'),queued=($2='queued') WHERE id=$1", task.ID, hold); err != nil {
			t.Fatal(err)
		}
		for _, status := range []string{"done", "timeout"} {
			if won, err := d.SetTerminalStatusGuarded(task.ID, status); won || !errors.Is(err, ErrTaskHeld) {
				t.Fatalf("%s -> %s: %v %v", hold, status, won, err)
			}
		}
	}
}

// Force the terminal writer to wait on the task row. A proof withdrawn
// during that wait must not be accepted from the UPDATE's old snapshot.
func TestTaskTerminalRetractWhileWaiting(t *testing.T) {
	d, task, s := proofFixture(t)
	g := proofNode(t, s, KindGoal, "open", false)
	f := proofNode(t, s, KindFact, "confirmed", false)
	if ok, err := s.ProveGoal(t.Context(), g, f); !ok || err != nil {
		t.Fatalf("prove: %v %v", ok, err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("SELECT id FROM tasks WHERE id=$1 FOR UPDATE", task.ID); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	type result struct {
		won bool
		err error
	}
	done := make(chan result, 1)
	go func() {
		defer close(done)
		w, err := d.SetTerminalStatusGuarded(task.ID, "done")
		done <- result{w, err}
	}()
	defer func() { tx.Rollback(); <-done }()
	deadline := time.Now().Add(4 * time.Second)
	for {
		var blocked bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("terminal writer did not wait for task lock")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := s.RetractFact(f, StateFactRetracted, "withdrawn", "test", 0); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.won || !errors.Is(r.err, ErrUnprovenGoals) {
		t.Fatalf("stale proof accepted: %+v", r)
	}
}

func TestTaskTerminalProgressBeyondDisplayLimit(t *testing.T) {
	d, _, s := proofFixture(t)
	if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,state)
 SELECT $1,'goal','open' FROM generate_series(1,10001)`, s.ID()); err != nil {
		t.Fatal(err)
	}
	p, err := s.TaskProgress(t.Context())
	if err != nil || p.Goals.Total != 10001 || p.OpenGoals != 10001 || p.canFinish() {
		t.Fatalf("single-task projection: %+v %v", p, err)
	}
	metrics, err := d.TaskListMetricsAll()
	if err != nil || metrics[s.ID()].TaskProgress != p {
		t.Fatalf("list projection: %+v %v", metrics[s.ID()], err)
	}
}

func TestTaskTerminalAbandonedIsNotProof(t *testing.T) {
	d, task, s := proofFixture(t)
	g := proofNode(t, s, KindGoal, "open", false)
	f := proofNode(t, s, KindFact, "confirmed", false)
	proofNode(t, s, KindGoal, "abandoned", false)
	if all, err := s.ProveGoal(t.Context(), g, f); all || err != nil {
		t.Fatalf("all=%v err=%v", all, err)
	}
	if won, err := d.SetTerminalStatusGuarded(task.ID, "done"); !won || err != nil {
		t.Fatalf("closure: %v %v", won, err)
	}
}

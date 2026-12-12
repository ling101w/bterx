package db

import (
	"errors"
	"strings"
	"testing"
)

func proofFixture(t *testing.T) (*DB, *Task, *ExplorationStore) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("proof test", "review a document", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Error(err)
		}
	})
	return d, task, d.Exploration(task.ExplorationID)
}

func proofNode(t *testing.T, s *ExplorationStore, kind, state string, note bool) int64 {
	t.Helper()
	id, err := s.AddNode(kind, map[string]any{"asset_note": note}, 0, state, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestGoalProofRejectsIneligibleEvidence(t *testing.T) {
	d, task, s := proofFixture(t)
	if ok, err := s.AllGoalsProven(t.Context()); err != nil || ok {
		t.Fatalf("empty goals: ok=%v err=%v", ok, err)
	}
	goal := proofNode(t, s, KindGoal, "open", false)
	for _, tc := range []struct {
		kind, state string
		note        bool
	}{
		{KindFact, "origin", false}, {KindFact, "unverified", false},
		{KindFact, "disputed", false}, {KindFact, "dismissed", false},
		{KindFact, "retracted", false}, {KindFact, "confirmed", true},
		{KindFinding, "dismissed", false}, {"hint", "active", false},
	} {
		ev := proofNode(t, s, tc.kind, tc.state, tc.note)
		if ok, err := s.ProveGoal(t.Context(), goal, ev); ok || err == nil {
			t.Errorf("accepted %+v", tc)
		}
	}
	related, err := d.CreateTaskWithOptions("related", "read only", TaskCreateOptions{SourceTaskIDs: []int64{task.ID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(related.ID) })
	dst := d.Exploration(related.ExplorationID)
	relatedGoal := proofNode(t, dst, KindGoal, "open", false)
	ev := proofNode(t, s, KindFact, "confirmed", false)
	if n, err := dst.GetNodeWithSources(ev); err != nil || n == nil {
		t.Fatalf("related fact should still be readable: %v", err)
	}
	if ok, err := dst.ProveGoal(t.Context(), relatedGoal, ev); ok || err == nil {
		t.Fatal("accepted inherited evidence")
	}
	if ok, err := s.ProveGoal(t.Context(), relatedGoal, ev); ok || err == nil {
		t.Fatal("accepted another task's goal")
	}
	if n, err := s.GetNode(goal); err != nil || n == nil || n.State != "open" {
		t.Fatalf("invalid proof changed goal: %+v %v", n, err)
	}
	abandoned := proofNode(t, s, KindGoal, "abandoned", false)
	if ok, err := s.ProveGoal(t.Context(), abandoned, ev); ok || err == nil {
		t.Fatal("accepted abandoned goal")
	}
}

// Shadow only the current connection's tables. No failure triggers or
// constraints are installed on the real schema.
func TestGoalProofRollsBackEachWriteFailure(t *testing.T) {
	d, _, s := proofFixture(t)
	d.SetMaxOpenConns(1)
	goal := proofNode(t, s, KindGoal, "open", false)
	ev := proofNode(t, s, KindFact, "confirmed", false)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TEMP TABLE exploration_nodes AS SELECT * FROM exploration_nodes WHERE exploration_id=$1`, s.ID())
	exec(`CREATE TEMP TABLE exploration_edges (LIKE exploration_edges INCLUDING INDEXES INCLUDING DEFAULTS)`)
	t.Cleanup(func() { _, _ = d.Exec("DROP TABLE pg_temp.exploration_edges, pg_temp.exploration_nodes") })
	exec(`ALTER TABLE pg_temp.exploration_edges ADD CONSTRAINT fail_edge CHECK (rel <> 'proves')`)
	for _, step := range []string{"edge", "state"} {
		if step == "state" {
			exec(`ALTER TABLE pg_temp.exploration_edges DROP CONSTRAINT fail_edge`)
			exec(`ALTER TABLE pg_temp.exploration_nodes ADD CONSTRAINT fail_state CHECK (state <> 'met')`)
		}
		if ok, err := s.ProveGoal(t.Context(), goal, ev); ok || err == nil {
			t.Fatalf("%s failure reported as success", step)
		} else if !strings.Contains(err.Error(), "fail_"+step) {
			t.Fatalf("wrong failure for %s: %v", step, err)
		}
		var clean bool
		if err := d.QueryRow(`SELECT state='open' AND NOT EXISTS (SELECT 1 FROM exploration_edges) FROM exploration_nodes WHERE id=$1`, goal).Scan(&clean); err != nil || !clean {
			t.Fatalf("%s failure left a partial write: %v", step, err)
		}
	}
	exec(`ALTER TABLE pg_temp.exploration_nodes DROP CONSTRAINT fail_state`)
	if ok, err := s.ProveGoal(t.Context(), goal, ev); !ok || err != nil {
		t.Fatalf("expected success after removing constraints: %v", err)
	}
}

func TestGoalProofConcurrentIdempotentAndRetracted(t *testing.T) {
	d, task, s := proofFixture(t)
	fact := proofNode(t, s, KindFact, "confirmed", false)
	finding := proofNode(t, s, KindFinding, "confirmed", false)
	g1 := proofNode(t, s, KindGoal, "open", false)
	g2 := proofNode(t, s, KindGoal, "open", false)
	type result struct {
		all bool
		err error
	}
	results := make(chan result, 2)
	for _, pair := range [][2]int64{{g1, fact}, {g2, finding}} {
		go func() {
			all, err := s.ProveGoal(t.Context(), pair[0], pair[1])
			results <- result{all, err}
		}()
	}
	a, b := <-results, <-results
	if a.err != nil || b.err != nil || a.all == b.all {
		t.Fatalf("expected exactly one last proof: %+v %+v", a, b)
	}
	var version int64
	if err := d.QueryRow(`SELECT content_version FROM exploration_nodes WHERE id=$1`, g1).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ProveGoal(t.Context(), g1, fact); err != nil || !ok {
		t.Fatalf("repeat proof: %v %v", ok, err)
	}
	var stable bool
	if err := d.QueryRow(`SELECT content_version=$2 AND (SELECT count(*) FROM exploration_edges WHERE dst_id=$1 AND rel='proves')=1 FROM exploration_nodes WHERE id=$1`, g1, version).Scan(&stable); err != nil || !stable {
		t.Fatalf("proof was not idempotent: %v", err)
	}
	if _, err := s.RetractFact(fact, StateFactRetracted, "withdrawn", "test", 0); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.AllGoalsProven(t.Context()); ok || err != nil {
		t.Fatalf("withdrawn evidence accepted: %v %v", ok, err)
	}
	metrics, err := d.TaskListMetricsAll()
	if err != nil || metrics[s.ID()].Goals != (GoalCounts{Total: 2, Met: 1}) {
		t.Fatalf("stale list progress: %+v %v", metrics[s.ID()].Goals, err)
	}
	counts, err := d.GoalCountsAll()
	if err != nil || counts[s.ID()] != metrics[s.ID()].Goals {
		t.Fatalf("inconsistent progress: %+v %v", counts[s.ID()], err)
	}
	events, err := d.MetGoals()
	if err != nil {
		t.Fatal(err)
	}
	var current []int64
	for _, event := range events {
		if event.TaskID == task.ID {
			current = append(current, event.NodeID)
		}
	}
	if len(current) != 1 || current[0] != g2 {
		t.Fatalf("expected only the remaining proven goal, got %v", current)
	}
	if won, err := d.SetTerminalStatusGuarded(task.ID, "done"); won || !errors.Is(err, ErrUnprovenGoals) {
		t.Fatalf("stale proof committed: %v %v", won, err)
	}
	if won, err := d.SetTerminalStatusGuarded(task.ID, "timeout"); !won || err != nil {
		t.Fatalf("timeout rejected: %v %v", won, err)
	}
}

func TestGoalProofChecksBeyondOneThousand(t *testing.T) {
	d, _, s := proofFixture(t)
	ev := proofNode(t, s, KindFact, "confirmed", false)
	g := proofNode(t, s, KindGoal, "open", false)
	_, err := d.Exec(`WITH goals AS (
		INSERT INTO exploration_nodes(exploration_id,kind,state)
		SELECT $1,'goal','met' FROM generate_series(1,1000) RETURNING id,exploration_id
	) INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
	SELECT exploration_id,$2,'proves',id FROM goals`, s.ID(), ev)
	if err != nil {
		t.Fatal(err)
	}
	unproven := proofNode(t, s, KindGoal, "met", false)
	if ok, err := s.ProveGoal(t.Context(), g, ev); ok || err != nil {
		t.Fatalf("accepted a goal with missing proof: %v %v", ok, err)
	}
	if ok, err := s.ProveGoal(t.Context(), unproven, ev); !ok || err != nil {
		t.Fatalf("all goals should now have proofs: %v %v", ok, err)
	}
}

func TestGoalProofTerminalRace(t *testing.T) {
	d, task, s := proofFixture(t)
	goal := proofNode(t, s, KindGoal, "open", false)
	ev := proofNode(t, s, KindFact, "confirmed", false)
	if ok, err := s.ProveGoal(t.Context(), goal, ev); err != nil || !ok {
		t.Fatalf("prove: %v %v", ok, err)
	}
	out := make(chan string, 2)
	start := make(chan struct{})
	for _, status := range []string{"done", "timeout"} {
		go func() {
			<-start
			won, err := d.SetTerminalStatusGuarded(task.ID, status)
			if err != nil {
				t.Error(err)
			}
			if !won {
				out <- ""
				return
			}
			out <- status
		}()
	}
	close(start)
	winner := (<-out) + (<-out)
	row, err := d.GetTask(task.ID)
	if err != nil || row == nil || !IsTerminal(winner) || row.Status != winner {
		t.Fatalf("winner=%q stored=%+v err=%v", winner, row, err)
	}
}

func TestGoalProofManualCompletionRequiresDrainedQueue(t *testing.T) {
	d, task, s := proofFixture(t)
	id := proofNode(t, s, KindIntent, "open", false)
	if won, err := d.SetTerminalStatusGuarded(task.ID, "done"); won || !errors.Is(err, ErrUnprovenGoals) {
		t.Fatalf("accepted active manual task: %v %v", won, err)
	}
	if err := s.SetNodeState(id, "done"); err != nil {
		t.Fatal(err)
	}
	if won, err := d.SetTerminalStatusGuarded(task.ID, "done"); !won || err != nil {
		t.Fatalf("rejected drained manual task: %v %v", won, err)
	}
	if ok, err := s.AllGoalsProven(t.Context()); ok || err != nil {
		t.Fatalf("manual completion must not count as proof: %v %v", ok, err)
	}
}

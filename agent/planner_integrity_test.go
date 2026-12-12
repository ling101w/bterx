package agent

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestPlannerIntegrityRoleAndFinalReview(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	for _, final := range []bool{false, true} {
		p := newPlannerRoundPolicy(func() (bool, error) { return true, nil }, nil, final)
		h := p.hooks()
		// Include legacy bindings and a hypothetical SDK injection.
		tools := append(ts.PlannerTools(), p.decisionTool(), ts.addTaskScope(), ts.addCompanyScope(), ts.addFinding())
		tools = append(tools, actool.Build(actool.Spec{Name: "unknown_write", Schema: map[string]any{"type": "object"}}))
		seen := map[string]bool{}
		for _, tool := range newPlannerReadCache(nil).wrap(tools, final) {
			seen[tool.Name()] = true
		}
		for name, want := range map[string]bool{
			"list_goals": true, "prove_goal": true, "planner_decision": true,
			"add_intent": !final, "steer_work": !final, "kill_work": !final,
			ExtendTaskDeadlineToolName: !final, "record_asset_note": !final,
			"update_playbook": !final, "retract_fact": !final,
			"add_task_scope": false, "add_company_scope": false, "report_finding": false,
			"unknown_write": false,
		} {
			blocked, _, _ := h.PreToolUse(t.Context(), name, []byte("{}"))
			if seen[name] != want || blocked == want {
				t.Errorf("final=%v %s visible=%v blocked=%v want allowed=%v", final, name, seen[name], blocked, want)
			}
		}
	}
}

func TestPlannerIntegrityFinalRejectsDirectAndBatchWrites(t *testing.T) {
	ctx := WithTaskClock(t.Context(), TaskClock{Final: true})
	ts := NewToolSet(&db.ExplorationStore{}, "planner")
	for _, input := range []string{`{"summary":"extra"}`, `{"intents":[{"summary":"extra"}]}`} {
		r, err := ts.addIntent().Call(ctx, json.RawMessage(input), nil)
		if err != nil || !r.IsError {
			t.Fatalf("final write allowed: %+v %v", r, err)
		}
	}
	if id, err := ts.addOneIntentContext(ctx, intentItem{Summary: "extra"}); id != 0 || err == nil {
		t.Fatalf("lower level final write allowed: %d %v", id, err)
	}
}

func TestPlannerIntegrityGoalMetCannotBypassEvidence(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("proof", "document check", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	ts := NewToolSet(s, "planner")
	goal, err := s.AddGoal(map[string]any{"text": "document confirmed"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	ev, err := s.AddNode(db.KindFact, map[string]any{"summary": "document confirmed"}, 0, db.StateFactConfirmed, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		r, err := ts.goalMet().Call(t.Context(), json.RawMessage(`{"reason":"reviewed"}`), nil)
		if err != nil || r.IsError == want || ts.GoalMet != want {
			t.Fatalf("goal_met got=%v want=%v result=%+v err=%v", ts.GoalMet, want, r, err)
		}
	}
	check(false)
	in := json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d}`, goal, ev))
	r, err := ts.proveGoal().Call(t.Context(), in, nil)
	if err != nil || r.IsError || !ts.GoalMet {
		t.Fatalf("proof: %+v %v", r, err)
	}
	check(true)
	if _, err := s.RetractFact(ev, db.StateFactDisputed, "requires review", "test", 0); err != nil {
		t.Fatal(err)
	}
	check(false)
	r, err = ts.proveGoal().Call(t.Context(), in, nil)
	if err != nil || !r.IsError || ts.GoalMet {
		t.Fatalf("invalid proof: %+v %v", r, err)
	}
}

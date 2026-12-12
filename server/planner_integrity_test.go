package server

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestPlannerIntegrityToolBindingFailureDeniesTools(t *testing.T) {
	conn, err := sql.Open("pgx", "")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	resolve := newToolResolver(&db.DB{DB: conn}, nil)
	tools := agent.NewToolSet(nil, "planner").PlannerTools()
	if got := resolve(t.Context(), "planner", tools); len(got) != 0 {
		t.Fatalf("unverified bindings exposed %d tools", len(got))
	}
}

func TestPlannerIntegrityCancelOnlyAfterWinning(t *testing.T) {
	m := proxyTestManager(t)
	e := NewEngine(m)
	for _, prior := range []string{"unproven", "timeout", "failed", "none"} {
		t.Run(prior, func(t *testing.T) {
			task, err := m.CreateTask("proof", "document check", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer m.pg.DeleteTask(mustTaskID(t, task.ID))
			ctx := e.execContextFor(t.Context(), task.ID)
			g, err := task.Store.AddGoal(map[string]any{"text": "document confirmed"}, "test")
			if err != nil {
				t.Fatal(err)
			}
			if prior != "unproven" {
				ev, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "checked"}, 0, "confirmed", "test", nil)
				if err != nil {
					t.Fatal(err)
				}
				if ok, err := task.Store.ProveGoal(t.Context(), g, ev); !ok || err != nil {
					t.Fatalf("proof: %v %v", ok, err)
				}
			}
			if prior == "timeout" || prior == "failed" {
				if won, err := m.SetTaskStatusGuarded(task.ID, prior); !won || err != nil {
					t.Fatalf("prior terminal: %v %v", won, err)
				}
			}
			before := task.lifecycleSnapshot().Status
			e.completePlannerTask(task.ID, "reviewed")
			after := task.lifecycleSnapshot().Status
			if prior == "none" {
				if after != "done" || !errors.Is(context.Cause(ctx), agent.AbortGoalMet) {
					t.Fatalf("winner: status=%s cause=%v", after, context.Cause(ctx))
				}
			} else if before != after || ctx.Err() != nil {
				t.Fatalf("lost write changed status or cancelled: %s -> %s cause=%v", before, after, context.Cause(ctx))
			}
		})
	}
}

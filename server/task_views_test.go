package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestTaskViewsProofLifecycle(t *testing.T) {
	m := proxyTestManager(t)
	s := &Server{m: m, engine: NewEngine(m)}
	j, err := m.CreateTask("document", "review", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteTask(mustTaskID(t, j.ID))
	g, err := j.Store.AddGoal(map[string]any{"text": "read"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	f, err := j.Store.AddNode(db.KindFact, map[string]any{"summary": "read"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := j.Store.ProveGoal(t.Context(), g, f); !ok || err != nil {
		t.Fatalf("proof: %v %v", ok, err)
	}
	get := func(fn http.HandlerFunc, v any) {
		t.Helper()
		r := httptest.NewRequest("GET", "/?task="+j.ID, nil)
		r.SetPathValue("id", j.ID)
		w := httptest.NewRecorder()
		fn(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
			t.Fatal(err)
		}
	}
	check := func(met, review int) {
		t.Helper()
		var list struct{ Tasks []TaskDTO }
		var detail TaskDTO
		var stats struct {
			Active TaskDTO `json:"active_task"`
		}
		var goals struct{ Goals []GoalDTO }
		get(s.listTasks, &list)
		get(s.getTask, &detail)
		get(s.stats, &stats)
		get(s.listGoals, &goals)
		if len(goals.Goals) != 1 || goals.Goals[0].State != "met" || goals.Goals[0].NeedsReview != (review > 0) {
			t.Fatalf("goal history: %+v", goals)
		}
		var row TaskDTO
		for _, item := range list.Tasks {
			if item.ID == j.ID {
				row = item
			}
		}
		for name, item := range map[string]TaskDTO{"list": row, "detail": detail, "stats": stats.Active} {
			if item.GoalsTotal != 1 || item.GoalsMet != met || item.GoalsReview != review {
				t.Fatalf("%s: met=%d total=%d review=%d", name, item.GoalsMet, item.GoalsTotal, item.GoalsReview)
			}
		}
	}
	check(1, 0)
	if _, err := j.Store.RetractFact(f, db.StateFactRetracted, "withdrawn", "test", 0); err != nil {
		t.Fatal(err)
	}
	check(0, 1)

	// A cancelled read must not be encoded as an empty set of goals.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := httptest.NewRequestWithContext(ctx, "GET", "/", nil)
	r.SetPathValue("id", j.ID)
	w := httptest.NewRecorder()
	s.getTask(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("cancelled progress read: %d", w.Code)
	}
}

func TestTaskViewsSettlementPersistence(t *testing.T) {
	e := NewEngine(nil)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var attempts int
	if !e.persistSettlement(ctx, "1", "done", func(id, status string) (bool, error) {
		attempts++
		switch attempts {
		case 1:
			return false, db.ErrUnprovenGoals
		case 2:
			return false, errors.New("transient write failure")
		}
		if status != "timeout" {
			t.Fatalf("unexpected status %s", status)
		}
		return true, errors.New("post-commit refresh failed")
	}) || attempts != 3 || ctx.Err() != nil || e.inflightCount("1") != 0 {
		t.Fatalf("attempts %d: %v", attempts, ctx.Err())
	}
	e.markSettling("2")
	if e.persistSettlement(ctx, "2", "done", func(string, string) (bool, error) { return false, db.ErrTaskHeld }) || e.isSettling("2") {
		t.Fatal("pause should defer settlement")
	}
}

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestStreamActivityLiveAndKindFilterSkipsHistoryReplay(t *testing.T) {
	m := proxyTestManager(t)
	task, err := m.CreateTask("sse live filter", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	// Seed historical activity that must NOT be replayed when live=1 is set.
	if _, err := task.Store.AppendActivity(db.Activity{
		Worker:  "work#1",
		Kind:    "tool_result",
		Tool:    "bash",
		Summary: "huge historical bash output should not replay",
	}); err != nil {
		t.Fatal(err)
	}

	s := newAdmissionTestServer(m, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req := httptest.NewRequest(http.MethodGet, "/api/exploration/activity/stream?task="+task.ID+"&live=1&kind=workbench_changed,workbench_focus", nil).WithContext(ctx)
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		s.streamActivity(rec, req)
		close(done)
	}()

	// Wait briefly for subscription + initial ": live" flush.
	time.Sleep(40 * time.Millisecond)

	// Broadcast a non-matching live event (must be filtered out) and a matching event.
	s.engine.Broadcaster().Publish(task.ID, db.Activity{
		ID:      9001,
		Worker:  "work#1",
		Kind:    "thinking",
		Summary: "non-workbench thinking must be skipped",
	})
	s.engine.Broadcaster().Publish(task.ID, db.Activity{
		ID:      9002,
		Worker:  "workbench",
		Kind:    "workbench_changed",
		Summary: "identities",
	})

	time.Sleep(40 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("streamActivity did not exit on cancel")
	}

	body := rec.Body.String()
	if !strings.Contains(body, ": live") {
		t.Fatalf("expected : live header comment, got %q", body)
	}
	if strings.Contains(body, "huge historical bash output") {
		t.Fatalf("live=1 must skip historical activity replay, got %q", body)
	}
	if strings.Contains(body, "non-workbench thinking") {
		t.Fatalf("kind filter must drop non-matching live events, got %q", body)
	}
	if !strings.Contains(body, `"kind":"workbench_changed"`) || !strings.Contains(body, "id: 9002") {
		t.Fatalf("expected matching workbench_changed frame, got %q", body)
	}
}

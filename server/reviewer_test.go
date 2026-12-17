package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestGoalReviewAntiThrashingWatermarkPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("reviewer-watermark", "验证结案把关防拉锯", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	defer func() {
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()

	es := task.Store
	goalID, err := es.AddGoal(map[string]any{"text": "发现有效高危漏洞"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	evID, err := es.AddNode(db.KindFinding, map[string]any{"summary": "初始证据"}, 8, db.StateFactConfirmed, "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}

	if got := confirmedEvidenceCount(es); got != 1 {
		t.Fatalf("confirmedEvidenceCount = %d, want 1", got)
	}

	e := &Engine{
		m: m,
		resolve: func(*Task) (*agent.Planner, *agent.Worker) {
			return &agent.Planner{}, &agent.Worker{}
		},
	}
	key := fmt.Sprintf("%s:%d", task.ID, goalID)
	e.goalReviewTracks.Store(key, goalReviewTrack{
		rejections:         1,
		lastConfirmedCount: 1,
	})

	err = e.RequestGoalReview(t.Context(), task, agent.GoalReviewRequest{
		GoalID:     goalID,
		EvidenceID: evID,
		Summary:    "未补新证据直接重提",
	})
	if err == nil || !strings.Contains(err.Error(), "尚未新增任何已确认证据") {
		t.Fatalf("expected watermark anti-thrashing error, got: %v", err)
	}

	// Once a new confirmed fact is added, the watermark check passes (proceeds to beginTaskOperation check).
	if _, err := es.AddNode(db.KindFact, map[string]any{"summary": "新增实锤证据"}, 7, db.StateFactConfirmed, "work#2", nil); err != nil {
		t.Fatal(err)
	}
	if got := confirmedEvidenceCount(es); got != 2 {
		t.Fatalf("confirmedEvidenceCount after new fact = %d, want 2", got)
	}
	// Mark task deleting so RequestGoalReview stops cleanly after passing the watermark guard without spawning a goroutine.
	e.deleting.Store(task.ID, true)
	err = e.RequestGoalReview(t.Context(), task, agent.GoalReviewRequest{
		GoalID:     goalID,
		EvidenceID: evID,
		Summary:    "已补充新证据重新提审",
	})
	if err != nil && strings.Contains(err.Error(), "尚未新增任何已确认证据") {
		t.Fatalf("watermark should have allowed re-submission after new confirmed evidence, got: %v", err)
	}
}

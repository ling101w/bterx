package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

type goalReviewTrack struct {
	rejections         int
	lastConfirmedCount int
}

func confirmedEvidenceCount(ts *db.ExplorationStore) int {
	if ts == nil {
		return 0
	}
	n := 0
	if findings, err := ts.ListByKind(db.KindFinding, 500); err == nil {
		for _, f := range findings {
			if f.State == db.StateFactConfirmed {
				n++
			}
		}
	}
	if facts, err := ts.ListByKind(db.KindFact, 500); err == nil {
		for _, f := range facts {
			if f.State == db.StateFactConfirmed {
				n++
			}
		}
	}
	return n
}

// RequestGoalReview dispatches an independent, strictly read-only Reviewer
// (single-flight per task+goal) to evaluate Planner's task-closing / goal-met
// claim before a goal can transition to 'met' and close the task.
func (e *Engine) RequestGoalReview(ctx context.Context, t *Task, req agent.GoalReviewRequest) error {
	if t == nil || t.Store == nil {
		return fmt.Errorf("任务存储不可用")
	}
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
		return fmt.Errorf("任务当前状态不可发起结案验收")
	}
	_, wk := e.snapshotFor(t)
	if wk == nil {
		return fmt.Errorf("当前未配置可用 Worker 运行时，无法启动独立 Reviewer")
	}
	key := fmt.Sprintf("%s:%d", t.ID, req.GoalID)
	curConfirmed := confirmedEvidenceCount(t.Store)
	if raw, ok := e.goalReviewTracks.Load(key); ok {
		tr := raw.(goalReviewTrack)
		if tr.rejections > 0 && curConfirmed <= tr.lastConfirmedCount {
			return fmt.Errorf("目标 #%d 上次结案验收被驳回后，黑板尚未新增任何已确认证据（confirmed=%d），请先针对驳回缺口继续派单补证或覆盖遗漏面后再重新提交", req.GoalID, curConfirmed)
		}
		req.PriorRejections = tr.rejections
	}
	if _, loaded := e.goalReviews.LoadOrStore(key, true); loaded {
		return fmt.Errorf("目标 #%d 的结案验收正在进行中，请等待把关结论", req.GoalID)
	}
	if !e.beginTaskOperation(t.ID) {
		e.goalReviews.Delete(key)
		return fmt.Errorf("任务正在关闭或删除")
	}
	taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
	e.emitActivity(t, db.Activity{
		Worker:  "reviewer",
		Kind:    "text",
		Summary: fmt.Sprintf("[Reviewer] 已接收目标 #%d 结案把关申请（核心证据 #%d）", req.GoalID, req.EvidenceID),
		Detail:  req.Summary,
	})
	go func() {
		defer e.goalReviews.Delete(key)
		defer e.decInflight(t.ID)
		ectx := e.execContextFor(ctx, t.ID)
		if ectx.Err() != nil || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		emit := func(r db.Activity) {
			r.Worker = "reviewer"
			e.emitActivity(t, r)
		}
		rctx := intercept.WithTaskContext(ectx, t.ID, fmt.Sprintf("reviewer · g#%d", req.GoalID), emit)
		e.BeginLLMCall(t.ID)
		outcome, err := wk.ReviewGoal(rctx, taskIDInt, e.m.assets, t.Store, req, nil, emit)
		e.EndLLMCall(t.ID)
		if err != nil {
			log.Printf("[reviewer] task %s goal #%d 结案验收出错: %v", t.ID, req.GoalID, err)
		}
		if e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		if outcome.Approved {
			e.goalReviewTracks.Delete(key)
			msg := fmt.Sprintf("[Reviewer] 目标 #%d 结案验收通过：%s", req.GoalID, outcome.Reason)
			log.Printf("[reviewer] task %s %s", t.ID, msg)
			e.emitActivity(t, db.Activity{Worker: "reviewer", Kind: "text", Summary: msg, Detail: outcome.Reason})
			if outcome.AllGoalsMet {
				e.completePlannerTask(t.ID, outcome.Reason)
				return
			}
			t.NotifyGoalReviewResult(req.GoalID, true, outcome.Reason)
			return
		}
		nextRej := req.PriorRejections + 1
		e.goalReviewTracks.Store(key, goalReviewTrack{
			rejections:         nextRej,
			lastConfirmedCount: confirmedEvidenceCount(t.Store),
		})
		detail := outcome.Reason
		if strings.TrimSpace(outcome.MissingEvidence) != "" {
			detail += "；待补齐：" + strings.TrimSpace(outcome.MissingEvidence)
		}
		msg := fmt.Sprintf("[Reviewer] 目标 #%d 结案验收驳回（第 %d 次）：%s", req.GoalID, nextRej, detail)
		log.Printf("[reviewer] task %s %s", t.ID, msg)
		e.emitActivity(t, db.Activity{Worker: "reviewer", Kind: "text", Summary: msg, Detail: detail})
		t.NotifyGoalReviewResult(req.GoalID, false, detail)
	}()
	return nil
}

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

// RequestGoalReview dispatches an independent Reviewer worker (single-flight per
// task+goal) to critically verify Planner's goal-completion claim before a goal
// can transition to 'met'.
func (e *Engine) RequestGoalReview(ctx context.Context, t *Task, req agent.GoalReviewRequest) error {
	if t == nil || t.Store == nil {
		return fmt.Errorf("任务存储不可用")
	}
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
		return fmt.Errorf("任务当前状态不可发起独立验收")
	}
	_, wk := e.snapshotFor(t)
	if wk == nil {
		return fmt.Errorf("当前未配置可用 Worker 运行时，无法启动独立 Reviewer")
	}
	key := fmt.Sprintf("%s:%d", t.ID, req.GoalID)
	if _, loaded := e.goalReviews.LoadOrStore(key, true); loaded {
		return fmt.Errorf("目标 #%d 的独立验收正在进行中，请等待验收结论", req.GoalID)
	}
	if !e.beginTaskOperation(t.ID) {
		e.goalReviews.Delete(key)
		return fmt.Errorf("任务正在关闭或删除")
	}
	taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
	e.emitActivity(t, db.Activity{
		Worker:  "reviewer",
		Kind:    "text",
		Summary: fmt.Sprintf("[Reviewer] 已接收目标 #%d 独立验收申请（申请证据 #%d）", req.GoalID, req.EvidenceID),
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
		outcome, err := wk.ReviewGoal(rctx, taskIDInt, e.m.assets, t.Store, req, t.Guard.Hooks(), emit)
		e.EndLLMCall(t.ID)
		if err != nil {
			log.Printf("[reviewer] task %s goal #%d 独立验收出错: %v", t.ID, req.GoalID, err)
		}
		if e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		if outcome.Approved {
			msg := fmt.Sprintf("[Reviewer] 目标 #%d 独立验收通过：%s", req.GoalID, outcome.Reason)
			log.Printf("[reviewer] task %s %s", t.ID, msg)
			e.emitActivity(t, db.Activity{Worker: "reviewer", Kind: "text", Summary: msg, Detail: outcome.Reason})
			if outcome.AllGoalsMet {
				e.completePlannerTask(t.ID, outcome.Reason)
				return
			}
			t.NotifyGoalReviewResult(req.GoalID, true, outcome.Reason)
			return
		}
		detail := outcome.Reason
		if strings.TrimSpace(outcome.MissingEvidence) != "" {
			detail += "；缺失证据：" + strings.TrimSpace(outcome.MissingEvidence)
		}
		msg := fmt.Sprintf("[Reviewer] 目标 #%d 独立验收驳回：%s", req.GoalID, detail)
		log.Printf("[reviewer] task %s %s", t.ID, msg)
		e.emitActivity(t, db.Activity{Worker: "reviewer", Kind: "text", Summary: msg, Detail: detail})
		t.NotifyGoalReviewResult(req.GoalID, false, detail)
	}()
	return nil
}

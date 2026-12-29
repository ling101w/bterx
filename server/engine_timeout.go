package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"zhixu/agent"
	"zhixu/db"
)

// 任务级超时协调器(见 design/modules/scheduler.md)。
// 绝对墙钟:每个带 timeout 的任务一个定时 goroutine,到点驱动有序收尾时序:
//   ① settling → ② worker 停领新意图 / ③ planner 丢弃普通 notify
//   ④ 等在跑 worker drain(受 grace) → ⑤ 终局一轮 planner 判定 → ⑥ 定终态(带守卫)

const (
	settleDrainGrace     = 90 * time.Second  // 等在跑 worker 优雅收尾的上限;超过则硬 cancel
	deadlinePollInterval = 2 * time.Second   // deadline 未盖章/LLM 未就绪时的轮询间隔
	deadlineMaxSleep     = 30 * time.Second  // 单次最长睡眠(便于周期复查终态)
	preDeadlineMaxLead   = 3 * time.Minute   // 常规任务在截止前 3 分钟触发一次续时检查唤醒
	preDeadlineMinLead   = 30 * time.Second  // 短超时任务的最小提前检查窗口
)

// preDeadlineWakeLeadFor returns how early before deadline_at the coordinator
// should trigger a one-shot pre_deadline planner check (min(3m, max(30s, timeout/4))).
// Tasks shorter than 2 minutes return 0 (no separate pre-deadline wake).
func preDeadlineWakeLeadFor(timeoutSeconds int) time.Duration {
	if timeoutSeconds < 120 {
		return 0
	}
	lead := time.Duration(timeoutSeconds/4) * time.Second
	if lead < preDeadlineMinLead {
		lead = preDeadlineMinLead
	}
	if lead > preDeadlineMaxLead {
		lead = preDeadlineMaxLead
	}
	return lead
}

// ---------- settling 状态 ----------

func (e *Engine) isSettling(taskID string) bool {
	v, _ := e.settling.Load(taskID)
	b, _ := v.(bool)
	return b
}

// markSettling flips settling on; returns true only for the first caller.
func (e *Engine) markSettling(taskID string) bool {
	_, loaded := e.settling.LoadOrStore(taskID, true)
	return !loaded
}

// ---------- 在跑计数(worker.Execute + planner.Plan),用于 drain ----------

func (e *Engine) inflightCounter(taskID string) *int64 {
	v, _ := e.inflight.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}

// beginTaskOperation atomically registers a task-owned operation unless deletion
// has already installed its barrier. The delete handler can therefore wait for
// inflight==0 without a check-then-start race recreating files after cleanup.
func (e *Engine) beginTaskOperation(taskID string) bool {
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(taskID) {
		return false
	}
	atomic.AddInt64(e.inflightCounter(taskID), 1)
	return true
}

func (e *Engine) decInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), -1) }
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}

// ---------- deadline ----------

// taskDeadline returns the task's absolute deadline (unix). Prefers the in-process
// map (stamped this session); falls back to the DB-loaded value (restart), seeding
// the map. 0 = no timeout / not yet stamped.
func (e *Engine) taskDeadline(t *Task) int64 {
	if v, ok := e.deadline.Load(t.ID); ok {
		return v.(int64)
	}
	deadlineAt := t.lifecycleSnapshot().DeadlineAt
	if deadlineAt > 0 {
		e.deadline.Store(t.ID, deadlineAt)
		return deadlineAt
	}
	return 0
}

// resetTimeoutRevival clears only the per-run timeout state after PostgreSQL has
// atomically committed timeout -> running and reset first_run_at/deadline_at. The
// configured TimeoutSeconds remains on Task, so the next real Planner/Worker run
// stamps a fresh full budget. coordStarted is reset because the coordinator that
// produced the timeout has already completed (or is in its final return path).
func (e *Engine) resetTimeoutRevival(taskID string) {
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.preDeadlineNotified.Delete(taskID)
	e.stamped.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.clearDeadlineExtensions(taskID)
}

func (e *Engine) reserveDeadlineExtension(taskID string) bool {
	e.deadlineExtMu.Lock()
	defer e.deadlineExtMu.Unlock()
	if e.deadlineExtCount == nil {
		e.deadlineExtCount = make(map[string]int)
	}
	if e.deadlineExtCount[taskID] >= maxDeadlineExtensionsPerTask {
		return false
	}
	e.deadlineExtCount[taskID]++
	return true
}

func (e *Engine) releaseDeadlineExtension(taskID string) {
	e.deadlineExtMu.Lock()
	defer e.deadlineExtMu.Unlock()
	if e.deadlineExtCount == nil {
		return
	}
	if n := e.deadlineExtCount[taskID]; n > 1 {
		e.deadlineExtCount[taskID] = n - 1
	} else {
		delete(e.deadlineExtCount, taskID)
	}
}

func (e *Engine) clearDeadlineExtensions(taskID string) {
	e.deadlineExtMu.Lock()
	defer e.deadlineExtMu.Unlock()
	delete(e.deadlineExtCount, taskID)
}

// stampFirstRun records first_run_at + deadline_at on the FIRST real run (LLM ready)
// of a timeout task, once per process. No-op when the task has no timeout.
func (e *Engine) stampFirstRun(t *Task) {
	if t.TimeoutSeconds <= 0 {
		return
	}
	if _, loaded := e.stamped.LoadOrStore(t.ID, true); loaded {
		return
	}
	dl, err := e.m.StampTaskFirstRun(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s 盖章 first_run 失败: %v", t.ID, err)
		e.stamped.Delete(t.ID) // 允许下次重试
		return
	}
	if dl > 0 {
		e.deadline.Store(t.ID, dl)
		log.Printf("[deadline] task %s 首次运行,截止于 %s", t.ID, time.Unix(dl, 0).Format("2006-01-02 15:04:05"))
	}
}

const maxDeadlineExtensionsPerTask = 2

// ExtendTaskDeadline extends an active timeout task's absolute deadline by a
// bounded increment (clamped to [60s, 600s] per call; at most 2 calls per task;
// cumulative total bounded by db.MaxDeadlineExtensionCap <= 15m). Rejects paused,
// deleting, settling, terminal, or unlimited tasks so a runaway planner cannot
// extend indefinitely or race with terminal settlement.
func (e *Engine) ExtendTaskDeadline(taskID string, addSeconds int, reason string) (agent.DeadlineExtensionResult, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return agent.DeadlineExtensionResult{}, fmt.Errorf("reason 必填：请说明当前具体进展及需要续时的依据")
	}
	if e.IsDeleting(taskID) {
		return agent.DeadlineExtensionResult{}, fmt.Errorf("任务正在删除，无法续时")
	}
	if e.IsPaused(taskID) {
		return agent.DeadlineExtensionResult{}, fmt.Errorf("任务当前已暂停，无法续时")
	}
	if e.isSettling(taskID) {
		return agent.DeadlineExtensionResult{}, fmt.Errorf("任务已进入超时收尾阶段，无法再续时")
	}
	step := db.ClampDeadlineExtensionStep(addSeconds)

	var t *Task
	if e.m != nil {
		var ok bool
		t, ok = e.m.Task(taskID)
		if !ok || t == nil {
			return agent.DeadlineExtensionResult{}, fmt.Errorf("任务 #%s 不存在", taskID)
		}
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return agent.DeadlineExtensionResult{}, fmt.Errorf("任务已结束，无法续时")
		}
		if t.TimeoutSeconds <= 0 {
			return agent.DeadlineExtensionResult{}, fmt.Errorf("当前任务本身不限时，无需续时")
		}
		if e.taskDeadline(t) <= 0 {
			e.stampFirstRun(t)
		}
	}

	extender := e.deadlineExtender
	if extender == nil {
		if e.m == nil {
			return agent.DeadlineExtensionResult{}, fmt.Errorf("deadline 管理器未就绪")
		}
		extender = e.m.ExtendTaskDeadline
	}
	if !e.reserveDeadlineExtension(taskID) {
		return agent.DeadlineExtensionResult{}, fmt.Errorf("本任务已达续时次数上限（最多 %d 次），请抓紧收尾或交由下轮重开", maxDeadlineExtensionsPerTask)
	}
	newDL, added, remCap, err := extender(taskID, step)
	if err != nil {
		e.releaseDeadlineExtension(taskID)
		return agent.DeadlineExtensionResult{}, err
	}
	if newDL > 0 {
		e.deadline.Store(taskID, newDL)
	}
	rem := int(time.Until(time.Unix(newDL, 0)).Seconds())
	if rem < 0 {
		rem = 0
	}
	log.Printf("[deadline] task %s 动态续时 +%ds -> %s (剩余可续 %ds): %s",
		taskID, added, time.Unix(newDL, 0).Format("2006-01-02 15:04:05"), remCap, preview(reason, 120))
	if t != nil {
		e.emitActivity(t, db.Activity{
			Worker: "planner",
			Kind:   "system",
			Summary: fmt.Sprintf("Planner 申请任务续时 +%ds（新截止 %s，剩余可续 %ds）：%s",
				added, time.Unix(newDL, 0).Format("15:04:05"), remCap, preview(reason, 120)),
		})
	}
	return agent.DeadlineExtensionResult{
		AddedSeconds:              added,
		NewDeadlineUnix:           newDL,
		RemainingSeconds:          rem,
		RemainingAllowanceSeconds: remCap,
	}, nil
}

// clockCtx layers the task's TaskClock (absolute deadline) onto a run's context so
// worker/planner can clamp their wall-clock budget and pick per-run vs task-timeout
// wrap-up words. final marks the coordinator-driven terminal planner round.
func (e *Engine) clockCtx(base context.Context, t *Task, final bool) context.Context {
	dl := e.taskDeadline(t)
	if dl <= 0 && !final {
		return base // no timeout → unchanged behavior
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, Final: final})
}

// ---------- 协调器 ----------

// startDeadlineCoordinator launches the per-task deadline timer once (idempotent).
// Called from Run() and from the restart reload path, so non-active timeout tasks
// still get settled after their deadline even without live planner/worker loops.
func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	if t == nil || t.TimeoutSeconds <= 0 {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	token := new(struct{})
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, token); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(loopCtx context.Context) {
		defer e.coordStarted.CompareAndDelete(t.ID, token)
		e.deadlineCoordinator(loopCtx, t)
	})
}

// maybeNotifyPreDeadline fires a one-shot pre_deadline planner wake-up for
// deadline unix dl when remaining enters the lead window and at least one
// worker is active. Keyed by dl so a subsequent extend_task_deadline
// gets one fresh pre-deadline check before the new deadline.
func (e *Engine) maybeNotifyPreDeadline(t *Task, dl int64, remaining time.Duration) bool {
	if t == nil || t.TimeoutSeconds <= 0 || dl <= 0 || remaining <= 0 {
		return false
	}
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) {
		return false
	}
	lead := preDeadlineWakeLeadFor(t.TimeoutSeconds)
	if lead <= 0 || remaining > lead {
		return false
	}
	if e.inflightCount(t.ID) <= 0 || len(e.RunningIntentTelemetry(t.ID)) == 0 {
		return false
	}
	if prev, ok := e.preDeadlineNotified.Load(t.ID); ok && prev.(int64) == dl {
		return false
	}
	e.preDeadlineNotified.Store(t.ID, dl)
	remSec := int(remaining.Seconds())
	if remSec < 1 {
		remSec = 1
	}
	log.Printf("[deadline] task %s 距截止仅剩 %ds，触发终局前续时检查唤醒", t.ID, remSec)
	t.NotifyPreDeadlineFor(dl, remSec)
	return true
}

// deadlineCoordinator waits until the task's absolute deadline, then runs the settle
// sequence. While a task is explicitly paused, settlement is deferred so parked tasks
// neither burn background LLM rounds nor silently flip to timeout; if later resumed
// after the wall-clock deadline has elapsed, settlement runs immediately.
func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if e.IsDeleting(t.ID) || isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return // already finished or deleting — nothing to time out
		}
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, deadlinePollInterval) {
				return
			}
			continue
		}
		dl := e.taskDeadline(t)
		if dl <= 0 {
			if sleepCtx(ctx, deadlinePollInterval) { // not yet stamped (task hasn't really run)
				return
			}
			continue
		}
		if remaining := time.Until(time.Unix(dl, 0)); remaining > 0 {
			e.maybeNotifyPreDeadline(t, dl, remaining)
			nap := remaining
			if lead := preDeadlineWakeLeadFor(t.TimeoutSeconds); lead > 0 && remaining > lead {
				if untilLead := remaining - lead; untilLead < nap {
					nap = untilLead
				}
			}
			if nap > deadlineMaxSleep {
				nap = deadlineMaxSleep
			}
			if sleepCtx(ctx, nap) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			continue
		}
		if e.settleTask(ctx, t) {
			return
		}
	}
}

// settleTask runs the ordered settle sequence once (§4 steps ①–⑥).
// Returns true when settlement finished (or was already claimed), and false when
// deferred because the task was paused before final settlement so the coordinator
// loop can keep waiting in case the task is later resumed.
func (e *Engine) settleTask(ctx context.Context, t *Task) bool {
	if e.IsPaused(t.ID) {
		return false
	}
	if e.IsDeleting(t.ID) {
		return true
	}
	if !e.markSettling(t.ID) {
		return true
	}
	log.Printf("[deadline] task %s 到达超时上限,进入收尾时序", t.ID)

	// ④ 等在跑 worker/planner drain(在跑 run 因夹逼的 MaxDuration 自行进收尾);
	// 超过 grace 仍未清空 → 硬 cancel 该任务 exec ctx(settling-aware 分支正确归类)。
	hardStop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[deadline] task %s drain 超时(%s),硬取消在跑 run", t.ID, settleDrainGrace)
			e.cancelExec(t.ID, agent.AbortSettleDrainTimeout)
			_ = sleepCtx(ctx, 3*time.Second) // 给 worker 分支一点时间落库/归类
			break
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return true // 引擎整体关停
		}
	}

	if e.IsPaused(t.ID) {
		e.settling.Delete(t.ID)
		log.Printf("[deadline] task %s 在收尾前已暂停,取消本次超时落态", t.ID)
		return false
	}
	if e.IsDeleting(t.ID) {
		return true
	}

	// ⑤ 终局一轮 planner(任务超时词,最后目标判定,不产新意图)。
	met := e.runFinalPlannerRound(ctx, t)
	if e.IsPaused(t.ID) {
		e.settling.Delete(t.ID)
		return false
	}
	if !e.beginTaskOperation(t.ID) {
		return true
	}
	defer e.decInflight(t.ID)

	// ⑥ 定终态(带守卫):met → done(completed);否则 timeout。若常规路径已先落 done,
	// 守卫(SetTaskStatusGuarded)会拒绝覆盖,保留 completed 语义。
	status := "timeout"
	if met {
		status = "done"
	}
	won, err := e.m.SetTaskStatusGuarded(t.ID, status)
	if !won && status == "done" && errors.Is(err, db.ErrUnprovenGoals) {
		// Evidence changed after the final review. Never convert it into success.
		status = "timeout"
		won, err = e.m.SetTaskStatusGuarded(t.ID, status)
	}
	switch {
	case won && err != nil:
		log.Printf("[deadline] task %s 终态 %s 已提交，刷新状态失败: %v", t.ID, status, err)
		if e.onTaskTerminal != nil {
			e.onTaskTerminal(t.ID, status, "deadline_settled")
		}
	case err != nil:
		log.Printf("[deadline] task %s 落终态失败: %v", t.ID, err)
	case won:
		log.Printf("[deadline] task %s 收尾完成,终态=%s", t.ID, status)
		if e.onTaskTerminal != nil {
			e.onTaskTerminal(t.ID, status, "deadline_settled")
		}
	default:
		log.Printf("[deadline] task %s 收尾时已是终态,保留原状态", t.ID)
	}
	return true
}

// runFinalPlannerRound drives exactly ONE terminal planner round with the
// task-timeout planner words (final goal judgment; no new intents). Waits for the
// LLM to be ready (bounded by ctx) so a completable task isn't mis-judged timeout.
func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task) (met bool) {
	if e.IsDeleting(t.ID) || e.IsPaused(t.ID) {
		return false
	}
	planner, _ := e.snapshotFor(t)
	for planner == nil {
		if sleepCtx(ctx, deadlinePollInterval) {
			return false
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return false
		}
		if e.IsDeleting(t.ID) || e.IsPaused(t.ID) {
			return false
		}
		planner, _ = e.snapshotFor(t)
	}
	// 独立 ctx(不挂 execCancel,避免 pause/硬 cancel 打断这最后一轮),带 Final 注入任务超时词。
	fctx := e.clockCtx(ctx, t, true)
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: fmt.Sprintf("任务超时收尾·终局判定(第 %d 轮)", e.nextPlannerRound(t.ID))})
	tTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	met, reason, err := planner.Plan(fctx, tTaskID, e.m.assets, t.Store, t.Goal, t.drainTriggers(), emit)
	e.EndLLMCall(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s 终局规划出错: %v", t.ID, err)
		return false
	} else if met {
		log.Printf("[deadline] task %s 终局判定目标达成: %s", t.ID, reason)
	}
	return met
}

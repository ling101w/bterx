package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type goalSpec struct {
	Text      string
	VulnClass string
}

// launchTask runs the shared post-creation sequence for a task created via ANY
// path (HTTP createTask 或 orchestration spawn_task),避免两处复制粘贴:
//  1. seed 根资产并保存用户的 seed_first_intent 显式覆盖(如有);
//  2. 后台异步做目标分解(第 0 轮 Goal Agent 抽约束/解析附件与范围/拆目标/判定启动策略),
//     分解完再按「用户覆盖 > 多资产硬护栏 > Goal 判定」决定是否下发受限种子意图,
//     最后启动 engine.Run —— 确保 Planner 与 Worker 永远在目标和范围就绪后启动。
//
// 异步(goroutine)所以调用方立即返回,两条路径行为一致:秒建任务、后台拆目标。
func (s *Server) launchTask(t *Task, seedText string, seedFirstIntentOverride *bool) {
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	s.storeSeedFirstIntentOverride(t, seedFirstIntentOverride)
	s.seed(t, seedText)
	s.engine.decInflight(t.ID)
	if _, err := s.admitTask(t, "bootstrap"); err != nil {
		log.Printf("[concurrency] task %s 启动失败: %v", t.ID, err)
	}
}

func (s *Server) storeSeedFirstIntentOverride(t *Task, override *bool) {
	if t == nil {
		return
	}
	t.lifecycleMu.Lock()
	if override == nil {
		t.seedFirstIntent = nil
	} else {
		v := *override
		t.seedFirstIntent = &v
	}
	t.lifecycleMu.Unlock()

	if override == nil || t.Store == nil || s.m == nil || s.m.pg == nil {
		return
	}
	originID, err := t.Store.OriginFactID()
	if err != nil || originID <= 0 {
		return
	}
	patch, err := json.Marshal(map[string]any{"seed_first_intent_override": *override})
	if err != nil {
		return
	}
	if _, err := s.m.pg.Exec(`UPDATE exploration_nodes SET payload = payload || $1::jsonb WHERE id = $2`, string(patch), originID); err != nil {
		log.Printf("[seed] task %s 持久化 seed_first_intent_override 失败: %v", t.ID, err)
	}
}

func (s *Server) loadSeedFirstIntentOverride(t *Task) *bool {
	if t == nil {
		return nil
	}
	t.lifecycleMu.RLock()
	inMem := t.seedFirstIntent
	t.lifecycleMu.RUnlock()
	if inMem != nil {
		v := *inMem
		return &v
	}
	if t.Store == nil {
		return nil
	}
	originID, err := t.Store.OriginFactID()
	if err != nil || originID <= 0 {
		return nil
	}
	originNode, err := t.Store.GetNode(originID)
	if err != nil || originNode == nil || len(originNode.Payload) == 0 {
		return nil
	}
	var payload struct {
		Override *bool `json:"seed_first_intent_override"`
	}
	if err := json.Unmarshal(originNode.Payload, &payload); err != nil || payload.Override == nil {
		return nil
	}
	v := *payload.Override
	t.lifecycleMu.Lock()
	t.seedFirstIntent = &v
	t.lifecycleMu.Unlock()
	return &v
}

// resolvePostGoalSeedIntent decides after round-0 Goals decomposition whether
// to seed one bounded fast-start Worker intent (worker_first=true) or wake
// Planner immediately for multi-lane parallel dispatch (planner_first=false).
// Precedence: explicit user override > objective multi-asset/multi-goal guardrails
// > Goal Agent semantic start_mode > single-target worker_first default.
func (s *Server) resolvePostGoalSeedIntent(t *Task, goalRes agent.GoalDecomposeResult) (bool, string) {
	if t == nil {
		return false, "任务上下文缺失"
	}
	if ov := s.loadSeedFirstIntentOverride(t); ov != nil {
		if *ov {
			return true, "用户显式强制先跑 Worker"
		}
		return false, "用户显式强制先跑 Planner"
	}

	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	if s.m != nil && s.m.Assets() != nil && taskID > 0 {
		as := s.m.Assets()
		if scopes, err := as.ListTaskScopeWithSources(taskID); err == nil && len(scopes) > 0 {
			seen := make(map[string]bool, len(scopes))
			hasCompany := false
			for _, sc := range scopes {
				switch sc.Kind {
				case "cidr":
					return false, fmt.Sprintf("任务范围包含 CIDR 网段 %s，首轮直接交由 Planner 并行拆单", sc.Net)
				case "company":
					hasCompany = true
				default:
					val := strings.ToLower(strings.TrimSpace(sc.Domain))
					if val == "" {
						val = strings.ToLower(strings.TrimSpace(sc.Net))
					}
					if val == "" {
						val = strings.ToLower(strings.TrimSpace(sc.Value))
					}
					if val != "" {
						seen[sc.Kind+"|"+val] = true
					}
				}
			}
			if len(seen) >= 2 {
				return false, fmt.Sprintf("任务范围已登记 %d 个独立目标，首轮直接交由 Planner 并行拆单", len(seen))
			}
			if hasCompany || len(t.CompanyIDs) > 0 {
				if len(t.CompanyIDs) >= 2 {
					return false, fmt.Sprintf("任务关联了 %d 个企业范围，首轮直接交由 Planner 并行拆单", len(t.CompanyIDs))
				}
				if cov, covErr := as.TaskCoverageWithSources(taskID); covErr == nil && cov != nil && cov.Denominator >= 2 {
					return false, fmt.Sprintf("关联企业范围包含 %d 个资产，首轮直接交由 Planner 并行拆单", cov.Denominator)
				}
			}
		}
	}

	attHosts := goalRes.AttachmentHosts
	if attHosts == 0 && s.m != nil && strings.TrimSpace(s.m.dir) != "" {
		attHosts = agent.ExtractUploadedScopeSources(s.m.dir, t.Description).TotalAttachmentHosts
	}
	if attHosts >= 2 {
		return false, fmt.Sprintf("上传文本附件解析出 %d 个独立目标，首轮直接交由 Planner 并行拆单", attHosts)
	}
	if len(agent.ExtractTargetHosts(t.Description+"\n"+t.Goal, 2)) >= 2 {
		return false, "任务描述/目标包含 ≥2 个独立主机，首轮直接交由 Planner 并行拆单"
	}
	if len(goalRes.Goals) >= 2 {
		return false, fmt.Sprintf("第 0 轮拆解出 %d 条独立目标，首轮直接交由 Planner 并行拆单", len(goalRes.Goals))
	}

	switch goalRes.StartMode {
	case agent.StartModePlannerFirst:
		if goalRes.StartModeReason != "" {
			return false, "Goal Agent 判定先跑 Planner：" + goalRes.StartModeReason
		}
		return false, "Goal Agent 判定首轮直接由 Planner 拆单"
	case agent.StartModeWorkerFirst:
		if goalRes.StartModeReason != "" {
			return true, "Goal Agent 判定先跑 1 轮受限 Worker：" + goalRes.StartModeReason
		}
		return true, "Goal Agent 判定单目标先跑 1 轮受限 Worker"
	default:
		return true, "单目标默认先跑 1 轮受限 Worker（100 步 / 15m），完成后交 Planner"
	}
}

func (s *Server) startTaskEngine(t *Task) {
	ctx := s.engine.execContextFor(s.ctx, t.ID)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: "第 0 轮目标拆解"})
	goalRes := s.createGoalsDetailed(ctx, t, func(r db.Activity) {
		s.engine.emitActivity(t, r)
	})
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	for _, g := range goalRes.Goals {
		summary := g.Text
		if g.VulnClass != "" {
			summary = fmt.Sprintf("[%s] %s", g.VulnClass, g.Text)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: summary})
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}

	useWorkerFirst, modeReason := s.resolvePostGoalSeedIntent(t, goalRes)
	if useWorkerFirst {
		if hasActive, err := t.Store.HasActiveIntent(); err == nil && !hasActive {
			s.seedFirstIntent(t)
		}
		msg := "[启动策略] worker_first：" + modeReason
		log.Printf("[seed] task %s %s", t.ID, msg)
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: msg, Detail: msg})
	} else {
		msg := "[启动策略] planner_first：" + modeReason
		log.Printf("[seed] task %s %s", t.ID, msg)
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: msg, Detail: msg})
	}

	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.Run(s.ctx, t)
}

func (s *Server) occupiesConcurrencySlot(t *Task) bool {
	if t == nil {
		return false
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Queued || lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return false
	}
	// Deletion temporarily pauses the Engine but has not committed yet. Preserve
	// the task's slot until PostgreSQL deletion succeeds; otherwise FIFO promotion
	// during the drain window could over-admit if deletion later aborts and the
	// persisted running task is restored.
	if s.engine.IsDeleting(t.ID) {
		return true
	}
	return !s.engine.IsPaused(t.ID) && (s.engine.ReadyFor(t) || s.engine.ActiveLLMCalls(t.ID) > 0)
}

func (s *Server) runningTaskCount(excludeID string) int {
	count := 0
	for _, task := range s.m.List() {
		if task.ID != excludeID && s.occupiesConcurrencySlot(task) {
			count++
		}
	}
	return count
}

// admitTask is the single admission path for new, resumed, rerun and follow-up
// work. It atomically either starts the task or appends it to the persistent FIFO
// queue. mode is bootstrap for a freshly-created task and resume otherwise.
func (s *Server) admitTask(t *Task, mode string) (queued bool, err error) {
	return s.admitTaskWhen(t, mode, false)
}

// admitPausedTask is the task-control resume path. The paused precondition is
// checked under the same scheduler lock as admission so a concurrent pause,
// dequeue or FIFO promotion cannot leave database and Engine state divergent.
func (s *Server) admitPausedTask(t *Task) (queued bool, err error) {
	return s.admitTaskWhen(t, "resume", true)
}

func (s *Server) admitTaskWhen(t *Task, mode string, requirePaused bool) (bool, error) {
	return s.admitTaskWhenScheduled(t, mode, requirePaused, false)
}
func (s *Server) admitTaskWhenScheduled(t *Task, mode string, requirePaused, scheduled bool) (queued bool, err error) {
	return s.admitTaskWhenScheduledWithReason(t, mode, requirePaused, scheduled, "", false)
}

// admitTaskWhenScheduledWithReason is the shared admission gate. A non-empty
// requiredReason is checked after concMu is acquired, alongside the paused and
// terminal checks, so proxy recovery cannot revive a task that was re-paused by
// a user while the probe was in flight. preserveSchedule keeps calendar state
// and never creates schedule_manual_until (used by proxy recovery).
func (s *Server) admitTaskWhenScheduledWithReason(t *Task, mode string, requirePaused, scheduled bool, requiredReason string, preserveSchedule bool) (queued bool, err error) {
	return s.admitTaskWhenScheduledWithGenerationChecked(t, mode, requirePaused, scheduled, requiredReason, preserveSchedule, 0, false)
}

// admitTaskWhenScheduledWithGeneration checks the supplied reconnect round.
// Generation zero is valid; callers that do not have a round use the explicit
// unchecked form through admitTaskWhenScheduledWithReason.
func (s *Server) admitTaskWhenScheduledWithGeneration(t *Task, mode string, requirePaused, scheduled bool, requiredReason string, preserveSchedule bool, requiredGeneration uint64) (queued bool, err error) {
	return s.admitTaskWhenScheduledWithGenerationChecked(t, mode, requirePaused, scheduled, requiredReason, preserveSchedule, requiredGeneration, true)
}

func (s *Server) admitTaskWhenScheduledWithGenerationChecked(t *Task, mode string, requirePaused, scheduled bool, requiredReason string, preserveSchedule bool, requiredGeneration uint64, checkGeneration bool) (queued bool, err error) {
	if t == nil {
		return false, fmt.Errorf("task not found")
	}
	manualSchedule := requirePaused && !scheduled && !preserveSchedule
	if manualSchedule {
		// Match the calendar tick's lock order: scheduleMu before concMu. The
		// override must commit before another tick can decide to pause this task.
		s.scheduleMu.Lock()
		defer s.scheduleMu.Unlock()
	}
	if mode != "bootstrap" {
		mode = "resume"
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	// Delete installs its barrier under concMu as well. Re-resolve after acquiring
	// the lock so a request that captured a task pointer before successful deletion
	// cannot revive that stale handle after StopTask clears its Engine maps.
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	if !s.engine.beginTaskOperation(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	defer s.engine.decInflight(t.ID)
	lifecycle := t.lifecycleSnapshot()
	if scheduled {
		var managed bool
		if err := s.m.pg.QueryRow(`SELECT schedule_paused FROM tasks WHERE id=$1`, t.ID).Scan(&managed); err != nil {
			return false, err
		}
		if !managed {
			return false, fmt.Errorf("人工暂停优先，计划不能恢复")
		}
	}
	if requirePaused {
		if isTerminalStatus(lifecycle.Status) {
			return false, fmt.Errorf("终态任务不能执行继续")
		}
		if !lifecycle.Paused {
			return false, fmt.Errorf("仅已暂停的任务可以继续")
		}
		if requiredReason != "" && lifecycle.PauseReason != requiredReason {
			return false, fmt.Errorf("任务暂停原因已改变")
		}
		if requiredReason == "paused_by_proxy" && checkGeneration && lifecycle.ReconnectGeneration != requiredGeneration {
			return false, fmt.Errorf("任务代理重连轮次已改变")
		}
		mode = s.resumeAdmissionMode(t)
	}
	var manualUntil *time.Time
	if manualSchedule {
		manualUntil, err = s.taskManualScheduleEnd(t.ID, time.Now())
		if err != nil {
			return false, err
		}
	}
	wasTerminal := isTerminalStatus(lifecycle.Status)
	wasPaused := lifecycle.Paused || s.engine.IsPaused(t.ID)
	wasQueued := lifecycle.Queued
	engineWasPaused := s.engine.IsPaused(t.ID)
	enabled, limit := s.m.ConcurrencyLimit()
	ready := s.engine.ReadyFor(t)

	// Work added to a task that is already admitted only needs a wake-up. This
	// matters when the configured limit was lowered below the current running
	// count: an existing task must not suddenly mark itself queued while its
	// planner/workers are still live. Still compare-and-commit the persisted
	// status: a concurrent terminal transition must win instead of being silently
	// reported as a successful follow-up admission.
	if !wasTerminal && !wasPaused && !wasQueued && s.engine.Started(t.ID) && (!enabled || ready) {
		if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, lifecycle.Status, false, "resume", false); err != nil {
			return false, err
		}
		s.startAdmittedTask(t, "resume")
		return false, nil
	}

	// Preserve the original first-run mode across repeated admissions. Legacy
	// queued rows have an empty queue_mode, so infer bootstrap from their graph.
	if wasQueued {
		switch lifecycle.QueueMode {
		case "bootstrap":
			mode = "bootstrap"
		case "":
			mode = s.resumeAdmissionMode(t)
		}
	}

	readyBacklog := enabled && s.hasReadyQueuedTask(t.ID)
	atCapacity := enabled && s.runningTaskCount(t.ID) >= limit
	shouldQueue := enabled && (!ready || readyBacklog || atCapacity)

	// Install the execution barrier before reviving a terminal/paused task. Without
	// this ordering, its already-running worker loops can claim the newly-opened
	// intent in the gap between status=running and queued=true.
	if shouldQueue || wasTerminal || wasPaused || wasQueued {
		s.engine.Pause(t.ID, agent.Causef("queued_for_admission", "任务等待运行准入",
			"任务正在等待并发队列或准入状态提交，本次执行已停止；只有获得运行槽后才会重新领取意图"))
	}

	status := lifecycle.Status
	if wasTerminal {
		status = "running"
	}
	if err := s.m.applyTaskAdmissionWithSchedule(t.ID, lifecycle.Status, status, shouldQueue, mode, wasQueued, manualUntil, preserveSchedule); err != nil {
		if !engineWasPaused && !wasPaused && !wasQueued {
			s.engine.Resume(t)
		}
		return false, err
	}
	if lifecycle.Status == "timeout" && status == "running" {
		// ApplyTaskAdmission reset this timed-out run's persisted clock. Clear the
		// matching Engine gates before either parking it in FIFO or starting work;
		// otherwise the old settling flag would make every worker skip forever.
		s.engine.resetTimeoutRevival(t.ID)
	}
	if shouldQueue {
		if !wasQueued {
			summary := fmt.Sprintf("已排队：达到并发上限 %d，等待空位后自动开始", limit)
			switch {
			case !ready:
				summary = "已排队：当前没有可运行的 LLM 配置，配置恢复后自动开始"
			case readyBacklog:
				summary = "已排队：已有更早的任务等待运行，将按 FIFO 顺序自动开始"
			}
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
		}
		return true, nil
	}
	s.startAdmittedTask(t, mode)
	return false, nil
}

func (s *Server) hasReadyQueuedTask(excludeID string) bool {
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if task.ID != excludeID && lifecycle.Queued && !lifecycle.Paused && !isTerminalStatus(lifecycle.Status) && s.engine.ReadyFor(task) {
			return true
		}
	}
	return false
}

func (s *Server) startAdmittedTask(t *Task, mode string) {
	if s.engine.ReadyFor(t) {
		if err := s.m.StartTaskRunSegment(t.ID); err != nil {
			log.Printf("[runtime] task %s start segment failed: %v", t.ID, err)
		}
	}
	if mode == "bootstrap" {
		if !s.engine.beginTaskOperation(t.ID) {
			return
		}
		// A first-run task may have kept the Engine pause barrier while waiting
		// in the concurrency queue. Clear it only after operation admission, or
		// startTaskEngine's first execContextFor call would return a cancelled
		// context and silently strand the dequeued task.
		if s.engine.IsPaused(t.ID) {
			s.engine.Resume(t)
		}
		go func() {
			defer s.engine.decInflight(t.ID)
			s.startTaskEngine(t)
		}()
		return
	}
	s.engine.Run(s.ctx, t)
	s.engine.Resume(t)
	// Run returns early for an already-started task. Explicitly ensure a timeout
	// coordinator exists after resume; resetTimeoutRevival cleared the completed
	// coordinator's marker and the next real call will stamp a fresh deadline.
	s.engine.startDeadlineCoordinator(s.ctx, t)
}

func (s *Server) reconcileConcurrency() {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	enabled, limit := s.m.ConcurrencyLimit()

	// A task whose provider chain becomes unavailable cannot do useful work and
	// must not reserve a limited running slot forever. Park it persistently so a
	// later profile edit/recovery can re-enter through the same FIFO path.
	if enabled {
		for _, task := range s.m.List() {
			lifecycle := task.lifecycleSnapshot()
			if lifecycle.Queued || lifecycle.Paused || s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) ||
				isTerminalStatus(lifecycle.Status) || s.engine.ReadyFor(task) || s.engine.ActiveLLMCalls(task.ID) > 0 {
				continue
			}
			mode := s.resumeAdmissionMode(task)
			s.engine.Pause(task.ID, agent.Causef("llm_unavailable_queued", "LLM 不可用，任务进入等待队列",
				"任务当前无法解析可运行的 Planner/Worker LLM，已释放并发槽；配置恢复后按队列顺序继续"))
			if err := s.m.EnqueueTask(task.ID, mode); err != nil {
				s.engine.Resume(task)
				log.Printf("[concurrency] task %s 因 LLM 不可用入队失败: %v", task.ID, err)
				continue
			}
			s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text",
				Summary: "已排队：当前没有可运行的 LLM 配置，配置恢复后自动开始"})
		}
	}

	type queuedTask struct {
		task      *Task
		lifecycle taskLifecycleState
	}
	queued := []queuedTask{}
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			queued = append(queued, queuedTask{task: task, lifecycle: lifecycle})
		}
	}
	sort.SliceStable(queued, func(i, j int) bool {
		left, right := queued[i].lifecycle.QueuedAt, queued[j].lifecycle.QueuedAt
		if left == 0 {
			left = queued[i].task.CreatedAt * int64(1e9)
		}
		if right == 0 {
			right = queued[j].task.CreatedAt * int64(1e9)
		}
		if left != right {
			return left < right
		}
		// Old rows may not have queued_at and task creation timestamps are only
		// kept to second precision in memory. Task ids are monotonic, providing a
		// deterministic oldest-first fallback for those ties.
		leftID, leftErr := strconv.ParseInt(queued[i].task.ID, 10, 64)
		rightID, rightErr := strconv.ParseInt(queued[j].task.ID, 10, 64)
		if leftErr == nil && rightErr == nil {
			return leftID < rightID
		}
		return queued[i].task.ID < queued[j].task.ID
	})
	slots := len(queued)
	if enabled {
		slots = limit - s.runningTaskCount("")
	}
	for _, entry := range queued {
		if slots <= 0 {
			break
		}
		task := entry.task
		lifecycle := task.lifecycleSnapshot()
		// Keep FIFO order, but do not consume a concurrency slot for a task
		// whose explicit chain/global provider is unavailable. It will be retried
		// after the user configures or resets its LLM chain.
		if lifecycle.Paused || (enabled && !s.engine.ReadyFor(task)) {
			continue
		}
		mode := lifecycle.QueueMode
		if mode != "bootstrap" && mode != "resume" {
			mode = s.resumeAdmissionMode(task)
		}
		if mode != "bootstrap" {
			mode = "resume"
		}
		if !s.engine.beginTaskOperation(task.ID) {
			continue
		}
		if err := s.m.ApplyTaskAdmission(task.ID, lifecycle.Status, lifecycle.Status, false, mode, false); err != nil {
			s.engine.decInflight(task.ID)
			continue
		}
		s.startAdmittedTask(task, mode)
		s.engine.decInflight(task.ID)
		slots--
	}
}

// reviveTask 让一个已停下的任务重新跑起来:把终态(done/failed/timeout)拉回 running、
// 解除暂停,并(重)启动引擎循环 + 唤醒。已在 running 且未暂停的任务:只剩 Run 里的一次
// Notify,近乎无副作用。用于「主 agent set_goals 新增目标」和「重跑 blocked 意图」两处。
//
// 为什么必须显式复活:planner/worker 循环的终态门(engine.go)会吞掉普通 notify——光改
// 图 + Notify 唤不醒已判完成的任务;重启后终态任务的 goroutine 也可能已不在,故还要 Run。
func (s *Server) reviveTask(t *Task) {
	if t == nil {
		return
	}
	if _, err := s.admitTask(t, "resume"); err != nil {
		log.Printf("[revive] task %s 恢复失败: %v", t.ID, err)
	}
}

// createGoals materializes the goal node(s) under the task root (rel objective).
// Decomposition is done ENTIRELY by the LLM (the project requires an LLM). There is
// no rule-based fallback splitter — it only ever produced garbage (shredded URLs,
// meaningless 2-way splits). If the LLM yields nothing (an error), the raw task goal
// is used verbatim as a single goal so the task still has something to judge against.
// Returns the seeded specs so callers can emit activity records for them.
// emit, when non-nil, is forwarded to DecomposeGoals so LLM steps are visible in the UI.
func (s *Server) createGoals(ctx context.Context, t *Task, emit func(db.Activity)) []goalSpec {
	res := s.createGoalsDetailed(ctx, t, emit)
	specs := make([]goalSpec, 0, len(res.Goals))
	for _, g := range res.Goals {
		specs = append(specs, goalSpec{Text: g.Text, VulnClass: g.VulnClass})
	}
	return specs
}

func (s *Server) createGoalsDetailed(ctx context.Context, t *Task, emit func(db.Activity)) agent.GoalDecomposeResult {
	if t == nil {
		return agent.GoalDecomposeResult{}
	}
	// Use the SAME LLM the task runs on (its pinned profile, else the active profile),
	// NOT agent.FromEnv() — the LLM is configured via the UI (DB profile), not env vars,
	// so FromEnv returned empty and every task silently fell back to the crude rule
	// splitter (which shredded URLs / made meaningless 2-way splits).
	var as *db.AssetStore
	if s.m != nil {
		as = s.m.Assets()
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	s.engine.BeginLLMCall(t.ID)
	goalRuntime := s.agentsForTask(t).runtime
	res := agent.DecomposeGoalsDetailed(ctx, goalRuntime, s.m.dir, t.Goal, t.Description, as, t.Store, taskID, goalRuntime.nonStreaming(), goalRuntime.maxTokens(), emit)
	s.engine.EndLLMCall(t.ID)
	cleaned := make([]agent.GoalSpec, 0, len(res.Goals))
	for _, g := range res.Goals {
		if strings.TrimSpace(g.Text) != "" {
			cleaned = append(cleaned, g)
		}
	}
	res.Goals = cleaned
	if len(res.Goals) == 0 {
		// No decomposed goals (LLM error / no provider): use the raw task goal verbatim
		// as a single goal so the task still has something to judge against. This is the
		// only path that writes here — decomposed goals are already persisted by the tool.
		if g := strings.TrimSpace(t.Goal); g != "" {
			log.Printf("[goals] task %s: LLM 目标拆解无产出，回退为「原始目标作为单目标」", t.ID)
			origin, _ := t.Store.OriginFactID()
			id, _ := t.Store.AddNode(db.KindGoal, map[string]any{"text": g}, 0, "open", "system", nil)
			if origin > 0 && id > 0 {
				if linkErr := t.Store.Link(origin, db.RelSpawns, id); linkErr != nil {
					log.Printf("[goals] task %s 关联兜底目标失败: %v", t.ID, linkErr)
				}
			}
			res.Goals = []agent.GoalSpec{{Text: g}}
		}
	}
	return res
}

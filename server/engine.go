package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zhixu/agent"
	"zhixu/db"
	"zhixu/intercept"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/jackc/pgx/v5/pgconn"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503,父exploration不存在)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error（provider/API 故障：LLM 层瞬时重试耗尽，或流已开始后中途断流）
// 收场的 work 不是「试过没做完」也不是真失败，而是外部抖动。默认把它当永久
// blocked 会白丢一条意图，所以这里对该终态额外重跑几次，每次之间退避一下，给
// provider 恢复的时间；重试期间若被暂停/终止/取消则立即让位给对应分支处理。
const (
	modelErrorRetries             = 2                // model_error 收场后额外重试的次数
	modelErrorRetryBackoff        = 3 * time.Second  // 每次重试前的退避
	rateLimitModelErrorRetries    = 4                // 429/4055 上游模型并发限流时的最少原地重试次数
	rateLimitBaseBackoff          = 5 * time.Second  // 429/4055 指数退避基数（5s → 10s → 20s → 40s）
	rateLimitMaxBackoff           = 45 * time.Second // 429/4055 单次退避上限
	rateLimitJitterMax            = 3 * time.Second  // 抖动上限，打散多 Worker 同秒重试惊群
	rateLimitMaxRequeuesPerIntent = 2                // 429/4055 原地重试耗尽后自动回队错峰的最大次数
	rateLimitRequeueCooldown      = 5 * time.Second  // 回队前本 Worker 主动冷却，降低并发压力
	workControlWaitTimeout        = 30 * time.Second
	intentStateTransitionAttempts = 4
	zombieIntentGrace             = 60 * time.Second
	zombieCheckInterval           = 60 * time.Second
)

var errWorkControlConflict = errors.New("work control conflict")

// retryableWorkerModelError excludes errors already handled by the task router,
// as well as deterministic quota/billing exhaustion and upstream auth/restriction
// errors (including Pi CLI errors that are not wrapped as *taskLLMError).
func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError &&
		!isTaskLLMRuntimeError(err) &&
		!isQuotaExhaustedError(err) &&
		!isUpstreamAuthOrRestrictedError(err)
}

// isLLMRateLimitError detects transient upstream LLM concurrency / rate-limit
// throttling (e.g. HTTP 429 / Code 4055 "Too many requests"), while strictly
// excluding real quota/billing exhaustion handled by task-llm failover.
func isLLMRateLimitError(err error) bool {
	if err == nil || isQuotaExhaustedError(err) {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"\"code\":4055",
		"code 4055",
		"too many requests",
		"rate limit",
		"rate_limit",
		"status 429",
		"429:",
		"overloaded",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// workerModelRetryAttempts returns how many outer replay attempts apply for the
// current model error. Respects explicit disable (maxRetries <= 0), and expands
// retries for transient 429/4055 rate-limit storms so concurrent workers can
// ride out short gateway concurrency windows.
func workerModelRetryAttempts(maxRetries int, rateLimited bool) int {
	if maxRetries <= 0 {
		return 0
	}
	if rateLimited && maxRetries < rateLimitModelErrorRetries {
		return rateLimitModelErrorRetries
	}
	return maxRetries
}

// workerModelRetryDelay computes the backoff before outer replay `attempt` (1-based).
// Non-rate-limit errors keep the configured flat backoff; 429/4055 rate limits
// apply exponential backoff (base * 2^(attempt-1), capped at 45s) plus jitter to
// desynchronize concurrent workers.
func workerModelRetryDelay(base time.Duration, attempt int, rateLimited bool, jitter time.Duration) time.Duration {
	if !rateLimited {
		return base
	}
	if base < rateLimitBaseBackoff {
		base = rateLimitBaseBackoff
	}
	if attempt < 1 {
		attempt = 1
	}
	d := base
	for i := 1; i < attempt; i++ {
		if d >= rateLimitMaxBackoff/2 {
			d = rateLimitMaxBackoff
			break
		}
		d *= 2
	}
	if d > rateLimitMaxBackoff {
		d = rateLimitMaxBackoff
	}
	if jitter > 0 {
		d += jitter
	}
	return d
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	m        *Manager
	debounce time.Duration

	bc *Broadcaster // live activity pub/sub (SSE)

	started  sync.Map // taskID -> bool, so Run is idempotent per task
	lastAct  sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	paused   sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	dropCnt  sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu sync.Mutex
	runtimes  map[string]*taskRuntime

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	// claimedWork tracks intents already claimed by a live worker goroutine before
	// registerWork installs its cancel handle, preventing EscalateWork from flipping
	// a live worker's intent back to 'open' during startup prep.
	workMu          sync.Mutex
	work            map[int64]*workExecution
	claimedWork     map[int64]bool
	pendingEscalate map[int64]bool

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]string

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	// 任务级超时(见 docs/任务级超时与收尾设计.md):
	settling            sync.Map // taskID -> bool, 任务已进入收尾时序(停止派/领新意图)
	deadline            sync.Map // taskID -> int64 unix, 绝对截止时刻(首次运行时盖章;0/缺省=不限)
	preDeadlineNotified sync.Map // taskID -> int64 deadlineUnix, 该截止时刻是否已触发终局前续时唤醒
	stamped             sync.Map // taskID -> bool, first_run_at 是否已盖章(本进程内只盖一次)
	inflight     sync.Map // taskID -> *int64, 在跑的 planner.Plan + worker.Execute 计数(用于 drain)
	coordStarted sync.Map // taskID -> bool, deadline 协调器是否已启动(Run/reload 去重)

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	workerResolve        func(t *Task, slot WorkerSlot) (*agent.Worker, error)
	slotState            sync.Map // task/slot -> slotAvailability
	slotPlans            sync.Map // task -> map[slot name]profile ID; immutable for a run
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness       func() bool
	proxyFailure    func(taskID string, err error)
	telemetry        sync.Map // intentID (int64) -> *intentTelemetry
	lastZombieCheck  sync.Map // taskID -> time.Time, throttles zombie running-intent sweeps
	lastQuotaReopen  sync.Map // taskID -> time.Time, throttles llm_quota blocked-intent reopens
	watchdogRestarts sync.Map // intentID (int64) -> int, automatic Watchdog recycle counter
	leaseRenewals    sync.Map // intentID (int64) -> int, progress-based timeout lease renewal counter
	hostCooldowns    sync.Map // taskID+"\x00"+host -> hostCooldownEntry, WAF/429 backoff per host
	dreamerStates      sync.Map // taskID -> dreamerTaskState, latest read-only Dreamer leads
	dreamerInFlight    sync.Map // taskID -> bool, single-flight guard for background Dreamer
	challengerStates   sync.Map // taskID -> challengerTaskState, barren-streak Blindspot Challenger cooldown
	challengerInFlight sync.Map // taskID -> bool, single-flight guard for Blindspot Challenger
	watchdogInterval     time.Duration
	plannerRetryBackoffs []time.Duration // nil = default plannerErrorRetryBackoffs
	onCoordinatorPaused  func(taskID string, consecutiveErrs int, reason string)
	onTaskTerminal       func(taskID, status, reason string)
	planRunner           func(ctx context.Context, t *Task, planner *agent.Planner, triggers []agent.TriggerEvent, emit func(db.Activity)) (bool, string, error)
	sameFamilyRotate     func(pinnedID int64) (int64, string)
	profileHealth        func(profileID int64) (open bool, until time.Time, lastErr string)
	deadlineExtender     func(taskID string, addSeconds int) (int64, int, int, error)
	deadlineExtMu        sync.Mutex
	deadlineExtCount     map[string]int // taskID -> per-task deadline extension call count (max 2)
	dreamerProvider       func() (llm.Provider, string)
	challengerProvider    func() (llm.Provider, string)
	autoVerifyEnabled     func() bool
	taskContainerReleaser func(taskID string)
}

type hostCooldownEntry struct {
	until  time.Time
	reason string
}

func hostCooldownKey(taskID, host string) string {
	return taskID + "\x00" + normalizeHostString(host)
}

func (e *Engine) setHostWAFCooldown(taskID, host string, d time.Duration, reason string) {
	h := normalizeHostString(host)
	if h == "" || d <= 0 {
		return
	}
	e.hostCooldowns.Store(hostCooldownKey(taskID, h), hostCooldownEntry{
		until:  time.Now().Add(d),
		reason: reason,
	})
}

func (e *Engine) isHostInWAFCooldown(taskID, host string, now time.Time) (bool, string) {
	h := normalizeHostString(host)
	if h == "" {
		return false, ""
	}
	v, ok := e.hostCooldowns.Load(hostCooldownKey(taskID, h))
	if !ok {
		return false, ""
	}
	entry := v.(hostCooldownEntry)
	if now.Before(entry.until) {
		return true, entry.reason
	}
	e.hostCooldowns.Delete(hostCooldownKey(taskID, h))
	return false, ""
}

// shouldSkipPlannerRound implements the Go-layer Quiet Gate: when active work
// is already running cleanly and no state-transition event or alarm fired,
// skip waking Planner (0 LLM calls / 0 tokens).
func shouldSkipPlannerRound(src string, triggers []agent.TriggerEvent, hasActiveIntent bool) bool {
	if !hasActiveIntent || src == "watchdog_retry" {
		return false
	}
	for _, ev := range triggers {
		switch ev.Kind {
		case "done", "finding", "probe_alert", "progress_checkin", "escalation_ladder",
			"goal", "hint", "goal_deleted", "goal_edited", "cancelled",
			"pre_deadline", "waf_cooldown", "revisit_triggered", "fact_fanout", "dreamer_advice",
			"verifier_chain_hint", "verifier_disproved":
			return false
		}
	}
	return len(triggers) == 0
}

func (e *Engine) SetProxyFailureHandler(fn func(string, error)) { e.proxyFailure = fn }
func (e *Engine) SetSameFamilyProfileResolver(fn func(pinnedID int64) (int64, string)) {
	e.sameFamilyRotate = fn
}
func (e *Engine) SetProfileHealthChecker(fn func(profileID int64) (bool, time.Time, string)) {
	e.profileHealth = fn
}
func (e *Engine) SetTaskContainerReleaser(fn func(taskID string)) {
	e.taskContainerReleaser = fn
}

type slotAvailability struct {
	available bool
	lastEmit  time.Time
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type workExecution struct {
	cancel context.CancelCauseFunc
	done   chan error
	action string // user action: pause | cancel
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancel(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// StopAll cancels and waits for all task runtime goroutines owned by the engine.
// Used during Server.Close so no background planner/worker goroutines outlive DB close.
func (e *Engine) StopAll() {
	if e == nil {
		return
	}
	e.execMu.Lock()
	for _, cancel := range e.execCancel {
		if cancel != nil {
			cancel(agent.AbortShutdown)
		}
	}
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	rts := make([]*taskRuntime, 0, len(e.runtimes))
	for _, rt := range e.runtimes {
		if rt != nil {
			rt.cancel()
			rts = append(rts, rt)
		}
	}
	e.runtimeMu.Unlock()
	for _, rt := range rts {
		rt.wg.Wait()
	}
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel()
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.preDeadlineNotified.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.clearDeadlineExtensions(taskID)
	e.slotPlans.Delete(taskID)
	e.lastZombieCheck.Delete(taskID)
	e.lastQuotaReopen.Delete(taskID)
	e.dreamerStates.Delete(taskID)
	e.dreamerInFlight.Delete(taskID)
	e.challengerStates.Delete(taskID)
	e.challengerInFlight.Delete(taskID)
	e.slotState.Range(func(key, _ any) bool {
		keyText, ok := key.(string)
		if ok && strings.HasPrefix(keyText, taskID+"/") {
			e.slotState.Delete(key)
		}
		return true
	})
	e.hostCooldowns.Range(func(key, _ any) bool {
		keyText, ok := key.(string)
		if ok && strings.HasPrefix(keyText, taskID+"\x00") {
			e.hostCooldowns.Delete(key)
		}
		return true
	})
	if e.taskContainerReleaser != nil {
		e.taskContainerReleaser(taskID)
	}
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndLLMCall(taskID string) {
	if v, ok := e.llmCalls.Load(taskID); ok {
		p := v.(*int64)
		if atomic.AddInt64(p, -1) <= 0 {
			atomic.StoreInt64(p, 0)
		}
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

func NewEngine(m *Manager) *Engine {
	return &Engine{m: m, debounce: 800 * time.Millisecond, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, claimedWork: map[int64]bool{}, pendingEscalate: map[int64]bool{},
		steerBox: map[int64][]string{},
		runtimes: map[string]*taskRuntime{}}
}

func (e *Engine) markIntentClaimed(intentID int64) {
	e.workMu.Lock()
	if e.claimedWork == nil {
		e.claimedWork = map[int64]bool{}
	}
	e.claimedWork[intentID] = true
	e.workMu.Unlock()
}

func (e *Engine) unmarkIntentClaimed(intentID int64) {
	e.workMu.Lock()
	delete(e.claimedWork, intentID)
	delete(e.pendingEscalate, intentID)
	e.workMu.Unlock()
}

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	if e.work == nil {
		e.work = map[int64]*workExecution{}
	}
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1)}
	escalateNow := e.pendingEscalate[intentID]
	delete(e.pendingEscalate, intentID)
	e.workMu.Unlock()
	if escalateNow {
		cancel(agent.AbortEscalateRelay)
	}
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	e.steerMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) { run.done <- err }
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 当前没有运行中的 work（可能已结束或未被领取）", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 正在执行 %s 操作", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state string) error {
	var lastErr error
	backoff := 200 * time.Millisecond
	for attempt := 1; attempt <= intentStateTransitionAttempts; attempt++ {
		changed, err := store.CompareAndSetIntentState(intentID, expected, state)
		if err == nil {
			if !changed {
				return fmt.Errorf("%w: 意图 %d 不再是 %s 状态", db.ErrIntentStateConflict, intentID, expected)
			}
			return nil
		}
		lastErr = err
		if attempt < intentStateTransitionAttempts {
			time.Sleep(backoff)
			backoff *= 2
		}
	}
	return lastErr
}

func (e *Engine) isIntentLiveInProcess(intentID int64) bool {
	e.workMu.Lock()
	_, liveWork := e.work[intentID]
	e.workMu.Unlock()
	if liveWork {
		return true
	}
	_, liveTelemetry := e.telemetry.Load(intentID)
	return liveTelemetry
}

func intentHasPersistedCompletion(store *db.ExplorationStore, intentID int64) bool {
	if store == nil {
		return false
	}
	if fids, err := store.FactsYielded(intentID); err == nil && len(fids) > 0 {
		return true
	}
	if acts, _, err := store.ActivityList(&intentID, 0, 200); err == nil {
		for i := range acts {
			if acts[i].Kind == "result" {
				return true
			}
		}
	}
	return false
}

// ReconcileZombieIntents detects DB intents stuck in state='running' that have
// no live in-process worker/telemetry handle (e.g. after a transient PG crash
// recovery caused the final state transition to fail) and reconciles them:
// intents that already persisted facts or a terminal result are settled to
// 'done', while unfinished orphans are returned to 'open' for re-claim.
func (e *Engine) ReconcileZombieIntents(t *Task, grace time.Duration) (reopened, closed int) {
	if t == nil || t.Store == nil {
		return 0, 0
	}
	staleIDs, err := t.Store.StaleRunningIntents(grace)
	if err != nil || len(staleIDs) == 0 {
		return 0, 0
	}
	for _, id := range staleIDs {
		if e.isIntentLiveInProcess(id) {
			continue
		}
		targetState := "open"
		msg := fmt.Sprintf("检测到意图 #%d 无存活 worker（疑似终态落库失败/僵尸 running），已自动回退为 open 等待重新领取", id)
		if intentHasPersistedCompletion(t.Store, id) {
			targetState = "done"
			msg = fmt.Sprintf("检测到意图 #%d 无存活 worker 但已产出结论/事实（疑似终态落库失败/僵尸 running），已自动收口为 done", id)
		}
		if err := transitionIntentState(t.Store, id, "running", targetState); err != nil {
			if !errors.Is(err, db.ErrIntentStateConflict) {
				log.Printf("[zombie-recovery] task %s 意图 #%d 回收为 %s 失败: %v", t.ID, id, targetState, err)
			}
			continue
		}
		if targetState == "done" {
			closed++
		} else {
			reopened++
		}
		iid := id
		log.Printf("[zombie-recovery] task %s %s", t.ID, msg)
		e.emitActivity(t, db.Activity{NodeID: &iid, Worker: "system", Kind: "text", Summary: msg, Detail: msg})
	}
	if reopened > 0 || closed > 0 {
		e.touch(t.ID)
		t.Notify()
	}
	return reopened, closed
}

func (e *Engine) reconcileZombieIntentsThrottled(t *Task) {
	if t == nil || e.IsPaused(t.ID) || e.IsDeleting(t.ID) {
		return
	}
	now := time.Now()
	if v, ok := e.lastZombieCheck.Load(t.ID); ok {
		if last, ok := v.(time.Time); ok && now.Sub(last) < zombieCheckInterval {
			return
		}
	}
	e.lastZombieCheck.Store(t.ID, now)
	e.ReconcileZombieIntents(t, zombieIntentGrace)
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("纠偏消息不能为空")
	}
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// SteerWorkByPlanner enforces a balanced guardrail on Planner's steer_work calls
// (human mainagent steering via SteerWork remains unrestricted):
//   - Allows concise cross-asset intel/constraint syncs up to plannerMaxSteersPerIntent (3)
//     per run, spaced at least plannerSteerCooldown (2m) apart.
//   - Blocks rapid-fire nagging and repeated micromanagement, redirecting Planner
//     to escalate_work (for unpinned fast models stuck on high-value leads) or
//     kill_work / NO_CHANGE.
func (e *Engine) SteerWorkByPlanner(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("纠偏消息不能为空")
	}
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	now := time.Now()
	if v, ok := e.telemetry.Load(intentID); ok {
		if tm, ok := v.(*intentTelemetry); ok && tm != nil {
			tm.mu.Lock()
			if tm.steerCount >= plannerMaxSteersPerIntent {
				pinned := tm.pinnedProfileID
				cnt := tm.steerCount
				tm.mu.Unlock()
				if pinned == 0 {
					return fmt.Errorf("意图 #%d 本次运行已通过 steer_work 纠偏 %d 次（已达上限）：请勿继续传纸条微操。若目标具高价值且已有正向原语但快模型打不穿，请直接调用 escalate_work(intent_id=%d, target_profile_id, reason) 原地换强模型接力；否则请 NO_CHANGE 放行或 kill_work 止损", intentID, cnt, intentID)
				}
				return fmt.Errorf("意图 #%d（已升档强模型）本次运行已通过 steer_work 纠偏 %d 次（已达上限）：请勿继续微操，直接 NO_CHANGE 放行、kill_work 止损或在 <planner_memo> 记 PARKED 释放算力", intentID, cnt)
			}
			if !tm.lastSteerAt.IsZero() && now.Sub(tm.lastSteerAt) < plannerSteerCooldown {
				rem := int((plannerSteerCooldown - now.Sub(tm.lastSteerAt)).Seconds())
				if rem < 1 {
					rem = 1
				}
				tm.mu.Unlock()
				return fmt.Errorf("意图 #%d 刚刚才收过 steer_work（冷却剩余约 %d 秒）：请合并要点、避免连续发纸条打断 Worker；若快模型持续打不穿请改用 escalate_work 原地升档", intentID, rem)
			}
			tm.steerCount++
			tm.lastSteerAt = now
			tm.mu.Unlock()
		}
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	msg := q[0]
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return msg, true
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// 它同时负责「空转回合」的续跑，见 Stop。
type steerHooks struct {
	inner harness.HookRunner
	drain func() (string, bool)
	// nudges 是本条意图已注入的空转续跑次数，上限 limit。指针:harness 持有的是
	// steerHooks 的值拷贝，计数必须共享同一份。
	nudges *atomic.Int64
	// limit 是空转续跑的次数上限，由 Engine.emptyTurnNudgeLimit() 从「空响应重试
	// 次数」解析而来。<=0 = 不介入(用户显式关掉了这层)。
	limit int
	// label 形如 "worker-1 · #42"，只用于日志。
	label string
}

// DrainSteer drains one queued Planner steer_work message (if any), allowing
// external Coding-Agent worker runtimes (e.g. pi --mode rpc) to forward live steers.
func (h steerHooks) DrainSteer() (string, bool) {
	if h.drain == nil {
		return "", false
	}
	return h.drain()
}

// 空转回合(只有思考、既无正文也无工具调用)续跑次数的默认值，与 SDK 空响应重试的
// 内置默认(norma/llm/openai.go 的 emptyResponseRetries)保持一致——两层共用同一个
// 旋钮，不配置时的行为也该对齐。解析见 Engine.emptyTurnNudgeLimit。
//
// 注意这个数是「一条意图的总量」，不是「连续几次」:harness 自身的 stopHookActive
// 已经限死了连续空转只推一次——推完那一轮若还是空转，Stop 钩子不会再被调到，run 直接
// 收场;只有真正发生过一次工具回合，配额才刷新(norma/harness/query.go:534)。所以这个
// 闸挡的是「工具 → 空转 → 推 → 工具 → 空转」这种病态循环，别让它把意图预算耗光。
const defaultEmptyTurnNudges = 2

// emptyTurnNudge 是空转回合注入的续跑指令。
//
// 这种回合在 harness 眼里是一次自然结束(stop_reason=end_turn 且无 tool_use)，五层
// LLM 重试一层都不适用——它不是错误，是模型「想完了但没动手」。SDK 的空响应重试也
// 够不着:它以「有没有 yield 过事件」判空，而思考增量本身就是事件(norma/llm/openai.go
// 的 SEThinkingDelta)，所以 thinking-only 不算空。何况那层是原样重发整个 prompt，
// 对这种由上下文形状决定的空转，重发只会让模型再想一遍。这里换成追加一条指令，让它
// 带着已经产出的思考继续，输入变了才有理由给出不同的行为。
const emptyTurnNudge = "【空转提醒】你上一轮只输出了思考过程，既没有给出正文回复，也没有调用任何工具，" +
	"这一轮等于没有产出。请直接执行你刚才想好的下一步：要么调用工具，要么给出结论文字。不要重复思考。"

// isThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call — i.e. the model spent the whole round thinking.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if msg, ok := h.drain(); ok {
		if strings.HasPrefix(msg, "[Watchdog]") {
			body := strings.TrimSpace(strings.TrimPrefix(msg, "[Watchdog]"))
			return true, "【Watchdog 保活纠偏】" + body +
				"\n（系统 Watchdog 检测到当前执行疑似卡死或重复循环；本次工具调用未执行，请先检查报错/状态并更换方法，勿原地重试。）", nil
		}
		return true, "【规划者实时纠偏】" + msg +
			"\n（这是规划者对本意图的即时指令；本次工具调用未执行，请据此调整下一步。若与你当前打算冲突，以此为准。）", nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop 在 guard 原有语义之上补一层「空转回合」续跑:模型只输出了思考、既没给正文
// 也没调工具时，harness 会把它当成自然结束并以空 summary 收场(query.go 的
// ReasonCompleted + asst.Text())，一条本来还没做完的意图就这样断在半路。此时注入
// 一条续跑指令，让模型带着已有思考接着走。
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// inner 已经决定硬停、或已经要注入自己的续跑消息 → 尊重它，不再叠加。
	// limit<=0 = 用户把「空响应重试次数」配成了 -1，即显式关掉这层。
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		log.Printf("[work %s] 空转回合(仅思考、无正文无工具)已达续跑上限 %d，放行收场", h.label, h.limit)
		return prevent, blocking, msg
	}
	log.Printf("[work %s] 空转回合(仅思考、无正文无工具)，注入续跑指令 (%d/%d)", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// KillWork cancels the in-flight work running intentID (planner's kill_work tool).
// The work's agent-core session honors ctx cancellation and aborts promptly.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// EscalateWork relays an existing intent in-place onto targetProfileID without
// deleting the intent or losing its workspace files. The strong model receives
// ONLY objective raw terminal/tool outputs and disk files (no weak-model
// subjective WORKPAD conclusions).
func (e *Engine) EscalateWork(t *Task, intentID, targetProfileID int64, reason string) error {
	if t == nil || t.Store == nil {
		return fmt.Errorf("任务探索图不可用")
	}
	prevID, state, err := t.Store.EscalateIntentModel(intentID, targetProfileID, reason)
	if err != nil {
		return err
	}
	e.workMu.Lock()
	run := e.work[intentID]
	claimed := e.claimedWork[intentID]
	if run == nil && claimed {
		if e.pendingEscalate == nil {
			e.pendingEscalate = map[int64]bool{}
		}
		e.pendingEscalate[intentID] = true
	}
	e.workMu.Unlock()
	if run != nil {
		run.cancel(agent.AbortEscalateRelay)
		log.Printf("[escalation] task %s 意图 #%d 正在运行，已发原地升档接力信号 (profile #%d -> #%d)", t.ID, intentID, prevID, targetProfileID)
		return nil
	}
	if claimed {
		log.Printf("[escalation] task %s 意图 #%d 正在启动领取，已登记原地升档接力信号 (profile #%d -> #%d)", t.ID, intentID, prevID, targetProfileID)
		return nil
	}
	requeue := func(curState string) error {
		switch curState {
		case "exhausted", "blocked", "stopped", "paused":
			if err := transitionIntentState(t.Store, intentID, curState, "open"); err != nil {
				return fmt.Errorf("意图 #%d 重新入队失败: %w", intentID, err)
			}
			log.Printf("[escalation] task %s 意图 #%d (%s->open) 原地升档接力入队 (profile #%d -> #%d)", t.ID, intentID, curState, prevID, targetProfileID)
			return nil
		case "open":
			log.Printf("[escalation] task %s 排队意图 #%d 已原地更新目标模型 (profile #%d -> #%d)", t.ID, intentID, prevID, targetProfileID)
			return nil
		default:
			return fmt.Errorf("意图 #%d 当前状态为 %s，无法原地升档接力", intentID, curState)
		}
	}
	if state == "running" {
		// DB says running and no local worker owns it: attempt CAS running->open;
		// if the worker finished right before we checked, re-read actual state.
		if err := transitionIntentState(t.Store, intentID, "running", "open"); err == nil {
			log.Printf("[escalation] task %s 僵尸运行意图 #%d (running->open) 原地升档接力入队 (profile #%d -> #%d)", t.ID, intentID, prevID, targetProfileID)
			return nil
		}
		if latest, gerr := t.Store.GetNode(intentID); gerr == nil && latest != nil {
			return requeue(latest.State)
		}
		return fmt.Errorf("意图 #%d 状态并发变更，重新入队失败", intentID)
	}
	return requeue(state)
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "执行中" forever, and
		// a lost 'result'/'round' record leaves the session with no summary ("无总结").
		// Everything needed to分析根因 goes into ONE error-level line: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK诊断查询失败(store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK诊断: store.expID=%d task.ExpID=%d exploration存在=%v 引用它的task数=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s 丢弃活动记录(该任务累计第 %d 条) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	return r
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s 写入第 %d 次重试成功 (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s 写入失败 (第 %d/3 次, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

func (e *Engine) SetWorkerResolver(fn func(t *Task, slot WorkerSlot) (*agent.Worker, error)) {
	e.workerResolve = fn
}

func (e *Engine) reportSlotAvailability(t *Task, slot WorkerSlot, err error) {
	key := t.ID + "/" + slot.Name
	now := time.Now()
	value, loaded := e.slotState.LoadOrStore(key, slotAvailability{available: err == nil, lastEmit: now})
	state := value.(slotAvailability)
	if err == nil {
		if loaded && !state.available {
			e.slotState.Store(key, slotAvailability{available: true, lastEmit: now})
			e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: fmt.Sprintf("%s 绑定的 LLM 配置 #%d 已恢复，可以继续领取任务", slot.Name, slot.ProfileID)})
		}
		return
	}
	if loaded && state.available {
		state.available = false
		state.lastEmit = now
		e.slotState.Store(key, state)
	} else if loaded && now.Sub(state.lastEmit) < 5*time.Minute {
		return
	} else {
		state = slotAvailability{available: false, lastEmit: now}
		e.slotState.Store(key, state)
	}
	summary := fmt.Sprintf("%s 绑定的 LLM 配置 #%d 不可用（已删除或配置无效），该会话暂停领取任务，不会回退到默认模型", slot.Name, slot.ProfileID)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: summary, Detail: err.Error()})
	log.Printf("[worker %s] task %s pinned profile #%d unavailable: %v", slot.Name, t.ID, slot.ProfileID, err)
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	slots, err := workerSlotsForTask(t, e.m.WorkerPools(), e.m.Workers())
	if err != nil {
		log.Printf("[engine] task %s worker pool invalid, using legacy workers: %v", t.ID, err)
		slots, _ = ExpandWorkerSlots(nil, workerCountForTask(t, e.m.Workers()))
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1+len(slots)+1)
	plan := make(map[string]int64, len(slots))
	for _, slot := range slots {
		plan[slot.Name] = slot.ProfileID
	}
	e.slotPlans.Store(t.ID, plan)
	e.deleteMu.RUnlock()
	e.touch(t.ID)
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	runTaskRoutine(rt, func(loopCtx context.Context) { e.watchdogLoop(loopCtx, t) })
	for _, slot := range slots {
		slot := slot
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, slot) })
	}
	e.startDeadlineCoordinator(ctx, t) // 任务级超时定时器(仅 timeout>0;去重)
	// 仅在「完全没有活动意图(open+running)」时才 kick 首轮规划。带种子意图的任务:种子已
	// 是 open,或已被上面刚起的 worker 抢先 claim 成 running——两种都算「有活干」,一律跳过
	// 首轮 planner,worker 直接领种子意图开跑,跑完由 NotifyDone/心跳唤醒 planner。
	// ⚠️ 不能用 Frontier(只数 open):worker 领取(open→running)与本检查存在竞态,会误 kick。
	// 重启自动恢复时也可能只剩 running 意图,同样应跳过。
	if has, _ := t.Store.HasActiveIntent(); !has {
		t.Notify() // kick the first planning round (acted on once LLM is ready)
	}
}

// workerSlotsForTask preserves an explicit task concurrency override. Tasks
// using the global default inherit its model pools and their pinned profiles.
func workerSlotsForTask(t *Task, pools []WorkerPool, global int) ([]WorkerSlot, error) {
	if t != nil && t.WorkerCount > 0 {
		return ExpandWorkerSlots(nil, workerCountForTask(t, global))
	}
	return ExpandWorkerSlots(pools, global)
}

func workerCountForTask(t *Task, global int) int {
	if t != nil && t.WorkerCount > 0 {
		// Direct database edits can bypass validation; cap those values so the
		// engine never starts more than the supported per-task worker count.
		if t.WorkerCount > db.MaxTaskWorkerCount {
			return db.MaxTaskWorkerCount
		}
		return t.WorkerCount
	}
	return global
}

// WorkerSlotCount returns the active worker concurrency provisioned for taskID
// (0 if the task has not been started by the engine yet).
func (e *Engine) WorkerSlotCount(taskID string) int {
	if v, ok := e.slotPlans.Load(taskID); ok {
		if plan, ok := v.(map[string]int64); ok {
			return len(plan)
		}
	}
	return 0
}

// plannerHeartbeatInterval 解析任务的 planner 心跳间隔：未设(<=0)走默认 600s(10min)，
// 显式指定但低于 60s 时抬到 MinPlanHeartbeatSeconds(60s)。
func plannerHeartbeatInterval(t *Task) time.Duration {
	sec := t.PlanHeartbeatSeconds
	if sec <= 0 {
		sec = db.DefaultPlanHeartbeatSeconds
	} else if sec < db.MinPlanHeartbeatSeconds {
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

func (e *Engine) plannerBackoff(consecutiveErrs int, normalInterval time.Duration) (time.Duration, bool, int) {
	backoffs := e.plannerRetryBackoffs
	if backoffs == nil {
		backoffs = plannerErrorRetryBackoffs
	}
	if consecutiveErrs <= 0 || consecutiveErrs > len(backoffs) {
		return 0, false, len(backoffs)
	}
	d := backoffs[consecutiveErrs-1]
	if normalInterval > 0 && d > normalInterval {
		d = normalInterval
	}
	return d, true, len(backoffs)
}

// pauseTaskForCoordinatorFailure explicitly pauses a task once the coordinator
// (Planner) exhausts consecutive retry backoffs instead of silently stalling on
// a 10-minute heartbeat loop. Terminal tasks are never modified.
func (e *Engine) pauseTaskForCoordinatorFailure(t *Task, consecutiveErrs int, lastErr error) {
	if t == nil || e.IsDeleting(t.ID) {
		return
	}
	if isTerminalStatus(t.lifecycleSnapshot().Status) {
		return
	}
	if e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		return
	}
	errText := "未知错误"
	if lastErr != nil && strings.TrimSpace(lastErr.Error()) != "" {
		errText = preview(lastErr.Error(), 240)
	}
	summary := fmt.Sprintf("协调者连续失败 %d 次（已耗尽自动退避重试），任务已明确暂停而非无声卡住；最后错误：%s", consecutiveErrs, errText)

	if e.m != nil && e.m.pg != nil {
		if err := e.m.ApplyTaskPauseOriginReason(t.ID, "paused_by_coordinator_failure", false); err != nil {
			// Task may have concurrently reached a terminal state or already paused;
			// re-check terminal before touching runtime state.
			if isTerminalStatus(e.m.TaskStatus(t.ID)) || isTerminalStatus(t.lifecycleSnapshot().Status) {
				return
			}
			log.Printf("[planner] task %s 协调者连续失败持久化暂停失败（仍安装引擎暂停栅栏）: %v", t.ID, err)
			t.updateLifecycle(func(state *taskLifecycleState) {
				if !isTerminalStatus(state.Status) {
					state.Paused = true
					state.PauseReason = "paused_by_coordinator_failure"
				}
			})
		}
	} else {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if !isTerminalStatus(state.Status) {
				state.Paused = true
				state.PauseReason = "paused_by_coordinator_failure"
			}
		})
	}
	e.Pause(t.ID, agent.AbortPausedByCoordinatorFailure)
	log.Printf("[planner] task %s %s", t.ID, summary)
	if t.Store != nil {
		e.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			IsError: true,
			Summary: summary,
			Detail:  summary,
		})
	} else if e.bc != nil {
		e.bc.Publish(t.ID, db.Activity{
			Worker:    "system",
			Kind:      "text",
			IsError:   true,
			Summary:   summary,
			Detail:    summary,
			CreatedAt: time.Now(),
		})
	}
	if e.onCoordinatorPaused != nil {
		e.onCoordinatorPaused(t.ID, consecutiveErrs, summary)
	}
}

// SetOnCoordinatorPaused installs a callback invoked when a task is paused due
// to consecutive coordinator/planner failures.
func (e *Engine) SetOnCoordinatorPaused(fn func(taskID string, consecutiveErrs int, reason string)) {
	e.onCoordinatorPaused = fn
}

// SetOnTaskTerminal installs a callback invoked when a task commits a terminal
// status ("done" or "timeout").
func (e *Engine) SetOnTaskTerminal(fn func(taskID, status, reason string)) {
	e.onTaskTerminal = fn
}

// Cancel only after this writer commits done. A post-commit refresh can
// return both won=true and an error. The committed state still wins.
func (e *Engine) completePlannerTask(id, reason string) {
	if e.m == nil {
		return
	}
	if isTerminalStatus(e.m.TaskStatus(id)) {
		log.Printf("[planner] task %s 已处于终态(%s)，忽略迟到的完成判定", id, e.m.TaskStatus(id))
		return
	}
	won, err := e.m.SetTaskStatusGuarded(id, "done")
	switch {
	case won:
		if err != nil {
			log.Printf("[planner] task %s 完成已提交，刷新状态失败: %v", id, err)
		}
		log.Printf("[planner] task %s 已完成: %s", id, reason)
		e.cancelExec(id, agent.AbortGoalMet)
		if e.onTaskTerminal != nil {
			e.onTaskTerminal(id, "done", reason)
		}
	case err != nil:
		log.Printf("[planner] task %s 完成未提交: %v", id, err)
	default:
		log.Printf("[planner] task %s 未取得终态写入权，保留原状态", id)
	}
}

// resetPlannerTimer 安全重臂一个可能已触发的 Timer(标准 Stop→drain→Reset 模式)。
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// 心跳定时器在 loop 入口臂 = 从任务 start 计时:即使是跳过首轮 planner 的 seed 任务
	// (Run 里 frontier 非空不 kick 首轮)、这里一直阻塞,心跳也会在「任务 start + interval」
	// 触发第一轮规划。之后每次唤醒(边沿/心跳)都重臂 = 距上次任意规划触发的时长。
	heartbeat := time.NewTimer(interval)
	defer heartbeat.Stop()

	// runRound 跑一轮规划(含 debounce 合并 + 各 guard)。返回本轮是否发生规划异常及其错误，
	// 供外层执行有限退避重试；连续失败耗尽后明确暂停任务，避免无声卡住。
	runRound := func(src string) (planFailed bool, planErr error) {
		// debounce: coalesce a burst of changes into one planning round
		timer := time.NewTimer(e.debounce)
	drain:
		for {
			select {
			case <-t.notify:
			case <-timer.C:
				break drain
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil && e.planRunner == nil {
			return false, nil // idle until LLM configured
		}
		if e.IsPaused(t.ID) {
			return false, nil // user-paused: don't plan
		}
		if e.IsDeleting(t.ID) {
			return false, nil
		}
		// terminal task (goals all met → done, or failed): the run is over. A
		// resume/nudge — e.g. auto-resume of the active task on restart — must NOT
		// re-plan (it would burn an LLM round and re-confirm a settled result).
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return false, nil
		}
		// 任务级超时收尾中:丢弃普通唤醒——worker 收尾写回、Resume 的 Notify 都不再
		// 触发常规规划轮;终局那一轮由协调器(settleTask)直接驱动,不走这里。
		if e.isSettling(t.ID) {
			return false, nil
		}
		if t.Store != nil {
			e.reconcileZombieIntentsThrottled(t)
			// goalless（人工直投）分支：任务已无 open 目标时 planner 不跑——跑了会重判
			// met→cancelExec 杀掉用户经主 agent 直投的意图。是否结束改由 frontier 决定：
			// 还有 open/running 意图 → 保持 running、静默等待；意图已全部跑干 → 落 done。
			// 整段纯 Go、不触发任何 LLM 调用，也不打规划轮 marker。
			if open, err := t.Store.HasOpenGoal(); err == nil && !open {
				t.drainTriggers() // 丢弃累积的 done/finding 触发，避免 goalless 长会话里无界增长
				if active, err := t.Store.HasActiveIntent(); err == nil && !active {
					// frontier 抽干且无在跑意图 → 收尾。用 Guarded 版做 CAS，避免踩到并发的
					// pause/delete/超时收尾的状态转换。
					if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
						log.Printf("[goalless] task %s 收尾落 done 失败: %v", t.ID, err)
					} else if won {
						e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
							Summary: "没有待处理目标或活动意图，任务结束"})
					}
				}
				return false, nil // goalless 分支永不进入 planner.Plan
			}
		}
		// Go-layer Quiet Gate: drain accumulated triggers after lifecycle guards;
		// if active work is running cleanly and no hard state-transition event or
		// alarm fired, skip this wake-up completely (0 LLM calls, 0 activity noise).
		triggers := t.drainTriggers()
		if t.Store != nil {
			if hasActive, err := t.Store.HasActiveIntent(); err == nil && shouldSkipPlannerRound(src, triggers, hasActive) {
				log.Printf("[planner] task %s quiet gate: active work healthy, skipping %s round", t.ID, src)
				return false, nil
			}
		}
		if !e.beginTaskOperation(t.ID) {
			return false, nil
		}
		defer e.decInflight(t.ID)
		if e.m != nil && e.m.pg != nil {
			if err := e.m.StartTaskRunSegment(t.ID); err != nil {
				log.Printf("[runtime] task %s start segment failed: %v", t.ID, err)
			}
			e.stampFirstRun(t) // 首次真正规划 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
		}
		e.touch(t.ID)
		emit := func(r db.Activity) {
			if r.Kind == "tool_result" && r.IsError && e.proxyFailure != nil && isGlobalProxyDialFailure(errors.New(r.Detail+" "+r.Summary)) {
				e.proxyFailure(t.ID, errors.New(r.Detail+" "+r.Summary))
			}
			if t.Store != nil {
				e.emitActivity(t, r)
			}
		}
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
		if ectx.Err() != nil || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
			return false, nil
		}
		log.Printf("[planner] task %s 规划中…(%s 触发)", t.ID, src)
		// round marker: each Plan() is one planner round; emit a boundary so the
		// UI can separate rounds in the transcript (kind='round').
		if t.Store != nil {
			e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
				Summary: fmt.Sprintf("第 %d 轮规划", e.nextPlannerRound(t.ID))})
		}
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		e.BeginLLMCall(t.ID)
		var met bool
		var reason string
		var err error
		if e.planRunner != nil {
			met, reason, err = e.planRunner(ectx, t, planner, triggers, emit)
		} else {
			met, reason, err = planner.Plan(ectx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, emit)
		}
		e.EndLLMCall(t.ID)
		// Late completion guard: never mutate an already terminal task.
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			e.touch(t.ID)
			return false, nil
		}
		switch {
		case err != nil && ectx.Err() == nil:
			log.Printf("[planner] task %s 规划出错: %v", t.ID, err)
			if e.proxyFailure != nil && isProxyFailure(err) {
				e.proxyFailure(t.ID, err)
			}
			planFailed = !e.IsPaused(t.ID) && !e.IsDeleting(t.ID) && !e.isSettling(t.ID) && !isTerminalStatus(t.lifecycleSnapshot().Status)
			planErr = err
		case met && err == nil && ectx.Err() == nil:
			e.completePlannerTask(t.ID, reason)
		default:
			log.Printf("[planner] task %s 规划完成", t.ID)
		}
		e.touch(t.ID)
		return planFailed, planErr
	}

	consecutivePlanErrs := 0
	for {
		var failed bool
		var planErr error
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			failed, planErr = runRound("edge") // worker 结束 / finding / kill / resume / seed 首轮
		case <-heartbeat.C:
			// 周期兜底:死锁兜底 + 唤醒去监督飞行中的 worker(steer/kill) + 周期复查。
			src := "heartbeat"
			if consecutivePlanErrs > 0 {
				src = "watchdog_retry"
			}
			failed, planErr = runRound(src)
		}
		nextWait := interval
		if failed {
			consecutivePlanErrs++
			if backoff, ok, total := e.plannerBackoff(consecutivePlanErrs, interval); ok {
				nextWait = backoff
				log.Printf("[watchdog] task %s planner 瞬时出错，%v 后自动重试 (%d/%d)",
					t.ID, nextWait, consecutivePlanErrs, total)
			} else {
				// Retries exhausted: explicitly pause the task with a clear reason
				// instead of silently stalling on a long heartbeat loop.
				e.pauseTaskForCoordinatorFailure(t, consecutivePlanErrs, planErr)
				consecutivePlanErrs = 0
			}
		} else {
			consecutivePlanErrs = 0
		}
		// 每次唤醒(边沿或心跳)后重臂心跳:任意规划触发都重算这段静置计时。
		resetPlannerTimer(heartbeat, nextWait)
	}
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, slot WorkerSlot) {
	name := slot.Name
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		var worker *agent.Worker
		var resolveErr error
		if slot.ProfileID > 0 {
			if e.profileHealth != nil && (e.m == nil || !e.m.LLMPoolBindFallback()) {
				if open, until, _ := e.profileHealth(slot.ProfileID); open {
					untilStr := ""
					if !until.IsZero() {
						untilStr = "（预计 " + until.Local().Format("2006-01-02 15:04") + " 恢复）"
					}
					resolveErr = fmt.Errorf("profile #%d 熔断冷却中%s，暂停抢占意图", slot.ProfileID, untilStr)
				}
			}
			if resolveErr == nil {
				if e.workerResolve == nil {
					resolveErr = errors.New("pinned worker resolver unavailable")
				} else {
					worker, resolveErr = e.workerResolve(t, slot)
					if worker == nil && resolveErr == nil {
						resolveErr = errors.New("pinned worker resolver returned no worker")
					}
				}
			}
			e.reportSlotAvailability(t, slot, resolveErr)
			if resolveErr != nil {
				worker = nil
			}
		} else {
			_, worker = e.snapshotFor(t)
		}
		if worker == nil {
			if sleepCtx(ctx, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // user-paused: don't claim/execute intents
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务超时收尾中:不再领新意图(在跑的自行收尾,协调器等其 drain)
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务已终态(done/failed/timeout):停止领取遗留意图,别在完成后空跑 frontier
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		claimed := e.runWorkerStep(ctx, t, name, worker)
		e.decInflight(t.ID)
		if !claimed {
			e.reconcileZombieIntentsThrottled(t)
			if sleepCtx(ctx, 800*time.Millisecond) {
				return
			}
		}
	}
}

// runWorkerStep claims one intent from the frontier and fully settles it via
// runIntent. Returns false when nothing was claimable. The pool worker loop is its
// only caller.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	intent := e.claimNext(t, name)
	if intent == nil {
		return false
	}
	e.markIntentClaimed(intent.ID)
	defer e.unmarkIntentClaimed(intent.ID)
	chosenWorker, pinnedID, blockedReason := e.resolveWorkerForIntent(t, name, intent, worker)
	if blockedReason != "" {
		iid := intent.ID
		if err := transitionIntentState(t.Store, intent.ID, "running", "blocked"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 熔断阻断落库 blocked 失败: %v", name, t.ID, intent.ID, err)
		}
		_ = t.Store.SetIntentStopReason(intent.ID, blockedReason)
		log.Printf("[worker %s] task %s 意图 #%d %s", name, t.ID, intent.ID, blockedReason)
		e.emitActivity(t, db.Activity{
			NodeID:  &iid,
			Worker:  name,
			Kind:    "result",
			IsError: true,
			Summary: blockedReason,
			Detail:  blockedReason,
		})
		e.touch(t.ID)
		t.NotifyDone(intent.ID)
		return true
	}
	if pinnedID > 0 {
		log.Printf("[worker %s] task %s 领取意图 #%d (pinned profile #%d)", name, t.ID, intent.ID, pinnedID)
	} else {
		log.Printf("[worker %s] task %s 领取意图 #%d", name, t.ID, intent.ID)
	}
	return e.runIntent(ctx, t, name, chosenWorker, intent, "", "")
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop (via runWorkerStep) and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message string) bool {
	targetHost, checkInMin := intentSchedulingMeta(intent)
	intentHosts := e.resolveIntentHosts(t, intent)
	if targetHost == "" && len(intentHosts) > 0 {
		targetHost = intentHosts[0]
	}
	priorCheckIns := db.IntentRuntimeInt(intent, "check_in_count")
	tm := e.beginIntentTelemetryWithMeta(t.ID, intent.ID, name, intentPinnedProfileID(intent), targetHost, checkInMin, priorCheckIns)
	if calls, _, _ := agent.IntentToolCallBudget(intent); calls > 0 {
		tm.setToolBudget(calls)
	}
	defer e.endIntentTelemetry(intent.ID)
	hasChatMessage := message != ""
	e.stampFirstRun(t) // 首次真正执行 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
	e.touch(t.ID)
	notifiedFanoutHosts := map[string]bool{}
	notifiedRevisits := map[string]bool{}
	emit := func(r db.Activity) {
		alerts, detail, wafTripped := tm.observeWithSignals(r)
		if len(alerts) > 0 {
			t.NotifyProbeAlert(intent.ID, alerts, detail)
		}
		if wafTripped && targetHost != "" {
			e.setHostWAFCooldown(t.ID, targetHost, wafDefaultCooldown, detail)
			t.NotifyWAFCooldown(intent.ID, targetHost, wafDefaultCooldown, detail)
		}
		// Only wake Planner for fact_fanout when insert_assets introduces a host
		// distinct from the running intent's targetHost and idle slots exist.
		if r.Kind == "tool_result" && !r.IsError && r.Tool == "insert_assets" && t.Store != nil {
			totalSlots := e.WorkerSlotCount(t.ID)
			if totalSlots >= 2 {
				running := len(e.RunningIntentTelemetryForPlanner(t.ID))
				if openCount, err := t.Store.CountOpenIntents(); err == nil {
					if idle := totalSlots - running - openCount; idle > 0 {
						newHost := e.distinctInsertedHost(t, r.Detail, r.Summary, targetHost, notifiedFanoutHosts)
						if newHost != "" {
							notifiedFanoutHosts[newHost] = true
							t.NotifyFactFanout(intent.ID, idle)
						}
					}
				}
			}
		}
		// Match newly persisted facts against parked decisions (Working Document when enabled, else PLANNER_MEMO.md).
		if r.Kind == "tool_result" && !r.IsError && (r.Tool == "record_fact" || r.Tool == "report_finding") && e.m != nil && strings.TrimSpace(e.m.dir) != "" {
			taskDir := filepath.Join(e.m.dir, "tasks", t.ID)
			factPayloadText := r.Summary + " " + r.Detail
			var hits []agent.MemoParkedEntry
			if agent.WorkingDocEnabled() && e.m.pg != nil {
				if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && tid > 0 {
					if parked, lerr := e.m.pg.ListWorkingDocParkedDecisions(ctx, tid); lerr == nil && len(parked) > 0 {
						hits = agent.MatchWorkingDocParkedConditions(parked, factPayloadText)
					}
				}
			}
			if len(hits) == 0 {
				hits = agent.MatchTaskParkedConditions(taskDir, factPayloadText)
			}
			if len(hits) > 0 {
				var notices []string
				for _, h := range hits {
					key := strings.ToLower(h.TargetID + "\x00" + h.Path)
					if notifiedRevisits[key] {
						continue
					}
					notifiedRevisits[key] = true
					notices = append(notices, fmt.Sprintf("%s（路径：%s，条件：%s）", h.TargetID, h.Path, h.RevisitCondition))
				}
				if len(notices) > 0 {
					t.NotifyRevisitTriggered("新事实命中挂起分支重开条件：" + strings.Join(notices, "；"))
				}
			}
			e.maybeTriggerDreamer(ctx, t)
		}
		if r.Kind == "tool_result" && r.IsError && e.proxyFailure != nil && isGlobalProxyDialFailure(errors.New(r.Detail+" "+r.Summary)) {
			e.proxyFailure(t.ID, errors.New(r.Detail+" "+r.Summary))
		}
		e.emitActivity(t, r)
	}
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 领取后回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	if err := e.m.StartTaskRunSegment(t.ID); err != nil {
		log.Printf("[runtime] task %s start segment failed: %v", t.ID, err)
	}
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel := context.WithCancelCause(ectx)
	e.registerWork(intent.ID, workCancel)
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	// nudges 有意建在 model_error 重跑循环之外:空转续跑的上限是「这条意图」的总量，
	// 重跑一轮不该把额度清零重来。
	hooks := steerHooks{
		inner:  t.Guard.Hooks(),
		drain:  func() (string, bool) { return e.drainSteer(iid) },
		nudges: &atomic.Int64{},
		limit:  e.emptyTurnNudgeLimit(),
		label:  label,
	}
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	var reason harness.TerminalReason
	var wrote agent.WriteCounts
	var err error
	if hasChatMessage {
		reason, wrote, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
	} else {
		reason, wrote, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
	}
	if err != nil && e.proxyFailure != nil && isProxyFailure(err) {
		e.proxyFailure(t.ID, err)
	}
	e.EndLLMCall(t.ID)
	// model_error 收场 → 额外重跑几次（退避后再试）。仅在意图仍属本 work、任务
	// 未暂停/未终止/未取消【且未进入收尾】时重试；否则让位给对应分支处理(收尾期不
	// 再重试,避免退避挤占其他 worker 的优雅收尾窗口)。
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	for attempt := 1; retryableWorkerModelError(reason, err) &&
		attempt <= workerModelRetryAttempts(maxRetries, isLLMRateLimitError(err)) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		rateLimited := isLLMRateLimitError(err)
		totalAttempts := workerModelRetryAttempts(maxRetries, rateLimited)
		var jitter time.Duration
		if rateLimited {
			jitter = time.Duration(rand.Int63n(int64(rateLimitJitterMax)))
		}
		delay := workerModelRetryDelay(retryBackoff, attempt, rateLimited, jitter)
		if rateLimited {
			log.Printf("[worker %s] task %s 意图 #%d 命中上游模型限流(429/4055)，退避 %v 后重试 (%d/%d)",
				name, t.ID, intent.ID, delay.Round(100*time.Millisecond), attempt, totalAttempts)
		} else {
			log.Printf("[worker %s] task %s 意图 #%d model_error 收场，%v 后重试 (%d/%d)",
				name, t.ID, intent.ID, delay, attempt, totalAttempts)
		}
		if sleepCtx(workCtx, delay) {
			break // 退避期间被取消（终止/暂停）→ 交给下方分支处理
		}
		e.BeginLLMCall(t.ID)
		if hasChatMessage {
			reason, wrote, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
		} else {
			reason, wrote, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
		}
		e.EndLLMCall(t.ID)
	}
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled (planner kill_work) while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	action, completeWork := e.detachWork(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if action == "pause" {
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 暂停状态落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已暂停", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 取消栅栏落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已停止，等待取消清理", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// if a pause or graceful process shutdown cancelled this run mid-flight,
	// return the intent to the frontier (open) so it is re-claimed on resume/restart
	// instead of getting stranded as 'blocked' — the worker will resume the prior
	// LLM conversation from its transcript with a re-sent mission brief.
	if ectx.Err() != nil && taskExecutionRequeueOnCancel(context.Cause(ectx)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 中断回退 open 失败: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// 任务超时收尾的硬兜底 cancel(非 pause、非 kill)取消了本 run → 归为 exhausted(已收尾),
	// 不要误标 blocked。此时 worker 通常已在 settlement 阶段把结果写回。
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "exhausted"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 超时收尾状态落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务超时收尾结束(exhausted)，写回 %s", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		return true
	}
	// 任务已进入终态（done/failed/timeout，无论本次是否先收到 cancel 信号）：
	// 迟到结果绝不改变任务终态、不续租、不再唤醒规划者；把迟到意图归为 stopped 即可。
	if isTerminalStatus(t.lifecycleSnapshot().Status) || (e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID))) {
		e.watchdogRestarts.Delete(intent.ID)
		e.leaseRenewals.Delete(intent.ID)
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态停止落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 迟到结果忽略（任务已终态），意图标记 stopped", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// In-place strong-model escalation relay: requeue the SAME intent to open
	// without deleting workspace files or emitting a false stopped/done wake.
	if errors.Is(workCause, agent.AbortEscalateRelay) {
		iid := intent.ID
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[escalation] task %s 意图 #%d 升档回退 open 失败: %v", t.ID, intent.ID, err)
		} else {
			msg := fmt.Sprintf("[Escalation] 意图 #%d 已原地移交强模型接力（高可信区交接工作目录真实文件与分层客观终端输出）", intent.ID)
			log.Printf("[escalation] task %s %s", t.ID, msg)
			e.emitActivity(t, db.Activity{NodeID: &iid, Worker: name, Kind: "text", Summary: msg, Detail: msg})
		}
		e.touch(t.ID)
		return true
	}
	// Logical loop/error-streak hard stop from Watchdog: do NOT silently replay
	// the exact same broken intent on the same model; mark exhausted with a clear
	// stop reason and wake Planner immediately so it can inspect WORKPAD and pivot.
	if errors.Is(workCause, agent.AbortWatchdogLoopStop) {
		iid := intent.ID
		reasonText := "Watchdog 检测到死循环或连续硬报错，已停止原地重试并移交规划者结合 WORKPAD 换正交角度/换模型"
		if err := transitionIntentState(t.Store, intent.ID, "running", "exhausted"); err != nil {
			log.Printf("[watchdog] task %s 意图 #%d 死循环收口 exhausted 失败: %v", t.ID, intent.ID, err)
		}
		_ = t.Store.SetIntentStopReason(intent.ID, reasonText)
		log.Printf("[watchdog] task %s 意图 #%d %s", t.ID, intent.ID, reasonText)
		e.emitActivity(t, db.Activity{NodeID: &iid, Worker: "watchdog", Kind: "text", IsError: true, Summary: "[Watchdog] " + reasonText, Detail: reasonText})
		e.touch(t.ID)
		t.NotifyDone(intent.ID)
		return true
	}
	// Recycled by zero-policy Watchdog (silent/infra hang): allow at most
	// watchdogMaxRestartsPerIntent durable automatic requeue, then escalate to
	// Planner as blocked.
	if errors.Is(workCause, agent.AbortWatchdogRecycle) {
		n := e.bumpWatchdogRestartWithPrior(intent.ID, db.IntentRuntimeInt(intent, "watchdog_restarts"))
		_ = t.Store.MergeIntentRuntimeMeta(intent.ID, map[string]any{"watchdog_restarts": n})
		iid := intent.ID
		if n <= watchdogMaxRestartsPerIntent {
			if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
				log.Printf("[watchdog] task %s 意图 #%d 自动重开回退失败: %v", t.ID, intent.ID, err)
			} else {
				msg := fmt.Sprintf("[Watchdog] 意图 #%d 静默挂死，已自动退回队列等待新 Worker 重发任务书接续 (%d/%d)", intent.ID, n, watchdogMaxRestartsPerIntent)
				log.Printf("[watchdog] task %s %s", t.ID, msg)
				e.emitActivity(t, db.Activity{NodeID: &iid, Worker: "watchdog", Kind: "text", Summary: msg, Detail: msg})
			}
			e.touch(t.ID)
			return true
		}
		if err := transitionIntentState(t.Store, intent.ID, "running", "blocked"); err != nil {
			log.Printf("[watchdog] task %s 意图 #%d 超限标记 blocked 失败: %v", t.ID, intent.ID, err)
		}
		msg := fmt.Sprintf("[Watchdog] 意图 #%d 静默自动重启已达上限(%d次)仍异常，标记 blocked 移交规划者处理", intent.ID, watchdogMaxRestartsPerIntent)
		log.Printf("[watchdog] task %s %s", t.ID, msg)
		e.emitActivity(t, db.Activity{NodeID: &iid, Worker: "watchdog", Kind: "text", IsError: true, Summary: msg, Detail: msg})
		e.touch(t.ID)
		t.NotifyDone(intent.ID)
		return true
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	if killed {
		e.watchdogRestarts.Delete(intent.ID)
		e.leaseRenewals.Delete(intent.ID)
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d planner 停止落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 被终止(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		t.Notify()
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
	}
	// Progress-based lease renewal: when a worker hits its per-run wall-clock
	// lease (ReasonTimeout) after persisting concrete graph progress (facts or
	// findings), requeue the same intent silently (do NOT wake Planner with an
	// empty-trigger fake heartbeat).
	priorRenewals := db.IntentRuntimeInt(intent, "lease_renewals")
	usedRenewals := e.leaseRenewalCount(intent.ID)
	if priorRenewals > usedRenewals {
		usedRenewals = priorRenewals
	}
	seedIntent := isSeedIntent(intent)
	hasFinding := wrote.Findings > 0
	if !hasFinding && tm != nil {
		tm.mu.Lock()
		hasFinding = tm.findingsWritten > 0
		tm.mu.Unlock()
	}
	if shouldRenewWorkerLease(reason, err, wrote, usedRenewals, e.isSettling(t.ID), e.taskDeadline(t), time.Now(), seedIntent, hasFinding) {
		maxRenewals := maxLeaseRenewalsFor(seedIntent, hasFinding)
		n := e.bumpLeaseRenewalWithPrior(intent.ID, priorRenewals)
		_ = t.Store.MergeIntentRuntimeMeta(intent.ID, map[string]any{"lease_renewals": n})
		if stateErr := transitionIntentState(t.Store, intent.ID, "running", "open"); stateErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 进账续租回退 open 失败: %v", name, t.ID, intent.ID, stateErr)
		} else {
			iid := intent.ID
			msg := fmt.Sprintf("[Lease] 意图 #%d 本轮租约有实质产出(%s)，已续租并重新入队，会话模式待启动时确定 (%d/%d)", intent.ID, wrote, n, maxRenewals)
			log.Printf("[worker %s] task %s %s", name, t.ID, msg)
			e.emitActivity(t, db.Activity{NodeID: &iid, Worker: name, Kind: "text", Summary: msg, Detail: msg})
			e.touch(t.ID)
			return true
		}
	}
	// Upstream LLM concurrency throttling (429/4055) is an infrastructure
	// capacity spike, NOT a target-site WAF block. After in-place exponential
	// retries are exhausted, requeue to open up to rateLimitMaxRequeuesPerIntent
	// times with a worker cooldown before ever marking the intent blocked.
	if err != nil && retryableWorkerModelError(reason, err) && isLLMRateLimitError(err) && !e.isSettling(t.ID) {
		priorRL := db.IntentRuntimeInt(intent, "llm_rl_requeues")
		if priorRL < rateLimitMaxRequeuesPerIntent {
			nextRL := priorRL + 1
			_ = t.Store.MergeIntentRuntimeMeta(intent.ID, map[string]any{"llm_rl_requeues": nextRL})
			if stateErr := transitionIntentState(t.Store, intent.ID, "running", "open"); stateErr == nil {
				iid := intent.ID
				msg := fmt.Sprintf("[LLM限流] 意图 #%d 命中上游模型 API 并发限流(429/4055，非目标站点 WAF)，已退回队列错峰续跑 (%d/%d)", intent.ID, nextRL, rateLimitMaxRequeuesPerIntent)
				log.Printf("[worker %s] task %s %s", name, t.ID, msg)
				e.emitActivity(t, db.Activity{NodeID: &iid, Worker: name, Kind: "text", Summary: msg, Detail: err.Error()})
				e.touch(t.ID)
				sleepCtx(ectx, rateLimitRequeueCooldown)
				return true
			}
		} else {
			_ = t.Store.SetIntentStopReason(intent.ID, "上游模型 API 并发限流(429/4055，非目标站点 WAF)，多次退避与回队重试均耗尽")
		}
	}
	// terminal分流：撞步数上限 ≠ 完成。max_turns→exhausted（规划者据此知道这个方向
	// 试过但没真正做完、需换角度，而非当成已覆盖永久跳过）；出错→blocked；正常→done。
	state := "done"
	switch {
	case err != nil:
		state = "blocked"
	case reason == harness.ReasonMaxTurns:
		state = "exhausted"
		log.Printf("[worker %s] intent %d 撞步数上限(exhausted)，本次写回 %s", name, intent.ID, wrote)
	case reason == harness.ReasonTimeout:
		state = "exhausted"
		log.Printf("[worker %s] intent %d 运行超时(exhausted)，收尾后写回 %s", name, intent.ID, wrote)
	}
	if state == "blocked" && isTaskLLMChainExhausted(err) {
		_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedLLMQuota)
	} else {
		if stateErr := transitionIntentState(t.Store, intent.ID, "running", state); stateErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态 %s 落库失败: %v", name, t.ID, intent.ID, state, stateErr)
		}
	}
	if state == "done" {
		e.watchdogRestarts.Delete(intent.ID)
	}
	e.leaseRenewals.Delete(intent.ID)
	log.Printf("[worker %s] task %s 意图 #%d 结束: %s (写回 %s)", name, t.ID, intent.ID, state, wrote)
	e.touch(t.ID)
	if e.maybePauseOnDeadTarget(ctx, t) {
		return true
	}
	e.maybeTriggerChallenger(ctx, t)
	t.NotifyDone(intent.ID) // results changed the graph -> wake the planner (with the just-finished intent id)
	return true
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is being deleted")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	owner := node.Owner
	var worker *agent.Worker
	if pinnedID := intentPinnedProfileID(node); pinnedID > 0 {
		if e.workerResolve == nil {
			return fmt.Errorf("意图指定的 LLM 配置 #%d 不可用：pinned worker resolver unavailable", pinnedID)
		}
		worker, err = e.workerResolve(t, WorkerSlot{Name: owner, ProfileID: pinnedID})
		if err != nil || worker == nil {
			if err == nil {
				err = errors.New("worker resolver returned no worker")
			}
			return fmt.Errorf("意图指定的 LLM 配置 #%d 不可用：%w", pinnedID, err)
		}
	}
	if worker == nil {
		if value, ok := e.slotPlans.Load(t.ID); ok {
			if plan, ok := value.(map[string]int64); ok {
				if profileID, pinned := plan[owner]; pinned && profileID > 0 {
					if e.workerResolve == nil {
						return fmt.Errorf("意图所属的 LLM 配置 #%d 不可用：pinned worker resolver unavailable", profileID)
					}
					worker, err = e.workerResolve(t, WorkerSlot{Name: owner, ProfileID: profileID})
					if err != nil || worker == nil {
						if err == nil {
							err = errors.New("worker resolver returned no worker")
						}
						return fmt.Errorf("意图所属的 LLM 配置 #%d 不可用：%w", profileID, err)
					}
				}
			}
		}
	}
	if worker == nil {
		_, worker = e.snapshotFor(t)
		if worker == nil {
			return fmt.Errorf("worker 尚未就绪")
		}
	}
	changed, err := t.Store.CompareAndSetIntentState(intentID, "paused", "running")
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图不再是 paused 状态", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // ownership of the admission passes to the goroutine
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(ctx, t, "chat", worker, node, requestID, agentMessage)
	}()
	return nil
}

func taskExecutionRequeueOnCancel(cause error) bool {
	return taskExecutionPaused(cause) || errors.Is(cause, agent.AbortShutdown)
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_schedule", "paused_by_user", "paused_by_orchestrator", "paused_by_proxy", "paused_by_coordinator_failure", "paused_by_target_unreachable", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "task_deleted":
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

// resolveIntentHosts collects normalized target hosts for WAF cooldown checks
// while skipping OOS/forbidden clauses and free-text summary chatter when
// structured non-IP hosts are already present.
func (e *Engine) resolveIntentHosts(t *Task, intent *db.Node) []string {
	if intent == nil {
		return nil
	}
	seen := map[string]bool{}
	var hosts []string
	addHost := func(raw string) {
		h := normalizeHostString(raw)
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	explicitHost, _ := intentSchedulingMeta(intent)
	addHost(explicitHost)

	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
		Summary  string  `json:"summary"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	if e.m != nil && e.m.assets != nil && t != nil && len(p.AssetIDs) > 0 {
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		if taskIDInt > 0 {
			ids := p.AssetIDs
			if len(ids) > 8 {
				ids = ids[:8]
			}
			if assets, err := e.m.assets.GetByIDsInScope(taskIDInt, ids); err == nil {
				for _, a := range assets {
					addHost(normalizeHostFromAsset(a))
				}
			}
		}
	}
	if p.Summary != "" {
		// Only mine free-text summary hosts when structured target_host / asset_ids
		// did not already provide a concrete non-IP hostname (or when a resolved
		// host is an origin IP that may pair with a Host: header domain in summary).
		needSummaryScan := len(hosts) == 0
		if !needSummaryScan {
			for _, h := range hosts {
				if net.ParseIP(h) != nil {
					needSummaryScan = true
					break
				}
			}
		}
		if needSummaryScan {
			for _, h := range agent.ExtractTargetHosts(p.Summary, 6) {
				addHost(h)
			}
		}
	}
	return hosts
}

func (e *Engine) resolveIntentHost(t *Task, intent *db.Node) string {
	if hosts := e.resolveIntentHosts(t, intent); len(hosts) > 0 {
		return hosts[0]
	}
	return ""
}

func (e *Engine) distinctInsertedHost(t *Task, detail, summary, currentHost string, already map[string]bool) string {
	raw := strings.TrimSpace(detail)
	if raw == "" {
		raw = strings.TrimSpace(summary)
	}
	if raw == "" {
		return ""
	}
	var res struct {
		Results []struct {
			ID int64 `json:"id"`
		} `json:"results"`
	}
	if json.Unmarshal([]byte(raw), &res) != nil || len(res.Results) == 0 {
		return ""
	}
	if e.m == nil || e.m.assets == nil || t == nil {
		return ""
	}
	taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
	if taskIDInt <= 0 {
		return ""
	}
	ids := make([]int64, 0, len(res.Results))
	for _, r := range res.Results {
		if r.ID > 0 {
			ids = append(ids, r.ID)
		}
	}
	if len(ids) == 0 {
		return ""
	}
	assets, err := e.m.assets.GetByIDsInScope(taskIDInt, ids)
	if err != nil {
		return ""
	}
	cur := normalizeHostString(currentHost)
	for _, a := range assets {
		h := normalizeHostFromAsset(a)
		if h == "" || h == cur || already[h] {
			continue
		}
		return h
	}
	return ""
}

func (e *Engine) claimNext(t *Task, name string) *db.Node {
	fr, _ := t.Store.Frontier(20)
	if len(fr) == 0 {
		return nil
	}
	now := time.Now()
	for _, in := range fr {
		hosts := e.resolveIntentHosts(t, in)
		cooled := false
		for _, h := range hosts {
			if c, _ := e.isHostInWAFCooldown(t.ID, h, now); c {
				cooled = true
				break
			}
		}
		if cooled {
			continue
		}
		if ok, _ := t.Store.ClaimIntent(in.ID, name); ok {
			return in
		}
	}
	return nil
}

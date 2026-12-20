package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
)

// Zero-policy Watchdog layer: owns purely mechanical liveness and recovery
// (stuck/looping worker warnings & recycles, zombie running-intent sweeps,
// quota-blocked intent auto-reopening, same-family key rotation, and planner
// transient-error retry backoff) so the Planner stays focused strictly on
// offensive/defensive tactics.
const (
	watchdogDefaultTick             = 30 * time.Second
	watchdogSoftIdleThreshold       = 5 * time.Minute
	watchdogHardIdleThreshold       = 10 * time.Minute
	watchdogHardLoopThreshold       = 10
	watchdogHardErrorThreshold      = 10
	watchdogPostWarningGrace        = 90 * time.Second
	watchdogMaxRestartsPerIntent    = 1 // 1 auto-requeue for pure silent/infra hang; logical loops hand straight to Planner
	watchdogQuotaReopenCooldown     = 60 * time.Second
	workerMaxLeaseRenewals          = 2 // max auto-renewals for finding-bearing intents (escalating / multi-flag wrap-up)
	workerNoFindingMaxLeaseRenewals = 1 // max auto-renewals for fact-only intents (prevents 40~60m silent spinning)
	workerMinRemainingForLeaseRenew = 90 * time.Second
)

var plannerErrorRetryBackoffs = []time.Duration{
	15 * time.Second,
	30 * time.Second,
	60 * time.Second,
}

func watchdogPlannerBackoff(consecutiveErrs int, normalInterval time.Duration) (time.Duration, bool) {
	if consecutiveErrs <= 0 || consecutiveErrs > len(plannerErrorRetryBackoffs) {
		return 0, false
	}
	d := plannerErrorRetryBackoffs[consecutiveErrs-1]
	if normalInterval > 0 && d > normalInterval {
		d = normalInterval
	}
	return d, true
}

func (e *Engine) watchdogTickDuration() time.Duration {
	if e.watchdogInterval > 0 {
		return e.watchdogInterval
	}
	return watchdogDefaultTick
}

func (e *Engine) bumpWatchdogRestart(intentID int64) int {
	return e.bumpWatchdogRestartWithPrior(intentID, 0)
}

func (e *Engine) bumpWatchdogRestartWithPrior(intentID int64, prior int) int {
	if prior < 0 {
		prior = 0
	}
	for {
		cur, loaded := e.watchdogRestarts.LoadOrStore(intentID, prior+1)
		if !loaded {
			return prior + 1
		}
		n := cur.(int)
		base := n
		if prior > base {
			base = prior
		}
		if e.watchdogRestarts.CompareAndSwap(intentID, n, base+1) {
			return base + 1
		}
	}
}

func (e *Engine) leaseRenewalCount(intentID int64) int {
	if cur, ok := e.leaseRenewals.Load(intentID); ok {
		return cur.(int)
	}
	return 0
}

func (e *Engine) bumpLeaseRenewal(intentID int64) int {
	return e.bumpLeaseRenewalWithPrior(intentID, 0)
}

func (e *Engine) bumpLeaseRenewalWithPrior(intentID int64, prior int) int {
	if prior < 0 {
		prior = 0
	}
	for {
		cur, loaded := e.leaseRenewals.LoadOrStore(intentID, prior+1)
		if !loaded {
			return prior + 1
		}
		n := cur.(int)
		base := n
		if prior > base {
			base = prior
		}
		if e.leaseRenewals.CompareAndSwap(intentID, n, base+1) {
			return base + 1
		}
	}
}

// isSeedIntent reports whether an intent was auto-seeded at task creation
// (seed_first_intent). Seed intents do not auto-renew leases so hard targets
// hand back to Planner promptly for multi-worker orthogonal fan-out.
func isSeedIntent(intent *db.Node) bool {
	if intent == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(intent.Origin), "seed") {
		return true
	}
	if len(intent.Payload) == 0 {
		return false
	}
	var p struct {
		Seed bool `json:"seed"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	return p.Seed
}

// maxLeaseRenewalsFor returns the per-intent automatic lease renewal cap:
//   - seed intents: 0 (must hand back to Planner after first bounded pass)
//   - normal intents with no finding yet: 1 (prevents 40~60m low-yield loops)
//   - finding-bearing intents: 2 (supports multi-flag / post-exploitation wrap-up)
func maxLeaseRenewalsFor(isSeed, hasFinding bool) int {
	if isSeed {
		return 0
	}
	if hasFinding {
		return workerMaxLeaseRenewals
	}
	return workerNoFindingMaxLeaseRenewals
}

// shouldRenewWorkerLease decides whether a worker intent that hit its per-run
// wall-clock lease (ReasonTimeout) should automatically renew and resume its
// warm transcript instead of ending as exhausted. Only non-seed intents that
// produced concrete graph progress (facts or findings) during the lease qualify,
// and renewals are bounded by maxLeaseRenewalsFor and remaining task deadline.
func shouldRenewWorkerLease(
	reason harness.TerminalReason,
	err error,
	wrote agent.WriteCounts,
	renewalsUsed int,
	settling bool,
	deadlineUnix int64,
	now time.Time,
	isSeed bool,
	hasFinding bool,
) bool {
	if err != nil || reason != harness.ReasonTimeout || settling {
		return false
	}
	maxRenewals := maxLeaseRenewalsFor(isSeed, hasFinding || wrote.Findings > 0)
	if maxRenewals <= 0 || renewalsUsed >= maxRenewals {
		return false
	}
	if wrote.Facts <= 0 && wrote.Findings <= 0 {
		return false
	}
	if deadlineUnix > 0 && time.Unix(deadlineUnix, 0).Sub(now) < workerMinRemainingForLeaseRenew {
		return false
	}
	return true
}

func (e *Engine) recycleWorkWithCause(intentID int64, cause error) bool {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return false
	}
	if cause == nil {
		cause = agent.AbortWatchdogRecycle
	}
	run.cancel(cause)
	return true
}

func (e *Engine) recycleWork(intentID int64) bool {
	return e.recycleWorkWithCause(intentID, agent.AbortWatchdogRecycle)
}

func (e *Engine) watchdogLoop(ctx context.Context, t *Task) {
	ticker := time.NewTicker(e.watchdogTickDuration())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			e.watchdogTick(t, now)
		}
	}
}

// watchdogTick performs one zero-policy health & recovery sweep for task t.
// Returns (warned, recycled, reopenedQuota) for deterministic testing and logs.
func (e *Engine) watchdogTick(t *Task, now time.Time) (warned, recycled, reopenedQuota int) {
	if t == nil || e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) {
		return 0, 0, 0
	}
	if isTerminalStatus(t.lifecycleSnapshot().Status) {
		return 0, 0, 0
	}

	// 1. Periodic zombie running-intent sweep (works even while all workers are busy).
	e.reconcileZombieIntentsThrottled(t)

	// 2. Live worker liveness / loop self-heal (audit once → hard recycle if still wedged).
	e.telemetry.Range(func(_, v any) bool {
		tm, ok := v.(*intentTelemetry)
		if !ok || tm == nil || tm.taskID != t.ID {
			return true
		}
		tm.mu.Lock()
		idleDur := now.Sub(tm.lastActAt)
		runDur := now.Sub(tm.startedAt)
		progressBase := tm.lastProgressAt
		if progressBase.IsZero() {
			progressBase = tm.startedAt
		}
		sinceProg := now.Sub(progressBase)
		checkInInterval := tm.checkInInterval
		if checkInInterval <= 0 {
			checkInInterval = effectiveCheckInInterval(0, tm.pinnedProfileID)
		}
		lastCheckIn := tm.lastCheckInAt
		toolCallsSinceProg := tm.toolCallsSinceProgress
		consecErrs := tm.consecutiveErrors
		repeats := tm.repeatedToolCalls
		factsWritten := tm.factsWritten
		findingsWritten := tm.findingsWritten
		pinnedProfileID := tm.pinnedProfileID
		warnedAt := tm.watchdogWarnedAt
		intentID := tm.intentID
		tm.mu.Unlock()

		// Stage 2: Hard stop split:
		// - Deep silence (>=10m) -> AbortWatchdogRecycle (bounded infra auto-requeue).
		// - Unbreakable loop/errors after grace -> AbortWatchdogLoopStop (hand straight to Planner as exhausted, no silent same-model replay).
		hardIdle := idleDur >= watchdogHardIdleThreshold
		hardLoop := !warnedAt.IsZero() && now.Sub(warnedAt) >= watchdogPostWarningGrace &&
			(repeats >= watchdogHardLoopThreshold || consecErrs >= watchdogHardErrorThreshold)
		if hardLoop {
			if e.recycleWorkWithCause(intentID, agent.AbortWatchdogLoopStop) {
				recycled++
			}
			return true
		}
		if hardIdle {
			if e.recycleWorkWithCause(intentID, agent.AbortWatchdogRecycle) {
				recycled++
			}
			return true
		}

		// Stage 1: Audit only. A probe may already have reported this condition.
		var reason string
		switch {
		case repeats >= probeRepeatedToolCallLimit:
			reason = fmt.Sprintf("检测到连续 %d 次完全相同的工具调用", repeats)
		case consecErrs >= probeHardConsecutiveErrCap && runDur >= probeMinWakeAgeForErrors:
			reason = fmt.Sprintf("检测到连续 %d 次非瞬时工具报错", consecErrs)
		case idleDur >= watchdogSoftIdleThreshold:
			reason = fmt.Sprintf("检测到已静默 %d 秒无新工具产出", int(idleDur.Seconds()))
		}
		if reason != "" && warnedAt.IsZero() {
			tm.mu.Lock()
			first := tm.watchdogWarnedAt.IsZero()
			if first {
				tm.watchdogWarnedAt = now
			}
			tm.mu.Unlock()
			if first {
				warned++
				log.Printf("[watchdog] task %s 意图 #%d: %s", t.ID, intentID, reason)
				if t.Store != nil {
					e.emitActivity(t, db.Activity{
						NodeID: &intentID, Worker: "watchdog", Kind: "text",
						Summary: "[Watchdog] " + reason + "，仅记录告警",
					})
				}
			}
		}

		// Stage 3 (Zero-Policy Progress Check-In Alarm): wake Planner purely as an
		// alarm clock whenever any running intent (fast or pinned, regardless of
		// prior finding count) goes checkInInterval without persisting new progress.
		// Planner owns 100% of the keep/steer/pivot/upgrade/downgrade/park decision.
		dueCheckIn := sinceProg >= checkInInterval &&
			(lastCheckIn.IsZero() || now.Sub(lastCheckIn) >= checkInInterval)
		if dueCheckIn {
			tm.mu.Lock()
			stillDue := now.Sub(func() time.Time {
				if !tm.lastProgressAt.IsZero() {
					return tm.lastProgressAt
				}
				return tm.startedAt
			}()) >= checkInInterval && (tm.lastCheckInAt.IsZero() || now.Sub(tm.lastCheckInAt) >= checkInInterval)
			if stillDue {
				tm.lastCheckInAt = now
				tm.checkInCount++
				cnt := tm.checkInCount
				tm.mu.Unlock()
				if t.Store != nil {
					_ = t.Store.MergeIntentRuntimeMeta(intentID, map[string]any{"check_in_count": cnt})
				}
				tierTag := "默认快模型"
				if pinnedProfileID > 0 {
					tierTag = fmt.Sprintf("pinned#%d", pinnedProfileID)
				}
				detail := fmt.Sprintf("第 %d 次复查闹钟：%s 已运行 %d 分钟，距上次新进展已 %d 分钟（期间工具调用 %d 次、累计事实 %d 条、累计发现 %d 条）",
					cnt, tierTag, int(runDur.Minutes()), int(sinceProg.Minutes()), toolCallsSinceProg, factsWritten, findingsWritten)
				log.Printf("[watchdog] task %s 意图 #%d 触发无进展复查闹钟 (%s)", t.ID, intentID, detail)
				t.NotifyProgressCheckIn(intentID, detail)
			} else {
				tm.mu.Unlock()
			}
		}
		return true
	})

	// 3. Auto-reopen llm_quota-blocked intents once provider health recovers.
	if t.Store != nil && e.ReadyFor(t) {
		if last, ok := e.lastQuotaReopen.Load(t.ID); !ok || now.Sub(last.(time.Time)) >= watchdogQuotaReopenCooldown {
			e.lastQuotaReopen.Store(t.ID, now)
			if n, err := t.Store.ReopenIntentsByBlockedReason(db.IntentBlockedLLMQuota); err == nil && n > 0 {
				reopenedQuota = int(n)
				msg := fmt.Sprintf("[Watchdog] LLM 配额/链路已恢复，自动重开 %d 条被限流阻塞的意图", n)
				log.Printf("[watchdog] task %s %s", t.ID, msg)
				e.emitActivity(t, db.Activity{Worker: "watchdog", Kind: "text", Summary: msg, Detail: msg})
			}
		}
	}
	return warned, recycled, reopenedQuota
}

// sameFamilyHealthyProfile returns a healthy backup profile in the same model
// family (exact model match first, then same family prefix) when pinnedID is
// currently circuit-broken in s.llmHealth. Returns (0, "") when pinnedID is
// healthy or no same-family replacement exists.
func (s *Server) sameFamilyHealthyProfile(pinnedID int64) (int64, string) {
	if s == nil || s.m == nil || s.m.pg == nil || s.llmHealth == nil || pinnedID <= 0 {
		return 0, ""
	}
	if !s.llmHealth.IsOpen(pinnedID) {
		return 0, ""
	}
	target, err := s.m.pg.ProfileByID(pinnedID)
	if err != nil || target == nil {
		return 0, ""
	}
	all, err := s.m.pg.ListProfiles()
	if err != nil {
		return 0, ""
	}
	return selectSameFamilyHealthy(target, all, s.llmHealth.IsOpen)
}

func selectSameFamilyHealthy(target *db.LLMProfile, candidates []*db.LLMProfile, isTripped func(int64) bool) (int64, string) {
	if target == nil {
		return 0, ""
	}
	wantModel := strings.ToLower(strings.TrimSpace(target.Model))
	wantFam := modelFamilyPrefix(wantModel)
	if wantModel == "" {
		return 0, ""
	}
	var familyMatch *db.LLMProfile
	for _, p := range candidates {
		if p == nil || p.ID == target.ID || p.PoolExclude || p.Format == "jev" || strings.TrimSpace(p.APIKey) == "" {
			continue
		}
		if isTripped != nil && isTripped(p.ID) {
			continue
		}
		m := strings.ToLower(strings.TrimSpace(p.Model))
		if m == wantModel {
			return p.ID, p.Name + "/" + p.Model
		}
		if familyMatch == nil && wantFam != "" && modelFamilyPrefix(m) == wantFam {
			familyMatch = p
		}
	}
	if familyMatch != nil {
		return familyMatch.ID, familyMatch.Name + "/" + familyMatch.Model
	}
	return 0, ""
}

// modelFamilyPrefix extracts the model family key (e.g. "glm-5" from "glm-5.3",
// "deepseek-v4" from "deepseek-v4.1-flash", "claude-sonnet" from "claude-sonnet-4-6")
// so key rotation prefers same-family backup keys before crossing vendors.
func modelFamilyPrefix(model string) string {
	model = strings.ToLower(strings.TrimSpace(model))
	if model == "" {
		return ""
	}
	// Strip optional provider prefix like "openai/gpt-5".
	if idx := strings.LastIndex(model, "/"); idx >= 0 && idx+1 < len(model) {
		model = model[idx+1:]
	}
	parts := strings.Split(model, "-")
	if len(parts) == 1 {
		return parts[0]
	}
	second := parts[1]
	if dot := strings.IndexByte(second, '.'); dot > 0 {
		second = second[:dot]
	}
	return parts[0] + "-" + second
}

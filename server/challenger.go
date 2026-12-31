package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"zhixu/agent"
	"zhixu/db"
	"zhixu/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

const (
	challengerMinBarrenStreak       = 3
	challengerCooldownConcluded     = 3
	challengerMinFindingslessWindow = 12
	challengerWindowCooldown        = 10
	challengerMinInterval           = 90 * time.Second
)

type challengerTaskState struct {
	lastRunAt           time.Time
	lastConcluded       int
	lastWindowConcluded int
}

// shouldTriggerChallenger decides whether a task should launch Blindspot
// Challenger from either the primary barren_streak rule (>=3 consecutive
// non-productive intents, cooldown >=3 concluded) or the fallback
// findingsless_window rule (>=12 consecutive concluded intents with 0 new
// findings, independent >=10 concluded cooldown so high-WAF targets never spin).
func shouldTriggerChallenger(report db.BarrenStreakReport, prev challengerTaskState) (bool, string) {
	if report.BarrenStreak >= challengerMinBarrenStreak &&
		report.TotalConcluded-prev.lastConcluded >= challengerCooldownConcluded {
		return true, "barren_streak"
	}
	if report.FindingslessTrailing >= challengerMinFindingslessWindow &&
		report.TotalConcluded-prev.lastConcluded >= challengerWindowCooldown &&
		report.TotalConcluded-prev.lastWindowConcluded >= challengerWindowCooldown {
		return true, "findingsless_window"
	}
	return false, ""
}

func hasOnlyClosedExplicitGoals(ts *db.ExplorationStore) bool {
	if ts == nil {
		return false
	}
	goals, err := ts.ListByKind(db.KindGoal, 100)
	if err != nil || len(goals) == 0 {
		return false
	}
	for _, g := range goals {
		if g != nil && g.State == "open" {
			return false
		}
	}
	return true
}

// SetChallengerProvider wires the LLM provider used for automatic Blindspot
// Challenger audits when barren_streak reaches threshold.
func (e *Engine) SetChallengerProvider(fn func() (llm.Provider, string)) {
	e.challengerProvider = fn
}

// maybeTriggerChallenger checks the task's graph-level barren_streak after an
// intent concludes and launches a single-flight async Blindspot Challenger
// audit when >= 3 consecutive intents yielded neither findings nor positive facts.
func (e *Engine) maybeTriggerChallenger(ctx context.Context, t *Task) {
	if t == nil || t.Store == nil {
		return
	}
	provFn := e.challengerProvider
	if provFn == nil {
		return
	}
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) || (e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID))) {
		return
	}

	now := time.Now()
	var prev challengerTaskState
	if v, ok := e.challengerStates.Load(t.ID); ok {
		prev, _ = v.(challengerTaskState)
	}
	if !prev.lastRunAt.IsZero() && now.Sub(prev.lastRunAt) < challengerMinInterval {
		return
	}

	if hasOnlyClosedExplicitGoals(t.Store) {
		return
	}

	report, err := t.Store.ComputeBarrenStreak()
	if err != nil {
		return
	}
	if ok, _ := shouldTriggerChallenger(report, prev); !ok {
		return
	}
	if _, loaded := e.challengerInFlight.LoadOrStore(t.ID, true); loaded {
		return
	}
	if !e.beginTaskOperation(t.ID) {
		e.challengerInFlight.Delete(t.ID)
		return
	}
	runCtx := e.execContextFor(ctx, t.ID)
	go func() {
		defer e.decInflight(t.ID)
		defer e.challengerInFlight.Delete(t.ID)
		e.runChallengerOnce(runCtx, t, provFn, report)
	}()
}

func (e *Engine) runChallengerOnce(ctx context.Context, t *Task, provFn func() (llm.Provider, string), report db.BarrenStreakReport) {
	if ctx.Err() != nil || e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) || (e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID))) {
		return
	}
	prov, model := provFn()
	if prov == nil {
		return
	}
	taskIDInt, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskIDInt <= 0 {
		return
	}
	var (
		as      *db.AssetStore
		workDir string
	)
	if e.m != nil {
		as = e.m.Assets()
		workDir = e.m.dir
	}

	triggerReason := "barren_streak"
	triggerBanner := fmt.Sprintf("[Challenger] 检测到连续 %d 条停滞意图（barren_streak=%d），启动盲点破局审计", report.BarrenStreak, report.BarrenStreak)
	if report.BarrenStreak < challengerMinBarrenStreak && report.FindingslessTrailing >= challengerMinFindingslessWindow {
		triggerReason = "findingsless_window"
		triggerBanner = fmt.Sprintf("[Challenger] 检测到连续 %d 条完结意图零新漏洞（findingsless_trailing=%d，barren_streak=%d），启动兜底盲点破局审计",
			report.FindingslessTrailing, report.FindingslessTrailing, report.BarrenStreak)
	}
	e.emitActivity(t, db.Activity{
		Worker:  "challenger",
		Kind:    "text",
		Summary: triggerBanner,
	})

	ch := agent.Challenger{
		Provider: prov,
		Model:    model,
		WorkDir:  workDir,
		RunningTelemetry: func() []agent.IntentTelemetryInfo {
			return e.RunningIntentTelemetryForPlanner(t.ID)
		},
	}
	chCtx := llmrec.WithTaskID(llmrec.WithWorker(ctx, "challenger"), t.ID)
	if t.Store != nil {
		chCtx = llmrec.WithExplorationID(transcript.WithSessionID(chCtx, fmt.Sprintf("exp%d-challenger", t.Store.ID())), t.Store.ID())
	}
	res, runErr := ch.Run(chCtx, taskIDInt, as, t.Store, report, func(a db.Activity) {
		if !e.IsDeleting(t.ID) {
			e.emitActivity(t, a)
		}
	})
	if e.IsDeleting(t.ID) || (e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID))) {
		return
	}
	var prev challengerTaskState
	if v, ok := e.challengerStates.Load(t.ID); ok {
		prev, _ = v.(challengerTaskState)
	}
	nextState := challengerTaskState{
		lastRunAt:           time.Now(),
		lastConcluded:       report.TotalConcluded,
		lastWindowConcluded: prev.lastWindowConcluded,
	}
	if triggerReason == "findingsless_window" {
		nextState.lastWindowConcluded = report.TotalConcluded
	}
	e.challengerStates.Store(t.ID, nextState)
	if runErr != nil {
		log.Printf("[challenger] task %s audit failed: %v", t.ID, runErr)
		return
	}
	if res == nil {
		return
	}
	mutated := len(res.SupersededIDs) > 0 || len(res.ChallengedFactIDs) > 0 || len(res.OpenedIntentIDs) > 0
	summary := fmt.Sprintf("[Challenger] 审计完成：抽查 %d 处一手证据，淘汰 %d 条毒 Fact，复核 %d 条，新开 %d 条正交破局意图",
		len(res.PeekedTargets), len(res.SupersededIDs), len(res.ChallengedFactIDs), len(res.OpenedIntentIDs))
	e.emitActivity(t, db.Activity{
		Worker:  "challenger",
		Kind:    "text",
		Summary: summary,
		Detail:  res.Summary,
	})
	if mutated {
		log.Printf("[challenger] task %s %s", t.ID, summary)
		if len(res.SupersededIDs) > 0 && agent.WorkingDocEnabled() && e.m != nil && e.m.pg != nil && taskIDInt > 0 {
			if stale, serr := e.m.pg.ListWorkingDocNeedsReview(ctx, taskIDInt); serr == nil && len(stale) > 0 {
				keys := make([]string, 0, len(stale))
				for _, item := range stale {
					keys = append(keys, fmt.Sprintf("%s(%s)", item.Key, item.Status))
				}
				t.NotifyDocReviewRequired(fmt.Sprintf("Challenger 淘汰节点 %v 影响工作文档条目：%s", res.SupersededIDs, strings.Join(keys, "、")))
			}
		}
		e.touch(t.ID)
		t.Notify()
	}
}

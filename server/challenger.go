package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"time"

	"zhixu/agent"
	"zhixu/db"
	"zhixu/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

const (
	challengerMinBarrenStreak   = 3
	challengerCooldownConcluded = 3
	challengerMinInterval       = 90 * time.Second
)

type challengerTaskState struct {
	lastRunAt     time.Time
	lastConcluded int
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

	report, err := t.Store.ComputeBarrenStreak()
	if err != nil {
		return
	}
	if report.BarrenStreak < challengerMinBarrenStreak {
		return
	}
	if report.TotalConcluded-prev.lastConcluded < challengerCooldownConcluded {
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

	e.emitActivity(t, db.Activity{
		Worker:  "challenger",
		Kind:    "text",
		Summary: fmt.Sprintf("[Challenger] 检测到连续 %d 条停滞意图（barren_streak=%d），启动盲点破局审计", report.BarrenStreak, report.BarrenStreak),
	})

	ch := agent.Challenger{
		Provider: prov,
		Model:    model,
		WorkDir:  workDir,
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
	e.challengerStates.Store(t.ID, challengerTaskState{
		lastRunAt:     time.Now(),
		lastConcluded: report.TotalConcluded,
	})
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
		e.touch(t.ID)
		t.Notify()
	}
}

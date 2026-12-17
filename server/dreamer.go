package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

const (
	dreamerMinNewFacts   = 6
	dreamerRunCooldown   = 10 * time.Minute
	dreamerMaxFacts      = 28
	dreamerMaxActivities = 16
	dreamerMaxAssets     = 12
	dreamerMaxStalled    = 8
	dreamerWindowMaxByte = 22 * 1024
)

type dreamerTaskState struct {
	lastRunAt     time.Time
	lastFactCount int
	proposals     []agent.DreamerProposal
}

func dreamerBackgroundEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_DREAMER_ENABLED")))
	if v == "0" || v == "false" || v == "off" || v == "no" {
		return false
	}
	return true
}

// SetDreamerProvider wires the cheap/fast LLM provider used for low-frequency
// background cross-asset synthesis (Dreamer).
func (e *Engine) SetDreamerProvider(fn func() (llm.Provider, string)) {
	e.dreamerProvider = fn
}

// DreamerProposalsForTask returns the latest citation-verified background
// synthesis proposals for taskID (nil if none).
func (e *Engine) DreamerProposalsForTask(taskID string) []agent.DreamerProposal {
	v, ok := e.dreamerStates.Load(taskID)
	if !ok {
		return nil
	}
	st, ok := v.(dreamerTaskState)
	if !ok || len(st.proposals) == 0 {
		return nil
	}
	out := make([]agent.DreamerProposal, len(st.proposals))
	copy(out, st.proposals)
	return out
}

// maybeTriggerDreamer runs an asynchronous, single-flight, bounded-budget
// Dreamer synthesis pass once enough new facts accumulate and cooldown passes.
func (e *Engine) maybeTriggerDreamer(ctx context.Context, t *Task) {
	if !dreamerBackgroundEnabled() || t == nil || t.Store == nil || e.dreamerProvider == nil {
		return
	}
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) {
		return
	}
	now := time.Now()
	var prev dreamerTaskState
	if v, ok := e.dreamerStates.Load(t.ID); ok {
		prev, _ = v.(dreamerTaskState)
	}
	if !prev.lastRunAt.IsZero() && now.Sub(prev.lastRunAt) < dreamerRunCooldown {
		return
	}
	facts, err := t.Store.ListByKind(db.KindFact, 120)
	if err != nil {
		return
	}
	confirmedCount := 0
	for _, f := range facts {
		if f != nil && f.State == db.StateFactConfirmed {
			confirmedCount++
		}
	}
	if confirmedCount-prev.lastFactCount < dreamerMinNewFacts {
		return
	}
	if _, loaded := e.dreamerInFlight.LoadOrStore(t.ID, true); loaded {
		return
	}
	go func() {
		defer e.dreamerInFlight.Delete(t.ID)
		e.runDreamerOnce(ctx, t, facts, confirmedCount)
	}()
}

func (e *Engine) runDreamerOnce(ctx context.Context, t *Task, facts []*db.Node, confirmedCount int) {
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) {
		return
	}
	prov, _ := e.dreamerProvider()
	if prov == nil {
		return
	}
	taskIDInt, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskIDInt <= 0 {
		return
	}
	var as *db.AssetStore
	if e.m != nil {
		as = e.m.Assets()
	}
	snap := buildDreamerSnapshotWithContext(taskIDInt, facts, t.Store, as)
	if len(snap.Sources) == 0 {
		return
	}
	review, _, err := (agent.Dreamer{Enabled: true, Provider: prov}).Reflect(ctx, snap)
	if err != nil {
		log.Printf("[dreamer] task %s background reflection skipped/error: %v", t.ID, err)
		// Stamp cooldown even on transient parse errors to avoid hot retry loops.
		e.dreamerStates.Store(t.ID, dreamerTaskState{
			lastRunAt:     time.Now(),
			lastFactCount: confirmedCount,
			proposals:     e.DreamerProposalsForTask(t.ID),
		})
		return
	}
	var props []agent.DreamerProposal
	if review != nil {
		props = review.Proposals
	}
	e.dreamerStates.Store(t.ID, dreamerTaskState{
		lastRunAt:     time.Now(),
		lastFactCount: confirmedCount,
		proposals:     props,
	})
	if len(props) == 0 {
		return
	}
	var actionable []string
	for _, p := range props {
		switch p.Kind {
		case "chain_upgrade_advice", "cross_subdomain_transfer", "chain_gap_diagnosis", "stalled_pivot_advice":
			actionable = append(actionable, fmt.Sprintf("[%s] %s", p.Kind, p.Text))
		case "cross_asset_relation":
			if p.Relation == "contradicts" || p.Relation == "chains_with" {
				actionable = append(actionable, fmt.Sprintf("[%s:%s] %s", p.Kind, p.Relation, p.Text))
			}
		}
	}
	if len(actionable) > 0 {
		summary := strings.Join(actionable, "；")
		log.Printf("[dreamer] task %s 产出 %d 条跨资产合成线索 (%d 条可行动)", t.ID, len(props), len(actionable))
		if t.Store != nil {
			e.emitActivity(t, db.Activity{
				Worker:  "dreamer",
				Kind:    "text",
				Summary: fmt.Sprintf("[Dreamer] 发现 %d 条跨资产合成/冲突线索", len(actionable)),
				Detail:  summary,
			})
		}
		t.NotifyDreamerAdvice(summary)
	}
}

func buildDreamerSnapshot(taskID int64, facts []*db.Node, ts *db.ExplorationStore) agent.DreamerSnapshot {
	return buildDreamerSnapshotWithContext(taskID, facts, ts, nil)
}

func buildDreamerSnapshotWithContext(taskID int64, facts []*db.Node, ts *db.ExplorationStore, as *db.AssetStore) agent.DreamerSnapshot {
	snap := agent.DreamerSnapshot{
		TaskID: taskID,
		Status: "running",
	}
	totalBytes := 0
	addedFacts := 0
	for _, f := range facts {
		if addedFacts >= dreamerMaxFacts || totalBytes >= dreamerWindowMaxByte {
			break
		}
		if f == nil || f.State == db.StateOrigin || f.State == db.StateFactRetracted {
			continue
		}
		var fp map[string]any
		if json.Unmarshal(f.Payload, &fp) != nil {
			continue
		}
		if triage, _ := fp["asset_triage"].(bool); triage {
			continue
		}
		sm, _ := fp["summary"].(string)
		sm = strings.TrimSpace(sm)
		if sm == "" {
			continue
		}
		text := sm
		if ev, _ := fp["evidence"].(string); strings.TrimSpace(ev) != "" {
			text += " | evidence: " + strings.TrimSpace(ev)
		}
		if len(text) > 1000 {
			text = text[:1000]
		}
		origin := strings.TrimSpace(f.Origin)
		if origin == "" {
			origin = "worker"
		}
		if totalBytes+len(text)+128 > dreamerWindowMaxByte {
			break
		}
		snap.Sources = append(snap.Sources, agent.DreamerSource{
			TaskID: taskID,
			Kind:   "fact",
			ID:     f.ID,
			Origin: origin,
			Text:   text,
		})
		totalBytes += len(text) + 128
		addedFacts++
	}
	// Sibling assets/tech stacks for cross-subdomain pattern transfer.
	if as != nil && totalBytes < dreamerWindowMaxByte && len(snap.Sources) < 60 {
		if items, err := as.QueryByTask(taskID, "", dreamerMaxAssets*2, 0); err == nil {
			addedAssets := 0
			for _, a := range items {
				if addedAssets >= dreamerMaxAssets || totalBytes >= dreamerWindowMaxByte || len(snap.Sources) >= 60 {
					break
				}
				if a == nil || a.ID <= 0 {
					continue
				}
				target := strings.TrimSpace(a.URL)
				if target == "" {
					target = strings.TrimSpace(a.Domain)
				}
				if target == "" {
					target = strings.TrimSpace(a.IP)
				}
				if target == "" {
					continue
				}
				parts := []string{fmt.Sprintf("asset#%d [%s] %s", a.ID, a.Type, target)}
				if len(a.Technologies) > 0 {
					parts = append(parts, "tech="+strings.Join(a.Technologies, ","))
				}
				if a.StatusCode != nil && *a.StatusCode > 0 {
					parts = append(parts, fmt.Sprintf("status=%d", *a.StatusCode))
				}
				text := strings.Join(parts, " | ")
				if len(text) > 400 {
					text = text[:400]
				}
				if totalBytes+len(text)+128 > dreamerWindowMaxByte {
					break
				}
				snap.Sources = append(snap.Sources, agent.DreamerSource{
					TaskID: taskID,
					Kind:   "asset",
					ID:     a.ID,
					Origin: "assets",
					Text:   text,
				})
				totalBytes += len(text) + 128
				addedAssets++
			}
		}
	}
	// Multi-round stalled assets (>=2 finished intents on the same asset) for orthogonal pivot advice.
	if ts != nil && totalBytes < dreamerWindowMaxByte && len(snap.Sources) < 60 {
		if intents, err := ts.ListByKind(db.KindIntent, 120); err == nil {
			byAsset := map[int64][]*db.Node{}
			for _, n := range intents {
				if n == nil {
					continue
				}
				switch n.State {
				case "done", "exhausted", "stopped", "blocked":
				default:
					continue
				}
				var p struct {
					AssetIDs []int64 `json:"asset_ids"`
				}
				_ = json.Unmarshal(n.Payload, &p)
				for _, aid := range p.AssetIDs {
					if aid > 0 {
						byAsset[aid] = append(byAsset[aid], n)
					}
				}
			}
			addedStalled := 0
			seenIntent := map[int64]bool{}
			for aid, list := range byAsset {
				if len(list) < 2 {
					continue
				}
				for _, n := range list {
					if addedStalled >= dreamerMaxStalled || totalBytes >= dreamerWindowMaxByte || len(snap.Sources) >= 60 {
						break
					}
					if seenIntent[n.ID] {
						continue
					}
					var p struct {
						Summary string `json:"summary"`
					}
					_ = json.Unmarshal(n.Payload, &p)
					sm := strings.TrimSpace(p.Summary)
					if sm == "" {
						continue
					}
					text := fmt.Sprintf("stalled_asset#%d (%d轮已结) intent#%d [%s]: %s", aid, len(list), n.ID, n.State, sm)
					if len(text) > 400 {
						text = text[:400]
					}
					if totalBytes+len(text)+128 > dreamerWindowMaxByte {
						break
					}
					seenIntent[n.ID] = true
					snap.Sources = append(snap.Sources, agent.DreamerSource{
						TaskID: taskID,
						Kind:   "intent",
						ID:     n.ID,
						Origin: "scheduler",
						Text:   text,
					})
					totalBytes += len(text) + 128
					addedStalled++
				}
			}
		}
	}
	if ts != nil && totalBytes < dreamerWindowMaxByte {
		if acts, err := ts.RecentWorkerActivities(dreamerMaxActivities); err == nil {
			for _, a := range acts {
				if totalBytes >= dreamerWindowMaxByte || len(snap.Sources) >= 64 {
					break
				}
				txt := strings.TrimSpace(a.Summary)
				if txt == "" {
					txt = strings.TrimSpace(a.Detail)
				}
				if len(txt) < 12 {
					continue
				}
				if len(txt) > 800 {
					txt = txt[:800]
				}
				origin := strings.TrimSpace(a.Worker)
				if origin == "" {
					origin = "worker"
				}
				if totalBytes+len(txt)+128 > dreamerWindowMaxByte {
					break
				}
				snap.Sources = append(snap.Sources, agent.DreamerSource{
					TaskID: taskID,
					Kind:   "activity",
					ID:     a.ID,
					Origin: origin,
					Text:   txt,
				})
				totalBytes += len(txt) + 128
			}
		}
	}
	return snap
}

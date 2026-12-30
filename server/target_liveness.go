package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"zhixu/agent"
	"zhixu/db"
)

const (
	deadTargetMinConsecutiveIntents = 4
	deadTargetMinSpan               = 30 * time.Minute
)

// targetLivenessSample holds the compact text & timing evidence of one
// concluded intent used by the dead-target auto-pause gate.
type targetLivenessSample struct {
	IntentID    int64
	CreatedAt   time.Time
	CompletedAt time.Time
	Findings    int
	Summary     string
	YieldedText string
}

// evaluateDeadTargetStreak inspects concluded intents (newest-last or any order)
// and triggers ONLY when ALL of the following hold:
//  1. >= 4 consecutive concluded intents at the tail yielded 0 findings;
//  2. The time span across those >= 4 intents is >= 30 minutes (guarantees
//     transient 5-minute blips NEVER trigger false-positive pauses);
//  3. Every single intent in the tail streak matches target-side infrastructure
//     unavailability (502/503/504/522/openresty 404/revival watch/TCP timeout)
//     WITHOUT proxy-side outage signals and WITHOUT healthy HTTP 200 evidence.
func evaluateDeadTargetStreak(samples []targetLivenessSample) (bool, string) {
	if len(samples) < deadTargetMinConsecutiveIntents {
		return false, ""
	}
	ordered := append([]targetLivenessSample(nil), samples...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].IntentID < ordered[j].IntentID })

	var streak []targetLivenessSample
	for i := len(ordered) - 1; i >= 0; i-- {
		s := ordered[i]
		if s.Findings > 0 {
			break
		}
		if !isInfraUnreachableSample(s.Summary + "\n" + s.YieldedText) {
			break
		}
		streak = append(streak, s)
	}
	if len(streak) < deadTargetMinConsecutiveIntents {
		return false, ""
	}
	earliest := streak[len(streak)-1].CreatedAt
	latest := streak[0].CompletedAt
	if latest.IsZero() {
		latest = streak[0].CreatedAt
	}
	if earliest.IsZero() || latest.Sub(earliest) < deadTargetMinSpan {
		return false, ""
	}
	ids := make([]string, 0, len(streak))
	for i := len(streak) - 1; i >= 0; i-- {
		ids = append(ids, fmt.Sprintf("#%d", streak[i].IntentID))
	}
	spanMin := int(latest.Sub(earliest).Minutes())
	return true, fmt.Sprintf("连续 %d 条意图（%s，持续 %d 分钟）持续检测到目标基础设施不可达（502/边缘404/TCP全超时/复活守望）且零新发现，已自动暂停任务止损；确认目标恢复后点击继续即可续跑",
		len(streak), strings.Join(ids, "→"), spanMin)
}

func isInfraUnreachableSample(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	// Proxy-side outages are managed by proxy_autoresume, NEVER by dead-target pause.
	for _, proxyMarker := range []string{
		"paused_by_proxy",
		"代理异常",
		"出口代理不可用",
		"proxyconnect",
		"proxy connection refused",
		"127.0.0.1:789",
		"127.0.0.1:1798",
	} {
		if strings.Contains(s, proxyMarker) {
			return false
		}
	}
	// Any live healthy target response disqualifies a dead-target classification.
	for _, healthyMarker := range []string{
		"http 200",
		"200 ok",
		"passed=true",
		"health 200",
		"返回 200",
		"status=200",
		"已恢复在线",
	} {
		if strings.Contains(s, healthyMarker) {
			return false
		}
	}
	for _, deadMarker := range []string{
		"持续 502",
		"502 bad gateway",
		"503 service unavailable",
		"504 gateway timeout",
		"边缘 404",
		"openresty 404",
		"复活守望",
		"复活检查",
		"恢复门控",
		"tcp 超时",
		"全超时",
		"connection refused",
		"connection timed out",
		"no such host",
		"nxdomain",
		"cf 522",
		"error 522",
		"全部 filtered",
		"全 filtered",
		"1–65535 全 filtered",
	} {
		if strings.Contains(s, deadMarker) {
			return true
		}
	}
	return false
}

// maybePauseOnDeadTarget runs after an intent finishes and auto-pauses the task
// if the target has been continuously unreachable across >= 4 intents and >= 30m,
// preventing 20-hour zombie polling loops and Challenger scope-escape pressure.
func (e *Engine) maybePauseOnDeadTarget(ctx context.Context, t *Task) bool {
	if t == nil || t.Store == nil {
		return false
	}
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) || (e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID))) {
		return false
	}
	// If other workers are still running on this task, wait until no live worker
	// is actively progressing before declaring the whole target unreachable.
	for _, tm := range e.RunningIntentTelemetryForPlanner(t.ID) {
		if tm.FactsWritten > 0 || tm.FindingsWritten > 0 || tm.RunningSeconds < 120 {
			return false
		}
	}
	intents, err := t.Store.ListByKind(db.KindIntent, 40)
	if err != nil || len(intents) < deadTargetMinConsecutiveIntents {
		return false
	}
	edges, _ := t.Store.Edges(2000)
	yieldsByIntent := map[int64][]int64{}
	for _, ed := range edges {
		if ed.Rel == db.RelYields {
			yieldsByIntent[ed.From] = append(yieldsByIntent[ed.From], ed.To)
		}
	}
	var samples []targetLivenessSample
	for _, n := range intents {
		if n == nil {
			continue
		}
		if n.State != "done" && n.State != "exhausted" && n.State != "blocked" {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		summary, _ := p["summary"].(string)
		completedAt := n.CreatedAt
		fndCount := 0
		var yText strings.Builder
		for _, childID := range yieldsByIntent[n.ID] {
			cn, cerr := t.Store.GetNode(childID)
			if cerr != nil || cn == nil {
				continue
			}
			if cn.CreatedAt.After(completedAt) {
				completedAt = cn.CreatedAt
			}
			if cn.Kind == db.KindFinding && cn.State != "dismissed" {
				fndCount++
			}
			if cn.Kind == db.KindFact || cn.Kind == db.KindDeadEnd {
				var cp map[string]any
				if json.Unmarshal(cn.Payload, &cp) == nil {
					if sm, _ := cp["summary"].(string); sm != "" {
						yText.WriteString(sm)
						yText.WriteByte('\n')
					}
					if ob, _ := cp["observed"].(string); ob != "" {
						yText.WriteString(ob)
						yText.WriteByte('\n')
					}
				}
			}
		}
		if len(samples) == 0 && time.Now().After(completedAt) {
			completedAt = time.Now()
		}
		samples = append(samples, targetLivenessSample{
			IntentID:    n.ID,
			CreatedAt:   n.CreatedAt,
			CompletedAt: completedAt,
			Findings:    fndCount,
			Summary:     summary,
			YieldedText: yText.String(),
		})
		if len(samples) >= 8 {
			break
		}
	}
	dead, reason := evaluateDeadTargetStreak(samples)
	if !dead {
		return false
	}

	if e.m != nil && e.m.pg != nil {
		if err := e.m.ApplyTaskPauseOriginReason(t.ID, "paused_by_target_unreachable", false); err != nil {
			if isTerminalStatus(e.m.TaskStatus(t.ID)) || isTerminalStatus(t.lifecycleSnapshot().Status) {
				return false
			}
			log.Printf("[liveness] task %s 持久化暂停失败（仍安装引擎暂停栅栏）: %v", t.ID, err)
			t.updateLifecycle(func(state *taskLifecycleState) {
				if !isTerminalStatus(state.Status) {
					state.Paused = true
					state.PauseReason = "paused_by_target_unreachable"
				}
			})
		}
	} else {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if !isTerminalStatus(state.Status) {
				state.Paused = true
				state.PauseReason = "paused_by_target_unreachable"
			}
		})
	}
	e.Pause(t.ID, agent.AbortPausedByTargetUnreachable)
	log.Printf("[liveness] task %s %s", t.ID, reason)
	e.emitActivity(t, db.Activity{
		Worker:  "system",
		Kind:    "text",
		IsError: true,
		Summary: reason,
		Detail:  reason,
	})
	if e.onCoordinatorPaused != nil {
		e.onCoordinatorPaused(t.ID, deadTargetMinConsecutiveIntents, reason)
	}
	e.touch(t.ID)
	_ = ctx
	return true
}

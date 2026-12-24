package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Per-intent dynamic wall-clock budget tiers. Planner can assign a tier or an
// explicit run_seconds when creating an intent via add_intent so fast sweeps
// finish quickly while deep/endgame exploit chains get enough runway without
// suffering multi-baton container rebuild taxes.
const (
	BudgetTierQuick    = "quick"    // 10m: quick recon, probe, single-point check
	BudgetTierStandard = "standard" // 20m: default exploration / standard challenge
	BudgetTierDeep     = "deep"     // 40m: complex chain, reverse engineering, slow reasoning model
	BudgetTierEndgame  = "endgame"  // 60m: high-value endgame / hard-target final push

	LaneRecon = "recon" // legacy optional hint: fast breadth sweep / triage (unlocked by default)
	LaneDeep  = "deep"  // legacy optional hint: deep audit/exploitation (unlocked by default; pass host_lock=true or resource_key only when exclusive access is required)

	MinIntentRunSeconds = 180  // 3m floor
	MaxIntentRunSeconds = 3600 // 60m cap (still clamped by task-level deadline)

	MinCheckInMinutes = 5
	MaxCheckInMinutes = 60

	MinToolBudget        = 30
	MaxToolBudget        = 600
	MaxResourceKeyRunes  = 128
)

// NormalizeIntentLane validates optional legacy lane ("recon" | "deep") and
// resolves the effective per-host lock flag. Concurrency is unlocked by default
// (even for deep intents); per-host mutual exclusion is opt-in and activates
// ONLY when hostLock is explicitly set to true.
func NormalizeIntentLane(lane, budgetTier string, hostLock *bool) (normLane string, lock bool, err error) {
	normLane = strings.ToLower(strings.TrimSpace(lane))
	switch normLane {
	case "":
		switch strings.ToLower(strings.TrimSpace(budgetTier)) {
		case BudgetTierQuick:
			normLane = LaneRecon
		case BudgetTierDeep, BudgetTierEndgame:
			normLane = LaneDeep
		}
	case LaneRecon, LaneDeep:
	default:
		return "", false, fmt.Errorf("lane 必须是 recon 或 deep 之一，收到 %q", lane)
	}
	if hostLock != nil {
		lock = *hostLock
	} else {
		lock = false
	}
	return normLane, lock, nil
}

// NormalizeResourceKey canonicalizes an optional opt-in fine-grained mutual
// exclusion lock key (e.g. "account:admin", "session:userA", "object:order-1").
// Empty means unlocked (default).
func NormalizeResourceKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if r := []rune(s); len(r) > MaxResourceKeyRunes {
		s = string(r[:MaxResourceKeyRunes])
	}
	return s
}

// NormalizeCheckInMinutes validates Planner's optional check_in_minutes alarm
// interval (0 = engine default, otherwise 5..60 minutes).
func NormalizeCheckInMinutes(minutes int) (int, error) {
	if minutes == 0 {
		return 0, nil
	}
	if minutes < MinCheckInMinutes || minutes > MaxCheckInMinutes {
		return 0, fmt.Errorf("check_in_minutes 必须在 %d~%d 分钟之间，收到 %d", MinCheckInMinutes, MaxCheckInMinutes, minutes)
	}
	return minutes, nil
}

var budgetTierSeconds = map[string]int{
	BudgetTierQuick:    600,
	BudgetTierStandard: 1200,
	BudgetTierDeep:     2400,
	BudgetTierEndgame:  3600,
}

// NormalizeIntentBudget validates and resolves optional budget_tier and
// run_seconds parameters from add_intent. Returns ("", 0, nil) when neither is
// specified so the worker falls back to its configured agent run_seconds.
func NormalizeIntentBudget(tier string, runSeconds int) (normTier string, normSec int, err error) {
	normTier = strings.ToLower(strings.TrimSpace(tier))
	if normTier != "" {
		sec, ok := budgetTierSeconds[normTier]
		if !ok {
			return "", 0, fmt.Errorf("budget_tier 必须是 quick / standard / deep / endgame 之一，收到 %q", tier)
		}
		normSec = sec
	}
	if runSeconds < 0 {
		return "", 0, fmt.Errorf("run_seconds 不能为负数")
	}
	if runSeconds > 0 {
		if runSeconds < MinIntentRunSeconds || runSeconds > MaxIntentRunSeconds {
			return "", 0, fmt.Errorf("run_seconds 必须在 %d~%d 秒（%d~%d 分钟）之间，收到 %d",
				MinIntentRunSeconds, MaxIntentRunSeconds, MinIntentRunSeconds/60, MaxIntentRunSeconds/60, runSeconds)
		}
		normSec = runSeconds
	}
	return normTier, normSec, nil
}

// IntentRunTimeout extracts the effective wall-clock timeout for one intent.
// Explicit run_seconds takes precedence over budget_tier, both fall back to
// defaultTimeout when unset. Out-of-bounds persisted values are safely clamped.
func IntentRunTimeout(intent *db.Node, defaultTimeout time.Duration) (time.Duration, string) {
	if intent == nil || len(intent.Payload) == 0 {
		return defaultTimeout, ""
	}
	var p struct {
		BudgetTier string          `json:"budget_tier"`
		RunSeconds json.RawMessage `json:"run_seconds"`
	}
	if json.Unmarshal(intent.Payload, &p) != nil {
		return defaultTimeout, ""
	}
	tier := strings.ToLower(strings.TrimSpace(p.BudgetTier))
	sec := int(pid(p.RunSeconds))
	if sec <= 0 && tier != "" {
		sec = budgetTierSeconds[tier]
	}
	if sec <= 0 {
		return defaultTimeout, tier
	}
	if sec < MinIntentRunSeconds {
		sec = MinIntentRunSeconds
	}
	if sec > MaxIntentRunSeconds {
		sec = MaxIntentRunSeconds
	}
	return time.Duration(sec) * time.Second, tier
}

type toolCallBudgetSpec struct {
	Calls int
	Grace int
}

var budgetTierToolCalls = map[string]toolCallBudgetSpec{
	BudgetTierQuick:    {Calls: 80, Grace: 10},
	BudgetTierStandard: {Calls: 180, Grace: 15},
	BudgetTierDeep:     {Calls: 300, Grace: 15},
	BudgetTierEndgame:  {Calls: 400, Grace: 20},
}

// NormalizeToolBudget validates Planner's optional explicit tool_budget
// parameter (0 = unset / use budget_tier fallback, otherwise 30..600 calls).
func NormalizeToolBudget(calls int) (int, error) {
	if calls == 0 {
		return 0, nil
	}
	if calls < MinToolBudget || calls > MaxToolBudget {
		return 0, fmt.Errorf("tool_budget 必须在 %d~%d 次之间，收到 %d", MinToolBudget, MaxToolBudget, calls)
	}
	return calls, nil
}

func graceForToolBudget(calls int) int {
	switch {
	case calls <= 100:
		return 10
	case calls <= 300:
		return 15
	default:
		return 20
	}
}

// ToolCallBudget returns the deterministic (calls, grace) tool-call budget for
// a tier when Planner did not supply an explicit tool_budget.
func ToolCallBudget(tier string) (calls, grace int) {
	norm := strings.ToLower(strings.TrimSpace(tier))
	if spec, ok := budgetTierToolCalls[norm]; ok {
		return spec.Calls, spec.Grace
	}
	def := budgetTierToolCalls[BudgetTierStandard]
	return def.Calls, def.Grace
}

// IntentToolCallBudget resolves the effective (calls, grace, tier) for one
// intent. Explicit `tool_budget` from Planner takes precedence within [30, 600]
// with proportional wrap-up grace; otherwise falls back to budget_tier/lane.
func IntentToolCallBudget(intent *db.Node) (calls, grace int, tier string) {
	if intent == nil || len(intent.Payload) == 0 {
		c, g := ToolCallBudget(BudgetTierStandard)
		return c, g, BudgetTierStandard
	}
	var p struct {
		BudgetTier string          `json:"budget_tier"`
		Lane       string          `json:"lane"`
		ToolBudget json.RawMessage `json:"tool_budget"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	tier = strings.ToLower(strings.TrimSpace(p.BudgetTier))
	if tier == "" && strings.EqualFold(strings.TrimSpace(p.Lane), LaneDeep) {
		tier = BudgetTierDeep
	}
	if tier == "" && strings.EqualFold(strings.TrimSpace(p.Lane), LaneRecon) {
		tier = BudgetTierQuick
	}
	calls, grace = ToolCallBudget(tier)
	if custom := int(pid(p.ToolBudget)); custom > 0 {
		if custom < MinToolBudget {
			custom = MinToolBudget
		}
		if custom > MaxToolBudget {
			custom = MaxToolBudget
		}
		calls = custom
		grace = graceForToolBudget(custom)
	}
	return calls, grace, tier
}

// IntentWallClockSafetyCeiling returns the wall-clock safety ceiling for an
// intent governed primarily by tool-call budgets. When the planner explicitly
// passed run_seconds, that exact ceiling is preserved; otherwise the floor is
// widened so slow reasoning turns or rate-limit retries do not prematurely
// terminate active workers before their tool budget is used.
func IntentWallClockSafetyCeiling(intent *db.Node, baseTimeout time.Duration, tier string) time.Duration {
	if intentHasExplicitRunSeconds(intent) || baseTimeout <= 0 {
		return baseTimeout
	}
	var floor time.Duration
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case BudgetTierQuick:
		floor = 20 * time.Minute
	case BudgetTierDeep:
		floor = 60 * time.Minute
	case BudgetTierEndgame:
		floor = 90 * time.Minute
	default:
		floor = 40 * time.Minute
	}
	if baseTimeout < floor {
		return floor
	}
	return baseTimeout
}

// ToolBudgetWrapUpMessage is injected live once a worker reaches its soft tool
// budget so it persists findings and facts cleanly within the grace window.
func ToolBudgetWrapUpMessage(calls, grace int) string {
	return fmt.Sprintf("【工具调用预算提醒】本轮已完成 %d 次工具调用，仅剩最后 %d 次收尾宽限（到达上限后会话将自动结束）。请立即停止新探测：优先将已验证漏洞调 report_finding、已获事实与失败边界调 record_fact 落库，随后用一句话总结本轮已打/未达与下一步并结束回合。", calls, grace)
}

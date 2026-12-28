package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"zhixu/db"
)

func TestNormalizeIntentBudget(t *testing.T) {
	tier, sec, err := NormalizeIntentBudget("", 0)
	if err != nil || tier != "" || sec != 0 {
		t.Fatalf("empty budget should pass through as unset, got (%q, %d, %v)", tier, sec, err)
	}
	tier, sec, err = NormalizeIntentBudget("DEEP", 0)
	if err != nil || tier != BudgetTierDeep || sec != 2400 {
		t.Fatalf("deep tier mismatch: (%q, %d, %v)", tier, sec, err)
	}
	tier, sec, err = NormalizeIntentBudget("quick", 900)
	if err != nil || tier != BudgetTierQuick || sec != 900 {
		t.Fatalf("explicit run_seconds should override tier default: (%q, %d, %v)", tier, sec, err)
	}
	if _, _, err := NormalizeIntentBudget("turbo", 0); err == nil {
		t.Fatal("expected invalid budget_tier to error")
	}
	if _, _, err := NormalizeIntentBudget("", -10); err == nil {
		t.Fatal("expected negative run_seconds to error")
	}
	if _, sec, err := NormalizeIntentBudget("", 60); err != nil || sec != MinIntentRunSeconds {
		t.Fatalf("expected run_seconds below minimum to clamp to %d, got (%d, %v)", MinIntentRunSeconds, sec, err)
	}
	if _, sec, err := NormalizeIntentBudget("", 7200); err != nil || sec != MaxIntentRunSeconds {
		t.Fatalf("expected run_seconds above maximum to clamp to %d, got (%d, %v)", MaxIntentRunSeconds, sec, err)
	}
}

func TestIntentRunTimeout(t *testing.T) {
	def := 20 * time.Minute
	mk := func(payload map[string]any) *db.Node {
		b, _ := json.Marshal(payload)
		return &db.Node{ID: 1, Kind: db.KindIntent, Payload: b}
	}
	if d, tier := IntentRunTimeout(mk(map[string]any{"summary": "x"}), def); d != def || tier != "" {
		t.Fatalf("expected default %v, got %v (%q)", def, d, tier)
	}
	if d, tier := IntentRunTimeout(mk(map[string]any{"budget_tier": "endgame"}), def); d != 60*time.Minute || tier != "endgame" {
		t.Fatalf("expected 60m endgame, got %v (%q)", d, tier)
	}
	if d, _ := IntentRunTimeout(mk(map[string]any{"budget_tier": "quick", "run_seconds": "1800"}), def); d != 30*time.Minute {
		t.Fatalf("expected string run_seconds override 30m, got %v", d)
	}
	if d, _ := IntentRunTimeout(mk(map[string]any{"run_seconds": 99999}), def); d != time.Duration(MaxIntentRunSeconds)*time.Second {
		t.Fatalf("expected clamped max timeout, got %v", d)
	}
}

func TestWorkerResumePromptRebriefsMission(t *testing.T) {
	node := &db.Node{Payload: []byte(`{"summary":"验证 /api/v1/export 越权导出漏洞"}`)}
	got := workerResumePrompt(node)
	if !strings.Contains(got, "重发任务书") || !strings.Contains(got, "/api/v1/export") {
		t.Fatalf("unexpected resume prompt: %q", got)
	}
	empty := workerResumePrompt(nil)
	if !strings.Contains(empty, "重发任务书") {
		t.Fatalf("empty intent resume prompt missing header: %q", empty)
	}
}

func TestToolCallBudgetAndWallClockCeiling(t *testing.T) {
	cases := []struct {
		tier      string
		wantCalls int
		wantGrace int
	}{
		{BudgetTierQuick, 80, 10},
		{BudgetTierStandard, 180, 15},
		{BudgetTierDeep, 300, 15},
		{BudgetTierEndgame, 400, 20},
		{"", 180, 15},
	}
	for _, tc := range cases {
		c, g := ToolCallBudget(tc.tier)
		if c != tc.wantCalls || g != tc.wantGrace {
			t.Fatalf("ToolCallBudget(%q) = (%d,%d), want (%d,%d)", tc.tier, c, g, tc.wantCalls, tc.wantGrace)
		}
	}

	if v, err := NormalizeToolBudget(250); err != nil || v != 250 {
		t.Fatalf("NormalizeToolBudget(250) = (%d, %v)", v, err)
	}
	if v, err := NormalizeToolBudget(10); err != nil || v != MinToolBudget {
		t.Fatalf("expected tool_budget < 30 clamped to %d, got (%d, %v)", MinToolBudget, v, err)
	}
	if v, err := NormalizeToolBudget(999); err != nil || v != MaxToolBudget {
		t.Fatalf("expected tool_budget > 600 clamped to %d, got (%d, %v)", MaxToolBudget, v, err)
	}
	if _, err := NormalizeToolBudget(-5); err == nil {
		t.Fatal("expected negative tool_budget to error")
	}

	mk := func(payload string) *db.Node {
		return &db.Node{ID: 7, Kind: db.KindIntent, Payload: json.RawMessage(payload)}
	}
	c, g, tier := IntentToolCallBudget(mk(`{"budget_tier":"deep"}`))
	if c != 300 || g != 15 || tier != BudgetTierDeep {
		t.Fatalf("IntentToolCallBudget(deep) = (%d,%d,%q)", c, g, tier)
	}
	// Planner explicit tool_budget overrides tier default.
	c2, g2, _ := IntentToolCallBudget(mk(`{"budget_tier":"quick","tool_budget":350}`))
	if c2 != 350 || g2 != 20 {
		t.Fatalf("IntentToolCallBudget(explicit 350) = (%d,%d), want (350,20)", c2, g2)
	}
	// Explicit run_seconds preserves the caller's wall-clock limit exactly.
	if ceil := IntentWallClockSafetyCeiling(mk(`{"budget_tier":"quick","run_seconds":600}`), 10*time.Minute, BudgetTierQuick); ceil != 10*time.Minute {
		t.Fatalf("explicit run_seconds ceiling = %v, want 10m", ceil)
	}
	// Default (no explicit run_seconds) widens wall-clock ceiling so tool-call budget leads.
	if ceil := IntentWallClockSafetyCeiling(mk(`{"budget_tier":"quick"}`), 10*time.Minute, BudgetTierQuick); ceil != 20*time.Minute {
		t.Fatalf("expected quick safety ceiling 20m, got %v", ceil)
	}
	if ceil := IntentWallClockSafetyCeiling(mk(`{"budget_tier":"standard"}`), 20*time.Minute, BudgetTierStandard); ceil != 40*time.Minute {
		t.Fatalf("expected standard safety ceiling 40m, got %v", ceil)
	}
	if ceil := IntentWallClockSafetyCeiling(mk(`{"budget_tier":"deep"}`), 40*time.Minute, BudgetTierDeep); ceil != 60*time.Minute {
		t.Fatalf("expected deep safety ceiling 60m, got %v", ceil)
	}
	if ceil := IntentWallClockSafetyCeiling(mk(`{"budget_tier":"endgame"}`), 60*time.Minute, BudgetTierEndgame); ceil != 90*time.Minute {
		t.Fatalf("expected endgame safety ceiling 90m, got %v", ceil)
	}
	msg := ToolBudgetWrapUpMessage(120, 10)
	if !strings.Contains(msg, "120") || !strings.Contains(msg, "10") || !strings.Contains(msg, "record_fact") {
		t.Fatalf("unexpected ToolBudgetWrapUpMessage: %q", msg)
	}
}

func TestSlimmedToolSchemasPreserveContractAndPiClock(t *testing.T) {
	byKey := map[string]ToolSeed{}
	for _, sd := range BuiltinToolSeeds() {
		byKey[sd.Key] = sd
	}
	// Verify slimmed schemas keep every expected property and stay compact.
	checks := map[string]struct {
		maxBytes int
		props    []string
	}{
		"insert_assets":  {maxBytes: 2350, props: []string{"assets"}},
		"add_intent":     {maxBytes: 2200, props: []string{"intents", "summary", "asset_ids", "parent_ids", "tool_budget", "budget_tier", "target_host", "pinned_profile_id"}},
		"report_finding": {maxBytes: 1150, props: []string{"vulnclass", "name", "severity", "summary", "intent_id", "asset_ids", "evidence", "artifact_ids", "evidence_hint_id", "traffic_refs"}},
	}
	for key, want := range checks {
		sd, ok := byKey[key]
		if !ok {
			t.Fatalf("missing BuiltinToolSeed %q", key)
		}
		raw, err := json.Marshal(sd.Schema)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("tool=%s schema_bytes=%d desc_bytes=%d", key, len(raw), len(sd.Desc))
		if len(raw) > want.maxBytes {
			t.Fatalf("schema %q too large: %d bytes (want <= %d)", key, len(raw), want.maxBytes)
		}
		props, _ := sd.Schema["properties"].(map[string]any)
		for _, p := range want.props {
			if _, exists := props[p]; !exists {
				t.Fatalf("schema %q lost property %q", key, p)
			}
		}
	}

	// Verify Pi bridge injects real UTC+8 clock stamp on tool_result.
	for _, token := range []string{"nowClockStamp", "appendClockToContent", "Asia/Shanghai", "⏱ 现在(UTC+8)"} {
		if !strings.Contains(bterxPiBridgeJS, token) {
			t.Fatalf("bterxPiBridgeJS missing clock token %q", token)
		}
	}
}

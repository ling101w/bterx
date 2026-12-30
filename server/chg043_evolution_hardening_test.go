package server

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestCHG043ReporterFastTrackAndPathInjection(t *testing.T) {
	sc := &Scheduler{}
	rawOut := `finding recorded: 9012
{"finding_id":301,"finding_node_id":9012,"intent_id":8801,"run_dir":"/data/bterx/data/tasks/5/i8801","possible_same_origin_hint":"已存在同源资产同端点漏洞 finding#280"}`
	got := sc.buildReporterFastTrackContext(5, rawOut)
	for _, want := range []string{
		"精准定位指引（免全局盘搜）",
		"producing_intent_id=8801",
		"run_dir=/data/bterx/data/tasks/5/i8801",
		"同源/重复快速通道",
		"≤6 次工具调用",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("fast-track context missing %q:\n%s", want, got)
		}
	}

	// Unique finding without same-origin hint gets direct path ONLY, no duplicate fast-track tag.
	uniqueOut := `finding recorded: 9013
{"finding_id":302,"finding_node_id":9013,"intent_id":8802,"run_dir":"/data/bterx/data/tasks/5/i8802"}`
	gotUnique := sc.buildReporterFastTrackContext(5, uniqueOut)
	if !strings.Contains(gotUnique, "run_dir=/data/bterx/data/tasks/5/i8802") {
		t.Fatalf("unique finding missing run_dir guidance: %s", gotUnique)
	}
	if strings.Contains(gotUnique, "同源/重复快速通道") {
		t.Fatalf("unique finding should not trigger duplicate fast-track: %s", gotUnique)
	}
}

func TestCHG043EscalateGuardrailsSameProfileAndDoubleEscalate(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	pg := m.pg
	expID, err := pg.CreateExploration("esc guard", "find vulns")
	if err != nil {
		t.Fatalf("CreateExploration: %v", err)
	}
	ts := pg.Exploration(expID)
	iid, err := ts.AddIntentWithParentsContext(context.Background(), map[string]any{
		"summary":           "深挖复杂链",
		"pinned_profile_id": 5,
	}, 5, nil, nil, "planner")
	if err != nil {
		t.Fatalf("add intent: %v", err)
	}

	// 1. Escalating onto the exact same already-pinned profile must be rejected.
	if _, _, err := ts.EscalateIntentModel(iid, 5, "repeat same"); err == nil || !strings.Contains(err.Error(), "禁止同配置原地重复升档") {
		t.Fatalf("expected same-profile escalation rejection, got err=%v", err)
	}

	// 2. First legitimate escalation (5 -> 9) succeeds.
	if prev, _, err := ts.EscalateIntentModel(iid, 9, "切强模型"); err != nil || prev != 5 {
		t.Fatalf("first escalation 5->9 failed: prev=%d err=%v", prev, err)
	}

	// 3. Second escalation on non-blocked intent (9 -> 11) must be rejected (cap=1).
	if _, _, err := ts.EscalateIntentModel(iid, 11, "二次升档"); err == nil || !strings.Contains(err.Error(), "单意图最多升档 1 次") {
		t.Fatalf("expected double-escalation rejection, got err=%v", err)
	}

	// 4. If the escalated intent hits blocked (e.g., quota circuit breaker), recovery escalation is allowed.
	_, _ = ts.CompareAndSetIntentState(iid, "open", "blocked")
	if _, _, err := ts.EscalateIntentModel(iid, 11, "熔断切备选强模型"); err != nil {
		t.Fatalf("blocked recovery escalation should succeed, got err=%v", err)
	}
}

func TestCHG043DeadTargetAutoPauseGate(t *testing.T) {
	base := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	// 1. 4 consecutive dead-target intents spanning 45m -> MUST trigger auto-pause.
	deadSamples := []targetLivenessSample{
		{IntentID: 101, CreatedAt: base, CompletedAt: base.Add(10 * time.Minute), Summary: "T1 复活守望", YieldedText: "持续 502 Bad Gateway"},
		{IntentID: 102, CreatedAt: base.Add(12 * time.Minute), CompletedAt: base.Add(22 * time.Minute), Summary: "T2 复活守望", YieldedText: "边缘 404 openresty 404"},
		{IntentID: 103, CreatedAt: base.Add(24 * time.Minute), CompletedAt: base.Add(34 * time.Minute), Summary: "T3 复活守望", YieldedText: "TCP 超时 0 字节"},
		{IntentID: 104, CreatedAt: base.Add(36 * time.Minute), CompletedAt: base.Add(45 * time.Minute), Summary: "T4 复活守望", YieldedText: "全超时 connection timed out"},
	}
	if ok, reason := evaluateDeadTargetStreak(deadSamples); !ok || !strings.Contains(reason, "#101→#102→#103→#104") {
		t.Fatalf("expected dead-target pause to trigger, got ok=%v reason=%q", ok, reason)
	}

	// 2. Transient 5-10 minute blip (< 30m span) -> MUST NOT trigger (false-positive invalidation check).
	blipSamples := []targetLivenessSample{
		{IntentID: 201, CreatedAt: base, CompletedAt: base.Add(2 * time.Minute), Summary: "probe1", YieldedText: "502 Bad Gateway"},
		{IntentID: 202, CreatedAt: base.Add(3 * time.Minute), CompletedAt: base.Add(5 * time.Minute), Summary: "probe2", YieldedText: "502 Bad Gateway"},
		{IntentID: 203, CreatedAt: base.Add(6 * time.Minute), CompletedAt: base.Add(8 * time.Minute), Summary: "probe3", YieldedText: "502 Bad Gateway"},
		{IntentID: 204, CreatedAt: base.Add(9 * time.Minute), CompletedAt: base.Add(11 * time.Minute), Summary: "probe4", YieldedText: "502 Bad Gateway"},
	}
	if ok, reason := evaluateDeadTargetStreak(blipSamples); ok {
		t.Fatalf("transient 11m blip must NOT pause task: %q", reason)
	}

	// 3. Proxy-side outage -> MUST NOT trigger dead-target pause (handled by proxy_autoresume).
	proxySamples := append([]targetLivenessSample(nil), deadSamples...)
	proxySamples[3].YieldedText = "出口代理不可用 127.0.0.1:7891 connection refused"
	if ok, reason := evaluateDeadTargetStreak(proxySamples); ok {
		t.Fatalf("proxy-side error must NOT trigger dead-target pause: %q", reason)
	}

	// 4. Healthy HTTP 200 breaks the dead streak -> MUST NOT trigger.
	healthySamples := append([]targetLivenessSample(nil), deadSamples...)
	healthySamples[2].YieldedText = "返回 200 OK，但 /api 鉴权 401"
	if ok, reason := evaluateDeadTargetStreak(healthySamples); ok {
		t.Fatalf("healthy HTTP 200 sample must break dead streak: %q", reason)
	}
}

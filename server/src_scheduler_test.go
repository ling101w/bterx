package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestQuietGateSkipsHealthyEmptyWakes(t *testing.T) {
	// Active work + no triggers -> skip both edge and heartbeat (0 LLM calls).
	if !shouldSkipPlannerRound("edge", nil, true) {
		t.Fatal("expected quiet gate to skip empty edge wake when work is active")
	}
	if !shouldSkipPlannerRound("heartbeat", nil, true) {
		t.Fatal("expected quiet gate to skip empty heartbeat wake when work is active")
	}
	// Empty queue -> NEVER skip.
	if shouldSkipPlannerRound("edge", nil, false) || shouldSkipPlannerRound("heartbeat", nil, false) {
		t.Fatal("quiet gate must NEVER skip when queue is empty")
	}
	// Watchdog retry -> NEVER skip.
	if shouldSkipPlannerRound("watchdog_retry", nil, true) {
		t.Fatal("quiet gate must NEVER skip watchdog_retry")
	}
	// Hard state-transition triggers -> NEVER skip even while other intents are active.
	for _, kind := range []string{
		"done", "finding", "probe_alert", "progress_checkin", "waf_cooldown",
		"revisit_triggered", "fact_fanout", "goal", "hint", "pre_deadline", "cancelled",
	} {
		if shouldSkipPlannerRound("edge", []agent.TriggerEvent{{Kind: kind}}, true) {
			t.Fatalf("quiet gate wrongly skipped trigger kind %q", kind)
		}
	}
}

func TestZeroPolicyProgressCheckInAlarmCoversPinnedAndMultiFinding(t *testing.T) {
	e := NewEngine(nil)
	task := &Task{ID: "301", notify: make(chan struct{}, 8)}
	now := time.Now()

	// Pinned strong-model worker that ALREADY found 1 finding 30m ago, then made
	// zero progress for 26m -> MUST still ring progress_checkin (no blindspot!).
	tm := e.beginIntentTelemetryWithMeta(task.ID, 901, "work#1", 7, agent.LaneDeep, true, "api.corp.test", 0, 0)
	defer e.endIntentTelemetry(901)
	tm.mu.Lock()
	tm.startedAt = now.Add(-40 * time.Minute)
	tm.lastActAt = now.Add(-15 * time.Second)
	tm.lastProgressAt = now.Add(-26 * time.Minute)
	tm.findingsWritten = 1
	tm.toolCallsSinceProgress = 18
	tm.mu.Unlock()

	e.watchdogTick(task, now)
	evs := task.drainTriggers()
	if len(evs) != 1 || evs[0].Kind != "progress_checkin" || !strings.Contains(evs[0].Detail, "pinned#7") || !strings.Contains(evs[0].Detail, "累计发现 1 条") {
		t.Fatalf("expected pinned multi-finding progress_checkin trigger, got %+v", evs)
	}

	// Custom check_in_minutes=8 on a fast worker fires after 9m without progress.
	tm2 := e.beginIntentTelemetryWithMeta(task.ID, 902, "work#2", 0, agent.LaneRecon, false, "dev.corp.test", 8, 0)
	defer e.endIntentTelemetry(902)
	tm2.mu.Lock()
	tm2.startedAt = now.Add(-9 * time.Minute)
	tm2.lastActAt = now.Add(-5 * time.Second)
	tm2.lastProgressAt = now.Add(-9 * time.Minute)
	tm2.mu.Unlock()

	e.watchdogTick(task, now)
	evs2 := task.drainTriggers()
	if len(evs2) != 1 || evs2[0].IntentID != 902 || evs2[0].Kind != "progress_checkin" {
		t.Fatalf("expected custom 8m check-in trigger for intent #902, got %+v", evs2)
	}

	// Persisting a fresh fact resets lastProgressAt & toolCallsSinceProgress so
	// subsequent ticks stay quiet.
	tm2.observeWithSignals(db.Activity{Kind: "tool_result", Tool: "record_fact", IsError: false, Summary: "new endpoint"})
	snap := tm2.snapshot(time.Now())
	if snap.ToolCallsSinceProgress != 0 || snap.SinceLastProgressSeconds > 2 {
		t.Fatalf("record_fact did not reset progress clock: %+v", snap)
	}
}

func TestProbeWAFCooldownSignalDetection(t *testing.T) {
	e := NewEngine(nil)
	tm := e.beginIntentTelemetryWithMeta("401", 801, "work#1", 0, agent.LaneDeep, true, "waf.corp.test", 0, 0)
	defer e.endIntentTelemetry(801)

	for i := 0; i < wafSignalHitThreshold-1; i++ {
		_, _, tripped := tm.observeWithSignals(db.Activity{Kind: "tool_result", Tool: "Bash", IsError: false, Summary: "HTTP/2 429 Too Many Requests"})
		if tripped {
			t.Fatalf("unexpected early WAF trip at hit %d", i+1)
		}
	}
	// Normal non-WAF result resets streak.
	tm.observeWithSignals(db.Activity{Kind: "tool_result", Tool: "Bash", IsError: false, Summary: "HTTP/2 200 OK"})
	for i := 0; i < wafSignalHitThreshold-1; i++ {
		_, _, tripped := tm.observeWithSignals(db.Activity{Kind: "tool_result", Tool: "Bash", IsError: false, Summary: "Blocked by Aliyun WAF"})
		if tripped {
			t.Fatalf("streak was not reset by clean 200 (tripped at %d)", i+1)
		}
	}
	_, _, tripped := tm.observeWithSignals(db.Activity{Kind: "tool_result", Tool: "Bash", IsError: false, Summary: "Blocked by Aliyun WAF"})
	if !tripped {
		t.Fatal("expected 3rd consecutive WAF signal to trip host cooldown")
	}
}

func TestDualLaneClaimNextHostLockAndWAFCooldownPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("dual-lane-test", "测试同 Host 深度互斥与 WAF 冷却", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	taskIDInt, _ := strconv.ParseInt(task.ID, 10, 64)
	aAPI, err := m.assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://api.corp.test/v1/orders", TaskID: taskIDInt})
	if err != nil {
		t.Fatal(err)
	}
	aAdmin, err := m.assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://admin.corp.test/login", TaskID: taskIDInt})
	if err != nil {
		t.Fatal(err)
	}

	e := NewEngine(m)
	// Seed 3 open intents by descending priority:
	// #1 (prio 9): deep + host_lock on api.corp.test
	// #2 (prio 8): deep + host_lock on admin.corp.test
	// #3 (prio 7): recon (host_lock=false) on api.corp.test
	idDeepAPI, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{
		"summary": "深挖 api 越权", "asset_ids": []int64{aAPI}, "lane": agent.LaneDeep, "host_lock": true,
	}, 9, []int64{aAPI}, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	idDeepAdmin, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{
		"summary": "深挖 admin 认证", "asset_ids": []int64{aAdmin}, "lane": agent.LaneDeep, "host_lock": true,
	}, 8, []int64{aAdmin}, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	idReconAPI, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{
		"summary": "广度 JS 抽取", "asset_ids": []int64{aAPI}, "lane": agent.LaneRecon, "host_lock": false,
	}, 7, []int64{aAPI}, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an already-running deep locked intent on api.corp.test.
	e.beginIntentTelemetryWithMeta(task.ID, 9999, "work#0", 0, agent.LaneDeep, true, "api.corp.test", 0, 0)
	defer e.endIntentTelemetry(9999)

	// 1. Put admin.corp.test in WAF cooldown -> claimNext must skip BOTH idDeepAPI (host locked)
	// and idDeepAdmin (WAF cooled), and claim idReconAPI (host_lock=false)!
	e.setHostWAFCooldown(task.ID, "admin.corp.test", 5*time.Minute, "429")
	claimed := e.claimNext(task, "work#1")
	if claimed == nil || claimed.ID != idReconAPI {
		t.Fatalf("expected recon intent #%d claimed while api locked & admin cooled, got %+v", idReconAPI, claimed)
	}

	// 2. Expire admin.corp.test cooldown -> claimNext claims idDeepAdmin (still skipping locked api.corp.test).
	e.hostCooldowns.Delete(hostCooldownKey(task.ID, "admin.corp.test"))
	claimed2 := e.claimNext(task, "work#2")
	if claimed2 == nil || claimed2.ID != idDeepAdmin {
		t.Fatalf("expected deep admin intent #%d claimed after cooldown cleared, got %+v", idDeepAdmin, claimed2)
	}

	// 3. While api.corp.test is still locked, idDeepAPI must NOT be claimed.
	if claimed3 := e.claimNext(task, "work#3"); claimed3 != nil {
		t.Fatalf("expected locked api deep intent #%d skipped, got %+v", idDeepAPI, claimed3)
	}

	// 4. Release api lock -> idDeepAPI becomes claimable immediately.
	e.endIntentTelemetry(9999)
	claimed4 := e.claimNext(task, "work#3")
	if claimed4 == nil || claimed4.ID != idDeepAPI {
		t.Fatalf("expected deep api intent #%d claimed after lock release, got %+v", idDeepAPI, claimed4)
	}

	// 5. Verify durable runtime counter persistence in PG JSONB.
	if err := task.Store.MergeIntentRuntimeMeta(idDeepAPI, map[string]any{"watchdog_restarts": 1, "lease_renewals": 2, "check_in_count": 3}); err != nil {
		t.Fatalf("MergeIntentRuntimeMeta: %v", err)
	}
	reloaded, err := task.Store.GetNode(idDeepAPI)
	if err != nil {
		t.Fatal(err)
	}
	if db.IntentRuntimeInt(reloaded, "watchdog_restarts") != 1 ||
		db.IntentRuntimeInt(reloaded, "lease_renewals") != 2 ||
		db.IntentRuntimeInt(reloaded, "check_in_count") != 3 {
		t.Fatalf("persisted runtime counters mismatch: payload=%s", string(reloaded.Payload))
	}

	// Verify payload marshaling doesn't strip original fields.
	var p map[string]any
	_ = json.Unmarshal(reloaded.Payload, &p)
	if p["summary"] != "深挖 api 越权" || p["lane"] != agent.LaneDeep {
		t.Fatalf("original intent payload corrupted after MergeIntentRuntimeMeta: %+v", p)
	}
}

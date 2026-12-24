package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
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

func TestResolveSeedFirstIntentForTaskAutoMultiAsset(t *testing.T) {
	if !resolveSeedFirstIntentForTask(nil, "测试 https://app.example.com/login 鉴权漏洞", "拿到后台权限") {
		t.Fatal("single-host task with nil seed_first_intent should default to true")
	}
	if resolveSeedFirstIntentForTask(nil, "挖掘以下资产：\naccounts.tokopedia.com\ngql.tokopedia.com\npay.tokopedia.com", "挖高危") {
		t.Fatal("multi-asset task (>=2 hosts) with nil seed_first_intent must auto-disable seed intent")
	}
	yes, no := true, false
	if !resolveSeedFirstIntentForTask(&yes, "a.example.com\nb.example.com", "goal") {
		t.Fatal("explicit true must override multi-asset auto-disable")
	}
	if resolveSeedFirstIntentForTask(&no, "https://single.example.com", "goal") {
		t.Fatal("explicit false must override single-host default")
	}
}

func TestMultiHostLockFromSummaryAndOriginIP(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("host-lock-summary", "多主机 host_lock 兜底测试", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	e := NewEngine(m)

	// Running deep intent omitted target_host & asset_ids, mentioning accounts.tokopedia.com only in summary.
	runningNode := &db.Node{
		ID:      8888,
		Payload: json.RawMessage(`{"summary":"深挖 accounts.tokopedia.com 生产鉴权核心","lane":"deep","host_lock":true}`),
	}
	runHosts := e.resolveIntentHosts(task, runningNode)
	tm := e.beginIntentTelemetryWithMeta(task.ID, runningNode.ID, "work#0", 0, agent.LaneDeep, true, "", 0, 0)
	tm.setLockedHosts(runHosts)
	defer e.endIntentTelemetry(runningNode.ID)

	// Open intent #1 (prio 9): deep + target_host=origin IP, summary also references Host: accounts.tokopedia.com.
	idOriginOverlap, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{
		"summary":     "经源站 101.45.248.7 + Host: accounts.tokopedia.com 深挖 intools",
		"lane":        agent.LaneDeep,
		"host_lock":   true,
		"target_host": "101.45.248.7",
	}, 9, nil, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	// Open intent #2 (prio 7): unrelated host pay.tokopedia.com.
	idOtherHost, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{
		"summary":   "深挖 pay.tokopedia.com 退款接口",
		"lane":      agent.LaneDeep,
		"host_lock": true,
	}, 7, nil, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// claimNext must skip idOriginOverlap (shares accounts.tokopedia.com in summary!) and claim idOtherHost.
	claimed := e.claimNext(task, "work#1")
	if claimed == nil || claimed.ID != idOtherHost {
		t.Fatalf("expected unrelated host intent #%d claimed while origin+Host overlap #%d skipped, got %+v", idOtherHost, idOriginOverlap, claimed)
	}

	// After releasing the running lock on accounts.tokopedia.com, idOriginOverlap becomes claimable.
	e.endIntentTelemetry(runningNode.ID)
	claimed2 := e.claimNext(task, "work#2")
	if claimed2 == nil || claimed2.ID != idOriginOverlap {
		t.Fatalf("expected #%d claimed once accounts.tokopedia.com lock released, got %+v", idOriginOverlap, claimed2)
	}
}

func TestOptInHostLockResourceKeyAndDeepConcurrencyPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("opt-in-lock-test", "默认并发深挖与按需显式 resource_key 互斥测试", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	taskIDInt, _ := strconv.ParseInt(task.ID, 10, 64)
	aBig, err := m.assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://portal.corp.test/app", TaskID: taskIDInt})
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)

	// 1. Two deep intents on the SAME big host WITHOUT explicit host_lock must run concurrently.
	idDeepModA, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{
		"summary": "深挖模块A订单越权", "asset_ids": []int64{aBig}, "lane": agent.LaneDeep, "budget_tier": agent.BudgetTierDeep,
	}, 9, []int64{aBig}, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	idDeepModB, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{
		"summary": "深挖模块B报表导出", "asset_ids": []int64{aBig}, "lane": agent.LaneDeep, "budget_tier": agent.BudgetTierDeep,
	}, 8, []int64{aBig}, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	c1 := e.claimNext(task, "work#1")
	if c1 == nil || c1.ID != idDeepModA {
		t.Fatalf("expected first deep intent #%d claimed, got %+v", idDeepModA, c1)
	}
	// Register active telemetry for c1 using actual intentSchedulingMeta (hostLock must be false).
	lane1, hostLock1, host1, checkIn1 := intentSchedulingMeta(c1)
	if hostLock1 {
		t.Fatalf("expected deep intent without explicit host_lock to default hostLock=false")
	}
	tm1 := e.beginIntentTelemetryWithMeta(task.ID, c1.ID, "work#1", 0, lane1, hostLock1, host1, checkIn1, 0)
	tm1.setLockedHosts(e.resolveIntentHosts(task, c1))
	defer e.endIntentTelemetry(c1.ID)

	c2 := e.claimNext(task, "work#2")
	if c2 == nil || c2.ID != idDeepModB {
		t.Fatalf("expected second deep intent #%d on same host claimed concurrently, got %+v", idDeepModB, c2)
	}

	// 2. Explicit resource_key mutual exclusion: two intents sharing session:admin serialize,
	// while an unlocked or differently keyed intent on the same host still runs concurrently.
	idResSame, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{
		"summary": "修改管理员 MFA 策略", "asset_ids": []int64{aBig}, "resource_key": "Session:Admin",
	}, 9, []int64{aBig}, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	idResOther, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{
		"summary": "测普通用户退款流", "asset_ids": []int64{aBig}, "resource_key": "session:user_b",
	}, 7, []int64{aBig}, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	tmHolder := e.beginIntentTelemetryWithMeta(task.ID, 7777, "work#0", 0, "", false, "portal.corp.test", 0, 0)
	tmHolder.setResourceKey("session:admin")
	defer e.endIntentTelemetry(7777)

	c3 := e.claimNext(task, "work#3")
	if c3 == nil || c3.ID != idResOther {
		t.Fatalf("expected different resource_key intent #%d claimed while session:admin #%d held, got %+v", idResOther, idResSame, c3)
	}
	if cBlocked := e.claimNext(task, "work#4"); cBlocked != nil {
		t.Fatalf("expected same resource_key intent #%d blocked while holder active, got %+v", idResSame, cBlocked)
	}
	e.endIntentTelemetry(7777)
	c4 := e.claimNext(task, "work#4")
	if c4 == nil || c4.ID != idResSame {
		t.Fatalf("expected #%d claimed after session:admin lock released, got %+v", idResSame, c4)
	}
	e.releaseClaimedLock(c4.ID)

	// 3. Concurrent claimNext race test: 8 goroutines racing on 4 intents with the
	// same resource_key must allow AT MOST 1 concurrent claim (zero race window).
	for i := 0; i < 4; i++ {
		if _, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{
			"summary":      fmt.Sprintf("并发互斥测试 #%d", i),
			"asset_ids":    []int64{aBig},
			"resource_key": "mutex:billing",
		}, 9, []int64{aBig}, nil, "planner"); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	var claimedIDs []int64
	var mu sync.Mutex
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if in := e.claimNext(task, fmt.Sprintf("racer#%d", idx)); in != nil {
				mu.Lock()
				claimedIDs = append(claimedIDs, in.ID)
				mu.Unlock()
			}
		}(g)
	}
	wg.Wait()
	if len(claimedIDs) != 1 {
		t.Fatalf("concurrent claimNext on same resource_key claimed %d intents (%v), want exactly 1", len(claimedIDs), claimedIDs)
	}
	e.releaseClaimedLock(claimedIDs[0])
}

func TestResolveIntentHostsIgnoresOOSAndConcreteHostSummaryPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("oos-lock-regression", "OOS 禁测域名不得导致跨站 host_lock 假死锁", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	taskIDInt, _ := strconv.ParseInt(task.ID, 10, 64)
	aPID, err := m.assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://pid-provider.bundesdruckerei.de/auth", TaskID: taskIDInt})
	if err != nil {
		t.Fatal(err)
	}
	aAcc, err := m.assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://account.eudi-hub.gov.de/login", TaskID: taskIDInt})
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)

	// Reproduces 18929 Task #165: both intents explicitly lock their own host AND
	// repeat "[*.]eid-service.de 一律 OOS 禁测" in summary. They must NOT share
	// eid-service.de as a lock key or deadlock each other!
	idA, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{
		"summary":   "深挖 pid-provider.bundesdruckerei.de 生产鉴权；注意 [*.]eid-service.de 一律 OOS 禁测",
		"asset_ids": []int64{aPID},
		"host_lock": true,
	}, 9, []int64{aPID}, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	idB, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{
		"summary":   "深挖 account.eudi-hub.gov.de 组织接口（[*.]eid-service.de 一律 OOS 禁测）",
		"asset_ids": []int64{aAcc},
		"host_lock": true,
	}, 8, []int64{aAcc}, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	c1 := e.claimNext(task, "work#1")
	if c1 == nil || c1.ID != idA {
		t.Fatalf("expected intent A #%d claimed first, got %+v", idA, c1)
	}
	defer e.releaseClaimedLock(c1.ID)

	for _, h := range e.resolveIntentHosts(task, c1) {
		if strings.Contains(h, "eid-service.de") {
			t.Fatalf("OOS domain leaked into resolveIntentHosts: %v", e.resolveIntentHosts(task, c1))
		}
	}

	c2 := e.claimNext(task, "work#2")
	if c2 == nil || c2.ID != idB {
		t.Fatalf("expected unrelated host intent B #%d claimed concurrently without OOS deadlock, got %+v", idB, c2)
	}
	e.releaseClaimedLock(c2.ID)
}

func TestPlannerSteerWorkCooldownAndEscalationRedirect(t *testing.T) {
	e := NewEngine(nil)
	const iid int64 = 4242
	_, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	e.registerWork(iid, cancel)
	defer e.detachWork(iid)

	tm := e.beginIntentTelemetryWithMeta("1", iid, "work#1", 0, agent.LaneDeep, true, "api.corp.test", 0, 0)
	defer e.endIntentTelemetry(iid)

	// 1st planner steer succeeds.
	if err := e.SteerWorkByPlanner(iid, "新源站 IP 10.0.0.1 可直连"); err != nil {
		t.Fatalf("1st SteerWorkByPlanner failed: %v", err)
	}

	// Immediate 2nd steer hits 2m cooldown.
	if err := e.SteerWorkByPlanner(iid, "顺便记得写 fact"); err == nil || !strings.Contains(err.Error(), "冷却") {
		t.Fatalf("expected cooldown rejection on immediate 2nd steer, got: %v", err)
	}

	// Human SteerWork stays completely unrestricted even during planner cooldown.
	if err := e.SteerWork(iid, "人工直接纠偏"); err != nil {
		t.Fatalf("human SteerWork should remain unrestricted, got: %v", err)
	}

	// Advance cooldown twice -> 2nd and 3rd planner steers succeed.
	for i := 2; i <= plannerMaxSteersPerIntent; i++ {
		tm.mu.Lock()
		tm.lastSteerAt = time.Now().Add(-plannerSteerCooldown - time.Second)
		tm.mu.Unlock()
		if err := e.SteerWorkByPlanner(iid, "跨资产同步"); err != nil {
			t.Fatalf("planner steer #%d failed: %v", i, err)
		}
	}

	// 4th planner steer hits per-run cap and redirects fast-model intent to escalate_work.
	tm.mu.Lock()
	tm.lastSteerAt = time.Now().Add(-plannerSteerCooldown - time.Second)
	tm.mu.Unlock()
	err := e.SteerWorkByPlanner(iid, "再催一次")
	if err == nil || !strings.Contains(err.Error(), "escalate_work") {
		t.Fatalf("expected cap rejection redirecting to escalate_work, got: %v", err)
	}
}

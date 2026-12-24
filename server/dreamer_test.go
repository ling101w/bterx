package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type stubServerDreamerProv struct {
	text string
}

func (s stubServerDreamerProv) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Content: []llm.ContentBlock{{Type: llm.BlockText, Text: s.text}}}, "end_turn", llm.Usage{}, nil
}

func (s stubServerDreamerProv) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestDreamerBackgroundSynthesisAndQuietGateWake(t *testing.T) {
	// 1. Quiet Gate must NEVER drop dreamer_advice triggers.
	if shouldSkipPlannerRound("edge", []agent.TriggerEvent{{Kind: "dreamer_advice", Detail: "chain"}}, true) {
		t.Fatal("quiet gate wrongly dropped dreamer_advice trigger")
	}

	// 2. End-to-end runDreamerOnce populates DreamerProposalsForTask and wakes Planner.
	e := NewEngine(nil)
	task := &Task{ID: "701", notify: make(chan struct{}, 8)}
	facts := []*db.Node{
		{ID: 101, Kind: db.KindFact, State: db.StateFactConfirmed, Origin: "work#1", Payload: []byte(`{"summary":"m.corp.test 泄露测试账号B JWT 凭据"}`)},
		{ID: 102, Kind: db.KindFact, State: db.StateFactConfirmed, Origin: "work#2", Payload: []byte(`{"summary":"pay.corp.test /api/order/detail 接受跨租户 order_id"}`)},
	}
	e.SetDreamerProvider(func() (llm.Provider, string) {
		return stubServerDreamerProv{
			text: `{"proposals":[{"kind":"chain_upgrade_advice","text":"用 m.corp.test 拿到的测试账号B JWT 去验证 pay.corp.test 订单越权","evidence":[{"kind":"fact","id":101,"quote":"测试账号B JWT"},{"kind":"fact","id":102,"quote":"跨租户 order_id"}]}]}`,
		}, "fast-stub"
	})

	e.runDreamerOnce(context.Background(), task, facts, 6)

	props := e.DreamerProposalsForTask(task.ID)
	if len(props) != 1 || props[0].Kind != "chain_upgrade_advice" {
		t.Fatalf("expected 1 chain_upgrade_advice proposal stored, got %+v", props)
	}
	evs := task.drainTriggers()
	if len(evs) != 1 || evs[0].Kind != "dreamer_advice" || !strings.Contains(evs[0].Detail, "pay.corp.test") {
		t.Fatalf("expected dreamer_advice wake trigger, got %+v", evs)
	}
}

func TestEscalateWorkAndWorkerFullMITMSettingPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	// 1. WorkerFullMITMCaptureEnabled defaults to true and toggles cleanly via settings.
	if !m.WorkerFullMITMCaptureEnabled() {
		t.Fatal("expected WorkerFullMITMCaptureEnabled default=true")
	}
	if err := m.SetWorkerFullMITMCapture(false); err != nil {
		t.Fatal(err)
	}
	if m.WorkerFullMITMCaptureEnabled() {
		t.Fatal("expected WorkerFullMITMCaptureEnabled=false after toggle")
	}
	if err := m.SetWorkerFullMITMCapture(true); err != nil {
		t.Fatal(err)
	}

	// 2. EscalateWork cancels active worker with AbortEscalateRelay and requeues exhausted intent in-place.
	task, err := m.CreateTask("escalate-relay-test", "原地强模型接力测试", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	e := NewEngine(m)
	iid1, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{"summary": "S级支付接口"}, 9, nil, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := transitionIntentState(task.Store, iid1, "open", "running"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	e.registerWork(iid1, cancel)
	defer e.detachWork(iid1)

	if err := e.EscalateWork(task, iid1, 9, "切强模型接力"); err != nil {
		t.Fatalf("EscalateWork running: %v", err)
	}
	if cause := context.Cause(ctx); cause != agent.AbortEscalateRelay {
		t.Fatalf("expected AbortEscalateRelay cancel cause, got %v", cause)
	}

	// Exhausted intent is re-queued to open with updated pinned_profile_id.
	iid2, err := task.Store.AddIntentWithParentsContext(context.Background(), map[string]any{"summary": "已耗尽的接口"}, 8, nil, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	_ = transitionIntentState(task.Store, iid2, "open", "running")
	_ = transitionIntentState(task.Store, iid2, "running", "exhausted")
	if err := e.EscalateWork(task, iid2, 11, "强模型补刀接力"); err != nil {
		t.Fatalf("EscalateWork exhausted: %v", err)
	}
	n2, err := task.Store.GetNode(iid2)
	if err != nil || n2.State != "open" || intentPinnedProfileID(n2) != 11 {
		t.Fatalf("expected exhausted intent #%d requeued open with profile 11, got state=%q pin=%d err=%v", iid2, n2.State, intentPinnedProfileID(n2), err)
	}
}

func TestLegacyChainReviewerRetired(t *testing.T) {
	in := []*db.AgentTrigger{
		{ID: 1, AgentKey: "reporter", Enabled: true},
		{ID: 2, AgentKey: agent.ChainReviewerKey, Enabled: true, IntervalSec: 900},
		{ID: 3, AgentKey: "custom_audit", Enabled: true},
	}
	got := filterRetiredAgentTriggers(in)
	if len(got) != 2 || got[0].AgentKey != "reporter" || got[1].AgentKey != "custom_audit" {
		t.Fatalf("expected chain_reviewer trigger filtered out, got %+v", got)
	}
}

func TestDreamerUTF8TruncationNeverSplitsChineseRunes(t *testing.T) {
	// Construct Chinese text whose length crosses 400/800/1000 bytes mid-rune.
	longCN := "A" + strings.Repeat("中文越权检测记录", 120) // 1 + 120*24 = 2881 bytes; 1000 lands inside a 3-byte rune
	for _, limit := range []int{400, 800, 1000} {
		out := truncateUTF8Bytes(longCN, limit)
		if len(out) > limit {
			t.Fatalf("truncateUTF8Bytes(%d) len=%d > limit", limit, len(out))
		}
		if !utf8.ValidString(out) {
			t.Fatalf("truncateUTF8Bytes(%d) produced invalid UTF-8!", limit)
		}
	}

	// Verify Dreamer.Reflect accepts snapshot built from long Chinese facts without invalid-source error.
	payload, _ := json.Marshal(map[string]any{"summary": longCN})
	facts := []*db.Node{{
		ID: 501, Kind: db.KindFact, State: db.StateFactConfirmed, Origin: "work#1", Payload: payload,
	}}
	snap := buildDreamerSnapshotWithContext(77, facts, nil, nil)
	if len(snap.Sources) != 1 || !utf8.ValidString(snap.Sources[0].Text) {
		t.Fatalf("expected 1 valid UTF-8 source, got %+v", snap.Sources)
	}
	if _, _, err := (agent.Dreamer{
		Enabled:  true,
		Provider: stubServerDreamerProv{text: `{"proposals":[]}`},
	}).Reflect(t.Context(), snap); err != nil {
		t.Fatalf("Dreamer.Reflect rejected truncated Chinese source: %v", err)
	}
}

type countingDreamerProv struct {
	calls atomic.Int32
}

func (c *countingDreamerProv) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	c.calls.Add(1)
	return llm.Message{Content: []llm.ContentBlock{{Type: llm.BlockText, Text: `{"proposals":[]}`}}}, "end_turn", llm.Usage{}, nil
}

func (c *countingDreamerProv) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestDreamerTriggersBeyond120FactsUsingMaxFactIDPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("dreamer-120-cap", "验证超过120条fact仍能触发Dreamer", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	var maxBefore int64
	for i := 0; i < 125; i++ {
		id, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": fmt.Sprintf("历史事实 #%d 确认正常", i)}, 5, db.StateFactConfirmed, "work#1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if id > maxBefore {
			maxBefore = id
		}
	}

	e := NewEngine(m)
	prov := &countingDreamerProv{}
	e.SetDreamerProvider(func() (llm.Provider, string) { return prov, "fast-stub" })
	// Simulate a previous Dreamer run that already saw up to maxBefore (>120 facts) and cooldown elapsed.
	e.dreamerStates.Store(task.ID, dreamerTaskState{
		lastRunAt:     time.Now().Add(-15 * time.Minute),
		lastMaxFactID: maxBefore,
	})

	// Adding only 5 new facts must NOT trigger yet.
	for i := 0; i < 5; i++ {
		if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": fmt.Sprintf("新增事实 #%d", i)}, 5, db.StateFactConfirmed, "work#2", nil); err != nil {
			t.Fatal(err)
		}
	}
	e.maybeTriggerDreamer(t.Context(), task)
	time.Sleep(50 * time.Millisecond)
	if prov.calls.Load() != 0 {
		t.Fatalf("expected 0 dreamer calls with only 5 new facts, got %d", prov.calls.Load())
	}

	// Adding the 6th new confirmed fact MUST trigger Dreamer even though total confirmed facts > 120!
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "新增第6条确认事实触发Dreamer"}, 5, db.StateFactConfirmed, "work#2", nil); err != nil {
		t.Fatal(err)
	}
	e.maybeTriggerDreamer(t.Context(), task)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && prov.calls.Load() == 0 {
		time.Sleep(25 * time.Millisecond)
	}
	if prov.calls.Load() != 1 {
		t.Fatalf("expected Dreamer to trigger beyond 120 facts via lastMaxFactID, calls=%d", prov.calls.Load())
	}
}

func TestDreamerRejectsChallengerOverlappingProposals(t *testing.T) {
	facts := []*db.Node{
		{ID: 201, Kind: db.KindFact, State: db.StateFactConfirmed, Origin: "work#1", Payload: []byte(`{"summary":"hostA returns 403 on POST"}`)},
		{ID: 202, Kind: db.KindFact, State: db.StateFactConfirmed, Origin: "work#2", Payload: []byte(`{"summary":"hostA returns 200 on POST with JSON"}`)},
	}
	snap := buildDreamerSnapshotWithContext(88, facts, nil, nil)
	// stalled_pivot_advice and contradicts belong to Challenger, so Dreamer must reject them.
	for _, payload := range []string{
		`{"proposals":[{"kind":"stalled_pivot_advice","text":"try graphql","evidence":[{"kind":"fact","id":201,"quote":"returns 403"}]}]}`,
		`{"proposals":[{"kind":"cross_asset_relation","relation":"contradicts","from_fact_id":201,"to_fact_id":202,"text":"conflict","evidence":[{"kind":"fact","id":201,"quote":"returns 403"},{"kind":"fact","id":202,"quote":"returns 200"}]}]}`,
	} {
		if _, _, err := (agent.Dreamer{
			Enabled:  true,
			Provider: stubServerDreamerProv{text: payload},
		}).Reflect(t.Context(), snap); err == nil {
			t.Fatalf("expected Dreamer to reject Challenger-overlapping proposal: %s", payload)
		}
	}
}

package server

import (
	"context"
	"iter"
	"strings"
	"testing"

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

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

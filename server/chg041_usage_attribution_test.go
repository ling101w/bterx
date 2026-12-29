package server

import (
	"context"
	"iter"
	"os"
	"strconv"
	"testing"

	"zhixu/agent"
	"zhixu/db"
	"zhixu/llmrec"
	"github.com/Autumn-27/norma/llm"
)

type chg041StaticProvider struct {
	text  string
	usage llm.Usage
}

func (p chg041StaticProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock(p.text)},
	}, "stop", p.usage, nil
}

func (p chg041StaticProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: p.usage.InputTokens, CacheReadTokens: p.usage.CacheReadTokens}}, nil) {
			return
		}
		if p.text != "" {
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.text}, nil) {
				return
			}
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: p.usage.OutputTokens}}, nil)
	}
}

func TestCHG041LLMUsageAttributionForDreamerChallengerVerifierAndReporter(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	taskRec, err := d.CreateTask("chg041-attr", "verify usage attribution", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskRec.ID)
	tidStr := strconv.FormatInt(taskRec.ID, 10)
	es := d.Exploration(taskRec.ExplorationID)

	fID, err := es.AddNode(db.KindFact, map[string]any{"summary": "confirmed jwt endpoint /api/v1/admin"}, 5, db.StateFactConfirmed, "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	factNode, err := es.GetNode(fID)
	if err != nil || factNode == nil {
		t.Fatalf("get fact: %v", err)
	}

	m := &Manager{pg: d, dir: t.TempDir(), tasks: map[string]*Task{}}
	tk := &Task{ID: tidStr, Store: es}
	m.tasks[tidStr] = tk
	e := NewEngine(m)

	// 1) Dreamer via llmrec.Wrap -> worker="dreamer", task_id=tidStr, expID=taskRec.ExplorationID
	dreamerProv := llmrec.Wrap(chg041StaticProvider{
		text:  `{"proposals":[]}`,
		usage: llm.Usage{InputTokens: 500, OutputTokens: 40, CacheReadTokens: 200},
	}, d, "fast-model", "FastProfile", "", "", func() bool { return false })
	e.SetDreamerProvider(func() (llm.Provider, string) { return dreamerProv, "fast-model" })
	e.runDreamerOnce(t.Context(), tk, []*db.Node{factNode}, fID)

	// 2) Challenger via llmrec.Wrap -> worker="challenger", task_id=tidStr, expID=taskRec.ExplorationID
	challengerProv := llmrec.Wrap(chg041StaticProvider{
		text:  "无毒假说，审计结束。",
		usage: llm.Usage{InputTokens: 600, OutputTokens: 50, CacheReadTokens: 300},
	}, d, "fast-model", "FastProfile", "", "", func() bool { return false })
	e.runChallengerOnce(t.Context(), tk, func() (llm.Provider, string) { return challengerProv, "fast-model" }, db.BarrenStreakReport{BarrenStreak: 3, TotalConcluded: 3})

	// 3) FindingVerifier via llmrec.Wrap -> worker="verifier", task_id=tidStr, expID=taskRec.ExplorationID
	verifierProv := llmrec.Wrap(chg041StaticProvider{
		text:  `{"verdict":"inconclusive","reason":"fixture","duplicate_of_finding_id":0,"primitive":"none","chain_opportunity":""}`,
		usage: llm.Usage{InputTokens: 700, OutputTokens: 60, CacheReadTokens: 100},
	}, d, "fast-model", "FastProfile", "", "", func() bool { return false })
	s := &Server{
		ctx:            t.Context(),
		m:              m,
		engine:         e,
		chatBusy:       map[string]bool{},
		chatCancel:     map[string]context.CancelCauseFunc{},
		llmOn:          true,
		llmProv:        verifierProv,
		llmCfg:         agent.Config{Model: "fast-model"},
		profChatAgents: map[int64]*agent.ChatAgent{},
	}
	res := s.runSemanticFindingVerifier(t.Context(), taskRec.ID, &db.DBFinding{
		ID:        999,
		TaskID:    &taskRec.ID,
		VulnClass: "idor",
		Severity: "high",
		Name:     "fixture finding",
		Summary:  "fixture summary",
		Evidence: "GET /api/v1/admin 200",
	})
	if res.Verdict != "inconclusive" {
		t.Fatalf("unexpected verifier verdict: %+v", res)
	}

	// 4) Triggered Reporter conversation via ChatAgent -> worker="reporter", task_id=tidStr, expID=taskRec.ExplorationID
	reporterProv := llmrec.Wrap(chg041StaticProvider{
		text:  "报告撰写完成。",
		usage: llm.Usage{InputTokens: 800, OutputTokens: 70, CacheReadTokens: 400},
	}, d, "rep-model", "RepProfile", "", "", func() bool { return false })
	s.chatAgent = agent.NewChatAgent(reporterProv, "rep-model", m.dir, nil, 128000)
	conv, err := d.CreateConversation("reporter", "triggered reporter test", nil)
	if err != nil {
		t.Fatal(err)
	}
	busyKey := s.convBusyKey(conv.ID)
	s.chatBusy[busyKey] = true
	s.runConversationSyncWithTask(conv, "请撰写漏洞报告", busyKey, taskRec.ID)

	// Verify all 4 roles landed in llm_usage with exact non-empty worker, task_id, and exploration_id.
	rows, err := d.Query(`SELECT COALESCE(worker,''), COALESCE(task_id,''), COALESCE(exploration_id,0), input_tokens, cache_read FROM llm_usage WHERE task_id = $1`, tidStr)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]struct {
		expID int64
		inTok int
		cache int
	}{}
	for rows.Next() {
		var w, tid string
		var expID int64
		var inTok, cache int
		if err := rows.Scan(&w, &tid, &expID, &inTok, &cache); err != nil {
			t.Fatal(err)
		}
		if w == "" {
			t.Fatalf("found empty worker in llm_usage for task %s", tid)
		}
		got[w] = struct {
			expID int64
			inTok int
			cache int
		}{expID: expID, inTok: inTok, cache: cache}
	}
	for _, want := range []struct {
		role  string
		inTok int
		cache int
	}{
		{"dreamer", 500, 200},
		{"challenger", 600, 300},
		{"verifier", 700, 100},
		{"reporter", 800, 400},
	} {
		rec, ok := got[want.role]
		if !ok {
			t.Fatalf("missing llm_usage row for worker=%q (got=%+v)", want.role, got)
		}
		if rec.expID != taskRec.ExplorationID || rec.inTok != want.inTok || rec.cache != want.cache {
			t.Fatalf("worker=%q got=%+v want expID=%d in=%d cache=%d", want.role, rec, taskRec.ExplorationID, want.inTok, want.cache)
		}
	}
}

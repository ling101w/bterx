package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"zhixu/db"
)

func TestWorkingDocContextTieredBudgetPreservesStorageAndNeedsReview(t *testing.T) {
	now := time.Now()
	entries := make([]db.WorkingDocEntry, 0, 26)
	// Add 1 parked decision flagged needs_review (MUST always render full, never dropped).
	entries = append(entries, db.WorkingDocEntry{
		Key: "D1", Section: db.WDocSecDecision, Status: db.WDocStatusParked,
		Validity: db.WDocValidityNeedsReview, StaleReason: "fact #67 已撤回",
		Summary: "暂停陌生设备方向排查", RefNodeIDs: []int64{67}, UpdatedAt: now.Add(-time.Hour),
	})
	// Add 24 active/parked entries so Context overflows tight 900-rune budget.
	for i := 2; i <= 25; i++ {
		entries = append(entries, db.WorkingDocEntry{
			Key: fmt.Sprintf("D%d", i), Section: db.WDocSecDecision, Status: db.WDocStatusParked,
			Validity: db.WDocValidityValid,
			Summary:  fmt.Sprintf("待观察方向 #%d：涉及内部微服务鉴权链与签名校验路径", i),
			Body:     db.WorkingDocEntryBody{ReopenWhen: fmt.Sprintf("secret_%d", i)},
			UpdatedAt: now.Add(-time.Duration(i) * time.Minute),
		})
	}
	// Add 1 refuted hypothesis (Tier 3 index).
	entries = append(entries, db.WorkingDocEntry{
		Key: "H9", Section: db.WDocSecHypothesis, Status: db.WDocStatusRefuted,
		Validity: db.WDocValidityValid, Summary: "旧假设已证伪", UpdatedAt: now,
	})

	doc := &db.WorkingDocument{
		TaskID: 1, Revision: 7, GraphSeq: 200,
		Entries: entries, ArchivedCount: 4,
	}
	rendered := RenderWorkingDocumentContext(doc, WorkingDocRenderOptions{MaxContextRunes: 900})

	// Tier 1 needs_review entry MUST appear full with BOTH status=parked and NEEDS_REVIEW.
	if !strings.Contains(rendered, "D1 [parked | ⚠ NEEDS_REVIEW: fact #67 已撤回]") {
		t.Fatalf("missing Tier-1 needs_review entry with orthogonal status preserved:\n%s", rendered)
	}
	// Overflow + closed items MUST appear as compact index instead of deleting storage.
	if !strings.Contains(rendered, "## 折叠索引") || !strings.Contains(rendered, "H9 [hypothesis/refuted]") {
		t.Fatalf("expected overflow/closed compact index section:\n%s", rendered)
	}
	if !strings.Contains(rendered, "Working Set 26 条 / 已归档 4 条") {
		t.Fatalf("expected storage stats footer preserving counts:\n%s", rendered)
	}
}

func TestWorkingDocToolEndToEndAndPolicyGate(t *testing.T) {
	pg := testDB(t)
	task, err := pg.CreateTask("agent-wdoc-tool", "verify update_working_doc tool", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	defer pg.DeleteTask(task.ID)
	ts := pg.Exploration(task.ExplorationID)
	fid, err := ts.AddNode(db.KindFact, map[string]any{"summary": "发现 /api/v2/open 缺签名校验"}, 5, db.StateFactConfirmed, "work#1", nil)
	if err != nil {
		t.Fatalf("add fact: %v", err)
	}

	tsx := NewToolSet(ts, "planner")
	tsx.SetTaskID(task.ID)
	tsx.SetWorkingDocStore(pg)

	// Single-variable isolation: DropWorkingDocTool removes update_working_doc when flag off.
	allTools := tsx.PlannerTools()
	dropped := DropWorkingDocTool(allTools)
	if len(dropped) != len(allTools)-1 {
		t.Fatalf("expected DropWorkingDocTool to drop exactly 1 tool (%d -> %d)", len(allTools), len(dropped))
	}

	// Execute update_working_doc tool cleanly.
	tool := tsx.updateWorkingDocTool()
	payload := fmt.Sprintf(`{"base_revision":0,"ops":[{"op":"upsert","section":"decision","status":"parked","summary":"暂缓 /v2/open 深度利用","reason":"缺 appSecret","ref_node_ids":[%d],"reopen_when":"appSecret,client_secret"}]}`, fid)
	res, err := tool.Call(context.Background(), json.RawMessage(payload), nil)
	if err != nil || res.IsError {
		t.Fatalf("update_working_doc failed: err=%v res=%+v", err, res)
	}

	// Verify structured parked wakeup matches new fact text.
	parked, err := pg.ListWorkingDocParkedDecisions(context.Background(), task.ID)
	if err != nil || len(parked) != 1 {
		t.Fatalf("expected 1 parked decision, got %+v err=%v", parked, err)
	}
	hits := MatchWorkingDocParkedConditions(parked, "从 JS bundle 提取到生产 appSecret=xxxx")
	if len(hits) != 1 || hits[0].TargetID != "D1" {
		t.Fatalf("expected parked decision D1 wakeup hit, got %+v", hits)
	}

	// Policy cap: allow 2 update_working_doc calls per round (1 normal + 1 conflict retry), block 3rd.
	pol := newPlannerRoundPolicy(func() (bool, error) { return true, nil }, func() (bool, error) { return true, nil }, false)
	h := pol.hooks()
	for i := 1; i <= 2; i++ {
		if blocked, msg, _ := h.PreToolUse(context.Background(), UpdateWorkingDocToolName, []byte(`{"ops":[]}`)); blocked {
			t.Fatalf("call %d should pass, got block: %s", i, msg)
		}
	}
	if blocked, _, _ := h.PreToolUse(context.Background(), UpdateWorkingDocToolName, []byte(`{"ops":[]}`)); !blocked {
		t.Fatal("expected 3rd update_working_doc in same round to be blocked")
	}

	// Cold-handoff overview for 2x2 experiment Arms C & D strips transient prose history
	// while keeping live operational state.
	rawOv := map[string]any{
		"task":                map[string]any{"goal": "find vulns"},
		"running_intents":     []any{map[string]any{"id": 1}},
		"worker_slots":        map[string]any{"total": 3, "busy": 1, "idle": 2},
		"recent_done_intents": []any{"should be stripped"},
		"recent_facts":        []any{"should be stripped"},
		"cold_digests":        []any{"should be stripped"},
		"chain_view":          []any{"should be stripped"},
	}
	cold := coldHandoffOverview(rawOv)
	if cold["overview_mode"] != "cold_handoff" {
		t.Fatalf("expected overview_mode=cold_handoff, got %+v", cold)
	}
	for _, stripped := range []string{"recent_done_intents", "recent_facts", "cold_digests", "chain_view"} {
		if _, exists := cold[stripped]; exists {
			t.Fatalf("expected %s to be stripped in cold_handoff mode", stripped)
		}
	}
	if _, ok := cold["running_intents"]; !ok {
		t.Fatal("expected running_intents to be preserved in cold_handoff mode")
	}
}

func TestWorkingDocDecouplesLegacyPlannerMemoPrompt(t *testing.T) {
	baseSys := plannerSystem("find all flags", "", "")
	if !strings.Contains(baseSys, "<planner_memo>") {
		t.Fatalf("baseline plannerSystem (ARTEX_WORKING_DOC=0) must keep <planner_memo> untouched")
	}
	wdocSys := AdaptPlannerSystemForWorkingDoc(baseSys)
	if strings.Contains(wdocSys, "<planner_memo>") {
		t.Fatalf("working doc mode must not instruct planner to emit <planner_memo>:\n%s", wdocSys)
	}
	if !strings.Contains(wdocSys, "update_working_doc") || !strings.Contains(wdocSys, "reopen_when") {
		t.Fatalf("working doc system prompt must instruct update_working_doc and reopen_when:\n%s", wdocSys)
	}
	renderedEmpty := RenderWorkingDocumentContext(nil, WorkingDocRenderOptions{})
	if strings.Contains(renderedEmpty, "PLANNER_MEMO") {
		t.Fatalf("working doc context must not reference legacy PLANNER_MEMO:\n%s", renderedEmpty)
	}
}

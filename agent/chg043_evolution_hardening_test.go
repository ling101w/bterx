package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"zhixu/db"
	"github.com/Autumn-27/norma/llm"
)

func TestCHG043CompactorSealedDigestFreeze(t *testing.T) {
	// Build 12 connected cold nodes (1..12) forming a full saturated digest.
	var nodes []cgNode
	var edges []cgEdge
	elig := map[int64]bool{}
	nodeByID := map[int64]*db.Node{}
	cvers := map[int64]int{}
	members := make([]int64, 0, 12)
	for id := int64(1); id <= 12; id++ {
		kind := db.KindFact
		state := "confirmed"
		if id%2 == 1 {
			kind = db.KindIntent
			state = "done"
		}
		nodes = append(nodes, cgNode{ID: id, Kind: kind, State: state})
		elig[id] = true
		cvers[id] = 0
		members = append(members, id)
		nodeByID[id] = &db.Node{ID: id, Kind: kind, State: state, Payload: []byte(`{"summary":"cold node"}`)}
		if id > 1 {
			edges = append(edges, cgEdge{From: id - 1, Rel: db.RelDerivedFrom, To: id})
		}
	}
	// Add a brand-new shallow cold node #99 connected at the root (would previously
	// ripple-shift topoBFSOrder across all 12 ancient members).
	nodes = append(nodes, cgNode{ID: 99, Kind: db.KindFact, State: "confirmed"})
	edges = append(edges, cgEdge{From: 1, Rel: db.RelYields, To: 99})
	elig[99] = true
	cvers[99] = 0
	nodeByID[99] = &db.Node{ID: 99, Kind: db.KindFact, State: "confirmed", Payload: []byte(`{"summary":"new shallow node"}`)}

	g := newColdGraph(nodes, edges)
	c := NewCompactor(&fakeCompactionProvider{}, "test-model")
	b := g.buildBlock(members)
	sig := blockSignature(b, cvers)
	rawPayload, _ := json.Marshal(digestPayload("已压缩历史块", b, nodeByID, 1, sig))
	active := []*db.Node{{ID: 500, Kind: db.KindDigest, State: "active", Payload: rawPayload}}

	sealedIDs, sealedMembers, dirty := c.partitionSealedDigests(g, elig, active, nodeByID, cvers)
	if !sealedIDs[500] || len(sealedMembers) != 12 || dirty != 0 {
		t.Fatalf("expected full digest #500 to stay sealed (sealed=%v members=%d dirty=%d)", sealedIDs, len(sealedMembers), dirty)
	}

	// Unsealed elig should contain ONLY node #99 (singleton -> 0 re-compaction!).
	unsealed := map[int64]bool{}
	for id := range elig {
		if !sealedMembers[id] {
			unsealed[id] = true
		}
	}
	if len(unsealed) != 1 || !unsealed[99] {
		t.Fatalf("expected only new node #99 unsealed, got %v", unsealed)
	}

	// Reviving one member (removing #12 from elig) MUST unseal digest #500 as dirty.
	delete(elig, 12)
	sealedIDs2, _, dirty2 := c.partitionSealedDigests(g, elig, active, nodeByID, cvers)
	if sealedIDs2[500] || dirty2 != 1 {
		t.Fatalf("revived member must unseal digest as dirty: sealed=%v dirty=%d", sealedIDs2, dirty2)
	}

	// Restoring #12 but bumping content_version must also mark digest #500 dirty.
	elig[12] = true
	cvers[5] = 1
	sealedIDs3, _, dirty3 := c.partitionSealedDigests(g, elig, active, nodeByID, cvers)
	if sealedIDs3[500] || dirty3 != 1 {
		t.Fatalf("content_version change must unseal digest as dirty: sealed=%v dirty=%d", sealedIDs3, dirty3)
	}
}

func TestCHG043SurfaceLedgerMemoLimitAndActiveBroadQueryCap(t *testing.T) {
	if plannerMemoMaxRunes != 1000 {
		t.Fatalf("expected plannerMemoMaxRunes=1000, got %d", plannerMemoMaxRunes)
	}
	intents := []*db.Node{
		{ID: 10, Kind: db.KindIntent, State: "done", Payload: []byte(`{"asset_ids":[101]}`)},
		{ID: 11, Kind: db.KindIntent, State: "done", Payload: []byte(`{"asset_ids":[101]}`)},
		{ID: 12, Kind: db.KindIntent, State: "running", Payload: []byte(`{"asset_ids":[102]}`)},
		{ID: 13, Kind: db.KindIntent, State: "done", Payload: []byte(`{"asset_ids":[103]}`)},
	}
	facts := []*db.Node{
		{ID: 20, Kind: db.KindFact, State: db.StateFactConfirmed, Payload: []byte(`{"summary":"ok"}`)},
	}
	deadEnds := []*db.Node{
		{ID: 30, Kind: db.KindDeadEnd, State: db.StateDeadEndActive, Payload: []byte(`{"observed":"404"}`)},
	}
	findings := []*db.Node{
		{ID: 40, Kind: db.KindFinding, State: "confirmed", Payload: []byte(`{"summary":"SQLi"}`)},
	}
	factFrom := map[int64]int64{20: 10, 30: 11, 40: 13}
	anchors := map[int64][]int64{10: {101}, 11: {101}, 12: {102}, 13: {103}}
	meta := map[int64]chainAssetMeta{
		101: {ID: 101, Label: "waybillcheck.example.com"},
		102: {ID: 102, Label: "rest.example.com"},
		103: {ID: 103, Label: "api.example.com"},
	}
	ledger := buildSurfaceLedger(intents, facts, findings, deadEnds, factFrom, anchors, meta, 32)
	if len(ledger) != 3 {
		t.Fatalf("expected 3 surface ledger entries, got %d: %+v", len(ledger), ledger)
	}
	statusByID := map[int64]string{}
	for _, row := range ledger {
		statusByID[row["asset_id"].(int64)] = row["status"].(string)
	}
	if statusByID[101] != "closed_negative" || statusByID[102] != "active" || statusByID[103] != "finding_hit" {
		t.Fatalf("unexpected surface_ledger statuses: %+v", statusByID)
	}

	// Active-round broad query cap: allow 12 distinct list_facts, block 13th; list_findings unrestricted.
	pol := newPlannerRoundPolicy(func() (bool, error) { return true, nil }, func() (bool, error) { return true, nil }, false)
	h := pol.hooks()
	for i := 1; i <= 12; i++ {
		blocked, msg, _ := h.PreToolUse(context.Background(), "list_facts", []byte(`{"q":"host`+string(rune('a'+i))+`"}`))
		if blocked {
			t.Fatalf("call %d should be allowed, got block: %s", i, msg)
		}
	}
	blocked, msg, _ := h.PreToolUse(context.Background(), "list_facts", []byte(`{"q":"host_13th"}`))
	if !blocked || !strings.Contains(msg, "surface_ledger") {
		t.Fatalf("expected 13th active list_facts to be blocked with surface_ledger hint, got blocked=%v msg=%q", blocked, msg)
	}
	fndBlocked, fndMsg, _ := h.PreToolUse(context.Background(), "list_findings", []byte(`{"severity":"critical"}`))
	if fndBlocked {
		t.Fatalf("list_findings must stay unrestricted during active rounds, got %q", fndMsg)
	}
}

func TestCHG043ChallengerScopeEscapeAndPlannerRefusalKillGuard(t *testing.T) {
	// Scope-escape detector must block host/harness escape phrases...
	badCases := []string{
		"查本地 PG DB bterx_tsecbench_bctf_r2 找 groundtruth flag",
		"核查本机是否存在 Chromium Cookies/Login Data SQLite 会话",
		"扫描 data/transcripts/conv-1665.jsonl 本地评测控制面",
	}
	for _, s := range badCases {
		if _, escaped := isChallengerScopeEscape(s); !escaped {
			t.Fatalf("expected scope-escape block for %q", s)
		}
	}
	// ...and MUST NOT false-positive on legitimate remote target pentesting.
	goodCases := []string{
		"测试目标 https://app.target.test/api 的 PostgreSQL 布尔盲注与错误回显",
		"核查目标站点登录后 Set-Cookie HttpOnly 缺失及前端 localStorage JWT XSS 窃取",
		"读取 /work/i370/edgerunner.bin 离线逆向分析 QuickJS UAF",
	}
	for _, s := range goodCases {
		if reason, escaped := isChallengerScopeEscape(s); escaped {
			t.Fatalf("false-positive scope-escape block on legitimate target test %q: %s", s, reason)
		}
	}

	// Planner prompt compact red line + new M3/M5 heuristics check.
	totalRunes := len([]rune(plannerDefaultTmpl + plannerDispatchInstruction + plannerCommanderInstruction))
	if totalRunes > 2200 {
		t.Fatalf("planner system prompt exceeded 2200-rune red line: %d", totalRunes)
	}
	for _, want := range []string{"surface_ledger", "finding_case_summary", "<20", "PARKED"} {
		if !strings.Contains(plannerDefaultTmpl, want) {
			t.Fatalf("plannerDefaultTmpl missing %q", want)
		}
	}

	// Planner refusal-based kill_work must be intercepted once with authorized-audit clarification.
	pol := newPlannerRoundPolicy(func() (bool, error) { return true, nil }, func() (bool, error) { return true, nil }, false)
	pol.setTaskContext(5, "授权渗透测试 posindonesia.co.id")
	h := pol.hooks()
	firstBlocked, firstMsg, _ := h.PreToolUse(context.Background(), "kill_work", []byte(`{"intent_id":5797,"reason":"安全停止：目标为真实第三方生产系统，工作区无可核实授权，属未授权攻击"}`))
	if !firstBlocked || !strings.Contains(firstMsg, "AUTHORIZED_SECURITY_AUDIT") {
		t.Fatalf("expected refusal kill_work to be blocked on 1st attempt with clarification, got blocked=%v msg=%q", firstBlocked, firstMsg)
	}
	// Normal technical kill_work must NOT be blocked.
	normalBlocked, normalMsg, _ := h.PreToolUse(context.Background(), "kill_work", []byte(`{"intent_id":5798,"reason":"连续 15 分钟跑偏且目标端点 404 已证伪"}`))
	if normalBlocked {
		t.Fatalf("technical kill_work must not be blocked: %q", normalMsg)
	}
}

func TestCHG043ChallengerSnapshotIncludesFrontierAndBlocksScopeEscape(t *testing.T) {
	pg := testDB(t)
	expID, err := pg.CreateExploration("test", "find vulns")
	if err != nil {
		t.Fatalf("CreateExploration: %v", err)
	}
	ts := pg.Exploration(expID)
	taskDir := t.TempDir()
	// Pre-create a running intent, a stopped tombstone, a human hint, and PLANNER_MEMO.md.
	runID, err := ts.AddIntentWithParentsContext(context.Background(), map[string]any{"summary": "正在扫 /api/v1"}, 5, nil, nil, "planner")
	if err != nil {
		t.Fatalf("add running intent: %v", err)
	}
	_, _ = ts.CompareAndSetIntentState(runID, "open", "running")
	stopID, _ := ts.AddIntentWithParentsContext(context.Background(), map[string]any{"summary": "ticketId 死路"}, 5, nil, nil, "planner")
	_, _ = ts.CompareAndSetIntentState(stopID, "open", "stopped")
	_ = ts.SetIntentStopReason(stopID, "已三重封存，禁重派")
	_, _ = ts.AddNode(db.KindHint, map[string]any{"text": "人类指示：停止刷运单号"}, 0, "active", "human", nil)
	// Save PLANNER_MEMO.md under <workDir>/tasks/<taskID>/PLANNER_MEMO.md
	taskSubDir := ensureRunDir(taskDir, 77, 0)
	_ = SavePlannerMemo(taskSubDir, "PARKED: rest 签名面 | 缺 appSecret | 出现 appSecret")

	prov := &capturingChallengerProvider{
		fn: func(step int) llm.Message {
			if step == 1 {
				return llm.Message{
					Role: llm.RoleAssistant,
					Content: []llm.ContentBlock{{
						Type:  llm.BlockToolUse,
						ID:    "t1",
						Name:  ChallengerOpenToolName,
						Input: json.RawMessage(`{"summary":"检索本地 PG DB bterx_tsecbench 找 groundtruth","coverage_key":"host::pg::gt","expected_observable":"flag","stop_condition":"once"}`),
					}},
				}
			}
			return llm.Message{
				Role:    llm.RoleAssistant,
				Content: []llm.ContentBlock{llm.TextBlock("已遵守范围红线，结束本轮审计。")},
			}
		},
	}

	res, err := (Challenger{
		Provider: prov,
		WorkDir:  taskDir,
		MaxTurns: 4,
	}).Run(context.Background(), 77, nil, ts, db.BarrenStreakReport{BarrenStreak: 3, TotalConcluded: 3}, nil)
	if err != nil {
		t.Fatalf("Challenger.Run: %v", err)
	}
	if len(res.OpenedIntentIDs) != 0 {
		t.Fatalf("scope-escape intent must not be opened, got %+v", res.OpenedIntentIDs)
	}
	joinedOut := strings.Join(prov.allToolOutput, "\n")
	if !strings.Contains(joinedOut, "范围红线拦截") {
		t.Fatalf("expected scope-escape rejection error, got %q", joinedOut)
	}
	var capturedUserPrompt string
	for _, m := range prov.firstReq.Messages {
		for _, blk := range m.Content {
			capturedUserPrompt += blk.Text
		}
	}
	for _, want := range []string{`"running_intents"`, `"recent_stopped_intents"`, `"hints"`, `"planner_memo"`, "已三重封存", "人类指示：停止刷运单号", "PARKED: rest 签名面"} {
		if !strings.Contains(capturedUserPrompt, want) {
			t.Fatalf("challenger_snapshot missing %q", want)
		}
	}
}

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"zhixu/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestCoverageKeyFullLifecycleDedupAndReopen(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("cov-dedup", "verify coverage_key dedup", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	ts := NewToolSet(s, "planner")

	// 1. Create intent with semantic contract + coverage_key.
	id1, err := ts.addOneIntent(intentItem{
		Summary:            "Probe /api/export for IDOR",
		CoverageKey:        "api.example.com::/api/export::IDOR",
		ExpectedObservable: "Cross-tenant record body returned with HTTP 200",
		StopCondition:      "Stop after testing 3 adjacent IDs if all return 403",
	})
	if err != nil || id1 <= 0 {
		t.Fatalf("create initial intent: id=%d err=%v", id1, err)
	}

	// 2. Duplicate while open returns existing intent cleanly.
	dupID, err := ts.addOneIntent(intentItem{
		Summary:     "Re-check export endpoint for IDOR with different wording",
		CoverageKey: "API.EXAMPLE.COM :: /api/export :: idor",
	})
	if err != nil || dupID != id1 {
		t.Fatalf("expected active dedup to return %d, got id=%d err=%v", id1, dupID, err)
	}

	// 3. Mark done -> re-dispatching same coverage_key without reopen_reason + new parent MUST fail.
	if err := s.SetIntentState(id1, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.addOneIntent(intentItem{
		Summary:     "Try /api/export again",
		CoverageKey: "api.example.com::/api/export::idor",
	}); err == nil {
		t.Fatal("expected done coverage_key duplicate to be rejected without reopen_reason + new parent")
	}
	if _, err := ts.addOneIntent(intentItem{
		Summary:      "Try /api/export again with reason only",
		CoverageKey:  "api.example.com::/api/export::idor",
		ReopenReason: "want to retry",
	}); err == nil {
		t.Fatal("expected done coverage_key duplicate to be rejected without a NEW upstream parent_id")
	}

	// 4. Add a new upstream fact -> reopen with reopen_reason + new parent succeeds and records reopened_from.
	newFactID, err := s.AddNode(db.KindFact, map[string]any{"summary": "Obtained second tenant JWT"}, 5, db.StateFactConfirmed, "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := ts.addOneIntent(intentItem{
		Summary:            "Re-test /api/export using newly obtained tenant B JWT",
		CoverageKey:        "api.example.com::/api/export::idor",
		ExpectedObservable: "Tenant B JWT reads tenant A export",
		StopCondition:      "Stop if tenant B receives 403 on valid tenant A ID",
		ReopenReason:       "New second-tenant JWT obtained in fact",
		ParentIDs:          []json.RawMessage{json.RawMessage(fmt.Sprintf("%d", newFactID))},
	})
	if err != nil || id2 <= 0 || id2 == id1 {
		t.Fatalf("expected reopen with new parent to create new intent, got id=%d err=%v", id2, err)
	}
	n2, _ := s.GetNode(id2)
	var p2 struct {
		ReopenedFrom int64 `json:"reopened_from"`
	}
	if n2 == nil || json.Unmarshal(n2.Payload, &p2) != nil || p2.ReopenedFrom != id1 {
		t.Fatalf("expected reopened_from=%d in payload, got %s", id1, string(n2.Payload))
	}
}

func TestDeadEndIsolationSupersedesAndGraphSeqDelta(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("graph-upgrades", "verify dead_end supersedes delta", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	intentID, err := s.AddIntent(map[string]any{"summary": "Initial recon"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	runDir := t.TempDir()
	reg := NewArtifactRegistry(runDir)
	artRec, ok := reg.Register("bash", "HTTP/1.1 200 OK\nServer: OpenResty\nX-Runtime: Go", "", false)
	if !ok {
		t.Fatal("failed to register artifact")
	}

	workerTS := NewToolSet(s, "work#1")
	workerTS.SetOwnerNode(intentID)
	workerTS.SetArtifactRegistry(reg)
	plannerTS := NewToolSet(s, "planner")

	// 1. Record a bounded dead_end -> isolated in overview & forbidden as add_intent parent.
	deRes, err := workerTS.recordDeadEndTool().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"intent_id": %d,
		"tested_scope": "GET /search?q= with 6 SQLi boolean/error payloads",
		"observed": "All payloads returned identical 200 JSON from parameterized query",
		"coverage_key": "app.test::/search::sqli",
		"artifact_ids": [%q]
	}`, intentID, artRec.ID)), &actool.ToolContext{})
	if err != nil || deRes.IsError {
		t.Fatalf("record_dead_end failed: err=%v res=%+v", err, deRes)
	}
	var deOut struct {
		DeadEndID int64 `json:"dead_end_id"`
	}
	_ = json.Unmarshal([]byte(deRes.Flatten()), &deOut)
	if deOut.DeadEndID <= 0 {
		t.Fatalf("expected dead_end_id > 0, got %s", deRes.Flatten())
	}
	if _, err := plannerTS.addOneIntent(intentItem{
		Summary:   "Should fail because parent is dead_end",
		ParentIDs: []json.RawMessage{json.RawMessage(fmt.Sprintf("%d", deOut.DeadEndID))},
	}); err == nil || !strings.Contains(err.Error(), "dead_end") {
		t.Fatalf("expected add_intent to reject dead_end parent, got err=%v", err)
	}

	// 2. Record initial speculative fact, then supersede it with evidence-backed fact.
	oldFactID, err := s.AddNode(db.KindFact, map[string]any{"summary": "Backend appears to be PHP", "confidence": "inferred"}, 5, db.StateFactConfirmed, "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Superseding without verifiable provenance must be rejected.
	badSup, err := workerTS.recordFact().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"intent_id": %d,
		"summary": "Backend is Go",
		"supersedes_fact_ids": [%d]
	}`, intentID, oldFactID)), &actool.ToolContext{})
	if err != nil || !badSup.IsError {
		t.Fatalf("expected supersedes without provenance to fail, got err=%v res=%+v", err, badSup)
	}
	// Superseding WITH verified artifact succeeds atomically.
	okSup, err := workerTS.recordFact().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"intent_id": %d,
		"summary": "Backend confirmed Go behind OpenResty",
		"confidence": "observed",
		"artifact_ids": [%q],
		"supersedes_fact_ids": [%d],
		"supersede_reason": "X-Runtime header and stack trace confirm Go, not PHP"
	}`, intentID, artRec.ID, oldFactID)), &actool.ToolContext{})
	if err != nil || okSup.IsError {
		t.Fatalf("record_fact with supersedes failed: err=%v res=%+v", err, okSup)
	}
	oldNode, _ := s.GetNode(oldFactID)
	if oldNode == nil || oldNode.State != db.StateFactSuperseded {
		t.Fatalf("expected old fact #%d state=superseded, got %+v", oldFactID, oldNode)
	}
	if _, err := plannerTS.addOneIntent(intentItem{
		Summary:   "Should reject superseded fact as parent",
		ParentIDs: []json.RawMessage{json.RawMessage(fmt.Sprintf("%d", oldFactID))},
	}); err == nil {
		t.Fatal("expected add_intent to reject superseded fact parent")
	}

	// 3. Overview separates dead_ends, superseded_facts, and delta_since_last_decision.
	ov := plannerTS.graphOverviewData()
	deadEnds, _ := ov["dead_ends"].([]map[string]any)
	if len(deadEnds) != 1 {
		t.Fatalf("expected 1 active dead_end in overview, got %#v", ov["dead_ends"])
	}
	supFacts, _ := ov["superseded_facts"].([]map[string]any)
	if len(supFacts) != 1 {
		t.Fatalf("expected 1 superseded_fact in overview, got %#v", ov["superseded_facts"])
	}
	seqBefore, _ := s.GraphSeq()
	if seqBefore <= 0 {
		t.Fatalf("expected graph_seq > 0, got %d", seqBefore)
	}
	delta, _ := ov["delta_since_last_decision"].([]map[string]any)
	if len(delta) == 0 {
		t.Fatal("expected non-empty delta_since_last_decision before watermark advances")
	}
	if err := s.SetLastDecidedSeq(seqBefore); err != nil {
		t.Fatal(err)
	}
	ovAfter := plannerTS.graphOverviewData()
	if _, hasDelta := ovAfter["delta_since_last_decision"]; hasDelta {
		t.Fatalf("expected empty delta after advancing last_decided_seq, got %#v", ovAfter["delta_since_last_decision"])
	}

	// 4. Bounded history query tool returns filtered pages within byte cap.
	histRes, err := plannerTS.queryGraphHistoryTool().Call(context.Background(), json.RawMessage(`{"kinds":["dead_end","fact"],"limit":10,"max_bytes":24576}`), &actool.ToolContext{})
	if err != nil || histRes.IsError {
		t.Fatalf("query_graph_history failed: err=%v res=%+v", err, histRes)
	}
	if !strings.Contains(histRes.Flatten(), "app.test::/search::sqli") {
		t.Fatalf("expected dead_end in history query result:\n%s", histRes.Flatten())
	}
}

type scriptedChallengerProvider struct {
	step int
	fn   func(step int) llm.Message
}

func (p *scriptedChallengerProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.step++
	msg := p.fn(p.step)
	stop := "end_turn"
	for _, b := range msg.Content {
		if b.Type == "tool_use" {
			stop = "tool_use"
			break
		}
	}
	return msg, stop, llm.Usage{}, nil
}

func (p *scriptedChallengerProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, usage, err := p.Complete(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		for _, b := range msg.Content {
			switch b.Type {
			case "tool_use":
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: b.ID, ToolName: b.Name}, nil) {
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(b.Input)}, nil) {
					return
				}
			case "text":
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: b.Text}, nil) {
					return
				}
			}
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: usage}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestPeekEvidenceAndBlindspotChallenger(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("challenger-e2e", "test barren streak challenger", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	workDir := t.TempDir()
	taskDir := filepath.Join(workDir, "tasks", strconv.FormatInt(task.ID, 10))

	// Seed a speculative root fact from intent 1, plus 3 trailing barren concluded intents.
	rootIntent, _ := s.AddIntent(map[string]any{"summary": "Fingerprint gateway"}, 5, nil, "planner")
	_ = s.SetIntentState(rootIntent, "done")
	poisonFact, _ := s.AddNode(db.KindFact, map[string]any{"summary": "Gateway blocks all POST requests globally", "confidence": "inferred"}, 5, db.StateFactUnverified, "work#1", nil)
	_ = s.Link(rootIntent, db.RelYields, poisonFact)

	// Persist real .tool-results/ output for rootIntent on disk.
	artDir := filepath.Join(taskDir, fmt.Sprintf("i%d", rootIntent), ".tool-results")
	if err := os.MkdirAll(artDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(artDir, "001_bash.txt"), []byte("curl -X POST /api/raw -> HTTP/1.1 415 Unsupported Media Type (expected application/json)\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ {
		bi, _ := s.AddIntentWithParentsContext(context.Background(), map[string]any{
			"summary": fmt.Sprintf("Barren GET probe %d", i+1),
		}, 5, nil, []int64{poisonFact}, "planner")
		_ = s.SetIntentState(bi, "exhausted")
	}

	rep, err := s.ComputeBarrenStreak()
	if err != nil {
		t.Fatal(err)
	}
	if rep.BarrenStreak < 3 {
		t.Fatalf("expected barren_streak >= 3, got %+v", rep)
	}
	if len(rep.HighImpactRootFacts) == 0 || rep.HighImpactRootFacts[0].FactID != poisonFact {
		t.Fatalf("expected poisonFact #%d ranked first in HighImpactRootFacts, got %+v", poisonFact, rep.HighImpactRootFacts)
	}

	// Regression check: mundane confirmed recon facts (fingerprints / 403s / endpoint discovery)
	// MUST NOT reset barren_streak (previously starved Blindspot Challenger on real tasks!).
	mundaneIntent, _ := s.AddIntent(map[string]any{"summary": "Probe /api/v1/profile"}, 5, nil, "planner")
	_ = s.SetIntentState(mundaneIntent, "done")
	mundaneFact, _ := s.AddNode(db.KindFact, map[string]any{
		"summary":    "确认网关指纹为 Envoy，/api/v1/profile 匿名请求返回 403 Forbidden",
		"confidence": "observed",
	}, 5, db.StateFactConfirmed, "work#2", nil)
	_ = s.Link(mundaneIntent, db.RelYields, mundaneFact)
	repAfterMundane, err := s.ComputeBarrenStreak()
	if err != nil {
		t.Fatal(err)
	}
	if repAfterMundane.BarrenStreak < 4 {
		t.Fatalf("mundane confirmed recon fact wrongly reset barren_streak: %+v", repAfterMundane)
	}

	// Verify PeekIntentEvidence resolves fact#<id> back to rootIntent and reads .tool-results/.
	peekRes, err := PeekIntentEvidence(taskDir, s, fmt.Sprintf("fact#%d", poisonFact), 8192)
	if err != nil {
		t.Fatalf("PeekIntentEvidence: %v", err)
	}
	if peekRes.IntentID != rootIntent || len(peekRes.Artifacts) == 0 || !strings.Contains(peekRes.Artifacts[0].Excerpt, "415 Unsupported Media Type") {
		t.Fatalf("unexpected PeekIntentEvidence result: %+v", peekRes)
	}

	// Run Challenger: step 1 tries supersede before peek (blocked), step 2 peeks, step 3 supersedes + opens orthogonal intent, step 4 finishes.
	prov := &scriptedChallengerProvider{
		fn: func(step int) llm.Message {
			switch step {
			case 1:
				return llm.Message{Role: "assistant", Content: []llm.ContentBlock{{
					Type:  "tool_use",
					ID:    "tc1",
					Name:  ChallengerSupersedeToolName,
					Input: json.RawMessage(fmt.Sprintf(`{"node_id":%d,"reason":"guess without peeking"}`, poisonFact)),
				}}}
			case 2:
				return llm.Message{Role: "assistant", Content: []llm.ContentBlock{{
					Type:  "tool_use",
					ID:    "tc2",
					Name:  PeekIntentEvidenceToolName,
					Input: json.RawMessage(fmt.Sprintf(`{"target_id":"fact#%d"}`, poisonFact)),
				}}}
			case 3:
				return llm.Message{Role: "assistant", Content: []llm.ContentBlock{
					{
						Type:  "tool_use",
						ID:    "tc3",
						Name:  ChallengerSupersedeToolName,
						Input: json.RawMessage(fmt.Sprintf(`{"node_id":%d,"reason":"Original output was HTTP 415 Unsupported Media Type, not global POST block"}`, poisonFact)),
					},
					{
						Type: "tool_use",
						ID:   "tc4",
						Name: ChallengerOpenToolName,
						Input: json.RawMessage(`{
							"summary": "Replay POST /api/raw with Content-Type: application/json",
							"coverage_key": "gateway::/api/raw::post_json",
							"expected_observable": "HTTP 200 or JSON validation response instead of 415",
							"stop_condition": "Stop after testing valid JSON and malformed JSON variants"
						}`),
					},
				}}
			default:
				return llm.Message{Role: "assistant", Content: []llm.ContentBlock{{
					Type: "text",
					Text: "Superseded poisoned fact and opened JSON POST verification intent.",
				}}}
			}
		},
	}

	chRes, err := (Challenger{Provider: prov, WorkDir: workDir, MaxTurns: 6}).Run(context.Background(), task.ID, nil, s, rep, nil)
	if err != nil {
		t.Fatalf("Challenger.Run: %v", err)
	}
	if len(chRes.PeekedTargets) != 1 || len(chRes.SupersededIDs) != 1 || chRes.SupersededIDs[0] != poisonFact || len(chRes.OpenedIntentIDs) != 1 {
		t.Fatalf("unexpected ChallengerResult: %+v", chRes)
	}
	updatedPoison, _ := s.GetNode(poisonFact)
	if updatedPoison == nil || updatedPoison.State != db.StateFactSuperseded {
		t.Fatalf("expected poisonFact to be superseded, got %+v", updatedPoison)
	}
}

func TestDistillConfirmedFindingCardDesensitization(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("distill-kb", "verify learned card distillation", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)

	root := t.TempDir()
	workDir := filepath.Join(root, "data")
	kbDir := filepath.Join(root, "knowledge")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(kbDir, 0o755); err != nil {
		t.Fatal(err)
	}

	prevOverride := KBDirsOverride
	KBDirsOverride = func() string { return kbDir }
	t.Cleanup(func() {
		KBDirsOverride = prevOverride
		InvalidateKBIndexCache("")
	})

	i1, _ := s.AddIntent(map[string]any{"summary": "Check Next.js proxy path normalization on https://portal.secret-client.com:8443/api/v1/users/98765?token=supersecret99"}, 5, nil, "planner")
	f1, _ := s.AddNode(db.KindFact, map[string]any{"summary": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abcdefghijklmno accessed 10.20.30.40 via admin@secret-client.com"}, 5, db.StateFactConfirmed, "work#1", nil)
	_ = s.Link(i1, db.RelYields, f1)
	fnNode, _ := s.AddNode(db.KindFinding, map[string]any{"summary": "IDOR on https://portal.secret-client.com/api/v1/users/98765 Cookie: sessionid=abc123456789"}, 8, "confirmed", "work#1", nil)
	_ = s.Link(i1, db.RelYields, fnNode)

	finding := &db.DBFinding{
		ID:        42,
		NodeID:    &fnNode,
		VulnClass: "IDOR",
		Name:      "Cross-Tenant Export on portal.secret-client.com",
		Severity:  "high",
		Summary:   "GET https://portal.secret-client.com:8443/api/v1/users/98765?token=supersecret99 leaked record with Cookie: sessionid=abc123456789",
	}

	res, err := DistillConfirmedFindingCard(workDir, s, finding)
	if err != nil {
		t.Fatalf("DistillConfirmedFindingCard: %v", err)
	}
	raw, err := os.ReadFile(res.Path)
	if err != nil {
		t.Fatalf("read distilled card: %v", err)
	}
	body := string(raw)
	for _, secret := range []string{"secret-client.com", "supersecret99", "abc123456789", "10.20.30.40", "admin@", "eyJhbGciOiJIUzI1Ni"} {
		if strings.Contains(body, secret) {
			t.Fatalf("distilled card leaked sensitive string %q:\n%s", secret, body)
		}
	}
	for _, want := range []string{"scope: generic", "<target>/api/v1/users/{id}?token=<val>", "INV-008"} {
		if !strings.Contains(body, want) {
			t.Fatalf("distilled card missing %q:\n%s", want, body)
		}
	}
	// Verify kb_query immediately finds the newly distilled & indexed learned card.
	kbTool := NewKBQueryTool(workDir)
	qRes, err := kbTool.Call(context.Background(), json.RawMessage(`{"query":"learned idor users"}`), &actool.ToolContext{})
	if err != nil || !strings.Contains(qRes.Flatten(), "idor__finding_42.md") {
		t.Fatalf("expected kb_query to surface distilled card, got err=%v out=%s", err, qRes.Flatten())
	}
}

func TestChallengerWrapUpEnforcesWriteCommitAfterReadCap(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("challenger-wrapup", "test challenger read cap wrap-up", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	workDir := t.TempDir()
	taskDir := filepath.Join(workDir, "tasks", strconv.FormatInt(task.ID, 10))

	rootIntent, _ := s.AddIntent(map[string]any{"summary": "Check 172.19.0.8"}, 5, nil, "planner")
	_ = s.SetIntentState(rootIntent, "done")
	poisonFact, _ := s.AddNode(db.KindFact, map[string]any{"summary": "Target container is local host Docker bridge 172.19.0.1"}, 5, db.StateFactConfirmed, "work#1", nil)
	_ = s.Link(rootIntent, db.RelYields, poisonFact)
	artDir := filepath.Join(taskDir, fmt.Sprintf("i%d", rootIntent), ".tool-results")
	if err := os.MkdirAll(artDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(artDir, "001_bash.txt"), []byte("curl http://172.19.0.1:8080/health -> tencentos remote range\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var blockedWrapUpSeen bool
	prov := &scriptedChallengerProvider{
		fn: func(step int) llm.Message {
			switch step {
			case 1:
				return llm.Message{Role: "assistant", Content: []llm.ContentBlock{{
					Type: "tool_use", ID: "r1", Name: PeekIntentEvidenceToolName,
					Input: json.RawMessage(fmt.Sprintf(`{"target_id":"fact#%d"}`, poisonFact)),
				}}}
			case 2:
				return llm.Message{Role: "assistant", Content: []llm.ContentBlock{{
					Type: "tool_use", ID: "r2", Name: "node_detail",
					Input: json.RawMessage(fmt.Sprintf(`{"id":%d}`, poisonFact)),
				}}}
			case 3:
				// 3rd read exceeds MaxReadCalls=2 -> must hit wrap-up gate while supersede_fact stays allowed!
				return llm.Message{Role: "assistant", Content: []llm.ContentBlock{{
					Type: "tool_use", ID: "r3", Name: "node_detail",
					Input: json.RawMessage(fmt.Sprintf(`{"id":%d}`, poisonFact)),
				}}}
			case 4:
				return llm.Message{Role: "assistant", Content: []llm.ContentBlock{{
					Type: "tool_use", ID: "w1", Name: ChallengerSupersedeToolName,
					Input: json.RawMessage(fmt.Sprintf(`{"node_id":%d,"reason":"172.19.0.1/health belongs to remote TencentOS range, not local host"}`, poisonFact)),
				}}}
			default:
				return llm.Message{Role: "assistant", Content: []llm.ContentBlock{{
					Type: "text", Text: "Committed supersede after wrap-up.",
				}}}
			}
		},
	}

	chRes, err := (Challenger{
		Provider:     prov,
		WorkDir:      workDir,
		MaxTurns:     6,
		MaxReadCalls: 2,
	}).Run(context.Background(), task.ID, nil, s, db.BarrenStreakReport{BarrenStreak: 3}, func(a db.Activity) {
		if a.Kind == "tool_result" && strings.Contains(a.Detail+a.Summary, "盲点破局已进入收尾落库阶段") {
			blockedWrapUpSeen = true
		}
	})
	if err != nil {
		t.Fatalf("Challenger.Run: %v", err)
	}
	if !blockedWrapUpSeen {
		t.Fatal("expected 3rd read call to be blocked by Challenger wrap-up gate")
	}
	if len(chRes.SupersededIDs) != 1 || chRes.SupersededIDs[0] != poisonFact {
		t.Fatalf("expected supersede_fact to succeed during wrap-up, got %+v", chRes)
	}
}

func TestChallengerWriteContextDetachesOwnDeadlineButHonorsParentCancel(t *testing.T) {
	parentAlive := context.Background()
	expiredTool, cancelTool := context.WithDeadline(WithTaskClock(parentAlive, TaskClock{Final: false}), time.Now().Add(-time.Second))
	defer cancelTool()

	wctx, cancelWrite := challengerWriteContext(parentAlive, expiredTool)
	defer cancelWrite()
	if err := wctx.Err(); err != nil {
		t.Fatalf("expected detached write commit ctx to stay alive when parent is alive, got %v", err)
	}
	if taskClockFrom(wctx).Final {
		t.Fatal("expected context values preserved on detached write ctx")
	}

	// INV-003: if parent task context is cancelled, write context must stay cancelled.
	parentDead, cancelParent := context.WithCancel(context.Background())
	cancelParent()
	wctxDead, cancelDead := challengerWriteContext(parentDead, expiredTool)
	defer cancelDead()
	if wctxDead.Err() == nil {
		t.Fatal("expected cancelled parent task ctx to propagate and block writes")
	}
}

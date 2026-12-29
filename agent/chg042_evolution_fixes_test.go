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
)

func TestCHG042PlannerBudgetTierAndFourSiteCauseFirstEscalation(t *testing.T) {
	fullPrompt := plannerDefaultTmpl + plannerDispatchInstruction + plannerCommanderInstruction
	if got := len([]rune(fullPrompt)); got > 2200 {
		t.Fatalf("planner system prompt exceeded 2200-rune redline: %d", got)
	}

	// P0-2: budget_tier-first guidance (no longer urging explicit tool_budget on every dispatch).
	if strings.Contains(plannerDefaultTmpl, "推荐按复杂度显式传") {
		t.Fatal("plannerDefaultTmpl still urges explicit tool_budget as primary default")
	}
	for _, want := range []string{"budget_tier", "quick", "standard", "deep", "recent_steps", "方向级止损", "2~3 条意图"} {
		if !strings.Contains(plannerDefaultTmpl, want) {
			t.Fatalf("plannerDefaultTmpl missing %q", want)
		}
	}

	// add_intent schema description aligns with budget_tier-first guidance.
	var addIntentDesc string
	for _, tool := range NewToolSet(nil, "planner").PlannerTools() {
		if tool.Name() == "add_intent" {
			addIntentDesc = tool.Description()
			break
		}
	}
	if !strings.Contains(addIntentDesc, "默认按 budget_tier") || !strings.Contains(addIntentDesc, "quick=10m/80步") {
		t.Fatalf("add_intent description missing budget_tier-first guidance: %s", addIntentDesc)
	}

	// P0-3 + P1-4: all 4 sites (plannerDefaultTmpl + 3 trigger types) enforce
	// recent_steps first, env/off-track -> kill_work (禁升档), and positive-primitive -> escalate_work (max).
	sites := map[string]string{
		"plannerDefaultTmpl": plannerDefaultTmpl,
		"probe_alert": renderTriggers(&db.ExplorationStore{}, []TriggerEvent{
			{Kind: "probe_alert", IntentID: 11, Detail: "consecutive_errors"},
		}),
		"progress_checkin": renderTriggers(&db.ExplorationStore{}, []TriggerEvent{
			{Kind: "progress_checkin", IntentID: 12, Summary: "audit", Detail: "15m"},
		}),
		"escalation_ladder": renderTriggers(&db.ExplorationStore{}, []TriggerEvent{
			{Kind: "escalation_ladder", IntentID: 13, Summary: "audit", Detail: "stage2"},
		}),
	}
	for name, text := range sites {
		for _, want := range []string{"recent_steps", "kill_work", "禁升档", "escalate_work", "max"} {
			if !strings.Contains(text, want) {
				t.Fatalf("site %s missing required cause-first / pulse guidance %q:\n%s", name, want, text)
			}
		}
	}

	// P1-4: Worker compact handoff pointer guidance (without raw output dump bloat).
	for _, want := range []string{"留存脚本相对路径", "勿塞大段原始输出"} {
		if !strings.Contains(workerDefaultTmpl, want) {
			t.Fatalf("workerDefaultTmpl missing compact handoff pointer %q", want)
		}
	}
}

func TestCHG042RunningIntentsExposesRecentSteps(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("chg042-recent-steps", "verify recent_steps projection", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)

	intentID, err := s.AddIntent(map[string]any{"summary": "Check auth flow"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(s, "planner")
	ts.runningTelemetry = func() []IntentTelemetryInfo {
		return []IntentTelemetryInfo{{
			IntentID:         intentID,
			Worker:           "w1",
			LastProgressNote: "testing /api/login",
			RecentSteps:      []string{"bash: curl -s /api/login", "bash: python3 probe.py [ERR]"},
		}}
	}

	ov := plannerCompactOverview(ts.graphOverviewData())
	running, ok := ov["running_intents"].([]map[string]any)
	if !ok || len(running) != 1 {
		t.Fatalf("expected 1 running intent, got %#v", ov["running_intents"])
	}
	steps, ok := running[0]["recent_steps"].([]string)
	if !ok || len(steps) != 2 || steps[1] != "bash: python3 probe.py [ERR]" {
		t.Fatalf("expected recent_steps preserved on running_intents, got %#v", running[0]["recent_steps"])
	}
}

func TestCHG042ChallengerWriteContextNearExpiryAndLiveParentCancel(t *testing.T) {
	parentCtx, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()

	// Critical-window bug repro: toolCtx.Err() == nil when entering challengerWriteContext,
	// but toolCtx expires 30ms later while PG write is in flight.
	toolCtx, cancelTool := context.WithTimeout(WithTaskClock(parentCtx, TaskClock{Final: false}), 30*time.Millisecond)
	defer cancelTool()

	wctx, cancelWrite := challengerWriteContext(parentCtx, toolCtx)
	defer cancelWrite()

	time.Sleep(60 * time.Millisecond)
	if toolCtx.Err() == nil {
		t.Fatal("expected toolCtx to have expired")
	}
	if err := wctx.Err(); err != nil {
		t.Fatalf("expected wctx to survive near-expiry toolCtx deadline, got %v", err)
	}

	// INV-003: cancelling parentCtx mid-write must immediately propagate to wctx.
	cancelParent()
	select {
	case <-wctx.Done():
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected parent task cancellation to propagate immediately to wctx")
	}
}

type capturingChallengerProvider struct {
	step          int
	firstReq      llm.CompletionRequest
	allToolOutput []string
	fn            func(step int) llm.Message
}

func (p *capturingChallengerProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.step++
	if p.step == 1 {
		p.firstReq = req
	}
	for _, m := range req.Messages {
		for _, b := range m.Content {
			if b.Type == "tool_result" {
				for _, cb := range b.Content {
					if cb.Text != "" {
						p.allToolOutput = append(p.allToolOutput, cb.Text)
					}
				}
			}
		}
	}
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

func (p *capturingChallengerProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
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

func TestCHG042ChallengerPrefetchQuotaNoticeAndNoGraphHistory(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("chg042-challenger-prefetch", "test prefetch and quota suffix", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	workDir := t.TempDir()
	taskDir := filepath.Join(workDir, "tasks", strconv.FormatInt(task.ID, 10))

	barrenID, _ := s.AddIntent(map[string]any{"summary": "Check /v2/upload"}, 5, nil, "planner")
	_ = s.SetIntentState(barrenID, "exhausted")
	factID, _ := s.AddNode(db.KindFact, map[string]any{"summary": "Upload endpoint returns 403", "confidence": "observed"}, 5, db.StateFactConfirmed, "work#1", nil)
	_ = s.Link(barrenID, db.RelYields, factID)

	artDir := filepath.Join(taskDir, fmt.Sprintf("i%d", barrenID), ".tool-results")
	if err := os.MkdirAll(artDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(artDir, "001_bash.txt"), []byte("HTTP/1.1 403 Missing X-Upload-Token header\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	prov := &capturingChallengerProvider{
		fn: func(step int) llm.Message {
			switch step {
			case 1:
				return llm.Message{Role: "assistant", Content: []llm.ContentBlock{{
					Type: "tool_use", ID: "p1", Name: PeekIntentEvidenceToolName,
					Input: json.RawMessage(fmt.Sprintf(`{"target_id":"fact#%d"}`, factID)),
				}}}
			case 2:
				return llm.Message{Role: "assistant", Content: []llm.ContentBlock{{
					Type: "tool_use", ID: "p2", Name: "node_detail",
					Input: json.RawMessage(fmt.Sprintf(`{"id":%d}`, factID)),
				}}}
			default:
				return llm.Message{Role: "assistant", Content: []llm.ContentBlock{{
					Type: "text", Text: "Audited.",
				}}}
			}
		},
	}

	rep := db.BarrenStreakReport{
		TotalConcluded:        12,
		BarrenStreak:          3,
		FindingslessTrailing:  12,
		RecentBarrenIntentIDs: []int64{barrenID},
	}
	_, err = (Challenger{
		Provider:     prov,
		WorkDir:      workDir,
		MaxTurns:     5,
		MaxReadCalls: 3,
	}).Run(context.Background(), task.ID, nil, s, rep, nil)
	if err != nil {
		t.Fatalf("Challenger.Run: %v", err)
	}

	// query_graph_history must be dropped from Challenger tools.
	for _, td := range prov.firstReq.Tools {
		if td.Name == QueryGraphHistoryToolName {
			t.Fatalf("expected %s to be removed from Challenger toolset", QueryGraphHistoryToolName)
		}
	}

	// Initial prompt must contain prefetched primary evidence + findingsless_trailing.
	var firstUserText strings.Builder
	for _, m := range prov.firstReq.Messages {
		for _, b := range m.Content {
			if b.Type == "text" {
				firstUserText.WriteString(b.Text)
			}
		}
	}
	promptStr := firstUserText.String()
	for _, want := range []string{"prefetched_evidence", "Missing X-Upload-Token header", `"findingsless_trailing": 12`} {
		if !strings.Contains(promptStr, want) {
			t.Fatalf("challenger initial snapshot missing %q:\n%s", want, promptStr)
		}
	}

	// Read-tool outputs must carry [只读配额已用 k/3] and last-read warning at 2/3.
	joinedOuts := strings.Join(prov.allToolOutput, "\n")
	if !strings.Contains(joinedOuts, "[只读配额已用 1/3]") {
		t.Fatalf("missing [只读配额已用 1/3] notice in read tool outputs:\n%s", joinedOuts)
	}
	if !strings.Contains(joinedOuts, "[只读配额已用 2/3，仅剩最后 1 次只读") {
		t.Fatalf("missing last-read warning [只读配额已用 2/3] in read tool outputs:\n%s", joinedOuts)
	}
}

func TestCHG042ComputeBarrenStreakFindingslessTrailing(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("chg042-findingsless", "verify findingsless trailing window", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)

	// 12 concluded intents each yielding a breakthrough fact (resets barren_streak to 0),
	// yet 0 findings across all 12 intents.
	for i := 0; i < 12; i++ {
		iid, _ := s.AddIntent(map[string]any{"summary": fmt.Sprintf("Breakthrough recon %d", i+1)}, 5, nil, "planner")
		_ = s.SetIntentState(iid, "done")
		fid, _ := s.AddNode(db.KindFact, map[string]any{
			"summary":    fmt.Sprintf("获取新越权接口凭据与可访问内网路由 #%d", i+1),
			"confidence": "observed",
		}, 5, db.StateFactConfirmed, "work#1", nil)
		_ = s.Link(iid, db.RelYields, fid)
	}

	rep, err := s.ComputeBarrenStreak()
	if err != nil {
		t.Fatal(err)
	}
	if rep.BarrenStreak != 0 {
		t.Fatalf("expected barren_streak=0 when breakthrough facts present, got %+v", rep)
	}
	if rep.FindingslessTrailing != 12 {
		t.Fatalf("expected findingsless_trailing=12, got %+v", rep)
	}
	if len(rep.RecentFindingslessIntentIDs) != 8 {
		t.Fatalf("expected capped 8 recent_findingsless_intent_ids, got %d", len(rep.RecentFindingslessIntentIDs))
	}

	// One concluded intent yielding a real finding resets findingsless_trailing to 0.
	winID, _ := s.AddIntent(map[string]any{"summary": "Exploit confirmed vuln"}, 8, nil, "planner")
	_ = s.SetIntentState(winID, "done")
	fnID, _ := s.AddNode(db.KindFinding, map[string]any{"summary": "Confirmed SQLi"}, 9, "confirmed", "work#1", nil)
	_ = s.Link(winID, db.RelYields, fnID)

	repAfter, err := s.ComputeBarrenStreak()
	if err != nil {
		t.Fatal(err)
	}
	if repAfter.FindingslessTrailing != 0 {
		t.Fatalf("expected finding to reset findingsless_trailing to 0, got %+v", repAfter)
	}
}

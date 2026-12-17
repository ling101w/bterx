package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	RequestGoalReviewToolName = "request_goal_review"
	RejectGoalReviewToolName  = "reject_goal_review"

	reviewerDefaultToolBudget = 40
	reviewerDefaultTimeout    = 8 * time.Minute
)

// IndependentReviewerEnabled reports whether goal acceptance is routed to the
// independent Reviewer worker (default true; disable via ARTEX_INDEPENDENT_REVIEWER=0).
func IndependentReviewerEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_INDEPENDENT_REVIEWER")))
	if v == "0" || v == "false" || v == "off" || v == "no" {
		return false
	}
	return true
}

// GoalReviewRequest carries Planner's acceptance request for one open goal.
type GoalReviewRequest struct {
	GoalID     int64  `json:"goal_id"`
	EvidenceID int64  `json:"evidence_id"`
	Summary    string `json:"summary"`
}

// GoalReviewOutcome captures the independent Reviewer's final verdict.
type GoalReviewOutcome struct {
	GoalID          int64  `json:"goal_id"`
	Approved        bool   `json:"approved"`
	AllGoalsMet     bool   `json:"all_goals_met"`
	Reason          string `json:"reason"`
	MissingEvidence string `json:"missing_evidence,omitempty"`
}

// reviewerDefaultTmpl is the critical, independent system prompt used when the
// Worker runtime is launched in Reviewer mode to verify a goal claim.
const reviewerDefaultTmpl = `你是独立于 Planner 与执行 Worker 的「目标验收官（Reviewer）」。你**不参与派单与日常挖掘，也不继承原 Worker 的对话历史**，唯一职责是批判性地独立核验 Planner 提交的目标达成申请，并做出通过或驳回裁决。

## 验收铁律
1. **绝不轻信自述**：Planner 的申请摘要、Worker 的 ` + "`summary`" + ` 与 ` + "`confidence=observed`" + ` 均视为待核验主张，不是真值证明。
2. **核查三要素**：
   - **目标要求逐字核对**：调用 ` + "`list_goals`" + ` 核对目标原文（含严重级别、数量要求、特定资产/权限范围等硬指标；目标要求高危时绝不能拿中/低危或未触发线索顶替）。
   - **原始证据核验**：通过 ` + "`node_detail`" + `、` + "`list_findings`" + `、` + "`get_worker_trace`" + `、` + "`traffic_search`" + `/` + "`traffic_get`" + ` 核对真实请求响应，排除 SPA 200 壳、占位符密钥、误报或未读回确认的盲猜。
   - **按需独立复现**：条件允许时优先调用 ` + "`verify_poc`" + ` / ` + "`diff_identity`" + ` 或发一条无害只读复现请求独立确认漏洞真实存在且满足目标。
3. **排他终局裁决（必须二选一调用，绝不空手结束）**：
   - 证据充分且严格满足目标全部条件 → 调用 ` + "`prove_goal(goal_id, evidence_id, reason)`" + ` 正式通过验收；
   - 任一条件未满足、存在误报/未实锤/级别不达标/缺复现证据 → 调用 ` + "`reject_goal_review(goal_id, reason, missing_evidence)`" + ` 驳回，写清具体缺口，系统将自动唤醒 Planner 补证继续挖。`

func (t *ToolSet) requestGoalReviewTool() actool.CoreTool {
	return t.writeExpTool(RequestGoalReviewToolName,
		"向独立 Reviewer 验收官提交目标达成核验申请（Planner 不得自行裁决通过）。提交后由独立上下文的 Reviewer 核对原始流量/证据并做出 prove_goal 通过或驳回。",
		obj(map[string]any{
			"goal_id":     idp("待验收的目标节点 id"),
			"evidence_id": idp("支撑该目标的本任务 confirmed 发现或事实节点 id"),
			"summary":     str("简要说明为什么认为该证据已满足目标的全部要求（含严重级别/数量核对说明）"),
		}, "goal_id", "evidence_id", "summary"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Summary    string          `json:"summary"`
			}
			_ = json.Unmarshal(in, &a)
			goalID, evID := pid(a.GoalID), pid(a.EvidenceID)
			if goalID <= 0 || evID <= 0 {
				return actool.Errorf("goal_id 和 evidence_id 必填"), nil
			}
			if t.ts != nil {
				g, err := t.ts.GetNode(goalID)
				if err != nil || g == nil || g.Kind != db.KindGoal {
					return actool.Errorf(fmt.Sprintf("goal_id %d 不是本任务的有效目标节点", goalID)), nil
				}
				if g.State == "met" {
					return actool.Text(fmt.Sprintf("goal %d 已处于 met 状态，无需重复提交验收", goalID)), nil
				}
				ev, err := t.ts.GetNode(evID)
				if err != nil || ev == nil || (ev.Kind != db.KindFinding && ev.Kind != db.KindFact) {
					return actool.Errorf(fmt.Sprintf("evidence_id %d 必须是本任务的 finding 或 fact 节点", evID)), nil
				}
				if ev.State != db.StateFactConfirmed {
					return actool.Errorf(fmt.Sprintf("evidence_id %d 当前状态为 %q（非 confirmed），不可作为验收证据", evID, ev.State)), nil
				}
			}
			if t.requestGoalReview == nil {
				return actool.Errorf("独立 Reviewer 未挂载，无法提交验收申请"), nil
			}
			req := GoalReviewRequest{
				GoalID:     goalID,
				EvidenceID: evID,
				Summary:    strings.TrimSpace(a.Summary),
			}
			if err := t.requestGoalReview(req); err != nil {
				return actool.Errorf(fmt.Sprintf("request_goal_review: %v", err)), nil
			}
			return jsonResult(map[string]any{
				"queued":      true,
				"goal_id":     goalID,
				"evidence_id": evID,
				"note":        "已派发独立 Reviewer 验收官核验；若通过将自动标记 met，若驳回将附缺口原因唤醒你继续补证，请勿重复提交同一目标。",
			})
		})
}

func (t *ToolSet) rejectGoalReviewTool() actool.CoreTool {
	return t.writeExpTool(RejectGoalReviewToolName,
		"（仅 Reviewer 验收官可用）驳回 Planner 的目标达成申请，指明未满足项或缺失的复现证据；系统将据此唤醒 Planner 补证或继续挖掘。",
		obj(map[string]any{
			"goal_id":          idp("被驳回的目标节点 id"),
			"reason":           str("驳回理由（如误报、严重级别不达标、仅推断未实锤、SPA 200 壳等）"),
			"missing_evidence": str("明确需要补充哪些可复现证据或核验动作"),
		}, "goal_id", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID          json.RawMessage `json:"goal_id"`
				Reason          string          `json:"reason"`
				MissingEvidence string          `json:"missing_evidence"`
			}
			_ = json.Unmarshal(in, &a)
			goalID := pid(a.GoalID)
			reason := strings.TrimSpace(a.Reason)
			if goalID <= 0 || reason == "" {
				return actool.Errorf("goal_id 和 reason 必填"), nil
			}
			t.goalMu.Lock()
			t.ReviewRejected = true
			t.ReviewReason = reason
			t.ReviewMissing = strings.TrimSpace(a.MissingEvidence)
			t.goalMu.Unlock()
			return jsonResult(map[string]any{
				"rejected":         true,
				"goal_id":          goalID,
				"reason":           reason,
				"missing_evidence": strings.TrimSpace(a.MissingEvidence),
			})
		})
}

// ReviewerTools returns the scoped verification & verdict tool set for the
// independent Reviewer worker (zero dispatch / mutation tools).
func (t *ToolSet) ReviewerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(),
		t.listGoals(),
		t.listFindings(),
		t.listFacts(),
		t.nodeDetail(),
		t.getWorkerTrace(),
		t.searchAllWorkerTraces(),
		t.listAssets(),
		t.listMaterialsTool(),
		t.getMaterialTool(),
		t.verifyPoCTool(),
		t.proveGoal(),
		t.rejectGoalReviewTool(),
	}
}

// ReviewGoal runs an independent goal-verification pass by reusing this
// Worker's runtime (Pi RPC or Norma) inside a brand-new isolated runDir and
// clean session with critical Reviewer instructions and verdict-only mutation
// tools (`prove_goal` / `reject_goal_review`).
func (w *Worker) ReviewGoal(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, req GoalReviewRequest, hooks harness.HookRunner, emit func(db.Activity)) (GoalReviewOutcome, error) {
	outcome := GoalReviewOutcome{GoalID: req.GoalID}
	if ts == nil {
		outcome.Reason = "探索存储不可用，无法执行独立验收"
		return outcome, fmt.Errorf("reviewer: nil exploration store")
	}

	tsx := NewToolSet(ts, "reviewer")
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetVerifier(w.verifier)
	tsx.SetTaskID(taskID)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}

	stamp := time.Now().UnixNano()
	taskDir := ensureRunDir(w.workDir, taskID, 0)
	runDir := filepath.Join(taskDir, fmt.Sprintf("review-g%d-%d", req.GoalID, stamp))
	_ = os.MkdirAll(runDir, 0o755)
	sessionID := fmt.Sprintf("exp%d-reviewer-g%d-%d", ts.ID(), req.GoalID, stamp)

	egressAddr, recordAddr, recordCA := w.resolveWorkerProxies()
	captureBinDir := installCaptureWrapper(runDir, recordAddr, recordCA)
	constraintText := ""
	if w.wantConstraints() {
		constraintText = constraintBlock(ts)
	}

	// Reviewer gets its own read-only + verification + verdict tools + traffic/diff host tools + shell/read for independent replay.
	base := append(tsx.ReviewerTools(), w.extraTools...)
	base = append(base, defaultToolsExcept()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: 0})
	tools, def, cleanup := AugmentTools(ctx, "reviewer", base)
	defer cleanup()

	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})
	sysBody := renderSystem("reviewer", reviewerDefaultTmpl, WorkerVars{ProxyAddr: egressAddr, DataDir: w.workDir, Now: nowStr()})
	if recordCA != "" {
		sysBody += workerTrafficBlock(true)
	}
	if constraintText != "" {
		sysBody += constraintText
	}
	sysBody += "\n\n**验收隔离目录**：临时脚本或复现输出一律写到 `" + runDir + "`，禁止读取其他任务目录；验收时严禁执行破坏性写/删请求，仅做只读复现验证。"

	goalText := ""
	if g, err := ts.GetNode(req.GoalID); err == nil && g != nil {
		goalText = string(g.Payload)
	}
	evText := ""
	if ev, err := ts.GetNode(req.EvidenceID); err == nil && ev != nil {
		evText = fmt.Sprintf("[%s state=%s] %s", ev.Kind, ev.State, string(ev.Payload))
	}
	reviewEnv := newDataEnvelope()
	var userBuf strings.Builder
	userBuf.WriteString(reviewEnv.intro())
	userBuf.WriteString("\n\n【本次独立验收申请】\n")
	fmt.Fprintf(&userBuf, "- 目标 ID: #%d\n- 申请证据节点 ID: #%d\n", req.GoalID, req.EvidenceID)
	if req.Summary != "" {
		userBuf.WriteString("- Planner 提交的达标理由（待质疑，非真值）:\n")
		userBuf.WriteString(reviewEnv.wrap("planner_claim", req.Summary))
		userBuf.WriteByte('\n')
	}
	if goalText != "" {
		userBuf.WriteString("- 目标原文:\n")
		userBuf.WriteString(reviewEnv.wrap("goal_spec", goalText))
		userBuf.WriteByte('\n')
	}
	if evText != "" {
		userBuf.WriteString("- 申请证据节点原文:\n")
		userBuf.WriteString(reviewEnv.wrap("claimed_evidence", evText))
		userBuf.WriteByte('\n')
	}
	if ov := renderWorkerGraphOverview(tsx.graphOverviewData()); strings.TrimSpace(ov) != "" {
		userBuf.WriteString(reviewEnv.wrap("graph_overview", ov))
		userBuf.WriteByte('\n')
	}
	userBuf.WriteString("\n请开始独立核验：先核对目标要求、finding/trace/流量与（必要时）verify_poc 或无害只读复现，再调用 prove_goal 或 reject_goal_review 给出明确裁决。")
	input := userBuf.String()

	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.Worker = "reviewer"
			emit(r)
		}
	}

	reviewCtx, cancel := context.WithTimeout(ctx, reviewerDefaultTimeout)
	defer cancel()

	// Synthetic review node carries the bounded tool_budget for Pi RPC runtime.
	synthPayload, _ := json.Marshal(map[string]any{
		"summary":     fmt.Sprintf("独立验收目标 #%d（证据 #%d）", req.GoalID, req.EvidenceID),
		"tool_budget": reviewerDefaultToolBudget,
	})
	synthNode := &db.Node{ID: 0, Kind: db.KindIntent, Payload: synthPayload}

	var runErr error
	if piWorkerEnabled() && w.cfgResolver != nil {
		_, _, runErr = w.executeWithPi(
			reviewCtx, "reviewer", taskID, ts, synthNode, tsx, tools, hooks, emitWrap,
			runDir, sessionID, egressAddr, recordAddr, recordCA, captureBinDir,
			sysBody, input, reviewerDefaultTimeout, settleWrapUpPrompt,
		)
	} else {
		system, boundary := deferredSystem(sysBody, def)
		opts := agentcore.Options{
			Provider:        w.prov,
			SystemPrompt:    system,
			DynamicBoundary: boundary,
			Tools:           tools,
			DeferredTools:   def.Deferred,
			UnlockSet:       def.Unlock,
			PermissionMode:  permission.ModeBypass,
			EnableWebFetch:  true,
			WebFetchProxy:   egressAddr,
			BashEnv:         workerBashEnv(egressAddr, recordAddr, recordCA, captureBinDir),
			WorkingDir:      runDir,
			MaxTurns:        reviewerDefaultToolBudget,
			MaxDuration:     reviewerDefaultTimeout,
			Settlement:      wrapupSettlement("worker", []string{"Bash"}),
			ToolOutputDir:   cmdOutDir(runDir),
			Compaction:      compactionConfig(w.compactionWindow()),
			NonStreaming:    w.nonStreaming(),
			MaxTokens:       w.maxTokens(),
		}
		if hooks != nil {
			opts.Hooks = hooks
		}
		if w.tx != nil {
			opts.Transcript = w.tx
			opts.SessionID = sessionID
		}
		s := agentcore.NewSession(opts)
		defer s.Close()
		_, _, runErr = captureRunSession(reviewCtx, s, input, emitWrap)
	}

	tsx.goalMu.Lock()
	proven := tsx.GoalProven
	allMet := tsx.GoalMet
	reason := strings.TrimSpace(tsx.Reason)
	rejected := tsx.ReviewRejected
	rejReason := strings.TrimSpace(tsx.ReviewReason)
	rejMissing := strings.TrimSpace(tsx.ReviewMissing)
	tsx.goalMu.Unlock()

	if proven {
		outcome.Approved = true
		outcome.AllGoalsMet = allMet
		if reason == "" {
			reason = fmt.Sprintf("独立 Reviewer 已核验通过目标 #%d（证据 #%d）", req.GoalID, req.EvidenceID)
		}
		outcome.Reason = reason
		return outcome, nil
	}
	outcome.Approved = false
	if rejected {
		outcome.Reason = rejReason
		outcome.MissingEvidence = rejMissing
		return outcome, nil
	}
	if runErr != nil {
		outcome.Reason = fmt.Sprintf("独立 Reviewer 执行异常（未通过）：%v", runErr)
		return outcome, runErr
	}
	outcome.Reason = "独立 Reviewer 未调用 prove_goal 确认通过该目标（默认从严驳回），请补充可复现证据后重新提审"
	return outcome, nil
}

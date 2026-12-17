package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	RequestGoalReviewToolName = "request_goal_review"
	RejectGoalReviewToolName  = "reject_goal_review"

	reviewerDefaultMaxTurns = 16
	reviewerDefaultTimeout  = 4 * time.Minute
)

// IndependentReviewerEnabled reports whether goal/task closing acceptance is
// routed to the independent read-only Reviewer (default true; disable via
// ARTEX_INDEPENDENT_REVIEWER=0).
func IndependentReviewerEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_INDEPENDENT_REVIEWER")))
	if v == "0" || v == "false" || v == "off" || v == "no" {
		return false
	}
	return true
}

// GoalReviewRequest carries Planner's task-closing / goal-achievement review
// request for one open goal.
type GoalReviewRequest struct {
	GoalID           int64   `json:"goal_id"`
	EvidenceID       int64   `json:"evidence_id"`
	ExtraEvidenceIDs []int64 `json:"extra_evidence_ids,omitempty"`
	Summary          string  `json:"summary"`
	PriorRejections  int     `json:"prior_rejections,omitempty"`
}

// GoalReviewOutcome captures the independent Reviewer's final verdict.
type GoalReviewOutcome struct {
	GoalID          int64  `json:"goal_id"`
	Approved        bool   `json:"approved"`
	AllGoalsMet     bool   `json:"all_goals_met"`
	Reason          string `json:"reason"`
	MissingEvidence string `json:"missing_evidence,omitempty"`
}

// reviewerAllowedToolNames is the hard code-level tool allowlist for the
// independent task-closing Reviewer: strictly read-only blackboard, asset
// coverage, worker traces, recorded traffic, plus the two exclusive verdict
// tools. Zero Bash, zero file I/O, zero network/WebFetch, zero verify_poc,
// zero dispatch/mutation tools.
var reviewerAllowedToolNames = map[string]bool{
	"graph_overview":           true,
	"list_goals":               true,
	"list_findings":            true,
	"list_facts":               true,
	"node_detail":              true,
	"expand_digest":            true,
	"list_assets":              true,
	"list_untested_assets":     true,
	"get_worker_trace":         true,
	"search_all_worker_traces": true,
	"traffic_search":           true,
	"traffic_get":              true,
	"traffic_blob":             true,
	"diff_identity":            true,
	"prove_goal":               true,
	RejectGoalReviewToolName:   true,
}

// reviewerReadOnlyHooks enforces the pure read-only + verdict-only tool
// boundary at PreToolUse so even misconfigured DB/MCP bindings cannot grant
// target execution or dispatch privileges to Reviewer.
func reviewerReadOnlyHooks() *hook.Registry {
	return hook.NewRegistry().On(hook.PreToolUse, func(_ context.Context, ev hook.Event) hook.Result {
		if !reviewerAllowedToolNames[ev.ToolName] {
			return hook.Result{
				Decision: "block",
				Message:  fmt.Sprintf("结案把关官（Reviewer）为纯只读把关角色，禁止调用 %q；仅允许查询黑板/资产/已录流量/轨迹并调用 prove_goal 或 reject_goal_review 裁决。", ev.ToolName),
			}
		}
		return hook.Result{}
	})
}

// reviewerDefaultTmpl is the critical, independent system prompt used when the
// Reviewer evaluates whether Planner's decision to mark a goal met / close the
// task is genuinely justified based purely on blackboard, assets, recorded
// traffic, and worker traces.
const reviewerDefaultTmpl = `你是独立于 Planner 与执行 Worker 的「任务结案 / 目标达成把关官（Reviewer）」。你只在 Planner 认为目标达成、准备关闭任务时介入。你**严禁执行任何命令或向目标发起网络请求**，也不继承原 Worker 或 Planner 的对话历史，仅基于**黑板、资产覆盖、已录流量与 Worker 轨迹**做纯只读独立把关。

## 结案把关铁律
1. **绝不轻信自述**：Planner 的结案理由、Worker 的 ` + "`summary`" + ` 与 ` + "`confidence=observed`" + ` 均视为待核验主张，必须结合黑板原文、轨迹和已录流量交叉核对。
2. **三维度纯只读核查**：
   - **目标原文逐字核对（防凑数关任务）**：调 ` + "`list_goals`" + ` 逐条核对用户目标原文（严重级别、数量、指定范围/权限要求等硬指标；目标要求高危时绝不能拿中/低危、信息泄露或未证实线索凑数结案）。
   - **防偷懒早停（查覆盖度与遗漏面）**：核查 ` + "`graph_overview`" + `、` + "`list_assets`" + ` / ` + "`list_untested_assets`" + `、未收尾的高潜力线索与停滞意图；若目标要求覆盖多资产/全面挖掘，但仍有明显高价值未测面或关键攻击链差一步就匆忙关任务，应驳回让 Planner 继续推进。
   - **黑板 / 流量 / 轨迹交叉核验**：通过 ` + "`list_findings`" + `、` + "`node_detail`" + `、` + "`get_worker_trace`" + `、` + "`traffic_search`" + `/` + "`traffic_get`" + `/` + "`diff_identity`" + ` 核实支撑“达成目标”的关键证据确有真实响应或终端输出支撑，排除 SPA 200 壳、占位符或纯臆测假结案。
3. **排他终局裁决（必须二选一调用，绝不空手结束）**：
   - 目标条件已真实满足且此时关任务合理 → 调用 ` + "`prove_goal(goal_id, evidence_id, reason)`" + ` 正式通过（全部目标 ` + "`met`" + ` 后系统自动关闭任务）；
   - 目标未满足、存在明显偷懒早停/高价值遗漏面或关键证据站不住脚 → 调用 ` + "`reject_goal_review(goal_id, reason, missing_evidence)`" + ` 驳回，写清未满足条件或需补测方向，系统将自动唤醒 Planner 继续推进。`

func (t *ToolSet) requestGoalReviewTool() actool.CoreTool {
	return t.writeExpTool(RequestGoalReviewToolName,
		"认为目标已达成、准备关闭任务时，向独立纯只读 Reviewer 把关官提交结案核验申请（Planner 不得自行 prove_goal 关任务）。Reviewer 仅查黑板/资产/流量/轨迹做达标与覆盖度把关，通过则标 met（全 met 自动关任务），驳回则携缺口唤醒你继续推进。",
		obj(map[string]any{
			"goal_id":            idp("待结案验收的目标节点 id"),
			"evidence_id":        idp("最核心支撑该目标达成的本任务 confirmed 发现或事实节点 id"),
			"extra_evidence_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：其他联合支撑目标达成/覆盖度的本任务 confirmed 节点 id 列表"},
			"summary":            str("结案理由：说明为何已满足目标全部条件（含严重级别/数量/范围覆盖核对说明）"),
		}, "goal_id", "evidence_id", "summary"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID           json.RawMessage   `json:"goal_id"`
				EvidenceID       json.RawMessage   `json:"evidence_id"`
				ExtraEvidenceIDs []json.RawMessage `json:"extra_evidence_ids"`
				Summary          string            `json:"summary"`
			}
			_ = json.Unmarshal(in, &a)
			goalID, evID := pid(a.GoalID), pid(a.EvidenceID)
			if goalID <= 0 || evID <= 0 {
				return actool.Errorf("goal_id 和 evidence_id 必填"), nil
			}
			var extraIDs []int64
			seen := map[int64]bool{evID: true}
			for _, raw := range a.ExtraEvidenceIDs {
				if id := pid(raw); id > 0 && !seen[id] {
					seen[id] = true
					extraIDs = append(extraIDs, id)
				}
			}
			if t.ts != nil {
				g, err := t.ts.GetNode(goalID)
				if err != nil || g == nil || g.Kind != db.KindGoal {
					return actool.Errorf(fmt.Sprintf("goal_id %d 不是本任务的有效目标节点", goalID)), nil
				}
				if g.State == "met" {
					return actool.Text(fmt.Sprintf("goal %d 已处于 met 状态，无需重复提交结案验收", goalID)), nil
				}
				ev, err := t.ts.GetNode(evID)
				if err != nil || ev == nil || (ev.Kind != db.KindFinding && ev.Kind != db.KindFact) {
					return actool.Errorf(fmt.Sprintf("evidence_id %d 必须是本任务的 finding 或 fact 节点", evID)), nil
				}
				if ev.State != db.StateFactConfirmed {
					return actool.Errorf(fmt.Sprintf("evidence_id %d 当前状态为 %q（非 confirmed），不可作为结案验收证据", evID, ev.State)), nil
				}
			}
			if t.requestGoalReview == nil {
				return actool.Errorf("独立 Reviewer 未挂载，无法提交结案验收申请"), nil
			}
			req := GoalReviewRequest{
				GoalID:           goalID,
				EvidenceID:       evID,
				ExtraEvidenceIDs: extraIDs,
				Summary:          strings.TrimSpace(a.Summary),
			}
			if err := t.requestGoalReview(req); err != nil {
				return actool.Errorf(fmt.Sprintf("request_goal_review: %v", err)), nil
			}
			return jsonResult(map[string]any{
				"queued":             true,
				"goal_id":            goalID,
				"evidence_id":        evID,
				"extra_evidence_ids": extraIDs,
				"note":               "已派发纯只读 Reviewer 把关官核验结案申请；通过将自动标记 met（全 met 关任务），驳回将附缺口原因唤醒你继续推进，请勿重复提交。",
			})
		})
}

func (t *ToolSet) rejectGoalReviewTool() actool.CoreTool {
	return t.writeExpTool(RejectGoalReviewToolName,
		"（仅 Reviewer 把关官可用）驳回 Planner 的结案/目标达成申请，指明未满足条件、遗漏高价值面或缺失证据；系统将据此唤醒 Planner 继续推进。",
		obj(map[string]any{
			"goal_id":          idp("被驳回的目标节点 id"),
			"reason":           str("驳回理由（如目标级别/数量未达标、明显高价值未测资产遗漏过早关任务、关键证据仅臆测未实锤等）"),
			"missing_evidence": str("明确需要补充的测试方向、未覆盖资产或关键证据"),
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

// ReviewerTools returns the strictly read-only blackboard/asset/trace +
// verdict-only tool set for the independent task-closing Reviewer (zero shell,
// zero file I/O, zero network, zero verify_poc, zero dispatch tools).
func (t *ToolSet) ReviewerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(),
		t.listGoals(),
		t.listFindings(),
		t.listFacts(),
		t.nodeDetail(),
		t.expandDigest(),
		t.listAssets(),
		t.listUntestedAssets(),
		t.getWorkerTrace(),
		t.searchAllWorkerTraces(),
		t.proveGoal(),
		t.rejectGoalReviewTool(),
	}
}

func filterReviewerTools(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if reviewerAllowedToolNames[tool.Name()] {
			out = append(out, tool)
		}
	}
	return out
}

// ReviewGoal runs a fast, strictly read-only independent goal/task-closing
// verification pass inside a clean in-process session (zero Bash, zero target
// network traffic, zero Pi subprocess) with only blackboard, asset coverage,
// recorded traffic, worker trace, and verdict (`prove_goal` /
// `reject_goal_review`) tools.
func (w *Worker) ReviewGoal(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, req GoalReviewRequest, _ harness.HookRunner, emit func(db.Activity)) (GoalReviewOutcome, error) {
	outcome := GoalReviewOutcome{GoalID: req.GoalID}
	if ts == nil {
		outcome.Reason = "探索存储不可用，无法执行结案验收"
		return outcome, fmt.Errorf("reviewer: nil exploration store")
	}

	tsx := NewToolSet(ts, "reviewer")
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetTaskID(taskID)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}

	stamp := time.Now().UnixNano()
	taskDir := ensureRunDir(w.workDir, taskID, 0)
	sessionID := fmt.Sprintf("exp%d-reviewer-g%d-%d", ts.ID(), req.GoalID, stamp)

	// Pure read-only tool assembly: ReviewerTools + host-bound read-only
	// traffic tools via AugmentTools, filtered through the hard allowlist.
	base := append([]actool.CoreTool{}, tsx.ReviewerTools()...)
	base = append(base, filterReviewerTools(w.extraTools)...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: 0})
	augmented, def, cleanup := AugmentTools(ctx, "reviewer", base)
	defer cleanup()
	tools := filterReviewerTools(augmented)

	sysBody := renderSystem("reviewer", reviewerDefaultTmpl, WorkerVars{DataDir: w.workDir, Now: nowStr()})
	if w.wantConstraints() {
		if constraintText := constraintBlock(ts); constraintText != "" {
			sysBody += constraintText
		}
	}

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
	userBuf.WriteString("\n\n【Planner 结案 / 目标达成核验申请】\n")
	fmt.Fprintf(&userBuf, "- 目标 ID: #%d\n- 核心支撑证据 ID: #%d\n", req.GoalID, req.EvidenceID)
	if len(req.ExtraEvidenceIDs) > 0 {
		fmt.Fprintf(&userBuf, "- 附加支撑证据 IDs: %v\n", req.ExtraEvidenceIDs)
	}
	if req.PriorRejections > 0 {
		fmt.Fprintf(&userBuf, "- 历史复审说明: 这是该目标在之前驳回 %d 次后的再次提审；", req.PriorRejections)
		if req.PriorRejections >= 2 {
			userBuf.WriteString("请重点判断是否存在明确硬性未达标项或重大遗漏，避免在非关键细枝末节上无限拉锯。\n")
		} else {
			userBuf.WriteString("请核对上次驳回指出的缺口是否已补齐。\n")
		}
	}
	if req.Summary != "" {
		userBuf.WriteString("- Planner 提交的结案理由（待质疑，非真值）:\n")
		userBuf.WriteString(reviewEnv.wrap("planner_claim", req.Summary))
		userBuf.WriteByte('\n')
	}
	if goalText != "" {
		userBuf.WriteString("- 目标原文:\n")
		userBuf.WriteString(reviewEnv.wrap("goal_spec", goalText))
		userBuf.WriteByte('\n')
	}
	if evText != "" {
		userBuf.WriteString("- 核心支撑证据原文:\n")
		userBuf.WriteString(reviewEnv.wrap("claimed_evidence", evText))
		userBuf.WriteByte('\n')
	}
	for _, eid := range req.ExtraEvidenceIDs {
		if extra, err := ts.GetNode(eid); err == nil && extra != nil {
			userBuf.WriteString(fmt.Sprintf("- 附加证据 #%d 原文:\n", eid))
			userBuf.WriteString(reviewEnv.wrap(fmt.Sprintf("extra_evidence_%d", eid), fmt.Sprintf("[%s state=%s] %s", extra.Kind, extra.State, string(extra.Payload))))
			userBuf.WriteByte('\n')
		}
	}
	if ov := renderWorkerGraphOverview(tsx.graphOverviewData()); strings.TrimSpace(ov) != "" {
		userBuf.WriteString(reviewEnv.wrap("graph_overview", ov))
		userBuf.WriteByte('\n')
	}
	userBuf.WriteString("\n请基于黑板、资产覆盖、已录流量与 Worker 轨迹完成纯只读结案把关，最后必须调用 prove_goal 或 reject_goal_review 给出明确裁决。")
	input := userBuf.String()

	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.Worker = "reviewer"
			emit(r)
		}
	}

	reviewCtx, cancel := context.WithTimeout(ctx, reviewerDefaultTimeout)
	defer cancel()

	system, boundary := deferredSystem(sysBody, def)
	opts := agentcore.Options{
		Provider:               w.prov,
		SystemPrompt:           system,
		DynamicBoundary:        boundary,
		Tools:                  tools,
		DeferredTools:          def.Deferred,
		UnlockSet:              def.Unlock,
		PermissionMode:         permission.ModeBypass,
		Hooks:                  reviewerReadOnlyHooks(),
		DisableBackgroundTasks: true,
		EnableWebFetch:         false,
		EnableWebSearch:        false,
		WorkingDir:             taskDir,
		MaxTurns:               reviewerDefaultMaxTurns,
		MaxDuration:            reviewerDefaultTimeout,
		ToolOutputDir:          cmdOutDir(taskDir),
		Compaction:             compactionConfig(w.compactionWindow()),
		NonStreaming:           w.nonStreaming(),
		MaxTokens:              w.maxTokens(),
	}
	if w.tx != nil {
		opts.Transcript = w.tx
		opts.SessionID = sessionID
	}
	s := agentcore.NewSession(opts)
	defer s.Close()
	_, _, runErr := captureRunSession(reviewCtx, s, input, emitWrap)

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
			reason = fmt.Sprintf("独立 Reviewer 已结案核验通过目标 #%d（证据 #%d）", req.GoalID, req.EvidenceID)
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
	outcome.Reason = "独立 Reviewer 未调用 prove_goal 确认通过该目标（默认从严驳回），请核对目标要求与覆盖度后重新提审"
	return outcome, nil
}

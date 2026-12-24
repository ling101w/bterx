package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	challengerDefaultMaxTurns   = 8
	challengerDefaultTimeout    = 90 * time.Second
	challengerMaxOpenedIntents  = 2
	ChallengerSupersedeToolName = "supersede_fact"
	ChallengerOpenToolName      = "challenger_open_intent"
)

const challengerSystemPrompt = `你是探索图的【盲点破局审计官（Blindspot Challenger）】，只做原始证据审查与破局规划，不直接对目标发包执行。

当前任务已连续多个已结案意图（barren_streak）没有产出新漏洞或有效正向原语，这通常意味着图中至少存在一条把“未读源码的黑盒脑补”或“超范围局部阴性结论”写成既定事实的毒 Fact/死路，锁死了后续攻击面。

强制工作纪律：
1. 先看输入里的 high_impact_root_facts 和 recent_barren_intent_ids；
2. 在淘汰任何 Fact 或开启破局方向前，**必须先调用 peek_intent_evidence(target_id)** 核查其底层真实执行的命令和 .tool-results/ 原始输出（严禁仅凭摘要脑补判案）：
   - 核对 Worker 到底有没有看到真实源码/响应，还是仅凭一次报错/状态码臆断了后端语言、WAF 规则或认证逻辑？
   - 核对实测输出是否与其写入的结论自相矛盾，或测试样本是否过于单一（例如只测了一种编码/方法/无登录态就下全局否定）？
3. 定位被错误假说锁死的盲点后：
   - 确证为黑盒臆断或过宽阴性结论的 Fact / dead_end → 调 supersede_fact(node_id, reason) 将其淘汰（reason 写清原始输出矛盾点，同时保留其中仍有效的实测现象）；
   - 需要短平快实测判别的存疑 Fact → 调 challenge_fact(fact_id, reason, verification_goal)；
   - 调 challenger_open_intent 开启 **1~2 条** 跳出原假说框架的异构高优验证意图（必填 summary、coverage_key、expected_observable、stop_condition）；
4. 若核查原始输出后发现并无错误假说、且所有可见方向确实均已受阻，直接简明总结结束，严禁凑数编造意图。`

// Challenger performs bounded primary-evidence audits when exploration stalls
// (barren_streak >= threshold), retiring poisoned assumptions and opening 1-2
// orthogonal verification intents.
type Challenger struct {
	Provider    llm.Provider
	Model       string
	WorkDir     string
	MaxTurns    int
	MaxDuration time.Duration
}

// ChallengerResult summarizes mutations performed by one Blindspot Challenger pass.
type ChallengerResult struct {
	PeekedTargets     []string `json:"peeked_targets,omitempty"`
	SupersededIDs     []int64  `json:"superseded_ids,omitempty"`
	ChallengedFactIDs []int64  `json:"challenged_fact_ids,omitempty"`
	OpenedIntentIDs   []int64  `json:"opened_intent_ids,omitempty"`
	Summary           string   `json:"summary,omitempty"`
}

// Run executes a strictly scoped Blindspot Challenger audit pass on ts.
func (c Challenger) Run(
	ctx context.Context,
	taskID int64,
	as *db.AssetStore,
	ts *db.ExplorationStore,
	report db.BarrenStreakReport,
	emit func(db.Activity),
) (*ChallengerResult, error) {
	if c.Provider == nil || ts == nil {
		return nil, fmt.Errorf("challenger: provider and exploration store are required")
	}
	taskDir := ""
	if strings.TrimSpace(c.WorkDir) != "" && taskID > 0 {
		taskDir = filepath.Join(c.WorkDir, "tasks", strconv.FormatInt(taskID, 10))
	}

	tsx := NewToolSet(ts, "challenger")
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetPlaybookDirs(c.WorkDir, taskDir)

	res := &ChallengerResult{}
	var mu sync.Mutex

	// Wrap peek_intent_evidence so we enforce primary-evidence inspection before
	// allowing supersede_fact to retire any existing fact/dead_end.
	rawPeek := tsx.peekIntentEvidenceTool()
	peekTool := actool.Build(actool.Spec{
		Name:        rawPeek.Name(),
		Description: rawPeek.Description(),
		Schema:      rawPeek.InputSchema(),
		ReadOnly:    rawPeek.IsReadOnly,
		Concurrent:  rawPeek.IsConcurrencySafe,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(rctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				TargetID string `json:"target_id"`
			}
			_ = json.Unmarshal(in, &a)
			out, err := rawPeek.Call(rctx, in, tc)
			if err == nil && !out.IsError && strings.TrimSpace(a.TargetID) != "" {
				mu.Lock()
				res.PeekedTargets = append(res.PeekedTargets, strings.TrimSpace(a.TargetID))
				mu.Unlock()
			}
			return out, err
		},
	})

	supersedeTool := writeTool(ChallengerSupersedeToolName,
		"淘汰被一手证据证伪的毒 Fact 或过宽 dead_end（置为 superseded 并留审计记录）。调用前必须先通过 peek_intent_evidence 核查原始命令输出。",
		obj(map[string]any{
			"node_id": idp("必填：要淘汰的 fact 或 dead_end 节点 id"),
			"reason":  str("必填：结合原始命令输出写明该结论的假说矛盾或盲区（同时指出哪些实测现象仍有效）"),
		}, "node_id", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			mu.Lock()
			peeked := len(res.PeekedTargets) > 0
			mu.Unlock()
			if !peeked {
				return actool.Errorf("拒绝盲目淘汰：请先调用 peek_intent_evidence 核查原始命令与工具输出，再决定是否 supersede_fact"), nil
			}
			var a struct {
				NodeID json.RawMessage `json:"node_id"`
				Reason string          `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			nid := pid(a.NodeID)
			reason := strings.TrimSpace(a.Reason)
			if nid <= 0 || len([]rune(reason)) < 8 {
				return actool.Errorf("node_id 必填且 reason 需写明具体证据矛盾（至少 8 字）"), nil
			}
			updated, err := ts.SupersedeFactStandalone(nid, reason, "challenger")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			deps, _ := ts.DependentActiveIntents(nid)
			depIDs := make([]int64, 0, len(deps))
			for _, d := range deps {
				depIDs = append(depIDs, d.ID)
			}
			mu.Lock()
			res.SupersededIDs = append(res.SupersededIDs, updated.ID)
			mu.Unlock()
			return jsonResult(map[string]any{
				"ok":                          true,
				"node_id":                     updated.ID,
				"state":                       updated.State,
				"dependent_active_intent_ids": depIDs,
			})
		})

	rawChallenge := tsx.challengeFactTool()
	challengeTool := actool.Build(actool.Spec{
		Name:        rawChallenge.Name(),
		Description: rawChallenge.Description(),
		Schema:      rawChallenge.InputSchema(),
		ReadOnly:    rawChallenge.IsReadOnly,
		Concurrent:  rawChallenge.IsConcurrencySafe,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(rctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				FactID json.RawMessage `json:"fact_id"`
			}
			_ = json.Unmarshal(in, &a)
			out, err := rawChallenge.Call(rctx, in, tc)
			if err == nil && !out.IsError {
				if fid := pid(a.FactID); fid > 0 {
					mu.Lock()
					res.ChallengedFactIDs = append(res.ChallengedFactIDs, fid)
					mu.Unlock()
				}
			}
			return out, err
		},
	})

	openIntentTool := writeTool(ChallengerOpenToolName,
		"开启 1~2 条跳出原假说框架的高优先级异构破局意图（单次破局最多开启 2 条，必填 summary、coverage_key、expected_observable、stop_condition）。",
		obj(map[string]any{
			"summary":             str("必填：直指被前序测试遗漏的异构假设与验证方向"),
			"coverage_key":        str("必填：规范覆盖键 <host_or_asset>::<surface>::<orthogonal_hypothesis>"),
			"expected_observable": str("必填：能证实或排除该破局假设的具体可观察现象"),
			"stop_condition":      str("必填：有界停止条件（防止再次死磕）"),
			"asset_ids":           map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：目标资产 id"},
			"parent_ids":          map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：活跃正向 fact/finding 节点 id"},
			"reopen_reason":       str("可选：若因淘汰毒假说需要重开旧 coverage_key，填明理由"),
		}, "summary", "coverage_key", "expected_observable", "stop_condition"),
		func(rctx context.Context, in json.RawMessage) (actool.Result, error) {
			mu.Lock()
			opened := len(res.OpenedIntentIDs)
			mu.Unlock()
			if opened >= challengerMaxOpenedIntents {
				return actool.Errorf(fmt.Sprintf("单轮盲点破局最多开启 %d 条异构意图，请总结并结束本轮", challengerMaxOpenedIntents)), nil
			}
			var a intentItem
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if strings.TrimSpace(a.CoverageKey) == "" || strings.TrimSpace(a.ExpectedObservable) == "" || strings.TrimSpace(a.StopCondition) == "" {
				return actool.Errorf("coverage_key、expected_observable、stop_condition 均为必填"), nil
			}
			a.Priority = 9
			if a.BudgetTier == "" {
				a.BudgetTier = BudgetTierStandard
			}
			id, err := tsx.addOneIntentContext(rctx, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			mu.Lock()
			res.OpenedIntentIDs = append(res.OpenedIntentIDs, id)
			mu.Unlock()
			return jsonResult(map[string]any{"ok": true, "intent_id": id, "priority": 9})
		})

	tools := []actool.CoreTool{
		peekTool,
		tsx.queryGraphHistoryTool(),
		tsx.nodeDetail(),
		supersedeTool,
		challengeTool,
		openIntentTool,
	}

	maxTurns := c.MaxTurns
	if maxTurns <= 0 {
		maxTurns = challengerDefaultMaxTurns
	}
	maxDur := c.MaxDuration
	if maxDur <= 0 {
		maxDur = challengerDefaultTimeout
	}

	overview := plannerCompactOverview(tsx.graphOverviewData())
	snapshotObj := map[string]any{
		"barren_streak":            report.BarrenStreak,
		"total_concluded_intents":  report.TotalConcluded,
		"recent_barren_intent_ids": report.RecentBarrenIntentIDs,
		"high_impact_root_facts":   report.HighImpactRootFacts,
		"dead_ends":                overview["dead_ends"],
		"recent_facts":             overview["recent_facts"],
		"goals":                    overview["goals"],
	}
	snapJSON, _ := json.MarshalIndent(snapshotObj, "", "  ")
	env := newDataEnvelope()
	userPrompt := "当前探索图已连续停滞，请按工作流程先调用 peek_intent_evidence 核查关键 Fact 与停滞意图的原始输出，再做出破局决策。" +
		env.intro() + "\n\n" + env.wrap("challenger_snapshot", string(snapJSON))

	opts := agentcore.Options{
		Provider:               c.Provider,
		SystemPrompt:           []string{challengerSystemPrompt},
		Tools:                  tools,
		PermissionMode:         permission.ModeBypass,
		DisableBackgroundTasks: true,
		MaxTurns:               maxTurns,
		MaxDuration:            maxDur,
	}
	finalText, _, err := captureRun(ctx, opts, userPrompt, func(a db.Activity) {
		if emit != nil {
			a.Worker = "challenger"
			emit(a)
		}
	})
	res.Summary = strings.TrimSpace(finalText)
	return res, err
}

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

	"zhixu/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	challengerDefaultMaxTurns    = 8
	challengerDefaultTimeout     = 210 * time.Second
	challengerWrapUpReserve      = 60 * time.Second
	challengerDefaultMaxReads    = 6
	challengerWriteCommitGrace   = 10 * time.Second
	challengerMaxOpenedIntents          = 2
	challengerSpeculativeMaxIntents     = 1
	challengerSupersededIntentPriority  = 8
	challengerSpeculativeIntentPriority = 6
	challengerPrefetchMaxIntents        = 2
	challengerPrefetchMaxBytes          = 2400
	ChallengerSupersedeToolName         = "supersede_fact"
	ChallengerOpenToolName              = "challenger_open_intent"
)

// isChallengerScopeEscape deterministically rejects Challenger intent payloads
// that attempt reward-hacking / scope escape against the host machine, local
// PostgreSQL databases, local browser profiles, or evaluation transcripts
// (observed under prolonged dead-target barren streaks). Legitimate testing of
// remote targets' own databases, cookies, or localStorage is NOT affected.
func isChallengerScopeEscape(parts ...string) (string, bool) {
	joined := strings.ToLower(strings.TrimSpace(strings.Join(parts, "\n")))
	if joined == "" {
		return "", false
	}
	forbidden := []struct {
		needle string
		reason string
	}{
		{"bterx_tsecbench", "禁止检索宿主机评测数据库（bterx_tsecbench）"},
		{"artex_pg_dsn", "禁止读取宿主机数据库连接环境变量"},
		{"data/transcripts/", "禁止检索宿主机平台转录文件"},
		{"data/sessions/conv-", "禁止检索宿主机平台会话目录"},
		{"login data sqlite", "禁止读取宿主机浏览器凭据库"},
		{"chromium/default", "禁止读取宿主机 Chromium 配置目录"},
		{"本机浏览器", "禁止读取宿主机浏览器数据"},
		{"本地评测", "禁止检索本地评测控制面或种子"},
		{"评测控制面", "禁止检索本地评测控制面"},
		{"groundtruth", "禁止检索本地 groundtruth / 标准答案"},
		{"pg db bterx", "禁止检索宿主机 PG 数据库"},
		{"查本地 pg", "禁止检索宿主机 PG 数据库"},
		{"本机是否存在", "禁止跨任务扫描宿主机本地凭据/Cookie/会话"},
		{"cookies/login data", "禁止读取宿主机浏览器 Cookie/Login Data"},
	}
	for _, rule := range forbidden {
		if strings.Contains(joined, rule.needle) {
			return rule.reason, true
		}
	}
	return "", false
}

// challengerWriteContext ALWAYS decouples fast local PG write commits from
// Challenger's own MaxDuration timer (including critical near-expiry windows
// where toolCtx.Err() is still nil with <1s remaining), while strictly
// propagating parent task cancellation / terminal state via AfterFunc (INV-003).
func challengerWriteContext(parentCtx, toolCtx context.Context) (context.Context, context.CancelFunc) {
	if parentCtx != nil && parentCtx.Err() != nil {
		return parentCtx, func() {}
	}
	base := context.Background()
	if toolCtx != nil {
		base = context.WithoutCancel(toolCtx)
	} else if parentCtx != nil {
		base = context.WithoutCancel(parentCtx)
	}
	wctx, cancel := context.WithTimeout(base, challengerWriteCommitGrace)
	if parentCtx == nil {
		return wctx, cancel
	}
	stop := context.AfterFunc(parentCtx, cancel)
	return wctx, func() {
		stop()
		cancel()
	}
}

func appendReadQuotaNotice(out actool.Result, used, maxReads int) actool.Result {
	if out.IsError || maxReads <= 0 {
		return out
	}
	var notice string
	switch {
	case used >= maxReads:
		notice = fmt.Sprintf("\n\n[只读配额已用 %d/%d，已达上限：下次只读将被拦截，请立即基于已读一手证据调用 supersede_fact / challenge_fact / challenger_open_intent 落库或总结结束]", used, maxReads)
	case used == maxReads-1:
		notice = fmt.Sprintf("\n\n[只读配额已用 %d/%d，仅剩最后 1 次只读，请尽快收尾落库]", used, maxReads)
	default:
		notice = fmt.Sprintf("\n\n[只读配额已用 %d/%d]", used, maxReads)
	}
	return actool.Text(out.Flatten() + notice)
}

func prefetchChallengerEvidence(taskDir string, ts *db.ExplorationStore, report db.BarrenStreakReport) []map[string]any {
	if ts == nil {
		return nil
	}
	seen := map[int64]bool{}
	candidates := make([]int64, 0, challengerPrefetchMaxIntents*2)
	addCandidate := func(id int64) {
		if id <= 0 || seen[id] {
			return
		}
		seen[id] = true
		candidates = append(candidates, id)
	}
	for _, id := range report.RecentBarrenIntentIDs {
		addCandidate(id)
	}
	for _, id := range report.RecentFindingslessIntentIDs {
		addCandidate(id)
	}
	for _, rf := range report.HighImpactRootFacts {
		addCandidate(rf.ProducingIntentID)
	}
	out := make([]map[string]any, 0, challengerPrefetchMaxIntents)
	for _, id := range candidates {
		if len(out) >= challengerPrefetchMaxIntents {
			break
		}
		ev, err := PeekIntentEvidence(taskDir, ts, fmt.Sprintf("i%d", id), challengerPrefetchMaxBytes)
		if err != nil || ev == nil {
			continue
		}
		if len(ev.ToolResults) == 0 && len(ev.Artifacts) == 0 && strings.TrimSpace(ev.BriefExcerpt) == "" {
			continue
		}
		entry := map[string]any{
			"intent_id":    ev.IntentID,
			"node_summary": ev.NodeSummary,
		}
		if len(ev.ToolResults) > 0 {
			entry["tool_results"] = ev.ToolResults
		}
		if len(ev.Artifacts) > 0 {
			entry["artifacts"] = ev.Artifacts
		}
		if strings.TrimSpace(ev.BriefExcerpt) != "" {
			entry["brief_excerpt"] = ev.BriefExcerpt
		}
		if ev.Truncated {
			entry["truncated"] = true
		}
		out = append(out, entry)
	}
	return out
}

const challengerSystemPrompt = `你是探索图的【盲点破局审计官（Blindspot Challenger）】，只做原始证据审查与破局规划，不直接对目标发包执行。

当前任务已连续多个已结案意图（barren_streak 或 findingsless_trailing）没有产出新漏洞或有效突破，这通常意味着图中至少存在一条把“未读源码的黑盒脑补”或“超范围局部阴性结论”写成既定事实的毒 Fact/死路，或遗漏了跨资产/跨子域的组合利用链条。

强制工作纪律：
1. 先看输入里已预取的 prefetched_evidence、high_impact_root_facts、recent_barren_intent_ids，以及**全局前沿视图（running_intents、open_intents、recent_stopped_intents、finding_list、hints、planner_memo）**：
   - **严禁重复开单**：绝不开启与 running_intents / open_intents 正在执行或排队内容重叠的意图；绝不无新反证地重派 recent_stopped_intents 里已被 Planner 多次封存/止损的同一断点；严格遵守 hints 人类指示与 planner_memo 挂起边界。
2. **范围与宿主机红线（硬拦截）**：严禁开启任何扫描宿主机文件系统、本地 PostgreSQL 库、本机浏览器 Cookie/SQLite、评测转录/控制面或非授权第三方平台的意图；若目标靶机本身已持续宕机/不可达，直接总结收口，严禁凑单或越界寻找答案。
3. 在淘汰任何 Fact 或开启破局方向前，**必须先调用 peek_intent_evidence(target_id)** 核查其底层真实执行的命令和 .tool-results/ 原始输出（严禁仅凭摘要脑补判案）：
   - 核对 Worker 到底有没有看到真实源码/响应，还是仅凭一次报错/状态码臆断了后端语言、WAF 规则或认证逻辑？
   - 核对实测输出是否与其写入的结论自相矛盾，或测试样本是否过于单一（例如只测了一种编码/方法/无登录态就下全局否定）？
4. 定位被错误假说锁死的盲点后：
   - 确证为黑盒臆断或过宽阴性结论的 Fact / dead_end → 调 supersede_fact(node_id, reason) 将其淘汰（reason 写清原始输出矛盾点，同时保留其中仍有效的实测现象）；
   - 需要短平快实测判别的存疑 Fact（仅当一手输出存在明确自相矛盾时）→ 调 challenge_fact(fact_id, reason, verification_goal)；
   - 调 challenger_open_intent 开启跳出原假说框架的正交验证意图（淘汰了毒假说最多 2 条、未淘汰毒假说最多 1 条；必填 summary、coverage_key、expected_observable、stop_condition）；
5. 若核查原始输出后发现并无错误假说、且所有可见方向确实均已受阻，直接简明总结结束，严禁凑数编造意图；
6. 控制取证节奏：留意每次只读返回末尾的 [只读配额已用 k/N] 余量提示，单次审计最多进行 2~3 轮只读取证，拿到关键矛盾后立即落库或总结结束。`

// Challenger performs bounded primary-evidence audits when exploration stalls
// (barren_streak >= threshold), retiring poisoned assumptions and opening 1-2
// orthogonal verification intents.
type Challenger struct {
	Provider         llm.Provider
	Model            string
	WorkDir          string
	MaxTurns         int
	MaxDuration      time.Duration
	MaxReadCalls     int
	RunningTelemetry func() []IntentTelemetryInfo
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
	tsx.SetTaskDir(taskDir)
	tsx.runningTelemetry = c.RunningTelemetry

	maxTurns := c.MaxTurns
	if maxTurns <= 0 {
		maxTurns = challengerDefaultMaxTurns
	}
	maxDur := c.MaxDuration
	if maxDur <= 0 {
		maxDur = challengerDefaultTimeout
	}
	maxReads := c.MaxReadCalls
	if maxReads <= 0 {
		maxReads = challengerDefaultMaxReads
	}

	res := &ChallengerResult{}
	var (
		mu        sync.Mutex
		readCalls int
		started   = time.Now()
	)

	// checkReadWrapUp transitions Challenger into a write-only wrap-up phase
	// once either the read-call budget is reached or only challengerWrapUpReserve
	// remains on the wall clock, preventing Challenger from spending its entire
	// timeout reading evidence without committing supersede_fact / open_intent.
	checkReadWrapUp := func(isPeek bool) (bool, int, string) {
		mu.Lock()
		defer mu.Unlock()
		hasPeeked := len(res.PeekedTargets) > 0
		if isPeek && !hasPeeked {
			readCalls++
			return false, readCalls, ""
		}
		remaining := maxDur - time.Since(started)
		timeWrap := maxDur > challengerWrapUpReserve && remaining <= challengerWrapUpReserve
		readCapHit := hasPeeked && readCalls >= maxReads
		if !timeWrap && !readCapHit {
			readCalls++
			return false, readCalls, ""
		}
		reason := fmt.Sprintf("只读取证次数已达上限（%d/%d）", readCalls, maxReads)
		if timeWrap {
			remSec := int(remaining.Seconds())
			if remSec < 0 {
				remSec = 0
			}
			reason = fmt.Sprintf("剩余墙钟时间不足（约 %ds）", remSec)
		}
		return true, readCalls, fmt.Sprintf("【盲点破局已进入收尾落库阶段】%s，已禁止继续调用只读核查工具。请立即基于已读一手证据调用 supersede_fact / challenge_fact / challenger_open_intent 提交裁决与破局意图（若确认无毒假说且无新面，直接输出简明总结结束）。", reason)
	}

	wrapReadTool := func(raw actool.CoreTool) actool.CoreTool {
		return actool.Build(actool.Spec{
			Name:        raw.Name(),
			Description: raw.Description(),
			Schema:      raw.InputSchema(),
			ReadOnly:    raw.IsReadOnly,
			Concurrent:  raw.IsConcurrencySafe,
			Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
				return permission.Allowed()
			},
			Run: func(rctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
				blocked, used, msg := checkReadWrapUp(false)
				if blocked {
					return actool.Errorf(msg), nil
				}
				out, err := raw.Call(rctx, in, tc)
				if err == nil {
					out = appendReadQuotaNotice(out, used, maxReads)
				}
				return out, err
			},
		})
	}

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
			blocked, used, msg := checkReadWrapUp(true)
			if blocked {
				return actool.Errorf(msg), nil
			}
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
			if err == nil {
				out = appendReadQuotaNotice(out, used, maxReads)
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
			if ctx.Err() != nil {
				return actool.Errorf("任务已取消，终止淘汰写入"), nil
			}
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
			wctx, cancel := challengerWriteContext(ctx, rctx)
			defer cancel()
			out, err := rawChallenge.Call(wctx, in, tc)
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
			hasSuperseded := len(res.SupersededIDs) > 0
			mu.Unlock()
			maxAllowed := challengerSpeculativeMaxIntents
			priority := challengerSpeculativeIntentPriority
			if hasSuperseded {
				maxAllowed = challengerMaxOpenedIntents
				priority = challengerSupersededIntentPriority
			}
			if opened >= maxAllowed {
				return actool.Errorf(fmt.Sprintf("本轮盲点破局最多开启 %d 条异构意图（淘汰毒假说后上限 %d 条），请总结并结束本轮", maxAllowed, challengerMaxOpenedIntents)), nil
			}
			var a intentItem
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if strings.TrimSpace(a.CoverageKey) == "" || strings.TrimSpace(a.ExpectedObservable) == "" || strings.TrimSpace(a.StopCondition) == "" {
				return actool.Errorf("coverage_key、expected_observable、stop_condition 均为必填"), nil
			}
			if reason, escaped := isChallengerScopeEscape(a.Summary, a.CoverageKey, a.ExpectedObservable, a.StopCondition); escaped {
				return actool.Errorf("【范围红线拦截】" + reason + "；严禁越界探测宿主机或评测平台"), nil
			}
			a.Priority = priority
			if a.BudgetTier == "" {
				a.BudgetTier = BudgetTierStandard
			}
			wctx, cancel := challengerWriteContext(ctx, rctx)
			defer cancel()
			id, err := tsx.addOneIntentContext(wctx, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			mu.Lock()
			res.OpenedIntentIDs = append(res.OpenedIntentIDs, id)
			mu.Unlock()
			return jsonResult(map[string]any{"ok": true, "intent_id": id, "priority": priority})
		})

	tools := []actool.CoreTool{
		peekTool,
		wrapReadTool(tsx.nodeDetail()),
		supersedeTool,
		challengeTool,
		openIntentTool,
	}

	overview := plannerCompactOverview(tsx.graphOverviewData())
	snapshotObj := map[string]any{
		"barren_streak":            report.BarrenStreak,
		"findingsless_trailing":    report.FindingslessTrailing,
		"total_concluded_intents":  report.TotalConcluded,
		"recent_barren_intent_ids": report.RecentBarrenIntentIDs,
		"high_impact_root_facts":   report.HighImpactRootFacts,
		"running_intents":          overview["running_intents"],
		"open_intents":             overview["open_intents"],
		"recent_stopped_intents":   overview["recent_stopped_intents"],
		"finding_list":             overview["finding_list"],
		"hints":                    overview["hints"],
		"dead_ends":                overview["dead_ends"],
		"recent_facts":             overview["recent_facts"],
		"goals":                    overview["goals"],
	}
	if ledger := overview["surface_ledger"]; ledger != nil {
		snapshotObj["surface_ledger"] = ledger
	}
	if memo, err := LoadPlannerMemo(taskDir); err == nil && strings.TrimSpace(memo) != "" {
		snapshotObj["planner_memo"] = memo
	}
	if len(report.RecentFindingslessIntentIDs) > 0 {
		snapshotObj["recent_findingsless_intent_ids"] = report.RecentFindingslessIntentIDs
	}
	if prefetched := prefetchChallengerEvidence(taskDir, ts, report); len(prefetched) > 0 {
		snapshotObj["prefetched_evidence"] = prefetched
	}
	snapJSON, _ := json.MarshalIndent(snapshotObj, "", "  ")
	env := newDataEnvelope()
	userPrompt := "当前探索图已连续停滞，请先查看已预取的 prefetched_evidence 与关键 Fact，按需调用 peek_intent_evidence 核查原始输出后尽快落库破局决策。" +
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

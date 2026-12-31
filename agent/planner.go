package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"zhixu/db"
	"zhixu/intercept"
	"zhixu/llmrec"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/transcript"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	tx                *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window            int                                    // context window in tokens (for compaction)
	windowFn          func() int                             // optional dynamic task-chain minimum
	maxTurns          int                                    // max agent turns per run (0 = unlimited)
	runTimeout        time.Duration                          // per-round wall-clock budget (0 = default 8m, capped at 20m)
	backlogMu         sync.Mutex                             // guards cross-round refused backlog signatures
	refusedBacklogSig map[int64]string                       // explorationID -> last refused backlog signature
	killWork          func(intentID int64) error                             // engine callback to terminate a running work (nil = off)
	steerWork         func(intentID int64, msg string) error                 // engine callback to steer a running work mid-run (nil = off)
	escalateWork      func(intentID, targetProfileID int64, reason string) error // engine callback to relay an intent in-place onto a stronger model
	listProfiles      func() []PlannerLLMProfile             // secret-free model profiles for active model tiering
	validateProfile   func(profileID int64) (string, bool)   // validates pinned_profile_id before intent creation
	runningTelemetry  func() []IntentTelemetryInfo           // live runtime probe telemetry for running intents
	workerCapacity    func() int                             // total worker slots provisioned for this task
	extendDeadline     func(addSeconds int, reason string) (DeadlineExtensionResult, error) // bounded task deadline extension
	dreamerProposals   func() []DreamerProposal                                             // latest read-only background Dreamer leads
	findingCaseSummary func() *db.TaskFindingCaseSummary // deduplicated root-cause case summary for Planner ROI
	workingDocStore    WorkingDocStore                   // structured Working Document store (ADR-008 / CHG-044)
	workingDocEnabled  *bool                             // optional test/experiment override (nil = ARTEX_WORKING_DOC env)
	coldHandoffEvery   *int                              // optional 2x2 experiment override (nil = ARTEX_PLANNER_COLD_HANDOFF_EVERY env)
	roundCountMu       sync.Mutex
	roundCounts        map[int64]int
	proxyAddr          string // recording proxy for WebFetch (empty = direct)
	proxyAddrFn       func() string
	proxyCACert       string        // recording proxy's CA cert path (HTTPS verify)
	webSearch         WebSearchOpts // web_search tool backend selection (off by default)
	workDir           string        // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints func() bool   // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn    func() bool   // resolver: use non-streaming (Complete) path? (nil = streaming)
	maxTokensFn       func() int    // resolver: per-reply output cap (nil/0 = send no cap)
	compactor         *Compactor                       // cold-node compaction (§7); nil = disabled
	srcSummaryFn      func(ctx context.Context) string // read-only SRC workbench summary (INV-001)
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetRunTimeout sets the per-round wall-clock timeout for Planner.Plan (0 uses
// the default 8m budget; positive values are capped at 20m and always clamped
// by the remaining task deadline).
func (p *Planner) SetRunTimeout(d time.Duration) { p.runTimeout = d }

func (p *Planner) roundTimeoutBudget() time.Duration {
	const (
		defaultPlannerRoundTimeout = 8 * time.Minute
		maxPlannerRoundTimeout     = 20 * time.Minute
	)
	if p.runTimeout <= 0 {
		return defaultPlannerRoundTimeout
	}
	if p.runTimeout > maxPlannerRoundTimeout {
		return maxPlannerRoundTimeout
	}
	return p.runTimeout
}

func (p *Planner) getRefusedBacklog(expID int64) string {
	p.backlogMu.Lock()
	defer p.backlogMu.Unlock()
	if p.refusedBacklogSig == nil {
		return ""
	}
	return p.refusedBacklogSig[expID]
}

func (p *Planner) setRefusedBacklog(expID int64, sig string) {
	p.backlogMu.Lock()
	defer p.backlogMu.Unlock()
	if sig == "" {
		delete(p.refusedBacklogSig, expID)
		return
	}
	if p.refusedBacklogSig == nil {
		p.refusedBacklogSig = make(map[int64]string)
	}
	p.refusedBacklogSig[expID] = sig
}

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string)      { p.proxyAddr, p.proxyCACert = addr, caCert }
func (p *Planner) SetProxyProvider(fn func() string) { p.proxyAddrFn = fn }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetDreamerProposals wires latest read-only background Dreamer forward-synthesis leads into graph_overview.
func (p *Planner) SetDreamerProposals(fn func() []DreamerProposal) { p.dreamerProposals = fn }

// SetFindingCaseSummary wires deduplicated finding_cases root-cause counts into graph_overview.
func (p *Planner) SetFindingCaseSummary(fn func() *db.TaskFindingCaseSummary) {
	p.findingCaseSummary = fn
}

// SetWorkingDocStore wires the PG-backed Working Document store (ADR-008 / CHG-044).
func (p *Planner) SetWorkingDocStore(s WorkingDocStore) { p.workingDocStore = s }

// SetWorkingDocEnabled overrides ARTEX_WORKING_DOC for controlled tests/experiments.
func (p *Planner) SetWorkingDocEnabled(on bool) { p.workingDocEnabled = &on }

// SetColdHandoffEvery overrides ARTEX_PLANNER_COLD_HANDOFF_EVERY for 2x2 experiments.
func (p *Planner) SetColdHandoffEvery(n int) { p.coldHandoffEvery = &n }

func (p *Planner) useWorkingDoc() bool {
	if p.workingDocEnabled != nil {
		return *p.workingDocEnabled && p.workingDocStore != nil
	}
	return WorkingDocEnabled() && p.workingDocStore != nil
}

func (p *Planner) coldHandoffInterval() int {
	if p.coldHandoffEvery != nil {
		return *p.coldHandoffEvery
	}
	return PlannerColdHandoffEvery()
}

func (p *Planner) nextPlanRound(expID int64) int {
	p.roundCountMu.Lock()
	defer p.roundCountMu.Unlock()
	if p.roundCounts == nil {
		p.roundCounts = make(map[int64]int)
	}
	p.roundCounts[expID]++
	return p.roundCounts[expID]
}

// SetSRCSummaryProvider wires a read-only SRC workbench state summary (sealed
// identity names, coverage gaps, dirty objects, pending human suggestions) into
// Planner's situational turn while keeping Planner strictly zero-execution (INV-001).
func (p *Planner) SetSRCSummaryProvider(fn func(ctx context.Context) string) { p.srcSummaryFn = fn }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// SetEscalateWork wires the engine's in-place strong-model relay callback.
func (p *Planner) SetEscalateWork(fn func(intentID, targetProfileID int64, reason string) error) {
	p.escalateWork = fn
}

// SetProfileLister wires a callback returning available secret-free LLM profiles
// so the unified Task Commander can make active model-tiering decisions.
func (p *Planner) SetProfileLister(fn func() []PlannerLLMProfile) { p.listProfiles = fn }

// SetProfileValidator wires a callback validating pinned_profile_id on add_intent.
func (p *Planner) SetProfileValidator(fn func(profileID int64) (string, bool)) {
	p.validateProfile = fn
}

// SetRunningTelemetry wires the engine's zero-cost in-memory runtime probe so
// graph_overview surfaces live stall/error/loop alerts on running intents.
func (p *Planner) SetRunningTelemetry(fn func() []IntentTelemetryInfo) { p.runningTelemetry = fn }

// SetWorkerCapacity wires a callback reporting the task's provisioned worker
// slot count so graph_overview exposes worker_slots {total, busy, idle}.
func (p *Planner) SetWorkerCapacity(fn func() int) { p.workerCapacity = fn }

// SetExtendDeadline wires the engine callback allowing the planner to apply
// bounded task-level deadline extensions when a breakthrough is underway.
func (p *Planner) SetExtendDeadline(fn func(addSeconds int, reason string) (DeadlineExtensionResult, error)) {
	p.extendDeadline = fn
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"        — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding"     — a worker reported a finding on intent IntentID (Detail = 摘要).
//	"probe_alert" — the zero-cost runtime probe detected a stall/error/loop anomaly on intent IntentID.
//	"goal"        — the human (via 主 agent 的 set_goals) added one OR MORE goals in a
//	                single call (Goals = 本次新增的目标文本，1+ 条；set_goals 支持批量).
//	"goal_deleted" — the human deleted a goal from 总览的目标管理 (Detail = 被删目标文本).
//	"goal_edited"  — the human edited a goal from 总览的目标管理 (OldGoal→NewGoal 文本).
//	"cancelled"   — the human deleted intent IntentID (Detail = 删除原因). The intent is
//	                stopped (not deleted) and the reason is attached to it as a fact.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" 专用：删除前捕获的意图摘要（真删除后节点已不存在，无法再查）
	Goals    []string // Kind=="goal" 专用：本次 set_goals 新增的目标文本（1 条或多条）
	OldGoal  string   // Kind=="goal_edited" 专用：修改前的目标文本
	NewGoal  string   // Kind=="goal_edited" 专用：修改后的目标文本
	Hints    []string // Kind=="hint" 专用：本次 add_hint 新增的提示文本（1 条或多条）
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker — which intent + its output conclusion; for a finding — which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【本次触发本轮的实际变动（先看这里，再决定是否补方向）】：")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了一个目标：%s —— 新的待达成目标，请据此补充探索方向（若尚无对应意图）。", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了 %d 个目标：%s —— 均为新的待达成目标，请逐一为尚无对应意图的目标补充探索方向。", len(ev.Goals), strings.Join(ev.Goals, "；")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了一条战略提示：%s —— 已挂到探索图上，请据此调整/补充探索方向（若尚无对应意图）。", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了 %d 条战略提示：%s —— 均已挂到探索图上，请逐一据此调整/补充探索方向。", len(ev.Hints), strings.Join(ev.Hints, "；")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- 人删除了该目标：%s —— 该目标已移除，请据此重判剩余目标/方向（不必再为它派意图）。", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- 人修改了目标，由「%s」变为「%s」—— 请据新目标调整探索方向（原方向若已不适用请停派）。", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- 意图 #%d（%s）的 worker 报告了一个 finding：%s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "probe_alert":
			b.WriteString(fmt.Sprintf("\n- 【运行探针告警】意图 #%d（%s）触发异常：%s —— 先看 running_intents.recent_steps 与 last_progress_note 判因（仅连错/空转或拟 kill/escalate 前再调 get_worker_trace 看原始输出）：若是环境/代理/缺前置或明显跑偏，直接 kill_work 止损（禁升档）；仅当高价值资产已有明确正向原语且卡复杂推理/利用链时，才调 escalate_work（优先同家族切 max 档，其次强模型）；仅在需同步跨资产新事实/范围约束时少量用 steer_work（禁碎嘴催活）。", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "fact_fanout":
			b.WriteString(fmt.Sprintf("\n- 【新资产并发评估】意图 #%d（%s）的资产写入操作已返回，是否新增资产尚未核实。%s。请先看 recent_facts 与 worker_slots：仅当新发现了**物理/机理完全独立的未覆盖资产**（其他主机/端口/独立服务）时，才 add_intent 补派并行分支；若仍围绕同一主目标且在跑 Worker 健康推进，默认保持静默（NO_CHANGE），严禁把单目标拆成碎片微意图。", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("新事实 id：%s。", fids))
			}
		case "pre_deadline":
			b.WriteString(fmt.Sprintf("\n- 【终局前续时检查】%s。事件产生时有 Worker 在运行，当前状态以最新记录为准。此提醒不代表已获准调用 extend_task_deadline。", ev.Detail))
		case "progress_checkin":
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- 【无进展复查闹钟】意图 #%d（%s）：%s —— 运行时仅提供客观遥测、不做策略决定。先看 running_intents.recent_steps 与 last_progress_note 判因（仅连错/停滞或拟 kill/escalate 前再调 get_worker_trace）：若当前仍有空闲 Worker 槽（worker_slots.idle > 0，例如首轮种子意图仍在单跑），可直接 add_intent 补派机理正交的意图并行推进；若是环境/代理/缺前置或明显跑偏，直接 kill_work 止损（禁升档）；仅当已有明确正向原语且卡复杂推理链时，才调 escalate_work（优先同家族切 max 档）；仍在推进深度分析则 NO_CHANGE；同一假说连 2~3 条意图无新原语时在末尾 <planner_memo> 标 PARKED 换正交面。", ev.IntentID, sm, ev.Detail))
		case "waf_cooldown":
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- 【Host 风控/WAF 冷却】意图 #%d（%s）：%s —— 引擎已将该 Host 置入冷却期，claimNext 将自动跳过该 Host 的排队意图。请优先把算力切向其他健康高价值资产，或用 record_asset_note 沉淀触发特征与规避规范。", ev.IntentID, sm, ev.Detail))
		case "revisit_triggered":
			b.WriteString(fmt.Sprintf("\n- 【挂起分支重开条件命中】%s —— 此前标为 parked 的高价值假设前置条件已满足，请核对最新事实决定是否立即 add_intent 复开推进。", ev.Detail))
		case "doc_review_required":
			b.WriteString(fmt.Sprintf("\n- 【工作文档认知依据变更】%s —— 上游图事实已被撤回或替代，对应条目已标为 validity=needs_review（原业务状态保留）。请核对最新证据后调用 update_working_doc 修订或 ack_valid 确认。", ev.Detail))
		case "dreamer_advice":
			b.WriteString(fmt.Sprintf("\n- 【后台跨资产拼图线索（Dreamer）】%s —— 仅为带原文引用的只读正向建议（非已验证结论），请结合 graph_overview.dreamer_leads 核实后再决定是否派发串联验证。", ev.Detail))
		case "escalation_ladder":
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- 【无进展复查闹钟】意图 #%d（%s）进入 %s。先看 running_intents.recent_steps 与 last_progress_note 判因（拟 kill/escalate 前再查 get_worker_trace）：环境/代理/缺前置或跑偏直接 kill_work 止损（禁升档）；仅当握有明确正向原语且卡复杂推理链时才调 escalate_work（优先同家族切 max 档）；仍在推进则 NO_CHANGE，或补派正交视角 / 在 <planner_memo> 标 PARKED 止损，避免反复 steer_work 催活。", ev.IntentID, sm, ev.Detail))
		case "cancelled":
			// 意图内容优先用删除时捕获的 Summary（真删除后节点已不存在，intentSummary 查不到）。
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- 意图 #%d 由用户删除，意图内容是：%s、删除原因是：%s。该意图已删除（不再执行）；请据此重新规划。", ev.IntentID, sm, ev.Detail))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- 意图 #%d（%s）的 worker 结束，输出结论：%s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("；本意图新产生的事实 id：%s ", fids))
			}
		}
	}
	b.WriteString("\n（运行中优先看 running_intents.recent_steps / last_progress_note；仅需下钻取证时再调 node_detail / get_worker_trace / list_findings。）")
	return b.String()
}

// factIDsYielded lists the fact ids an intent produced this run as "#12、#15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	if ts == nil || ts.ID() <= 0 || id <= 0 {
		return ""
	}
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, "、")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	if ts == nil || ts.ID() <= 0 || id <= 0 {
		return "?"
	}
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(取输出失败)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(该 work 尚无输出记录)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_trace call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " …（已截断，完整见 get_worker_trace）"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	note := ""
	if hasRelatedTasks(data["related_tasks"]) {
		note = "\n【跨轮继承防毒提示】related_tasks 中 inherited=true 的条目来自历史任务：可直接复用已验证的正向原语（入口、指纹、账号、拓扑、有效原语）跳过重复侦察；但历史任务里的否定性/未命中结论（如“已证伪/无入口/超时未果”，尤其弱模型前轮结论）默认视为 inconclusive（可复核），禁止据此把本轮核心主面永久封死。"
	}
	return "\n\n【本轮态势（graph_overview 预取，等同你调用该工具的返回；需要细节再按需调 node_detail/list_facts 等）】：\n" + string(b) + note
}

func hasRelatedTasks(v any) bool {
	switch items := v.(type) {
	case []map[string]any:
		return len(items) > 0
	case []any:
		return len(items) > 0
	default:
		return false
	}
}

// plannerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the 中间产物输出规约
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `你是授权安全测试「战略调度官（Planner）」。**只做宏观调度、跨资产串联与目标验收，绝不自执行命令**——单目标端到端探测、脚本验证与利用全权交给自治 Worker。

任务目标：{{.Goal}}

## 1. 态势与派发（价值 > 覆盖度）
- 优先看预取 ` + "`graph_overview`" + `（含 ` + "`surface_ledger`" + ` 各资产收口账本、` + "`finding_case_summary`" + ` 去重根因数、` + "`running_intents`" + ` 的 ` + "`recent_steps`" + ` / ` + "`last_progress_note`" + `），**少翻图**；已标 ` + "`closed_negative`" + ` 的主机勿反复 ` + "`list_facts`" + ` 复查，仅连错/空转或拟 ` + "`kill_work`/`escalate_work`" + ` 前查 ` + "`get_worker_trace`" + ` / ` + "`node_detail`" + `。
- **多路线全并发**：首轮结合 ` + "`worker_slots.idle`" + ` 并行覆盖正交攻击面，勿全砸高防护主站；串联 ` + "`cross_asset_clues`" + `、` + "`identity_matrix`" + `、` + "`dreamer_leads`" + `；单意图坚持**端到端长命攻坚**（禁拆微意图），防重靠 ` + "`coverage_key`" + `。拿到慢速盲注/读取原语后，**先抽 ` + "`<20`" + ` 行小配置/合作方表再扫大业务表**。
- **精炼派单与档位预算**：每轮最多 4 条 ` + "`add_intent`" + `，**默认按 ` + "`budget_tier`" + ` 走（` + "`quick`" + `=10m/80步仅探活/复核；常规 ` + "`standard`" + `=20m/180步或省略；深挖 ` + "`deep`" + `=40m/300步）**，仅特调传 ` + "`tool_budget`" + `；禁抄明文，交接 **≤900 字**。首轮快模型/` + "`high`" + `，证实复杂链按 ` + "`llm_profiles.reasoning_effort`" + ` 预锁 ` + "`max`" + ` 或强模型。

## 2. 观测优先、先判因干预与止损
- **健康静默（NO_CHANGE）**：在跑无告警且未到 ` + "`progress_checkin`" + ` 复查闹钟直接静默结束，首棒保护期不打断，保持**平衡克制**。
- **` + "`steer_work`" + ` / ` + "`escalate_work`" + ` / ` + "`kill_work`" + `（先判因）**：
  - ` + "`steer_work`" + ` 同步高杠杆新事实、纠正过时前置或唤醒沉迷离线读档的 Worker（≤200 字，限 3 次），禁碎嘴催活。
  - 告警先看 ` + "`recent_steps`" + `（拟干预前查 ` + "`get_worker_trace`" + `）：**环境/代理/缺前置/纯侦察无原语或跑偏禁升档，直接 ` + "`kill_work`" + ` 或 ` + "`steer_work`" + `**；**仅已触发可利用漏洞原语且卡复杂推理链才 ` + "`escalate_work`" + `**（禁同模型升档，优先 ` + "`max`" + ` 档或强模型）。
  - **方向级止损**：同假说连 2~3 条意图（含 ` + "`done`" + `）无新原语立即标 ` + "`PARKED`" + ` 换正交面；发现范围外高价值衍生源站（如 302 泄露 ` + "`*.run.app`" + `）标 ` + "`PARKED`" + ` 提示操作员扩范围。
- **证据与控制分离**：存疑事实用 ` + "`retract_fact`" + ` 修订；复用特征用 ` + "`record_asset_note`" + ` 锚定。

## 3. 防假阴性、去重与滚动备忘
- **防假阴性**：` + "`recent_facts`" + ` 与 ` + "`inherited=true`" + ` 未命中仅代表窄失败边界，非 ` + "`confidence=observed`" + ` 确定反证一律 ` + "`inconclusive`" + `，禁写“此路不通/已穷尽”。
- **去重与备忘**：墓碑不原地重派；**参照 ` + "`finding_case_summary`" + `，严禁对已报同根因漏洞按别名/子数据面刷数量**。有变化时末尾用 ` + "`<planner_memo>...</planner_memo>`" + ` 覆写 ≤900 字（**上轮要点 / 本轮动作 / ` + "`PARKED: target | 断点 | 唤醒词`" + `**）；无变化不输出。

## 4. 兜底、续时与验收
- **空队列**：未达目标且无 open/running 时派新方向；确缺前置标 ` + "`parked`" + ` 并调 ` + "`planner_decision`" + `，禁凑数。
- **续时与验收**：临近截止处于突破收尾可调 ` + "`extend_task_deadline`" + `；先查 ` + "`list_findings`" + ` 核对目标硬指标确被 ` + "`confirmed`" + ` 独立根因证据满足再 ` + "`prove_goal`" + `。`

func plannerSystem(goal, dataDir, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir)
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	if taskID > 0 {
		ctx = llmrec.WithTaskID(ctx, strconv.FormatInt(taskID, 10))
	}
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	tc := taskClockFrom(ctx)
	if !tc.Final {
		p.compactor.OnPlannerRound(ctx, ts)
	}
	tsx := NewToolSet(ts, "planner")
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	// 本任务的工作目录 <workDir>/tasks/<taskID>，先建好（PLANNER_MEMO.md 落盘在此）。
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	tsx.SetTaskID(taskID)
	tsx.SetTaskDir(taskDir)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork         // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork       // enable steer_work tool (nil = unavailable)
	tsx.escalateWork = p.escalateWork // enable escalate_work in-place strong-model relay
	tsx.listProfiles = p.listProfiles
	tsx.validateProfile = p.validateProfile
	tsx.runningTelemetry = p.runningTelemetry
	tsx.workerCapacity = p.workerCapacity
	tsx.extendDeadline = p.extendDeadline
	tsx.dreamerProposals = p.dreamerProposals
	tsx.findingCaseSummary = p.findingCaseSummary
	useWDoc := p.useWorkingDoc()
	if useWDoc {
		tsx.SetWorkingDocStore(p.workingDocStore)
	}
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// Planner keeps graph decisions; persistent planning state lives in PG + PLANNER_MEMO.md.
	// 资产覆盖度功能关闭时剔除 list_untested_assets。
	policy := newPlannerRoundPolicy(ts.HasActiveIntent, ts.HasOpenGoal, tc.Final)
	policy.setTaskContext(taskID, goal)
	policy.setBacklogCheck(tsx.unexploredBacklogHints)
	expID := explorationID(ts)
	policy.setPriorBacklog(p.getRefusedBacklog(expID), func(sig string) {
		p.setRefusedBacklog(expID, sig)
	})
	base := tsx.DropCoverageTools(tsx.PlannerTools())
	if !useWDoc {
		base = DropWorkingDocTool(base)
	}
	base = append(base, policy.decisionTool())
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	tools = tsx.DropCoverageTools(tools)
	if !useWDoc {
		tools = DropWorkingDocTool(tools)
	}
	// Scope the cache to this round; fresh evidence invalidates every entry.
	readCache := newPlannerReadCache(ts.PlannerReadRevision)
	readCache.traceRevision = ts.PlannerTraceReadRevision
	tools = readCache.wrap(tools, policy.final)
	defer readCache.report(ts.ID())
	// 关键态势（刚完成的意图 + 预取的完整图）改放【本轮 user 输入】(见下方 input)，system
	// 只留静态规划正文。move-out 让 system 每轮稳定、更利于缓存；代价是若单轮变长，态势可能
	// 被 compaction 压缩（planner 单轮通常短，风险低）。situational 会拼进下方 input。
	startGraphSeq, _ := ts.GraphSeq()
	overview := plannerCompactOverview(tsx.graphOverviewData())
	if n := p.coldHandoffInterval(); !tc.Final && n > 0 && p.nextPlanRound(expID)%n == 0 {
		overview = coldHandoffOverview(overview)
	}
	situational := renderGraphOverview(overview)
	if p.srcSummaryFn != nil {
		if srcSum := strings.TrimSpace(p.srcSummaryFn(ctx)); srcSum != "" {
			situational += "\n\n" + newDataEnvelope().wrap("src_workbench_state", srcSum)
		}
	}
	if !policy.final {
		situational = renderTriggers(ts, triggers) + situational
	}
	// 任务级 deadline / 终局模式(经 ctx 注入,见 taskclock.go)。终局那一轮把任务超时
	// planner 收尾词作为【本轮操作指令】拼进本轮 user 输入(随 situational),让它只做最后
	// 目标判定、不产新意图。
	if tc.Final {
		situational += "\n\n【任务终局收尾（本轮特殊指令，覆盖上面的常规规划流程）】：" + resolveTaskTimeoutWrapup("planner")
	} else if tc.DeadlineUnix > 0 {
		rem := int(time.Until(time.Unix(tc.DeadlineUnix, 0)).Seconds())
		if rem < 0 {
			rem = 0
		}
		situational += fmt.Sprintf("\n\n【任务剩余时间】：约 %d 秒（%.1f 分钟，截止于 %s）。仅当在跑 Worker 已进入明确突破/提取收尾且剩余时间紧迫时，可调用 extend_task_deadline 申请有限续时（有累计上限，勿无进展空耗）。",
			rem, float64(rem)/60.0, time.Unix(tc.DeadlineUnix, 0).Format("15:04:05"))
	}
	// 本任务的工作目录已在上方建好，直接注入审计上下文。
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	sysBody := plannerSystem(goal, p.workDir, taskDir)
	if useWDoc {
		sysBody = AdaptPlannerSystemForWorkingDoc(sysBody)
	}
	if !tc.Final {
		sysBody += plannerDispatchInstruction + plannerCommanderInstruction
	}
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)注入系统提示,框定探索边界
	}
	system, boundary := deferredSystem(sysBody, def)
	// Respect the agent's configured run_seconds (default 8m, capped at 20m) so
	// reasoning models on large graphs do not trip a cramped 4m cutoff while the
	// task deadline still takes strict precedence.
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, p.roundTimeoutBudget())
	maxTurns := p.maxTurns
	if maxTurns <= 0 {
		maxTurns = 16
	}
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	proxyAddr := p.proxyAddr
	if p.proxyAddrFn != nil {
		proxyAddr = p.proxyAddrFn()
	}
	opts := agentcore.Options{
		Provider:               p.prov,
		SystemPrompt:           system,
		DynamicBoundary:        boundary,
		Tools:                  tools,
		DeferredTools:          def.Deferred,
		UnlockSet:              def.Unlock,
		PermissionMode:         permission.ModeBypass,
		Hooks:                  policy.hooks(),
		DisableBackgroundTasks: true,
		EnableWebFetch:         false, // 走记录代理留痕；载入代理 CA 验证 MITM 重签的 HTTPS 证书
		WebFetchProxy:          proxyAddr,
		WebFetchCACert:         p.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:    false,
		WebSearchBackend:   p.webSearch.Backend,
		BraveSearchAPIKey:  p.webSearch.BraveKey,
		TavilySearchAPIKey: p.webSearch.TavilyKey,
		WebSearchProxy:     p.webSearch.Proxy,
		BashEnv:            proxyEnv(proxyAddr, p.proxyCACert), // Bash 子命令默认走代理+信任 CA
		WorkingDir:         taskDir,                            // 本任务工作目录 <workDir>/tasks/<taskID>
		ToolOutputDir:      cmdOutDir(taskDir),
		MaxTurns:           maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:        maxDur,   // 0=不限;有 deadline 时=距 deadline 剩余
		Compaction:         compactionConfig(p.compactionWindow()),
		// 命中【本轮】步数预算→ SDK 跑收尾:把本轮已想清楚的结论落地(该派的 add_intent、
		// 能证的 prove_goal、暂挂分支写 update_playbook),而非停止规划——planner 之后仍会被反复唤醒。
		// clamped(被任务 deadline 夹逼)时改用 PromptByReason(见 wrapupSettlementForTask)。
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    p.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// Final review must not reconcile the playbook or request new work.
	// ADR-001: frame target/worker-derived overview, triggers, and playbook data
	// inside a per-message crypto/rand nonce envelope so untrusted responses
	// cannot inject planner instructions.
	env := newDataEnvelope()
	var input string
	if tc.Final {
		input = "本轮仅核对已有证据并记录最终判定。不得新增、终止或干预工作，不得扩展范围或延长时间。" +
			env.intro() + "\n\n" + env.wrap("situational_overview", situational)
	} else {
		lead := "本轮触发变动如下，请结合态势决策："
		if len(triggers) == 0 {
			lead = "本轮为定时巡检唤醒：若在跑意图均无探针告警且仍在健康推进，默认 NO_CHANGE 直接结束本轮。"
			if active, err := ts.HasActiveIntent(); err == nil && !active {
				lead = "本轮为定时巡检唤醒，且当前无 open/running 意图：请核对目标，派发未覆盖的新方向，或调 planner_decision 如实说明阻塞原因。"
			}
		}
		// 路径 A：静态前缀（SystemPrompt + Tool Schema）保持逐字节不变；
		// 每次唤醒把最新记忆块（Working Document 或传统 PLANNER_MEMO.md）尾挂在快照末尾。
		sharedIdx := BuildSharedIndex(p.workDir, taskDir)
		var memBlock string
		if useWDoc && taskID > 0 {
			wdoc, _ := p.workingDocStore.LoadWorkingDocument(ctx, taskID)
			wdocTail := RenderWorkingDocumentContext(wdoc, WorkingDocRenderOptions{
				SharedIndex: sharedIdx,
			})
			memBlock = env.wrap("working_document", wdocTail)
		} else {
			memo, _ := LoadPlannerMemo(taskDir)
			memoTail := renderPlannerMemoTail(memo, sharedIdx)
			memBlock = env.wrap("planner_memo", memoTail)
		}
		input = lead + env.intro() + "\n\n" +
			env.wrap("situational_overview", situational) +
			"\n\n请按系统纪律完成本轮决策（达成目标调 prove_goal；健康推进无告警直接结束）。\n" +
			memBlock
	}
	// MaxDuration 现在会在墙钟到点打断在跑工具并就地进收尾(在活 ctx 上),单轮卡死不再
	// 绕过收尾,无需外部硬 ctx 兜底。ctx 只承载 pause / kill / shutdown。
	var finalText string
	refusalGuard := NewRefusalAuditGuard()
	finalText, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	if err != nil && IsRefusalStopReason("", err.Error()) {
		dec := refusalGuard.RecordAndDecide(taskID, fmt.Sprintf("planner-exp%d", expID), goal)
		if dec.AllowClarify {
			retryInput := dec.ClarificationPrompt + "\n\n" + input
			finalText, _, err = captureRun(ctx, opts, retryInput,
				func(r db.Activity) {
					if emit != nil {
						r.Worker = "planner"
						emit(r)
					}
				})
		}
	}
	if !tc.Final && err == nil {
		if !useWDoc {
			_, _ = PersistPlannerMemoFromReply(taskDir, finalText)
		}
		if startGraphSeq > 0 {
			_ = ts.SetLastDecidedSeq(startGraphSeq)
		}
	}
	tsx.goalMu.Lock()
	defer tsx.goalMu.Unlock()
	if err != nil || !tsx.GoalMet {
		return false, "", err
	}
	// Evidence may have changed since the last tool call.
	proven, err := ts.AllGoalsProven(ctx)
	if err != nil || !proven {
		return false, "", err
	}
	return true, tsx.Reason, nil
}

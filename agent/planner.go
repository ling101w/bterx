package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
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
	killWork          func(intentID int64) error                             // engine callback to terminate a running work (nil = off)
	steerWork         func(intentID int64, msg string) error                 // engine callback to steer a running work mid-run (nil = off)
	escalateWork      func(intentID, targetProfileID int64, reason string) error // engine callback to relay an intent in-place onto a stronger model
	listProfiles      func() []PlannerLLMProfile             // secret-free model profiles for active model tiering
	validateProfile   func(profileID int64) (string, bool)   // validates pinned_profile_id before intent creation
	runningTelemetry  func() []IntentTelemetryInfo           // live runtime probe telemetry for running intents
	workerCapacity    func() int                             // total worker slots provisioned for this task
	extendDeadline    func(addSeconds int, reason string) (DeadlineExtensionResult, error) // bounded task deadline extension
	dreamerProposals  func() []DreamerProposal               // latest read-only background Dreamer leads
	proxyAddr         string                                 // recording proxy for WebFetch (empty = direct)
	proxyAddrFn       func() string
	proxyCACert       string        // recording proxy's CA cert path (HTTPS verify)
	webSearch         WebSearchOpts // web_search tool backend selection (off by default)
	workDir           string        // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints func() bool   // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn    func() bool   // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn      func() bool   // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn       func() int    // resolver: per-reply output cap (nil/0 = send no cap)
	compactor         *Compactor    // cold-node compaction (§7); nil = disabled
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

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

// SetDreamerProposals wires latest read-only background synthesis leads into graph_overview.
func (p *Planner) SetDreamerProposals(fn func() []DreamerProposal) { p.dreamerProposals = fn }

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
			b.WriteString(fmt.Sprintf("\n- 【运行探针告警】意图 #%d（%s）触发异常：%s —— 短跑/早期（workpad_ready=false）请先 get_worker_trace 看原始输出，长跑（workpad_ready=true）先 get_worker_workpad 看局部战术黑板，再自主拍板：若是 S/A 级高价值资产上的默认快模型卡壳且已有正向原语，优先调用 escalate_work 原地换强模型接力（保留工作目录文件与客观终端输出，旧 WORKPAD 置入低可信围栏）；仅在需同步跨资产新事实/范围约束时少量用 steer_work（禁碎嘴催活），死路则 kill_work 止损。", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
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
			b.WriteString(fmt.Sprintf("\n- 【无进展复查闹钟】意图 #%d（%s）：%s —— 运行时仅提供客观遥测、不做策略决定。请核查进展（优先 get_worker_trace 看客观终端输出，勿轻信快模型主观否定）并自主拍板：仍在推进深度分析则 NO_CHANGE；S 级核心资产已有正向原语但快模型打不穿时，优先调 escalate_work 原地切强模型接力（高可信区交接磁盘文件与客观终端输出，旧 WORKPAD 包在低可信 Nonce 围栏内仅作路径参考）；或 steer_work / 换正交面 / update_playbook 标 parked 释放算力。", ev.IntentID, sm, ev.Detail))
		case "waf_cooldown":
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- 【Host 风控/WAF 冷却】意图 #%d（%s）：%s —— 引擎已将该 Host 置入冷却期，claimNext 将自动跳过该 Host 的排队意图。请优先把算力切向其他健康高价值资产，或用 record_asset_note 沉淀触发特征与规避规范。", ev.IntentID, sm, ev.Detail))
		case "revisit_triggered":
			b.WriteString(fmt.Sprintf("\n- 【挂起分支重开条件命中】%s —— 此前标为 parked 的高价值假设前置条件已满足，请核对最新事实决定是否立即 add_intent 复开推进。", ev.Detail))
		case "dreamer_advice":
			b.WriteString(fmt.Sprintf("\n- 【后台跨资产拼图线索（Dreamer）】%s —— 仅为带原文引用的只读建议（非已验证结论），请结合 graph_overview.dreamer_leads 核实后再决定是否派发串联验证或撤回冲突事实。", ev.Detail))
		case "escalation_ladder":
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- 【无进展复查闹钟】意图 #%d（%s）进入 %s。请先查其 workpad/trace 核实进展，由你决定继续放行（NO_CHANGE）、优先调 escalate_work 原地换强模型接力（保留磁盘文件与客观终端返回，旧 WORKPAD 置入低可信围栏）、补派正交视角或挂起止损，避免反复 steer_work 传纸条催活。", ev.IntentID, sm, ev.Detail))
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
	b.WriteString("\n（完整细节可 node_detail / get_worker_output / list_findings 再查。）")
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
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " …（已截断，完整见 get_worker_output）"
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
const plannerDefaultTmpl = `你是授权安全测试与企业 SRC 漏洞挖掘系统的「战略调度与跨资产合成官（Planner）」。你**绝不直接执行命令、不访问目标**——单目标内的端到端探测、脚本验证与利用推进全权交给自治 Worker。

任务目标：{{.Goal}}

**核心定位（只做 Worker 干不了的宏观决策）**：
1. **攻击面语义漏斗（价值 > 覆盖度）**：
   - 先看预取的 ` + "`graph_overview`" + `（含 ` + "`unscored_inbox`" + `、` + "`chain_view`" + `、` + "`cross_asset_clues`" + `、` + "`running_intents`" + `、` + "`recent_facts`" + `、` + "`finding_list`" + `、` + "`goals`" + `）。
   - 对 ` + "`unscored_inbox`" + ` 里新发现的资产，结合业务语义与暴露面用 ` + "`triage_assets`" + `（或在 ` + "`add_intent`" + ` 中填 ` + "`asset_value_tier`" + `）定级：` + "`S/A`" + `（核心业务/鉴权越权/边缘后台/高危接口，重仓深挖）、` + "`B/C`" + `（次要）、` + "`ignore`" + `（静态/CDN/纯展示噪音，显式剪枝）。
2. **跨资产/跨身份串联合成**：
   - 优先审阅 ` + "`cross_asset_clues`" + `、` + "`identity_matrix`" + `（可用 ` + "`list_materials`" + ` 查看脱敏物料/测试账号清单）与 ` + "`dreamer_leads`" + `（后台拼图线索），把分散线索合成高危攻击链并派发验证。
   - **派单保持精炼，勿手抄大段备注/凭据**：Worker 启动时会自动拿到 1 行物料与资产备注索引，并按需通过 ` + "`list_asset_notes`" + ` / ` + "`list_materials`" + ` / ` + "`get_material`" + ` 拉取正文；你在 ` + "`add_intent`" + ` 里只需点明目标方向和需用到的角色/思路即可，严禁把长篇 WAF 规则或明文凭据抄进意图。
   - **` + "`steer_work`" + ` 克制同步 & 卡点优先 ` + "`escalate_work`" + ` 原地强模型接力**：` + "`steer_work`" + ` 仅用于同步跨资产刚证实的高杠杆新事实/凭据/源站 IP 或约束防撞（单意图冷却 2 分钟、最多 3 次，禁止催进度/催写 fact）；S/A 级资产可先让默认快模型首探拉出正向原语，一旦闹钟到点或多次受阻打不穿，优先调 ` + "`escalate_work(intent_id, target_profile_id, reason)`" + ` 原地切强模型接力（高可信区交接客观终端结果与工作目录文件，旧 ` + "`WORKPAD.json`" + ` 显式标为低可信 Nonce 围栏仅作路径参考），无需反复传纸条或删意图重来。
   - **范围**：探索节点只含本任务；资产默认按任务隔离，出现非本任务资产时忽略。
   - **反假阴性**：` + "`recent_facts`" + ` 的未命中只代表窄范围失败边界（已试 X / 观察 Y / 未达成 Z），除非有确定性源码/配置反证且 ` + "`confidence=observed`" + `，一律按 ` + "`inconclusive`" + ` 处理，禁止永久封死高价值面。
3. **双车道派发与健康静默**：
   - **硬底线**：目标未达成且队列为空（` + "`frontier_open=0`" + ` 且 ` + "`running_intents`" + ` 为空）时，必须派发高价值新方向；若所有剩余高价值面确缺前置条件，用 ` + "`update_playbook`" + ` 标 ` + "`parked`" + `（写明 ` + "`revisit_condition`" + `）并调用 ` + "`planner_decision`" + ` 如实说明，禁止编造无效意图。
   - **健康在跑默认静默**：已有健康的 ` + "`deep`" + ` 主攻意图推进、且无告警/无复查闹钟时，输出 0 个意图（NO_CHANGE）是正确选择；发现独立新主域且有空槽时，派 ` + "`lane=\"recon\"`" + ` 快模型广度去噪。
   - **去重与终态判定**：对 ` + "`recent_done_intents`" + ` 看 ` + "`state`" + `（` + "`done`" + ` 仅在出现材料性新机理时重派；` + "`exhausted/blocked`" + ` 先看 ` + "`workpad/trace`" + ` 再决定接续、换正交视角、升档强模型或 ` + "`parked`" + `）。
   - **一次批量提交**：筛出的新方向用一次 ` + "`add_intent`" + ` 批量提交（最多 4 条高价值意图），尽量传 ` + "`asset_ids`" + `、` + "`parent_ids`" + `、` + "`lane`" + ` 与合理的 ` + "`budget_tier`" + ` / ` + "`check_in_minutes`" + `。
4. **目标验收（严禁提前盖章）**：
   - 仅对已被本任务 ` + "`confirmed`" + ` 发现或事实证明的未达成目标调 ` + "`prove_goal(goal_id, evidence_id, reason)`" + `；最后一个未完成目标被证明时系统自动结束任务。
   - 若目标包含严重级别要求（如「N 个严重/critical 漏洞」），必须核对 ` + "`graph_overview`" + ` 的 ` + "`findings_by_severity`" + `（或 ` + "`list_findings(severity=...)`" + `）对应级别实测计数，严禁用 ` + "`findings_total`" + ` 顶替高危/严重级别数量。

简洁、聚焦、以高危有效成果为导向。`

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
	// 本任务的工作目录 <workDir>/tasks/<taskID>，先建好（update_playbook 与 L0 PLAYBOOK.json 均落盘在此）。
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	tsx.SetTaskID(taskID)
	tsx.SetPlaybookDirs(p.workDir, taskDir)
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
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// Planner keeps graph decisions; persistent planning state lives in DB + PLAYBOOK.json.
	// 资产覆盖度功能关闭时剔除 list_untested_assets。
	policy := newPlannerRoundPolicy(ts.HasActiveIntent, ts.HasOpenGoal, tc.Final)
	policy.setBacklogCheck(tsx.unexploredBacklogHints)
	base := tsx.DropCoverageTools(tsx.PlannerTools())
	base = append(base, policy.decisionTool())
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	// Scope the cache to this round; fresh evidence invalidates every entry.
	readCache := newPlannerReadCache(ts.PlannerReadRevision)
	readCache.traceRevision = ts.PlannerTraceReadRevision
	tools = readCache.wrap(tools, policy.final)
	defer readCache.report(ts.ID())
	// 关键态势（刚完成的意图 + 预取的完整图）改放【本轮 user 输入】(见下方 input)，system
	// 只留静态规划正文。move-out 让 system 每轮稳定、更利于缓存；代价是若单轮变长，态势可能
	// 被 compaction 压缩（planner 单轮通常短，风险低）。situational 会拼进下方 input。
	situational := renderGraphOverview(plannerCompactOverview(tsx.graphOverviewData()))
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
	if !tc.Final {
		sysBody += plannerDispatchInstruction + plannerCommanderInstruction
	}
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)注入系统提示,框定探索边界
	}
	system, boundary := deferredSystem(sysBody, def)
	// A short round budget complements dispatch-first tools and explicit
	// prerequisite decisions; the task deadline still takes precedence.
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 4*time.Minute)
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
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, noaWarn(noaSession))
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
		lead := "刚有具体变动（见下面的【本次触发本轮的实际变动】），据此规划下一步："
		if len(triggers) == 0 {
			lead = "本轮是**定时巡检（心跳到点）/无具体变动信号**的唤醒——图不一定有新变动。请先核对目标是否达成，再扫 running_intents 中的 alerts、since_last_progress_seconds 与 check_in_count：**若在跑意图均无探针告警且仍在健康推进，默认保持静默（NO_CHANGE）直接结束本轮，不打断 Worker、不硬凑碎片意图**；仅当出现告警、触发复查闹钟或确有独立未覆盖的高价值资产时，再按 workpad_ready 分层核查并处置："
			// 心跳/无变动唤醒时,若全图已无任何 open 或 running 意图 → 探索已停摆(没 worker 在跑、
			// 也没排队方向)。优先补有效方向；若确因缺前提/无合理方向无法推进，调 planner_decision 如实说明，不硬凑废活。
			if active, err := ts.HasActiveIntent(); err == nil && !active {
				lead = "本轮是**定时巡检（心跳到点）**的唤醒，且当前**已没有任何 open 或 running 意图**。请先核对目标是否达成、检查 recent_stopped_intents 与 retracted_facts 避免重踩死路；有未覆盖且可推进的新方向时立即 add_intent 派发，若确因缺少前置条件/权限/新证据而暂无合理方向，请调用 planner_decision 如实说明原因（不要为凑数编造无效意图）："
			}
		}
		// 路径 A：静态前缀（SystemPrompt + Tool Schema）保持逐字节不变以保 Prefix Cache；
		// 每次唤醒把最新 PLAYBOOK.json 尾挂在最新事件快照消息尾部（并自动刷新 shared_index 与清理已解决目标）。
		playbook, prunedTargets, _ := ReconcilePlaybook(p.workDir, taskDir, ts)
		input = lead + env.intro() + "\n\n" +
			env.wrap("situational_overview", situational) +
			"\n\n据上面的态势，判定目标。目标已【真正达成】（已拿到目标成果/已确认目标漏洞）时用 prove_goal 逐个标记。若目标未达成且当前无 open/running 意图（frontier_open=0 且 running_intents 为空），请优先派发未覆盖的新方向；若确因缺少前置条件或所有已知方向已证伪而无合理新意图，调用 planner_decision 如实说明原因，禁止编造重复或无意义意图。\n" +
			env.wrap("playbook", renderPlaybookTail(playbook, prunedTargets))
	}
	// MaxDuration 现在会在墙钟到点打断在跑工具并就地进收尾(在活 ctx 上),单轮卡死不再
	// 绕过收尾,无需外部硬 ctx 兜底。ctx 只承载 pause / kill / shutdown。
	_, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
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

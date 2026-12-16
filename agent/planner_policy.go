package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// Execution stays with workers; the planner retains evidence, queue, goal and
// worker-steering tools. This also closes SDK-injected command/network paths.
var plannerToolNames = map[string]bool{
	"graph_overview": true, "list_findings": true, "list_facts": true, "node_detail": true,
	"expand_digest": true, "get_worker_output": true, "get_worker_trace": true, WorkpadGetToolName: true,
	"search_all_worker_traces": true, "list_worker_traces": true, "list_goals": true,
	"add_intent": true, "prove_goal": true, "goal_met": true, "kill_work": true,
	"steer_work": true, "list_companies": true,
	"list_assets":          true,
	"list_untested_assets": true, "planner_decision": true,
	// Unified SRC Commander tools (model tiering, in-place escalation relay, anti-hallucination retraction, semantic asset triage, asset-scoped intel, redacted materials list, L0 playbook, bounded deadline extension, read-only identity diff).
	"list_llm_profiles": true, EscalateWorkToolName: true, "retract_fact": true, "record_asset_note": true, TriageAssetsToolName: true, ListMaterialsToolName: true, "update_playbook": true, ExtendTaskDeadlineToolName: true, "diff_identity": true,
	// Experience retrieval is optional and never grants target execution.
	"ask_experience": true, "experience_search": true, "experience_get": true, "experience_feedback": true, "experience_stats": true,
}

// PlannerToolAuthority classifies planner mutations into distinct capability
// domains so execution control (steer_work / kill_work / add_intent),
// evidence state revision (retract_fact — append-only audit, never a delete),
// and goal verification (prove_goal / goal_met) stay explicitly separated.
func PlannerToolAuthority(name string) string {
	switch name {
	case "steer_work", "kill_work", "add_intent", EscalateWorkToolName:
		return AuthorityExecutionControl
	case "retract_fact":
		return AuthorityEvidenceRevision
	case "prove_goal", "goal_met":
		return AuthorityGoalVerification
	default:
		return "read_or_advisory"
	}
}

// Final review is a narrower capability set even if an old DB binding or an
// SDK tool is present. Keep this check common to tool exposure and invocation.
func plannerToolAllowed(name string, final bool) bool {
	if !plannerToolNames[name] {
		return false
	}
	if !final {
		return true
	}
	switch name {
	case "graph_overview", "list_findings", "list_facts", "node_detail", "expand_digest",
		"get_worker_output", "get_worker_trace", WorkpadGetToolName, ListMaterialsToolName,
		"search_all_worker_traces", "list_worker_traces", "list_goals",
		"prove_goal", "goal_met", "planner_decision":
		return true
	}
	return false
}

var plannerCachedReads = map[string]bool{
	"list_facts": true, "list_goals": true, "expand_digest": true,
	"get_worker_output": true, "get_worker_trace": true, "search_all_worker_traces": true,
}

const plannerDispatchInstruction = `
【先派发、再深挖】你只负责规划与核对，不运行命令、不访问目标。已有具备前提、未被覆盖的方向时，先 add_intent 交给 worker，明确入口/假设、验证目标和停止条件，然后再继续规划。不要创建“planner 自执行/禁止 worker 领取”的意图。
队列完全为空时，最多进行六次不同的宽泛历史检索；定点 node_detail 等证据读取仍可使用。准备好就派发；证据不足、前提未到位或已经没有合理方向时，调用 planner_decision 如实说明原因和缺少条件，再结束本轮。不能为了非空队列编造方向。
重复查询在证据未变化时返回前次 tool_use_id 与短摘要；完整原结果已在本轮上下文中。不要为读取相同内容更换 JSON 字段顺序或改写同义查询。`

const plannerCommanderInstruction = `

【SRC 战略调度官纪律（语义漏斗 + 跨资产串联 + 静默观测 + 零策略闹钟自主拍板）】
0. **静默观测优先（NO_CHANGE > 语义评级/记账 > 纠偏/换代）**：
   - 当高价值 ` + "`deep`" + ` 主攻意图仍在健康推进（无探针告警、无无进展复查闹钟）时，**默认保持静默（NO_CHANGE）**，不打断 Worker、不把同一主目标切碎成微意图；**首棒保护期**内给予 Worker 完整端到端自主权。
   - **` + "`steer_work`" + ` 与 ` + "`escalate_work`" + ` 明确分工（平衡克制）**：
     · ` + "`steer_work`" + ` **只保留高杠杆客观同步**（跨 Worker 刚挖到新源站 IP、有效凭据/Token、刚证实的绕过规则或避免重复撞车的范围变更，单条 ≤200 字，同意图冷却 2 分钟、单次运行最多 3 次）；**禁止拿 ` + "`steer_work`" + ` 催进度/催写 fact/教命令行工具用法**。
     · 一旦 S/A 级高价值目标上的默认快模型拿到正向原语却打不穿、或多次受阻/卡在复查闹钟，**不要反复 ` + "`steer_work`" + ` 传纸条**，直接调用 **` + "`escalate_work(intent_id, target_profile_id, reason)`" + `** 原地换强模型接力。
1. **语义攻击面评级与主动剪枝（` + "`triage_assets`" + ` / ` + "`unscored_inbox`" + `）**：
   - 先扫 ` + "`graph_overview`" + ` 的 ` + "`unscored_inbox`" + `（新发现、尚未评级的资产）与 ` + "`chain_view`" + `；由你结合业务语义、技术栈与暴露面给资产定级：` + "`S`" + `（极高危核心业务/边缘后台/鉴权越权面）、` + "`A`" + `（高价值业务接口）、` + "`B`" + `（常规待查）、` + "`C`" + `（低价值）、` + "`ignore`" + `（纯静态/CDN/死水噪音，剪枝后不再占用视野与防早停配额）。
   - 既可用 ` + "`triage_assets`" + ` 批量评级剪枝，也可在 ` + "`add_intent`" + ` 时顺带填 ` + "`asset_value_tier`" + ` / ` + "`asset_value_reason`" + `。
2. **先看跨资产线索（` + "`cross_asset_clues`" + `）与墓碑，严禁绝对否定封矿（Anti-False-Negative 纪律）**：
   - 重点关注 ` + "`cross_asset_clues`" + `（有效凭据/Session、JS 泄露内部接口、WAF 绕过规则、多资产关联线索），优先派发能够把单点线索串联升级成高危漏洞的意图。
   - 对 ` + "`recent_stopped_intents`" + ` 与 ` + "`retracted_facts`" + ` 留墓碑的死路不原地重派；但无论本轮还是来自关联历史任务的 **inherited=true** 事实，只直接复用已验证的正向原语，**禁止凭单次失败/未命中/超时写下“此路不通/已穷尽/不存在/勿再试”类绝对否定结论**——未证实边界一律按 **inconclusive（可复核）** 处理。
3. **零策略无进展闹钟自主拍板（` + "`progress_checkin`" + `）**：
   - 运行时只提供客观遥测（` + "`running_seconds`" + ` / ` + "`since_last_progress_seconds`" + ` / ` + "`tool_calls_since_progress`" + ` / ` + "`workpad_digest`" + `）和复查闹钟（可在 ` + "`add_intent`" + ` 自定 ` + "`check_in_minutes`" + `，5~60m），**由你全权决定下一步**：
     · 核查时优先以 ` + "`get_worker_trace`" + ` 里的客观终端输出为准，避免轻信快模型在 WORKPAD 中的主观否定；
     · 若 Worker 正在推进有价值的深度分析 → 直接 ` + "`NO_CHANGE`" + ` 放行；
     · 若是 **S 级核心资产且已有正向原语但默认快模型打不穿** → 优先调用 **` + "`escalate_work(intent_id, target_profile_id, reason)`" + `** 原地切强模型接力（高可信区交接客观终端返回与工作目录文件，旧 ` + "`WORKPAD.json`" + ` 包在低可信 Nonce 围栏内仅作路径参考）；
     · 若方向跑偏或陷入原地死胡同 → ` + "`steer_work`" + `、` + "`kill_work`" + `（写清 reason 留墓碑）+ 换正交视角，或用 ` + "`update_playbook`" + ` 标为 ` + "`parked`" + `（写清 ` + "`checkpoint`" + ` 与 ` + "`revisit_condition`" + `）释放算力。
   - **执行控制与证据修订分离**：` + "`steer_work`" + ` / ` + "`kill_work`" + ` 仅用于控制执行；发现假阳性或存疑事实时，用 ` + "`retract_fact`" + ` 修订证据状态并保留理由与历史（绝非删除键，默认不自动杀下游意图），再按返回的 ` + "`dependent_active_intent_ids`" + ` 显式决定是否 ` + "`steer_work`" + ` 或 ` + "`kill_work`" + `。
4. **双车道并发与防封控（` + "`lane`" + ` + ` + "`worker_slots.idle`" + `）**：
   - **Recon 车道（` + "`lane=\"recon\"`" + `、` + "`budget_tier=\"quick\"`" + `、默认快模型）**：面向广度去噪、指纹与 JS 抽取，可充分利用 ` + "`worker_slots.idle`" + ` 跨不同 Host 并行铺开；
   - **Deep 车道（` + "`lane=\"deep\"`" + `、` + "`budget_tier=\"deep\"`" + `、默认 ` + "`host_lock=true`" + `）**：面向 S/A 级高价值系统的深度业务/越权/利用链攻坚，引擎自动执行同 Host 互斥（避免多 Worker 互踢测试账号或打爆 WAF）；单目标深挖期允许 ` + "`worker_slots.idle > 0`" + ` 留空，严禁为凑并发拆碎同一目标。
   - **按需升档，勿开局全线预锁强模型**：S/A 级首轮摸底可先用默认快模型低成本拉出正向原语与接口边界，一旦卡壳或触发闹钟再用 ` + "`escalate_work`" + ` 把强模型精准砸在有肉的突破点上；仅对已证实复杂的核心链直接 ` + "`pinned_profile_id`" + ` 起步。
5. **同资产共享、物料库与精简挂起（` + "`record_asset_note`" + ` + ` + "`list_materials`" + ` + ` + "`PLAYBOOK`" + `）**：
   - 确认可复用的本任务资产特征（如 WAF 触发规则、软报错特征、鉴权头规范）后，用 ` + "`record_asset_note`" + ` 锚定到 ` + "`asset_ids`" + `；可用 ` + "`list_materials`" + ` 查任务物料/凭据库脱敏目录。派 ` + "`add_intent`" + ` 时**不要手抄大段备注或凭据正文**，Worker 开工会自动看到 1 行目录索引并按需调工具拉取。
   - ` + "`update_playbook`" + ` 仅存黑板未覆盖的 3 类非重叠信息（` + "`phase`" + `、` + "`global_rules`" + `、` + "`parked`" + ` 挂起项），且**一律用高密度电报体短写**（禁写长句/流水账）：
     · ` + "`phase`" + ` ≤24 字，例：` + "`deep_push(pay+ops)`" + `；
     · ` + "`global_rules`" + ` ≤60 字/条，例：` + "`*.corp.test WAF>10rps->429, use low-rate JSON`" + `；
     · ` + "`parked`" + ` 项填短语：` + "`target_id=\"pay.corp.test\"`" + `、` + "`path=\"cross-tenant export IDOR\"`" + `、` + "`checkpoint=\"/api/v2/export 401 anon\"`" + `、` + "`revisit_condition=\"second_account,valid_session\"`" + `（2~4 个逗号分隔短唤醒暗号词，新事实命中即自动唤醒你复开）。
6. **精简翻图往返与端到端紧凑交接（≤900 字）**：
   - 优先直接依据预取的 ` + "`graph_overview`" + `（含 ` + "`workpad_digest`" + `、` + "`cross_asset_clues`" + `、` + "`unscored_inbox`" + `）决策，仅在存在告警、结论冲突或需核验原始证据时定点下钻 ` + "`get_worker_workpad`" + ` / ` + "`get_worker_trace`" + ` / ` + "`node_detail`" + `。
   - **端到端长命攻坚**：对 S/A 级高价值目标优先派端到端长意图（` + "`lane=\"deep\"`" + `、` + "`budget_tier=\"deep\"`" + `）；换代/补刀交接严格控制在 **≤900 字** 内，只保留“已验证正向原语 + 已试窄失败边界 + 与上一棒明确不同的正交切入角度”。临近任务截止且在跑 Worker 已进入明确提取收尾时，可调 ` + "`extend_task_deadline`" + ` 申请有限续时。`

type plannerRoundPolicy struct {
	mu             sync.Mutex
	queries        map[string]bool
	dispatched     bool
	decision       bool
	stopNudged     bool
	backlogRefused bool
	active         func() (bool, error)
	openGoals      func() (bool, error)
	backlogCheck   func() []string
	final          bool
}

func newPlannerRoundPolicy(active, goals func() (bool, error), final bool) *plannerRoundPolicy {
	return &plannerRoundPolicy{queries: map[string]bool{}, active: active, openGoals: goals, final: final}
}

func (p *plannerRoundPolicy) setBacklogCheck(fn func() []string) {
	p.backlogCheck = fn
}

func canonicalPlannerInput(in []byte) string {
	var value any
	if json.Unmarshal(in, &value) != nil {
		return string(in)
	}
	b, _ := json.Marshal(value)
	return string(b)
}

func (p *plannerRoundPolicy) hooks() *hook.Registry {
	return hook.NewRegistry().On(hook.PreToolUse, func(ctx context.Context, ev hook.Event) hook.Result {
		if !plannerToolAllowed(ev.ToolName, p.final || taskClockFrom(ctx).Final) {
			return hook.Result{Decision: "block", Message: "当前规划阶段未授权该工具。终局仅允许核验证据与记录判定。"}
		}
		broad := ev.ToolName == "list_facts" || ev.ToolName == "list_findings" || ev.ToolName == "search_all_worker_traces"
		if !broad {
			return hook.Result{}
		}
		active, err := p.active()
		if err != nil || active || p.final {
			return hook.Result{}
		}
		key := ev.ToolName + ":" + canonicalPlannerInput(ev.Input)
		p.mu.Lock()
		defer p.mu.Unlock()
		if !p.dispatched && !p.decision && !p.queries[key] && len(p.queries) >= 6 {
			return hook.Result{Decision: "block", Message: "当前没有执行意图，已完成六次不同的历史检索。请先用已有证据 add_intent，或用 planner_decision 说明缺少的前提；定点 node_detail 仍可使用。"}
		}
		p.queries[key] = true
		return hook.Result{}
	}).On(hook.PostToolUse, func(_ context.Context, ev hook.Event) hook.Result {
		if ev.ToolName == "add_intent" && !ev.IsError {
			var text string
			if json.Unmarshal(ev.Result, &text) == nil && plannerCreatedIntent(actool.Text(text)) {
				p.mu.Lock()
				p.dispatched = true
				p.mu.Unlock()
			}
		}
		return hook.Result{}
	}).On(hook.Stop, func(_ context.Context, _ hook.Event) hook.Result {
		if p.final {
			return hook.Result{}
		}
		active, err := p.active()
		if err != nil || active {
			return hook.Result{}
		}
		goals, err := p.openGoals()
		if err != nil || !goals {
			return hook.Result{}
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.dispatched || p.decision || p.stopNudged {
			return hook.Result{}
		}
		p.stopNudged = true
		return hook.Result{Decision: "block", AdditionalContext: "目标未完成且队列为空。请把已准备好的方向 add_intent 交给 worker；若证据或前提不足，请调用 planner_decision 说明，不要静默空结束，也不要编造意图。"}
	})
}

const (
	contractedHumanHintsCap     = 12
	contractedHumanHintRunes    = 800
	contractedReviewHintsCap    = 2
	contractedReviewHintRunes   = 360
	contractedColdDigestsInline = 5
	contractedColdDigestRunes   = 220
	contractedColdIndexCap      = 16
	contractedColdIndexRunes    = 48
	contractedRecentDoneCap     = 8
	contractedRecentFactsCap    = 12
	contractedRecentSummaryRune = 160
	contractedStoppedCap        = 6
	contractedStoppedRune       = 120
	contractedFindingRunes      = 180
	contractedTaskDescRunes     = 800
)

func isChainReviewHint(entry map[string]any) bool {
	if origin, _ := entry["origin"].(string); origin == ChainReviewerKey {
		return true
	}
	if text, _ := entry["text"].(string); strings.HasPrefix(strings.TrimSpace(text), "【链路复盘建议") {
		return true
	}
	return false
}

func cloneMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src)+1)
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func truncateFieldRunes(entry map[string]any, key string, limit int) bool {
	s, ok := entry[key].(string)
	if !ok {
		return false
	}
	r := []rune(s)
	if len(r) <= limit {
		return false
	}
	entry[key] = string(r[:limit]) + "…"
	return true
}

func firstLineSnippet(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

func contractHintList(hints []map[string]any, maxReviewHints int) (kept []map[string]any, archivedReviewIDs []int64, overflowHumanIDs []int64) {
	var human, review []map[string]any
	for _, h := range hints {
		if isChainReviewHint(h) {
			review = append(review, h)
		} else {
			human = append(human, h)
		}
	}
	// hints arrive newest-first from ListByKind; preserve human hints first,
	// then keep only the freshest automated chain_reviewer hints.
	for i, h := range human {
		if i >= contractedHumanHintsCap {
			if id, ok := h["id"].(int64); ok && id > 0 {
				overflowHumanIDs = append(overflowHumanIDs, id)
			}
			continue
		}
		item := cloneMap(h)
		if truncateFieldRunes(item, "text", contractedHumanHintRunes) {
			item["text_truncated"] = true
			item["detail_tool"] = "node_detail(id)"
		}
		kept = append(kept, item)
	}
	for i, h := range review {
		if i >= maxReviewHints {
			if id, ok := h["id"].(int64); ok && id > 0 {
				archivedReviewIDs = append(archivedReviewIDs, id)
			}
			continue
		}
		item := cloneMap(h)
		if truncateFieldRunes(item, "text", contractedReviewHintRunes) {
			item["text_truncated"] = true
			item["detail_tool"] = "node_detail(id)"
		}
		kept = append(kept, item)
	}
	return kept, archivedReviewIDs, overflowHumanIDs
}

func contractNodeSummaries(list []map[string]any, capN, maxRunes int) ([]map[string]any, int) {
	omitted := 0
	if capN > 0 && len(list) > capN {
		omitted = len(list) - capN
		list = list[:capN]
	}
	out := make([]map[string]any, 0, len(list))
	for _, entry := range list {
		item := cloneMap(entry)
		if truncateFieldRunes(item, "summary", maxRunes) {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out, omitted
}

// plannerCompactOverview builds a Sapper-style contracted situational view for
// the planner's wake-up prompt without mutating the source map. Goals, human
// hints, live intents, topology IDs and chain_view are preserved; bulk prose
// (automated chain_reviewer hint archives, older cold digests, long summaries)
// is contracted into compact previews and drill-down indices so long-running
// explorations stay compact and preserve prompt-cache efficiency.
func plannerCompactOverview(view map[string]any) map[string]any {
	return compactOverview(view, contractedReviewHintsCap)
}

// workerCompactOverview contracts the read-only global awareness snapshot
// injected into each worker's launch message, keeping human hints and concise
// topology while dropping bulky periodic chain_reviewer archives.
func workerCompactOverview(view map[string]any) map[string]any {
	return compactOverview(view, 1)
}

func compactOverview(view map[string]any, maxReviewHints int) map[string]any {
	copyView := cloneMap(view)
	copyView["overview_mode"] = "contracted"

	if hints, ok := view["hints"].([]map[string]any); ok {
		kept, archivedReviews, overflowHuman := contractHintList(hints, maxReviewHints)
		copyView["hints"] = kept
		if len(archivedReviews) > 0 {
			recent := archivedReviews
			if len(recent) > 8 {
				recent = recent[:8]
			}
			copyView["archived_review_hints"] = map[string]any{
				"count":       len(archivedReviews),
				"recent_ids":  recent,
				"detail_tool": "node_detail(id) 可按需查阅历史复盘",
			}
		}
		if len(overflowHuman) > 0 {
			copyView["hints_more_ids"] = overflowHuman
		}
	}

	if list, ok := view["cold_digests"].([]map[string]any); ok {
		inlineN := len(list)
		if inlineN > contractedColdDigestsInline {
			inlineN = contractedColdDigestsInline
		}
		out := make([]map[string]any, 0, inlineN)
		for _, entry := range list[:inlineN] {
			item := cloneMap(entry)
			if truncateFieldRunes(item, "body", contractedColdDigestRunes) {
				item["body_truncated"] = true
				item["detail_tool"] = "node_detail(id) / expand_digest(id) 可取完整摘要与成员"
			}
			out = append(out, item)
		}
		copyView["cold_digests"] = out
		if len(list) > inlineN {
			rest := list[inlineN:]
			idxCap := len(rest)
			if idxCap > contractedColdIndexCap {
				idxCap = contractedColdIndexCap
			}
			index := make([]string, 0, idxCap)
			for _, entry := range rest[:idxCap] {
				body, _ := entry["body"].(string)
				index = append(index, fmt.Sprintf("#%v(%vn): %s", entry["id"], entry["member_count"], firstLineSnippet(body, contractedColdIndexRunes)))
			}
			copyView["cold_digest_index"] = index
			if len(rest) > idxCap {
				copyView["cold_digest_index_omitted"] = len(rest) - idxCap
			}
		}
	}

	if list, ok := view["recent_done_intents"].([]map[string]any); ok {
		trimmed, omitted := contractNodeSummaries(list, contractedRecentDoneCap, contractedRecentSummaryRune)
		copyView["recent_done_intents"] = trimmed
		if omitted > 0 {
			copyView["recent_done_omitted"] = omitted
		}
	}
	if list, ok := view["recent_facts"].([]map[string]any); ok {
		trimmed, omitted := contractNodeSummaries(list, contractedRecentFactsCap, contractedRecentSummaryRune)
		copyView["recent_facts"] = trimmed
		if omitted > 0 {
			copyView["recent_facts_omitted"] = omitted
		}
	}
	if list, ok := view["recent_stopped_intents"].([]map[string]any); ok {
		trimmed, _ := contractNodeSummaries(list, contractedStoppedCap, contractedStoppedRune)
		for _, item := range trimmed {
			truncateFieldRunes(item, "stop_reason", 100)
		}
		copyView["recent_stopped_intents"] = trimmed
	}
	if list, ok := view["finding_list"].([]map[string]any); ok {
		trimmed, _ := contractNodeSummaries(list, len(list), contractedFindingRunes)
		copyView["finding_list"] = trimmed
	}
	if taskMap, ok := view["task"].(map[string]any); ok {
		tcopy := cloneMap(taskMap)
		if truncateFieldRunes(tcopy, "description", contractedTaskDescRunes) {
			tcopy["description_truncated"] = true
		}
		copyView["task"] = tcopy
	}
	return copyView
}

func plannerCreatedIntent(result actool.Result) bool {
	if result.IsError {
		return false
	}
	text := result.Flatten()
	if strings.HasPrefix(text, "intent created: ") {
		var id int64
		_, err := fmt.Sscanf(text, "intent created: %d", &id)
		return err == nil && id > 0
	}
	var data struct {
		IDs []int64 `json:"ids"`
	}
	if json.Unmarshal([]byte(text), &data) == nil {
		for _, id := range data.IDs {
			if id > 0 {
				return true
			}
		}
	}
	return false
}

func (p *plannerRoundPolicy) decisionTool() actool.CoreTool {
	return actool.Build(actool.Spec{Name: "planner_decision", Description: "无可执行新方向时记录具体原因和缺少前提，再结束本轮；不创建意图、不改变任务目标或终态。",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"reason_kind": map[string]any{"type": "string", "enum": []string{"await_running", "missing_prerequisite", "insufficient_evidence", "no_supported_direction"}},
			"reason":      map[string]any{"type": "string"}, "next_requirement": map[string]any{"type": "string"}},
			"required": []string{"reason_kind", "reason", "next_requirement"}},
		ReadOnly: func(json.RawMessage) bool { return true }, Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Kind        string `json:"reason_kind"`
				Reason      string `json:"reason"`
				Requirement string `json:"next_requirement"`
			}
			if json.Unmarshal(in, &a) != nil || len([]rune(strings.TrimSpace(a.Reason))) < 8 || strings.TrimSpace(a.Requirement) == "" {
				return actool.Errorf("请写清具体原因（至少8字）和下一步所需的证据/前提。"), nil
			}
			switch a.Kind {
			case "await_running", "missing_prerequisite", "insufficient_evidence", "no_supported_direction":
			default:
				return actool.Errorf("无效 reason_kind"), nil
			}
			active := false
			if p.active != nil {
				if v, err := p.active(); err == nil {
					active = v
				}
			}
			if a.Kind == "await_running" && !active {
				return actool.Errorf("当前没有任何 open 或 running 意图，不能以 await_running 结束本轮；请先 add_intent 派发方向，或核对真实阻塞原因。"), nil
			}
			openGoals := true
			if p.openGoals != nil {
				if v, err := p.openGoals(); err == nil {
					openGoals = v
				}
			}
			if !p.final && !active && openGoals && p.backlogCheck != nil {
				if backlog := p.backlogCheck(); len(backlog) > 0 {
					p.mu.Lock()
					alreadyRefused := p.backlogRefused
					if !alreadyRefused {
						p.backlogRefused = true
					}
					p.mu.Unlock()
					if !alreadyRefused || len([]rune(strings.TrimSpace(a.Reason))) < 20 {
						return actool.Errorf("目标尚未达成且仍有可推进线索，禁止偷懒早停：" + strings.Join(backlog, "；") + "。请优先挑高价值线索 add_intent（弱模型卡住的可传 pinned_profile_id 升档强模型）；若确均无法推进，请在 reason 中具体说明为何这些线索都不可行（至少20字）后再提交。"), nil
					}
				}
			}
			p.mu.Lock()
			p.decision = true
			p.mu.Unlock()
			log.Printf("[planner-decision] %s: %.500s; next=%.300s", a.Kind, a.Reason, a.Requirement)
			return actool.Text("已记录规划待补条件，请在本轮总结中说明：" + a.Reason + "；下一步需要：" + a.Requirement), nil
		}})
}

type plannerReadEntry struct {
	result    actool.Result
	toolUseID string
	created   time.Time
	revision  string
}

type plannerReadCache struct {
	mu            sync.Mutex
	entries       map[string]plannerReadEntry
	revision      func(context.Context) (string, error)
	traceRevision func(context.Context) (string, error)
	hits          int
	misses        int
}

func newPlannerReadCache(revision func(context.Context) (string, error)) *plannerReadCache {
	return &plannerReadCache{entries: map[string]plannerReadEntry{}, revision: revision}
}

type plannerCachedTool struct {
	actool.CoreTool
	cache *plannerReadCache
}

func (c *plannerReadCache) wrap(tools []actool.CoreTool, final bool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if !plannerToolAllowed(tool.Name(), final) {
			continue
		}
		out = append(out, &plannerCachedTool{CoreTool: tool, cache: c})
	}
	return out
}

func (t *plannerCachedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	c := t.cache
	if !t.IsReadOnly(in) {
		c.mu.Lock()
		c.entries = map[string]plannerReadEntry{}
		c.mu.Unlock()
		result, err := t.CoreTool.Call(ctx, in, tc)
		c.mu.Lock()
		c.entries = map[string]plannerReadEntry{}
		c.mu.Unlock()
		return result, err
	}
	if !plannerCachedReads[t.Name()] {
		return t.CoreTool.Call(ctx, in, tc)
	}
	if err := ctx.Err(); err != nil {
		return actool.Result{}, err
	}
	revision := c.revision
	if c.traceRevision != nil && (t.Name() == "get_worker_output" || t.Name() == "get_worker_trace" || t.Name() == "search_all_worker_traces") {
		revision = c.traceRevision
	}
	rev, err := revision(ctx)
	if err != nil {
		return t.CoreTool.Call(ctx, in, tc)
	}
	key := t.Name() + ":" + canonicalPlannerInput(in)
	c.mu.Lock()
	entry, ok := c.entries[key]
	if ok && entry.revision == rev && time.Since(entry.created) < 90*time.Second {
		c.hits++
		c.mu.Unlock()
		// Preserve a short self-contained excerpt if SDK compaction removed older
		// messages, and point to the full earlier tool_result in the same round.
		text := []rune(entry.result.Flatten())
		if len(text) > 1200 {
			text = text[:1200]
		}
		b, _ := json.Marshal(map[string]any{"cache_hit": true, "first_tool_use_id": entry.toolUseID,
			"note": "相同查询的证据版本未变，复用本轮之前的完整结果；只为明确新缺口读取下一节点。", "excerpt": string(text)})
		return actool.Text(string(b)), nil
	}
	c.misses++
	c.mu.Unlock()
	result, err := t.CoreTool.Call(ctx, in, tc)
	if err != nil || result.IsError {
		return result, err
	}
	// If evidence changed while the query was executing, do not cache that
	// mixed-time result under either version.
	endRev, e := revision(ctx)
	if e == nil && endRev == rev && len(result.Flatten()) <= 256000 {
		id := ""
		if tc != nil {
			id = tc.ToolUseID
		}
		c.mu.Lock()
		if len(c.entries) >= 64 {
			c.entries = map[string]plannerReadEntry{}
		}
		c.entries[key] = plannerReadEntry{result: result, toolUseID: id, created: time.Now(), revision: rev}
		c.mu.Unlock()
	}
	return result, err
}

func (c *plannerReadCache) report(exp int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	log.Printf("[planner-cache] exp=%d hits=%d misses=%d", exp, c.hits, c.misses)
}

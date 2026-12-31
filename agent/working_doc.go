package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"zhixu/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	// UpdateWorkingDocToolName is Planner's single incremental write tool for the
	// task Working Document (ADR-008 / CHG-044).
	UpdateWorkingDocToolName = "update_working_doc"

	// DefaultWorkingDocContextRunes caps the per-round Context rendering budget
	// (distinct from unbounded PostgreSQL Storage and the active Working Set).
	// Measured explicitly in runes rather than conflating bytes with tokens.
	DefaultWorkingDocContextRunes = 2600
)

// WorkingDocStore abstracts the PG persistence operations required by Planner
// and Engine for the isolated Working Document module.
type WorkingDocStore interface {
	LoadWorkingDocument(ctx context.Context, taskID int64) (*db.WorkingDocument, error)
	PatchWorkingDocument(ctx context.Context, taskID, expID int64, req db.WorkingDocPatchRequest) (*db.WorkingDocPatchResult, error)
	ListWorkingDocParkedDecisions(ctx context.Context, taskID int64) ([]db.WorkingDocEntry, error)
	ListWorkingDocNeedsReview(ctx context.Context, taskID int64) ([]db.WorkingDocEntry, error)
}

// WorkingDocEnabled controls the single-variable Phase-1 rollout gate
// (ARTEX_WORKING_DOC=1 enables structured Working Document replacing
// PLANNER_MEMO.md; unset/0 keeps legacy PLANNER_MEMO.md untouched for A/C arms).
func WorkingDocEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_WORKING_DOC")))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

// PlannerColdHandoffEvery returns the optional 2x2 experiment cadence
// (ARTEX_PLANNER_COLD_HANDOFF_EVERY=N). When N > 0, every N-th planning round
// strips transient prose history from graph_overview so Arms C and D directly
// measure stateless recovery cost from Memo vs Working Document.
func PlannerColdHandoffEvery() int {
	v := strings.TrimSpace(os.Getenv("ARTEX_PLANNER_COLD_HANDOFF_EVERY"))
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// WorkingDocRenderOptions controls how Storage / Working Set projects into
// Planner's bounded per-round Context without ever deleting stored knowledge.
type WorkingDocRenderOptions struct {
	MaxContextRunes int
	SharedIndex     string
}

const (
	legacyPlannerMemoPromptRule = "有变化时末尾用 `<planner_memo>...</planner_memo>` 覆写 ≤900 字（**上轮要点 / 本轮动作 / `PARKED: target | 断点 | 唤醒词`**）；无变化不输出。"
	workingDocPlannerPromptRule = "有实质认知/假说/决策/缺口变化或 `⚠ NEEDS_REVIEW` 时，调用一次 `update_working_doc` 增量更新；暂停方向写 `section=\"decision\"` + `status=\"parked\"` 并将触发关键词填入 `reopen_when` 字段（勿混写进 `summary`）；无变化不调用。"
)

// AdaptPlannerSystemForWorkingDoc removes the legacy <planner_memo> instruction
// from Planner's system prompt when ARTEX_WORKING_DOC=1 is enabled, preventing
// conflicting memory rules and legacy PARKED text bleed into summary fields.
// When ARTEX_WORKING_DOC=0, callers do not invoke this function so baseline
// Arms A & C remain byte-for-byte unchanged.
func AdaptPlannerSystemForWorkingDoc(sysBody string) string {
	if strings.Contains(sysBody, legacyPlannerMemoPromptRule) {
		return strings.ReplaceAll(sysBody, legacyPlannerMemoPromptRule, workingDocPlannerPromptRule)
	}
	return sysBody + "\n\n## 工作文档规约\n- " + workingDocPlannerPromptRule
}

// RenderWorkingDocumentContext projects a persisted WorkingDocument into a
// priority-tiered Markdown block for Planner's per-round wake-up user message:
//   - Tier 1 (guaranteed full): validity != 'valid' (needs_review / stale)
//   - Tier 2 (active working set): understanding(active), open_question(open),
//     hypothesis(open|supported|weakened), decision(active|parked)
//   - Tier 3 (overflow & recently closed): compact 1-line index preserving all
//     keys and refs so Storage is never forced to delete valid knowledge.
func RenderWorkingDocumentContext(doc *db.WorkingDocument, opts WorkingDocRenderOptions) string {
	maxRunes := opts.MaxContextRunes
	if maxRunes <= 0 {
		maxRunes = DefaultWorkingDocContextRunes
	}

	var b strings.Builder
	rev := int64(0)
	gseq := int64(0)
	archivedCount := 0
	var entries []db.WorkingDocEntry
	if doc != nil {
		rev = doc.Revision
		gseq = doc.GraphSeq
		archivedCount = doc.ArchivedCount
		entries = doc.Entries
	}

	b.WriteString(fmt.Sprintf("\n[WORKING_DOCUMENT rev=%d graph_seq=%d]（持久化工作文档：仅记录当前认知、活跃假说、关键决策与知识缺口；客观事实以 Exploration Graph 为权威源。）\n", rev, gseq))

	if len(entries) == 0 {
		b.WriteString("（当前尚无结构化工作文档条目。仅当形成明确系统认知、关键假说、挂起决策或重要缺口时，调用 update_working_doc 增量落盘；常规无变化轮次无需调用。）\n")
		if strings.TrimSpace(opts.SharedIndex) != "" {
			b.WriteString("SHARED: " + strings.TrimSpace(opts.SharedIndex) + "\n")
		}
		b.WriteString(workingDocFooterGuidance())
		return b.String()
	}

	// Partition entries into Tier 1 (validity != valid), Tier 2 (active working set),
	// and Tier 3 (closed non-archived entries: refuted / resolved / revoked).
	var tier1, tier2, tier3 []db.WorkingDocEntry
	for _, e := range entries {
		switch {
		case e.Validity != db.WDocValidityValid:
			tier1 = append(tier1, e)
		case isWorkingSetActiveEntry(e):
			tier2 = append(tier2, e)
		default:
			tier3 = append(tier3, e)
		}
	}

	// Sort Tier 1 & Tier 2 deterministically by section priority then recency.
	sortWDocEntries(tier1)
	sortWDocEntries(tier2)
	sortWDocEntries(tier3)

	// Decide which entries render full vs compact 1-line index under MaxContextRunes.
	// Tier 1 (needs_review / stale) is ALWAYS rendered in full.
	usedRunes := len([]rune(b.String()))
	fullBySec := map[string][]string{}
	var overflowIndex []string

	appendFull := func(e db.WorkingDocEntry, mustInclude bool) {
		line := formatWDocEntryFull(e)
		lineRunes := len([]rune(line))
		if mustInclude || usedRunes+lineRunes <= maxRunes {
			fullBySec[e.Section] = append(fullBySec[e.Section], line)
			usedRunes += lineRunes
			return
		}
		overflowIndex = append(overflowIndex, formatWDocEntryIndex(e))
	}

	for _, e := range tier1 {
		appendFull(e, true)
	}
	for _, e := range tier2 {
		appendFull(e, false)
	}
	for _, e := range tier3 {
		overflowIndex = append(overflowIndex, formatWDocEntryIndex(e))
	}

	if len(tier1) > 0 {
		b.WriteString(fmt.Sprintf("⚠ 本轮有 %d 条认知依据已发生变更（validity=needs_review/stale），请结合最新图事实重审后用 update_working_doc 更新或 ack_valid 确认。\n", len(tier1)))
	}

	secMeta := []struct {
		key   string
		title string
	}{
		{db.WDocSecUnderstanding, "## 1. 当前理解（Understanding · 只写当前模型与判断，禁过程流水账）"},
		{db.WDocSecHypothesis, "## 2. 活跃假说（Hypotheses）"},
		{db.WDocSecDecision, "## 3. 关键决策与挂起（Decisions & Parked）"},
		{db.WDocSecOpenQuestion, "## 4. 知识缺口与条件分支（Open Questions）"},
	}
	for _, sm := range secMeta {
		lines := fullBySec[sm.key]
		if len(lines) == 0 {
			continue
		}
		b.WriteString("\n" + sm.title + "\n")
		for _, ln := range lines {
			b.WriteString(ln)
			b.WriteByte('\n')
		}
	}

	if len(overflowIndex) > 0 {
		b.WriteString("\n## 折叠索引（在库保留，未删除，按需按 key 更新或按 Refs 查 node_detail）\n")
		limit := len(overflowIndex)
		if limit > 16 {
			limit = 16
		}
		for _, ln := range overflowIndex[:limit] {
			b.WriteString(ln)
			b.WriteByte('\n')
		}
		if len(overflowIndex) > limit {
			b.WriteString(fmt.Sprintf("- …另有 %d 条在库条目未展开（完整存储均保留在 PostgreSQL）。\n", len(overflowIndex)-limit))
		}
	}

	if strings.TrimSpace(opts.SharedIndex) != "" {
		b.WriteString("\nSHARED: " + strings.TrimSpace(opts.SharedIndex) + "\n")
	}
	b.WriteString(fmt.Sprintf("\n[Storage 统计: Working Set %d 条 / 已归档 %d 条；上下文仅按优先级呈现当前视图，不要求因篇幅删除有效知识。]\n",
		len(entries), archivedCount))
	b.WriteString(workingDocFooterGuidance())
	return b.String()
}

func workingDocFooterGuidance() string {
	return "（维护纪律：仅当对系统理解改变、假说升降级/证伪、新增或重开 parked 决策、新增关键缺口或处理 ⚠ NEEDS_REVIEW 时，调用一次 update_working_doc 传 base_revision 增量更新；普通 Fact 或健康 NO_CHANGE 轮次不要调用。understanding 严禁写成“先做了A、又做了B”的过程流水账；暂停方向设 section=\"decision\" + status=\"parked\" 时，唤醒关键词必须写入 reopen_when 字段，勿混写进 summary。）"
}

func isWorkingSetActiveEntry(e db.WorkingDocEntry) bool {
	switch e.Section {
	case db.WDocSecUnderstanding:
		return e.Status == db.WDocStatusActive
	case db.WDocSecHypothesis:
		return e.Status == db.WDocStatusOpen || e.Status == db.WDocStatusSupported || e.Status == db.WDocStatusWeakened
	case db.WDocSecDecision:
		return e.Status == db.WDocStatusActive || e.Status == db.WDocStatusParked
	case db.WDocSecOpenQuestion:
		return e.Status == db.WDocStatusOpen
	default:
		return false
	}
}

func sectionRenderOrder(sec string) int {
	switch sec {
	case db.WDocSecUnderstanding:
		return 1
	case db.WDocSecOpenQuestion:
		return 2
	case db.WDocSecHypothesis:
		return 3
	case db.WDocSecDecision:
		return 4
	default:
		return 9
	}
}

func sortWDocEntries(list []db.WorkingDocEntry) {
	sort.SliceStable(list, func(i, j int) bool {
		oi, oj := sectionRenderOrder(list[i].Section), sectionRenderOrder(list[j].Section)
		if oi != oj {
			return oi < oj
		}
		if !list[i].UpdatedAt.Equal(list[j].UpdatedAt) {
			return list[i].UpdatedAt.After(list[j].UpdatedAt)
		}
		return list[i].Key < list[j].Key
	})
}

func formatWDocEntryFull(e db.WorkingDocEntry) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("- %s [%s", e.Key, e.Status))
	if e.Validity != db.WDocValidityValid {
		sb.WriteString(fmt.Sprintf(" | ⚠ %s", strings.ToUpper(e.Validity)))
		if strings.TrimSpace(e.StaleReason) != "" {
			sb.WriteString(": " + e.StaleReason)
		}
	}
	sb.WriteString("] ")
	sb.WriteString(e.Summary)

	var details []string
	if strings.TrimSpace(e.Body.Reason) != "" {
		details = append(details, "原因: "+e.Body.Reason)
	}
	if len(e.RefNodeIDs) > 0 {
		details = append(details, "Refs: "+formatNodeRefIDs(e.RefNodeIDs))
	}
	if len(e.Body.OpposeRefs) > 0 {
		details = append(details, "反证: "+formatNodeRefIDs(e.Body.OpposeRefs))
	}
	if strings.TrimSpace(e.Body.Missing) != "" {
		details = append(details, "缺失: "+e.Body.Missing)
	}
	if strings.TrimSpace(e.Body.ReopenWhen) != "" {
		details = append(details, "唤醒条件: "+e.Body.ReopenWhen)
	}
	if strings.TrimSpace(e.Body.IfFound) != "" {
		details = append(details, "条件分支: "+e.Body.IfFound)
	}
	if strings.TrimSpace(e.Body.Note) != "" {
		details = append(details, "备注: "+e.Body.Note)
	}
	if len(details) > 0 {
		sb.WriteString("（" + strings.Join(details, " | ") + "）")
	}
	return sb.String()
}

func formatWDocEntryIndex(e db.WorkingDocEntry) string {
	refs := ""
	if len(e.RefNodeIDs) > 0 {
		refs = " (Refs: " + formatNodeRefIDs(e.RefNodeIDs) + ")"
	}
	return fmt.Sprintf("- [索引] %s [%s/%s] %s%s", e.Key, e.Section, e.Status, truncateRunes(e.Summary, 68), refs)
}

func formatNodeRefIDs(ids []int64) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, fmt.Sprintf("#%d", id))
	}
	return strings.Join(parts, ",")
}

// MatchWorkingDocParkedConditions checks newly persisted fact/finding text
// against structured Decision(status='parked') entries' reopen_when clauses.
func MatchWorkingDocParkedConditions(entries []db.WorkingDocEntry, factText string) []MemoParkedEntry {
	low := strings.ToLower(strings.TrimSpace(factText))
	if low == "" || len(entries) == 0 {
		return nil
	}
	var hits []MemoParkedEntry
	for _, e := range entries {
		if e.Section != db.WDocSecDecision || e.Status != db.WDocStatusParked {
			continue
		}
		cond := strings.ToLower(strings.TrimSpace(e.Body.ReopenWhen))
		if cond != "" && matchRevisitConditionText(cond, low) {
			hits = append(hits, MemoParkedEntry{
				TargetID:         e.Key,
				Path:             truncateRunes(e.Summary, 80),
				RevisitCondition: e.Body.ReopenWhen,
			})
		}
	}
	return hits
}

// coldHandoffOverview constructs a stateless mid-task takeover view for 2x2
// experiment Arms C & D: it strips transient prose history from graph_overview
// while preserving live operational state so the fresh Planner must recover
// strategic context from its memory artifact (PLANNER_MEMO vs Working Document)
// plus explicit graph queries.
func coldHandoffOverview(view map[string]any) map[string]any {
	out := make(map[string]any, 16)
	keep := []string{
		"task", "goals", "worker_slots", "running_intents", "open_intents",
		"findings_by_severity", "finding_case_summary", "llm_profiles",
		"graph_seq", "last_decided_seq", "frontier_open",
		"done_intents_total", "findings_total", "facts", "hints",
	}
	for _, k := range keep {
		if v, ok := view[k]; ok {
			out[k] = v
		}
	}
	out["overview_mode"] = "cold_handoff"
	out["cold_handoff_note"] = "本轮为冷交接上下文模式：历史探索流水已折叠，请优先依赖当前记忆文档恢复战略认知，必要时再按 ID 调用 node_detail / list_facts 核查原始证据。"
	return out
}

// DropWorkingDocTool removes update_working_doc when Working Document mode is
// disabled so Arms A & C see the exact baseline tool schema without change.
func DropWorkingDocTool(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if tool.Name() == UpdateWorkingDocToolName {
			continue
		}
		out = append(out, tool)
	}
	return out
}

func (t *ToolSet) updateWorkingDocTool() actool.CoreTool {
	return t.writeExpTool(UpdateWorkingDocToolName,
		"【增量更新任务工作文档（Working Document）】用于维护跨轮次的全局认知状态与战略决策（与探索图互补，非过程日志）。仅在系统理解变化、假说升降级/证伪、新增或调整 parked 决策、新增关键缺口或处理 ⚠ NEEDS_REVIEW 时调用；常规无变化轮次勿调用。业务状态 status 与数据有效性 validity 正交分离；understanding 只写当前整体模型与状态判断，严禁写成“先做了A、随后做了B”的流水账。",
		obj(map[string]any{
			"base_revision": map[string]any{
				"type":        "integer",
				"description": "可选：乐观锁基线版本号（见 [WORKING_DOCUMENT rev=N]），版本冲突时会返回最新版本号供重试",
			},
			"ops": map[string]any{
				"type":        "array",
				"description": "原子补丁操作列表（1~20 条）",
				"items": obj(map[string]any{
					"op": map[string]any{
						"type":        "string",
						"enum":        []string{"upsert", "set_status", "ack_valid", "archive"},
						"description": "upsert=新增或更新条目并重置 validity=valid；set_status=仅改业务状态；ack_valid=复核后确认原结论仍成立并清 needs_review（保留原 status）；archive=软归档（仍留在持久化存储）",
					},
					"section": map[string]any{
						"type":        "string",
						"enum":        []string{db.WDocSecUnderstanding, db.WDocSecHypothesis, db.WDocSecDecision, db.WDocSecOpenQuestion},
						"description": "新增 upsert 时必填：understanding（当前世界模型与判断）/ hypothesis（活跃假说）/ decision（战略决策与挂起）/ open_question（关键缺口与条件分支）",
					},
					"key":          str("条目短代号（如 U1/H1/D1/Q1）；新增 upsert 省略时自动分配，更新/set_status/ack_valid/archive 必填"),
					"status":       str("业务状态（与 validity 正交，禁填 needs_review）：understanding(active|archived)、hypothesis(open|supported|weakened|refuted|archived)、decision(active|parked|revoked|archived)、open_question(open|resolved|archived)"),
					"summary":      str("核心陈述/假说/决策动作/待解问题（≤320 字）；understanding 禁写时间线流水账"),
					"reason":       str("可选：决策原因或判断依据说明"),
					"ref_node_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "支撑/依据的图节点 ID 列表（必须存在于本任务探索图）"},
					"oppose_refs":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "hypothesis 专用：反向证据节点 ID 列表"},
					"missing":      str("hypothesis 专用：仍缺失的关键证据"),
					"reopen_when":  str("decision(parked) 必填：自动唤醒重开条件关键词（逗号分隔，如 \"appSecret,admin_token\"）；切勿把“唤醒词: ...”写进 summary，否则自动唤醒无法触发"),
					"if_found":     str("open_question 专用：条件决策分支（若查明 X 则做 Y，否则做 Z）"),
					"note":         str("可选：简短复核/解决说明"),
				}, "op"),
			},
		}, "ops"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.workingDocStore == nil || t.taskID <= 0 {
				return actool.Errorf("update_working_doc 未启用或缺少任务上下文"), nil
			}
			var req db.WorkingDocPatchRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("参数解析失败: %v", err)), nil
			}
			res, err := t.workingDocStore.PatchWorkingDocument(ctx, t.taskID, explorationID(t.ts), req)
			if err != nil {
				var conflict *db.ErrWorkingDocRevisionConflict
				if errors.As(err, &conflict) {
					return actool.Errorf(fmt.Sprintf("版本冲突：期望 base_revision=%d，但当前最新为 %d。请用最新版本号重试或合并变更。", conflict.Expected, conflict.Actual)), nil
				}
				return actool.Errorf(fmt.Sprintf("更新工作文档失败: %v", err)), nil
			}
			return jsonResult(res)
		})
}

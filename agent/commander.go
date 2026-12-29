package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"zhixu/db"
	actool "github.com/Autumn-27/norma/tool"
)

// PlannerLLMProfile is the secret-free model profile metadata exposed to the
// unified Task Commander (Planner) for active model tiering.
type PlannerLLMProfile struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	Model           string `json:"model"`
	Format          string `json:"format"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
	ThinkingType    string `json:"thinking_type,omitempty"`
	IsDefault       bool   `json:"is_default,omitempty"`
	CircuitOpen     bool   `json:"circuit_open,omitempty"`
	CooldownUntil   string `json:"cooldown_until,omitempty"`
}

const (
	TriageAssetsToolName = "triage_assets"

	AssetTierS      = "S"
	AssetTierA      = "A"
	AssetTierB      = "B"
	AssetTierC      = "C"
	AssetTierIgnore = "ignore"
)

// NormalizeAssetValueTier validates Planner's semantic SRC value tier.
func NormalizeAssetValueTier(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	switch strings.ToUpper(s) {
	case AssetTierS:
		return AssetTierS, nil
	case AssetTierA:
		return AssetTierA, nil
	case AssetTierB:
		return AssetTierB, nil
	case AssetTierC:
		return AssetTierC, nil
	case "IGNORE":
		return AssetTierIgnore, nil
	default:
		return "", fmt.Errorf("asset_value_tier 必须是 S / A / B / C / ignore 之一，收到 %q", raw)
	}
}

func assetTierRank(tier string) int {
	switch tier {
	case AssetTierS:
		return 5
	case AssetTierA:
		return 4
	case AssetTierB:
		return 3
	case AssetTierC:
		return 2
	case AssetTierIgnore:
		return 0
	default:
		return 1
	}
}

func isAssetTriagePayload(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var p struct {
		AssetTriage bool `json:"asset_triage"`
	}
	return json.Unmarshal(raw, &p) == nil && p.AssetTriage
}

// IntentTelemetryInfo carries live zero-cost runtime health metrics for a
// running worker intent into the Planner's graph overview.
type IntentTelemetryInfo struct {
	IntentID                 int64    `json:"intent_id"`
	Worker                   string   `json:"worker"`
	Lane                     string   `json:"lane,omitempty"`
	TargetHost               string   `json:"target_host,omitempty"`
	PinnedProfileID          int64    `json:"pinned_profile_id,omitempty"`
	RunningSeconds           int64    `json:"running_seconds"`
	IdleSeconds              int64    `json:"idle_seconds"`
	SinceLastProgressSeconds int64    `json:"since_last_progress_seconds"`
	ToolCalls                int      `json:"tool_calls"`
	ToolBudget               int      `json:"tool_budget,omitempty"`
	ToolCallsSinceProgress   int      `json:"tool_calls_since_progress"`
	ToolErrors               int      `json:"tool_errors"`
	ConsecutiveErrors        int      `json:"consecutive_errors"`
	RepeatedToolCalls        int      `json:"repeated_tool_calls"`
	LastTool                 string   `json:"last_tool,omitempty"`
	LastProgressNote         string   `json:"last_progress_note,omitempty"`
	RecentSteps              []string `json:"recent_steps,omitempty"`
	FactsWritten             int      `json:"facts_written"`
	FindingsWritten          int      `json:"findings_written"`
	CheckInMinutes           int      `json:"check_in_minutes,omitempty"`
	CheckInCount             int      `json:"check_in_count,omitempty"`
	Alerts                   []string `json:"alerts,omitempty"`
	EscalationStage          string   `json:"escalation_stage,omitempty"`
}

// ToolAuthority classifies planner/commander capabilities so execution control
// and evidence state revision are never conflated into a single delete-like
// operation.
const (
	AuthorityExecutionControl = "execution_control" // steer_work / kill_work / add_intent
	AuthorityEvidenceRevision = "evidence_revision" // retract_fact (append-only state & reason audit, never deletes)
	AuthorityGoalVerification = "goal_verification" // prove_goal / goal_met
)

func (t *ToolSet) retractFactTool() actool.CoreTool {
	return t.writeExpTool("retract_fact",
		"【证据修订权（非删除键，不隐式终止执行）】将核查确认为误判或存疑的 fact 修订为 retracted 或 disputed，保留原始事实内容与完整追加式修订历史（reason/前态/操作者/时间/证据记录），绝不物理删除节点。默认不停止下游执行（返回受影响的 dependent_active_intent_ids，如需纠偏或终止请显式调用 steer_work / kill_work，或显式传 cascade_stop_intents=true）。",
		obj(map[string]any{
			"fact_id":              idp("要修订状态的 fact 节点 id"),
			"state":                map[string]any{"type": "string", "enum": []string{db.StateFactRetracted, db.StateFactDisputed}, "description": "默认 retracted；存疑待补证填 disputed"},
			"reason":               str("必填：修订该证据状态的明确技术依据（追加记入不可覆盖的修订历史）"),
			"evidence_activity_id": idp("可选：支撑本判定的真实执行记录 id"),
			"cascade_stop_intents": map[string]any{"type": "boolean", "description": "默认 false（证据修订与执行控制分离）；仅在显式传入 true 时才联动终止下游依赖意图"},
		}, "fact_id", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FactID             json.RawMessage `json:"fact_id"`
				State              string          `json:"state"`
				Reason             string          `json:"reason"`
				EvidenceActivityID json.RawMessage `json:"evidence_activity_id"`
				CascadeStopIntents *bool           `json:"cascade_stop_intents"`
			}
			_ = json.Unmarshal(in, &a)
			fid := pid(a.FactID)
			if fid <= 0 {
				return actool.Errorf("fact_id 必填"), nil
			}
			state := strings.TrimSpace(a.State)
			if state == "" {
				state = db.StateFactRetracted
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				return actool.Errorf("reason 不能为空"), nil
			}
			evID := pid(a.EvidenceActivityID)
			if evID > 0 {
				act, err := t.ts.VerifyActivityBelongsToExploration(evID)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("校验 evidence_activity_id 失败: %v", err)), nil
				}
				if act == nil {
					return actool.Errorf(fmt.Sprintf("evidence_activity_id #%d 不存在于本任务", evID)), nil
				}
			}
			updated, err := t.ts.RetractFact(fid, state, reason, "planner", evID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			// Always surface dependent active intents so the coordinator can make
			// an explicit execution-control decision (steer_work / kill_work).
			deps, depErr := t.ts.DependentActiveIntents(fid)
			var depIDs []int64
			if depErr == nil {
				for _, dep := range deps {
					depIDs = append(depIDs, dep.ID)
				}
			}
			sort.Slice(depIDs, func(i, j int) bool { return depIDs[i] < depIDs[j] })

			// Execution control is separated from evidence revision by default:
			// cascade stop runs ONLY when explicitly requested.
			cascade := a.CascadeStopIntents != nil && *a.CascadeStopIntents
			var stoppedIDs []int64
			if cascade && depErr == nil {
				for _, dep := range deps {
					stopped := false
					switch dep.State {
					case "running":
						if t.killWork != nil && t.killWork(dep.ID) == nil {
							stopped = true
						}
						if ok, _ := t.ts.CompareAndSetIntentState(dep.ID, "running", "stopped"); ok {
							stopped = true
						}
					case "open", "paused":
						if ok, _ := t.ts.CompareAndSetIntentState(dep.ID, dep.State, "stopped"); ok {
							stopped = true
						}
					}
					if stopped {
						_ = t.ts.SetIntentStopReason(dep.ID, fmt.Sprintf("上游事实 #%d 已%s：%s", fid, state, reason))
						stoppedIDs = append(stoppedIDs, dep.ID)
					}
				}
			}
			sort.Slice(stoppedIDs, func(i, j int) bool { return stoppedIDs[i] < stoppedIDs[j] })

			var meta struct {
				Retraction        map[string]any `json:"retraction"`
				RetractionHistory []any          `json:"retraction_history"`
			}
			_ = json.Unmarshal(updated.Payload, &meta)
			return jsonResult(map[string]any{
				"authority":                   AuthorityEvidenceRevision,
				"fact_id":                     fid,
				"state":                       updated.State,
				"reason":                      reason,
				"history_length":              len(meta.RetractionHistory),
				"retraction":                  meta.Retraction,
				"dependent_active_intent_ids": depIDs,
				"stopped_intent_ids":          stoppedIDs,
			})
		})
}

func (t *ToolSet) recordAssetNoteTool() actool.CoreTool {
	return t.writeExpTool("record_asset_note",
		"在本任务探索图中登记一条同资产查证备注（如已确认的 WAF 规则、HTTP 200 软报错特征、有效鉴权头/测试会话规范）。仅限本任务内按 asset_id 隔离存储（不按同名对象跨任务串用），供 Worker 按需调用 list_asset_notes 查阅；备注仅为查证提示，不能替代当前实测证据或证明目标。",
		obj(map[string]any{
			"asset_ids":            map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "integer"}, "description": "必填：适用的资产 id 列表"},
			"summary":              str("一句话资产特征或避坑要点"),
			"detail":               str("可选：补充细节、触发特征或复现条件"),
			"evidence_activity_id": idp("可选：支撑该备注的真实执行记录 id"),
		}, "asset_ids", "summary"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				AssetIDs           []json.RawMessage `json:"asset_ids"`
				Summary            string            `json:"summary"`
				Detail             string            `json:"detail"`
				EvidenceActivityID json.RawMessage   `json:"evidence_activity_id"`
			}
			_ = json.Unmarshal(in, &a)
			aids := dedupInt64(pidList(a.AssetIDs))
			if len(aids) == 0 {
				return actool.Errorf("asset_ids 不能为空"), nil
			}
			summary := strings.TrimSpace(a.Summary)
			if summary == "" {
				return actool.Errorf("summary 不能为空"), nil
			}
			if t.as != nil && t.taskID > 0 {
				visible, err := t.as.GetByIDsInScope(t.taskID, aids)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("资产范围校验失败: %v", err)), nil
				}
				if len(visible) != len(aids) {
					return actool.Errorf("部分 asset_ids 不属于本任务可见范围"), nil
				}
			}
			evID := pid(a.EvidenceActivityID)
			if evID > 0 {
				act, err := t.ts.VerifyActivityBelongsToExploration(evID)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("校验 evidence_activity_id 失败: %v", err)), nil
				}
				if act == nil {
					return actool.Errorf(fmt.Sprintf("evidence_activity_id #%d 不存在于本任务", evID)), nil
				}
			}
			payload := map[string]any{
				"summary":    summary,
				"asset_note": true,
				"confidence": "observed",
			}
			if d := strings.TrimSpace(a.Detail); d != "" {
				payload["detail"] = d
			}
			if evID > 0 {
				payload["evidence_activity_id"] = evID
			}
			id, err := t.ts.AddNode(db.KindFact, payload, 6, db.StateFactConfirmed, "planner", aids)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			t.writes.Facts++
			return jsonResult(map[string]any{"note_id": id, "asset_ids": aids})
		})
}

// listAssetNotesTool provides strict on-demand, task-scoped lookup of asset
// verification notes (never auto-injected into system prompts by default, and
// never matched across unrelated tasks/projects by hostname or object name).
func (t *ToolSet) listAssetNotesTool() actool.CoreTool {
	return t.readExpTool("list_asset_notes",
		"按需查阅【本任务内】锚定到指定 asset_ids 的查证备注（严格限于当前任务 exploration_id 与本任务可见资产 ID，绝不按同名对象跨项目串读）。返回内容仅为查证提示，不是当前事实、授权或验收标准，一切以当前实测证据为准。",
		obj(map[string]any{
			"asset_ids": map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "integer"}, "description": "必填：本任务可见范围内的资产 id 列表"},
			"limit":     intp("返回条数上限（默认 6，最多 20）"),
		}, "asset_ids"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				AssetIDs []json.RawMessage `json:"asset_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			aids := dedupInt64(pidList(a.AssetIDs))
			if len(aids) == 0 {
				return actool.Errorf("asset_ids 不能为空"), nil
			}
			if t.as != nil && t.taskID > 0 {
				visible, err := t.as.GetByIDsInScope(t.taskID, aids)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("资产范围校验失败: %v", err)), nil
				}
				if len(visible) != len(aids) {
					return actool.Errorf("部分 asset_ids 不属于本任务可见范围，拒绝跨任务读取"), nil
				}
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 6
			}
			if limit > 20 {
				limit = 20
			}
			notes, err := t.ts.AssetNotesForAssets(aids, limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			items := make([]map[string]any, 0, len(notes))
			for _, n := range notes {
				if n == nil {
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				items = append(items, map[string]any{
					"id":                   n.ID,
					"origin":               n.Origin,
					"asset_ids":            n.Anchors,
					"summary":              p["summary"],
					"detail":               p["detail"],
					"evidence_activity_id": p["evidence_activity_id"],
				})
			}
			return jsonResult(map[string]any{
				"advisory_only": true,
				"scope":         "current_task_only",
				"notice":        "以下仅为本任务内的资产查证提示，不是当前事实、授权或验收标准；请以当前实测证据为准。",
				"notes":         items,
			})
		})
}

func (t *ToolSet) triageAssetsTool() actool.CoreTool {
	return t.writeExpTool(TriageAssetsToolName,
		"由规划者结合业务语义给本任务内的资产做 SRC 价值评级（S 极高危核心/边缘后台/鉴权越权面、A 高价值业务、B 常规、C 低价值、ignore 静态/CDN 噪音剪枝）。评级持久保存在本任务内，控制 chain_view 排序并允许主动剪枝低价值资产（不再占视野也不阻拦早停）。",
		obj(map[string]any{
			"updates": map[string]any{
				"type":     "array",
				"minItems": 1,
				"maxItems": 40,
				"items": obj(map[string]any{
					"asset_id": idp("必填：本任务可见范围内的资产 id"),
					"tier":     map[string]any{"type": "string", "enum": []string{AssetTierS, AssetTierA, AssetTierB, AssetTierC, AssetTierIgnore}, "description": "语义价值档位：S | A | B | C | ignore"},
					"reason":   str("一句话语义依据（如 核心订单越权接口 / 静态官网营销页）"),
				}, "asset_id", "tier"),
			},
		}, "updates"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Updates []struct {
					AssetID json.RawMessage `json:"asset_id"`
					Tier    string          `json:"tier"`
					Reason  string          `json:"reason"`
				} `json:"updates"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if len(req.Updates) == 0 {
				return actool.Errorf("updates 不能为空"), nil
			}
			aids := make([]int64, 0, len(req.Updates))
			for _, u := range req.Updates {
				if id := pid(u.AssetID); id > 0 {
					aids = append(aids, id)
				}
			}
			aids = dedupInt64(aids)
			if len(aids) == 0 {
				return actool.Errorf("updates 中缺少有效 asset_id"), nil
			}
			if t.as != nil && t.taskID > 0 {
				visible, err := t.as.GetByIDsInScope(t.taskID, aids)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("资产范围校验失败: %v", err)), nil
				}
				if len(visible) != len(aids) {
					return actool.Errorf("部分 asset_id 不属于本任务可见范围"), nil
				}
			}
			updated := make([]map[string]any, 0, len(req.Updates))
			for _, u := range req.Updates {
				id := pid(u.AssetID)
				if id <= 0 {
					return actool.Errorf("每条更新必须提供正整数 asset_id"), nil
				}
				tier, err := NormalizeAssetValueTier(u.Tier)
				if err != nil || tier == "" {
					if err == nil {
						err = fmt.Errorf("tier 不能为空")
					}
					return actool.Errorf(err.Error()), nil
				}
				reason := truncateRunes(strings.TrimSpace(u.Reason), 140)
				if _, err := t.ts.UpsertAssetTriage(id, tier, reason, "planner"); err != nil {
					return actool.Errorf(fmt.Sprintf("保存资产 #%d 评级失败: %v", id, err)), nil
				}
				updated = append(updated, map[string]any{"asset_id": id, "tier": tier, "reason": reason})
			}
			return jsonResult(map[string]any{"ok": true, "updated": updated})
		})
}

func dedupInt64(ids []int64) []int64 {
	seen := make(map[int64]bool, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// unexploredBacklogHints inspects the live exploration and asset stores for
// concrete unexplored work before allowing planner_decision to end an empty
// queue round without dispatching any intent.
func (t *ToolSet) unexploredBacklogHints() []string {
	var hints []string
	triageMap := map[int64]db.AssetTriage{}
	if t.ts != nil {
		if tm, err := t.ts.AssetTriageMap(); err == nil {
			triageMap = tm
		}
	}
	isPrunedAsset := func(aid int64) bool {
		if tr, ok := triageMap[aid]; ok {
			return tr.Tier == AssetTierIgnore || tr.Tier == AssetTierC
		}
		return false
	}
	// Resolve exact hosts of Planner-ignored assets so auto-created sibling
	// subdomain rows for the exact same host (e.g. subdomain static.corp.test
	// paired with ignored service https://static.corp.test) do not nag Planner
	// twice, while never suppressing parent root domains or higher-rated hosts.
	ignoredHosts := map[string]bool{}
	if t.as != nil && t.taskID > 0 && len(triageMap) > 0 {
		var ignIDs, activeIDs []int64
		for aid, tr := range triageMap {
			if tr.Tier == AssetTierIgnore {
				ignIDs = append(ignIDs, aid)
			} else if tr.Tier != AssetTierC {
				activeIDs = append(activeIDs, aid)
			}
		}
		hostOf := func(a *db.Asset) string {
			if a == nil {
				return ""
			}
			if raw := strings.TrimSpace(a.URL); raw != "" {
				if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
					return strings.ToLower(strings.TrimSpace(u.Hostname()))
				}
			}
			return strings.ToLower(strings.TrimSpace(a.Domain))
		}
		if len(ignIDs) > 0 {
			if assets, err := t.as.GetByIDsInScope(t.taskID, ignIDs); err == nil {
				for _, a := range assets {
					if h := hostOf(a); h != "" {
						ignoredHosts[h] = true
					}
				}
			}
		}
		if len(activeIDs) > 0 && len(ignoredHosts) > 0 {
			if assets, err := t.as.GetByIDsInScope(t.taskID, activeIDs); err == nil {
				for _, a := range assets {
					if h := hostOf(a); h != "" {
						delete(ignoredHosts, h)
					}
				}
			}
		}
	}
	if t.as != nil && t.taskID > 0 && !t.coverageDisabled {
		if untested, _, err := t.as.ListUntestedAssetsWithSources(t.taskID, "", 12, 0); err == nil && len(untested) > 0 {
			labels := make([]string, 0, 3)
			eligible := 0
			for _, u := range untested {
				if isPrunedAsset(u.ID) {
					continue
				}
				if _, explicitlyRated := triageMap[u.ID]; !explicitlyRated && u.Type == "subdomain" && ignoredHosts[strings.ToLower(strings.TrimSpace(u.Label))] {
					continue
				}
				eligible++
				if len(labels) < 3 {
					if lbl := strings.TrimSpace(u.Label); lbl != "" {
						labels = append(labels, fmt.Sprintf("#%d(%s)", u.ID, truncateRunes(lbl, 40)))
					}
				}
			}
			if eligible > 0 {
				sample := strings.Join(labels, "、")
				if sample != "" {
					hints = append(hints, fmt.Sprintf("仍有 %d 个未测资产（如 %s；可用 list_untested_assets 查看）", eligible, sample))
				} else {
					hints = append(hints, fmt.Sprintf("仍有 %d 个未测资产（可用 list_untested_assets 查看）", eligible))
				}
			}
		}
	}
	if t.ts != nil {
		if facts, err := t.ts.ListByKind(db.KindFact, 40); err == nil {
			var unverifiedIDs []string
			for _, f := range facts {
				if isAssetTriagePayload(f.Payload) {
					continue
				}
				if f.State == db.StateFactUnverified || f.State == db.StateFactDisputed {
					if len(unverifiedIDs) < 3 {
						unverifiedIDs = append(unverifiedIDs, fmt.Sprintf("#%d", f.ID))
					}
				}
			}
			if len(unverifiedIDs) > 0 {
				hints = append(hints, fmt.Sprintf("仍有待核验/存疑事实（%s）未处理", strings.Join(unverifiedIDs, "、")))
			}
		}
		if intents, err := t.ts.ListByKind(db.KindIntent, 40); err == nil {
			var retryable []string
			for _, n := range intents {
				if n.State != "exhausted" && n.State != "blocked" {
					continue
				}
				var p struct {
					PinnedProfileID any     `json:"pinned_profile_id"`
					AssetIDs        []int64 `json:"asset_ids"`
				}
				_ = json.Unmarshal(n.Payload, &p)
				if len(p.AssetIDs) > 0 {
					allPruned := true
					for _, aid := range p.AssetIDs {
						if !isPrunedAsset(aid) {
							allPruned = false
							break
						}
					}
					if allPruned {
						continue
					}
				}
				if p.PinnedProfileID == nil && len(retryable) < 3 {
					retryable = append(retryable, fmt.Sprintf("#%d(%s)", n.ID, n.State))
				}
			}
			if len(retryable) > 0 {
				hints = append(hints, fmt.Sprintf("仍有未评估复盘的耗尽/阻塞意图（%s）", strings.Join(retryable, "、")))
			}
		}
	}
	return hints
}

// chainAssetMeta carries concise objective asset attributes for L1 chain_view
// and unscored_inbox display (zero heuristic scoring).
type chainAssetMeta struct {
	ID           int64
	Type         string
	Label        string
	Technologies []string
	StatusCode   int
	Port         int
}

// chainBranch is one L1 layered-blackboard entry grouped by primary asset (or
// "global" for unanchored nodes) so the Commander sees each attack line's real
// asset identity, Planner-assigned semantic tier, objective attributes,
// cross-asset links, live alerts, and tombstones.
type chainBranch struct {
	Scope             string   `json:"scope"`
	AssetID           int64    `json:"asset_id,omitempty"`
	Label             string   `json:"label,omitempty"`
	ValueTier         string   `json:"value_tier,omitempty"` // Planner-owned semantic tier: S | A | B | C | ignore
	ValueReason       string   `json:"value_reason,omitempty"`
	StatusCode        int      `json:"status_code,omitempty"`
	Port              int      `json:"port,omitempty"`
	Technologies      []string `json:"technologies,omitempty"`
	Stage             string   `json:"stage,omitempty"` // untested | recon_only | active | finding | stalled
	RelatedAssets     []int64  `json:"related_assets,omitempty"`
	ActiveIntents     []string `json:"active_intents,omitempty"`
	Findings          []string `json:"findings,omitempty"`
	RecentFacts       []string `json:"recent_facts,omitempty"`
	Tombstones        []string `json:"tombstones,omitempty"`
	AssetNotes        int      `json:"asset_notes,omitempty"`
	HasAlerts         bool     `json:"has_alerts,omitempty"`
	HasUnverifiedFact bool     `json:"has_unverified_fact,omitempty"`
	latestNodeID      int64
	priorityScore     int
}

func primaryAssetForNode(nodeID int64, payload json.RawMessage, anchors map[int64][]int64) int64 {
	if ids := anchors[nodeID]; len(ids) > 0 {
		return ids[0]
	}
	var p struct {
		AssetIDs []json.RawMessage `json:"asset_ids"`
	}
	if json.Unmarshal(payload, &p) == nil {
		if parsed := pidList(p.AssetIDs); len(parsed) > 0 {
			return parsed[0]
		}
	}
	return 0
}

func buildLayeredChainView(
	intents, facts, findings []*db.Node,
	edges []db.Edge,
	anchors map[int64][]int64,
	tmByIntent map[int64]IntentTelemetryInfo,
	assetMeta map[int64]chainAssetMeta,
	untestedAssets []chainAssetMeta,
	triage map[int64]db.AssetTriage,
) (chainView []chainBranch, unscoredInbox []chainBranch) {
	branches := map[string]*chainBranch{}
	nodeAsset := map[int64]int64{}

	ensureBranch := func(aid int64) *chainBranch {
		key := "global"
		if aid > 0 {
			key = fmt.Sprintf("asset:%d", aid)
		}
		b := branches[key]
		if b == nil {
			b = &chainBranch{Scope: key, AssetID: aid}
			if aid > 0 {
				if meta, ok := assetMeta[aid]; ok {
					b.Label = truncateRunes(meta.Label, 80)
					b.StatusCode = meta.StatusCode
					b.Port = meta.Port
					if len(meta.Technologies) > 4 {
						b.Technologies = meta.Technologies[:4]
					} else if len(meta.Technologies) > 0 {
						b.Technologies = meta.Technologies
					}
				}
				if tr, ok := triage[aid]; ok {
					b.ValueTier = tr.Tier
					b.ValueReason = truncateRunes(tr.Reason, 80)
				}
			}
			branches[key] = b
		}
		return b
	}
	getBranch := func(n *db.Node) *chainBranch {
		aid := primaryAssetForNode(n.ID, n.Payload, anchors)
		if aid > 0 {
			nodeAsset[n.ID] = aid
		}
		b := ensureBranch(aid)
		if n.ID > b.latestNodeID {
			b.latestNodeID = n.ID
		}
		return b
	}

	payloadStr := func(raw json.RawMessage, field string) string {
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			return ""
		}
		s, _ := m[field].(string)
		return strings.TrimSpace(s)
	}

	for _, n := range intents {
		if n == nil {
			continue
		}
		b := getBranch(n)
		sm := truncateRunes(payloadStr(n.Payload, "summary"), 72)
		switch n.State {
		case "running", "open":
			if len(b.ActiveIntents) < 3 {
				tag := n.State
				var meta map[string]any
				_ = json.Unmarshal(n.Payload, &meta)
				if pin := meta["pinned_profile_id"]; pin != nil {
					tag += fmt.Sprintf("|pin#%v", pin)
				}
				if tm, ok := tmByIntent[n.ID]; ok && len(tm.Alerts) > 0 {
					tag += "|ALERT:" + strings.Join(tm.Alerts, ",")
					b.HasAlerts = true
					b.priorityScore += 20
				}
				b.ActiveIntents = append(b.ActiveIntents, fmt.Sprintf("#%d [%s] %s", n.ID, tag, sm))
				b.priorityScore += 5
			}
		case "stopped", "exhausted", "blocked":
			if len(b.Tombstones) < 3 {
				why := strings.TrimSpace(n.DeleteReason)
				if why == "" {
					why = strings.TrimSpace(n.BlockedReason)
				}
				line := fmt.Sprintf("#%d [%s] %s", n.ID, n.State, sm)
				if why != "" {
					line += " (" + truncateRunes(why, 56) + ")"
				}
				b.Tombstones = append(b.Tombstones, line)
				b.priorityScore += 2
			}
		}
	}

	for _, n := range findings {
		if n == nil {
			continue
		}
		b := getBranch(n)
		if len(b.Findings) < 3 {
			verStatus := ""
			var fp map[string]any
			if json.Unmarshal(n.Payload, &fp) == nil {
				if vm, ok := fp["verification"].(map[string]any); ok {
					verStatus, _ = vm["status"].(string)
				}
			}
			tag := ""
			if verStatus != "" {
				tag = "[" + verStatus + "] "
			}
			b.Findings = append(b.Findings, fmt.Sprintf("#%d %s%s", n.ID, tag, truncateRunes(payloadStr(n.Payload, "summary"), 72)))
			b.priorityScore += 10
		}
	}

	for _, n := range facts {
		if n == nil || n.State == db.StateOrigin || isAssetTriagePayload(n.Payload) {
			continue
		}
		b := getBranch(n)
		sm := truncateRunes(payloadStr(n.Payload, "summary"), 72)
		if n.State == db.StateFactRetracted || n.State == db.StateFactSuperseded {
			if len(b.Tombstones) < 3 {
				var fp map[string]any
				_ = json.Unmarshal(n.Payload, &fp)
				why := ""
				if r, ok := fp["retraction"].(map[string]any); ok {
					why, _ = r["reason"].(string)
				}
				if why == "" {
					why, _ = fp["superseded_reason"].(string)
				}
				tag := "retracted_fact"
				if n.State == db.StateFactSuperseded {
					tag = "superseded_fact"
				}
				line := fmt.Sprintf("#%d [%s] %s", n.ID, tag, sm)
				if why != "" {
					line += " (" + truncateRunes(why, 56) + ")"
				}
				b.Tombstones = append(b.Tombstones, line)
			}
			continue
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		isNote, _ := fp["asset_note"].(bool)
		if isNote && n.State == db.StateFactConfirmed {
			b.AssetNotes++
		}
		if n.State == db.StateFactUnverified || n.State == db.StateFactDisputed {
			b.HasUnverifiedFact = true
			b.priorityScore += 8
		}
		if len(b.RecentFacts) < 3 {
			tag := n.State
			if isNote {
				tag += "|note"
			}
			b.RecentFacts = append(b.RecentFacts, fmt.Sprintf("#%d [%s] %s", n.ID, tag, sm))
			b.priorityScore += 1
		}
	}

	// Surface recently discovered untested assets directly as dangling branches so
	// newly enumerated services/endpoints are visible without guessing DSL queries.
	for _, ua := range untestedAssets {
		if ua.ID <= 0 {
			continue
		}
		key := fmt.Sprintf("asset:%d", ua.ID)
		if _, exists := branches[key]; exists {
			continue
		}
		b := ensureBranch(ua.ID)
		if b.Label == "" {
			b.Label = truncateRunes(ua.Label, 80)
		}
		if len(b.Technologies) == 0 && len(ua.Technologies) > 0 {
			if len(ua.Technologies) > 4 {
				b.Technologies = ua.Technologies[:4]
			} else {
				b.Technologies = ua.Technologies
			}
		}
		b.Stage = "untested"
	}

	// Preserve cross-asset lineage via derived_from / yields edges so multi-asset
	// chains (e.g. subdomain A cred leak -> admin B login) stay visibly linked.
	relSeen := map[string]map[int64]bool{}
	addRel := func(scope string, otherAsset int64) {
		if otherAsset <= 0 {
			return
		}
		b := branches[scope]
		if b == nil || b.AssetID == otherAsset {
			return
		}
		if relSeen[scope] == nil {
			relSeen[scope] = map[int64]bool{}
		}
		if relSeen[scope][otherAsset] || len(b.RelatedAssets) >= 4 {
			return
		}
		relSeen[scope][otherAsset] = true
		b.RelatedAssets = append(b.RelatedAssets, otherAsset)
	}
	for _, e := range edges {
		if e.Rel != db.RelDerivedFrom && e.Rel != db.RelYields {
			continue
		}
		srcA, dstA := nodeAsset[e.From], nodeAsset[e.To]
		if srcA > 0 && dstA > 0 && srcA != dstA {
			addRel(fmt.Sprintf("asset:%d", srcA), dstA)
			addRel(fmt.Sprintf("asset:%d", dstA), srcA)
		}
	}

	// Classify exploration stage and rank chain_view purely by urgency ->
	// activity/finding priorityScore -> recency (no S/A/B/C semantic funnel).
	var urgent, untested, ranked []*chainBranch
	for _, b := range branches {
		if b.Stage == "" {
			switch {
			case len(b.Findings) > 0:
				b.Stage = "finding"
			case len(b.ActiveIntents) > 0:
				b.Stage = "active"
			case len(b.RecentFacts) > 0:
				b.Stage = "recon_only"
			case len(b.Tombstones) > 0:
				b.Stage = "stalled"
			default:
				continue
			}
		}
		if b.ValueTier == AssetTierIgnore && len(b.ActiveIntents) == 0 && len(b.Findings) == 0 && !b.HasAlerts {
			continue
		}
		if b.AssetID > 0 && len(b.ActiveIntents) == 0 && (b.Stage == "untested" || b.Stage == "recon_only") {
			untested = append(untested, b)
		}
		switch {
		case b.HasAlerts || b.HasUnverifiedFact:
			urgent = append(urgent, b)
		default:
			ranked = append(ranked, b)
		}
	}

	sortByUrgency := func(s []*chainBranch) {
		sort.Slice(s, func(i, j int) bool {
			if s[i].HasAlerts != s[j].HasAlerts {
				return s[i].HasAlerts
			}
			if s[i].priorityScore != s[j].priorityScore {
				return s[i].priorityScore > s[j].priorityScore
			}
			if s[i].latestNodeID != s[j].latestNodeID {
				return s[i].latestNodeID > s[j].latestNodeID
			}
			return s[i].Scope < s[j].Scope
		})
	}
	sortByPriority := func(s []*chainBranch) {
		sort.Slice(s, func(i, j int) bool {
			if s[i].priorityScore != s[j].priorityScore {
				return s[i].priorityScore > s[j].priorityScore
			}
			if s[i].latestNodeID != s[j].latestNodeID {
				return s[i].latestNodeID > s[j].latestNodeID
			}
			return s[i].Scope < s[j].Scope
		})
	}
	sortByRecency := func(s []*chainBranch) {
		sort.Slice(s, func(i, j int) bool {
			if s[i].latestNodeID != s[j].latestNodeID {
				return s[i].latestNodeID > s[j].latestNodeID
			}
			return s[i].AssetID > s[j].AssetID
		})
	}
	sortByUrgency(urgent)
	sortByPriority(ranked)
	sortByRecency(untested)

	const totalCap = 12
	const urgentQuota = 4
	const danglingQuota = 3

	selected := make([]chainBranch, 0, totalCap)
	seen := map[string]bool{}
	take := func(src []*chainBranch, maxN int) {
		taken := 0
		for _, b := range src {
			if len(selected) >= totalCap || taken >= maxN {
				break
			}
			if seen[b.Scope] {
				continue
			}
			seen[b.Scope] = true
			selected = append(selected, *b)
			taken++
		}
	}
	take(urgent, urgentQuota)
	take(untested, danglingQuota)
	take(ranked, totalCap)
	take(urgent, totalCap)
	take(untested, totalCap)
	return selected, nil
}

// extractCrossAssetClues surfaces up to cap confirmed, non-retracted facts that
// carry high cross-asset synthesis leverage (credentials/sessions, leaked
// internal APIs/hosts, WAF bypasses, shared asset_notes, or multi-asset anchors)
// so they stay pinned in graph_overview even when recent_facts rolls forward.
func extractCrossAssetClues(facts []*db.Node, anchors map[int64][]int64, capN int) []map[string]any {
	if capN <= 0 {
		capN = 8
	}
	cues := []string{
		"cookie", "session", "bearer", "jwt", "token", "api_key", "apikey", "secret", "password", "凭据", "账号", "登录态",
		"waf", "bypass", "绕过", "ssrf", "idor", "bola", "越权", "内网", "internal", "admin", "swagger", "graphql", "oauth", "sso", "js ", "sourcemap", ".map",
	}
	out := make([]map[string]any, 0, capN)
	for _, n := range facts {
		if len(out) >= capN {
			break
		}
		if n == nil || n.State != db.StateFactConfirmed || isAssetTriagePayload(n.Payload) {
			continue
		}
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) != nil {
			continue
		}
		summary, _ := fp["summary"].(string)
		summary = strings.TrimSpace(summary)
		if summary == "" {
			continue
		}
		isNote, _ := fp["asset_note"].(bool)
		aids := anchors[n.ID]
		matched := isNote || len(aids) >= 2
		if !matched {
			low := strings.ToLower(summary)
			for _, c := range cues {
				if strings.Contains(low, c) {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		entry := map[string]any{
			"id":      n.ID,
			"summary": truncateRunes(summary, 140),
		}
		if len(aids) > 0 {
			entry["asset_ids"] = aids
		}
		if isNote {
			entry["asset_note"] = true
		}
		out = append(out, entry)
	}
	return out
}

// IdentityMatrixEntry is a secret-free descriptor of one observed test identity
// or session surfaced in graph_overview so Planner knows when multi-identity
// authorization / IDOR / BOLA testing is unlocked.
type IdentityMatrixEntry struct {
	Role     string `json:"role"`
	AuthType string `json:"auth_type"`
	Scope    string `json:"scope,omitempty"`
	FactID   int64  `json:"fact_id"`
	Summary  string `json:"summary"`
}

// IdentityMatrixView summarizes available sanitized identities across the task.
type IdentityMatrixView struct {
	MultiIdentityReady bool                  `json:"multi_identity_ready"`
	Roles              []string              `json:"roles"`
	Identities         []IdentityMatrixEntry `json:"identities"`
}

var identitySecretRedactors = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(?i)\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
	regexp.MustCompile(`(?i)((?:cookie|sessionid|jsessionid|phpsessid|token|api[_-]?key|password|passwd|secret)\s*[:=]\s*)[^\s;,\]"']{4,}`),
}

func redactIdentitySummary(s string) string {
	out := s
	for i, re := range identitySecretRedactors {
		if i == 1 {
			out = re.ReplaceAllString(out, "[JWT_REDACTED]")
		} else {
			out = re.ReplaceAllString(out, "${1}[REDACTED]")
		}
	}
	return truncateRunes(strings.TrimSpace(out), 120)
}

func inferIdentityRoleAndAuth(text string) (role, authType string, ok bool) {
	low := strings.ToLower(text)
	switch {
	case strings.Contains(low, "jwt") || strings.Contains(low, "bearer"):
		authType = "jwt"
	case strings.Contains(low, "cookie") || strings.Contains(low, "jsessionid") || strings.Contains(low, "phpsessid") || strings.Contains(low, "session"):
		authType = "cookie_session"
	case strings.Contains(low, "api_key") || strings.Contains(low, "apikey") || strings.Contains(low, "x-api-key") || strings.Contains(low, "ak/sk") || strings.Contains(low, "accesskey"):
		authType = "api_key"
	case strings.Contains(low, "oauth") || strings.Contains(low, "sso"):
		authType = "oauth_sso"
	case strings.Contains(low, "token") || strings.Contains(low, "凭据") || strings.Contains(low, "登录态") || strings.Contains(low, "账号") || strings.Contains(low, "已登录") || strings.Contains(low, "credential"):
		authType = "session"
	default:
		return "", "", false
	}
	// Reject pure negative statements ("无登录态" / "failed to login" / "401 unauthenticated only").
	for _, neg := range []string{"无登录态", "暂无账号", "无法登录", "登录失败", "没有凭据", "no valid session", "no credential", "login failed"} {
		if strings.Contains(low, neg) {
			return "", "", false
		}
	}
	switch {
	case strings.Contains(low, "admin") || strings.Contains(low, "管理员") || strings.Contains(low, "超管") || strings.Contains(low, "root"):
		role = "admin"
	case strings.Contains(low, "user_b") || strings.Contains(low, "account_b") || strings.Contains(low, "账号b") || strings.Contains(low, "用户b") || strings.Contains(low, "第二个账号") || strings.Contains(low, "second account") || strings.Contains(low, "tenant_b"):
		role = "user_b"
	case strings.Contains(low, "user_a") || strings.Contains(low, "account_a") || strings.Contains(low, "账号a") || strings.Contains(low, "用户a") || strings.Contains(low, "tenant_a"):
		role = "user_a"
	case strings.Contains(low, "merchant") || strings.Contains(low, "商户") || strings.Contains(low, "seller"):
		role = "merchant"
	case strings.Contains(low, "operator") || strings.Contains(low, "运营") || strings.Contains(low, "ops"):
		role = "operator"
	case strings.Contains(low, "guest") || strings.Contains(low, "匿名") || strings.Contains(low, "unauth"):
		role = "unauth"
	default:
		role = "user"
	}
	return role, authType, true
}

// extractIdentityMatrix aggregates sanitized available identities from
// confirmed facts so Planner can spot when multi-account IDOR/BOLA testing is ready.
func extractIdentityMatrix(facts []*db.Node, anchors map[int64][]int64, assetMeta map[int64]chainAssetMeta) *IdentityMatrixView {
	const maxEntries = 8
	var entries []IdentityMatrixEntry
	roleSet := map[string]bool{}
	seenKey := map[string]bool{}
	for _, n := range facts {
		if len(entries) >= maxEntries {
			break
		}
		if n == nil || n.State != db.StateFactConfirmed || isAssetTriagePayload(n.Payload) {
			continue
		}
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) != nil {
			continue
		}
		sm, _ := fp["summary"].(string)
		sm = strings.TrimSpace(sm)
		if sm == "" {
			continue
		}
		role, authType, ok := inferIdentityRoleAndAuth(sm)
		if !ok {
			continue
		}
		scope := ""
		if aids := anchors[n.ID]; len(aids) > 0 {
			if meta, ok := assetMeta[aids[0]]; ok && meta.Label != "" {
				scope = meta.Label
			} else {
				scope = fmt.Sprintf("asset#%d", aids[0])
			}
		}
		key := role + "\x00" + authType + "\x00" + scope
		if seenKey[key] {
			continue
		}
		seenKey[key] = true
		roleSet[role] = true
		entries = append(entries, IdentityMatrixEntry{
			Role:     role,
			AuthType: authType,
			Scope:    scope,
			FactID:   n.ID,
			Summary:  redactIdentitySummary(sm),
		})
	}
	if len(entries) == 0 {
		return nil
	}
	roles := make([]string, 0, len(roleSet))
	for r := range roleSet {
		roles = append(roles, r)
	}
	sort.Strings(roles)
	return &IdentityMatrixView{
		MultiIdentityReady: len(roles) >= 2 || len(entries) >= 2,
		Roles:              roles,
		Identities:         entries,
	}
}

// EscalateWorkToolName is the planner-only tool for in-place strong-model relay
// on an existing intent (carrying objective terminal outputs & workspace files
// in a high-trust Nonce fence, and the prior weak model's WORKPAD.json in a
// separate explicitly low-trust Nonce fence for path/script awareness only).
const EscalateWorkToolName = "escalate_work"

func (t *ToolSet) escalateWorkTool() actool.CoreTool {
	return t.writeExpTool(EscalateWorkToolName,
		"原地换强模型接力继续推进同一条意图（不删除意图、保留工作目录真实文件）。交接通过高可信 Nonce 围栏仅移交客观终端/工具原始返回与目录真实文件，严禁轻信前任弱模型的主观否定结论。适用于 S/A 级高价值资产闹钟到点或快模型卡壳（running/exhausted/blocked/open）时直接升档打穿。",
		obj(map[string]any{
			"intent_id":         idp("要原地升档接力的意图 ID"),
			"target_profile_id": idp("目标强模型的 LLM profile id（来自 graph_overview.llm_profiles）"),
			"reason":            str("必填：说明升档接力原因（如 S 级接口已拿到正向原语，快模型 15m 未打穿，切强模型继续攻坚）"),
		}, "intent_id", "target_profile_id", "reason"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if taskClockFrom(ctx).Final {
				return actool.Errorf("任务已进入终局收尾阶段，禁止再升档接力"), nil
			}
			if t.escalateWork == nil {
				return actool.Errorf("escalate_work 当前不可用"), nil
			}
			var a struct {
				IntentID        json.RawMessage `json:"intent_id"`
				TargetProfileID json.RawMessage `json:"target_profile_id"`
				Reason          string          `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			iid := pid(a.IntentID)
			targetID := pid(a.TargetProfileID)
			reason := strings.TrimSpace(a.Reason)
			if iid <= 0 || targetID <= 0 || reason == "" {
				return actool.Errorf("intent_id、target_profile_id 和 reason 均为必填"), nil
			}
			var modelName string
			if t.validateProfile != nil {
				m, ok := t.validateProfile(targetID)
				if !ok {
					if t.listProfiles != nil {
						for _, p := range t.listProfiles() {
							if p.ID == targetID && p.CircuitOpen {
								return actool.Errorf(fmt.Sprintf("target_profile_id %d (%s) 正在熔断冷却（预计恢复：%s），请从 graph_overview.llm_profiles 中选择 circuit_open!=true 的可用配置",
									targetID, p.Name, p.CooldownUntil)), nil
							}
						}
					}
					return actool.Errorf(fmt.Sprintf("target_profile_id %d 无效、不可用或正在熔断冷却中，请从 graph_overview.llm_profiles 中选择 circuit_open!=true 的可用配置", targetID)), nil
				}
				modelName = m
			}
			if err := t.escalateWork(iid, targetID, reason); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"ok":                true,
				"intent_id":         iid,
				"target_profile_id": targetID,
				"model":             modelName,
				"handoff_mode":      "in_place_dual_fence_relay",
				"reason":            reason,
			})
		})
}

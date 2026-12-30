package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"zhixu/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	RecordDeadEndToolName      = "record_dead_end"
	QueryGraphHistoryToolName  = "query_graph_history"
	PeekIntentEvidenceToolName = "peek_intent_evidence"
	ChallengeFactToolName      = "challenge_fact"
)

// normalizeCoverageKey canonicalizes structured coverage keys such as
// "<host_or_asset>::<surface_or_endpoint>::<vuln_or_hypothesis>" so equivalent
// scopes match deterministically across full-lifecycle intent dedup and dead_ends.
func normalizeCoverageKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	parts := strings.Split(s, "::")
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		tok := strings.Join(strings.Fields(strings.TrimSpace(p)), " ")
		if tok != "" {
			cleaned = append(cleaned, tok)
		}
	}
	return strings.Join(cleaned, "::")
}

// recordDeadEndTool allows Workers to persist bounded negative conclusions as
// first-class `dead_end` nodes isolated from positive primitive facts.
func (t *ToolSet) recordDeadEndTool() actool.CoreTool {
	return t.writeExpTool(RecordDeadEndToolName,
		"登记一条【有界死胡同（dead_end）】，与正向事实（record_fact）严格隔离，防止阴性结论污染正向上下文或锁死未测攻击面。必须明确填写 tested_scope（具体测了哪些输入/端点/方法）、observed（实际回显/状态码）和 coverage_key（格式如 <host>::<endpoint>::<hypothesis>）。可附真实 artifact_ids / traffic_ids 留证。",
		obj(map[string]any{
			"tested_scope":         str("必填：具体测试过的边界范围（如端点、参数、Payload 类别、身份上下文，禁写绝对全局否定）"),
			"observed":             str("必填：实际观测到的响应或行为（如 HTTP 状态码、错误特征、拦截规则）"),
			"coverage_key":         str("必填：规范覆盖键（如 api.example.com::/v1/export::sqli_union），供后续去重与破局审查"),
			"reason":               str("可选：补充为何当前条件下暂不继续投入"),
			"intent_id":            idp("产生该排除结论的当前意图 id"),
			"asset_ids":            map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "相关资产 id 列表"},
			"artifact_ids":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：本轮宿主机签发的 artifact_id（强校验）"},
			"traffic_ids":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：宿主机抓包库真实 traffic_id（强校验）"},
			"evidence_activity_id": idp("可选：支撑该结论的本任务执行记录 id"),
		}, "tested_scope", "observed", "coverage_key"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TestedScope        string            `json:"tested_scope"`
				Observed           string            `json:"observed"`
				CoverageKey        string            `json:"coverage_key"`
				Reason             string            `json:"reason"`
				IntentID           json.RawMessage   `json:"intent_id"`
				AssetIDs           []json.RawMessage `json:"asset_ids"`
				ArtifactIDs        []string          `json:"artifact_ids"`
				TrafficIDs         []string          `json:"traffic_ids"`
				EvidenceActivityID json.RawMessage   `json:"evidence_activity_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			testedScope := strings.TrimSpace(a.TestedScope)
			observed := strings.TrimSpace(a.Observed)
			covKey := normalizeCoverageKey(a.CoverageKey)
			if testedScope == "" || observed == "" || covKey == "" {
				return actool.Errorf("tested_scope、observed、coverage_key 均为必填"), nil
			}
			intent := pid(a.IntentID)
			if intent <= 0 {
				intent = t.ownerNode
			}
			if intent > 0 {
				node, err := t.ts.GetNode(intent)
				if err != nil || node == nil || node.Kind != db.KindIntent {
					return actool.Errorf("intent_id 必须是本任务的意图"), nil
				}
			}

			summary := fmt.Sprintf("[dead_end:%s] tested=%s -> observed=%s",
				covKey, truncateRunes(testedScope, 80), truncateRunes(observed, 80))
			payload := map[string]any{
				"summary":      summary,
				"tested_scope": testedScope,
				"observed":     observed,
				"coverage_key": covKey,
			}
			if r := strings.TrimSpace(a.Reason); r != "" {
				payload["reason"] = r
			}
			if actID := pid(a.EvidenceActivityID); actID > 0 {
				act, err := t.ts.VerifyActivityBelongsToExploration(actID)
				if err != nil {
					return actool.Errorf("校验 evidence_activity_id 失败: " + err.Error()), nil
				}
				if act == nil {
					return actool.Errorf(fmt.Sprintf("evidence_activity_id %d 不存在于本任务", actID)), nil
				}
				payload["evidence_activity_id"] = actID
			}
			if len(a.ArtifactIDs) > 0 {
				recs, err := t.artifactReg.VerifyIDs(a.ArtifactIDs)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if len(recs) > 0 {
					payload["verified_artifacts"] = recs
					payload["evidence_provenance"] = "artifact_verified"
				}
			}
			if cleanedTraffic := normalizeArtifactIDs(a.TrafficIDs); len(cleanedTraffic) > 0 {
				tv, ok := t.findingRecorder.(TrafficIDVerifier)
				if !ok || tv == nil {
					return actool.Errorf("流量证据存储不可用，无法校验 traffic_ids"), nil
				}
				if err := tv.VerifyTrafficIDs(ctx, cleanedTraffic); err != nil {
					return actool.Errorf("校验 traffic_ids 失败: " + err.Error()), nil
				}
				payload["verified_traffic_ids"] = cleanedTraffic
				if _, has := payload["evidence_provenance"]; !has {
					payload["evidence_provenance"] = "traffic_verified"
				}
			}

			id, err := t.ts.AddNode(db.KindDeadEnd, payload, 3, db.StateDeadEndActive, t.worker, pidList(a.AssetIDs))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intent > 0 {
				_ = t.ts.Link(intent, db.RelYields, id)
			}
			t.writes.Facts++
			return jsonResult(map[string]any{
				"dead_end_id":  id,
				"coverage_key": covKey,
				"state":        db.StateDeadEndActive,
			})
		})
}

// queryGraphHistoryTool exposes bounded (<=24 KiB) reverse-paginated history
// queries over exploration nodes so Planner stays on active frontier + deltas
// and drills into older facts/dead_ends/intents on demand.
func (t *ToolSet) queryGraphHistoryTool() actool.CoreTool {
	return t.readExpTool(QueryGraphHistoryToolName,
		"带 24KB 硬字节封顶的分页历史图查询工具：按节点类型（fact/dead_end/intent/finding/digest）、状态（confirmed/superseded/retracted/active/done/exhausted）与关键词反向分页下钻历史探索图，避免把整张历史图塞进单轮上下文。",
		obj(map[string]any{
			"kinds":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：过滤节点类型，如 [\"fact\",\"dead_end\",\"intent\",\"finding\"]"},
			"states":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：过滤状态，如 [\"confirmed\",\"superseded\",\"active\",\"done\"]"},
			"before_id": idp("可选：分页游标，仅返回 id 小于该值的更早节点"),
			"q":         str("可选：不区分大小写的载荷关键词过滤"),
			"limit":     intp("可选：每页最多条数（默认 25，上限 100）"),
			"max_bytes": intp("可选：返回体字节封顶（默认 24576，上限 24576）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kinds    []string        `json:"kinds"`
				States   []string        `json:"states"`
				BeforeID json.RawMessage `json:"before_id"`
				Q        string          `json:"q"`
				Limit    int             `json:"limit"`
				MaxBytes int             `json:"max_bytes"`
			}
			_ = json.Unmarshal(in, &a)
			maxBytes := a.MaxBytes
			if maxBytes <= 0 || maxBytes > db.DefaultGraphQueryMaxBytes {
				maxBytes = db.DefaultGraphQueryMaxBytes
			}
			nodes, hasMore, truncated, err := t.ts.QueryGraphNodesPage(a.Kinds, a.States, pid(a.BeforeID), a.Q, a.Limit, maxBytes)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			items := make([]map[string]any, 0, len(nodes))
			for _, n := range nodes {
				item := compactFact(n)
				item["kind"] = n.Kind
				item["state"] = n.State
				item["updated_seq"] = n.UpdatedSeq
				var p map[string]any
				if json.Unmarshal(n.Payload, &p) == nil {
					if ck, ok := p["coverage_key"].(string); ok && ck != "" {
						item["coverage_key"] = ck
					}
					if ts, ok := p["tested_scope"].(string); ok && ts != "" {
						item["tested_scope"] = truncateRunes(ts, 120)
					}
					if ob, ok := p["observed"].(string); ok && ob != "" {
						item["observed"] = truncateRunes(ob, 120)
					}
					if sr, ok := p["superseded_reason"].(string); ok && sr != "" {
						item["superseded_reason"] = truncateRunes(sr, 120)
					}
				}
				items = append(items, item)
			}
			graphSeq, _ := t.ts.GraphSeq()
			lastDecided, _ := t.ts.LastDecidedSeq()
			resp := map[string]any{
				"graph_seq":        graphSeq,
				"last_decided_seq": lastDecided,
				"nodes":            items,
				"count":            len(items),
				"has_more":         hasMore,
				"byte_truncated":   truncated,
			}
			if hasMore && len(nodes) > 0 {
				resp["next_before"] = nodes[len(nodes)-1].ID
			}
			return jsonResult(resp)
		})
}

// challengeFactTool provides lightweight Fact-level review: marks a suspicious
// or unverified fact as disputed and spawns a tightly scoped quick verification
// intent so a Worker independently re-checks the claim against the live target.
func (t *ToolSet) challengeFactTool() actool.CoreTool {
	return t.writeExpTool(ChallengeFactToolName,
		"对存疑或缺少实测证据的关键 Fact 发起轻量独立复核：先将其标为 disputed，并自动派发一条高优先级短平快复核意图（预算 quick/40 步），要求 Worker 用独立实验证实或用 supersedes_fact_ids 推翻该假说。",
		obj(map[string]any{
			"fact_id":           idp("必填：需要独立复核的 fact 节点 id"),
			"reason":            str("必填：质疑依据（例如：无 artifact 支撑的框架定性、或与后续回显矛盾）"),
			"verification_goal": str("必填：具体的一句话实测核验方向（Worker 将据此独立验证）"),
		}, "fact_id", "reason", "verification_goal"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if taskClockFrom(ctx).Final {
				return actool.Errorf("任务已进入终局收尾阶段，禁止发起新复核意图"), nil
			}
			var a struct {
				FactID           json.RawMessage `json:"fact_id"`
				Reason           string          `json:"reason"`
				VerificationGoal string          `json:"verification_goal"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			fid := pid(a.FactID)
			reason := strings.TrimSpace(a.Reason)
			goal := strings.TrimSpace(a.VerificationGoal)
			if fid <= 0 || reason == "" || goal == "" {
				return actool.Errorf("fact_id、reason、verification_goal 均为必填"), nil
			}
			if escReason, escaped := isChallengerScopeEscape(reason, goal); escaped {
				return actool.Errorf("【范围红线拦截】" + escReason + "；严禁发起越界复核意图"), nil
			}
			actor := t.worker
			if strings.TrimSpace(actor) == "" {
				actor = "planner"
			}
			updated, err := t.ts.RetractFact(fid, db.StateFactDisputed, reason, actor, 0)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			anchorsMap, _ := t.ts.NodeAnchors([]int64{fid})
			anchors := anchorsMap[fid]
			covKey := fmt.Sprintf("verify::fact#%d", fid)
			verifySummary := fmt.Sprintf("[Fact复核 #%d] %s（质疑：%s）", fid, goal, truncateRunes(reason, 90))
			payload := map[string]any{
				"summary":             verifySummary,
				"verify_fact_id":      fid,
				"coverage_key":        covKey,
				"expected_observable": "拿到可复现的实测命令与响应输出，明确证实该 Fact 或调用 record_fact(supersedes_fact_ids=[" + fmt.Sprintf("%d", fid) + "]) 推翻并替换为新结论",
				"stop_condition":      "完成 2~3 个正交判别请求得出明确证真/证伪结论后立即落库结束",
				"budget_tier":         BudgetTierQuick,
				"tool_budget":         40,
				"lane":                LaneRecon,
			}
			if len(anchors) > 0 {
				payload["asset_ids"] = anchors
			}
			var parents []int64
			if origin, _ := t.ts.OriginFactID(); origin > 0 {
				parents = []int64{origin}
			}
			intentID, err := t.ts.AddIntentWithParentsContext(ctx, payload, 7, anchors, parents, actor)
			if err != nil {
				return actool.Errorf("已标记 disputed 但创建复核意图失败: " + err.Error()), nil
			}
			if t.notify != nil {
				t.notify()
			}
			return jsonResult(map[string]any{
				"ok":               true,
				"fact_id":          updated.ID,
				"fact_state":       updated.State,
				"verify_intent_id": intentID,
				"coverage_key":     covKey,
			})
		})
}

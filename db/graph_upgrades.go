package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultGraphQueryMaxBytes caps bounded paged graph drill-down responses
	// (24 KiB) so Planner history queries cannot blow up context budgets.
	DefaultGraphQueryMaxBytes = 24 * 1024
)

func bumpGraphSeqTx(ctx context.Context, tx *sql.Tx, expID int64) (int64, error) {
	var seq int64
	if err := tx.QueryRowContext(ctx, `UPDATE explorations SET graph_seq = graph_seq + 1 WHERE id=$1 RETURNING graph_seq`, expID).Scan(&seq); err != nil {
		return 0, err
	}
	return seq, nil
}

func (s *ExplorationStore) bumpGraphSeq() (int64, error) {
	var seq int64
	if err := s.db.QueryRow(`UPDATE explorations SET graph_seq = graph_seq + 1 WHERE id=$1 RETURNING graph_seq`, s.expID).Scan(&seq); err != nil {
		return 0, err
	}
	return seq, nil
}

// GraphSeq returns the current monotonic exploration graph sequence watermark.
func (s *ExplorationStore) GraphSeq() (int64, error) {
	var seq int64
	err := s.db.QueryRow(`SELECT COALESCE(graph_seq, 0) FROM explorations WHERE id=$1`, s.expID).Scan(&seq)
	return seq, err
}

// LastDecidedSeq returns the last graph_seq watermark observed and decided by Planner.
func (s *ExplorationStore) LastDecidedSeq() (int64, error) {
	var seq int64
	err := s.db.QueryRow(`SELECT COALESCE(last_decided_seq, 0) FROM explorations WHERE id=$1`, s.expID).Scan(&seq)
	return seq, err
}

// SetLastDecidedSeq monotonically advances last_decided_seq after a Planner round.
func (s *ExplorationStore) SetLastDecidedSeq(seq int64) error {
	if seq <= 0 {
		return nil
	}
	_, err := s.db.Exec(`UPDATE explorations SET last_decided_seq = GREATEST(COALESCE(last_decided_seq, 0), $2) WHERE id=$1`, s.expID, seq)
	return err
}

// ListNodesUpdatedAfter returns nodes created or mutated after afterSeq
// (newest updated_seq first) for incremental Planner delta rendering.
func (s *ExplorationStore) ListNodesUpdatedAfter(afterSeq int64, limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 60
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND updated_seq > $2 AND kind <> 'begin'
ORDER BY updated_seq DESC, id DESC LIMIT $3`, s.expID, afterSeq, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// IntentParentIDs returns sorted distinct upstream node IDs linked into intentID
// via derived_from edges (used to validate coverage_key reopen prerequisites).
func (s *ExplorationStore) IntentParentIDs(intentID int64) ([]int64, error) {
	if intentID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT DISTINCT src_id FROM exploration_edges
WHERE exploration_id=$1 AND dst_id=$2 AND rel='derived_from' ORDER BY src_id`, s.expID, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// QueryGraphNodesPage performs bounded, reverse-paginated history drill-down
// over exploration nodes with optional kind/state/keyword filtering and a hard
// serialized byte cap (default 24 KiB).
func (s *ExplorationStore) QueryGraphNodesPage(kinds, states []string, beforeID int64, q string, limit, maxBytes int) (nodes []*Node, hasMore, truncated bool, err error) {
	if limit <= 0 {
		limit = 25
	}
	if limit > 100 {
		limit = 100
	}
	if maxBytes <= 0 {
		maxBytes = DefaultGraphQueryMaxBytes
	}
	where := []string{"exploration_id=$1", "kind <> 'begin'"}
	args := []any{s.expID}
	argIdx := 2
	if beforeID > 0 {
		where = append(where, fmt.Sprintf("id < $%d", argIdx))
		args = append(args, beforeID)
		argIdx++
	}
	if len(kinds) > 0 {
		placeholders := make([]string, 0, len(kinds))
		for _, k := range kinds {
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			placeholders = append(placeholders, fmt.Sprintf("$%d", argIdx))
			args = append(args, k)
			argIdx++
		}
		if len(placeholders) > 0 {
			where = append(where, "kind IN ("+strings.Join(placeholders, ",")+")")
		}
	}
	if len(states) > 0 {
		placeholders := make([]string, 0, len(states))
		for _, st := range states {
			st = strings.TrimSpace(st)
			if st == "" {
				continue
			}
			placeholders = append(placeholders, fmt.Sprintf("$%d", argIdx))
			args = append(args, st)
			argIdx++
		}
		if len(placeholders) > 0 {
			where = append(where, "state IN ("+strings.Join(placeholders, ",")+")")
		}
	}
	if kw := strings.TrimSpace(q); kw != "" {
		where = append(where, fmt.Sprintf("payload::text ILIKE $%d", argIdx))
		args = append(args, "%"+kw+"%")
		argIdx++
	}
	args = append(args, limit+1)
	query := fmt.Sprintf(`SELECT %s FROM exploration_nodes WHERE %s ORDER BY id DESC LIMIT $%d`,
		nodeCols, strings.Join(where, " AND "), argIdx)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, false, false, err
	}
	defer rows.Close()
	fetched, err := scanNodes(rows)
	if err != nil {
		return nil, false, false, err
	}
	if len(fetched) > limit {
		hasMore = true
		fetched = fetched[:limit]
	}
	usedBytes := 0
	for _, n := range fetched {
		enc, _ := json.Marshal(n)
		if len(nodes) > 0 && usedBytes+len(enc) > maxBytes {
			truncated = true
			hasMore = true
			break
		}
		usedBytes += len(enc)
		nodes = append(nodes, n)
	}
	return nodes, hasMore, truncated, nil
}

// SupersedeFacts atomically marks old non-origin fact or dead_end nodes as
// superseded by newFactID, appends immutable audit metadata to their payload,
// links (newFactID --supersedes--> oldID), and bumps graph_seq/updated_seq.
func (s *ExplorationStore) SupersedeFacts(newFactID int64, oldFactIDs []int64, reason, by string) ([]int64, error) {
	if newFactID <= 0 || len(oldFactIDs) == 0 {
		return nil, nil
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = fmt.Sprintf("superseded by fact #%d", newFactID)
	}
	if strings.TrimSpace(by) == "" {
		by = "worker"
	}
	seen := make(map[int64]bool, len(oldFactIDs))
	targets := make([]int64, 0, len(oldFactIDs))
	for _, id := range oldFactIDs {
		if id <= 0 || id == newFactID || seen[id] {
			continue
		}
		seen[id] = true
		targets = append(targets, id)
	}
	if len(targets) == 0 {
		return nil, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	seq, err := bumpGraphSeqTx(ctx, tx, s.expID)
	if err != nil {
		return nil, err
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	var superseded []int64
	for _, oldID := range targets {
		var kind, curState string
		var rawPayload []byte
		err := tx.QueryRowContext(ctx, `SELECT kind, state, payload FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 FOR UPDATE`, oldID, s.expID).Scan(&kind, &curState, &rawPayload)
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("supersedes target node #%d not found in this task", oldID)
		}
		if err != nil {
			return nil, err
		}
		if kind != KindFact && kind != KindDeadEnd {
			return nil, fmt.Errorf("node #%d is %q, only fact/dead_end nodes can be superseded", oldID, kind)
		}
		if kind == KindFact && curState == StateOrigin {
			return nil, fmt.Errorf("origin fact #%d cannot be superseded", oldID)
		}

		payload := map[string]any{}
		if len(rawPayload) > 0 {
			_ = json.Unmarshal(rawPayload, &payload)
		}
		payload["superseded_by"] = newFactID
		payload["superseded_reason"] = reason
		payload["superseded_by_actor"] = by
		payload["superseded_at"] = nowStr
		updatedPayload, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}

		nextState := StateFactSuperseded
		if kind == KindDeadEnd {
			nextState = StateDeadEndSuperseded
		}
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes
SET state=$1, payload=$2, content_version=content_version+1, updated_seq=GREATEST(updated_seq, $5)
WHERE id=$3 AND exploration_id=$4`, nextState, string(jsonbClean(updatedPayload)), oldID, s.expID, seq); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, s.expID, newFactID, RelSupersedes, oldID); err != nil {
			return nil, err
		}
		staleReason := fmt.Sprintf("%s #%d 已被新事实 #%d 替代：%s", kind, oldID, newFactID, reason)
		if _, err := markWorkingDocStaleByNodeTx(ctx, tx, s.expID, oldID, staleReason); err != nil {
			return nil, err
		}
		superseded = append(superseded, oldID)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return superseded, nil
}

// SupersedeFactStandalone retires a single non-origin fact or dead_end node
// to state='superseded' with immutable audit metadata (used by Blindspot
// Challenger when retiring unverified black-box speculation or over-broad
// negative claims before opening fresh orthogonal intents).
func (s *ExplorationStore) SupersedeFactStandalone(nodeID int64, reason, by string) (*Node, error) {
	if nodeID <= 0 {
		return nil, fmt.Errorf("invalid node_id")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, fmt.Errorf("supersede reason is required")
	}
	if strings.TrimSpace(by) == "" {
		by = "challenger"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Lock explorations row BEFORE exploration_nodes to match ProveGoal /
	// addNodeContext / SupersedeFacts lock order and prevent AB-BA deadlocks.
	var expRowID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM explorations WHERE id=$1 FOR UPDATE`, s.expID).Scan(&expRowID); err != nil {
		return nil, err
	}

	var kind, curState string
	var rawPayload []byte
	err = tx.QueryRowContext(ctx, `SELECT kind, state, payload FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 FOR UPDATE`, nodeID, s.expID).Scan(&kind, &curState, &rawPayload)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("node #%d not found in this task", nodeID)
	}
	if err != nil {
		return nil, err
	}
	if kind != KindFact && kind != KindDeadEnd {
		return nil, fmt.Errorf("node #%d is %q, only fact/dead_end can be superseded", nodeID, kind)
	}
	if kind == KindFact && curState == StateOrigin {
		return nil, fmt.Errorf("origin fact #%d cannot be superseded", nodeID)
	}

	payload := map[string]any{}
	if len(rawPayload) > 0 {
		_ = json.Unmarshal(rawPayload, &payload)
	}
	payload["superseded_reason"] = reason
	payload["superseded_by_actor"] = by
	payload["superseded_at"] = time.Now().UTC().Format(time.RFC3339)
	updatedPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	seq, err := bumpGraphSeqTx(ctx, tx, s.expID)
	if err != nil {
		return nil, err
	}
	nextState := StateFactSuperseded
	if kind == KindDeadEnd {
		nextState = StateDeadEndSuperseded
	}
	node, err := scanNode(tx.QueryRowContext(ctx, `UPDATE exploration_nodes
SET state=$1, payload=$2, content_version=content_version+1, updated_seq=GREATEST(updated_seq, $5)
WHERE id=$3 AND exploration_id=$4 RETURNING `+nodeCols,
		nextState, string(jsonbClean(updatedPayload)), nodeID, s.expID, seq))
	if err != nil {
		return nil, err
	}
	staleReason := fmt.Sprintf("%s #%d 已被 %s 淘汰：%s", kind, nodeID, by, reason)
	if _, err := markWorkingDocStaleByNodeTx(ctx, tx, s.expID, nodeID, staleReason); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return node, nil
}

// RootFactImpact ranks active facts that either spawned the most downstream
// intents or fed into barren/exhausted/dead_end branches so Blindspot Challenger
// prioritizes inspecting high-leverage assumptions first.
type RootFactImpact struct {
	FactID            int64  `json:"fact_id"`
	Summary           string `json:"summary"`
	State             string `json:"state"`
	Provenance        string `json:"evidence_provenance,omitempty"`
	ProducingIntentID int64  `json:"producing_intent_id,omitempty"`
	DownstreamIntents int    `json:"downstream_intents"`
	BarrenDownstream  int    `json:"barren_downstream"`
}

// BarrenStreakReport captures graph-level stagnation metrics for automatic
// Blindspot Challenger triggering.
type BarrenStreakReport struct {
	TotalConcluded              int              `json:"total_concluded"`
	BarrenStreak                int              `json:"barren_streak"`
	FindingslessTrailing        int              `json:"findingsless_trailing"`
	RecentBarrenIntentIDs       []int64          `json:"recent_barren_intent_ids,omitempty"`
	RecentFindingslessIntentIDs []int64          `json:"recent_findingsless_intent_ids,omitempty"`
	HighImpactRootFacts         []RootFactImpact `json:"high_impact_root_facts,omitempty"`
}

// ComputeBarrenStreak evaluates trailing concluded intents (done/exhausted/blocked)
// that produced neither a finding nor a confirmed non-triage positive fact, and
// identifies the highest-impact active facts feeding downstream branches.
func (s *ExplorationStore) ComputeBarrenStreak() (BarrenStreakReport, error) {
	var rep BarrenStreakReport
	intents, err := s.ListByKind(KindIntent, 200)
	if err != nil {
		return rep, err
	}
	facts, err := s.ListByKind(KindFact, 400)
	if err != nil {
		return rep, err
	}
	findings, err := s.ListByKind(KindFinding, 200)
	if err != nil {
		return rep, err
	}
	edges, err := s.Edges(5000)
	if err != nil {
		return rep, err
	}

	findingSet := make(map[int64]bool, len(findings))
	for _, f := range findings {
		if f != nil && f.State != "dismissed" {
			findingSet[f.ID] = true
		}
	}
	factByID := make(map[int64]*Node, len(facts))
	breakthroughFactSet := make(map[int64]bool, len(facts))
	for _, f := range facts {
		if f == nil {
			continue
		}
		factByID[f.ID] = f
		if f.State == StateFactConfirmed {
			var p map[string]any
			if json.Unmarshal(f.Payload, &p) == nil && isBreakthroughFactPayload(p) {
				breakthroughFactSet[f.ID] = true
			}
		}
	}

	yieldsByIntent := make(map[int64][]int64)
	factProducer := make(map[int64]int64)
	downstreamByFact := make(map[int64][]int64)
	for _, e := range edges {
		switch e.Rel {
		case RelYields:
			yieldsByIntent[e.From] = append(yieldsByIntent[e.From], e.To)
			factProducer[e.To] = e.From
		case RelDerivedFrom:
			if _, isFact := factByID[e.From]; isFact {
				downstreamByFact[e.From] = append(downstreamByFact[e.From], e.To)
			}
		}
	}

	intentIsBarren := make(map[int64]bool, len(intents))
	intentYieldedFinding := make(map[int64]bool, len(intents))
	var concluded []*Node
	for _, it := range intents {
		if it == nil {
			continue
		}
		switch it.State {
		case "done", "exhausted", "blocked":
			concluded = append(concluded, it)
		default:
			continue
		}
		productive := false
		for _, dst := range yieldsByIntent[it.ID] {
			if findingSet[dst] {
				intentYieldedFinding[it.ID] = true
				productive = true
			} else if breakthroughFactSet[dst] {
				productive = true
			}
		}
		if !productive {
			intentIsBarren[it.ID] = true
		}
	}
	rep.TotalConcluded = len(concluded)

	// concluded is newest-first (ListByKind orders by id DESC).
	for _, it := range concluded {
		if !intentIsBarren[it.ID] {
			break
		}
		rep.BarrenStreak++
		if len(rep.RecentBarrenIntentIDs) < 8 {
			rep.RecentBarrenIntentIDs = append(rep.RecentBarrenIntentIDs, it.ID)
		}
	}
	for _, it := range concluded {
		if intentYieldedFinding[it.ID] {
			break
		}
		rep.FindingslessTrailing++
		if len(rep.RecentFindingslessIntentIDs) < 8 {
			rep.RecentFindingslessIntentIDs = append(rep.RecentFindingslessIntentIDs, it.ID)
		}
	}

	// Rank active non-origin facts by downstream intent count and barren fanout.
	var impacts []RootFactImpact
	for _, f := range facts {
		if f == nil || f.State == StateOrigin || f.State == StateFactRetracted || f.State == StateFactSuperseded {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(f.Payload, &p)
		if isTriage, _ := p["asset_triage"].(bool); isTriage {
			continue
		}
		summary, _ := p["summary"].(string)
		prov, _ := p["evidence_provenance"].(string)
		downs := downstreamByFact[f.ID]
		barrenDown := 0
		for _, did := range downs {
			if intentIsBarren[did] {
				barrenDown++
			}
		}
		if len(downs) == 0 && f.State != StateFactUnverified && f.State != StateFactDisputed {
			continue
		}
		impacts = append(impacts, RootFactImpact{
			FactID:            f.ID,
			Summary:           strings.TrimSpace(summary),
			State:             f.State,
			Provenance:        prov,
			ProducingIntentID: factProducer[f.ID],
			DownstreamIntents: len(downs),
			BarrenDownstream:  barrenDown,
		})
	}
	sort.Slice(impacts, func(i, j int) bool {
		if impacts[i].BarrenDownstream != impacts[j].BarrenDownstream {
			return impacts[i].BarrenDownstream > impacts[j].BarrenDownstream
		}
		if impacts[i].DownstreamIntents != impacts[j].DownstreamIntents {
			return impacts[i].DownstreamIntents > impacts[j].DownstreamIntents
		}
		return impacts[i].FactID > impacts[j].FactID
	})
	if len(impacts) > 6 {
		impacts = impacts[:6]
	}
	rep.HighImpactRootFacts = impacts
	return rep, nil
}

// isBreakthroughFactPayload distinguishes genuinely high-leverage exploitation,
// credential, or access-control breakthrough primitives from routine recon,
// negative probe conclusions, restatements, or next-step plans so mundane or
// failed-check observation facts do not silently reset barren_streak and starve
// the Blindspot Challenger.
func isBreakthroughFactPayload(p map[string]any) bool {
	if len(p) == 0 {
		return false
	}
	if isTriage, _ := p["asset_triage"].(bool); isTriage {
		return false
	}
	if conf, _ := p["confidence"].(string); strings.EqualFold(conf, "inferred") {
		return false
	}
	if bt, _ := p["breakthrough"].(bool); bt {
		return true
	}
	if prim, _ := p["primitive"].(string); strings.TrimSpace(prim) != "" && !strings.EqualFold(strings.TrimSpace(prim), "none") {
		return true
	}
	summary, _ := p["summary"].(string)
	detail, _ := p["detail"].(string)
	combined := strings.ToLower(strings.TrimSpace(summary + "\n" + detail))
	if combined == "" {
		return false
	}
	clauses := splitFactClauses(combined)
	for _, clause := range clauses {
		if clauseIsNonBreakthrough(clause) {
			continue
		}
		if clauseHasDirectBreakthrough(clause) {
			return true
		}
		if clauseHasGatedClassBreakthrough(clause) {
			return true
		}
	}
	return false
}

func splitFactClauses(s string) []string {
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '\n' || r == '。' || r == '；' || r == ';'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func clauseIsNonBreakthrough(clause string) bool {
	for _, neg := range []string{
		"无漏洞", "未发现漏洞", "未发现", "未复现", "不可利用", "占位符", "placeholder",
		"not vulnerable", "false positive", "误报", "仅空列表", "全403", "全 403",
		"被拦截", "均返回", "无果", "未命中", "无效", "未见", "未触发", "未成功",
		"未出现", "失败", "证伪", "被拒绝", "被过滤", "已过滤", "被阻断", "不成立",
		"不存在", "无差异", "无异常", "无变化", "无回显", "无注入", "无绕过", "无越权",
		"未突破", "0 命中", "0命中", "0 个命中", "无法", "未能", "未实现", "未获得",
		"下一步", "建议", "待测", "待验证", "后续", "如需", "不排除", "疑似",
		"猜测", "尝试", "准备", "目标：", "通道复核", "仍有效", "原语复现", "此前已",
		"dead_end", "dead end", "not injectable", "no hit", "no diff", "no bypass",
		"failed", "blocked", "filtered", "rejected", "unable to", "cannot",
		"0 hits", "0 matches", "next step", "suggest", "hypothesis", "attempt",
	} {
		if strings.Contains(clause, neg) {
			return true
		}
	}
	return false
}

func clauseHasDirectBreakthrough(clause string) bool {
	for _, sig := range []string{
		"越权", "未授权访问", "任意文件读取", "任意文件下载", "命令执行", "代码执行",
		"注入成功", "绕过成功", "提权成功", "凭据泄露", "令牌泄露", "密钥泄露",
		"token泄露", "token 泄露", "源码泄露", "账号接管", "管理员权限",
		"跨租户读取", "跨租户修改",
		"auth bypass", "authentication bypass", "authorization bypass",
		"account takeover", "privilege escalation",
		"leaked token", "leaked secret", "leaked credential", "leaked key",
		"valid credential", "x-auth-token", "revocation code", "private key",
		"aws_secret", "admin access",
	} {
		if strings.Contains(clause, sig) {
			return true
		}
	}
	return false
}

func clauseHasGatedClassBreakthrough(clause string) bool {
	hasClass := false
	for _, cls := range []string{
		"sql注入", "sql 注入", "ssrf", "sqli", "sql injection", "rce",
		"command injection", "lfi", "path traversal", "xss", "xxe", "ssti",
		"idor", "bola", "bfla", "csrf bypass", "绕过", "提权", "接管",
	} {
		if strings.Contains(clause, cls) {
			hasClass = true
			break
		}
	}
	if !hasClass {
		return false
	}
	for _, verb := range []string{
		"证实", "实锤", "确认存在", "成功", "触发", "获取", "读取到", "泄露",
		"命中", "可利用", "已复现", "打通", "confirmed", "verified", "exploited",
		"succeeded", "triggered", "extracted", "obtained", "dumped", "bypassed",
	} {
		if strings.Contains(clause, verb) {
			return true
		}
	}
	return false
}

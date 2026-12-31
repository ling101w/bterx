package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ApplyFactRetractionPayload appends an immutable revision entry to a fact
// payload without deleting original content (summary/detail/evidence) or
// overwriting prior retraction reasons. It preserves the original initial state
// in `original_state`, appends each transition to `retraction_history`, and
// updates `retraction` to point to the latest entry for backward compatibility.
func ApplyFactRetractionPayload(rawPayload []byte, curState, newState, reason, by string, evidenceActivityID int64, now time.Time) ([]byte, map[string]any, int, error) {
	if newState != StateFactRetracted && newState != StateFactDisputed {
		return nil, nil, 0, fmt.Errorf("invalid fact state %q: must be %q or %q", newState, StateFactRetracted, StateFactDisputed)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, nil, 0, fmt.Errorf("retraction reason is required")
	}
	if strings.TrimSpace(by) == "" {
		by = "supervisor"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	payload := map[string]any{}
	if len(rawPayload) > 0 {
		_ = json.Unmarshal(rawPayload, &payload)
	}
	if _, hasOrig := payload["original_state"]; !hasOrig && strings.TrimSpace(curState) != "" {
		payload["original_state"] = curState
	}

	var history []any
	if existing, ok := payload["retraction_history"].([]any); ok && len(existing) > 0 {
		history = append(history, existing...)
	} else if prev, ok := payload["retraction"].(map[string]any); ok && len(prev) > 0 {
		// Migrate legacy single-slot retraction into history before appending.
		history = append(history, prev)
	}

	entry := map[string]any{
		"seq":        len(history) + 1,
		"state":      newState,
		"reason":     reason,
		"by":         by,
		"prev_state": curState,
		"at":         now.UTC().Format(time.RFC3339),
	}
	if evidenceActivityID > 0 {
		entry["evidence_activity_id"] = evidenceActivityID
	}
	history = append(history, entry)
	payload["retraction_history"] = history
	payload["retraction"] = entry

	updatedPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, 0, err
	}
	return jsonbClean(updatedPayload), entry, len(history), nil
}

// RetractFact marks a non-origin fact node as retracted or disputed and appends
// structured revision provenance inside its payload without deleting the node or
// overwriting prior revision history.
func (s *ExplorationStore) RetractFact(factID int64, state, reason, by string, evidenceActivityID int64) (*Node, error) {
	if factID <= 0 {
		return nil, fmt.Errorf("invalid fact_id")
	}
	if state != StateFactRetracted && state != StateFactDisputed {
		return nil, fmt.Errorf("invalid fact state %q: must be %q or %q", state, StateFactRetracted, StateFactDisputed)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, fmt.Errorf("retraction reason is required")
	}
	if strings.TrimSpace(by) == "" {
		by = "supervisor"
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Lock explorations row BEFORE exploration_nodes to match ProveGoal /
	// addNodeContext / SupersedeFacts lock order and prevent AB-BA deadlocks.
	var expRowID int64
	if err := tx.QueryRow(`SELECT id FROM explorations WHERE id=$1 FOR UPDATE`, s.expID).Scan(&expRowID); err != nil {
		return nil, err
	}

	var kind, curState string
	var rawPayload []byte
	err = tx.QueryRow(`SELECT kind, state, payload FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 FOR UPDATE`, factID, s.expID).Scan(&kind, &curState, &rawPayload)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("fact #%d not found in this task", factID)
	}
	if err != nil {
		return nil, err
	}
	if kind != KindFact {
		return nil, fmt.Errorf("node #%d is %q, not a fact", factID, kind)
	}
	if curState == StateOrigin {
		return nil, fmt.Errorf("origin fact #%d cannot be retracted", factID)
	}

	updatedPayload, _, _, err := ApplyFactRetractionPayload(rawPayload, curState, state, reason, by, evidenceActivityID, time.Now().UTC())
	if err != nil {
		return nil, err
	}

	seq, err := bumpGraphSeqTx(context.Background(), tx, s.expID)
	if err != nil {
		return nil, err
	}

	node, err := scanNode(tx.QueryRow(`UPDATE exploration_nodes
SET state=$1, payload=$2, content_version=content_version+1, updated_seq=GREATEST(updated_seq, $5)
WHERE id=$3 AND exploration_id=$4
RETURNING `+nodeCols, state, string(updatedPayload), factID, s.expID, seq))
	if err != nil {
		return nil, err
	}
	staleReason := fmt.Sprintf("fact #%d 已标记 %s：%s", factID, state, reason)
	if _, err := markWorkingDocStaleByNodeTx(context.Background(), tx, s.expID, factID, staleReason); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return node, nil
}

// DependentActiveIntents returns all downstream intent nodes (open, running, or
// paused) reachable from rootNodeID along derived_from / yields edges within this
// exploration. Used by supervisor_retract_fact to cascade-stop intents built on a
// retracted hallucination.
func (s *ExplorationStore) DependentActiveIntents(rootNodeID int64) ([]*Node, error) {
	if rootNodeID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`
WITH RECURSIVE downstream(id, depth) AS (
	SELECT dst_id, 1
	FROM exploration_edges
	WHERE exploration_id=$1 AND src_id=$2 AND rel IN ('derived_from', 'yields')
	UNION
	SELECT e.dst_id, d.depth + 1
	FROM exploration_edges e
	JOIN downstream d ON e.src_id = d.id
	WHERE e.exploration_id=$1 AND e.rel IN ('derived_from', 'yields') AND d.depth < 12
)
SELECT `+nodeCols+`
FROM exploration_nodes
WHERE exploration_id=$1
  AND kind='intent'
  AND state IN ('open', 'running', 'paused')
  AND id IN (SELECT id FROM downstream)
ORDER BY id ASC`, s.expID, rootNodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// SetIntentStopReason records a concise stop-loss reason on an intent node's
// delete_reason column (without changing its state) so subsequent planner rounds
// see why an intent was stopped and avoid re-dispatching the same dead end.
func (s *ExplorationStore) SetIntentStopReason(intentID int64, reason string) error {
	reason = strings.TrimSpace(reason)
	if intentID <= 0 || reason == "" {
		return nil
	}
	_, err := s.db.Exec(`UPDATE exploration_nodes
SET delete_reason=$1, content_version=content_version+1
WHERE id=$2 AND exploration_id=$3 AND kind='intent'`, utf8Clean(reason), intentID, s.expID)
	return err
}

// AssetNotesForAssets returns recent active asset-scoped notes/pitfalls anchored
// to any of assetIDs within this exploration. Retracted, disputed, unverified, and
// origin nodes are excluded so workers only receive verified, live asset intel.
func (s *ExplorationStore) AssetNotesForAssets(assetIDs []int64, limit int) ([]*Node, error) {
	if len(assetIDs) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 8
	}
	args := make([]any, 0, len(assetIDs)+2)
	args = append(args, s.expID)
	marks := make([]string, 0, len(assetIDs))
	for _, id := range assetIDs {
		args = append(args, id)
		marks = append(marks, "$"+fmt.Sprint(len(args)))
	}
	args = append(args, limit)
	limitPlaceholder := "$" + fmt.Sprint(len(args))
	rows, err := s.db.Query(`
SELECT `+nodeCols+`
FROM exploration_nodes n
WHERE n.exploration_id=$1
  AND n.kind='fact'
  AND n.state='confirmed'
  AND COALESCE(n.payload->>'asset_triage', '') <> 'true'
  AND (
    COALESCE(n.payload->>'asset_note', '') = 'true'
    OR n.origin = 'supervisor'
  )
  AND EXISTS (
    SELECT 1 FROM exploration_anchors a
    WHERE a.node_id = n.id AND a.asset_id IN (`+strings.Join(marks, ",")+`)
  )
ORDER BY n.id DESC
LIMIT `+limitPlaceholder, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	nodes, err := scanNodes(rows)
	if err != nil || len(nodes) == 0 {
		return nodes, err
	}
	ids := make([]int64, len(nodes))
	for i, n := range nodes {
		ids[i] = n.ID
	}
	if anchors, err := s.NodeAnchors(ids); err == nil {
		for _, n := range nodes {
			n.Anchors = anchors[n.ID]
		}
	}
	return nodes, nil
}

// NodeAnchors loads asset anchor IDs for the given exploration node IDs.
func (s *ExplorationStore) NodeAnchors(nodeIDs []int64) (map[int64][]int64, error) {
	if len(nodeIDs) == 0 {
		return map[int64][]int64{}, nil
	}
	args := make([]any, 0, len(nodeIDs)+1)
	args = append(args, s.expID)
	marks := make([]string, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		args = append(args, id)
		marks = append(marks, "$"+fmt.Sprint(len(args)))
	}
	rows, err := s.db.Query(`
SELECT a.node_id, a.asset_id
FROM exploration_anchors a
JOIN exploration_nodes n ON n.id = a.node_id
WHERE n.exploration_id = $1 AND a.node_id IN (`+strings.Join(marks, ",")+`)
ORDER BY a.node_id, a.asset_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64][]int64, len(nodeIDs))
	for rows.Next() {
		var nid, aid int64
		if err := rows.Scan(&nid, &aid); err != nil {
			return nil, err
		}
		out[nid] = append(out[nid], aid)
	}
	return out, rows.Err()
}

// VerifyActivityBelongsToExploration checks whether activityID exists inside this
// exploration and returns its summary record (nil if absent).
func (s *ExplorationStore) VerifyActivityBelongsToExploration(activityID int64) (*Activity, error) {
	if activityID <= 0 {
		return nil, nil
	}
	var a Activity
	var nodeID sql.NullInt64
	var tool sql.NullString
	var summary sql.NullString
	err := s.db.QueryRow(`
SELECT id, node_id, COALESCE(worker,''), COALESCE(kind,''), tool, is_error, summary, created_at
FROM activity
WHERE id=$1 AND exploration_id=$2`, activityID, s.expID).Scan(
		&a.ID, &nodeID, &a.Worker, &a.Kind, &tool, &a.IsError, &summary, &a.CreatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if nodeID.Valid {
		v := nodeID.Int64
		a.NodeID = &v
	}
	a.Tool = tool.String
	a.Summary = summary.String
	return &a, nil
}

// GetActivityWithDetail returns one activity row including its full Detail body
// for bounded supervisor drill-down (nil if absent in this exploration).
func (s *ExplorationStore) GetActivityWithDetail(activityID int64) (*Activity, error) {
	if activityID <= 0 {
		return nil, nil
	}
	var a Activity
	var nodeID sql.NullInt64
	var tool, summary, detail sql.NullString
	err := s.db.QueryRow(`
SELECT id, node_id, COALESCE(worker,''), COALESCE(kind,''), tool, is_error, summary, detail, created_at
FROM activity
WHERE id=$1 AND exploration_id=$2`, activityID, s.expID).Scan(
		&a.ID, &nodeID, &a.Worker, &a.Kind, &tool, &a.IsError, &summary, &detail, &a.CreatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if nodeID.Valid {
		v := nodeID.Int64
		a.NodeID = &v
	}
	a.Tool = tool.String
	a.Summary = summary.String
	a.Detail = detail.String
	return &a, nil
}

// AssetTriage holds Planner's semantic SRC value rating for one asset within a
// task exploration (persisted as an in-place updated fact node with
// payload.asset_triage=true so restarts preserve ratings with zero schema churn).
type AssetTriage struct {
	AssetID   int64  `json:"asset_id"`
	Tier      string `json:"tier"` // S | A | B | C | ignore
	Reason    string `json:"reason,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// UpsertAssetTriage records or updates Planner's semantic value tier for assetID
// inside this exploration. Re-rating the same asset updates its existing triage
// node in-place rather than bloating exploration_nodes.
func (s *ExplorationStore) UpsertAssetTriage(assetID int64, tier, reason, by string) (int64, error) {
	if s == nil || s.db == nil || s.expID <= 0 {
		return 0, fmt.Errorf("exploration store unavailable")
	}
	if assetID <= 0 {
		return 0, fmt.Errorf("invalid asset_id")
	}
	tier = strings.TrimSpace(tier)
	if tier == "" {
		return 0, fmt.Errorf("tier is required")
	}
	if strings.TrimSpace(by) == "" {
		by = "planner"
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	payload := map[string]any{
		"asset_triage": true,
		"asset_id":     assetID,
		"tier":         tier,
		"summary":      fmt.Sprintf("[triage:%s] asset #%d %s", tier, assetID, strings.TrimSpace(reason)),
		"updated_at":   nowStr,
		"by":           by,
	}
	if r := strings.TrimSpace(reason); r != "" {
		payload["reason"] = r
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	raw = jsonbClean(raw)

	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var existingID int64
	err = tx.QueryRow(`SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact'
  AND COALESCE(payload->>'asset_triage','')='true'
  AND payload->>'asset_id'=$2
ORDER BY id DESC LIMIT 1 FOR UPDATE`, s.expID, fmt.Sprint(assetID)).Scan(&existingID)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	if existingID > 0 {
		if _, err := tx.Exec(`UPDATE exploration_nodes
SET payload=$1, state=$2, content_version=content_version+1
WHERE id=$3 AND exploration_id=$4`, string(raw), StateFactConfirmed, existingID, s.expID); err != nil {
			return 0, err
		}
		if err := tx.Commit(); err != nil {
			return 0, err
		}
		return existingID, nil
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return s.AddNode(KindFact, payload, 1, StateFactConfirmed, by, []int64{assetID})
}

// AssetTriageMap loads all Planner semantic asset ratings in this exploration.
func (s *ExplorationStore) AssetTriageMap() (map[int64]AssetTriage, error) {
	out := map[int64]AssetTriage{}
	if s == nil || s.db == nil || s.expID <= 0 {
		return out, nil
	}
	rows, err := s.db.Query(`SELECT payload FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND state='confirmed'
  AND COALESCE(payload->>'asset_triage','')='true'
ORDER BY id ASC`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var p struct {
			AssetID   int64  `json:"asset_id"`
			Tier      string `json:"tier"`
			Reason    string `json:"reason"`
			UpdatedAt string `json:"updated_at"`
		}
		if json.Unmarshal(raw, &p) == nil && p.AssetID > 0 && strings.TrimSpace(p.Tier) != "" {
			out[p.AssetID] = AssetTriage{
				AssetID:   p.AssetID,
				Tier:      p.Tier,
				Reason:    p.Reason,
				UpdatedAt: p.UpdatedAt,
			}
		}
	}
	return out, rows.Err()
}

// MergeIntentRuntimeMeta persists runtime scheduling counters (such as
// watchdog_restarts, lease_renewals, check_in_count) into the intent node's
// JSONB payload under "_runtime" so process restarts keep durable accounting.
func (s *ExplorationStore) MergeIntentRuntimeMeta(intentID int64, patch map[string]any) error {
	if s == nil || s.db == nil || s.expID <= 0 || intentID <= 0 || len(patch) == 0 {
		return nil
	}
	raw, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	raw = jsonbClean(raw)
	_, err = s.db.Exec(`UPDATE exploration_nodes
SET payload = jsonb_set(
	COALESCE(payload, '{}'::jsonb),
	'{_runtime}',
	COALESCE(payload->'_runtime', '{}'::jsonb) || $1::jsonb,
	true
)
WHERE id=$2 AND exploration_id=$3 AND kind='intent'`, string(raw), intentID, s.expID)
	return err
}

// IntentRuntimeInt reads an integer runtime counter stored under
// intent.Payload._runtime.<key>. Returns 0 when absent or unparseable.
func IntentRuntimeInt(node *Node, key string) int {
	if node == nil || len(node.Payload) == 0 || key == "" {
		return 0
	}
	var p struct {
		Runtime map[string]json.RawMessage `json:"_runtime"`
	}
	if json.Unmarshal(node.Payload, &p) != nil || len(p.Runtime) == 0 {
		return 0
	}
	raw, ok := p.Runtime[key]
	if !ok || len(raw) == 0 {
		return 0
	}
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	return 0
}

// SetNodeVerification persists a structured deterministic verification verdict
// under exploration_nodes.payload.verification for a finding or fact node.
func (s *ExplorationStore) SetNodeVerification(nodeID int64, verdict any) error {
	if s == nil || s.db == nil || nodeID <= 0 || verdict == nil {
		return nil
	}
	raw, err := json.Marshal(verdict)
	if err != nil {
		return err
	}
	raw = jsonbClean(raw)
	_, err = s.db.Exec(`UPDATE exploration_nodes
SET payload = jsonb_set(
	COALESCE(payload, '{}'::jsonb),
	'{verification}',
	$1::jsonb,
	true
)
WHERE id=$2 AND exploration_id=$3`, string(raw), nodeID, s.expID)
	return err
}

// RecentWorkerActivities returns the latest bounded non-empty worker activities
// for background read-only synthesis (Dreamer).
func (s *ExplorationStore) RecentWorkerActivities(limit int) ([]Activity, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 40 {
		limit = 24
	}
	rows, err := s.db.Query(`
SELECT id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(summary,''), COALESCE(detail,''), created_at
FROM activity
WHERE exploration_id=$1
  AND COALESCE(worker,'') NOT IN ('', 'planner', 'watchdog', 'dreamer')
  AND COALESCE(kind,'') IN ('tool_result', 'text', 'result')
  AND (COALESCE(summary,'') <> '' OR COALESCE(detail,'') <> '')
ORDER BY id DESC
LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Activity
	for rows.Next() {
		var a Activity
		var nodeID sql.NullInt64
		if err := rows.Scan(&a.ID, &nodeID, &a.Worker, &a.Kind, &a.Tool, &a.IsError, &a.Summary, &a.Detail, &a.CreatedAt); err != nil {
			return nil, err
		}
		if nodeID.Valid {
			v := nodeID.Int64
			a.NodeID = &v
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// EscalateIntentModel updates an existing intent in-place with a new
// pinned_profile_id and records a terminal_only handoff marker so the strong
// model receives only objective terminal/tool outputs and workspace files
// without being biased by the previous weaker model's subjective JSON/workpad.
func (s *ExplorationStore) EscalateIntentModel(intentID, targetProfileID int64, reason string) (prevProfileID int64, state string, err error) {
	if s == nil || s.db == nil || intentID <= 0 || targetProfileID <= 0 {
		return 0, "", fmt.Errorf("intent_id 与 target_profile_id 必须为正整数")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, "", err
	}
	defer tx.Rollback()

	var expRowID int64
	if err := tx.QueryRow(`SELECT id FROM explorations WHERE id=$1 FOR UPDATE`, s.expID).Scan(&expRowID); err != nil {
		return 0, "", err
	}
	var rawPayload []byte
	err = tx.QueryRow(`SELECT state, payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, intentID, s.expID).Scan(&state, &rawPayload)
	if err == sql.ErrNoRows {
		return 0, "", fmt.Errorf("意图 #%d 不存在", intentID)
	}
	if err != nil {
		return 0, "", err
	}
	switch state {
	case "open", "running", "exhausted", "blocked", "stopped", "paused":
	default:
		return 0, state, fmt.Errorf("意图 #%d 当前状态为 %s，无法原地升档接力", intentID, state)
	}
	var payload map[string]any
	if len(rawPayload) > 0 {
		_ = json.Unmarshal(rawPayload, &payload)
	}
	if payload == nil {
		payload = map[string]any{}
	}
	if v, ok := payload["pinned_profile_id"]; ok && v != nil {
		switch n := v.(type) {
		case float64:
			prevProfileID = int64(n)
		case int64:
			prevProfileID = n
		}
	}
	if prevProfileID > 0 && prevProfileID == targetProfileID {
		return prevProfileID, state, fmt.Errorf("意图 #%d 当前已锁定配置 #%d，禁止同配置原地重复升档；若需纠偏请调 steer_work，或改选更强模型配置", intentID, targetProfileID)
	}
	prevEscCount := 0
	var prevToProfile int64
	if hm, ok := payload["_handoff"].(map[string]any); ok && hm != nil {
		switch n := hm["escalation_count"].(type) {
		case float64:
			prevEscCount = int(n)
		case int:
			prevEscCount = n
		}
		if prevEscCount == 0 {
			if to, ok := hm["escalated_to_profile"].(float64); ok && to > 0 {
				prevEscCount = 1
				prevToProfile = int64(to)
			}
		} else if to, ok := hm["escalated_to_profile"].(float64); ok && to > 0 {
			prevToProfile = int64(to)
		}
	}
	// Cap in-place escalations to 1 per intent unless the previous escalated
	// profile became blocked (e.g. quota circuit breaker) and needs recovery.
	if prevEscCount >= 1 && state != "blocked" {
		return prevProfileID, state, fmt.Errorf("意图 #%d 已执行过原地升档（profile #%d -> #%d），单意图最多升档 1 次；若仍未突破请 kill_work 止损并在 <planner_memo> 标 PARKED 换正交面", intentID, prevProfileID, prevToProfile)
	}
	payload["pinned_profile_id"] = targetProfileID
	if r := strings.TrimSpace(reason); r != "" {
		payload["model_reason"] = r
	}
	payload["_handoff"] = map[string]any{
		"terminal_only":          true,
		"escalation_count":       prevEscCount + 1,
		"escalated_from_profile": prevProfileID,
		"escalated_to_profile":   targetProfileID,
		"reason":                 strings.TrimSpace(reason),
		"escalated_at":           time.Now().Unix(),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, "", err
	}
	raw = jsonbClean(raw)
	seq, err := bumpGraphSeqTx(context.Background(), tx, s.expID)
	if err != nil {
		return 0, "", err
	}
	if _, err := tx.Exec(
		`UPDATE exploration_nodes SET payload=$1::jsonb, content_version=content_version+1, updated_seq=GREATEST(updated_seq, $4) WHERE id=$2 AND exploration_id=$3 AND kind='intent'`,
		string(raw), intentID, s.expID, seq,
	); err != nil {
		return 0, "", err
	}
	if err := tx.Commit(); err != nil {
		return 0, "", err
	}
	return prevProfileID, state, nil
}

// RecentIntentToolResults returns ONLY objective raw tool execution outputs
// (kind='tool_result') for intentID, excluding subjective model-authored prose
// tools (update_workpad / record_fact / record_intelligence / TodoWrite) so an
// escalated strong model relies strictly on raw terminal/tool truth.
func (s *ExplorationStore) RecentIntentToolResults(intentID int64, limit int) ([]Activity, error) {
	if s == nil || s.db == nil || intentID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 32 {
		limit = 16
	}
	rows, err := s.db.Query(`
SELECT id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(summary,''), COALESCE(detail,''), created_at
FROM activity
WHERE exploration_id=$1
  AND node_id=$2
  AND kind='tool_result'
  AND COALESCE(tool,'') NOT IN ('update_workpad', 'record_fact', 'record_intelligence', 'TodoWrite', 'report_finding')
ORDER BY id DESC
LIMIT $3`, s.expID, intentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rev []Activity
	for rows.Next() {
		var a Activity
		var nid sql.NullInt64
		if err := rows.Scan(&a.ID, &nid, &a.Worker, &a.Kind, &a.Tool, &a.IsError, &a.Summary, &a.Detail, &a.CreatedAt); err != nil {
			return nil, err
		}
		if nid.Valid {
			v := nid.Int64
			a.NodeID = &v
		}
		rev = append(rev, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Reverse to chronological order for natural reading by the strong model.
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, nil
}

// LatestResultSummaries returns each intent's latest worker final conclusion
// (kind='result') in one batched query for graph_overview.recent_done_intents.
func (s *ExplorationStore) LatestResultSummaries(intentIDs []int64) (map[int64]string, error) {
	if s == nil || s.db == nil || len(intentIDs) == 0 {
		return nil, nil
	}
	args := make([]any, 0, len(intentIDs)+1)
	args = append(args, s.expID)
	marks := make([]string, len(intentIDs))
	for i, id := range intentIDs {
		args = append(args, id)
		marks[i] = fmt.Sprintf("$%d", i+2)
	}
	rows, err := s.db.Query(`
SELECT DISTINCT ON (node_id) node_id, COALESCE(NULLIF(summary,''), detail, '')
FROM activity
WHERE exploration_id=$1
  AND node_id IN (`+strings.Join(marks, ",")+`)
  AND kind='result'
ORDER BY node_id, id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]string, len(intentIDs))
	for rows.Next() {
		var nid int64
		var text string
		if err := rows.Scan(&nid, &text); err != nil {
			return nil, err
		}
		if t := strings.TrimSpace(text); t != "" {
			out[nid] = t
		}
	}
	return out, rows.Err()
}

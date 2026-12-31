package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Working Document section constants (ADR-008 / CHG-044).
const (
	WDocSecUnderstanding = "understanding"
	WDocSecHypothesis    = "hypothesis"
	WDocSecDecision      = "decision"
	WDocSecOpenQuestion  = "open_question"
)

// Orthogonal business lifecycle statuses (strictly independent of Validity).
const (
	WDocStatusActive    = "active"
	WDocStatusOpen      = "open"
	WDocStatusSupported = "supported"
	WDocStatusWeakened  = "weakened"
	WDocStatusRefuted   = "refuted"
	WDocStatusParked    = "parked"
	WDocStatusRevoked   = "revoked"
	WDocStatusResolved  = "resolved"
	WDocStatusArchived  = "archived"
)

// Orthogonal truth-maintenance validity states (managed by Graph / Runtime).
const (
	WDocValidityValid       = "valid"
	WDocValidityNeedsReview = "needs_review"
	WDocValidityStale       = "stale"
)

// ErrWorkingDocRevisionConflict is returned when an optimistic-lock patch
// targets a stale document revision.
type ErrWorkingDocRevisionConflict struct {
	Expected int64
	Actual   int64
}

func (e *ErrWorkingDocRevisionConflict) Error() string {
	return fmt.Sprintf("working document revision conflict: expected=%d, actual=%d (reload latest revision from context and retry)", e.Expected, e.Actual)
}

// WorkingDocEntryBody holds optional section-specific structured attributes.
type WorkingDocEntryBody struct {
	Reason     string  `json:"reason,omitempty"`
	OpposeRefs []int64 `json:"oppose_refs,omitempty"`
	Missing    string  `json:"missing,omitempty"`
	ReopenWhen string  `json:"reopen_when,omitempty"`
	IfFound    string  `json:"if_found,omitempty"`
	Note       string  `json:"note,omitempty"`
}

// WorkingDocEntry is one persisted cognitive/decision record inside Storage.
type WorkingDocEntry struct {
	ID          int64               `json:"id"`
	TaskID      int64               `json:"task_id"`
	Key         string              `json:"key"`
	Section     string              `json:"section"`
	Status      string              `json:"status"`   // orthogonal business status
	Validity    string              `json:"validity"` // orthogonal truth validity
	Summary     string              `json:"summary"`
	Body        WorkingDocEntryBody `json:"body,omitempty"`
	RefNodeIDs  []int64             `json:"ref_node_ids,omitempty"`
	StaleReason string              `json:"stale_reason,omitempty"`
	Revision    int64               `json:"revision"`
	CreatedAt   time.Time           `json:"created_at"`
	UpdatedAt   time.Time           `json:"updated_at"`
}

// WorkingDocument represents the task's persisted cognitive document header
// plus its current Working Set (non-archived entries) and storage totals.
type WorkingDocument struct {
	TaskID        int64             `json:"task_id"`
	Revision      int64             `json:"revision"`
	GraphSeq      int64             `json:"graph_seq"`
	UpdatedAt     time.Time         `json:"updated_at,omitempty"`
	Entries       []WorkingDocEntry `json:"entries"`
	ArchivedCount int               `json:"archived_count"`
}

// WorkingDocPatchOp is one atomic operation inside update_working_doc.
type WorkingDocPatchOp struct {
	Op         string  `json:"op"` // upsert | set_status | ack_valid | archive
	Section    string  `json:"section,omitempty"`
	Key        string  `json:"key,omitempty"`
	Status     string  `json:"status,omitempty"`
	Summary    string  `json:"summary,omitempty"`
	Reason     string  `json:"reason,omitempty"`
	RefNodeIDs []int64 `json:"ref_node_ids,omitempty"`
	OpposeRefs []int64 `json:"oppose_refs,omitempty"`
	Missing    string  `json:"missing,omitempty"`
	ReopenWhen string  `json:"reopen_when,omitempty"`
	IfFound    string  `json:"if_found,omitempty"`
	Note       string  `json:"note,omitempty"`
}

// WorkingDocPatchRequest carries an optimistic-locked batch of patch ops.
type WorkingDocPatchRequest struct {
	BaseRevision *int64              `json:"base_revision,omitempty"`
	Ops          []WorkingDocPatchOp `json:"ops"`
}

// WorkingDocPatchResult summarizes the committed patch for immediate tool feedback.
type WorkingDocPatchResult struct {
	Revision         int64    `json:"revision"`
	GraphSeq         int64    `json:"graph_seq"`
	AppliedKeys      []string `json:"applied_keys"`
	Warnings         []string `json:"warnings,omitempty"`
	NeedsReviewCount int      `json:"needs_review_count"`
	WorkingSetCount  int      `json:"working_set_count"`
}

var (
	wdocValidStatusBySection = map[string]map[string]bool{
		WDocSecUnderstanding: {
			WDocStatusActive:   true,
			WDocStatusArchived: true,
		},
		WDocSecHypothesis: {
			WDocStatusOpen:      true,
			WDocStatusSupported: true,
			WDocStatusWeakened:  true,
			WDocStatusRefuted:   true,
			WDocStatusArchived:  true,
		},
		WDocSecDecision: {
			WDocStatusActive:   true,
			WDocStatusParked:   true,
			WDocStatusRevoked:  true,
			WDocStatusArchived: true,
		},
		WDocSecOpenQuestion: {
			WDocStatusOpen:     true,
			WDocStatusResolved: true,
			WDocStatusArchived: true,
		},
	}
	wdocDefaultStatusBySection = map[string]string{
		WDocSecUnderstanding: WDocStatusActive,
		WDocSecHypothesis:    WDocStatusOpen,
		WDocSecDecision:      WDocStatusActive,
		WDocSecOpenQuestion:  WDocStatusOpen,
	}
	wdocPrefixBySection = map[string]string{
		WDocSecUnderstanding: "U",
		WDocSecHypothesis:    "H",
		WDocSecDecision:      "D",
		WDocSecOpenQuestion:  "Q",
	}
	wdocChronoLogRe = regexp.MustCompile(`(?i)(先完成|随后完成|接着执行|又执行了|然后完成|刚刚完成|已完成.*随后|步骤\s*1.*步骤\s*2|step\s*1.*step\s*2|first\s+completed.*then)`)
)

func normalizeWDocSection(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case WDocSecUnderstanding, "understandings":
		return WDocSecUnderstanding, nil
	case WDocSecHypothesis, "hypotheses":
		return WDocSecHypothesis, nil
	case WDocSecDecision, "decisions":
		return WDocSecDecision, nil
	case WDocSecOpenQuestion, "open_questions", "question", "questions":
		return WDocSecOpenQuestion, nil
	default:
		return "", fmt.Errorf("invalid section %q: must be one of understanding, hypothesis, decision, open_question", raw)
	}
}

func validateWDocStatus(section, raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return wdocDefaultStatusBySection[section], nil
	}
	if s == WDocValidityNeedsReview || s == WDocValidityStale || s == WDocValidityValid {
		return "", fmt.Errorf("status %q belongs to orthogonal validity dimension, not business status", raw)
	}
	allowed := wdocValidStatusBySection[section]
	if !allowed[s] {
		keys := make([]string, 0, len(allowed))
		for k := range allowed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return "", fmt.Errorf("invalid status %q for section %q (allowed: %s)", raw, section, strings.Join(keys, ", "))
	}
	return s, nil
}

func normalizeWDocKey(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if len(s) > 24 {
		s = s[:24]
	}
	return s
}

func dedupPositiveIDs(lists ...[]int64) []int64 {
	seen := map[int64]bool{}
	out := make([]int64, 0)
	for _, list := range lists {
		for _, id := range list {
			if id > 0 && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func truncateWDocRunes(s string, maxRunes int) string {
	s = strings.TrimSpace(utf8Clean(s))
	if maxRunes <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return strings.TrimSpace(string(r[:maxRunes])) + "…"
}

func isChronologicalLogSummary(s string) bool {
	return wdocChronoLogRe.MatchString(s)
}

func extractLegacyReopenWhen(texts ...string) string {
	markers := []string{"唤醒词：", "唤醒词:", "重开条件：", "重开条件:", "reopen_when:", "reopen_when："}
	for _, raw := range texts {
		for _, m := range markers {
			idx := strings.Index(raw, m)
			if idx < 0 {
				continue
			}
			tail := strings.TrimSpace(raw[idx+len(m):])
			if sep := strings.IndexAny(tail, "|\n\r"); sep >= 0 {
				tail = strings.TrimSpace(tail[:sep])
			}
			if tail != "" {
				return truncateWDocRunes(tail, 200)
			}
		}
	}
	return ""
}

func checkParkedReopenWhen(key, sec, status, summary string, body *WorkingDocEntryBody) string {
	if sec != WDocSecDecision || status != WDocStatusParked || strings.TrimSpace(body.ReopenWhen) != "" {
		return ""
	}
	if rescued := extractLegacyReopenWhen(summary, body.Reason, body.Note); rescued != "" {
		body.ReopenWhen = rescued
		return fmt.Sprintf("%s: 已从文本兜底提取 reopen_when=%q；下次请直接填入结构化 reopen_when 参数，勿将旧 PARKED 模板写进 summary", key, rescued)
	}
	return fmt.Sprintf("%s: decision(parked) 缺少 reopen_when 唤醒关键词，自动唤醒 revisit_triggered 将不会触发；请补充 reopen_when 参数", key)
}

// LoadWorkingDocument reads the task's Working Document header, active Working
// Set (non-archived entries), and archived count from PostgreSQL.
func (d *DB) LoadWorkingDocument(ctx context.Context, taskID int64) (*WorkingDocument, error) {
	return d.loadWorkingDocument(ctx, taskID, false)
}

// LoadWorkingDocumentAll reads the full persisted Storage (including archived
// entries) for a task.
func (d *DB) LoadWorkingDocumentAll(ctx context.Context, taskID int64) (*WorkingDocument, error) {
	return d.loadWorkingDocument(ctx, taskID, true)
}

func (d *DB) loadWorkingDocument(ctx context.Context, taskID int64, includeArchived bool) (*WorkingDocument, error) {
	if d == nil || taskID <= 0 {
		return &WorkingDocument{TaskID: taskID}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	doc := &WorkingDocument{TaskID: taskID}
	err := d.QueryRowContext(ctx, `SELECT revision, graph_seq, updated_at FROM task_working_docs WHERE task_id=$1`, taskID).
		Scan(&doc.Revision, &doc.GraphSeq, &doc.UpdatedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM working_doc_entries WHERE task_id=$1 AND status='archived'`, taskID).
		Scan(&doc.ArchivedCount)

	q := `SELECT id, task_id, entry_key, section, status, validity, summary, body::text,
		COALESCE(array_to_json(ref_node_ids)::text, '[]'), stale_reason, revision, created_at, updated_at
		FROM working_doc_entries
		WHERE task_id=$1`
	if !includeArchived {
		q += ` AND status <> 'archived'`
	}
	q += ` ORDER BY updated_at DESC, id DESC`

	rows, err := d.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e WorkingDocEntry
		var bodyJSON, refsJSON string
		if err := rows.Scan(
			&e.ID, &e.TaskID, &e.Key, &e.Section, &e.Status, &e.Validity,
			&e.Summary, &bodyJSON, &refsJSON, &e.StaleReason, &e.Revision, &e.CreatedAt, &e.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if bodyJSON != "" && bodyJSON != "{}" {
			_ = json.Unmarshal([]byte(bodyJSON), &e.Body)
		}
		if refsJSON != "" && refsJSON != "[]" {
			_ = json.Unmarshal([]byte(refsJSON), &e.RefNodeIDs)
		}
		doc.Entries = append(doc.Entries, e)
	}
	return doc, rows.Err()
}

// ListWorkingDocNeedsReview returns all non-archived entries whose truth
// validity is needs_review or stale.
func (d *DB) ListWorkingDocNeedsReview(ctx context.Context, taskID int64) ([]WorkingDocEntry, error) {
	doc, err := d.LoadWorkingDocument(ctx, taskID)
	if err != nil {
		return nil, err
	}
	var out []WorkingDocEntry
	for _, e := range doc.Entries {
		if e.Validity != WDocValidityValid {
			out = append(out, e)
		}
	}
	return out, nil
}

// ListWorkingDocParkedDecisions returns all parked decision entries with a
// non-empty reopen_when condition for automatic fact-triggered wakeup.
func (d *DB) ListWorkingDocParkedDecisions(ctx context.Context, taskID int64) ([]WorkingDocEntry, error) {
	doc, err := d.LoadWorkingDocument(ctx, taskID)
	if err != nil {
		return nil, err
	}
	var out []WorkingDocEntry
	for _, e := range doc.Entries {
		if e.Section == WDocSecDecision && e.Status == WDocStatusParked && strings.TrimSpace(e.Body.ReopenWhen) != "" {
			out = append(out, e)
		}
	}
	return out, nil
}

// PatchWorkingDocument atomically applies incremental cognitive updates to a
// task's Working Document with optimistic locking and Graph node referential
// verification. Storage is unbounded: existing valid entries are never forced
// to be deleted.
func (d *DB) PatchWorkingDocument(ctx context.Context, taskID, expID int64, req WorkingDocPatchRequest) (*WorkingDocPatchResult, error) {
	if d == nil || taskID <= 0 {
		return nil, fmt.Errorf("invalid task_id")
	}
	if len(req.Ops) == 0 {
		return nil, fmt.Errorf("ops cannot be empty")
	}
	if len(req.Ops) > 20 {
		return nil, fmt.Errorf("too many ops in one patch (%d > 20)", len(req.Ops))
	}
	if ctx == nil {
		ctx = context.Background()
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `INSERT INTO task_working_docs(task_id, revision, graph_seq) VALUES ($1, 0, 0) ON CONFLICT (task_id) DO NOTHING`, taskID); err != nil {
		return nil, err
	}
	var curRev, curSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT revision, graph_seq FROM task_working_docs WHERE task_id=$1 FOR UPDATE`, taskID).
		Scan(&curRev, &curSeq); err != nil {
		return nil, err
	}
	if req.BaseRevision != nil && *req.BaseRevision != curRev {
		return nil, &ErrWorkingDocRevisionConflict{Expected: *req.BaseRevision, Actual: curRev}
	}

	// Read current graph_seq (best-effort; never acquires FOR UPDATE on explorations).
	if expID > 0 {
		var gseq int64
		if err := tx.QueryRowContext(ctx, `SELECT graph_seq FROM explorations WHERE id=$1`, expID).Scan(&gseq); err == nil && gseq > curSeq {
			curSeq = gseq
		}
	}

	// Validate all referenced graph node IDs exist in this exploration.
	var allRefs []int64
	for _, op := range req.Ops {
		allRefs = append(allRefs, op.RefNodeIDs...)
		allRefs = append(allRefs, op.OpposeRefs...)
	}
	allRefs = dedupPositiveIDs(allRefs)
	nodeStates := map[int64]struct{ kind, state string }{}
	if len(allRefs) > 0 && expID > 0 {
		rows, err := tx.QueryContext(ctx, `SELECT id, kind, state FROM exploration_nodes WHERE exploration_id=$1 AND id = ANY($2::bigint[])`, expID, allRefs)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			var k, st string
			if err := rows.Scan(&id, &k, &st); err != nil {
				rows.Close()
				return nil, err
			}
			nodeStates[id] = struct{ kind, state string }{kind: k, state: st}
		}
		rows.Close()
		var missing []string
		for _, id := range allRefs {
			if _, ok := nodeStates[id]; !ok {
				missing = append(missing, fmt.Sprintf("#%d", id))
			}
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("ref_node_ids not found in this task's graph: %s", strings.Join(missing, ", "))
		}
	}

	// Load existing entries for key lookup and auto-key allocation.
	existing := map[string]WorkingDocEntry{}
	maxNumByPrefix := map[string]int{}
	exRows, err := tx.QueryContext(ctx, `SELECT id, entry_key, section, status, validity, summary, body::text,
		COALESCE(array_to_json(ref_node_ids)::text, '[]'), stale_reason, revision
		FROM working_doc_entries WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	for exRows.Next() {
		var e WorkingDocEntry
		var bodyJSON, refsJSON string
		if err := exRows.Scan(&e.ID, &e.Key, &e.Section, &e.Status, &e.Validity, &e.Summary, &bodyJSON, &refsJSON, &e.StaleReason, &e.Revision); err != nil {
			exRows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(bodyJSON), &e.Body)
		_ = json.Unmarshal([]byte(refsJSON), &e.RefNodeIDs)
		existing[e.Key] = e
		if len(e.Key) >= 2 {
			pfx := e.Key[:1]
			if n, err := strconv.Atoi(e.Key[1:]); err == nil && n > maxNumByPrefix[pfx] {
				maxNumByPrefix[pfx] = n
			}
		}
	}
	exRows.Close()

	nextRev := curRev + 1
	var applied []string
	var warnings []string

	for idx, op := range req.Ops {
		action := strings.ToLower(strings.TrimSpace(op.Op))
		key := normalizeWDocKey(op.Key)

		switch action {
		case "upsert":
			sec, err := normalizeWDocSection(op.Section)
			if err != nil {
				if key != "" {
					if prev, ok := existing[key]; ok {
						sec = prev.Section
					} else {
						return nil, fmt.Errorf("op[%d]: %w", idx, err)
					}
				} else {
					return nil, fmt.Errorf("op[%d]: %w", idx, err)
				}
			}
			if key == "" {
				pfx := wdocPrefixBySection[sec]
				maxNumByPrefix[pfx]++
				key = fmt.Sprintf("%s%d", pfx, maxNumByPrefix[pfx])
			}
			prev, hasPrev := existing[key]
			if hasPrev && prev.Section != sec {
				return nil, fmt.Errorf("op[%d]: key %s already belongs to section %q (cannot move to %q)", idx, key, prev.Section, sec)
			}
			statusRaw := op.Status
			if strings.TrimSpace(statusRaw) == "" && hasPrev && prev.Status != WDocStatusArchived {
				statusRaw = prev.Status
			}
			status, err := validateWDocStatus(sec, statusRaw)
			if err != nil {
				return nil, fmt.Errorf("op[%d]: %w", idx, err)
			}
			summary := truncateWDocRunes(op.Summary, 320)
			if summary == "" && hasPrev {
				summary = prev.Summary
			}
			if summary == "" {
				return nil, fmt.Errorf("op[%d]: summary is required for upsert %s", idx, key)
			}
			if sec == WDocSecUnderstanding && isChronologicalLogSummary(summary) {
				warnings = append(warnings, fmt.Sprintf("%s: understanding 应表达当前系统模型与状态判断，请勿写成时间线流水账（执行过程留给 Graph/Digest）", key))
			}

			body := WorkingDocEntryBody{}
			if hasPrev {
				body = prev.Body
			}
			if strings.TrimSpace(op.Reason) != "" {
				body.Reason = truncateWDocRunes(op.Reason, 240)
			}
			if strings.TrimSpace(op.Missing) != "" {
				body.Missing = truncateWDocRunes(op.Missing, 200)
			}
			if strings.TrimSpace(op.ReopenWhen) != "" {
				body.ReopenWhen = truncateWDocRunes(op.ReopenWhen, 200)
			}
			if warn := checkParkedReopenWhen(key, sec, status, summary, &body); warn != "" {
				warnings = append(warnings, warn)
			}
			if strings.TrimSpace(op.IfFound) != "" {
				body.IfFound = truncateWDocRunes(op.IfFound, 240)
			}
			if strings.TrimSpace(op.Note) != "" {
				body.Note = truncateWDocRunes(op.Note, 200)
			}
			if op.OpposeRefs != nil {
				body.OpposeRefs = dedupPositiveIDs(op.OpposeRefs)
			}

			var refs []int64
			if op.RefNodeIDs != nil || op.OpposeRefs != nil {
				baseRefs := op.RefNodeIDs
				if op.RefNodeIDs == nil && hasPrev {
					baseRefs = prev.RefNodeIDs
				}
				refs = dedupPositiveIDs(baseRefs, body.OpposeRefs)
			} else if hasPrev {
				refs = dedupPositiveIDs(prev.RefNodeIDs, body.OpposeRefs)
			} else {
				refs = []int64{}
			}

			// Warn if newly anchoring an active/supported entry on already invalidated graph nodes.
			if status != WDocStatusRefuted && status != WDocStatusArchived {
				opposeSet := map[int64]bool{}
				for _, oid := range body.OpposeRefs {
					opposeSet[oid] = true
				}
				for _, rid := range refs {
					if opposeSet[rid] {
						continue
					}
					if ns, ok := nodeStates[rid]; ok && (ns.state == StateFactRetracted || ns.state == StateFactSuperseded || ns.state == StateDeadEndSuperseded || ns.state == StateFactDisputed) {
						warnings = append(warnings, fmt.Sprintf("%s 引用了非确认节点 #%d (state=%s)，请核实依据是否仍有效", key, rid, ns.state))
					}
				}
			}

			bodyBytes, err := json.Marshal(body)
			if err != nil {
				return nil, err
			}
			bodyStr := string(jsonbClean(bodyBytes))

			if hasPrev {
				_, err = tx.ExecContext(ctx, `UPDATE working_doc_entries
SET status=$1, validity=$2, summary=$3, body=$4, ref_node_ids=$5::bigint[], stale_reason='', revision=$6, updated_at=now()
WHERE task_id=$7 AND entry_key=$8`,
					status, WDocValidityValid, summary, bodyStr, refs, nextRev, taskID, key)
			} else {
				_, err = tx.ExecContext(ctx, `INSERT INTO working_doc_entries
(task_id, entry_key, section, status, validity, summary, body, ref_node_ids, stale_reason, revision)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::bigint[],'',$9)`,
					taskID, key, sec, status, WDocValidityValid, summary, bodyStr, refs, nextRev)
			}
			if err != nil {
				return nil, err
			}
			existing[key] = WorkingDocEntry{
				TaskID: taskID, Key: key, Section: sec, Status: status, Validity: WDocValidityValid,
				Summary: summary, Body: body, RefNodeIDs: refs, Revision: nextRev,
			}
			applied = append(applied, key)

		case "set_status":
			if key == "" {
				return nil, fmt.Errorf("op[%d]: key is required for set_status", idx)
			}
			prev, ok := existing[key]
			if !ok {
				return nil, fmt.Errorf("op[%d]: entry %s not found", idx, key)
			}
			status, err := validateWDocStatus(prev.Section, op.Status)
			if err != nil {
				return nil, fmt.Errorf("op[%d]: %w", idx, err)
			}
			body := prev.Body
			if strings.TrimSpace(op.Note) != "" {
				body.Note = truncateWDocRunes(op.Note, 200)
			}
			if strings.TrimSpace(op.ReopenWhen) != "" {
				body.ReopenWhen = truncateWDocRunes(op.ReopenWhen, 200)
			}
			if warn := checkParkedReopenWhen(key, prev.Section, status, prev.Summary, &body); warn != "" {
				warnings = append(warnings, warn)
			}
			bodyBytes, _ := json.Marshal(body)
			if _, err := tx.ExecContext(ctx, `UPDATE working_doc_entries
SET status=$1, validity=$2, body=$3, stale_reason='', revision=$4, updated_at=now()
WHERE task_id=$5 AND entry_key=$6`,
				status, WDocValidityValid, string(jsonbClean(bodyBytes)), nextRev, taskID, key); err != nil {
				return nil, err
			}
			prev.Status = status
			prev.Validity = WDocValidityValid
			prev.StaleReason = ""
			prev.Body = body
			prev.Revision = nextRev
			existing[key] = prev
			applied = append(applied, key)

		case "ack_valid":
			if key == "" {
				return nil, fmt.Errorf("op[%d]: key is required for ack_valid", idx)
			}
			prev, ok := existing[key]
			if !ok {
				return nil, fmt.Errorf("op[%d]: entry %s not found", idx, key)
			}
			body := prev.Body
			if strings.TrimSpace(op.Note) != "" {
				body.Note = truncateWDocRunes(op.Note, 200)
			}
			bodyBytes, _ := json.Marshal(body)
			if _, err := tx.ExecContext(ctx, `UPDATE working_doc_entries
SET validity=$1, body=$2, stale_reason='', revision=$3, updated_at=now()
WHERE task_id=$4 AND entry_key=$5`,
				WDocValidityValid, string(jsonbClean(bodyBytes)), nextRev, taskID, key); err != nil {
				return nil, err
			}
			prev.Validity = WDocValidityValid
			prev.StaleReason = ""
			prev.Body = body
			prev.Revision = nextRev
			existing[key] = prev
			applied = append(applied, key)

		case "archive":
			if key == "" {
				return nil, fmt.Errorf("op[%d]: key is required for archive", idx)
			}
			prev, ok := existing[key]
			if !ok {
				return nil, fmt.Errorf("op[%d]: entry %s not found", idx, key)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE working_doc_entries
SET status=$1, validity=$2, stale_reason='', revision=$3, updated_at=now()
WHERE task_id=$4 AND entry_key=$5`,
				WDocStatusArchived, WDocValidityValid, nextRev, taskID, key); err != nil {
				return nil, err
			}
			prev.Status = WDocStatusArchived
			prev.Validity = WDocValidityValid
			prev.StaleReason = ""
			prev.Revision = nextRev
			existing[key] = prev
			applied = append(applied, key)

		default:
			return nil, fmt.Errorf("op[%d]: unknown op %q (allowed: upsert, set_status, ack_valid, archive)", idx, op.Op)
		}
	}

	if _, err := tx.ExecContext(ctx, `UPDATE task_working_docs SET revision=$1, graph_seq=$2, updated_at=now() WHERE task_id=$3`,
		nextRev, curSeq, taskID); err != nil {
		return nil, err
	}

	var needsReview, workingSet int
	_ = tx.QueryRowContext(ctx, `SELECT
		count(*) FILTER (WHERE status <> 'archived'),
		count(*) FILTER (WHERE status <> 'archived' AND validity <> 'valid')
		FROM working_doc_entries WHERE task_id=$1`, taskID).Scan(&workingSet, &needsReview)

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &WorkingDocPatchResult{
		Revision:         nextRev,
		GraphSeq:         curSeq,
		AppliedKeys:      applied,
		Warnings:         warnings,
		NeedsReviewCount: needsReview,
		WorkingSetCount:  workingSet,
	}, nil
}

// markWorkingDocStaleByNodeTx runs inside the same transaction as RetractFact /
// SupersedeFacts / SupersedeFactStandalone. It NEVER overwrites business status
// (e.g. a parked decision stays parked); it flips ONLY the orthogonal validity
// column to 'needs_review' and records stale_reason for Planner triage.
func markWorkingDocStaleByNodeTx(ctx context.Context, tx *sql.Tx, expID, nodeID int64, reason string) ([]string, error) {
	if tx == nil || expID <= 0 || nodeID <= 0 {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var taskID int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE exploration_id=$1 LIMIT 1`, expID).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	reason = truncateWDocRunes(reason, 200)
	rows, err := tx.QueryContext(ctx, `UPDATE working_doc_entries
SET validity = $1,
    stale_reason = $2,
    updated_at = now()
WHERE task_id = $3
  AND status <> 'archived'
  AND ref_node_ids @> ARRAY[$4::bigint]
RETURNING entry_key`,
		WDocValidityNeedsReview, reason, taskID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var affected []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err == nil {
			affected = append(affected, k)
		}
	}
	if len(affected) > 0 {
		_, _ = tx.ExecContext(ctx, `UPDATE task_working_docs SET updated_at=now() WHERE task_id=$1`, taskID)
	}
	return affected, rows.Err()
}

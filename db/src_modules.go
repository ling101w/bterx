package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// =====================================================================
// 1. Finding CVSS / CWE / Cross-Task Strong-Signature Deduplication
// =====================================================================

var (
	reSigUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reSigHex  = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reSigInt  = regexp.MustCompile(`^[0-9]+$`)
	reSigPref = regexp.MustCompile(`^([a-zA-Z]{2,12}_)[a-zA-Z0-9]{12,}$`)
)

// NormalizeRouteSignature folds dynamic path segments (digits, UUIDs, >=16 hex,
// prefixed IDs) into canonical placeholders ({int}, {uuid}, {hex}, {prefix_id}).
func NormalizeRouteSignature(rawURLOrPath string) string {
	path := strings.TrimSpace(rawURLOrPath)
	if u, err := url.Parse(path); err == nil && u.Path != "" {
		path = u.Path
	}
	if idx := strings.IndexAny(path, "?#"); idx >= 0 {
		path = path[:idx]
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if s == "" {
			continue
		}
		switch {
		case reSigInt.MatchString(s):
			segs[i] = "{int}"
		case reSigUUID.MatchString(s):
			segs[i] = "{uuid}"
		case reSigHex.MatchString(s):
			segs[i] = "{hex}"
		case reSigPref.MatchString(s):
			segs[i] = "{prefix_id}"
		default:
			segs[i] = strings.ToLower(s)
		}
	}
	return strings.Join(segs, "/")
}

// ComputeStrongFindingSignature builds the deterministic cross-task dedup key
// "{vuln_class}|{normalized_route}|{param}".
func ComputeStrongFindingSignature(vulnClass, routeOrURL, param string) string {
	vc := strings.ToLower(strings.TrimSpace(vulnClass))
	rt := NormalizeRouteSignature(routeOrURL)
	pm := strings.ToLower(strings.TrimSpace(param))
	if vc == "" && rt == "" {
		return ""
	}
	return vc + "|" + rt + "|" + pm
}

// UpdateFindingCVSS persists deterministic CVSS 3.1 + CWE + strong signature onto findings.
func (d *DB) UpdateFindingCVSS(ctx context.Context, findingID int64, vector string, score float64, reasons map[string]string, cweID, strongSig string) error {
	rJSON, _ := json.Marshal(reasons)
	if len(rJSON) == 0 || string(rJSON) == "null" {
		rJSON = []byte("{}")
	}
	_, err := d.ExecContext(ctx, `
UPDATE findings
SET cvss_vector=$2, cvss_score=$3, cvss_reasons=$4, cwe_id=CASE WHEN $5<>'' THEN $5 ELSE cwe_id END,
    strong_signature=CASE WHEN $6<>'' THEN $6 ELSE strong_signature END
WHERE id=$1`, findingID, strings.TrimSpace(vector), score, string(rJSON), strings.TrimSpace(cweID), strings.TrimSpace(strongSig))
	return err
}

// StrongSignatureCollision represents a prior finding (in the same or another
// task) with an exact strong signature match queued for dedup adjudication.
type StrongSignatureCollision struct {
	FindingID int64  `json:"finding_id"`
	TaskID    int64  `json:"task_id"`
	VulnClass string `json:"vulnclass"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
}

// FindStrongSignatureCollisions returns prior non-false-positive findings
// matching strongSig across tasks (excluding excludeFindingID).
func (d *DB) FindStrongSignatureCollisions(ctx context.Context, strongSig string, excludeFindingID int64, limit int) ([]StrongSignatureCollision, error) {
	strongSig = strings.TrimSpace(strongSig)
	if strongSig == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 20
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, COALESCE(task_id, 0), vulnclass, COALESCE(name, ''), severity, COALESCE(status, 'pending')
FROM findings
WHERE strong_signature = $1 AND id <> $2 AND COALESCE(status, 'pending') <> 'false_positive'
ORDER BY id DESC LIMIT $3`, strongSig, excludeFindingID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StrongSignatureCollision
	for rows.Next() {
		var c StrongSignatureCollision
		if err := rows.Scan(&c.FindingID, &c.TaskID, &c.VulnClass, &c.Name, &c.Severity, &c.Status); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// =====================================================================
// 2. Encrypted Identity Vault & Request Mutators
// =====================================================================

type TaskIdentityRow struct {
	ID                 int64           `json:"id"`
	TaskID             int64           `json:"task_id"`
	ContextID          string          `json:"context_id"`
	Role               string          `json:"role"`
	Tenant             string          `json:"tenant"`
	AccountLabel       string          `json:"account_label"`
	SealedJar          string          `json:"-"` // NEVER serialized in public API responses
	HeaderDomain       string          `json:"header_domain"`
	CookieCount        int             `json:"cookie_count"`
	ExpiredCookieCount int             `json:"expired_cookie_count"`
	TOTPConfigured     bool            `json:"totp_configured"`
	ProbeStatus        string          `json:"probe_status"`
	LoginRecipe        json.RawMessage `json:"login_recipe,omitempty"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

func (d *DB) UpsertTaskIdentity(ctx context.Context, row *TaskIdentityRow) error {
	if row == nil || row.TaskID <= 0 || strings.TrimSpace(row.ContextID) == "" {
		return errors.New("task_id and context_id are required")
	}
	recipe := row.LoginRecipe
	if len(recipe) == 0 {
		recipe = json.RawMessage("{}")
	}
	return d.QueryRowContext(ctx, `
INSERT INTO task_identities(task_id, context_id, role, tenant, account_label, sealed_jar, header_domain, cookie_count, expired_cookie_count, totp_configured, probe_status, login_recipe)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
ON CONFLICT (task_id, context_id) DO UPDATE SET
  role = EXCLUDED.role,
  tenant = EXCLUDED.tenant,
  account_label = EXCLUDED.account_label,
  sealed_jar = EXCLUDED.sealed_jar,
  header_domain = EXCLUDED.header_domain,
  cookie_count = EXCLUDED.cookie_count,
  expired_cookie_count = EXCLUDED.expired_cookie_count,
  totp_configured = EXCLUDED.totp_configured,
  probe_status = EXCLUDED.probe_status,
  login_recipe = EXCLUDED.login_recipe,
  updated_at = now()
RETURNING id, updated_at`,
		row.TaskID, strings.TrimSpace(row.ContextID), row.Role, row.Tenant, row.AccountLabel,
		row.SealedJar, row.HeaderDomain, row.CookieCount, row.ExpiredCookieCount,
		row.TOTPConfigured, row.ProbeStatus, string(recipe)).Scan(&row.ID, &row.UpdatedAt)
}

func (d *DB) GetTaskIdentity(ctx context.Context, taskID int64, contextID string) (*TaskIdentityRow, error) {
	var r TaskIdentityRow
	var recipeStr string
	err := d.QueryRowContext(ctx, `
SELECT id, task_id, context_id, role, tenant, account_label, sealed_jar, header_domain,
       cookie_count, expired_cookie_count, totp_configured, probe_status, login_recipe::text, updated_at
FROM task_identities WHERE task_id=$1 AND context_id=$2`, taskID, strings.TrimSpace(contextID)).
		Scan(&r.ID, &r.TaskID, &r.ContextID, &r.Role, &r.Tenant, &r.AccountLabel, &r.SealedJar,
			&r.HeaderDomain, &r.CookieCount, &r.ExpiredCookieCount, &r.TOTPConfigured, &r.ProbeStatus, &recipeStr, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.LoginRecipe = json.RawMessage(recipeStr)
	return &r, nil
}

func (d *DB) ListTaskIdentities(ctx context.Context, taskID int64) ([]TaskIdentityRow, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, context_id, role, tenant, account_label, sealed_jar, header_domain,
       cookie_count, expired_cookie_count, totp_configured, probe_status, login_recipe::text, updated_at
FROM task_identities WHERE task_id=$1 ORDER BY context_id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskIdentityRow
	for rows.Next() {
		var r TaskIdentityRow
		var recipeStr string
		if err := rows.Scan(&r.ID, &r.TaskID, &r.ContextID, &r.Role, &r.Tenant, &r.AccountLabel, &r.SealedJar,
			&r.HeaderDomain, &r.CookieCount, &r.ExpiredCookieCount, &r.TOTPConfigured, &r.ProbeStatus, &recipeStr, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.LoginRecipe = json.RawMessage(recipeStr)
		out = append(out, r)
	}
	return out, rows.Err()
}

type TaskMutatorRow struct {
	ID            int64           `json:"id"`
	TaskID        int64           `json:"task_id"`
	MutatorID     string          `json:"mutator_id"`
	Name          string          `json:"name"`
	Mode          string          `json:"mode"`
	Config        json.RawMessage `json:"config"`
	SealedSecrets string          `json:"-"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

func (d *DB) UpsertTaskMutator(ctx context.Context, row *TaskMutatorRow) error {
	if row == nil || row.TaskID <= 0 || strings.TrimSpace(row.MutatorID) == "" {
		return errors.New("task_id and mutator_id are required")
	}
	cfg := row.Config
	if len(cfg) == 0 {
		cfg = json.RawMessage("{}")
	}
	return d.QueryRowContext(ctx, `
INSERT INTO task_mutators(task_id, mutator_id, name, mode, config, sealed_secrets)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (task_id, mutator_id) DO UPDATE SET
  name = EXCLUDED.name,
  mode = EXCLUDED.mode,
  config = EXCLUDED.config,
  sealed_secrets = EXCLUDED.sealed_secrets,
  updated_at = now()
RETURNING id, updated_at`,
		row.TaskID, strings.TrimSpace(row.MutatorID), row.Name, row.Mode, string(cfg), row.SealedSecrets).
		Scan(&row.ID, &row.UpdatedAt)
}

func (d *DB) ListTaskMutators(ctx context.Context, taskID int64) ([]TaskMutatorRow, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, mutator_id, name, mode, config::text, sealed_secrets, updated_at
FROM task_mutators WHERE task_id=$1 ORDER BY mutator_id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskMutatorRow
	for rows.Next() {
		var r TaskMutatorRow
		var cfgStr string
		if err := rows.Scan(&r.ID, &r.TaskID, &r.MutatorID, &r.Name, &r.Mode, &cfgStr, &r.SealedSecrets, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Config = json.RawMessage(cfgStr)
		out = append(out, r)
	}
	return out, rows.Err()
}

// =====================================================================
// 3. Fine-Grained Attack-Surface Coverage & Blockers
// =====================================================================

type CoverageItem struct {
	ID            int64    `json:"id"`
	TaskID        int64    `json:"task_id"`
	ItemKey       string   `json:"item_key"`
	Method        string   `json:"method"`
	RouteTemplate string   `json:"route_template"`
	Priority      string   `json:"priority"` // high | medium | low
	State         string   `json:"state"`    // pending | claimed | verified | not_applicable | blocked | failed
	SourceKind    string   `json:"source_kind"`
	EvidenceRefs  []string `json:"evidence_refs,omitempty"`
	Notes         string   `json:"notes,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type TargetBlocker struct {
	ID           int64      `json:"id"`
	TaskID       int64      `json:"task_id"`
	BlockerKey   string     `json:"blocker_key"`
	Category     string     `json:"category"` // authentication | authorization | target_unreachable | waf | environment
	Summary      string     `json:"summary"`
	EvidenceRefs []string   `json:"evidence_refs,omitempty"`
	Resolved     bool       `json:"resolved"`
	CreatedAt    time.Time  `json:"created_at"`
	ResolvedAt   *time.Time `json:"resolved_at,omitempty"`
}

type CoverageAuditReport struct {
	TaskID               int64           `json:"task_id"`
	Status               string          `json:"status"` // blocked | unmodeled | coverage_incomplete | complete
	Total                int             `json:"total"`
	Applicable           int             `json:"applicable"`
	Verified             int             `json:"verified"`
	Claimed              int             `json:"claimed"`
	Pending              int             `json:"pending"`
	Blocked              int             `json:"blocked"`
	Failed               int             `json:"failed"`
	NotApplicable        int             `json:"not_applicable"`
	VerifiedRatio        float64         `json:"verified_coverage_ratio"`
	LowDenominatorWarn   bool            `json:"low_denominator_warning"`
	OpenBlockers         []TargetBlocker `json:"open_blockers,omitempty"`
	CriticalUnresolved   []CoverageItem  `json:"critical_unresolved_items,omitempty"`
	EpistemicGuardrail   string          `json:"verified_means"`
}

// UpsertCoverageItem persists a coverage item, enforcing the INV-008 epistemic
// rule that imported traffic (source_kind == "import") can at most mark an item
// "claimed", NEVER "verified".
func (d *DB) UpsertCoverageItem(ctx context.Context, item *CoverageItem) error {
	if item == nil || item.TaskID <= 0 || strings.TrimSpace(item.RouteTemplate) == "" {
		return errors.New("task_id and route_template are required")
	}
	if strings.TrimSpace(item.Method) == "" {
		item.Method = "GET"
	}
	item.Method = strings.ToUpper(strings.TrimSpace(item.Method))
	item.RouteTemplate = NormalizeRouteSignature(item.RouteTemplate)
	if strings.TrimSpace(item.ItemKey) == "" {
		item.ItemKey = item.Method + " " + item.RouteTemplate
	}
	if strings.TrimSpace(item.Priority) == "" {
		item.Priority = InferCoveragePriority(item.Method, item.RouteTemplate)
	}
	if strings.TrimSpace(item.State) == "" {
		item.State = "pending"
	}
	// Hard epistemic guardrail: imported traffic NEVER grants "verified" live coverage.
	if strings.EqualFold(item.SourceKind, "import") && item.State == "verified" {
		item.State = "claimed"
	}
	if item.State == "verified" && len(item.EvidenceRefs) == 0 {
		item.State = "claimed"
	}
	evJSON, _ := json.Marshal(item.EvidenceRefs)
	if len(item.EvidenceRefs) == 0 {
		evJSON = []byte("[]")
	}
	return d.QueryRowContext(ctx, `
INSERT INTO coverage_items(task_id, item_key, method, route_template, priority, state, source_kind, evidence_refs, notes)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (task_id, item_key) DO UPDATE SET
  priority = EXCLUDED.priority,
  state = CASE
    WHEN coverage_items.state = 'verified' AND EXCLUDED.state = 'pending' THEN 'verified'
    ELSE EXCLUDED.state
  END,
  source_kind = EXCLUDED.source_kind,
  evidence_refs = CASE WHEN jsonb_array_length(EXCLUDED.evidence_refs) > 0 THEN EXCLUDED.evidence_refs ELSE coverage_items.evidence_refs END,
  notes = CASE WHEN EXCLUDED.notes <> '' THEN EXCLUDED.notes ELSE coverage_items.notes END,
  updated_at = now()
RETURNING id, state, updated_at`,
		item.TaskID, item.ItemKey, item.Method, item.RouteTemplate, item.Priority,
		item.State, item.SourceKind, string(evJSON), item.Notes).
		Scan(&item.ID, &item.State, &item.UpdatedAt)
}

// InferCoveragePriority assigns high priority to non-GET mutations or sensitive
// enterprise route keywords.
func InferCoveragePriority(method, route string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m != "GET" && m != "HEAD" && m != "OPTIONS" {
		return "high"
	}
	low := strings.ToLower(route)
	for _, kw := range []string{"admin", "auth", "user", "order", "pay", "role", "token", "transfer", "export", "import", "upload", "billing", "invoice", "permission", "tenant"} {
		if strings.Contains(low, kw) {
			return "high"
		}
	}
	return "medium"
}

func (d *DB) UpsertTargetBlocker(ctx context.Context, b *TargetBlocker) error {
	if b == nil || b.TaskID <= 0 || strings.TrimSpace(b.Summary) == "" {
		return errors.New("task_id and summary are required")
	}
	if strings.TrimSpace(b.BlockerKey) == "" {
		b.BlockerKey = b.Category + ":" + b.Summary
	}
	evJSON, _ := json.Marshal(b.EvidenceRefs)
	if len(b.EvidenceRefs) == 0 {
		evJSON = []byte("[]")
	}
	return d.QueryRowContext(ctx, `
INSERT INTO target_blockers(task_id, blocker_key, category, summary, evidence_refs, resolved)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (task_id, blocker_key) DO UPDATE SET
  summary = EXCLUDED.summary,
  evidence_refs = EXCLUDED.evidence_refs,
  resolved = EXCLUDED.resolved,
  resolved_at = CASE WHEN EXCLUDED.resolved THEN now() ELSE NULL END
RETURNING id, created_at`, b.TaskID, b.BlockerKey, b.Category, b.Summary, string(evJSON), b.Resolved).
		Scan(&b.ID, &b.CreatedAt)
}

// AuditTaskCoverage computes verified coverage ratio, low_denominator_warning,
// open blockers, and top unresolved high-priority attack-surface items.
func (d *DB) AuditTaskCoverage(ctx context.Context, taskID int64) (*CoverageAuditReport, error) {
	rep := &CoverageAuditReport{
		TaskID:             taskID,
		EpistemicGuardrail: "verified 表示已有真实实测证据，不代表目标绝对无漏洞或已穷尽业务边界",
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, item_key, method, route_template, priority, state, source_kind, evidence_refs::text, notes, updated_at
FROM coverage_items WHERE task_id=$1 ORDER BY CASE priority WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var it CoverageItem
		var evStr string
		if err := rows.Scan(&it.ID, &it.TaskID, &it.ItemKey, &it.Method, &it.RouteTemplate, &it.Priority, &it.State, &it.SourceKind, &evStr, &it.Notes, &it.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(evStr), &it.EvidenceRefs)
		rep.Total++
		switch it.State {
		case "verified":
			rep.Verified++
		case "claimed":
			rep.Claimed++
		case "pending":
			rep.Pending++
		case "blocked":
			rep.Blocked++
		case "failed":
			rep.Failed++
		case "not_applicable":
			rep.NotApplicable++
		}
		if it.Priority == "high" && it.State != "verified" && it.State != "not_applicable" && len(rep.CriticalUnresolved) < 15 {
			rep.CriticalUnresolved = append(rep.CriticalUnresolved, it)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	bRows, err := d.QueryContext(ctx, `
SELECT id, task_id, blocker_key, category, summary, evidence_refs::text, resolved, created_at, resolved_at
FROM target_blockers WHERE task_id=$1 AND NOT resolved ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer bRows.Close()
	for bRows.Next() {
		var b TargetBlocker
		var evStr string
		if err := bRows.Scan(&b.ID, &b.TaskID, &b.BlockerKey, &b.Category, &b.Summary, &evStr, &b.Resolved, &b.CreatedAt, &b.ResolvedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(evStr), &b.EvidenceRefs)
		rep.OpenBlockers = append(rep.OpenBlockers, b)
	}
	if err := bRows.Err(); err != nil {
		return nil, err
	}

	rep.Applicable = rep.Total - rep.NotApplicable
	if rep.Applicable > 0 {
		rep.VerifiedRatio = float64(rep.Verified) / float64(rep.Applicable)
	}
	rep.LowDenominatorWarn = rep.Applicable > 0 && rep.Applicable < 15

	switch {
	case len(rep.OpenBlockers) > 0:
		rep.Status = "blocked"
	case rep.Applicable == 0:
		rep.Status = "unmodeled"
	case rep.Pending > 0 || rep.Claimed > 0 || rep.Failed > 0 || rep.Blocked > 0:
		rep.Status = "coverage_incomplete"
	default:
		rep.Status = "complete"
	}
	return rep, nil
}

// =====================================================================
// 4. Test-Object Cross-Identity Fenced Lease & Restoration Ledger
// =====================================================================

type ObjectExperiment struct {
	ID                int64           `json:"id"`
	TaskID            int64           `json:"task_id"`
	FindingID         *int64          `json:"finding_id,omitempty"`
	ObjectType        string          `json:"object_type"`
	ObjectID          string          `json:"object_id"`
	OwnerWorker       string          `json:"owner_worker"`
	FencingToken      int64           `json:"fencing_token"`
	LeaseExpiresAt    *time.Time      `json:"lease_expires_at,omitempty"`
	BeforeSnapshot    json.RawMessage `json:"before_snapshot,omitempty"`
	AfterSnapshot     json.RawMessage `json:"after_snapshot,omitempty"`
	RestorationStatus string          `json:"restoration_status"`
	RestorationNote   string          `json:"restoration_note,omitempty"`
	WaiverReason      string          `json:"waiver_reason,omitempty"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

// AcquireObjectLease acquires a cross-identity mutually exclusive fenced lease
// on (taskID, objectType, objectID) so concurrent Workers/identities cannot
// clobber the same live business object (e.g., order:17).
func (d *DB) AcquireObjectLease(ctx context.Context, taskID int64, objectType, objectID, ownerWorker string, ttl time.Duration, beforeSnapshot json.RawMessage) (*ObjectExperiment, error) {
	if taskID <= 0 || strings.TrimSpace(objectType) == "" || strings.TrimSpace(objectID) == "" {
		return nil, errors.New("task_id, object_type, and object_id are required")
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if len(beforeSnapshot) == 0 {
		beforeSnapshot = json.RawMessage("{}")
	}
	expAt := time.Now().UTC().Add(ttl)

	var out ObjectExperiment
	var beforeStr, afterStr string
	err := d.QueryRowContext(ctx, `
INSERT INTO object_experiments(task_id, object_type, object_id, owner_worker, fencing_token, lease_expires_at, before_snapshot, restoration_status)
VALUES ($1,$2,$3,$4,1,$5,$6,'active')
ON CONFLICT (task_id, object_type, object_id) DO UPDATE SET
  owner_worker = EXCLUDED.owner_worker,
  fencing_token = object_experiments.fencing_token + 1,
  lease_expires_at = EXCLUDED.lease_expires_at,
  before_snapshot = EXCLUDED.before_snapshot,
  restoration_status = 'active',
  updated_at = now()
WHERE object_experiments.owner_worker = EXCLUDED.owner_worker
   OR object_experiments.restoration_status IN ('restored','waived','not_applicable')
   OR object_experiments.lease_expires_at IS NULL
   OR object_experiments.lease_expires_at <= now()
RETURNING id, task_id, finding_id, object_type, object_id, owner_worker, fencing_token, lease_expires_at,
          before_snapshot::text, after_snapshot::text, restoration_status, restoration_note, waiver_reason, created_at, updated_at`,
		taskID, strings.TrimSpace(objectType), strings.TrimSpace(objectID), strings.TrimSpace(ownerWorker), expAt, string(beforeSnapshot)).
		Scan(&out.ID, &out.TaskID, &out.FindingID, &out.ObjectType, &out.ObjectID, &out.OwnerWorker, &out.FencingToken,
			&out.LeaseExpiresAt, &beforeStr, &afterStr, &out.RestorationStatus, &out.RestorationNote, &out.WaiverReason, &out.CreatedAt, &out.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("object_lease_conflict: (%s:%s) is currently leased by another worker", objectType, objectID)
	}
	if err != nil {
		return nil, err
	}
	out.BeforeSnapshot = json.RawMessage(beforeStr)
	out.AfterSnapshot = json.RawMessage(afterStr)
	return &out, nil
}

// RestoreObjectExperiment records after-state and restoration status verified
// against fencingToken (releases lease when restored/waived).
func (d *DB) RestoreObjectExperiment(ctx context.Context, taskID int64, objectType, objectID string, fencingToken int64, status, note, waiver string, afterSnapshot json.RawMessage) error {
	if len(afterSnapshot) == 0 {
		afterSnapshot = json.RawMessage("{}")
	}
	res, err := d.ExecContext(ctx, `
UPDATE object_experiments
SET restoration_status=$5, restoration_note=$6, waiver_reason=$7, after_snapshot=$8,
    lease_expires_at = CASE WHEN $5 IN ('restored','waived','not_applicable') THEN NULL ELSE lease_expires_at END,
    updated_at = now()
WHERE task_id=$1 AND object_type=$2 AND object_id=$3 AND ($4 <= 0 OR fencing_token=$4)`,
		taskID, strings.TrimSpace(objectType), strings.TrimSpace(objectID), fencingToken,
		strings.TrimSpace(status), note, waiver, string(afterSnapshot))
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("object experiment not found or stale fencing_token")
	}
	return nil
}

// ListUncleanedObjectExperiments returns active/unrestored test objects that
// must be cleaned up (or explicitly waived) before report freeze.
func (d *DB) ListUncleanedObjectExperiments(ctx context.Context, taskID int64) ([]ObjectExperiment, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, finding_id, object_type, object_id, owner_worker, fencing_token, lease_expires_at,
       before_snapshot::text, after_snapshot::text, restoration_status, restoration_note, waiver_reason, created_at, updated_at
FROM object_experiments
WHERE task_id=$1 AND restoration_status NOT IN ('restored','waived','not_applicable')
ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ObjectExperiment
	for rows.Next() {
		var o ObjectExperiment
		var beforeStr, afterStr string
		if err := rows.Scan(&o.ID, &o.TaskID, &o.FindingID, &o.ObjectType, &o.ObjectID, &o.OwnerWorker, &o.FencingToken,
			&o.LeaseExpiresAt, &beforeStr, &afterStr, &o.RestorationStatus, &o.RestorationNote, &o.WaiverReason, &o.CreatedAt, &o.UpdatedAt); err != nil {
			return nil, err
		}
		o.BeforeSnapshot = json.RawMessage(beforeStr)
		o.AfterSnapshot = json.RawMessage(afterStr)
		out = append(out, o)
	}
	return out, rows.Err()
}

// =====================================================================
// 5. Persistent Company / Project Long-Term Memory (INV-008 reference_only)
// =====================================================================

type ProjectMemory struct {
	ID            int64     `json:"id"`
	ScopeKey      string    `json:"scope_key"`
	CompanyID     *int64    `json:"company_id,omitempty"`
	TaskID        *int64    `json:"task_id,omitempty"`
	Preferences   string    `json:"preferences"`
	Notes         string    `json:"notes"`
	Revision      int64     `json:"revision"`
	UpdatedBy     string    `json:"updated_by"`
	UpdatedAt     time.Time `json:"updated_at"`
	ReferenceOnly bool      `json:"reference_only"`
}

func (d *DB) GetProjectMemory(ctx context.Context, scopeKey string) (*ProjectMemory, error) {
	var m ProjectMemory
	err := d.QueryRowContext(ctx, `
SELECT id, scope_key, company_id, task_id, preferences, notes, revision, updated_by, updated_at
FROM project_memories WHERE scope_key=$1`, strings.TrimSpace(scopeKey)).
		Scan(&m.ID, &m.ScopeKey, &m.CompanyID, &m.TaskID, &m.Preferences, &m.Notes, &m.Revision, &m.UpdatedBy, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.ReferenceOnly = true
	return &m, nil
}

// SaveProjectMemory saves or appends long-term project memory with line-level
// deduplication and optimistic concurrency revision check.
func (d *DB) SaveProjectMemory(ctx context.Context, scopeKey string, companyID, taskID *int64, mode, preferences, notes, updatedBy string, baseRevision int64) (*ProjectMemory, error) {
	scopeKey = strings.TrimSpace(scopeKey)
	if scopeKey == "" {
		return nil, errors.New("scope_key is required")
	}
	existing, err := d.GetProjectMemory(ctx, scopeKey)
	if err != nil {
		return nil, err
	}
	if existing != nil && baseRevision > 0 && existing.Revision != baseRevision {
		return nil, fmt.Errorf("revision_conflict: expected %d, current %d", baseRevision, existing.Revision)
	}
	finalPref := preferences
	finalNotes := notes
	if existing != nil && strings.EqualFold(strings.TrimSpace(mode), "append") {
		finalPref = mergeMemoryLines(existing.Preferences, preferences)
		finalNotes = mergeMemoryLines(existing.Notes, notes)
	}

	var out ProjectMemory
	err = d.QueryRowContext(ctx, `
INSERT INTO project_memories(scope_key, company_id, task_id, preferences, notes, revision, updated_by)
VALUES ($1,$2,$3,$4,$5,1,$6)
ON CONFLICT (scope_key) DO UPDATE SET
  preferences = EXCLUDED.preferences,
  notes = EXCLUDED.notes,
  revision = project_memories.revision + 1,
  updated_by = EXCLUDED.updated_by,
  updated_at = now()
RETURNING id, scope_key, company_id, task_id, preferences, notes, revision, updated_by, updated_at`,
		scopeKey, companyID, taskID, finalPref, finalNotes, updatedBy).
		Scan(&out.ID, &out.ScopeKey, &out.CompanyID, &out.TaskID, &out.Preferences, &out.Notes, &out.Revision, &out.UpdatedBy, &out.UpdatedAt)
	if err != nil {
		return nil, err
	}
	out.ReferenceOnly = true
	return &out, nil
}

func mergeMemoryLines(existing, addition string) string {
	addition = strings.TrimSpace(addition)
	if addition == "" {
		return existing
	}
	existing = strings.TrimSpace(existing)
	if existing == "" {
		return addition
	}
	lines := strings.Split(existing, "\n")
	seen := make(map[string]bool, len(lines))
	for _, l := range lines {
		seen[strings.TrimSpace(l)] = true
	}
	for _, nl := range strings.Split(addition, "\n") {
		t := strings.TrimSpace(nl)
		if t == "" || seen[t] || strings.Contains(existing, t) {
			continue
		}
		seen[t] = true
		lines = append(lines, t)
	}
	return strings.Join(lines, "\n")
}

// =====================================================================
// 6. Versioned Reports, Submissions, Platform Feedback & Suggestions/Todos
// =====================================================================

type FindingReportVersion struct {
	ID              int64           `json:"id"`
	FindingID       int64           `json:"finding_id"`
	VersionSeq      int             `json:"version_seq"`
	TemplateID      string          `json:"template_id"`
	State           string          `json:"state"` // draft | frozen
	ContentMD       string          `json:"content_md"`
	CanonicalJSON   json.RawMessage `json:"canonical_json,omitempty"`
	EvidenceVersion int64           `json:"evidence_version"`
	CVSSVector      string          `json:"cvss_vector,omitempty"`
	CVSSScore       *float64        `json:"cvss_score,omitempty"`
	FrozenAt        *time.Time      `json:"frozen_at,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
}

func (d *DB) CreateFindingReportVersion(ctx context.Context, v *FindingReportVersion) error {
	if v == nil || v.FindingID <= 0 {
		return errors.New("finding_id is required")
	}
	if strings.TrimSpace(v.TemplateID) == "" {
		v.TemplateID = "generic-zh-v1"
	}
	if strings.TrimSpace(v.State) == "" {
		v.State = "draft"
	}
	canon := v.CanonicalJSON
	if len(canon) == 0 {
		canon = json.RawMessage("{}")
	}
	var frozenAt *time.Time
	if v.State == "frozen" {
		now := time.Now().UTC()
		frozenAt = &now
	}
	return d.QueryRowContext(ctx, `
INSERT INTO finding_report_versions(finding_id, version_seq, template_id, state, content_md, canonical_json, evidence_version, cvss_vector, cvss_score, frozen_at)
VALUES (
  $1,
  COALESCE((SELECT max(version_seq) FROM finding_report_versions WHERE finding_id=$1), 0) + 1,
  $2, $3, $4, $5, $6, $7, $8, $9
)
RETURNING id, version_seq, frozen_at, created_at`,
		v.FindingID, v.TemplateID, v.State, v.ContentMD, string(canon),
		v.EvidenceVersion, v.CVSSVector, v.CVSSScore, frozenAt).
		Scan(&v.ID, &v.VersionSeq, &v.FrozenAt, &v.CreatedAt)
}

func (d *DB) ListFindingReportVersions(ctx context.Context, findingID int64) ([]FindingReportVersion, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, finding_id, version_seq, template_id, state, content_md, canonical_json::text,
       evidence_version, cvss_vector, cvss_score, frozen_at, created_at
FROM finding_report_versions WHERE finding_id=$1 ORDER BY version_seq DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingReportVersion
	for rows.Next() {
		var v FindingReportVersion
		var canonStr string
		if err := rows.Scan(&v.ID, &v.FindingID, &v.VersionSeq, &v.TemplateID, &v.State, &v.ContentMD, &canonStr,
			&v.EvidenceVersion, &v.CVSSVector, &v.CVSSScore, &v.FrozenAt, &v.CreatedAt); err != nil {
			return nil, err
		}
		v.CanonicalJSON = json.RawMessage(canonStr)
		out = append(out, v)
	}
	return out, rows.Err()
}

type FindingSubmission struct {
	ID              int64     `json:"id"`
	FindingID       int64     `json:"finding_id"`
	ReportVersionID *int64    `json:"report_version_id,omitempty"`
	Platform        string    `json:"platform"`
	ExternalID      string    `json:"external_id,omitempty"`
	Status          string    `json:"status"`
	BountyAmount    float64   `json:"bounty_amount"`
	BountyCurrency  string    `json:"bounty_currency"`
	Notes           string    `json:"notes,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (d *DB) AddFindingSubmission(ctx context.Context, s *FindingSubmission) error {
	if s == nil || s.FindingID <= 0 {
		return errors.New("finding_id is required")
	}
	if strings.TrimSpace(s.BountyCurrency) == "" {
		s.BountyCurrency = "CNY"
	}
	if strings.TrimSpace(s.Status) == "" {
		s.Status = "submitted"
	}
	return d.QueryRowContext(ctx, `
INSERT INTO finding_submissions(finding_id, report_version_id, platform, external_id, status, bounty_amount, bounty_currency, notes)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id, updated_at`,
		s.FindingID, s.ReportVersionID, s.Platform, s.ExternalID, s.Status, s.BountyAmount, s.BountyCurrency, s.Notes).
		Scan(&s.ID, &s.UpdatedAt)
}

type FindingPlatformFeedback struct {
	ID                 int64     `json:"id"`
	FindingID          int64     `json:"finding_id"`
	Kind               string    `json:"kind"`
	Content            string    `json:"content"`
	Status             string    `json:"status"` // unresolved | answered
	ResponseVersionSeq int       `json:"response_version_seq"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

func (d *DB) AddFindingFeedback(ctx context.Context, fb *FindingPlatformFeedback) error {
	if fb == nil || fb.FindingID <= 0 || strings.TrimSpace(fb.Content) == "" {
		return errors.New("finding_id and content are required")
	}
	if strings.TrimSpace(fb.Kind) == "" {
		fb.Kind = "general"
	}
	if strings.TrimSpace(fb.Status) == "" {
		fb.Status = "unresolved"
	}
	return d.QueryRowContext(ctx, `
INSERT INTO finding_platform_feedback(finding_id, kind, content, status, response_version_seq)
VALUES ($1,$2,$3,$4,$5) RETURNING id, created_at, updated_at`,
		fb.FindingID, fb.Kind, fb.Content, fb.Status, fb.ResponseVersionSeq).
		Scan(&fb.ID, &fb.CreatedAt, &fb.UpdatedAt)
}

func (d *DB) ListFindingFeedback(ctx context.Context, findingID int64) ([]FindingPlatformFeedback, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, finding_id, kind, content, status, response_version_seq, created_at, updated_at
FROM finding_platform_feedback WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingPlatformFeedback
	for rows.Next() {
		var fb FindingPlatformFeedback
		if err := rows.Scan(&fb.ID, &fb.FindingID, &fb.Kind, &fb.Content, &fb.Status, &fb.ResponseVersionSeq, &fb.CreatedAt, &fb.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, fb)
	}
	return out, rows.Err()
}

type WorkbenchSuggestion struct {
	ID         int64           `json:"id"`
	TaskID     int64           `json:"task_id"`
	TurnID     string          `json:"turn_id,omitempty"`
	Kind       string          `json:"kind"`
	Title      string          `json:"title"`
	Rationale  string          `json:"rationale,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
	State      string          `json:"state"` // pending | accepted | dismissed
	Revision   int64           `json:"revision"`
	AppliedRef string          `json:"applied_ref,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

func (d *DB) CreateWorkbenchSuggestion(ctx context.Context, s *WorkbenchSuggestion) error {
	if s == nil || s.TaskID <= 0 || strings.TrimSpace(s.Kind) == "" || strings.TrimSpace(s.Title) == "" {
		return errors.New("task_id, kind, and title are required")
	}
	payload := s.Payload
	if len(payload) == 0 {
		payload = json.RawMessage("{}")
	}
	return d.QueryRowContext(ctx, `
INSERT INTO workbench_suggestions(task_id, turn_id, kind, title, rationale, payload)
VALUES ($1,$2,$3,$4,$5,$6)
RETURNING id, state, revision, created_at, updated_at`,
		s.TaskID, s.TurnID, s.Kind, s.Title, s.Rationale, string(payload)).
		Scan(&s.ID, &s.State, &s.Revision, &s.CreatedAt, &s.UpdatedAt)
}

func (d *DB) ResolveWorkbenchSuggestion(ctx context.Context, id int64, decision, appliedRef string, baseRevision int64) (*WorkbenchSuggestion, error) {
	if decision != "accepted" && decision != "dismissed" {
		return nil, errors.New("decision must be accepted or dismissed")
	}
	var out WorkbenchSuggestion
	var payloadStr string
	err := d.QueryRowContext(ctx, `
UPDATE workbench_suggestions
SET state=$2, applied_ref=$3, revision=revision+1, updated_at=now()
WHERE id=$1 AND ($4 <= 0 OR revision=$4)
RETURNING id, task_id, turn_id, kind, title, rationale, payload::text, state, revision, applied_ref, created_at, updated_at`,
		id, decision, appliedRef, baseRevision).
		Scan(&out.ID, &out.TaskID, &out.TurnID, &out.Kind, &out.Title, &out.Rationale, &payloadStr, &out.State, &out.Revision, &out.AppliedRef, &out.CreatedAt, &out.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("suggestion not found or revision conflict")
	}
	if err != nil {
		return nil, err
	}
	out.Payload = json.RawMessage(payloadStr)
	return &out, nil
}

func (d *DB) ListWorkbenchSuggestions(ctx context.Context, taskID int64, stateFilter string) ([]WorkbenchSuggestion, error) {
	q := `SELECT id, task_id, turn_id, kind, title, rationale, payload::text, state, revision, applied_ref, created_at, updated_at FROM workbench_suggestions WHERE task_id=$1`
	args := []any{taskID}
	if strings.TrimSpace(stateFilter) != "" {
		q += ` AND state=$2`
		args = append(args, stateFilter)
	}
	q += ` ORDER BY id DESC LIMIT 200`
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkbenchSuggestion
	for rows.Next() {
		var s WorkbenchSuggestion
		var payloadStr string
		if err := rows.Scan(&s.ID, &s.TaskID, &s.TurnID, &s.Kind, &s.Title, &s.Rationale, &payloadStr, &s.State, &s.Revision, &s.AppliedRef, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		s.Payload = json.RawMessage(payloadStr)
		out = append(out, s)
	}
	return out, rows.Err()
}

type WorkbenchTodo struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Title     string    `json:"title"`
	Status    string    `json:"status"`
	Priority  string    `json:"priority"`
	Owner     string    `json:"owner,omitempty"`
	LinkedRef string    `json:"linked_ref,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (d *DB) SaveWorkbenchTodo(ctx context.Context, t *WorkbenchTodo) error {
	if t == nil || t.TaskID <= 0 || strings.TrimSpace(t.Title) == "" {
		return errors.New("task_id and title are required")
	}
	if strings.TrimSpace(t.Status) == "" {
		t.Status = "open"
	}
	if strings.TrimSpace(t.Priority) == "" {
		t.Priority = "medium"
	}
	if t.ID > 0 {
		return d.QueryRowContext(ctx, `
UPDATE workbench_todos SET title=$2, status=$3, priority=$4, owner=$5, linked_ref=$6, updated_at=now()
WHERE id=$1 AND task_id=$7 RETURNING updated_at`,
			t.ID, t.Title, t.Status, t.Priority, t.Owner, t.LinkedRef, t.TaskID).Scan(&t.UpdatedAt)
	}
	return d.QueryRowContext(ctx, `
INSERT INTO workbench_todos(task_id, title, status, priority, owner, linked_ref)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, updated_at`,
		t.TaskID, t.Title, t.Status, t.Priority, t.Owner, t.LinkedRef).Scan(&t.ID, &t.UpdatedAt)
}

func (d *DB) ListWorkbenchTodos(ctx context.Context, taskID int64) ([]WorkbenchTodo, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, title, status, priority, owner, linked_ref, updated_at
FROM workbench_todos WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkbenchTodo
	for rows.Next() {
		var t WorkbenchTodo
		if err := rows.Scan(&t.ID, &t.TaskID, &t.Title, &t.Status, &t.Priority, &t.Owner, &t.LinkedRef, &t.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

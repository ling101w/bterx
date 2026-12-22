package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// onceMigrationLockNamespace scopes per-flag advisory locks used by
// RunOnceMigration so concurrent startups serialize the same one-shot
// migration without colliding with schemaMigrationLockKey.
const onceMigrationLockNamespace int32 = 73377410

// MigrationTx exposes the transactional subset of DB operations used by
// one-shot startup migrations so every schema/tool/prompt/trigger mutation
// commits atomically with its completion flag in settings.
type MigrationTx struct {
	ctx context.Context
	tx  *sql.Tx
}

// Tx returns the underlying *sql.Tx for custom SQL statements.
func (m *MigrationTx) Tx() *sql.Tx { return m.tx }

// Exec executes a statement inside the migration transaction.
func (m *MigrationTx) Exec(query string, args ...any) (sql.Result, error) {
	return m.tx.ExecContext(m.ctx, query, args...)
}

// QueryRow runs a single-row query inside the migration transaction.
func (m *MigrationTx) QueryRow(query string, args ...any) *sql.Row {
	return m.tx.QueryRowContext(m.ctx, query, args...)
}

// GetSetting reads a setting key inside the migration transaction.
func (m *MigrationTx) GetSetting(key string) (value string, ok bool, err error) {
	err = m.tx.QueryRowContext(m.ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

// SetSetting upserts a setting key inside the migration transaction.
func (m *MigrationTx) SetSetting(key, value string) error {
	_, err := m.tx.ExecContext(m.ctx, `
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	return err
}

// SeedTool inserts a built-in system tool row on first run inside the migration tx.
func (m *MigrationTx) SeedTool(key, desc string, schema, agents json.RawMessage) error {
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	_, err := m.tx.ExecContext(m.ctx, `
INSERT INTO tools(key, system, description, schema, agents, enabled)
VALUES ($1, true, $2, $3, $4, true)
ON CONFLICT (key) DO NOTHING`, key, desc, schema, agents)
	return err
}

// GetTool loads a tool row inside the migration transaction.
func (m *MigrationTx) GetTool(key string) (*Tool, error) {
	row := m.tx.QueryRowContext(m.ctx, `SELECT `+toolCols+` FROM tools WHERE key=$1`, key)
	t, err := scanTool(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return t, err
}

// AddAgentToToolBinding binds agentKey to each tool key inside the migration tx.
func (m *MigrationTx) AddAgentToToolBinding(agentKey string, keys []string) error {
	for _, k := range keys {
		if _, err := m.tx.ExecContext(m.ctx,
			`UPDATE tools SET agents = agents || to_jsonb($1::text) WHERE key=$2 AND NOT (agents ? $1)`,
			agentKey, k); err != nil {
			return err
		}
	}
	return nil
}

// RemoveAgentFromTool unbinds agentKey from a single tool inside the migration tx.
func (m *MigrationTx) RemoveAgentFromTool(agentKey, toolKey string) error {
	_, err := m.tx.ExecContext(m.ctx,
		`UPDATE tools SET agents = agents - $1 WHERE key=$2 AND agents ? $1`,
		agentKey, toolKey)
	return err
}

// RefreshToolDefaults updates description and schema on a system tool inside the migration tx.
func (m *MigrationTx) RefreshToolDefaults(key, desc string, schema json.RawMessage) error {
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	_, err := m.tx.ExecContext(m.ctx,
		`UPDATE tools SET description=$2, schema=$3, updated_at=now() WHERE key=$1 AND system`,
		key, desc, schema)
	return err
}

// RefreshToolSchema updates only schema on a system tool inside the migration tx.
func (m *MigrationTx) RefreshToolSchema(key string, schema json.RawMessage) error {
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	_, err := m.tx.ExecContext(m.ctx,
		`UPDATE tools SET schema=$2, updated_at=now() WHERE key=$1 AND system`,
		key, schema)
	return err
}

// GetAgentByKey loads an agent row inside the migration tx.
func (m *MigrationTx) GetAgentByKey(key string) (*Agent, error) {
	a, err := scanAgent(m.tx.QueryRowContext(m.ctx, `SELECT `+agentCols+` FROM agents WHERE key=$1`, key))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

// CreateAgent inserts a custom agent inside the migration tx.
func (m *MigrationTx) CreateAgent(key, name, description string) (*Agent, error) {
	a, err := scanAgent(m.tx.QueryRowContext(m.ctx, `
INSERT INTO agents(key, name, description, role, builtin, enabled)
VALUES ($1, $2, NULLIF($3,''), 'assistant', false, true)
RETURNING `+agentCols, key, name, description))
	if err != nil {
		return nil, err
	}
	return a, nil
}

// SetAgentMaxTurns sets an agent's max_turns inside the migration tx.
func (m *MigrationTx) SetAgentMaxTurns(key string, maxTurns int) error {
	if maxTurns < 0 {
		maxTurns = 0
	}
	_, err := m.tx.ExecContext(m.ctx, `UPDATE agents SET max_turns=$1 WHERE key=$2`, maxTurns, key)
	return err
}

// CurrentPrompt returns an agent's active prompt text inside the migration tx.
func (m *MigrationTx) CurrentPrompt(agentID int64) (string, error) {
	var tmpl sql.NullString
	err := m.tx.QueryRowContext(m.ctx,
		`SELECT p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.id=$1`,
		agentID).Scan(&tmpl)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return tmpl.String, err
}

// SavePrompt appends a new prompt version and points current_prompt_id at it inside the migration tx.
func (m *MigrationTx) SavePrompt(agentID int64, template, note, by string) (int, error) {
	var ver int
	if err := m.tx.QueryRowContext(m.ctx,
		`SELECT COALESCE(max(version),0)+1 FROM agent_prompts WHERE agent_id=$1`,
		agentID).Scan(&ver); err != nil {
		return 0, err
	}
	var pid int64
	if err := m.tx.QueryRowContext(m.ctx,
		`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by) VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,'')) RETURNING id`,
		agentID, ver, template, note, by).Scan(&pid); err != nil {
		return 0, err
	}
	if _, err := m.tx.ExecContext(m.ctx, `UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, agentID); err != nil {
		return 0, err
	}
	return ver, nil
}

// SeedPromptIfEmpty writes the default prompt version when an agent has none yet.
func (m *MigrationTx) SeedPromptIfEmpty(agentID int64, tmpl string) error {
	var cur sql.NullInt64
	if err := m.tx.QueryRowContext(m.ctx, `SELECT current_prompt_id FROM agents WHERE id=$1`, agentID).Scan(&cur); err != nil {
		return err
	}
	if cur.Valid {
		return nil
	}
	_, err := m.SavePrompt(agentID, tmpl, "内置默认", "system")
	return err
}

// ResetPromptToDefault appends the code-default template as a new prompt version.
func (m *MigrationTx) ResetPromptToDefault(agentID int64, tmpl string) (int, error) {
	return m.SavePrompt(agentID, tmpl, "恢复为内置默认", "system")
}

// SetAgentTriggerBehavior updates trigger run/merge/parallel settings inside the migration tx.
func (m *MigrationTx) SetAgentTriggerBehavior(key, runMode, mergeMode string, maxParallel int) error {
	switch runMode {
	case "serial", "parallel":
	default:
		runMode = "serial"
	}
	switch mergeMode {
	case "by_task", "all", "none":
	default:
		mergeMode = "by_task"
	}
	if maxParallel < 0 {
		maxParallel = 0
	}
	_, err := m.tx.ExecContext(m.ctx,
		`UPDATE agents SET trigger_run_mode=$1, trigger_merge_mode=$2, trigger_max_parallel=$3 WHERE key=$4`,
		runMode, mergeMode, maxParallel, key)
	return err
}

// ListTriggersFor returns an agent's triggers inside the migration tx.
func (m *MigrationTx) ListTriggersFor(agentKey string) ([]*AgentTrigger, error) {
	rows, err := m.tx.QueryContext(m.ctx,
		`SELECT `+triggerCols+` FROM agent_triggers WHERE agent_key=$1 ORDER BY id`, agentKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AgentTrigger{}
	for rows.Next() {
		t, err := scanTrigger(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// UpdateTrigger updates a trigger row inside the migration tx.
func (m *MigrationTx) UpdateTrigger(t *AgentTrigger) error {
	_, err := m.tx.ExecContext(m.ctx,
		`UPDATE agent_triggers SET enabled=$2, interval_sec=$3, on_finding=$4, on_goal_met=$5, on_task_timeout=$6, on_tool_call=$7, on_task_create=$8, interval_message=$9, finding_message=$10, goal_message=$11, task_timeout_message=$12, tool_call_message=$13, task_create_message=$14, tool_names=$15 WHERE id=$1`,
		t.ID, t.Enabled, t.IntervalSec, t.OnFinding, t.OnGoalMet, t.OnTaskTimeout, t.OnToolCall, t.OnTaskCreate,
		t.IntervalMessage, t.FindingMessage, t.GoalMessage, t.TaskTimeoutMessage, t.ToolCallMessage, t.TaskCreateMessage, marshalToolNames(t.ToolNames))
	return err
}

// CreateTrigger inserts a trigger row inside the migration tx.
func (m *MigrationTx) CreateTrigger(t *AgentTrigger) (*AgentTrigger, error) {
	row := m.tx.QueryRowContext(m.ctx, `
INSERT INTO agent_triggers(agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout, on_tool_call, on_task_create, interval_message, finding_message, goal_message, task_timeout_message, tool_call_message, task_create_message, tool_names)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING `+triggerCols,
		t.AgentKey, t.Enabled, t.IntervalSec, t.OnFinding, t.OnGoalMet, t.OnTaskTimeout, t.OnToolCall, t.OnTaskCreate,
		t.IntervalMessage, t.FindingMessage, t.GoalMessage, t.TaskTimeoutMessage, t.ToolCallMessage, t.TaskCreateMessage, marshalToolNames(t.ToolNames))
	return scanTrigger(row)
}

// RunOnceMigration executes fn atomically inside a single PostgreSQL transaction
// guarded by a per-flag advisory lock and the settings completion flag.
//
// Invariant: if fn returns a non-nil error (or any DB call fails), the
// transaction is rolled back and flag is NOT written, so the migration will be
// retried cleanly on the next startup.
func (d *DB) RunOnceMigration(ctx context.Context, flag string, fn func(tx *MigrationTx) error) (ran bool, err error) {
	if d == nil {
		return false, errors.New("db is nil")
	}
	flag = strings.TrimSpace(flag)
	if flag == "" {
		return false, errors.New("migration flag is empty")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Fast path before starting a write transaction.
	v, ok, err := d.GetSetting(flag)
	if err != nil {
		return false, fmt.Errorf("read migration flag %s: %w", flag, err)
	}
	if ok && v == "true" {
		return false, nil
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin migration %s: %w", flag, err)
	}
	defer tx.Rollback() //nolint:errcheck // commit makes this a no-op

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1::int4, hashtext($2))`, onceMigrationLockNamespace, flag); err != nil {
		return false, fmt.Errorf("lock migration %s: %w", flag, err)
	}

	mtx := &MigrationTx{ctx: ctx, tx: tx}
	existing, exists, err := mtx.GetSetting(flag)
	if err != nil {
		return false, fmt.Errorf("recheck migration flag %s: %w", flag, err)
	}
	if exists && existing == "true" {
		return false, nil
	}

	if err := fn(mtx); err != nil {
		return false, fmt.Errorf("migration %s failed: %w", flag, err)
	}
	if err := mtx.SetSetting(flag, "true"); err != nil {
		return false, fmt.Errorf("mark migration flag %s: %w", flag, err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit migration %s: %w", flag, err)
	}
	return true, nil
}

package db

import (
	"context"
	"database/sql"
)

// TaskProgress is a read model, not a second lifecycle. A recorded met goal
// with no remaining proof needs review, even on a historically completed task.
type TaskProgress struct {
	Goals                                  GoalCounts
	ReviewGoals, OpenGoals, AbandonedGoals int
	RunningIntents, ActiveIntents          int
}

// Completion is different from AllGoalsProven: abandoned goals do not
// block closure, and a manual task may finish once its queue is empty.
func (p TaskProgress) canFinish() bool {
	required := p.Goals.Total - p.AbandonedGoals
	if required == 0 {
		return p.ActiveIntents == 0
	}
	return p.Goals.Met == required
}

// Both aggregates return one row even for an empty graph. Share these
// expressions across list, detail, stats and transactional completion.
const progressColumnsSQL = `goal_metrics.total, goal_metrics.met,
 goal_metrics.recorded-goal_metrics.met, goal_metrics.open_count, goal_metrics.abandoned,
 intent_metrics.running, intent_metrics.active`

const progressJoinsSQL = `
 CROSS JOIN LATERAL (
   SELECT COUNT(*) AS total,
          COUNT(*) FILTER (WHERE ` + goalProvenSQL + `) AS met,
          COUNT(*) FILTER (WHERE g.state='met') AS recorded,
          COUNT(*) FILTER (WHERE g.state='open') AS open_count,
          COUNT(*) FILTER (WHERE g.state='abandoned') AS abandoned
   FROM exploration_nodes g WHERE g.exploration_id=task.exploration_id AND g.kind='goal'
 ) goal_metrics
 CROSS JOIN LATERAL (
   SELECT COUNT(*) FILTER (WHERE state='running') AS running, COUNT(*) AS active
   FROM exploration_nodes WHERE exploration_id=task.exploration_id
    AND kind='intent' AND state IN ('open','running')
 ) intent_metrics`

type progressReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func taskProgress(ctx context.Context, q progressReader, expID int64) (TaskProgress, error) {
	var p TaskProgress
	err := q.QueryRowContext(ctx, `SELECT `+progressColumnsSQL+`
 FROM (SELECT $1::bigint AS exploration_id) task `+progressJoinsSQL, expID).Scan(
		&p.Goals.Total, &p.Goals.Met, &p.ReviewGoals, &p.OpenGoals, &p.AbandonedGoals,
		&p.RunningIntents, &p.ActiveIntents)
	return p, err
}

func (s *ExplorationStore) TaskProgress(ctx context.Context) (TaskProgress, error) {
	return taskProgress(ctx, s.db, s.expID)
}

// GoalView preserves the recorded state for clients that show history.
type GoalView struct {
	Node
	NeedsReview bool
}

func (s *ExplorationStore) GoalViews(ctx context.Context) ([]GoalView, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT g.id,g.payload,g.state,COALESCE(g.origin,''),g.created_at,
 (g.state='met' AND NOT `+goalProvenSQL+`)
 FROM exploration_nodes g WHERE g.exploration_id=$1 AND g.kind='goal' ORDER BY g.id DESC`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var views []GoalView
	for rows.Next() {
		var v GoalView
		if err := rows.Scan(&v.ID, &v.Payload, &v.State, &v.Origin, &v.CreatedAt, &v.NeedsReview); err != nil {
			return nil, err
		}
		views = append(views, v)
	}
	return views, rows.Err()
}

// GoalCounts is the goal summary for one exploration.
type GoalCounts struct{ Total, Met int }

// FindingSeverityCounts breaks a task's findings down by severity for the task
// list (severity 白名单外/为空的记录不计入任一档)。
type FindingSeverityCounts struct{ Critical, High, Medium, Low int }

// TaskListMetrics contains the aggregates rendered in task lists.
type TaskListMetrics struct {
	Tokens       TokenUsage
	LastActivity int64
	TaskProgress
	Findings FindingSeverityCounts // findings 表里该任务的漏洞数（按严重度分档）
}

// TaskListMetricsAll returns list aggregates for every live task in one query.
// The lateral lookups use the per-exploration indexes instead of grouping the
// complete activity history on every poll.
func (d *DB) TaskListMetricsAll() (map[int64]TaskListMetrics, error) {
	rows, err := d.Query(`
		SELECT task.exploration_id,
		       COALESCE(token_metrics.input_tokens,0),
		       COALESCE(token_metrics.output_tokens,0),
		       COALESCE(token_metrics.cache_read_tokens,0),
		       COALESCE(token_metrics.cache_write_tokens,0),
		       COALESCE(latest_activity.created_at,0),
		       ` + progressColumnsSQL + `,
		       COALESCE(finding_metrics.critical,0),
		       COALESCE(finding_metrics.high,0),
		       COALESCE(finding_metrics.medium,0),
		       COALESCE(finding_metrics.low,0)
		FROM tasks task
		LEFT JOIN LATERAL (
			SELECT SUM(input_tokens) AS input_tokens,
			       SUM(output_tokens) AS output_tokens,
			       SUM(cache_read_tokens) AS cache_read_tokens,
			       SUM(cache_write_tokens) AS cache_write_tokens
			FROM activity
			WHERE exploration_id=task.exploration_id AND kind='result'
		) token_metrics ON true
		LEFT JOIN LATERAL (
			SELECT EXTRACT(EPOCH FROM created_at)::bigint AS created_at
			FROM activity
			WHERE exploration_id=task.exploration_id
			ORDER BY activity.created_at DESC
			LIMIT 1
		) latest_activity ON true
		` + progressJoinsSQL + `
		LEFT JOIN LATERAL (
			SELECT COUNT(*) FILTER (WHERE severity='critical') AS critical,
			       COUNT(*) FILTER (WHERE severity='high')     AS high,
			       COUNT(*) FILTER (WHERE severity='medium')   AS medium,
			       COUNT(*) FILTER (WHERE severity='low')      AS low
			FROM findings
			WHERE task_id=task.id
		) finding_metrics ON true
		WHERE task.deleted_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]TaskListMetrics{}
	for rows.Next() {
		var explorationID int64
		var metrics TaskListMetrics
		if err := rows.Scan(
			&explorationID,
			&metrics.Tokens.InputTokens,
			&metrics.Tokens.OutputTokens,
			&metrics.Tokens.CacheReadTokens,
			&metrics.Tokens.CacheWriteTokens,
			&metrics.LastActivity,
			&metrics.Goals.Total,
			&metrics.Goals.Met,
			&metrics.ReviewGoals,
			&metrics.OpenGoals,
			&metrics.AbandonedGoals,
			&metrics.RunningIntents,
			&metrics.ActiveIntents,
			&metrics.Findings.Critical,
			&metrics.Findings.High,
			&metrics.Findings.Medium,
			&metrics.Findings.Low,
		); err != nil {
			return nil, err
		}
		out[explorationID] = metrics
	}
	return out, rows.Err()
}

// GoalCountsAll returns goal totals (total / met) per exploration id, one query
// for all tasks. Abandoned goals remain part of the historical total.
func (d *DB) GoalCountsAll() (map[int64]GoalCounts, error) {
	rows, err := d.Query(`
		SELECT exploration_id,
		       COUNT(*) AS total,
		       COUNT(*) FILTER (WHERE ` + goalProvenSQL + `) AS met
		FROM exploration_nodes g
		WHERE g.kind = 'goal'
		GROUP BY g.exploration_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]GoalCounts{}
	for rows.Next() {
		var eid int64
		var gc GoalCounts
		if err := rows.Scan(&eid, &gc.Total, &gc.Met); err != nil {
			return nil, err
		}
		out[eid] = gc
	}
	return out, rows.Err()
}

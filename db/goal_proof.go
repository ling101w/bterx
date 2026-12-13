package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Reading another task's graph does not confer authority to close a local goal.
// A shared note may originate from a hint, even when it is stored as confirmed.
const eligibleEvidenceSQL = `e.kind IN ('fact','finding')
	AND e.state='confirmed' AND COALESCE(e.payload->>'asset_note','') <> 'true'`

// g is the goal being checked. Test the current evidence, not just the edge:
// a fact can be retracted after the original proof was recorded.
const goalProvenSQL = `(g.state='met' AND EXISTS (
	SELECT 1 FROM exploration_edges p
	JOIN exploration_nodes e ON e.id=p.src_id AND e.exploration_id=g.exploration_id
	WHERE p.exploration_id=g.exploration_id AND p.dst_id=g.id AND p.rel='proves'
	AND ` + eligibleEvidenceSQL + `))`

const allGoalsProvenSQL = `SELECT COALESCE(bool_and(` + goalProvenSQL + `), false)
	FROM exploration_nodes g WHERE g.exploration_id=$1 AND g.kind='goal'`

var ErrUnprovenGoals = errors.New("目标尚未全部通过本任务的证据核验")

// AllGoalsProven deliberately returns false for an empty goal set.
func (s *ExplorationStore) AllGoalsProven(ctx context.Context) (bool, error) {
	var proven bool
	err := s.db.QueryRowContext(ctx, allGoalsProvenSQL, s.expID).Scan(&proven)
	return proven, err
}

// A proof, its retraction and a done decision must serialize on the same
// graph. Take this lock before any node locks and read proofs afterwards.
func lockProofGraph(ctx context.Context, tx *sql.Tx, expID int64) error {
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM explorations WHERE id=$1 FOR UPDATE`, expID).Scan(&id); err != nil {
		return fmt.Errorf("lock exploration: %w", err)
	}
	return nil
}

// ProveGoal commits the proof and the goal state together. Its bool reports
// whether the entire goal set had valid evidence at the time of this proof.
func (s *ExplorationStore) ProveGoal(ctx context.Context, goalID, evidenceID int64) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	// Serialize proofs of different goals in this exploration. Otherwise two
	// concurrent last proofs can each see the other's goal as still open.
	var id int64
	if err := lockProofGraph(ctx, tx, s.expID); err != nil {
		return false, err
	}
	var state string
	err = tx.QueryRowContext(ctx, `SELECT state FROM exploration_nodes
		WHERE exploration_id=$1 AND id=$2 AND kind='goal' AND state IN ('open','met')
		FOR UPDATE`, s.expID, goalID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return false, errors.New("goal_id 必须是本任务未放弃的目标")
	}
	if err != nil {
		return false, fmt.Errorf("lock goal: %w", err)
	}
	err = tx.QueryRowContext(ctx, `SELECT e.id FROM exploration_nodes e
		WHERE e.exploration_id=$1 AND e.id=$2 AND `+eligibleEvidenceSQL+` FOR SHARE`, s.expID, evidenceID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, errors.New("evidence_id 必须是本任务已确认的事实或发现，不能使用共享备注")
	}
	if err != nil {
		return false, fmt.Errorf("lock evidence: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
		VALUES ($1,$2,'proves',$3) ON CONFLICT (exploration_id,src_id,rel,dst_id) DO NOTHING`,
		s.expID, evidenceID, goalID); err != nil {
		return false, fmt.Errorf("link evidence: %w", err)
	}
	if state == "open" {
		if err := tx.QueryRowContext(ctx, `UPDATE exploration_nodes
			SET state='met', blocked_reason=NULL, content_version=content_version+1
			WHERE exploration_id=$1 AND id=$2 AND kind='goal' AND state='open'
			RETURNING id`, s.expID, goalID).Scan(&id); err != nil {
			return false, fmt.Errorf("mark goal met: %w", err)
		}
	}
	var all bool
	if err := tx.QueryRowContext(ctx, allGoalsProvenSQL, s.expID).Scan(&all); err != nil {
		return false, fmt.Errorf("check goals: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return all, nil
}

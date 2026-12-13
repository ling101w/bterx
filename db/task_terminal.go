package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrTaskHeld means a pause or queue transition won. It is not evidence
// failure, and a timeout writer must not turn it into a different terminal.
var ErrTaskHeld = errors.New("任务已暂停或排队，暂不提交终态")

// SetTerminalStatusGuarded preserves the first committed terminal state.
func (d *DB) SetTerminalStatusGuarded(id int64, status string) (won bool, err error) {
	_, _, won, err = d.SetTerminalStatusGuardedRuntime(id, status)
	return won, err
}

// SetTerminalStatusGuardedRuntime returns the authoritative clock even to a
// losing terminal writer. Never publish a winning result before Commit.
func (d *DB) SetTerminalStatusGuardedRuntime(id int64, status string) (active int64, started *time.Time, won bool, err error) {
	if !IsTerminal(status) {
		return 0, nil, false, fmt.Errorf("invalid terminal status %q", status)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, nil, false, err
	}
	defer tx.Rollback()

	// Always lock task before exploration. The checks below must use a NEW
	// statement snapshot after waiting, not the one from a blocked UPDATE.
	var expID int64
	var current string
	var held bool
	err = tx.QueryRowContext(ctx, `SELECT exploration_id,status,paused OR queued,
 active_run_seconds,run_segment_started_at FROM tasks
 WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, id).Scan(&expID, &current, &held, &active, &started)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, err
	}
	if IsTerminal(current) {
		return active, started, false, nil
	}
	if held || current == "paused" {
		return active, started, false, ErrTaskHeld
	}

	if status == "done" {
		if err = lockProofGraph(ctx, tx, expID); err != nil {
			return active, started, false, err
		}
		p, err := taskProgress(ctx, tx, expID)
		if err != nil {
			return active, started, false, err
		}
		if !p.canFinish() {
			return active, started, false, ErrUnprovenGoals
		}
	}

	var finalActive int64
	err = tx.QueryRowContext(ctx, `UPDATE tasks SET status=$1, pause_reason='',
 completed_at=COALESCE(completed_at,statement_timestamp()),
 active_run_seconds=active_run_seconds+CASE WHEN run_segment_started_at IS NOT NULL
 THEN GREATEST(0,FLOOR(EXTRACT(EPOCH FROM (statement_timestamp()-run_segment_started_at)))::bigint) ELSE 0 END,
 run_segment_started_at=NULL WHERE id=$2 RETURNING active_run_seconds`, status, id).Scan(&finalActive)
	if err != nil {
		return active, started, false, err
	}
	if err = tx.Commit(); err != nil {
		return active, started, false, err
	}
	return finalActive, nil, true, nil
}

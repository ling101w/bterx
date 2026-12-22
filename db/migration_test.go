package db

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunOnceMigrationAtomicityAndRollback(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	uniq := time.Now().UnixNano()
	flag := fmt.Sprintf("test_once_migration_%d", uniq)
	markerKey := fmt.Sprintf("test_once_marker_%d", uniq)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM settings WHERE key IN ($1, $2)`, flag, markerKey)
	})

	// 1. A failing migration must roll back partial writes AND must NOT set flag.
	boom := errors.New("simulated failure after partial write")
	ran, err := d.RunOnceMigration(context.Background(), flag, func(tx *MigrationTx) error {
		if err := tx.SetSetting(markerKey, "partial"); err != nil {
			return err
		}
		return boom
	})
	if err == nil || !errors.Is(err, boom) || ran {
		t.Fatalf("expected wrapped boom error and ran=false, got ran=%v err=%v", ran, err)
	}
	if v, ok, err := d.GetSetting(flag); err != nil || ok || v != "" {
		t.Fatalf("failed migration must not set flag: v=%q ok=%v err=%v", v, ok, err)
	}
	if v, ok, err := d.GetSetting(markerKey); err != nil || ok || v != "" {
		t.Fatalf("failed migration must roll back partial write: v=%q ok=%v err=%v", v, ok, err)
	}

	// 2. Retrying after fixing the failure commits both the work and the flag.
	runs := 0
	ran, err = d.RunOnceMigration(context.Background(), flag, func(tx *MigrationTx) error {
		runs++
		return tx.SetSetting(markerKey, "committed")
	})
	if err != nil || !ran || runs != 1 {
		t.Fatalf("retry migration: ran=%v runs=%d err=%v", ran, runs, err)
	}
	if v, ok, err := d.GetSetting(flag); err != nil || !ok || v != "true" {
		t.Fatalf("expected flag=true after commit, got v=%q ok=%v err=%v", v, ok, err)
	}
	if v, ok, err := d.GetSetting(markerKey); err != nil || !ok || v != "committed" {
		t.Fatalf("expected marker=committed after commit, got v=%q ok=%v err=%v", v, ok, err)
	}

	// 3. Subsequent invocation is a no-op.
	ran, err = d.RunOnceMigration(context.Background(), flag, func(tx *MigrationTx) error {
		runs++
		return nil
	})
	if err != nil || ran || runs != 1 {
		t.Fatalf("second invocation should skip: ran=%v runs=%d err=%v", ran, runs, err)
	}
}

func TestRunOnceMigrationConcurrentSingleExecution(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	flag := fmt.Sprintf("test_once_concurrent_%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, flag) })

	const workers = 8
	var executions atomic.Int32
	var ranCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ran, err := d.RunOnceMigration(context.Background(), flag, func(tx *MigrationTx) error {
				executions.Add(1)
				time.Sleep(15 * time.Millisecond)
				return nil
			})
			if err != nil {
				errs <- err
				return
			}
			if ran {
				ranCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent RunOnceMigration error: %v", err)
	}
	if executions.Load() != 1 || ranCount.Load() != 1 {
		t.Fatalf("expected single execution, got executions=%d ranCount=%d", executions.Load(), ranCount.Load())
	}
}

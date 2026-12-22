package server

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestServerRunOnceMigrationRollsBackOnErrorAndRetries(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	s := &Server{m: m, ctx: context.Background()}
	uniq := time.Now().UnixNano()
	flag := fmt.Sprintf("server_once_migration_test_%d", uniq)
	marker := fmt.Sprintf("server_once_marker_%d", uniq)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ($1, $2)`, flag, marker)
	})

	// Failure mid-migration must roll back writes and leave flag unset.
	ran := s.runOnceMigration(flag, func(tx *db.MigrationTx) error {
		if err := tx.SetSetting(marker, "dirty"); err != nil {
			return err
		}
		return errors.New("boom")
	})
	if ran {
		t.Fatal("failed migration reported ran=true")
	}
	if v, ok, err := m.pg.GetSetting(flag); err != nil || ok || v != "" {
		t.Fatalf("flag should remain unset on error: v=%q ok=%v err=%v", v, ok, err)
	}
	if v, ok, err := m.pg.GetSetting(marker); err != nil || ok || v != "" {
		t.Fatalf("partial write should have rolled back: v=%q ok=%v err=%v", v, ok, err)
	}

	// Retry succeeds atomically and sets both marker and flag.
	ran = s.runOnceMigration(flag, func(tx *db.MigrationTx) error {
		return tx.SetSetting(marker, "clean")
	})
	if !ran {
		t.Fatal("retry migration reported ran=false")
	}
	if v, ok, err := m.pg.GetSetting(flag); err != nil || !ok || v != "true" {
		t.Fatalf("flag should be true after commit: v=%q ok=%v err=%v", v, ok, err)
	}
	if v, ok, err := m.pg.GetSetting(marker); err != nil || !ok || v != "clean" {
		t.Fatalf("marker should be clean after commit: v=%q ok=%v err=%v", v, ok, err)
	}

	// Third call skips because flag is committed.
	called := false
	ran = s.runOnceMigration(flag, func(tx *db.MigrationTx) error {
		called = true
		return nil
	})
	if ran || called {
		t.Fatalf("completed migration re-ran: ran=%v called=%v", ran, called)
	}
}

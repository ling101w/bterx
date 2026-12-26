package db

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestInsertLogSanitizesNULAndInvalidUTF8(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	dirtyText := "代理错误\x00" + string([]byte{0xef, 0xbc}) + "尾部中文"
	id, err := d.InsertLog("warn\x00", "tag\x00"+string([]byte{0xe4}), dirtyText)
	if err != nil {
		t.Fatalf("InsertLog rejected dirty text instead of sanitizing: %v", err)
	}
	if id <= 0 {
		t.Fatalf("expected positive log id, got %d", id)
	}
	rows, err := d.RecentLogs(5)
	if err != nil {
		t.Fatalf("RecentLogs: %v", err)
	}
	found := false
	for _, r := range rows {
		if r.ID == id {
			found = true
			if !utf8.ValidString(r.Text) || strings.ContainsRune(r.Text, 0) || !strings.Contains(r.Text, "尾部中文") {
				t.Fatalf("persisted log text invalid: %q", r.Text)
			}
		}
	}
	if !found {
		t.Fatalf("inserted log id %d not found in RecentLogs", id)
	}
}

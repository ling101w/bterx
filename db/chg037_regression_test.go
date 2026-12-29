package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestMarshalStringArrayEscapesBackslashesAndQuotes(t *testing.T) {
	got := marshalStringArray([]string{`foo\`, `a"b`, "null\x00byte"})
	if !strings.Contains(got, `"foo\\"`) {
		t.Fatalf("trailing backslash not escaped: %s", got)
	}
	if !strings.Contains(got, `"a\"b"`) {
		t.Fatalf("quote not escaped: %s", got)
	}
	if strings.ContainsRune(got, '\x00') {
		t.Fatalf("NUL byte not stripped: %q", got)
	}
}

func TestInterceptDeleteRulePatternMatchesJSONAndScript(t *testing.T) {
	re := regexp.MustCompile(`(?i)axios\.delete\s*\(|['"]?method['"]?\s*[:=]\s*['"]DELETE['"]`)
	for _, sample := range []string{
		`{"method":"DELETE","url":"https://target/api/user/1"}`,
		`{"method": "DELETE", "url": "https://target/api/item"}`,
		`fetch(url, { method: 'DELETE' })`,
		`requests.request(method="DELETE", url=u)`,
	} {
		if !re.MatchString(sample) {
			t.Fatalf("pattern failed to match %q", sample)
		}
	}
}

func TestDBCHG037PersistenceAndBoundariesPG(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires ARTEX_PG_DSN")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTask("chg037-db", "test db boundaries", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	es := d.Exploration(task.ExplorationID)
	rec, err := es.RecordFinding(context.Background(), RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		VulnClass:     "lfi",
		Name:          "binary\x00leak",
		Severity:      SeverityHigh,
		Summary:       "leaked ELF\x00header",
		Evidence:      "raw\x00bytes\xff\xfe",
		Worker:        "work#1",
	})
	if err != nil {
		t.Fatalf("RecordFindingTx failed on NUL/invalid UTF-8: %v", err)
	}
	node, err := es.GetNode(rec.NodeID)
	if err != nil || node == nil {
		t.Fatalf("GetNode(%d): %v", rec.NodeID, err)
	}
	if node.UpdatedSeq <= 0 {
		t.Fatalf("RecordFindingTx did not populate updated_seq (got %d)", node.UpdatedSeq)
	}

	// SetFindingStatusIfPendingWithNotify must respect concurrent human triage.
	from, found, applied, _, err := d.SetFindingStatusIfPendingWithNotify(context.Background(), rec.FindingID, FindingConfirmed)
	if err != nil || !found || !applied || from != FindingPending {
		t.Fatalf("first CAS pending->confirmed failed: from=%q found=%v applied=%v err=%v", from, found, applied, err)
	}
	from2, found2, applied2, _, err := d.SetFindingStatusIfPendingWithNotify(context.Background(), rec.FindingID, FindingFalsePositive)
	if err != nil || !found2 || applied2 || from2 != FindingConfirmed {
		t.Fatalf("second CAS must NOT overwrite confirmed status: from=%q found=%v applied=%v err=%v", from2, found2, applied2, err)
	}

	// FailTaskCleanup must handle >600-byte Chinese error messages without PG 22021.
	job, err := d.QueueTaskCleanup(context.Background(), task.ID, func(*sql.Tx, int64) (json.RawMessage, error) {
		return json.RawMessage(`{}`), nil
	})
	if err != nil {
		t.Fatalf("QueueTaskCleanup: %v", err)
	}
	longZH := errors.New(strings.Repeat("清理任务失败中文详情\x00", 40)) // >1000 bytes
	if err := d.FailTaskCleanup(context.Background(), job.ID, longZH); err != nil {
		t.Fatalf("FailTaskCleanup failed on long Chinese error: %v", err)
	}
}

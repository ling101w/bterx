package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"os"
	"path/filepath"
	"testing"

	"zhixu/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestSettlementAllowedToolUnwrapsBterxToolsCall(t *testing.T) {
	if !isSettlementAllowedTool(ToolsCallToolName, json.RawMessage(`{"tool":"object_lease_restore","arguments":{}}`)) {
		t.Fatal("object_lease_restore via bterx_tools_call must be allowed during settlement")
	}
	if !isSettlementAllowedTool(ToolsCallToolName, json.RawMessage(`{"tool":"record_asset_note","arguments":{}}`)) {
		t.Fatal("record_asset_note via bterx_tools_call must be allowed during settlement")
	}
	if isSettlementAllowedTool(ToolsCallToolName, json.RawMessage(`{"tool":"http_send","arguments":{"url":"https://x"}}`)) {
		t.Fatal("http_send via bterx_tools_call must remain blocked during settlement")
	}
}

func TestObjectLeaseAcquireDerivesDistinctWorkerPerIntentDir(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("lease-owner", "distinct default owner", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	tool := newObjectLeaseAcquireTool(SRCToolDeps{PG: d, TaskID: task.ID})
	in := json.RawMessage(`{"object_type":"order","object_id":"ord-1","before_snapshot":{"state":"clean"}}`)

	// Worker on intent i10 acquires lease without explicit owner_worker.
	r1, err := tool.Call(t.Context(), in, &actool.ToolContext{WorkingDir: "/tmp/work/tasks/1/i10"})
	if err != nil || r1.IsError {
		t.Fatalf("worker i10 acquire failed: err=%v res=%+v", err, r1)
	}
	// Concurrent worker on intent i20 omits owner_worker too — must conflict instead of stealing!
	r2, err := tool.Call(t.Context(), in, &actool.ToolContext{WorkingDir: "/tmp/work/tasks/1/i20"})
	if err != nil || !r2.IsError {
		t.Fatalf("worker i20 must hit lease conflict instead of stealing i10 lease: err=%v res=%+v", err, r2)
	}
}

type failingCompactorProv struct {
	err   error
	calls int
}

func (p *failingCompactorProv) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	return llm.Message{}, "", llm.Usage{}, p.err
}
func (p *failingCompactorProv) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, p.err) }
}

func TestCompactorMajorPreservesExistingDigestOnFirstTimePoisonError(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("compactor-keep", "preserve old digest on failure", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	es := d.Exploration(task.ExplorationID)

	// Create 4 connected cold done intents so major() groups them into a single
	// merged block that overlaps oldDigestID and triggers foldBlock().
	var ids []int64
	for i := 0; i < 4; i++ {
		id, err := es.AddNode(db.KindIntent, map[string]any{"summary": "cold probe"}, 5, "done", "planner", nil)
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			if err := es.Link(ids[i-1], "yields", id); err != nil {
				t.Fatal(err)
			}
		}
		ids = append(ids, id)
	}
	oldDigestID, err := es.AddDigest(map[string]any{
		"summary":    "existing valid digest",
		"member_ids": ids[:3],
		"generation": 1,
		"signature":  "old-sig",
	}, ids[:3])
	if err != nil {
		t.Fatal(err)
	}

	prov := &failingCompactorProv{err: errors.New("status 400: invalid_request_error")}
	c := NewCompactor(prov, "test")
	c.params.K = 2
	c.params.R = 0
	if _, _, _, err := c.maintain(es); err != nil {
		t.Fatal(err)
	}
	c.major(t.Context(), es)
	if prov.calls == 0 {
		t.Fatal("expected Compactor.major to invoke foldBlock on the merged cold block")
	}

	stillActive, err := es.ActiveDigests()
	if err != nil {
		t.Fatal(err)
	}
	foundOld := false
	for _, dg := range stillActive {
		if dg.ID == oldDigestID {
			foundOld = true
		}
	}
	if !foundOld {
		t.Fatalf("Compactor.major wiped existing valid digest #%d when new foldBlock failed with 400", oldDigestID)
	}
}

func TestWorkerPiContainerSessionHasTranscript(t *testing.T) {
	runDir := t.TempDir()
	agentDir := filepath.Join(runDir, ".pi-agent")
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sid := "exp5-worker-i12-r1"
	if workerPiContainerSessionHasTranscript(runDir, sid) {
		t.Fatal("expected false before session file exists")
	}
	if err := os.WriteFile(filepath.Join(agentDir, sanitizeTagComponent(sid, 96)+".jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !workerPiContainerSessionHasTranscript(runDir, sid) {
		t.Fatal("expected true after container session file created")
	}
	if workerPiContainerSessionHasTranscript(runDir, "exp5-worker-i12-r2") {
		t.Fatal("distinct relay segment must not reuse prior segment transcript")
	}
}

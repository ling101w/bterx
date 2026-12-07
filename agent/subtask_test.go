package agent

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestSubtaskRoleNormalizationAndTimeoutClamp(t *testing.T) {
	if got := normalizeSubtaskRole(" JS Auditor / v2! "); got != "js_auditor___v2" {
		t.Fatalf("role=%q", got)
	}
	if got := normalizeSubtaskRole("   "); got != "helper" {
		t.Fatalf("empty role=%q, want helper", got)
	}
	if got := clampSubtaskTimeout(0); got != time.Duration(subtaskDefaultTimeoutSeconds)*time.Second {
		t.Fatalf("default timeout=%v", got)
	}
	if got := clampSubtaskTimeout(10); got != time.Duration(subtaskMinTimeoutSeconds)*time.Second {
		t.Fatalf("min timeout=%v", got)
	}
	if got := clampSubtaskTimeout(9999); got != time.Duration(subtaskMaxTimeoutSeconds)*time.Second {
		t.Fatalf("max timeout=%v", got)
	}
}

func TestSubtaskToolsEnforceSingleDepthAndReadOnly(t *testing.T) {
	forbidden := map[string]bool{
		SubtaskToolName:  true,
		"add_intent":     true,
		"record_fact":    true,
		"report_finding": true,
		"insert_assets":  true,
	}
	for _, readOnly := range []bool{false, true} {
		tools := subtaskTools(readOnly)
		names := map[string]bool{}
		for _, tool := range tools {
			name := tool.Name()
			if forbidden[name] {
				t.Fatalf("readOnly=%v exposed forbidden tool %q", readOnly, name)
			}
			names[name] = true
		}
		if readOnly && (names["Write"] || names["Edit"]) {
			t.Fatalf("readOnly subtask still exposed Write/Edit: %v", names)
		}
		if !readOnly && !names["Write"] {
			t.Fatalf("rw subtask missing Write: %v", names)
		}
	}
}

func TestDelegateSubtaskToolValidationAndSummaryArtifact(t *testing.T) {
	ts := NewToolSet(&db.ExplorationStore{}, "work#1")
	var gotReq SubtaskRequest
	ts.SetSubtaskRunner(func(ctx context.Context, req SubtaskRequest) (string, error) {
		gotReq = req
		return `{"ok":true,"role":"` + req.Role + `"}`, nil
	})
	tool := ts.delegateSubtask()

	// Empty task must be rejected.
	res, err := tool.Call(context.Background(), json.RawMessage(`{"role":"js_auditor","task":"   "}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("expected error result on empty task, got res=%+v err=%v", res, err)
	}

	// Valid call normalizes role and delegates cleanly.
	res, err = tool.Call(context.Background(), json.RawMessage(`{"role":"JS_Auditor","task":"extract API paths","read_only":true,"timeout_seconds":120}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("unexpected error: res=%+v err=%v", res, err)
	}
	if gotReq.Role != "js_auditor" || !gotReq.ReadOnly || gotReq.TimeoutSeconds != 120 {
		t.Fatalf("unexpected forwarded request: %+v", gotReq)
	}

	// Oversized output clamps summary and persists full artifact under .subtasks/.
	dir := t.TempDir()
	longText := strings.Repeat("结果片段", 1000)
	summary, art := finalizeSubtaskOutput(dir, 1, "js_auditor", longText)
	if len([]rune(summary)) > subtaskMaxOutputRunes+80 {
		t.Fatalf("summary not clamped: %d runes", len([]rune(summary)))
	}
	if art == "" {
		t.Fatal("expected artifact file path for oversized summary")
	}
	raw, err := os.ReadFile(art)
	if err != nil || string(raw) != longText {
		t.Fatalf("artifact content mismatch: err=%v len=%d", err, len(raw))
	}
}

func TestDelegateSubtaskParallelBatchExecution(t *testing.T) {
	ts := NewToolSet(&db.ExplorationStore{}, "work#1")
	var inflight atomic.Int32
	var maxInflight atomic.Int32
	ready := make(chan struct{})
	var arrived atomic.Int32

	ts.SetSubtaskRunner(func(ctx context.Context, req SubtaskRequest) (string, error) {
		cur := inflight.Add(1)
		defer inflight.Add(-1)
		for {
			prev := maxInflight.Load()
			if cur <= prev || maxInflight.CompareAndSwap(prev, cur) {
				break
			}
		}
		if arrived.Add(1) == 3 {
			close(ready)
		}
		select {
		case <-ready:
		case <-time.After(2 * time.Second):
		}
		return `{"ok":true,"role":"` + req.Role + `"}`, nil
	})
	tool := ts.delegateSubtask()

	// Reject batch exceeding subtaskMaxParallelBatch.
	res, err := tool.Call(context.Background(), json.RawMessage(`{"tasks":[
		{"role":"a","task":"1"},{"role":"b","task":"2"},{"role":"c","task":"3"},{"role":"d","task":"4"}
	]}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("expected oversized batch error, got res=%+v err=%v", res, err)
	}

	// Execute 3 tasks concurrently in one call.
	res, err = tool.Call(context.Background(), json.RawMessage(`{"tasks":[
		{"role":"dir_fuzzer","task":"scan paths","read_only":true},
		{"role":"js_auditor","task":"extract endpoints","read_only":true},
		{"role":"recon_scout","task":"fingerprint ports","read_only":true}
	]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("parallel batch failed: res=%+v err=%v", res, err)
	}
	if maxInflight.Load() < 2 {
		t.Fatalf("expected concurrent execution, maxInflight=%d", maxInflight.Load())
	}
	var out struct {
		OK        bool             `json:"ok"`
		BatchSize int              `json:"batch_size"`
		Succeeded int              `json:"succeeded"`
		Results   []map[string]any `json:"results"`
	}
	if len(res.Content) == 0 {
		t.Fatal("empty batch result content")
	}
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("unmarshal batch output: %v (%s)", err, res.Content[0].Text)
	}
	if !out.OK || out.BatchSize != 3 || out.Succeeded != 3 || len(out.Results) != 3 {
		t.Fatalf("unexpected batch output: %+v", out)
	}
	if out.Results[0]["role"] != "dir_fuzzer" || out.Results[1]["role"] != "js_auditor" || out.Results[2]["role"] != "recon_scout" {
		t.Fatalf("batch result order mismatch: %+v", out.Results)
	}
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	"zhixu/agent"
	"zhixu/db"
	actool "github.com/Autumn-27/norma/tool"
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

func TestCodeAsSourceOfTruthSyncsDefaultsAndPreservesUserEditsPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	defer s.Close()
	pg := m.pg

	// 1. Uncustomized system prompt auto-updates from code on restart; UI-edited prompt is preserved.
	pl, err := pg.GetAgentByKey("planner")
	if err != nil || pl == nil {
		t.Fatalf("load planner agent: %v", err)
	}
	origPrompt, _ := pg.CurrentPrompt(pl.ID)
	t.Cleanup(func() { _, _ = pg.ResetPromptToDefault(pl.ID, origPrompt) })

	if _, err := pg.SavePrompt(pl.ID, "OLD SYSTEM DEFAULT PROMPT", "old", "system"); err != nil {
		t.Fatal(err)
	}
	updated, err := pg.SyncSystemPrompt(pl.ID, "NEW CODE DEFAULT PROMPT")
	if err != nil || !updated {
		t.Fatalf("expected system prompt to auto-sync: updated=%v err=%v", updated, err)
	}
	if cur, _ := pg.CurrentPrompt(pl.ID); cur != "NEW CODE DEFAULT PROMPT" {
		t.Fatalf("got %q, want NEW CODE DEFAULT PROMPT", cur)
	}

	if _, err := pg.SavePrompt(pl.ID, "MY CUSTOM UI PROMPT", "user edit", "ui"); err != nil {
		t.Fatal(err)
	}
	updated, err = pg.SyncSystemPrompt(pl.ID, "NEW CODE DEFAULT PROMPT v2")
	if err != nil || updated {
		t.Fatalf("user-edited prompt must NOT be overwritten: updated=%v err=%v", updated, err)
	}
	if cur, _ := pg.CurrentPrompt(pl.ID); cur != "MY CUSTOM UI PROMPT" {
		t.Fatalf("user prompt overwritten: %q", cur)
	}

	// 2. Uncustomized system tool auto-syncs; UpdateTool marks user_customized=true and survives sync;
	// UpsertToolForce clears user_customized; retired uncustomized system tools are pruned automatically.
	const testKey = "test_sys_sync_tool_tmp"
	const retiredKey = "test_retired_sys_tool_tmp"
	const customKey = "test_user_custom_tool_tmp"
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tools WHERE key IN ($1, $2, $3)`, testKey, retiredKey, customKey)
	})
	if err := pg.SyncSystemTool(testKey, "desc v1", json.RawMessage(`{"type":"object"}`), json.RawMessage(`["worker"]`)); err != nil {
		t.Fatal(err)
	}
	if err := pg.SyncSystemTool(testKey, "desc v2", json.RawMessage(`{"type":"object","required":["x"]}`), json.RawMessage(`["worker","planner"]`)); err != nil {
		t.Fatal(err)
	}
	got, _ := pg.GetTool(testKey)
	if got == nil || got.Description != "desc v2" || len(got.Agents) != 2 || got.UserCustomized {
		t.Fatalf("expected uncustomized tool auto-synced to v2, got %+v", got)
	}
	if err := pg.UpdateTool(testKey, "my ui desc", json.RawMessage(`{"type":"object"}`), json.RawMessage(`["auto"]`), false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SyncSystemTool(testKey, "desc v3", json.RawMessage(`{"type":"object"}`), json.RawMessage(`["worker"]`)); err != nil {
		t.Fatal(err)
	}
	got, _ = pg.GetTool(testKey)
	if got == nil || got.Description != "my ui desc" || got.Enabled || !got.UserCustomized || len(got.Agents) != 1 || got.Agents[0] != "auto" {
		t.Fatalf("user-customized tool must survive SyncSystemTool: %+v", got)
	}

	// Retired uncustomized system tool gets pruned on seedOrchestrationTools while custom system=false survives.
	if err := pg.SyncSystemTool(retiredKey, "retired", json.RawMessage(`{}`), json.RawMessage(`[]`)); err != nil {
		t.Fatal(err)
	}
	if err := pg.CreateCustomTool(&db.Tool{Key: customKey, Description: "user tool", Kind: "command", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	s.seedOrchestrationTools()
	if row, _ := pg.GetTool(retiredKey); row != nil {
		t.Fatalf("expected retired uncustomized system tool to be pruned, still exists: %+v", row)
	}
	if row, _ := pg.GetTool(customKey); row == nil {
		t.Fatal("custom system=false tool must never be pruned")
	}
}

func TestMaterialCredentialAutoBridgesToSealedVaultPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	defer s.Close()

	task, err := m.CreateTask("vault-bridge-test", "验证 save_material 自动入密封 vault", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)

	id, err := agent.MaterialSave(context.Background(), tid, 0, "work#1", db.IntelligenceInput{
		Kind:       "credential",
		Title:      "钱包网关测试令牌",
		Content:    `{"url":"https://api.sandbox.gov.de/v1/challenge","x-auth-token":"abcd1234ef567890abcd1234ef567890"}`,
		Evidence:   "GitHub Issue #23 log",
		Confidence: "observed",
	})
	if err != nil || id <= 0 {
		t.Fatalf("MaterialSave: id=%d err=%v", id, err)
	}
	ctxID := fmt.Sprintf("mat_%d", id)
	jar, err := s.resolveTaskJar(context.Background(), tid, ctxID)
	if err != nil || jar == nil {
		t.Fatalf("expected sealed task_identity %q to exist automatically, err=%v", ctxID, err)
	}
	if jar.HeaderDomain != "api.sandbox.gov.de" || jar.Headers["X-Auth-Token"] != "abcd1234ef567890abcd1234ef567890" {
		t.Fatalf("unexpected bridged jar: %+v", jar)
	}
}

func TestTaskIDParamAcceptsStringAndInteger(t *testing.T) {
	schema := objSchema(map[string]any{
		"task_id":   taskIDParam("任务 id"),
		"intent_id": map[string]any{"type": "integer"},
	}, "task_id", "intent_id")

	for _, raw := range []string{
		`{"task_id":"5","intent_id":42}`,
		`{"task_id":5,"intent_id":42}`,
	} {
		if err := actool.ValidateInput(schema, json.RawMessage(raw)); err != nil {
			t.Fatalf("ValidateInput(%s) failed: %v", raw, err)
		}
		var head struct {
			TaskID json.RawMessage `json:"task_id"`
		}
		if err := json.Unmarshal([]byte(raw), &head); err != nil {
			t.Fatal(err)
		}
		if got := parseTaskIDParam(head.TaskID); got != "5" {
			t.Fatalf("parseTaskIDParam(%s) = %q, want \"5\"", raw, got)
		}
	}
}

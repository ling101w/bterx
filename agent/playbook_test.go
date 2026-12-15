package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlaybookValidationAndGuards(t *testing.T) {
	// 1. disproved without evidence_ref must be rejected.
	pb := Playbook{
		Phase: "deep_push",
		Hypotheses: []PlaybookHypothesis{
			{TargetID: "api.corp.test", Path: "double URL encode SQLi", Status: HypothesisDisproved},
		},
	}
	if err := ValidatePlaybook(&pb); err == nil {
		t.Fatal("expected disproved without evidence_ref to fail validation")
	}

	// 2. timeout-only excuse must not pass as disproved.
	pb.Hypotheses[0].EvidenceRef = "timeout"
	if err := ValidatePlaybook(&pb); err == nil {
		t.Fatal("expected timeout-only evidence_ref for disproved to fail validation")
	}

	// 3. inconclusive with timeout is valid.
	pb.Hypotheses[0].Status = HypothesisInconclusive
	if err := ValidatePlaybook(&pb); err != nil {
		t.Fatalf("expected inconclusive to pass, got %v", err)
	}

	// 4. disproved with concrete evidence_ref passes.
	pb.Hypotheses[0].Status = HypothesisDisproved
	pb.Hypotheses[0].EvidenceRef = "fact#1010 FreeMarker ?new disabled by engine"
	if err := ValidatePlaybook(&pb); err != nil {
		t.Fatalf("expected concrete disproved ref to pass, got %v", err)
	}

	// 5. >10 global_rules soft-evicts oldest and keeps latest 10 with warning.
	pb.GlobalRules = []string{"r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12"}
	warnings, err := NormalizePlaybook(&pb)
	if err != nil {
		t.Fatalf("expected >10 global_rules to soft-evict, got err=%v", err)
	}
	if len(pb.GlobalRules) != 10 || pb.GlobalRules[0] != "r3" || pb.GlobalRules[9] != "r12" {
		t.Fatalf("expected oldest 2 rules evicted (r3..r12 kept), got %v", pb.GlobalRules)
	}
	if len(warnings) == 0 {
		t.Fatal("expected warning when auto-evicting global_rules")
	}

	// 6. >120 rune phase soft-truncates to <=120 runes with warning.
	pb.Phase = strings.Repeat("攻", 150)
	warnings, err = NormalizePlaybook(&pb)
	if err != nil {
		t.Fatalf("expected long phase to soft-truncate, got err=%v", err)
	}
	if gotLen := len([]rune(pb.Phase)); gotLen > playbookMaxPhaseRunes {
		t.Fatalf("phase length after normalization = %d, want <= %d", gotLen, playbookMaxPhaseRunes)
	}
	if len(warnings) == 0 {
		t.Fatal("expected warning when auto-truncating phase")
	}

	// 7. >5 hypotheses on one target_id soft-evicts oldest disproved -> inconclusive -> active.
	pb.Hypotheses = []PlaybookHypothesis{
		{TargetID: "admin.corp.test", Path: "path-active-1", Status: HypothesisActive},
		{TargetID: "admin.corp.test", Path: "path-disproved-1", Status: HypothesisDisproved, EvidenceRef: "fact#10"},
		{TargetID: "admin.corp.test", Path: "path-inconclusive-1", Status: HypothesisInconclusive, EvidenceRef: "timeout"},
		{TargetID: "admin.corp.test", Path: "path-active-2", Status: HypothesisActive},
		{TargetID: "admin.corp.test", Path: "path-active-3", Status: HypothesisActive},
		{TargetID: "admin.corp.test", Path: "path-active-4", Status: HypothesisActive},
		{TargetID: "admin.corp.test", Path: "path-active-5", Status: HypothesisActive},
	}
	warnings, err = NormalizePlaybook(&pb)
	if err != nil {
		t.Fatalf("expected >5 hypotheses to soft-evict, got err=%v", err)
	}
	if len(pb.Hypotheses) != playbookMaxHypPerTarget {
		t.Fatalf("expected %d hypotheses kept, got %d (%+v)", playbookMaxHypPerTarget, len(pb.Hypotheses), pb.Hypotheses)
	}
	for _, h := range pb.Hypotheses {
		if h.Status != HypothesisActive {
			t.Fatalf("expected disproved and inconclusive evicted before active, remaining: %+v", pb.Hypotheses)
		}
	}
	if len(warnings) == 0 {
		t.Fatal("expected warning when auto-evicting per-target hypotheses")
	}

	// 8. Hard 4KB byte ceiling enforced via soft auto-eviction rather than failing.
	big := Playbook{Phase: "salvage"}
	for i := 0; i < 35; i++ {
		st := HypothesisActive
		if i%3 == 0 {
			st = HypothesisDisproved
		}
		big.Hypotheses = append(big.Hypotheses, PlaybookHypothesis{
			TargetID:    "target-" + string(rune('a'+(i%26))) + string(rune('0'+(i/26))),
			Path:        strings.Repeat("x", 120),
			Status:      st,
			EvidenceRef: "fact#999 concrete guard",
		})
	}
	warnings, err = NormalizePlaybook(&big)
	if err != nil {
		t.Fatalf("expected >4KB playbook to auto-trim cleanly, got err=%v", err)
	}
	raw, _ := json.Marshal(big)
	if len(raw) > playbookMaxBytes {
		t.Fatalf("normalized playbook still %d bytes > %d", len(raw), playbookMaxBytes)
	}
	if len(warnings) == 0 {
		t.Fatal("expected warning when auto-evicting to fit 4KB cap")
	}
}

func TestPlaybookSharedIndexAndReconcile(t *testing.T) {
	workDir := t.TempDir()
	taskDir := filepath.Join(workDir, "tasks", "4")
	if err := os.MkdirAll(filepath.Join(taskDir, "shared_tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workDir, "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(taskDir, "shared_tools", "auth_diff.py"), []byte("# ok"), 0o644)
	_ = os.WriteFile(filepath.Join(taskDir, "asset_inventory.md"), []byte("# assets"), 0o644)
	_ = os.MkdirAll(filepath.Join(workDir, "skills", "jwt-audit"), 0o755)

	initial := Playbook{
		Phase:       "deep_push",
		GlobalRules: []string{"profile #30 disabled"},
		Hypotheses: []PlaybookHypothesis{
			{TargetID: "api.corp.test", Path: "cross-tenant order IDOR", Status: HypothesisParked, Checkpoint: "endpoint 401 anon", RevisitCondition: "second_account"},
			{TargetID: "www.corp.test", Path: "already in chain_view", Status: HypothesisActive, EvidenceRef: "fact#1095"},
		},
	}
	if err := savePlaybookUnlocked(playbookPath(taskDir), initial); err != nil {
		t.Fatalf("save initial playbook: %v", err)
	}

	pb, pruned, err := ReconcilePlaybook(workDir, taskDir, nil)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(pruned) != 0 {
		t.Fatalf("expected no pruned hypotheses without ignored triage, got %v", pruned)
	}
	if !strings.Contains(pb.SharedIndex, "asset_inventory.md") || !strings.Contains(pb.SharedIndex, "auth_diff.py") || !strings.Contains(pb.SharedIndex, "jwt-audit") {
		t.Fatalf("shared_index missing discovered L1 artifacts: %q", pb.SharedIndex)
	}

	tail := renderPlaybookTail(pb, pruned)
	if !strings.Contains(tail, "[PLAYBOOK]") || !strings.Contains(tail, "R1: profile #30 disabled") || !strings.Contains(tail, "P1: api.corp.test") || !strings.Contains(tail, "need:second_account") {
		t.Fatalf("unexpected ultra-dense tail render: %s", tail)
	}
	// Overlapping active hypothesis must NOT bloat the rendered Playbook tail.
	if strings.Contains(tail, "www.corp.test") {
		t.Fatalf("overlapping active hypothesis leaked into dense Playbook tail: %s", tail)
	}
}

func TestPlaybookUpdateToolRoundTrip(t *testing.T) {
	workDir := t.TempDir()
	taskDir := filepath.Join(workDir, "tasks", "9")
	_ = os.MkdirAll(taskDir, 0o755)
	ts := &ToolSet{playbookWorkDir: workDir, playbookTaskDir: taskDir}
	// Call the underlying logic directly via updatePlaybookTool with a non-nil stub store?
	// needExploration requires non-nil ts; test applyPlaybookUpdate + save/load via direct helper.
	pb := Playbook{}
	phase := "sweep"
	applyPlaybookUpdate(&pb, playbookUpdateInput{
		Phase:    &phase,
		AddRules: []string{"use glm-5.3 only for deep_push"},
		UpsertHypotheses: []PlaybookHypothesis{
			{TargetID: "creator.douyin.com", Path: "method-level auth gap", Status: HypothesisActive, EvidenceRef: "fact#10"},
		},
	})
	if err := ValidatePlaybook(&pb); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if err := savePlaybookUnlocked(playbookPath(taskDir), pb); err != nil {
		t.Fatalf("save: %v", err)
	}
	// Upsert same (target_id, path) to disproved with concrete ref.
	loaded, err := LoadPlaybook(taskDir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	applyPlaybookUpdate(&loaded, playbookUpdateInput{
		UpsertHypotheses: []PlaybookHypothesis{
			{TargetID: "creator.douyin.com", Path: "method-level auth gap", Status: HypothesisDisproved, EvidenceRef: "fact#22 gateway enforces middleware on all verbs"},
		},
	})
	if err := ValidatePlaybook(&loaded); err != nil {
		t.Fatalf("validate updated: %v", err)
	}
	if len(loaded.Hypotheses) != 1 || loaded.Hypotheses[0].Status != HypothesisDisproved {
		t.Fatalf("expected in-place upsert, got %+v", loaded.Hypotheses)
	}
	// Verify tool refuses when store is nil (safety guard).
	res, err := ts.updatePlaybookTool().Call(context.Background(), json.RawMessage(`{"phase":"sweep"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("expected nil-store safety error, got res=%+v err=%v", res, err)
	}
}

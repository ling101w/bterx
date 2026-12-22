package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractUploadedScopeSourcesTxtAndCSVAndSecurity(t *testing.T) {
	workDir := t.TempDir()
	uploadDir := filepath.Join(workDir, "drafts", "draft_abc123", "uploads")
	if err := os.MkdirAll(uploadDir, 0o755); err != nil {
		t.Fatal(err)
	}

	txtPath := filepath.Join(uploadDir, "targets.txt")
	txtBody := "注意：禁止对 prod.corp.test 做写操作\nhttps://api1.corp.test/v1\napi2.corp.test\n10.20.30.0/24\n"
	if err := os.WriteFile(txtPath, []byte(txtBody), 0o644); err != nil {
		t.Fatal(err)
	}

	csvPath := filepath.Join(uploadDir, "assets.csv")
	csvBody := "host,ip,owner\nportal.acme.test,192.168.10.5,web\nadmin.acme.test,192.168.10.6,ops\n"
	if err := os.WriteFile(csvPath, []byte(csvBody), 0o644); err != nil {
		t.Fatal(err)
	}

	binPath := filepath.Join(uploadDir, "logo.png")
	if err := os.WriteFile(binPath, []byte{0x89, 'P', 'N', 'G', 0x00, 0x01}, 0o644); err != nil {
		t.Fatal(err)
	}

	outsideDir := t.TempDir()
	outsidePath := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsidePath, []byte("secret1.evil.test\nsecret2.evil.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(uploadDir, "escape.txt")
	if err := os.Symlink(outsidePath, symlinkPath); err != nil {
		t.Fatal(err)
	}

	desc := "请全面评估以下附件中的资产：\n\n[附件] worker 可用 Read/Bash 按路径打开：\n" +
		"- " + txtPath + "（120 B）\n" +
		"- " + csvPath + "（96 B）\n" +
		"- " + binPath + "（6 B）\n" +
		"- " + outsidePath + "（40 B）\n" +
		"- " + symlinkPath + "（40 B）\n" +
		"- /etc/passwd（1 KB）\n"

	report := ExtractUploadedScopeSources(workDir, desc)
	if len(report.Files) != 2 {
		t.Fatalf("expected exactly 2 safe text attachments (txt + csv), got %d: %+v", len(report.Files), report.Files)
	}
	if report.TotalAttachmentHosts < 7 {
		t.Fatalf("expected >=7 extracted hosts/IPs/CIDR across txt+csv, got %d (%+v)", report.TotalAttachmentHosts, report.Files)
	}
	if strings.Contains(report.CombinedText, "secret1.evil.test") || strings.Contains(report.CombinedText, "root:x:0:0") {
		t.Fatalf("security violation: disallowed file leaked into CombinedText")
	}
	promptSummary := report.FormatForPrompt()
	if !strings.Contains(promptSummary, "targets.txt") || !strings.Contains(promptSummary, "assets.csv") {
		t.Fatalf("prompt summary missing attachment names: %s", promptSummary)
	}

	// Verify parse_scope_targets seamlessly parses targets from the uploaded files via CombinedText.
	tsx := &ToolSet{}
	tool := tsx.parseScopeTargetsTool(report.CombinedText)
	res, err := tool.Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("parse_scope_targets failed: %v", err)
	}
	flat := res.Flatten()
	for _, want := range []string{"api1.corp.test", "api2.corp.test", "10.20.30.0/24", "portal.acme.test", "admin.acme.test"} {
		if !strings.Contains(flat, want) {
			t.Fatalf("parse_scope_targets missing %q in output: %s", want, flat)
		}
	}
}

func TestNormalizeGoalStartMode(t *testing.T) {
	cases := map[string]string{
		"worker_first":  StartModeWorkerFirst,
		"WORKER":        StartModeWorkerFirst,
		"planner_first": StartModePlannerFirst,
		"plan_first":    StartModePlannerFirst,
		"":              StartModeAuto,
		"invalid":       StartModeAuto,
	}
	for in, want := range cases {
		if got := normalizeGoalStartMode(in); got != want {
			t.Fatalf("normalizeGoalStartMode(%q) = %q, want %q", in, got, want)
		}
	}
}

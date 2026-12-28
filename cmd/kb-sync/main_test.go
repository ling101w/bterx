package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zhixu/agent"
)

func TestParseCustomRepoSpecAndSelectPacks(t *testing.T) {
	spec, err := parseCustomRepoSpec("team-sop=https://example.internal/sec/sop.git@main")
	if err != nil {
		t.Fatalf("parseCustomRepoSpec HTTPS+ref: %v", err)
	}
	if spec.Name != "team-sop" || spec.Repo != "https://example.internal/sec/sop.git" || spec.Ref != "main" {
		t.Fatalf("unexpected spec: %+v", spec)
	}

	sshSpec, err := parseCustomRepoSpec("corp=git@code.internal:sec/playbooks.git")
	if err != nil {
		t.Fatalf("parseCustomRepoSpec SSH: %v", err)
	}
	if sshSpec.Repo != "git@code.internal:sec/playbooks.git" || sshSpec.Ref != "" {
		t.Fatalf("SSH user@ should not be split as ref: %+v", sshSpec)
	}

	if _, err := parseCustomRepoSpec("../bad=https://example.com/a.git"); err == nil {
		t.Fatalf("expected error for traversal name")
	}

	packs, err := selectPacks("nuclei-templates", []string{"corp=git@code.internal:sec/playbooks.git"})
	if err != nil {
		t.Fatalf("selectPacks: %v", err)
	}
	if len(packs) != 2 || packs[0].Name != "nuclei-templates" || packs[1].Name != "corp" {
		t.Fatalf("unexpected packs: %+v", packs)
	}

	nonePacks, err := selectPacks("none", nil)
	if err != nil || len(nonePacks) != 0 {
		t.Fatalf("expected 0 packs for none, got %d err=%v", len(nonePacks), err)
	}
}

func TestRunSyncLocalGitRepoStripsBinariesAndBuildsIndex(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	srcRepo := filepath.Join(root, "src-repo")
	outDir := filepath.Join(root, "out-packs")
	if err := os.MkdirAll(filepath.Join(srcRepo, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcRepo, "web", "auth-checklist.md"), []byte("# Auth Checklist\nVerify session scoping.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcRepo, "web", "template.yaml"), []byte("id: sample-check\ninfo:\n  name: Sample\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcRepo, "web", "screenshot.png"), []byte("\x89PNGfake"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcRepo, "web", "bundle.zip"), []byte("PKfake"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.email", "test@example.com"},
		{"config", "user.name", "Test"},
		{"add", "."},
		{"commit", "-q", "-m", "initial"},
	} {
		if out, err := runGit(ctx, srcRepo, args...); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, out)
		}
	}

	res, commits, err := runSync(ctx, outDir, "none", []string{"localpack=" + srcRepo}, false, false, false, 30*time.Second)
	if err != nil {
		t.Fatalf("runSync failed: %v", err)
	}
	if len(commits) != 1 || commits[0].Name != "localpack" || len(commits[0].Revision) < 7 {
		t.Fatalf("unexpected commits: %+v", commits)
	}
	if res.DocCount != 2 {
		t.Fatalf("DocCount=%d, want 2", res.DocCount)
	}
	if _, err := os.Stat(filepath.Join(outDir, "localpack", ".git")); !os.IsNotExist(err) {
		t.Fatalf("expected .git stripped when keepGit=false, stat err=%v", err)
	}
	for _, excluded := range []string{"screenshot.png", "bundle.zip"} {
		if _, err := os.Stat(filepath.Join(outDir, "localpack", "web", excluded)); !os.IsNotExist(err) {
			t.Fatalf("expected binary %s excluded by sparse-checkout, stat err=%v", excluded, err)
		}
	}
	idxBytes, err := os.ReadFile(filepath.Join(outDir, agent.KnowledgeIndexFileName))
	if err != nil {
		t.Fatalf("read KNOWLEDGE_INDEX.txt: %v", err)
	}
	idxText := string(idxBytes)
	if !strings.Contains(idxText, "localpack/web/auth-checklist.md") || !strings.Contains(idxText, "localpack/web/template.yaml") {
		t.Fatalf("unexpected index content:\n%s", idxText)
	}
	commitsBytes, err := os.ReadFile(filepath.Join(outDir, agent.KnowledgeCommitsFileName))
	if err != nil {
		t.Fatalf("read knowledge-commits.tsv: %v", err)
	}
	if !strings.Contains(string(commitsBytes), commits[0].Revision) {
		t.Fatalf("commits manifest missing revision %s:\n%s", commits[0].Revision, string(commitsBytes))
	}

	// Verify offline -index-only mode works after dropping a local custom card.
	if err := os.WriteFile(filepath.Join(outDir, "team-custom.md"), []byte("# Internal SOP\nCheck tenant headers.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res2, commits2, err := runSync(ctx, outDir, "all", nil, true, false, false, 10*time.Second)
	if err != nil {
		t.Fatalf("runSync index-only failed: %v", err)
	}
	if len(commits2) != 0 || res2.DocCount != 3 {
		t.Fatalf("index-only expected 0 commits and 3 docs, got commits=%d docs=%d", len(commits2), res2.DocCount)
	}
}

func TestPruneKnowledgeDirSlimsNoiseAndPreservesCuratedAssets(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Should be pruned:
	mustWrite("cve-index.db", "legacy sqlite")
	mustWrite("payloads-all-the-things/SQL Injection/README.md", "# Dup")
	mustWrite("packs/PayloadsAllTheThings/_LEARNING_AND_SOCIALS/README.md", "# Social")
	mustWrite("packs/InternalAllTheThings/docs/ad.md", "# AD")
	mustWrite("hacktricks/src/SUMMARY.md", "# Giant TOC")
	mustWrite("hacktricks/src/binary-exploitation/rop.md", "# ROP")
	mustWrite("hacktricks/src/privacy/tor.md", "# Privacy")
	mustWrite("packs/nuclei-templates/http/osint/phishing/paypal.yaml", "id: phish")
	mustWrite("packs/nuclei-templates/http/cves/2021/CVE-2021-9999.yaml", "id: old\ninfo:\n  severity: high\n")
	mustWrite("packs/nuclei-templates/http/cves/2024/CVE-2024-1111.yaml", "id: wp-low\ninfo:\n  name: WordPress Foo Plugin XSS\n  severity: medium\n")
	mustWrite("packs/nuclei-templates/http/technologies/wordpress/wp-detect.yaml", "id: wp")
	mustWrite("custom/01-investigation-timeboxing.md", "# Dup")

	// Should be preserved:
	mustWrite("01-investigation-timeboxing.md", "# Root")
	mustWrite("mechanisms/auth-token-trust-boundaries.md", "# Auth")
	mustWrite("packs/PayloadsAllTheThings/SQL Injection/README.md", "# SQLi")
	mustWrite("packs/Awesome-POC/Web应用漏洞/sample.md", "# Awesome POC")
	mustWrite("hacktricks/src/pentesting-web/ssrf.md", "# SSRF")
	mustWrite("packs/nuclei-templates/cloud/aws/s3.yaml", "id: s3")
	mustWrite("packs/nuclei-templates/http/token-spray/openai.yaml", "id: openai")
	mustWrite("packs/nuclei-templates/http/cves/2025/CVE-2025-55182.yaml", "id: modern-cve\ninfo:\n  name: Next.js RCE\n  severity: critical\n")
	mustWrite("packs/nuclei-templates/http/cves/2025/CVE-2025-2222.yaml", "id: wp-crit\ninfo:\n  name: WordPress Critical RCE\n  severity: critical\n")

	res, _, err := runSync(context.Background(), root, "all", nil, true, true, false, 10*time.Second)
	if err != nil {
		t.Fatalf("runSync prune failed: %v", err)
	}
	if res.DocCount != 9 {
		idx, _ := os.ReadFile(res.IndexPath)
		t.Fatalf("DocCount=%d, want 9; index:\n%s", res.DocCount, string(idx))
	}
	for _, gone := range []string{
		"cve-index.db",
		"payloads-all-the-things",
		"packs/InternalAllTheThings",
		"hacktricks/src/SUMMARY.md",
		"hacktricks/src/binary-exploitation",
		"packs/nuclei-templates/http/osint",
		"packs/nuclei-templates/http/cves/2021",
		"packs/nuclei-templates/http/cves/2024/CVE-2024-1111.yaml",
		"custom/01-investigation-timeboxing.md",
	} {
		if _, err := os.Stat(filepath.Join(root, gone)); !os.IsNotExist(err) {
			t.Fatalf("expected %s pruned, stat err=%v", gone, err)
		}
	}
	for _, kept := range []string{
		"01-investigation-timeboxing.md",
		"mechanisms/auth-token-trust-boundaries.md",
		"packs/PayloadsAllTheThings/SQL Injection/README.md",
		"packs/Awesome-POC/Web应用漏洞/sample.md",
		"hacktricks/src/pentesting-web/ssrf.md",
		"packs/nuclei-templates/cloud/aws/s3.yaml",
		"packs/nuclei-templates/http/cves/2025/CVE-2025-55182.yaml",
		"packs/nuclei-templates/http/cves/2025/CVE-2025-2222.yaml",
	} {
		if _, err := os.Stat(filepath.Join(root, kept)); err != nil {
			t.Fatalf("expected %s preserved, err=%v", kept, err)
		}
	}
}

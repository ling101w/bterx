package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBrowseAndReadKnowledgeDoc(t *testing.T) {
	workDir := t.TempDir()
	kbDir := filepath.Join(workDir, "knowledge")
	if err := os.MkdirAll(filepath.Join(kbDir, "learned"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(kbDir, "mechanisms"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kbDir, "learned", "idor-tenant-bypass.md"), []byte("# Tenant IDOR Mechanism\nAlways compare tenant_id across identities.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kbDir, "mechanisms", "jwt-none-alg.md"), []byte("# JWT Algorithm Confusion\nVerify alg pinning.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Create an outside secret file and symlink inside KB to verify escape blocking.
	outsideSecret := filepath.Join(t.TempDir(), "outside.md")
	if err := os.WriteFile(outsideSecret, []byte("# SECRET OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(outsideSecret, filepath.Join(kbDir, "mechanisms", "escape.md"))

	prevOverride := KBDirsOverride
	KBDirsOverride = func() string { return kbDir }
	defer func() { KBDirsOverride = prevOverride }()

	if _, err := BuildKnowledgeIndex(kbDir); err != nil {
		t.Fatalf("BuildKnowledgeIndex: %v", err)
	}

	// 1. Listing prioritizes learned/ and mechanisms/ buckets.
	resp := BrowseKnowledgeBase(context.Background(), workDir, "", "", 0, 50)
	if resp.Total < 2 || len(resp.Buckets) < 2 {
		t.Fatalf("unexpected browse listing: total=%d buckets=%+v", resp.Total, resp.Buckets)
	}
	if !strings.HasSuffix(resp.Buckets[0].Name, "/learned") {
		t.Fatalf("expected learned bucket first, got %+v", resp.Buckets)
	}

	// 2. Search matches markdown content.
	sResp := BrowseKnowledgeBase(context.Background(), workDir, "tenant_id", "", 0, 20)
	if len(sResp.Items) == 0 || !strings.Contains(sResp.Items[0].RelPath, "idor-tenant-bypass.md") {
		t.Fatalf("expected search hit for tenant_id, got %+v", sResp.Items)
	}

	// 3. Safe read works; traversal & symlink escape are rejected.
	doc, err := ReadKnowledgeDoc(workDir, "knowledge", "learned/idor-tenant-bypass.md")
	if err != nil || !strings.Contains(doc.Content, "Tenant IDOR Mechanism") {
		t.Fatalf("ReadKnowledgeDoc failed: err=%v doc=%+v", err, doc)
	}
	if _, err := ReadKnowledgeDoc(workDir, "knowledge", "../secret.md"); err == nil {
		t.Fatalf("expected path traversal rejection")
	}
	if _, err := ReadKnowledgeDoc(workDir, "knowledge", "mechanisms/escape.md"); err == nil {
		t.Fatalf("expected symlink escape rejection")
	}
}

package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestKBQueryToolListAndSearch(t *testing.T) {
	root := t.TempDir()
	workDir := filepath.Join(root, "data")
	kbDir := filepath.Join(root, "knowledge")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(kbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kbDir, "01-parser-review.md"), []byte("# HTTP Proxy and Parser Differential Review\n\nCheck multi-layer decoding, parameter precedence, and path normalization.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kbDir, "02-db-config.md"), []byte("# Database Configuration and Role Boundaries\n\nInspect pg_hba.conf auth rules, local trust policies, and role inheritance before blind enumeration.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("ARTEX_KB_DIR", "")
	tool := NewKBQueryTool(workDir)
	if tool.Name() != "kb_query" {
		t.Fatalf("unexpected tool name %q", tool.Name())
	}

	// List all cards
	res, err := tool.Call(context.Background(), json.RawMessage(`{"query":"*"}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	out := res.Flatten()
	if !strings.Contains(out, "01-parser-review.md") || !strings.Contains(out, "02-db-config.md") {
		t.Fatalf("expected both cards in listing, got: %s", out)
	}

	// Targeted keyword search
	res, err = tool.Call(context.Background(), json.RawMessage(`{"query":"pg_hba role","limit":1}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("search failed: %v", err)
	}
	out = res.Flatten()
	if !strings.Contains(out, "02-db-config.md") || strings.Contains(out, "01-parser-review.md") {
		t.Fatalf("expected only db card, got: %s", out)
	}

	// Truncation guard on huge docs
	huge := "# Huge Reference\n" + strings.Repeat("alpha beta gamma line\n", 400)
	if err := os.WriteFile(filepath.Join(kbDir, "03-huge.md"), []byte(huge), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = tool.Call(context.Background(), json.RawMessage(`{"query":"alpha beta","limit":4}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("huge search failed: %v", err)
	}
	if len([]rune(res.Flatten())) > kbQueryMaxChars+40 {
		t.Fatalf("expected bounded output <= %d runes, got %d", kbQueryMaxChars+40, len([]rune(res.Flatten())))
	}
}

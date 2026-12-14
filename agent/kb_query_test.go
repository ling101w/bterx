package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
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
	if !strings.Contains(res.Flatten(), "path: ") {
		t.Fatalf("expected absolute path pointer in search output, got: %s", res.Flatten())
	}
}

func TestKBQueryLargeCorpusBucketListingAndWordlistsIsolation(t *testing.T) {
	root := t.TempDir()
	workDir := filepath.Join(root, "data")
	kbDir := filepath.Join(root, "knowledge")
	wlDir := filepath.Join(root, "wordlists")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(kbDir, "hacktricks", "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(kbDir, "custom"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(kbDir, "wordlists"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(wlDir, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Populate >30 markdown docs so bucketed listing triggers.
	for i := 0; i < 35; i++ {
		p := filepath.Join(kbDir, "hacktricks", "src", filepath.FromSlash("topic-"+string(rune('a'+(i%26)))+string(rune('0'+(i/26)))+".md"))
		_ = os.WriteFile(p, []byte("# Topic\nGeneral reference note.\n"), 0o644)
	}
	_ = os.WriteFile(filepath.Join(kbDir, "hacktricks", "src", "ssrf-bypass.md"), []byte("# SSRF Parser Differential\nCheck URL host parsing and redirect handling.\n"), 0o644)
	_ = os.WriteFile(filepath.Join(kbDir, "custom", "01-guide.md"), []byte("# Quick Guide\nTimebox probes.\n"), 0o644)
	// A wordlist accidentally placed inside knowledge/wordlists must be skipped by kb_query doc search.
	_ = os.WriteFile(filepath.Join(kbDir, "wordlists", "common.txt"), []byte("ssrf\nadmin\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wlDir, "web", "common.txt"), []byte("admin\nlogin\n"), 0o644)

	t.Setenv("ARTEX_KB_DIR", kbDir)
	t.Setenv("ARTEX_WORDLISTS_DIR", wlDir)
	tool := NewKBQueryTool(workDir)

	// Listing summarizes large corpus into buckets and surfaces standalone wordlists dir.
	res, err := tool.Call(context.Background(), json.RawMessage(`{"query":"*"}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	out := res.Flatten()
	for _, want := range []string{"knowledge/hacktricks", "custom/01-guide.md", wlDir, "common.txt"} {
		if !strings.Contains(out, want) {
			t.Fatalf("large corpus listing missing %q:\n%s", want, out)
		}
	}

	// Search ranks path-matching ssrf-bypass.md first and skips knowledge/wordlists/common.txt.
	res, err = tool.Call(context.Background(), json.RawMessage(`{"query":"ssrf","limit":3}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("search failed: %v", err)
	}
	out = res.Flatten()
	if !strings.Contains(out, "ssrf-bypass.md") || strings.Contains(out, "wordlists/common.txt") {
		t.Fatalf("unexpected search result:\n%s", out)
	}
}

func TestKBFrontmatterMechanismQueryAndDeterministicPush(t *testing.T) {
	root := t.TempDir()
	workDir := filepath.Join(root, "data")
	kbDir := filepath.Join(root, "knowledge")
	mechDir := filepath.Join(kbDir, "mechanisms")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(mechDir, 0o755); err != nil {
		t.Fatal(err)
	}

	card1 := `---
id: proxy-path-norm
title: Reverse Proxy vs App Path Normalization Differential
category: parser-differential
summary: Compare edge proxy path decoding against application router canonicalization before concluding an access policy is consistent.
priority: 2
skills: [api-recon]
triggers:
  techs: [nginx, spring, tomcat]
  signals:
    - 403
    - path_prefix
---
# Reverse Proxy vs App Path Normalization Differential

Check encoding layers, segment normalization, and baseline error differentials.
`
	card2 := `---
id: token-trust-boundary
title: Auth Token Issuer and Audience Scope Verification
category: auth-boundary
summary: Verify issuer, audience, key-source, and tenant scoping across gateway and downstream services.
triggers:
  techs: [jwt, oidc, keycloak]
  signals: [401, token, auth]
---
# Auth Token Issuer and Audience Scope Verification

Inspect token validation middleware boundaries across services.
`
	if err := os.WriteFile(filepath.Join(mechDir, "proxy-path-norm.md"), []byte(card1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mechDir, "token-trust-boundary.md"), []byte(card2), 0o644); err != nil {
		t.Fatal(err)
	}
	// Plain unannotated doc mentioning nginx once should rank below structured mechanism card.
	if err := os.WriteFile(filepath.Join(kbDir, "plain-note.md"), []byte("# Plain Note\nNginx default port is 80.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Frontmatter parser checks both inline list and dashed list forms.
	fm, body := parseKBFrontmatter(card1)
	if !fm.IsStructured() || fm.ID != "proxy-path-norm" || fm.Priority != 2 {
		t.Fatalf("unexpected parsed frontmatter: %+v", fm)
	}
	if len(fm.Techs) != 3 || len(fm.Signals) != 2 || len(fm.Skills) != 1 || fm.Skills[0] != "api-recon" {
		t.Fatalf("unexpected parsed lists: techs=%v signals=%v skills=%v", fm.Techs, fm.Signals, fm.Skills)
	}
	if !strings.HasPrefix(strings.TrimSpace(body), "# Reverse Proxy") {
		t.Fatalf("frontmatter body not stripped cleanly: %q", body)
	}

	// 2. kb_query supports tech + signal filtering without requiring free-text query.
	t.Setenv("ARTEX_KB_DIR", kbDir)
	tool := NewKBQueryTool(workDir)
	res, err := tool.Call(context.Background(), json.RawMessage(`{"tech":"nginx,spring","signal":"403","limit":3}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("tech/signal kb_query failed: %v", err)
	}
	out := res.Flatten()
	if !strings.Contains(out, "id=proxy-path-norm") || !strings.Contains(out, "skills=api-recon") {
		t.Fatalf("expected structured mechanism metadata in kb_query output:\n%s", out)
	}
	if strings.Index(out, "proxy-path-norm.md") > strings.Index(out, "plain-note.md") && strings.Contains(out, "plain-note.md") {
		t.Fatalf("expected structured mechanism card to outrank plain note:\n%s", out)
	}

	// 3. Deterministic worker push matches assets & intent without LLM calls.
	assets := []*db.Asset{
		{ID: 1, URL: "https://gw.corp.test/api/v1/admin", Technologies: []string{"Nginx", "Spring Boot"}},
	}
	pushed := MatchMechanismCards(assets, "核查反代路径前缀 403 访问边界", []string{kbDir}, 3)
	if len(pushed) != 1 || pushed[0].ID != "proxy-path-norm" {
		t.Fatalf("expected proxy-path-norm matched deterministically, got %+v", pushed)
	}
	rendered := RenderMechanismCardsBlock(pushed)
	for _, want := range []string{"自动匹配的机理与差分核查卡", "proxy-path-norm", "api-recon", "proxy-path-norm.md"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered mechanism block missing %q:\n%s", want, rendered)
		}
	}
}

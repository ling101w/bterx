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
	for _, want := range []string{"查证提示卡", "当前实测证据优先", "proxy-path-norm", "api-recon", "proxy-path-norm.md"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered mechanism block missing %q:\n%s", want, rendered)
		}
	}
}

func TestKBScopeIsolationAndProvenanceMetadata(t *testing.T) {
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

	genericCard := `---
id: doc-link-audit
title: Generic Documentation Link Review
category: config-review
source: standard:doc-qa-guide
scope: generic
applicable_when: Reviewing static markdown portals with relative links
invalidation_conditions: Single-page generated docs with no external cross-links
summary: Check relative link targets and redirect chains against current rendered pages.
triggers:
  techs: [nginx, docs]
  signals: [404, redirect]
---
# Generic Documentation Link Review
Always confirm live response before recording a broken link.
`
	projectCard := `---
id: proj-alpha-secret-note
title: Project Alpha Internal Portal Note
category: project-note
source: task:proj-alpha
scope: project
project_id: proj-alpha
applicable_when: Only within authorized project proj-alpha
invalidation_conditions: Any other project or after portal migration
summary: Private note for docs.example.internal inside proj-alpha only.
triggers:
  techs: [nginx, docs]
  signals: [404, redirect]
---
# Project Alpha Internal Portal Note
Confidential project-specific details for docs.example.internal.
`
	companyCard := `---
id: corp-99-gateway-note
title: Company 99 Gateway Note
category: company-note
source: company:corp-99
scope: company
company_id: corp-99
applicable_when: Authorized engagements for company corp-99
invalidation_conditions: Out-of-scope tenants
summary: Company-scoped gateway header notes for docs.example.internal.
triggers:
  techs: [nginx, docs]
  signals: [404, redirect]
---
# Company 99 Gateway Note
Company-only configuration note.
`
	for name, body := range map[string]string{
		"doc-link-audit.md":       genericCard,
		"proj-alpha-secret.md":    projectCard,
		"corp-99-gateway-note.md": companyCard,
	} {
		if err := os.WriteFile(filepath.Join(mechDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("ARTEX_KB_DIR", kbDir)

	// 1. Default (generic-only) tool must NOT leak project or company cards even on identical host/tech keywords.
	defaultTool := NewKBQueryTool(workDir)
	listRes, err := defaultTool.Call(context.Background(), json.RawMessage(`{"query":"*"}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("default list failed: %v", err)
	}
	listOut := listRes.Flatten()
	if !strings.Contains(listOut, "doc-link-audit.md") || strings.Contains(listOut, "proj-alpha-secret") || strings.Contains(listOut, "corp-99-gateway") {
		t.Fatalf("default listing leaked restricted cards:\n%s", listOut)
	}
	if !strings.Contains(listOut, "2 restricted project/company card(s) omitted") {
		t.Fatalf("expected scope omission notice in listing:\n%s", listOut)
	}

	searchRes, err := defaultTool.Call(context.Background(), json.RawMessage(`{"query":"docs.example.internal","tech":"nginx,docs","signal":"404"}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("default search failed: %v", err)
	}
	searchOut := searchRes.Flatten()
	for _, want := range []string{
		"当前证据优先",
		"doc-link-audit.md",
		"source: standard:doc-qa-guide",
		"applicable_when: Reviewing static markdown portals",
		"invalidation_conditions: Single-page generated docs",
	} {
		if !strings.Contains(searchOut, want) {
			t.Fatalf("search output missing %q:\n%s", want, searchOut)
		}
	}
	if strings.Contains(searchOut, "proj-alpha-secret") || strings.Contains(searchOut, "corp-99-gateway") {
		t.Fatalf("search leaked restricted cross-project/company cards by matching same host name:\n%s", searchOut)
	}

	// 2. Explicit project permission unlocks ONLY proj-alpha, still blocks corp-99.
	scopedTool := NewKBQueryToolWithScope(workDir, KBScopeAuth{AllowedProjectIDs: []string{"proj-alpha"}})
	scopedRes, err := scopedTool.Call(context.Background(), json.RawMessage(`{"tech":"nginx,docs","signal":"404","limit":6}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("scoped search failed: %v", err)
	}
	scopedOut := scopedRes.Flatten()
	if !strings.Contains(scopedOut, "proj-alpha-secret.md") || strings.Contains(scopedOut, "corp-99-gateway") {
		t.Fatalf("expected proj-alpha allowed and corp-99 denied:\n%s", scopedOut)
	}

	// 3. MatchMechanismCardsWithScope enforces the exact same boundary.
	assets := []*db.Asset{{ID: 1, URL: "https://docs.example.internal", Technologies: []string{"nginx", "docs"}}}
	noAuth := MatchMechanismCardsWithScope(assets, "check 404 docs.example.internal", []string{kbDir}, KBScopeAuth{}, 5)
	if len(noAuth) != 1 || noAuth[0].ID != "doc-link-audit" {
		t.Fatalf("expected only generic card without scope auth, got %+v", noAuth)
	}
	withCorp := MatchMechanismCardsWithScope(assets, "check 404 docs.example.internal", []string{kbDir}, KBScopeAuth{AllowedCompanyIDs: []string{"corp-99"}}, 5)
	if len(withCorp) != 2 {
		t.Fatalf("expected generic + corp-99 cards (2), got %+v", withCorp)
	}
}

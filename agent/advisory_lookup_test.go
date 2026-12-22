package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestVersionMatchesRange(t *testing.T) {
	cases := []struct {
		ver  string
		expr string
		want bool
	}{
		{"10.4.0", ">=10.0.0, <10.4.1", true},
		{"10.4.1", ">=10.0.0, <10.4.1", false},
		{"9.5.9", ">=10.0.0, <10.4.1", false},
		{"v15.1.0-canary.1", ">=15.0.0, <=15.1.0", true},
		{"3.0.2", "<=2.4.58 || >=3.0.0, <3.0.4", true},
		{"3.0.4", "<=2.4.58 || >=3.0.0, <3.0.4", false},
		{"2.4.58", "<=2.4.58 || >=3.0.0, <3.0.4", true},
	}
	for _, tc := range cases {
		if got := VersionMatchesRange(tc.ver, tc.expr); got != tc.want {
			t.Errorf("VersionMatchesRange(%q, %q) = %v, want %v", tc.ver, tc.expr, got, tc.want)
		}
	}
}

func TestBuildAdvisoryIndexAndCVELookupTool(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cve-index.db")
	records := []AdvisoryRecord{
		{
			ID:               "CVE-2024-0001",
			Product:          "Grafana",
			Vendor:           "Grafana Labs",
			AffectedVersions: ">=10.0.0, <10.4.1",
			Severity:         "high",
			KEV:              true,
			Summary:          "Access control validation issue in dashboard API",
			ReferencePaths:   []string{"/api/dashboards/uid"},
			MatchHints:       []string{"status=200", "json_uid"},
			Source:           "offline-test-catalog",
		},
		{
			ID:               "CVE-2024-0002",
			Product:          "Grafana",
			Vendor:           "Grafana Labs",
			AffectedVersions: ">=9.0.0, <9.5.0",
			Severity:         "medium",
			KEV:              false,
			Summary:          "Legacy 9.x configuration header check",
			Source:           "offline-test-catalog",
		},
	}
	if err := BuildAdvisoryIndex(records, dbPath); err != nil {
		t.Fatalf("BuildAdvisoryIndex: %v", err)
	}
	t.Setenv("ARTEX_CVE_DB", dbPath)

	tool := NewCVELookupTool(dir)
	// Query version 10.4.0 -> matches CVE-2024-0001 only (excludes 9.x).
	in1, _ := json.Marshal(map[string]any{"product": "grafana", "version": "10.4.0"})
	res1, err := tool.Call(context.Background(), in1, nil)
	if err != nil || res1.IsError {
		t.Fatalf("cve_lookup 10.4.0 failed: err=%v res=%+v", err, res1)
	}
	out1 := res1.Flatten()
	if !strings.Contains(out1, "CVE-2024-0001") || strings.Contains(out1, "CVE-2024-0002") {
		t.Fatalf("unexpected 10.4.0 results: %s", out1)
	}
	if !strings.Contains(out1, "INV-008") {
		t.Fatalf("expected INV-008 hint notice in output: %s", out1)
	}

	// Patched version 10.4.1 -> excluded cleanly!
	in2, _ := json.Marshal(map[string]any{"product": "grafana", "version": "10.4.1"})
	res2, err := tool.Call(context.Background(), in2, nil)
	if err != nil || res2.IsError {
		t.Fatalf("cve_lookup 10.4.1 failed: err=%v res=%+v", err, res2)
	}
	if strings.Contains(res2.Flatten(), "CVE-2024-0001") {
		t.Fatalf("patched version 10.4.1 should not match CVE-2024-0001: %s", res2.Flatten())
	}

	// 3. FTS5 keyword + kev_only + cve_id + concurrent -race reads on shared host SQLite handle.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var args map[string]any
			switch idx % 3 {
			case 0:
				args = map[string]any{"keyword": "dashboard", "kev_only": true}
			case 1:
				args = map[string]any{"cve_id": "cve-2024-0001"}
			default:
				args = map[string]any{"product": "Grafana", "version": "9.4.0"}
			}
			raw, _ := json.Marshal(args)
			res, err := tool.Call(context.Background(), raw, nil)
			if err != nil || res.IsError {
				errs <- err
				return
			}
			out := res.Flatten()
			if idx%3 == 2 {
				if !strings.Contains(out, "CVE-2024-0002") || strings.Contains(out, "CVE-2024-0001") {
					t.Errorf("9.4.0 mismatch: %s", out)
				}
			} else if !strings.Contains(out, "CVE-2024-0001") {
				t.Errorf("concurrent query %d missing CVE-2024-0001: %s", idx, out)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent cve_lookup failed: %v", err)
		}
	}
}

func TestCVELookupJSONLFallbackAndMissingIndexHint(t *testing.T) {
	emptyDir := t.TempDir()
	t.Setenv("ARTEX_CVE_DB", "")
	t.Setenv("ARTEX_CVE_DIR", "")
	t.Setenv("ARTEX_KB_DIR", "")

	// Missing index degrades gracefully without error.
	emptyTool := NewCVELookupTool(emptyDir)
	in, _ := json.Marshal(map[string]any{"product": "nginx"})
	res, err := emptyTool.Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("missing index should not error: err=%v res=%+v", err, res)
	}
	if !strings.Contains(res.Flatten(), `"source":"none"`) {
		t.Fatalf("expected source=none hint, got %s", res.Flatten())
	}

	// JSONL fallback directory works without SQLite DB.
	cveDir := filepath.Join(emptyDir, "knowledge", "cves")
	if err := os.MkdirAll(cveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	line := `{"cve_id":"CVE-2025-9999","product":"Next.js","affected_versions":">=15.0.0, <15.2.3","severity":"high","kev":true,"summary":"Middleware header validation check"}` + "\n"
	if err := os.WriteFile(filepath.Join(cveDir, "web.jsonl"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	in2, _ := json.Marshal(map[string]any{"product": "next.js", "version": "15.1.0"})
	res2, err := emptyTool.Call(context.Background(), in2, nil)
	if err != nil || res2.IsError || !strings.Contains(res2.Flatten(), "CVE-2025-9999") {
		t.Fatalf("jsonl fallback failed: err=%v out=%s", err, res2.Flatten())
	}
}

package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestJSExtractSourceMapUnpackAndAutoCVEMatch(t *testing.T) {
	workDir := t.TempDir()
	dbPath := filepath.Join(workDir, "cve-index.db")
	if err := BuildAdvisoryIndex([]AdvisoryRecord{
		{
			ID:               "CVE-2024-99999",
			Product:          "lodash",
			Vendor:           "lodash",
			Severity:         "high",
			Summary:          "Prototype Pollution in lodash",
			AffectedVersions: "<4.17.21",
		},
	}, dbPath); err != nil {
		t.Fatalf("BuildAdvisoryIndex: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><script src="/assets/vendor.js"></script><script src="/assets/app.js"></script></head></html>`))
	})
	mux.HandleFunc("/.vite/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"src/admin.ts":{"file":"assets/admin.js"}}`))
	})
	mux.HandleFunc("/assets/vendor.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`console.log("vendor");`))
	})
	mux.HandleFunc("/assets/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte("const baseURL = '/api/v2';\ntrpc.billing.getInvoice.useQuery();\n//# sourceMappingURL=app.js.map\n"))
	})
	mux.HandleFunc("/assets/admin.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`fetch("/admin/export-users?org=1");`))
	})
	mux.HandleFunc("/assets/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		sm := map[string]any{
			"version": 3,
			"sources": []string{"webpack:///src/orders.ts", "webpack:///package.json"},
			"sourcesContent": []string{
				`export async function del(id: string) { return fetch("/api/v2/secret-internal/delete/" + id); }`,
				`{"name":"demo-app","dependencies":{"lodash":"^4.17.15"}}`,
			},
		}
		_ = json.NewEncoder(w).Encode(sm)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tool := NewJSExtractToolWithWorkDir(nil, 0, workDir, nil)
	in, _ := json.Marshal(map[string]any{"urls": []string{srv.URL + "/"}})
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("js_extract failed: err=%v text=%s", err, res.Flatten())
	}
	out := res.Flatten()
	for _, want := range []string{
		"/api/trpc/billing.getInvoice",
		"/admin/export-users?org=1",
		"/api/v2/secret-internal/delete/",
		"CVE-2024-99999",
		"lodash",
		"/.vite/manifest.json",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in js_extract output, got:\n%s", want, out)
		}
	}
}

func TestRefusalAuditGuardSingleClarification(t *testing.T) {
	g := NewRefusalAuditGuard()
	d1 := g.RecordAndDecide(42, "intent-1", "example.com")
	if !d1.AllowClarify || d1.HaltedForHumanSwitch || d1.Attempts != 1 {
		t.Fatalf("first refusal should allow single clarification: %+v", d1)
	}
	d2 := g.RecordAndDecide(42, "intent-1", "example.com")
	if d2.AllowClarify || !d2.HaltedForHumanSwitch || d2.Attempts != 2 {
		t.Fatalf("second refusal must halt for human/model switch: %+v", d2)
	}
}

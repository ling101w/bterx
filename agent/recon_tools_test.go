package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReconProbeAndJSExtractTools(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Server", "nginx/1.25.4")
			w.Header().Set("X-Powered-By", "Next.js")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><title>Portal Demo</title></head><body><script src="/static/app.js"></script></body></html>`))
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`
				const apiBase = NEXT_PUBLIC_API_BASE;
				fetch("/api/v2/invoices?account_id=1&status=open");
				axios.post("/admin/export/users");
			`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. Test recon_probe captures status, title, technologies, and server header cleanly.
	probeTool := NewReconProbeTool(nil, 0, nil)
	probeIn, _ := json.Marshal(map[string]any{"targets": []string{srv.URL}, "persist": false})
	probeRes, err := probeTool.Call(context.Background(), probeIn, nil)
	if err != nil || probeRes.IsError {
		t.Fatalf("recon_probe failed: err=%v res=%+v", err, probeRes)
	}
	probeOut := probeRes.Flatten()
	for _, want := range []string{`"status_code":200`, `"title":"Portal Demo"`, `"Nginx"`, `"Next.js"`} {
		if !strings.Contains(probeOut, want) {
			t.Fatalf("recon_probe output missing %s: %s", want, probeOut)
		}
	}

	// 2. Test js_extract discovers linked <script src> and extracts API endpoints, params, and public config keys.
	jsTool := NewJSExtractTool(nil, 0, nil)
	jsIn, _ := json.Marshal(map[string]any{"urls": []string{srv.URL}})
	jsRes, err := jsTool.Call(context.Background(), jsIn, nil)
	if err != nil || jsRes.IsError {
		t.Fatalf("js_extract failed: err=%v res=%+v", err, jsRes)
	}
	var parsed struct {
		FetchedCount int      `json:"fetched_count"`
		FetchedURLs  []string `json:"fetched_urls"`
		Endpoints    []string `json:"endpoints"`
		Params       []string `json:"params"`
		ConfigKeys   []string `json:"config_keys"`
	}
	if err := json.Unmarshal([]byte(jsRes.Flatten()), &parsed); err != nil {
		t.Fatalf("decode js_extract JSON: %v (%s)", err, jsRes.Flatten())
	}
	if parsed.FetchedCount != 2 {
		t.Fatalf("fetched_count=%d, want 2 (%+v)", parsed.FetchedCount, parsed)
	}
	joined := strings.Join(append(append(append([]string{}, parsed.FetchedURLs...), parsed.Endpoints...), append(parsed.Params, parsed.ConfigKeys...)...), "\n")
	for _, want := range []string{"/static/app.js", "/api/v2/invoices?account_id=1&status=open", "/admin/export/users", "account_id", "NEXT_PUBLIC_API_BASE"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("js_extract parsed output missing %q: %+v", want, parsed)
		}
	}
}

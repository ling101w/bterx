package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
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

func TestReconProbeAndJSExtractEnforceAssetGateAndPersistPG(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no postgres DSN: %v", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	task, err := pg.CreateTask("Recon gate & persist test", "verify asset gate", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	var blockedHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/allowed":
			w.Header().Set("Server", "Caddy")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><title>Allowed App</title></head><body><script src="/forbidden/bundle.js"></script><script src="/ok.js"></script></body></html>`))
		case "/ok.js":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`fetch("/api/v1/health");`))
		case "/forbidden", "/forbidden/bundle.js":
			blockedHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`fetch("/api/secret/should-never-fetch");`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Install global block rule matching "/forbidden" URLs.
	rule, err := pg.CreateAssetInterceptRule("fuzzy_url", srv.URL+"/forbidden", "test block forbidden path", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteAssetInterceptRule(rule.ID) })

	as := pg.Assets()

	// 1. recon_probe blocks /forbidden (0 hits!) and persists /allowed into PG assets table!
	probeTool := NewReconProbeTool(as, task.ID, nil)
	probeIn, _ := json.Marshal(map[string]any{
		"targets": []string{srv.URL + "/forbidden", srv.URL + "/allowed"},
		"persist": true,
	})
	probeRes, err := probeTool.Call(context.Background(), probeIn, nil)
	if err != nil || probeRes.IsError {
		t.Fatalf("recon_probe PG failed: err=%v res=%+v", err, probeRes)
	}
	var pOut struct {
		Results []reconProbeResult `json:"results"`
	}
	if err := json.Unmarshal([]byte(probeRes.Flatten()), &pOut); err != nil {
		t.Fatalf("decode recon_probe result: %v", err)
	}
	if len(pOut.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(pOut.Results))
	}
	if pOut.Results[0].Allowed || pOut.Results[0].BlockedReason == "" {
		t.Fatalf("expected /forbidden to be blocked by AssetGate, got %+v", pOut.Results[0])
	}
	if !pOut.Results[1].Allowed || pOut.Results[1].AssetID <= 0 || pOut.Results[1].StatusCode != 200 {
		t.Fatalf("expected /allowed to persist asset_id>0, got %+v", pOut.Results[1])
	}
	t.Cleanup(func() { _, _ = as.DeleteByIDs([]int64{pOut.Results[1].AssetID}) })

	// 2. js_extract fetches /allowed + /ok.js, but blocks linked <script src="/forbidden/bundle.js"> BEFORE hitting the server!
	jsTool := NewJSExtractTool(as, task.ID, nil)
	jsIn, _ := json.Marshal(map[string]any{"urls": []string{srv.URL + "/allowed"}})
	jsRes, err := jsTool.Call(context.Background(), jsIn, nil)
	if err != nil || jsRes.IsError {
		t.Fatalf("js_extract PG failed: err=%v res=%+v", err, jsRes)
	}
	var jOut struct {
		FetchedCount int      `json:"fetched_count"`
		Endpoints    []string `json:"endpoints"`
		BlockedURLs  []string `json:"blocked_urls"`
	}
	if err := json.Unmarshal([]byte(jsRes.Flatten()), &jOut); err != nil {
		t.Fatalf("decode js_extract result: %v", err)
	}
	if len(jOut.BlockedURLs) == 0 || !strings.Contains(jOut.BlockedURLs[0], "/forbidden/bundle.js") {
		t.Fatalf("expected /forbidden/bundle.js in blocked_urls, got %+v", jOut)
	}
	if !strings.Contains(strings.Join(jOut.Endpoints, ","), "/api/v1/health") {
		t.Fatalf("expected /api/v1/health extracted from /ok.js, got %+v", jOut.Endpoints)
	}
	if hits := blockedHits.Load(); hits != 0 {
		t.Fatalf("AssetGate failed: blocked endpoint received %d HTTP requests, want 0", hits)
	}
}

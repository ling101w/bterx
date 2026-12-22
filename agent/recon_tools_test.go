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
		case "/redir-to-forbidden":
			w.Header().Set("Location", "/forbidden")
			w.WriteHeader(http.StatusFound)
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

	// 1. recon_probe blocks /forbidden and 302->/forbidden (0 hits!) and persists /allowed into PG assets table!
	probeTool := NewReconProbeTool(as, task.ID, nil)
	probeIn, _ := json.Marshal(map[string]any{
		"targets": []string{srv.URL + "/forbidden", srv.URL + "/allowed", srv.URL + "/redir-to-forbidden"},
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
	if len(pOut.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(pOut.Results))
	}
	if pOut.Results[0].Allowed || pOut.Results[0].BlockedReason == "" {
		t.Fatalf("expected /forbidden to be blocked by AssetGate, got %+v", pOut.Results[0])
	}
	if !pOut.Results[1].Allowed || pOut.Results[1].AssetID <= 0 || pOut.Results[1].StatusCode != 200 {
		t.Fatalf("expected /allowed to persist asset_id>0, got %+v", pOut.Results[1])
	}
	if pOut.Results[2].Allowed || !strings.Contains(pOut.Results[2].BlockedReason, "redirect blocked") {
		t.Fatalf("expected 302->/forbidden redirect to be blocked by AssetGate, got %+v", pOut.Results[2])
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

func TestReconProbeUpgradedEnginesFallbackRedirectAndCommonPaths(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Location", "/app")
			w.WriteHeader(http.StatusFound)
		case "/app":
			if r.Header.Get("X-Test-Auth") != "token-123" || r.Header.Get("Cookie") != "sid=abc" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Server", "nginx/1.25.4")
			w.Header().Set("X-Powered-By", "PHP/8.1.27")
			w.Header().Add("Set-Cookie", "rememberMe=deleteMe; Path=/; HttpOnly")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><title>Enterprise Portal</title><meta name="generator" content="WordPress 6.4.2"><link rel="icon" href="/assets/fav.ico"></head><body><div class="wp-content/themes/demo">hi</div></body></html>`))
		case "/assets/fav.ico":
			w.Header().Set("Content-Type", "image/x-icon")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("FAKE-ICO-BINARY-BYTES-1234567890"))
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /internal\n"))
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"openapi":"3.0.0"}`))
		case "/swagger.json":
			// SPA HTML 200 fallback should be filtered out for .json probes.
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>Not Found</body></html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Strip scheme to verify automatic https:// -> http:// fallback!
	hostPortOnly := strings.TrimPrefix(srv.URL, "http://")

	probeTool := NewReconProbeTool(nil, 0, nil)
	in, _ := json.Marshal(map[string]any{
		"targets":            []string{hostPortOnly + "/start"},
		"persist":            false,
		"follow_redirects":   true,
		"fetch_favicon":      true,
		"probe_common_paths": true,
		"headers":            map[string]string{"X-Test-Auth": "token-123"},
		"cookie":             "sid=abc",
	})
	res, err := probeTool.Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("recon_probe upgraded failed: err=%v res=%+v", err, res)
	}
	var out struct {
		Results []reconProbeResult `json:"results"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode recon_probe result: %v (%s)", err, res.Flatten())
	}
	if len(out.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(out.Results))
	}
	r := out.Results[0]
	if r.StatusCode != 200 || !strings.HasSuffix(r.FinalURL, "/app") || len(r.RedirectChain) != 1 {
		t.Fatalf("expected https->http fallback + 302 redirect to /app, got %+v", r)
	}
	if r.FaviconHash == "" {
		t.Fatalf("expected non-empty favicon_hash, got %+v", r)
	}
	// Verify exact structured versions extracted for Nginx, PHP, WordPress, plus Apache Shiro cookie detection.
	versions := map[string]string{}
	for _, c := range r.Components {
		versions[strings.ToLower(c.Name)] = c.Version
	}
	if versions["nginx"] != "1.25.4" || versions["php"] != "8.1.27" || versions["wordpress"] != "6.4.2" {
		t.Fatalf("missing exact component versions: %+v", r.Components)
	}
	if _, ok := versions["apache shiro"]; !ok {
		t.Fatalf("expected Apache Shiro cookie detection, got %+v", r.Components)
	}
	if len(r.CookieNames) == 0 || r.CookieNames[0] != "rememberMe" {
		t.Fatalf("expected rememberMe in cookie_names, got %+v", r.CookieNames)
	}
	paths := map[string]int{}
	for _, p := range r.InterestingPaths {
		paths[p.Path] = p.StatusCode
	}
	if paths["/robots.txt"] != 200 || paths["/openapi.json"] != 200 {
		t.Fatalf("expected /robots.txt and /openapi.json in interesting_paths, got %+v", r.InterestingPaths)
	}
	if _, leaked := paths["/swagger.json"]; leaked {
		t.Fatalf("HTML catch-all for /swagger.json should be excluded, got %+v", r.InterestingPaths)
	}
}

func TestJSExtractASTTemplatesChunksGraphQLSourceMapsAndSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			if r.Header.Get("Cookie") != "auth=ok" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<!doctype html><html><head><script>
				const cfg = { endpoint: "/v2/secrets/rotate", graphqlUrl: "/graphql" };
				fetch(` + "`" + `${apiHost}/api/v3/orders/${orderId}?tenant_id=42` + "`" + `);
			</script><script src="/static/main.js"></script></head><body></body></html>`))
		case "/static/main.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`
				const chunkPath = "/_next/static/chunks/admin-panel.js";
				const bucket = "https://acme-backups.s3.amazonaws.com";
				const awsKey = "AKIAIOSFODNN7EXAMPLE";
				const gql = ` + "`" + `mutation PromoteAdmin($uid: ID!) { promote(id: $uid) { ok } }` + "`" + `;
				axios.post("/internal/billing/" + accountId + "/export");
				//# sourceMappingURL=main.js.map
			`))
		case "/_next/static/chunks/admin-panel.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`
				const envKey = VITE_ADMIN_API_BASE;
				fetch("/admin/audit-logs?page=1");
			`))
		case "/static/main.js.map":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"version":3,"sources":["app.ts"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	jsTool := NewJSExtractTool(nil, 0, nil)
	in, _ := json.Marshal(map[string]any{
		"urls":             []string{srv.URL + "/"},
		"follow_scripts":   true,
		"check_sourcemaps": true,
		"cookie":           "auth=ok",
	})
	res, err := jsTool.Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("js_extract AST failed: err=%v res=%+v", err, res)
	}
	var out struct {
		FetchedCount   int               `json:"fetched_count"`
		ASTParsedCount int               `json:"ast_parsed_count"`
		Endpoints      []string          `json:"endpoints"`
		GraphQLOps     []string          `json:"graphql_ops"`
		Params         []string          `json:"params"`
		ConfigKeys     []string          `json:"config_keys"`
		SecretHints    []jsSecretHint    `json:"secret_hints"`
		SourceMaps     []jsSourceMapInfo `json:"sourcemaps"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode js_extract AST JSON: %v (%s)", err, res.Flatten())
	}
	if out.FetchedCount != 3 || out.ASTParsedCount < 3 {
		t.Fatalf("expected 3 fetched (html+main+async chunk) and >=3 AST parses, got fetched=%d ast=%d", out.FetchedCount, out.ASTParsedCount)
	}
	eps := strings.Join(out.Endpoints, "\n")
	for _, want := range []string{
		"/v2/secrets/rotate",
		"/graphql",
		"/api/v3/orders/{orderId}?tenant_id=42",
		"/internal/billing/{accountId}/export",
		"/admin/audit-logs?page=1",
	} {
		if !strings.Contains(eps, want) {
			t.Fatalf("missing AST endpoint %q in %v", want, out.Endpoints)
		}
	}
	if !strings.Contains(strings.Join(out.GraphQLOps, ","), "mutation PromoteAdmin") {
		t.Fatalf("missing GraphQL op PromoteAdmin: %v", out.GraphQLOps)
	}
	params := strings.Join(out.Params, ",")
	for _, want := range []string{"orderId", "tenant_id", "accountId", "page"} {
		if !strings.Contains(params, want) {
			t.Fatalf("missing param %q in %v", want, out.Params)
		}
	}
	if !strings.Contains(strings.Join(out.ConfigKeys, ","), "VITE_ADMIN_API_BASE") {
		t.Fatalf("missing async chunk config key VITE_ADMIN_API_BASE: %v", out.ConfigKeys)
	}
	if len(out.SourceMaps) != 1 || !out.SourceMaps[0].Accessible {
		t.Fatalf("expected accessible main.js.map, got %+v", out.SourceMaps)
	}
	foundAWS := false
	foundS3 := false
	for _, sh := range out.SecretHints {
		if sh.Kind == "aws_access_key" {
			foundAWS = true
			if strings.Contains(sh.Preview, "AKIAIOSFODNN7EXAMPLE") {
				t.Fatalf("secret preview should be masked, got raw %q", sh.Preview)
			}
		}
		if sh.Kind == "cloud_storage_bucket" {
			foundS3 = true
		}
	}
	if !foundAWS || !foundS3 {
		t.Fatalf("expected masked aws_access_key and cloud_storage_bucket hints, got %+v", out.SecretHints)
	}
}

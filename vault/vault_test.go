package vault

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestKeyringEncryptDecryptAndFilePersistence(t *testing.T) {
	dir := t.TempDir()
	kr1, err := LoadOrCreateKeyring(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyring: %v", err)
	}
	sealed, err := kr1.Encrypt([]byte("super-secret-session-token"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if strings.Contains(sealed, "super-secret") {
		t.Fatalf("ciphertext leaked plaintext: %s", sealed)
	}
	// Reload from disk and decrypt.
	kr2, err := LoadOrCreateKeyring(dir)
	if err != nil {
		t.Fatalf("reload Keyring: %v", err)
	}
	plain, err := kr2.Decrypt(sealed)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(plain) != "super-secret-session-token" {
		t.Fatalf("got %q, want %q", string(plain), "super-secret-session-token")
	}
}

func TestSessionJarMatchingHarvestingAndTOTP(t *testing.T) {
	now := time.Unix(1700000000, 0)
	jar := &SessionJar{}
	if err := jar.ImportCookieString("sid=secret_sid_12345; theme=dark", "https://app.example.com/api"); err != nil {
		t.Fatalf("ImportCookieString: %v", err)
	}
	jar.UpsertCookie(CookieEntry{
		Name:      "expired_tok",
		Value:     "old_val_9999",
		Domain:    "app.example.com",
		HostOnly:  true,
		Path:      "/",
		ExpiresAt: now.Unix() - 10,
	})
	jar.SetHeader("Authorization", "Bearer top_secret_jwt_abc", "app.example.com")
	// RFC 6238 SHA-1 test vector secret ("12345678901234567890" -> GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
	jar.TOTPSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

	code, err := GenerateTOTP(jar.TOTPSecret, time.Unix(59, 0))
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	if code != "287082" {
		t.Fatalf("RFC 6238 TOTP(t=59) = %s, want 287082", code)
	}

	// Same-host request gets cookies + Authorization, skipping expired cookie.
	u, _ := url.Parse("https://app.example.com/api/orders")
	hdr := http.Header{"Authorization": {"Bearer old_stale_token"}}
	inj := jar.ApplyToHeaders(u, hdr, "user_a", now)
	if got := hdr.Get("Authorization"); got != "Bearer top_secret_jwt_abc" {
		t.Fatalf("Authorization = %q", got)
	}
	if !strings.Contains(hdr.Get("Cookie"), "sid=secret_sid_12345") || strings.Contains(hdr.Get("Cookie"), "expired_tok") {
		t.Fatalf("unexpected Cookie header: %q", hdr.Get("Cookie"))
	}
	if len(inj.Values) == 0 {
		t.Fatalf("expected injected secret values tracked for redaction")
	}

	// Cross-host request must NOT receive HeaderDomain-bound Authorization or hostOnly cookies.
	uOther, _ := url.Parse("https://other.example.com/api/orders")
	hdrOther := http.Header{}
	jar.ApplyToHeaders(uOther, hdrOther, "user_a", now)
	if hdrOther.Get("Authorization") != "" || hdrOther.Get("Cookie") != "" {
		t.Fatalf("leaked credentials to wrong host: %+v", hdrOther)
	}

	// Set-Cookie ingestion updates jar.
	if !jar.IngestSetCookies(u, []string{"sid=rotated_sid_98765; Path=/; HttpOnly; Secure"}, now) {
		t.Fatalf("expected Set-Cookie ingestion to report changed=true")
	}
	summary := jar.Summary("user_a", "member", "tenant1", "alice", "verified", now)
	if summary.PlaintextSecretsExposed {
		t.Fatalf("summary must report plaintext_secrets_exposed=false")
	}
	if summary.CookieCount != 3 || summary.ExpiredCookieCount != 1 {
		t.Fatalf("unexpected cookie counts: %+v", summary)
	}
}

func TestRequestMutatorDeclarativeAndSandboxJS(t *testing.T) {
	ctx := context.Background()
	fixed := time.Unix(1700000000, 0)

	// 1. Declarative HMAC-SHA256 with custom template and OmitNonce=true.
	dec := &RequestMutator{
		ID:            "mut_hmac",
		Mode:          MutatorModeDeclarative,
		Algorithm:     "hmac_sha256",
		Template:      "{{METHOD}}|{{PATH}}|{{TIMESTAMP}}|{{BODY}}",
		OmitNonce:     true,
		OutputHeader:  "X-Custom-Sign",
		PrimarySecret: "my_super_secret_key",
	}
	u, _ := url.Parse("https://api.example.com/v1/pay?b=2&a=1")
	req := &MutableHTTPRequest{Method: "POST", URL: u, Headers: http.Header{}, Body: []byte(`{"amt":100}`)}
	res, err := dec.Apply(ctx, req, fixed)
	if err != nil {
		t.Fatalf("declarative Apply: %v", err)
	}
	if req.Headers.Get("X-Nonce") != "" {
		t.Fatalf("OmitNonce=true should not inject X-Nonce")
	}
	if req.Headers.Get("X-Timestamp") != "1700000000" {
		t.Fatalf("unexpected X-Timestamp: %q", req.Headers.Get("X-Timestamp"))
	}
	if len(req.Headers.Get("X-Custom-Sign")) != 64 {
		t.Fatalf("expected 64-hex HMAC-SHA256 signature, got %q", req.Headers.Get("X-Custom-Sign"))
	}
	if res.URL == "" || len(res.InjectedValues) == 0 {
		t.Fatalf("expected result metadata")
	}

	// 2. Sandbox JS with built-in crypto helper & DryRunTest redaction.
	jsMut := &RequestMutator{
		ID:            "mut_js",
		Mode:          MutatorModeSandboxJS,
		PrimarySecret: "ultra_secret_app_key_99",
		JSScript: `
function mutate(req, secrets) {
  var sig = crypto.hmacSha256(secrets.primary, req.method + ":" + req.path + ":" + req.timestamp);
  return {
    headers: { "X-JS-Sign": sig, "X-Raw-Leak-Test": secrets.primary },
    query: { "sig_ts": req.timestamp }
  };
}`,
	}
	dry, err := jsMut.DryRunTest(ctx, "GET", "https://api.example.com/v1/user", nil, nil)
	if err != nil {
		t.Fatalf("sandbox_js DryRunTest: %v", err)
	}
	if len(dry.AppliedHeaders["X-JS-Sign"]) != 64 {
		t.Fatalf("expected 64-hex JS HMAC signature, got %q", dry.AppliedHeaders["X-JS-Sign"])
	}
	if strings.Contains(dry.AppliedHeaders["X-Raw-Leak-Test"], "ultra_secret_app_key_99") {
		t.Fatalf("DryRunTest failed to redact primary secret from non-Authorization header: %q", dry.AppliedHeaders["X-Raw-Leak-Test"])
	}

	// 3. Sandbox JS infinite-loop protection (hard timeout).
	loopMut := &RequestMutator{
		ID:       "mut_loop",
		Mode:     MutatorModeSandboxJS,
		JSScript: `function mutate(req, secrets) { while (true) {} }`,
	}
	start := time.Now()
	_, err = loopMut.Apply(ctx, &MutableHTTPRequest{Method: "GET", URL: u}, fixed)
	if err == nil {
		t.Fatalf("expected infinite loop JS mutator to fail on timeout")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("JS timeout took too long: %v", time.Since(start))
	}
}

func TestLoginRecipeExecutionAndTracker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"access_token": "fresh_jwt_token_xyz"},
		})
	}))
	defer srv.Close()

	jar := &SessionJar{}
	recipe := LoginRecipe{
		ContextID:         "user_a",
		Method:            http.MethodPost,
		URL:               srv.URL + "/api/login",
		Body:              `{"user":"alice"}`,
		ExtractFrom:       "json_body",
		ExtractKey:        "/data/access_token",
		InjectAs:          "header",
		InjectHeaderName:  "Authorization",
		InjectFormat:      "bearer",
		FailureThreshold:  2,
		MaxReauthAttempts: 2,
	}
	tracker := NewReauthTracker()
	if reauth, _ := tracker.ObserveStatus("user_a", 401, recipe); reauth {
		t.Fatalf("first 401 should not trigger reauth when threshold=2")
	}
	if reauth, _ := tracker.ObserveStatus("user_a", 401, recipe); !reauth {
		t.Fatalf("second 401 should trigger reauth")
	}
	res := tracker.Execute(context.Background(), srv.Client(), recipe, jar)
	if !res.Success {
		t.Fatalf("reauth failed: %+v", res)
	}
	if got := jar.Headers["Authorization"]; got != "Bearer fresh_jwt_token_xyz" {
		t.Fatalf("Authorization = %q", got)
	}
	if !IsRetrySafeMethod("GET") || IsRetrySafeMethod("POST") || IsRetrySafeMethod("DELETE") {
		t.Fatalf("IsRetrySafeMethod contract broken")
	}
}

func TestExtractSessionFromCredentialText(t *testing.T) {
	// 1. JSON credential material with Bearer token + Cookie + URL scopes host cleanly.
	jar, host, ok := ExtractSessionFromCredentialText(
		"sandbox 钱包测试账号 A",
		`{"url":"https://api.eudi-hub.gov.de/v1/profile","x-auth-token":"deadbeef0123456789abcdef01234567","cookie":"sid=live_sess_987654; theme=dark"}`,
	)
	if !ok || host != "api.eudi-hub.gov.de" || jar == nil {
		t.Fatalf("expected structured extraction, got ok=%v host=%q jar=%+v", ok, host, jar)
	}
	if jar.Headers["X-Auth-Token"] != "deadbeef0123456789abcdef01234567" || len(jar.Cookies) != 2 {
		t.Fatalf("unexpected jar contents: %+v", jar)
	}

	// 2. Placeholders and plain non-HTTP notes must be rejected cleanly.
	if _, _, ok := ExtractSessionFromCredentialText("占位符测试", `{"authorization":"Bearer <token>"}`); ok {
		t.Fatal("placeholder token must not be extracted into sealed vault")
	}
	if _, _, ok := ExtractSessionFromCredentialText("纯笔记", "登录页位于 https://example.test/login 需短信验证码"); ok {
		t.Fatal("non-credential note must not be extracted into sealed vault")
	}
}

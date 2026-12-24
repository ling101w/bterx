package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LoginRecipe defines a deterministic credential-refresh procedure triggered
// when a sealed identity context hits consecutive 401/403 responses.
type LoginRecipe struct {
	ContextID          string            `json:"context_id"`
	Method             string            `json:"method"`                        // default POST
	URL                string            `json:"url"`                           // login endpoint URL
	Headers            map[string]string `json:"headers,omitempty"`
	Body               string            `json:"body,omitempty"`                // may contain {{TOTP}} placeholder
	ExtractFrom        string            `json:"extract_from"`                  // json_body | response_header | set_cookie
	ExtractKey         string            `json:"extract_key,omitempty"`         // JSON Pointer (/data/token), header name, or cookie name (empty = all Set-Cookie)
	InjectAs           string            `json:"inject_as,omitempty"`           // header | cookie (for json_body/response_header)
	InjectHeaderName   string            `json:"inject_header_name,omitempty"`  // e.g. Authorization
	InjectFormat       string            `json:"inject_format,omitempty"`       // raw | bearer
	FailureThreshold   int               `json:"failure_threshold,omitempty"`   // consecutive 401/403 before reauth (1..5, default 2)
	MaxReauthAttempts  int               `json:"max_reauth_attempts,omitempty"` // 1..5, default 3
}

// ReauthResult reports the outcome of executing a LoginRecipe.
type ReauthResult struct {
	Success    bool   `json:"success"`
	StatusCode int    `json:"status_code"`
	Detail     string `json:"detail"`
	Exhausted  bool   `json:"exhausted,omitempty"`
}

// ReauthTracker coordinates single-flight auto-reauthentication per identity
// context with consecutive failure counting and exhaustion protection.
type ReauthTracker struct {
	mu       sync.Mutex
	failures map[string]int
	attempts map[string]int
	inFlight map[string]*sync.Mutex
}

// NewReauthTracker creates a thread-safe auto-reauth state tracker.
func NewReauthTracker() *ReauthTracker {
	return &ReauthTracker{
		failures: map[string]int{},
		attempts: map[string]int{},
		inFlight: map[string]*sync.Mutex{},
	}
}

// IsRetrySafeMethod reports whether an HTTP method is safe to auto-retry after
// refreshing expired credentials (strictly idempotent read methods only).
func IsRetrySafeMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return false
	}
}

// ObserveStatus records an HTTP response status for contextID and reports
// whether consecutive 401/403 failures have crossed recipe's threshold.
func (t *ReauthTracker) ObserveStatus(contextID string, statusCode int, recipe LoginRecipe) (shouldReauth bool, exhausted bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if statusCode >= 200 && statusCode < 400 {
		t.failures[contextID] = 0
		return false, false
	}
	if statusCode != http.StatusUnauthorized && statusCode != http.StatusForbidden {
		return false, false
	}
	threshold := clampInt(recipe.FailureThreshold, 1, 5, 2)
	maxAttempts := clampInt(recipe.MaxReauthAttempts, 1, 5, 3)

	t.failures[contextID]++
	if t.failures[contextID] < threshold {
		return false, false
	}
	if t.attempts[contextID] >= maxAttempts {
		return false, true
	}
	return true, false
}

// Execute runs recipe under a per-context single-flight lock and updates jar in place.
func (t *ReauthTracker) Execute(ctx context.Context, client *http.Client, recipe LoginRecipe, jar *SessionJar) ReauthResult {
	if jar == nil {
		return ReauthResult{Detail: "session jar is nil"}
	}
	maxAttempts := clampInt(recipe.MaxReauthAttempts, 1, 5, 3)

	t.mu.Lock()
	lock := t.inFlight[recipe.ContextID]
	if lock == nil {
		lock = &sync.Mutex{}
		t.inFlight[recipe.ContextID] = lock
	}
	t.mu.Unlock()

	lock.Lock()
	defer lock.Unlock()

	t.mu.Lock()
	if t.attempts[recipe.ContextID] >= maxAttempts {
		t.mu.Unlock()
		return ReauthResult{Exhausted: true, Detail: fmt.Sprintf("reauth attempts exhausted (%d/%d)", maxAttempts, maxAttempts)}
	}
	t.attempts[recipe.ContextID]++
	t.mu.Unlock()

	res := ExecuteLoginRecipe(ctx, client, recipe, jar)
	if res.Success {
		t.mu.Lock()
		t.failures[recipe.ContextID] = 0
		t.mu.Unlock()
	}
	return res
}

// ExecuteLoginRecipe performs one deterministic login request and updates jar.
func ExecuteLoginRecipe(ctx context.Context, client *http.Client, recipe LoginRecipe, jar *SessionJar) ReauthResult {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	u, err := url.Parse(strings.TrimSpace(recipe.URL))
	if err != nil || u.Hostname() == "" {
		return ReauthResult{Detail: "invalid login recipe URL"}
	}
	method := strings.ToUpper(strings.TrimSpace(recipe.Method))
	if method == "" {
		method = http.MethodPost
	}
	bodyStr := recipe.Body
	if strings.Contains(bodyStr, "{{TOTP}}") && strings.TrimSpace(jar.TOTPSecret) != "" {
		if code, terr := GenerateTOTP(jar.TOTPSecret, time.Now()); terr == nil {
			bodyStr = strings.ReplaceAll(bodyStr, "{{TOTP}}", code)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewBufferString(bodyStr))
	if err != nil {
		return ReauthResult{Detail: "build login request: " + err.Error()}
	}
	for k, v := range recipe.Headers {
		if strings.Contains(v, "{{TOTP}}") && strings.TrimSpace(jar.TOTPSecret) != "" {
			if code, terr := GenerateTOTP(jar.TOTPSecret, time.Now()); terr == nil {
				v = strings.ReplaceAll(v, "{{TOTP}}", code)
			}
		}
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return ReauthResult{Detail: "login request failed: " + err.Error()}
	}
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if readErr != nil {
		return ReauthResult{StatusCode: resp.StatusCode, Detail: "read login response: " + readErr.Error()}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return ReauthResult{StatusCode: resp.StatusCode, Detail: fmt.Sprintf("login returned HTTP %d", resp.StatusCode)}
	}

	host := strings.ToLower(u.Hostname())
	switch strings.ToLower(strings.TrimSpace(recipe.ExtractFrom)) {
	case "set_cookie":
		if !jar.IngestSetCookies(u, resp.Header.Values("Set-Cookie"), time.Now()) {
			return ReauthResult{StatusCode: resp.StatusCode, Detail: "login response contained no Set-Cookie headers"}
		}
		return ReauthResult{Success: true, StatusCode: resp.StatusCode, Detail: "refreshed session cookies from Set-Cookie"}
	case "response_header":
		val := strings.TrimSpace(resp.Header.Get(recipe.ExtractKey))
		if val == "" {
			return ReauthResult{StatusCode: resp.StatusCode, Detail: fmt.Sprintf("login response missing header %q", recipe.ExtractKey)}
		}
		applyExtractedToken(jar, recipe, host, val)
		return ReauthResult{Success: true, StatusCode: resp.StatusCode, Detail: "refreshed token from response header"}
	case "json_body":
		val, err := extractJSONPointer(bodyBytes, recipe.ExtractKey)
		if err != nil || strings.TrimSpace(val) == "" {
			return ReauthResult{StatusCode: resp.StatusCode, Detail: fmt.Sprintf("extract JSON pointer %q failed: %v", recipe.ExtractKey, err)}
		}
		applyExtractedToken(jar, recipe, host, val)
		return ReauthResult{Success: true, StatusCode: resp.StatusCode, Detail: "refreshed token from JSON body"}
	default:
		return ReauthResult{StatusCode: resp.StatusCode, Detail: fmt.Sprintf("unsupported extract_from %q", recipe.ExtractFrom)}
	}
}

func applyExtractedToken(jar *SessionJar, recipe LoginRecipe, host, token string) {
	if strings.EqualFold(strings.TrimSpace(recipe.InjectAs), "cookie") {
		name := strings.TrimSpace(recipe.InjectHeaderName)
		if name == "" {
			name = "session"
		}
		jar.UpsertCookie(CookieEntry{Name: name, Value: token, Domain: host, HostOnly: true, Path: "/"})
		return
	}
	hdrName := strings.TrimSpace(recipe.InjectHeaderName)
	if hdrName == "" {
		hdrName = "Authorization"
	}
	val := token
	if strings.EqualFold(strings.TrimSpace(recipe.InjectFormat), "bearer") && !strings.HasPrefix(strings.ToLower(val), "bearer ") {
		val = "Bearer " + val
	}
	jar.SetHeader(hdrName, val, host)
}

func extractJSONPointer(raw []byte, ptr string) (string, error) {
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", err
	}
	ptr = strings.TrimSpace(ptr)
	if ptr == "" || ptr == "/" {
		return "", errors.New("empty JSON pointer")
	}
	// Support both RFC 6901 "/a/b" and dotted "a.b".
	var parts []string
	if strings.HasPrefix(ptr, "/") {
		parts = strings.Split(strings.TrimPrefix(ptr, "/"), "/")
	} else {
		parts = strings.Split(ptr, ".")
	}
	cur := doc
	for _, seg := range parts {
		seg = strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[seg]
			if !ok {
				return "", fmt.Errorf("key %q not found", seg)
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(node) {
				return "", fmt.Errorf("index %q out of bounds", seg)
			}
			cur = node[idx]
		default:
			return "", fmt.Errorf("cannot traverse %q", seg)
		}
	}
	if cur == nil {
		return "", errors.New("pointer resolved to null")
	}
	return fmt.Sprint(cur), nil
}

func clampInt(v, lo, hi, def int) int {
	if v <= 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

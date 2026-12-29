package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"zhixu/vault"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	HTTPSendToolName      = "http_send"
	httpSendInlineCap     = 32 * 1024
	httpSendMaxRespBytes  = 4 * 1024 * 1024
	httpSendMaxRedirects  = 10
)

// HTTPSendDeps provides optional runtime dependencies for managed single-step HTTP probes.
type HTTPSendDeps struct {
	ProxyURL           func() string
	ResolveIdentity    func(contextID string) (*vault.SessionJar, error)
	SaveIdentity       func(contextID string, jar *vault.SessionJar)
	ResolveMutator     func(mutatorID string) (*vault.RequestMutator, error)
	ReauthTracker      *vault.ReauthTracker
	ResolveLoginRecipe func(contextID string) (*vault.LoginRecipe, error)
}

// HTTPSendResult is the bounded, secret-redacted response returned to the agent.
type HTTPSendResult struct {
	FinalURL        string              `json:"final_url"`
	StatusCode      int                 `json:"status_code"`
	Redirects       []string            `json:"redirects,omitempty"`
	Headers         map[string][]string `json:"headers"`
	BodyBytes       int                 `json:"body_bytes"`
	BodySHA256      string              `json:"body_sha256"`
	BodyText        string              `json:"body_text,omitempty"`
	BodyOmitted     bool                `json:"body_preview_omitted,omitempty"`
	IdentityApplied string              `json:"identity_applied,omitempty"`
	MutatorApplied  string              `json:"mutator_applied,omitempty"`
	ReauthRefreshed bool                `json:"reauth_refreshed,omitempty"`
	ReauthExhausted bool                `json:"reauth_exhausted,omitempty"`
}

// NewHTTPSendTool constructs the managed single-step HTTP probe tool (exposed
// lazily via the `traffic-exploit` progressive disclosure sub-domain).
func NewHTTPSendTool(deps HTTPSendDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: HTTPSendToolName,
		Description: "受控单步 HTTP 探测工具：支持直接指定密封身份 identity_id（自动注入 Cookie/鉴权头并回收 Set-Cookie）与动态加签器 mutator_id，" +
			"支持跨源重定向自动剥离鉴权头（最多 10 跳），经本地录包代理自动沉淀流量，响应体超过 32 KiB 自动截断避免撑爆上下文。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"method":           map[string]any{"type": "string", "description": "HTTP 方法（默认 GET）"},
				"url":              map[string]any{"type": "string", "description": "完整目标 URL (http/https)"},
				"headers":          map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "可选请求头"},
				"body":             map[string]any{"type": "string", "description": "可选请求体"},
				"identity_id":      map[string]any{"type": "string", "description": "可选：密封身份上下文 ID（零明文进上下文）"},
				"mutator_id":       map[string]any{"type": "string", "description": "可选：动态请求加签器 ID（仅首跳生效）"},
				"follow_redirects": map[string]any{"type": "boolean", "description": "可选：是否跟随 3xx 重定向（默认 false，跨源自动剥离凭据）"},
				"timeout_ms":       map[string]any{"type": "integer", "description": "可选：超时毫秒数（1000..120000，默认 15000）"},
			},
			"required": []any{"url"},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Method          string            `json:"method"`
				URL             string            `json:"url"`
				Headers         map[string]string `json:"headers"`
				Body            string            `json:"body"`
				IdentityID      string            `json:"identity_id"`
				MutatorID       string            `json:"mutator_id"`
				FollowRedirects bool              `json:"follow_redirects"`
				TimeoutMs       int               `json:"timeout_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid http_send args: " + err.Error()), nil
			}
			res, err := ExecuteManagedHTTPSend(ctx, deps, a.Method, a.URL, a.Headers, []byte(a.Body), a.IdentityID, a.MutatorID, a.FollowRedirects, a.TimeoutMs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		},
	})
}

// ExecuteManagedHTTPSend performs one hop-by-hop managed HTTP request with
// sealed identity injection, mutator signing on hop 0, cross-origin auth
// stripping on redirects, and secret redaction on returned headers/body.
func ExecuteManagedHTTPSend(
	ctx context.Context,
	deps HTTPSendDeps,
	method, rawURL string,
	headers map[string]string,
	body []byte,
	identityID, mutatorID string,
	followRedirects bool,
	timeoutMs int,
) (*HTTPSendResult, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("invalid http_send URL %q", rawURL)
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	if timeoutMs <= 0 {
		timeoutMs = 15000
	}
	if timeoutMs < 1000 {
		timeoutMs = 1000
	}
	if timeoutMs > 120000 {
		timeoutMs = 120000
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		IdleConnTimeout: 30 * time.Second,
	}
	defer tr.CloseIdleConnections()
	if deps.ProxyURL != nil {
		if rawProxy := strings.TrimSpace(deps.ProxyURL()); rawProxy != "" {
			if pu, perr := url.Parse(rawProxy); perr == nil {
				tr.Proxy = http.ProxyURL(pu)
			}
		}
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   time.Duration(timeoutMs) * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var jar *vault.SessionJar
	idName := strings.TrimSpace(identityID)
	if idName != "" && !strings.EqualFold(idName, "anonymous") && !strings.EqualFold(idName, "default") {
		if deps.ResolveIdentity == nil {
			return nil, fmt.Errorf("identity resolver unavailable for %q", idName)
		}
		j, jerr := deps.ResolveIdentity(idName)
		if jerr != nil || j == nil {
			return nil, fmt.Errorf("resolve identity %q: %v", idName, jerr)
		}
		jar = j
	}
	var mut *vault.RequestMutator
	mutName := strings.TrimSpace(mutatorID)
	if mutName != "" {
		if deps.ResolveMutator == nil {
			return nil, fmt.Errorf("mutator resolver unavailable for %q", mutName)
		}
		m, merr := deps.ResolveMutator(mutName)
		if merr != nil || m == nil {
			return nil, fmt.Errorf("resolve mutator %q: %v", mutName, merr)
		}
		mut = m
	}

	var (
		redirects       []string
		secretValues    []string
		lastResp        *http.Response
		lastRespBytes   []byte
		reauthRefreshed bool
		reauthExhausted bool
	)
	maxHops := 1
	if followRedirects {
		maxHops = httpSendMaxRedirects + 1
	}

	runAttempt := func() (*url.URL, error) {
		attemptURL := u
		attemptMethod := method
		attemptBody := append([]byte(nil), body...)
		attemptHdr := make(http.Header, len(headers))
		for k, v := range headers {
			attemptHdr.Set(k, v)
		}
		attemptJar := jar
		redirects = nil

		for hop := 0; hop < maxHops; hop++ {
			hopHdr := attemptHdr.Clone()
			hopURL := *attemptURL
			hopBody := append([]byte(nil), attemptBody...)

			if attemptJar != nil {
				inj := attemptJar.ApplyToHeaders(&hopURL, hopHdr, idName, time.Now())
				secretValues = append(secretValues, inj.Values...)
			}
			if hop == 0 && mut != nil {
				mReq := &vault.MutableHTTPRequest{Method: attemptMethod, URL: &hopURL, Headers: hopHdr, Body: hopBody}
				mRes, merr := mut.Apply(ctx, mReq, time.Now())
				if merr != nil {
					return nil, fmt.Errorf("apply mutator %q: %w", mutName, merr)
				}
				hopBody = mReq.Body
				secretValues = append(secretValues, mRes.InjectedValues...)
			}

			req, rerr := http.NewRequestWithContext(ctx, attemptMethod, hopURL.String(), bytes.NewReader(hopBody))
			if rerr != nil {
				return nil, rerr
			}
			req.Header = hopHdr
			resp, derr := client.Do(req)
			if derr != nil {
				return nil, derr
			}
			respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, httpSendMaxRespBytes))
			_ = resp.Body.Close()
			if readErr != nil {
				return nil, readErr
			}
			if attemptJar != nil && len(resp.Header.Values("Set-Cookie")) > 0 {
				if attemptJar.IngestSetCookies(&hopURL, resp.Header.Values("Set-Cookie"), time.Now()) && deps.SaveIdentity != nil {
					deps.SaveIdentity(idName, attemptJar)
				}
			}
			lastResp = resp
			lastRespBytes = respBytes

			if !followRedirects || hop == maxHops-1 || !isRedirectCode(resp.StatusCode) {
				attemptURL = &hopURL
				break
			}
			loc := strings.TrimSpace(resp.Header.Get("Location"))
			if loc == "" {
				attemptURL = &hopURL
				break
			}
			nextRef, perr := url.Parse(loc)
			if perr != nil {
				attemptURL = &hopURL
				break
			}
			nextURL := hopURL.ResolveReference(nextRef)
			redirects = append(redirects, nextURL.String())
			// Cross-origin redirect: strip all credential headers to prevent leakage!
			if !strings.EqualFold(nextURL.Scheme, hopURL.Scheme) || !strings.EqualFold(nextURL.Host, hopURL.Host) {
				for k := range attemptHdr {
					if vault.IsSensitiveHeader(k) {
						attemptHdr.Del(k)
					}
				}
				attemptJar = nil // do not re-inject origin A credentials into origin B
			}
			if resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther {
				attemptMethod = http.MethodGet
				attemptBody = nil
			}
			attemptURL = nextURL
		}
		return attemptURL, nil
	}

	curURL, err := runAttempt()
	if err != nil {
		return nil, err
	}

	// Single-flight 401/403 auto-reauth for sealed identities with a configured login_recipe.
	if jar != nil && lastResp != nil && deps.ReauthTracker != nil && deps.ResolveLoginRecipe != nil {
		if recipe, rerr := deps.ResolveLoginRecipe(idName); rerr == nil && recipe != nil && strings.TrimSpace(recipe.URL) != "" {
			recipeCopy := *recipe
			recipeCopy.ContextID = idName
			shouldReauth, exhausted := deps.ReauthTracker.ObserveStatus(idName, lastResp.StatusCode, recipeCopy)
			reauthExhausted = exhausted
			if shouldReauth {
				rres := deps.ReauthTracker.Execute(ctx, client, recipeCopy, jar)
				if rres.Exhausted {
					reauthExhausted = true
				}
				if rres.Success {
					reauthRefreshed = true
					if deps.SaveIdentity != nil {
						deps.SaveIdentity(idName, jar)
					}
					if vault.IsRetrySafeMethod(method) {
						if retryURL, retryErr := runAttempt(); retryErr == nil {
							curURL = retryURL
						}
					}
				}
			}
		}
	}

	safeHdr := make(map[string][]string, len(lastResp.Header))
	for k, vals := range lastResp.Header {
		if vault.IsSensitiveHeader(k) {
			safeHdr[k] = []string{"[REDACTED]"}
			continue
		}
		cleaned := make([]string, len(vals))
		for i, v := range vals {
			cleaned[i] = vault.RedactSensitiveText(v, secretValues)
		}
		safeHdr[k] = cleaned
	}

	sum := sha256.Sum256(lastRespBytes)
	out := &HTTPSendResult{
		FinalURL:        curURL.String(),
		StatusCode:      lastResp.StatusCode,
		Redirects:       redirects,
		Headers:         safeHdr,
		BodyBytes:       len(lastRespBytes),
		BodySHA256:      hex.EncodeToString(sum[:]),
		IdentityApplied: idName,
		MutatorApplied:  mutName,
		ReauthRefreshed: reauthRefreshed,
		ReauthExhausted: reauthExhausted,
	}
	if len(lastRespBytes) <= httpSendInlineCap {
		out.BodyText = vault.RedactSensitiveText(sanitizeUTF8Text(string(lastRespBytes)), secretValues)
	} else {
		out.BodyOmitted = true
		preview := truncateUTF8Bytes(lastRespBytes, 2048)
		out.BodyText = vault.RedactSensitiveText(sanitizeUTF8Text(preview), secretValues) + "\n...[truncated >32KiB; use traffic_blob to inspect full body]"
	}
	return out, nil
}

func sanitizeUTF8Text(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
}

// truncateUTF8Bytes returns a prefix of b of at most maxBytes without splitting
// a multi-byte UTF-8 rune at the cut boundary.
func truncateUTF8Bytes(b []byte, maxBytes int) string {
	if maxBytes <= 0 || len(b) == 0 {
		return ""
	}
	if len(b) <= maxBytes {
		return string(b)
	}
	cut := maxBytes
	minCut := maxBytes - (utf8.UTFMax - 1)
	if minCut < 0 {
		minCut = 0
	}
	for cut > minCut && !utf8.RuneStart(b[cut]) {
		cut--
	}
	if !utf8.RuneStart(b[cut]) {
		cut = maxBytes
	}
	return string(b[:cut])
}

func isRedirectCode(code int) bool {
	return code == http.StatusMovedPermanently ||
		code == http.StatusFound ||
		code == http.StatusSeeOther ||
		code == http.StatusTemporaryRedirect ||
		code == http.StatusPermanentRedirect
}

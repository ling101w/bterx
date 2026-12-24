package vault

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

var (
	reCredURL     = regexp.MustCompile(`https?://([a-zA-Z0-9.-]+(?::\d+)?)`)
	reCredHeader  = regexp.MustCompile(`(?im)^\s*(?:[-*]\s*)?(Authorization|X-Auth-Token|X-API-Key|X-Access-Token|X-Session-Token|Api-Key|Cookie)\s*:\s*(.+?)\s*$`)
	reCurlHeader  = regexp.MustCompile(`(?i)(?:-H|--header)\s+['"](Authorization|X-Auth-Token|X-API-Key|X-Access-Token|X-Session-Token|Api-Key|Cookie)\s*:\s*([^'"]+)['"]`)
	reJWTCompact  = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)
)

// ExtractSessionFromCredentialText deterministically extracts structured HTTP
// authentication material (Authorization/API-key headers, Cookie strings, or
// real JWT tokens) plus its target host from Worker-saved credential material
// with ZERO LLM calls. Placeholders and plain non-HTTP credential notes return ok=false.
func ExtractSessionFromCredentialText(summary, content string) (jar *SessionJar, host string, ok bool) {
	combined := strings.TrimSpace(summary + "\n" + content)
	if combined == "" {
		return nil, "", false
	}
	host = extractFirstHost(combined)
	out := &SessionJar{
		HeaderDomain: host,
		Headers:      map[string]string{},
	}

	addHeader := func(name, val string) {
		k := strings.TrimSpace(name)
		v := strings.TrimSpace(strings.Trim(val, `"'`))
		if k == "" || v == "" || isPlaceholderCred(v) {
			return
		}
		if strings.EqualFold(k, "Cookie") {
			targetURL := ""
			if host != "" {
				targetURL = "https://" + host + "/"
			}
			_ = out.ImportCookieString(v, targetURL)
			return
		}
		out.SetHeader(k, v, host)
	}

	// 1. Structured JSON body (common when Workers call save_material with JSON content).
	var obj map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(content)), &obj) == nil && len(obj) > 0 {
		if u, _ := obj["url"].(string); host == "" && u != "" {
			host = extractFirstHost(u)
			out.HeaderDomain = host
		}
		if h, _ := obj["host"].(string); host == "" && strings.TrimSpace(h) != "" {
			host = strings.ToLower(strings.TrimSpace(h))
			out.HeaderDomain = host
		}
		if hdrs, ok := obj["headers"].(map[string]any); ok {
			for k, raw := range hdrs {
				if s, ok := raw.(string); ok {
					addHeader(k, s)
				}
			}
		}
		for k, raw := range obj {
			s, ok := raw.(string)
			if !ok || strings.TrimSpace(s) == "" {
				continue
			}
			lk := strings.ToLower(strings.TrimSpace(k))
			switch lk {
			case "authorization":
				addHeader("Authorization", s)
			case "cookie", "cookies":
				addHeader("Cookie", s)
			case "x-auth-token", "x_auth_token":
				addHeader("X-Auth-Token", s)
			case "x-api-key", "x_api_key", "api_key", "apikey":
				addHeader("X-API-Key", s)
			case "bearer", "access_token", "jwt", "token":
				if !isPlaceholderCred(s) && len(strings.TrimSpace(s)) >= 16 {
					v := strings.TrimSpace(s)
					if !strings.HasPrefix(strings.ToLower(v), "bearer ") && !strings.HasPrefix(strings.ToLower(v), "basic ") {
						v = "Bearer " + v
					}
					addHeader("Authorization", v)
				}
			}
		}
	}

	// 2. Explicit HTTP header lines and curl -H flags.
	for _, m := range reCredHeader.FindAllStringSubmatch(content, 16) {
		addHeader(m[1], m[2])
	}
	for _, m := range reCurlHeader.FindAllStringSubmatch(content, 16) {
		addHeader(m[1], m[2])
	}

	// 3. Fallback: standalone real JWT when no Authorization header was captured yet.
	if len(out.Headers) == 0 && len(out.Cookies) == 0 {
		if tok := reJWTCompact.FindString(content); tok != "" && !isPlaceholderCred(tok) {
			out.SetHeader("Authorization", "Bearer "+tok, host)
		}
	}

	if len(out.Headers) == 0 && len(out.Cookies) == 0 {
		return nil, "", false
	}
	return out, host, true
}

func extractFirstHost(text string) string {
	m := reCredURL.FindStringSubmatch(text)
	if len(m) < 2 {
		return ""
	}
	u, err := url.Parse("https://" + m[1])
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(u.Hostname()))
}

func isPlaceholderCred(val string) bool {
	v := strings.ToLower(strings.TrimSpace(val))
	if v == "" || len(v) < 6 {
		return true
	}
	for _, bad := range []string{
		"placeholder", "example", "dummy", "changeme", "your_token", "your-token",
		"<token>", "<jwt>", "<cookie>", "xxxxxx", "test_token", "fake_token", "redact", "[redacted]",
	} {
		if strings.Contains(v, bad) {
			return true
		}
	}
	return false
}

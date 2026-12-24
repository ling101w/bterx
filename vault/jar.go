package vault

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Proxy control headers stripped by the MITM proxy before forwarding upstream.
const (
	HeaderIdentity = "X-Bterx-Identity"
	HeaderMutator  = "X-Bterx-Mutator"
)

// CookieEntry represents one cookie persisted inside a sealed SessionJar.
type CookieEntry struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	Domain    string `json:"domain"`
	HostOnly  bool   `json:"host_only,omitempty"`
	Path      string `json:"path,omitempty"`
	Secure    bool   `json:"secure,omitempty"`
	HTTPOnly  bool   `json:"http_only,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"` // Unix seconds; 0 = session cookie
}

// SessionJar holds sealed live authentication material for one identity context.
// It is stored encrypted at rest and never exposed in plaintext to LLM tools.
type SessionJar struct {
	Cookies      []CookieEntry     `json:"cookies,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	HeaderDomain string            `json:"header_domain,omitempty"`
	TOTPSecret   string            `json:"totp_secret,omitempty"`
	UpdatedAt    int64             `json:"updated_at,omitempty"`
}

// CookieMeta is the safe non-secret summary of a CookieEntry exposed to agents/UI.
type CookieMeta struct {
	Name      string `json:"name"`
	Domain    string `json:"domain"`
	HostOnly  bool   `json:"host_only,omitempty"`
	Path      string `json:"path,omitempty"`
	Secure    bool   `json:"secure,omitempty"`
	HTTPOnly  bool   `json:"http_only,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
	Expired   bool   `json:"expired,omitempty"`
}

// IdentitySummary is the non-secret projection returned to Planner/Worker/UI.
type IdentitySummary struct {
	ContextID               string       `json:"context_id"`
	Role                    string       `json:"role,omitempty"`
	Tenant                  string       `json:"tenant,omitempty"`
	AccountLabel            string       `json:"account_label,omitempty"`
	HeaderDomain            string       `json:"header_domain,omitempty"`
	HeaderNames             []string     `json:"header_names,omitempty"`
	CookieCount             int          `json:"cookie_count"`
	ExpiredCookieCount      int          `json:"expired_cookie_count"`
	CookieMeta              []CookieMeta `json:"cookie_meta,omitempty"`
	TOTPConfigured          bool         `json:"totp_configured"`
	SessionFingerprint      string       `json:"session_fingerprint,omitempty"`
	EffectiveStatus         string       `json:"effective_status"` // verified | probe_2xx_cached | cookies_expired | auth_failed | unverified
	PlaintextSecretsExposed bool         `json:"plaintext_secrets_exposed"`
}

// InjectedSecrets tracks sensitive values injected into a request so the traffic
// recorder can redact them before persisting or FTS5 indexing.
type InjectedSecrets struct {
	IdentityID  string
	HeaderNames []string
	Values      []string
}

// MarshalSealed encrypts the SessionJar using kr.
func (j *SessionJar) MarshalSealed(kr *Keyring) (string, error) {
	if j == nil {
		return "", errors.New("session jar is nil")
	}
	copyJar := *j
	copyJar.UpdatedAt = time.Now().Unix()
	raw, err := json.Marshal(copyJar)
	if err != nil {
		return "", err
	}
	return kr.Encrypt(raw)
}

// UnmarshalSealed decrypts a SessionJar sealed with MarshalSealed.
func UnmarshalSealed(kr *Keyring, sealed string) (*SessionJar, error) {
	raw, err := kr.Decrypt(sealed)
	if err != nil {
		return nil, err
	}
	var j SessionJar
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("decode session jar: %w", err)
	}
	if j.Headers == nil {
		j.Headers = map[string]string{}
	}
	return &j, nil
}

// Fingerprint computes a non-reversible short digest of the jar's credential material.
func (j *SessionJar) Fingerprint() string {
	if j == nil {
		return ""
	}
	h := sha256.New()
	cookies := append([]CookieEntry(nil), j.Cookies...)
	sort.Slice(cookies, func(i, k int) bool {
		if cookies[i].Domain != cookies[k].Domain {
			return cookies[i].Domain < cookies[k].Domain
		}
		if cookies[i].Path != cookies[k].Path {
			return cookies[i].Path < cookies[k].Path
		}
		return cookies[i].Name < cookies[k].Name
	})
	for _, c := range cookies {
		_, _ = fmt.Fprintf(h, "c:%s:%s:%s=%s\n", c.Domain, c.Path, c.Name, c.Value)
	}
	keys := make([]string, 0, len(j.Headers))
	for k := range j.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, _ = fmt.Fprintf(h, "h:%s=%s\n", strings.ToLower(k), j.Headers[k])
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// Summary builds a zero-secret IdentitySummary for agents and UI.
func (j *SessionJar) Summary(contextID, role, tenant, accountLabel, probeStatus string, now time.Time) IdentitySummary {
	if now.IsZero() {
		now = time.Now()
	}
	sum := IdentitySummary{
		ContextID:               contextID,
		Role:                    role,
		Tenant:                  tenant,
		AccountLabel:            accountLabel,
		PlaintextSecretsExposed: false,
	}
	if j == nil {
		sum.EffectiveStatus = "unverified"
		return sum
	}
	sum.HeaderDomain = j.HeaderDomain
	sum.TOTPConfigured = strings.TrimSpace(j.TOTPSecret) != ""
	sum.SessionFingerprint = j.Fingerprint()
	for k := range j.Headers {
		sum.HeaderNames = append(sum.HeaderNames, k)
	}
	sort.Strings(sum.HeaderNames)

	nowUnix := now.Unix()
	expiredCount := 0
	for _, c := range j.Cookies {
		expired := c.ExpiresAt > 0 && c.ExpiresAt <= nowUnix
		if expired {
			expiredCount++
		}
		sum.CookieMeta = append(sum.CookieMeta, CookieMeta{
			Name:      c.Name,
			Domain:    c.Domain,
			HostOnly:  c.HostOnly,
			Path:      c.Path,
			Secure:    c.Secure,
			HTTPOnly:  c.HTTPOnly,
			ExpiresAt: c.ExpiresAt,
			Expired:   expired,
		})
	}
	sum.CookieCount = len(j.Cookies)
	sum.ExpiredCookieCount = expiredCount

	switch strings.ToLower(strings.TrimSpace(probeStatus)) {
	case "auth_failed":
		sum.EffectiveStatus = "auth_failed"
	case "verified":
		if len(j.Cookies) > 0 && expiredCount == len(j.Cookies) && len(j.Headers) == 0 {
			sum.EffectiveStatus = "cookies_expired"
		} else {
			sum.EffectiveStatus = "verified"
		}
	case "probe_2xx_cached":
		if len(j.Cookies) > 0 && expiredCount == len(j.Cookies) && len(j.Headers) == 0 {
			sum.EffectiveStatus = "cookies_expired"
		} else {
			sum.EffectiveStatus = "probe_2xx_cached"
		}
	default:
		if len(j.Cookies) > 0 && expiredCount == len(j.Cookies) && len(j.Headers) == 0 {
			sum.EffectiveStatus = "cookies_expired"
		} else {
			sum.EffectiveStatus = "unverified"
		}
	}
	return sum
}

// ImportCookieString parses a raw "a=1; b=2" Cookie header into the jar for targetURL.
func (j *SessionJar) ImportCookieString(cookieHeader, targetURL string) error {
	if j == nil {
		return errors.New("session jar is nil")
	}
	host := ""
	secure := false
	if u, err := url.Parse(strings.TrimSpace(targetURL)); err == nil && u.Hostname() != "" {
		host = strings.ToLower(u.Hostname())
		secure = strings.EqualFold(u.Scheme, "https")
	}
	if host == "" {
		host = strings.ToLower(strings.TrimSpace(j.HeaderDomain))
	}
	parts := strings.Split(cookieHeader, ";")
	added := 0
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		name, val, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		val = strings.TrimSpace(val)
		if name == "" {
			continue
		}
		j.UpsertCookie(CookieEntry{
			Name:     name,
			Value:    val,
			Domain:   host,
			HostOnly: host != "",
			Path:     "/",
			Secure:   secure,
		})
		added++
	}
	if added == 0 {
		return errors.New("no valid cookie pairs found")
	}
	if j.HeaderDomain == "" && host != "" {
		j.HeaderDomain = host
	}
	return nil
}

// ImportCookiesJSON parses Chrome/Playwright JSON cookie arrays into the jar.
func (j *SessionJar) ImportCookiesJSON(rawJSON []byte, defaultDomain string) (int, error) {
	if j == nil {
		return 0, errors.New("session jar is nil")
	}
	var items []struct {
		Name           string  `json:"name"`
		Value          string  `json:"value"`
		Domain         string  `json:"domain"`
		HostOnly       bool    `json:"hostOnly"`
		Path           string  `json:"path"`
		Secure         bool    `json:"secure"`
		HTTPOnly       bool    `json:"httpOnly"`
		ExpirationDate float64 `json:"expirationDate"`
		Expires        float64 `json:"expires"`
	}
	if err := json.Unmarshal(rawJSON, &items); err != nil {
		return 0, fmt.Errorf("parse cookies JSON: %w", err)
	}
	count := 0
	for _, it := range items {
		name := strings.TrimSpace(it.Name)
		if name == "" {
			continue
		}
		domain := strings.ToLower(strings.TrimSpace(it.Domain))
		hostOnly := it.HostOnly
		if strings.HasPrefix(domain, ".") {
			domain = strings.TrimPrefix(domain, ".")
			hostOnly = false
		}
		if domain == "" {
			domain = strings.ToLower(strings.TrimSpace(defaultDomain))
			hostOnly = true
		}
		path := strings.TrimSpace(it.Path)
		if path == "" {
			path = "/"
		}
		exp := int64(it.ExpirationDate)
		if exp <= 0 && it.Expires > 0 {
			exp = int64(it.Expires)
		}
		j.UpsertCookie(CookieEntry{
			Name:      name,
			Value:     it.Value,
			Domain:    domain,
			HostOnly:  hostOnly,
			Path:      path,
			Secure:    it.Secure,
			HTTPOnly:  it.HTTPOnly,
			ExpiresAt: exp,
		})
		count++
	}
	if count == 0 {
		return 0, errors.New("no valid cookies found in JSON")
	}
	if j.HeaderDomain == "" && defaultDomain != "" {
		j.HeaderDomain = strings.ToLower(strings.TrimSpace(defaultDomain))
	}
	return count, nil
}

// UpsertCookie replaces any existing cookie with the same (name, domain, path).
func (j *SessionJar) UpsertCookie(c CookieEntry) {
	c.Domain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(c.Domain), "."))
	if strings.TrimSpace(c.Path) == "" {
		c.Path = "/"
	}
	for i := range j.Cookies {
		if j.Cookies[i].Name == c.Name &&
			strings.EqualFold(j.Cookies[i].Domain, c.Domain) &&
			j.Cookies[i].Path == c.Path {
			j.Cookies[i] = c
			return
		}
	}
	j.Cookies = append(j.Cookies, c)
}

// SetHeader sets a custom auth header scoped to headerDomain (if non-empty).
func (j *SessionJar) SetHeader(name, value, headerDomain string) {
	if j.Headers == nil {
		j.Headers = map[string]string{}
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	j.Headers[name] = strings.TrimSpace(value)
	if d := strings.ToLower(strings.TrimSpace(headerDomain)); d != "" {
		j.HeaderDomain = d
	}
}

// ApplyToHeaders injects matching cookies and domain-scoped auth headers into hdr
// after stripping any pre-existing credential headers. Returns InjectedSecrets so
// callers can redact injected secrets before archiving or indexing traffic.
func (j *SessionJar) ApplyToHeaders(reqURL *url.URL, hdr http.Header, identityID string, now time.Time) InjectedSecrets {
	var injected InjectedSecrets
	injected.IdentityID = identityID
	if j == nil || reqURL == nil || hdr == nil {
		return injected
	}
	if now.IsZero() {
		now = time.Now()
	}
	// Strip existing credential headers to guarantee clean identity switching.
	for k := range hdr {
		if IsSensitiveHeader(k) {
			hdr.Del(k)
		}
	}

	reqHost := strings.ToLower(reqURL.Hostname())
	reqPath := reqURL.Path
	if reqPath == "" {
		reqPath = "/"
	}
	isHTTPS := strings.EqualFold(reqURL.Scheme, "https")
	nowUnix := now.Unix()

	var matched []string
	for _, c := range j.Cookies {
		if c.ExpiresAt > 0 && c.ExpiresAt <= nowUnix {
			continue
		}
		if c.Secure && !isHTTPS {
			continue
		}
		if !cookieDomainMatches(reqHost, c.Domain, c.HostOnly) {
			continue
		}
		if !cookiePathMatches(reqPath, c.Path) {
			continue
		}
		matched = append(matched, c.Name+"="+c.Value)
		if len(c.Value) >= 4 {
			injected.Values = append(injected.Values, c.Value)
		}
	}
	if len(matched) > 0 {
		cookieVal := strings.Join(matched, "; ")
		hdr.Set("Cookie", cookieVal)
		injected.HeaderNames = append(injected.HeaderNames, "Cookie")
		injected.Values = append(injected.Values, cookieVal)
	}

	// Inject custom headers ONLY when HeaderDomain is empty or matches reqHost.
	if len(j.Headers) > 0 && (j.HeaderDomain == "" || strings.EqualFold(reqHost, j.HeaderDomain)) {
		keys := make([]string, 0, len(j.Headers))
		for k := range j.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := j.Headers[k]
			if strings.TrimSpace(v) == "" {
				continue
			}
			hdr.Set(k, v)
			injected.HeaderNames = append(injected.HeaderNames, k)
			if len(v) >= 4 {
				injected.Values = append(injected.Values, v)
			}
		}
	}
	return injected
}

// IngestSetCookies parses Set-Cookie response headers and updates the jar.
// Returns true if any cookie was added, updated, or expired.
func (j *SessionJar) IngestSetCookies(respURL *url.URL, setCookieHeaders []string, now time.Time) bool {
	if j == nil || respURL == nil || len(setCookieHeaders) == 0 {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	resp := &http.Response{Header: http.Header{"Set-Cookie": setCookieHeaders}}
	parsed := resp.Cookies()
	if len(parsed) == 0 {
		return false
	}
	host := strings.ToLower(respURL.Hostname())
	changed := false
	for _, sc := range parsed {
		if sc.Name == "" {
			continue
		}
		domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(sc.Domain), "."))
		hostOnly := false
		if domain == "" {
			domain = host
			hostOnly = true
		} else if !cookieDomainMatches(host, domain, false) {
			// Reject cross-domain Set-Cookie injection.
			continue
		}
		path := sc.Path
		if path == "" {
			path = "/"
		}
		var exp int64
		if sc.MaxAge < 0 {
			exp = now.Unix() - 1
		} else if sc.MaxAge > 0 {
			exp = now.Add(time.Duration(sc.MaxAge) * time.Second).Unix()
		} else if !sc.Expires.IsZero() {
			exp = sc.Expires.Unix()
		}
		if exp > 0 && exp <= now.Unix() {
			j.removeCookie(sc.Name, domain, path)
			changed = true
			continue
		}
		j.UpsertCookie(CookieEntry{
			Name:      sc.Name,
			Value:     sc.Value,
			Domain:    domain,
			HostOnly:  hostOnly,
			Path:      path,
			Secure:    sc.Secure,
			HTTPOnly:  sc.HttpOnly,
			ExpiresAt: exp,
		})
		changed = true
	}
	return changed
}

// HarvestFromRequestHeaders passively harvests live session cookies and auth
// headers observed through the MITM proxy (e.g., interactive human browser login)
// into this sealed jar — capturing HttpOnly cookies invisible to browser JS.
func (j *SessionJar) HarvestFromRequestHeaders(reqURL *url.URL, reqHdr http.Header) bool {
	if j == nil || reqURL == nil || reqHdr == nil {
		return false
	}
	host := strings.ToLower(reqURL.Hostname())
	changed := false
	if cookieStr := strings.TrimSpace(reqHdr.Get("Cookie")); cookieStr != "" {
		if err := j.ImportCookieString(cookieStr, reqURL.String()); err == nil {
			changed = true
		}
	}
	for _, hk := range []string{"Authorization", "X-Auth-Token", "X-Token", "Satoken", "X-Api-Key", "X-Session-Token", "X-Access-Token"} {
		if val := strings.TrimSpace(reqHdr.Get(hk)); val != "" {
			j.SetHeader(hk, val, host)
			changed = true
		}
	}
	return changed
}

func (j *SessionJar) removeCookie(name, domain, path string) {
	out := j.Cookies[:0]
	for _, c := range j.Cookies {
		if c.Name == name && strings.EqualFold(c.Domain, domain) && c.Path == path {
			continue
		}
		out = append(out, c)
	}
	j.Cookies = out
}

func cookieDomainMatches(reqHost, cookieDomain string, hostOnly bool) bool {
	reqHost = strings.ToLower(strings.TrimSpace(reqHost))
	cookieDomain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(cookieDomain), "."))
	if cookieDomain == "" {
		return true
	}
	if reqHost == cookieDomain {
		return true
	}
	if hostOnly {
		return false
	}
	return strings.HasSuffix(reqHost, "."+cookieDomain)
}

func cookiePathMatches(reqPath, cookiePath string) bool {
	if cookiePath == "" || cookiePath == "/" {
		return true
	}
	if reqPath == cookiePath {
		return true
	}
	if strings.HasSuffix(cookiePath, "/") {
		return strings.HasPrefix(reqPath, cookiePath)
	}
	return strings.HasPrefix(reqPath, cookiePath+"/")
}

// GenerateTOTP computes a standard RFC 6238 HMAC-SHA1 6-digit TOTP code (30s step).
func GenerateTOTP(base32Secret string, now time.Time) (string, error) {
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(base32Secret), " ", ""))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	if cleaned == "" {
		return "", errors.New("empty TOTP secret")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(cleaned, "="))
	if err != nil {
		return "", fmt.Errorf("invalid base32 TOTP secret: %w", err)
	}
	if now.IsZero() {
		now = time.Now()
	}
	counter := uint64(now.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", binCode%1000000), nil
}

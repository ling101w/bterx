package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/andybalholm/brotli"
)

const (
	identityBodyLimit      = 1 << 20
	identityFieldLimit     = 20
	identityMaxDiffDepth   = 6
	identityMaxArraySample = 16
)

// HeaderPair represents one parsed HTTP header line from a stored head block.
type HeaderPair struct {
	Name  string
	Value string
}

// IdentityDiff describes captured evidence, not an authorization verdict. Different
// credentials do not establish different users, resource ownership or permissions.
type IdentityDiff struct {
	BaselineID        string   `json:"baseline_id"`
	ComparisonID      string   `json:"comparison_id"`
	BaselineStatus    int      `json:"baseline_status"`
	ComparisonStatus  int      `json:"comparison_status"`
	RequestMatches    bool     `json:"request_matches"`
	Credentials       string   `json:"credentials"`
	BodyEqual         *bool    `json:"body_equal,omitempty"`
	ChangedJSONFields []string `json:"changed_json_fields,omitempty"`
	FieldsTruncated   bool     `json:"fields_truncated,omitempty"`
	Limitations       []string `json:"limitations,omitempty"`
}

// IdentityTripletDiff compares baseline (account A), attack (account B / unauth),
// and negative-control (non-existent resource ID) captured exchanges for
// deterministic Proof-Carrying IDOR/BOLA verification.
type IdentityTripletDiff struct {
	Pair                  IdentityDiff `json:"pair"`
	NegCtrlID             string       `json:"neg_ctrl_id"`
	NegCtrlStatus         int          `json:"neg_ctrl_status"`
	NegCtrlMatchesAttack  *bool        `json:"neg_ctrl_matches_attack,omitempty"`
	AttackLooksLikeShell  bool         `json:"attack_looks_like_shell"`
	BaselineBody          []byte       `json:"-"`
	AttackBody            []byte       `json:"-"`
	NegCtrlBody           []byte       `json:"-"`
	AttackRespHeaders     []HeaderPair `json:"-"`
	BaselineRespHeaders   []HeaderPair `json:"-"`
	Limitations           []string     `json:"limitations,omitempty"`
}

// CapturedExchangeSummary exposes decoded headers and bounded decoded body of
// one stored exchange for deterministic witness inspection (CORS, Redirect, Secret).
type CapturedExchangeSummary struct {
	ID          string
	Method      string
	URL         string
	Status      int
	ContentType string
	ReqHeaders  []HeaderPair
	RespHeaders []HeaderPair
	RespBody    []byte
	Limitations []string
}

type identityCapture struct {
	method, url string
	contentType string
	headers     []string
	respHeaders []HeaderPair
	request     []byte
	credentials []string
	body        []byte
	status      int
	limitations []string
}

// ParseStoredRequestHead parses the stored HTTP request head text into start
// line and header pairs.
func ParseStoredRequestHead(head string) (string, []HeaderPair) {
	return parseHeaderBlock(head)
}

// ParseStoredResponseHead parses the stored HTTP response head text into status
// line and header pairs.
func ParseStoredResponseHead(head string) (string, []HeaderPair) {
	return parseHeaderBlock(head)
}

func parseHeaderBlock(head string) (string, []HeaderPair) {
	head = strings.ReplaceAll(head, "\r\n", "\n")
	lines := strings.Split(head, "\n")
	var startLine string
	var headers []HeaderPair
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if i == 0 && !strings.Contains(line, ":") {
			startLine = line
			continue
		}
		if startLine == "" && (strings.HasPrefix(line, "HTTP/") || strings.Contains(line, " HTTP/")) {
			startLine = line
			continue
		}
		name, val, ok := strings.Cut(raw, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		val = strings.TrimSpace(val)
		if name != "" {
			headers = append(headers, HeaderPair{Name: name, Value: val})
		}
	}
	return startLine, headers
}

// FindHeaderValue returns the first header value matching name case-insensitively.
func FindHeaderValue(headers []HeaderPair, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// ReadCapturedExchange loads one recorded exchange with decoded response body
// (up to 1 MiB) for deterministic witness inspection.
func (t *Traffic) ReadCapturedExchange(ctx context.Context, id string) (CapturedExchangeSummary, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return CapturedExchangeSummary{}, errors.New("traffic id is required")
	}
	var out CapturedExchangeSummary
	err := t.ReadEvidence(ctx, []string{id}, func(e EvidenceExchange) error {
		_, reqH := ParseStoredRequestHead(e.ReqHead)
		_, respH := ParseStoredResponseHead(e.RespHead)
		body, bodyErr := identityResponseBody(e.Response, FindHeaderValue(respH, "Content-Encoding"))
		var lims []string
		if bodyErr != nil {
			lims = append(lims, bodyErr.Error())
		}
		out = CapturedExchangeSummary{
			ID:          e.ID,
			Method:      e.Method,
			URL:         e.URL,
			Status:      e.Status,
			ContentType: e.ContentType,
			ReqHeaders:  reqH,
			RespHeaders: respH,
			RespBody:    body,
			Limitations: lims,
		}
		return nil
	})
	return out, err
}

func isCredentialHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "cookie", "x-api-key", "x-auth-token", "x-session-token", "x-access-token":
		return true
	default:
		return false
	}
}

func captureFromEvidence(e EvidenceExchange) (identityCapture, error) {
	c := identityCapture{method: e.Method, url: e.URL, status: e.Status, contentType: e.ContentType}
	_, reqHeaders := ParseStoredRequestHead(e.ReqHead)
	for _, header := range reqHeaders {
		low := strings.ToLower(header.Name)
		if isCredentialHeader(low) {
			if header.Value != "" {
				c.credentials = append(c.credentials, low+":"+header.Value)
			}
			continue
		}
		// Ignore volatile transport headers that differ naturally across requests.
		switch low {
		case "content-length", "date", "x-request-id", "x-correlation-id", "traceparent", "tracestate":
			continue
		}
		c.headers = append(c.headers, low+":"+header.Value)
	}
	slices.Sort(c.credentials)
	slices.Sort(c.headers)
	var err error
	c.request, err = io.ReadAll(io.LimitReader(e.Request, identityBodyLimit+1))
	if err != nil {
		return identityCapture{}, err
	}
	if len(c.request) > identityBodyLimit {
		c.limitations = append(c.limitations, "request body exceeds the 1 MiB comparison limit")
	}
	_, respHeaders := ParseStoredResponseHead(e.RespHead)
	c.respHeaders = respHeaders
	c.body, err = identityResponseBody(e.Response, FindHeaderValue(respHeaders, "Content-Encoding"))
	if err != nil {
		c.limitations = append(c.limitations, err.Error())
	}
	if e.Status == 101 || strings.Contains(strings.ToLower(e.ContentType), "text/event-stream") {
		c.limitations = append(c.limitations, "stream handshakes do not represent the full response")
	}
	return c, nil
}

// DiffIdentity compares two stored exchanges without making network requests or
// changing findings. ReadEvidence supplies complete inline, spilled or legacy
// bodies under the recorder's deletion lock; body reads and output are bounded.
func (t *Traffic) DiffIdentity(ctx context.Context, baselineID, comparisonID string) (IdentityDiff, error) {
	baselineID, comparisonID = strings.TrimSpace(baselineID), strings.TrimSpace(comparisonID)
	if baselineID == "" || comparisonID == "" || baselineID == comparisonID {
		return IdentityDiff{}, errors.New("baseline_id and comparison_id must name two different exchanges")
	}
	var captures []identityCapture
	err := t.ReadEvidence(ctx, []string{baselineID, comparisonID}, func(e EvidenceExchange) error {
		c, err := captureFromEvidence(e)
		if err != nil {
			return err
		}
		captures = append(captures, c)
		return nil
	})
	if err != nil {
		return IdentityDiff{}, err
	}
	return buildIdentityDiff(baselineID, comparisonID, captures[0], captures[1]), nil
}

// DiffIdentityTriplet compares baseline (account A), attack (account B/unauth),
// and negCtrl (non-existent object ID) in one atomic ReadEvidence pass.
func (t *Traffic) DiffIdentityTriplet(ctx context.Context, baselineID, attackID, negCtrlID string) (IdentityTripletDiff, error) {
	baselineID = strings.TrimSpace(baselineID)
	attackID = strings.TrimSpace(attackID)
	negCtrlID = strings.TrimSpace(negCtrlID)
	if baselineID == "" || attackID == "" || negCtrlID == "" {
		return IdentityTripletDiff{}, errors.New("baseline_id, attack_id, and neg_ctrl_id are all required")
	}
	if baselineID == attackID || attackID == negCtrlID || baselineID == negCtrlID {
		return IdentityTripletDiff{}, errors.New("baseline_id, attack_id, and neg_ctrl_id must be three distinct exchanges")
	}
	var captures []identityCapture
	err := t.ReadEvidence(ctx, []string{baselineID, attackID, negCtrlID}, func(e EvidenceExchange) error {
		c, err := captureFromEvidence(e)
		if err != nil {
			return err
		}
		captures = append(captures, c)
		return nil
	})
	if err != nil {
		return IdentityTripletDiff{}, err
	}
	base, atk, neg := captures[0], captures[1], captures[2]
	pair := buildIdentityDiff(baselineID, attackID, base, atk)
	out := IdentityTripletDiff{
		Pair:                 pair,
		NegCtrlID:            negCtrlID,
		NegCtrlStatus:        neg.status,
		AttackLooksLikeShell: LooksLikeLoginOrSPAShell(atk.status, atk.contentType, atk.respHeaders, atk.body),
		BaselineBody:         base.body,
		AttackBody:           atk.body,
		NegCtrlBody:          neg.body,
		AttackRespHeaders:    atk.respHeaders,
		BaselineRespHeaders:  base.respHeaders,
		Limitations:          append([]string(nil), pair.Limitations...),
	}
	for _, lim := range neg.limitations {
		out.Limitations = append(out.Limitations, fmt.Sprintf("%s: %s", negCtrlID, lim))
	}
	if len(atk.limitations) == 0 && len(neg.limitations) == 0 {
		same := atk.status == neg.status && bodiesSemanticallyEqual(atk.body, neg.body)
		out.NegCtrlMatchesAttack = &same
	}
	return out, nil
}

func buildIdentityDiff(baselineID, comparisonID string, a, b identityCapture) IdentityDiff {
	result := IdentityDiff{
		BaselineID: baselineID, ComparisonID: comparisonID,
		BaselineStatus: a.status, ComparisonStatus: b.status,
		RequestMatches: a.method == b.method && a.url == b.url && slices.Equal(a.headers, b.headers) &&
			len(a.request) <= identityBodyLimit && len(b.request) <= identityBodyLimit && bytes.Equal(a.request, b.request),
		Credentials: "different",
	}
	if slices.Equal(a.credentials, b.credentials) {
		result.Credentials = "same"
		if len(a.credentials) == 0 {
			result.Credentials = "not_observed"
		}
	}
	for i, capture := range []identityCapture{a, b} {
		for _, limitation := range capture.limitations {
			result.Limitations = append(result.Limitations, fmt.Sprintf("%s: %s", []string{baselineID, comparisonID}[i], limitation))
		}
	}
	if !result.RequestMatches {
		result.Limitations = append(result.Limitations, "method, URL, non-credential headers or request body differs or is incomplete; these may be different operations or resources")
	}
	if a.status == 401 || b.status == 401 {
		result.Limitations = append(result.Limitations, "a 401 response may indicate an expired or missing session")
	}
	if len(a.limitations) > 0 || len(b.limitations) > 0 {
		return result
	}

	left, leftOK := identityJSON(a.body)
	right, rightOK := identityJSON(b.body)
	equal := bytes.Equal(a.body, b.body)
	if leftOK && rightOK {
		equal = reflect.DeepEqual(left, right)
		if !equal {
			paths, truncated := diffJSONPaths(left, right)
			result.ChangedJSONFields = paths
			result.FieldsTruncated = truncated
		}
	}
	result.BodyEqual = &equal
	return result
}

func bodiesSemanticallyEqual(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	la, laOK := identityJSON(a)
	rb, rbOK := identityJSON(b)
	if laOK && rbOK {
		return reflect.DeepEqual(la, rb)
	}
	return false
}

// LooksLikeLoginOrSPAShell deterministically detects common false-positive HTTP
// responses (redirect to login, 401/403, soft-200 JSON auth errors, or SPA HTML
// index shells) so black-box verifiers never mistake a shell for leaked data.
func LooksLikeLoginOrSPAShell(status int, contentType string, respHeaders []HeaderPair, body []byte) bool {
	if status == 401 || status == 403 || status == 404 {
		return true
	}
	if status >= 300 && status < 400 {
		loc := strings.ToLower(FindHeaderValue(respHeaders, "Location"))
		if loc == "" || strings.Contains(loc, "login") || strings.Contains(loc, "signin") || strings.Contains(loc, "sso") || strings.Contains(loc, "auth") {
			return true
		}
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return true
	}
	lowCT := strings.ToLower(contentType)
	if lowCT == "" {
		lowCT = strings.ToLower(FindHeaderValue(respHeaders, "Content-Type"))
	}
	sample := strings.ToLower(string(trimmed[:min(len(trimmed), 4096)]))
	// SPA HTML fallback shell.
	if strings.Contains(lowCT, "text/html") || strings.HasPrefix(sample, "<!doctype html") || strings.HasPrefix(sample, "<html") {
		if strings.Contains(sample, `id="root"`) || strings.Contains(sample, `id="app"`) ||
			strings.Contains(sample, `id="__next"`) || strings.Contains(sample, `id="__nuxt"`) ||
			(strings.Contains(sample, "<form") && (strings.Contains(sample, "password") || strings.Contains(sample, "login") || strings.Contains(sample, "sign in"))) {
			return true
		}
	}
	// Soft-200 JSON unauthorized / login-required envelope.
	if obj, ok := identityJSON(trimmed); ok {
		if m, ok := obj.(map[string]any); ok {
			if softAuthDeniedJSON(m) {
				return true
			}
		}
	}
	return false
}

func softAuthDeniedJSON(m map[string]any) bool {
	// Check explicit non-zero / auth error code paired with empty data.
	var codeStr string
	for _, k := range []string{"code", "errcode", "errno", "status"} {
		if v, ok := m[k]; ok && v != nil {
			codeStr = strings.ToLower(strings.TrimSpace(fmt.Sprint(v)))
			break
		}
	}
	var msgStr string
	for _, k := range []string{"msg", "message", "error", "errmsg", "detail"} {
		if v, ok := m[k]; ok && v != nil {
			msgStr += " " + strings.ToLower(fmt.Sprint(v))
		}
	}
	authDenyKeywords := []string{
		"unauthorized", "unauthenticated", "not logged in", "login required",
		"please login", "token expired", "invalid token", "access denied",
		"permission denied", "forbidden", "未登录", "请先登录", "请登录", "无权限", "权限不足", "登录已过期", "认证失败",
	}
	for _, kw := range authDenyKeywords {
		if strings.Contains(msgStr, kw) {
			return true
		}
	}
	if codeStr == "401" || codeStr == "403" || codeStr == "unauthorized" || codeStr == "forbidden" {
		if d, ok := m["data"]; !ok || d == nil || d == "" {
			return true
		}
	}
	return false
}

// diffJSONPaths collects sorted, bounded dotted JSON paths whose values differ
// between left and right (including nested object keys and array length/element
// changes). Only structural paths are emitted; no body values are returned.
func diffJSONPaths(left, right any) ([]string, bool) {
	var paths []string
	truncated := false
	var walk func(prefix string, l, r any, depth int)
	walk = func(prefix string, l, r any, depth int) {
		if reflect.DeepEqual(l, r) {
			return
		}
		if depth >= identityMaxDiffDepth {
			if prefix != "" {
				paths = append(paths, prefix)
			}
			truncated = true
			return
		}
		lm, lok := l.(map[string]any)
		rm, rok := r.(map[string]any)
		if lok && rok {
			keys := make([]string, 0, len(lm)+len(rm))
			seen := make(map[string]bool, len(lm)+len(rm))
			for k := range lm {
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
			for k := range rm {
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
			slices.Sort(keys)
			for _, k := range keys {
				lv, lp := lm[k]
				rv, rp := rm[k]
				next := k
				if prefix != "" {
					next = prefix + "." + k
				}
				if lp != rp {
					paths = append(paths, next)
					continue
				}
				if !reflect.DeepEqual(lv, rv) {
					walk(next, lv, rv, depth+1)
				}
			}
			return
		}
		la, laok := l.([]any)
		ra, raok := r.([]any)
		if laok && raok {
			if len(la) != len(ra) {
				if prefix != "" {
					paths = append(paths, prefix+".length")
				} else {
					paths = append(paths, "length")
				}
			}
			common := min(len(la), len(ra))
			limit := common
			if limit > identityMaxArraySample {
				limit = identityMaxArraySample
				truncated = true
			}
			for i := range limit {
				if !reflect.DeepEqual(la[i], ra[i]) {
					next := fmt.Sprintf("[%d]", i)
					if prefix != "" {
						next = fmt.Sprintf("%s[%d]", prefix, i)
					}
					walk(next, la[i], ra[i], depth+1)
				}
			}
			return
		}
		if prefix != "" {
			paths = append(paths, prefix)
		}
	}
	walk("", left, right, 0)
	slices.Sort(paths)
	if len(paths) > identityFieldLimit {
		paths = paths[:identityFieldLimit]
		truncated = true
	}
	for i, field := range paths {
		if len(field) > 128 {
			paths[i] = truncateUTF8([]byte(field), 128)
			truncated = true
		}
	}
	return paths, truncated
}

func identityResponseBody(r io.Reader, encoding string) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(r, identityBodyLimit+1))
	if err != nil {
		return nil, err
	}
	if len(body) > identityBodyLimit {
		return nil, errors.New("response body exceeds the 1 MiB comparison limit")
	}
	var decoded io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return body, nil
	case "gzip", "x-gzip":
		decoded, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate":
		decoded, err = zlib.NewReader(bytes.NewReader(body))
	case "br":
		decoded = brotli.NewReader(bytes.NewReader(body))
	default:
		return nil, errors.New("unsupported or stacked response Content-Encoding")
	}
	if err != nil {
		return nil, errors.New("response Content-Encoding could not be decoded completely")
	}
	if closer, ok := decoded.(io.Closer); ok {
		defer closer.Close()
	}
	body, err = io.ReadAll(io.LimitReader(decoded, identityBodyLimit+1))
	if err != nil {
		return nil, errors.New("response Content-Encoding could not be decoded completely")
	}
	if len(body) > identityBodyLimit {
		return nil, errors.New("decoded response exceeds the 1 MiB comparison limit")
	}
	return body, nil
}

func identityJSON(body []byte) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, false
	}
	return value, true
}

func (t *Traffic) identityDiffTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "diff_identity",
		Description: "对比两条已录制的 HTTP 流量（用于越权/BOLA/IDOR 多身份鉴权测试）：只读、不发网络请求、不回显敏感凭据明文。" +
			"返回状态码、方法/URL/非凭据请求头与请求体是否一致、凭据差异（Authorization/Cookie/X-API-Key/X-Auth-Token）、响应是否一致以及差异 JSON 字段路径（忽略键顺序与空白）。" +
			"注意：不同凭据与双 200 响应本身不自动构成越权，还需配合不存在 ID 的负对照请求并核实资源归属后再绑定 traffic_refs。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"baseline_id":   map[string]any{"type": "string", "description": "基准身份（账号 A）录制到的流量 ID"},
				"comparison_id": map[string]any{"type": "string", "description": "对比身份（账号 B 或匿名态）录制到的流量 ID"},
			},
			"required": []any{"baseline_id", "comparison_id"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				BaselineID   string `json:"baseline_id"`
				ComparisonID string `json:"comparison_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			result, err := t.DiffIdentity(ctx, args.BaselineID, args.ComparisonID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, _ := json.Marshal(result)
			return actool.Text(string(raw)), nil
		},
	})
}

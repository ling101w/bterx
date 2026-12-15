package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Verification verdict statuses persisted onto finding nodes and consumed by Planner.
const (
	VerdictVerifiedByCode      = "verified_by_code"
	VerdictDeterministicReject = "deterministic_reject"
	VerdictNeedsSemanticReview = "needs_semantic_review"
)

// Supported deterministic verification modes.
const (
	VerifyModeIDORTriplet  = "idor_triplet"
	VerifyModeCORS         = "cors"
	VerifyModeOpenRedirect = "open_redirect"
	VerifyModeSecretLeak   = "secret_leak"
	VerifyModeOOBNonce     = "oob_nonce"
	VerifyModeHTTPReplay   = "http_replay"
	VerifyModeBooleanBlind = "boolean_blind"
	VerifyModeTimeBlind    = "time_blind"
)

const (
	verifierMaxBodyBytes      = 256 * 1024
	verifierDefaultTimeoutSec = 15
	verifierDefaultBoolRounds = 3
	verifierDefaultTimeRounds = 5
	verifierDefaultTimeMinMs  = 1500
)

// OOBLookup checks whether an out-of-band callback listener recorded a specific
// cryptographically unique nonce. Implementations may back onto DNSLog / Interactsh /
// an internal callback server.
type OOBLookup interface {
	HasNonce(ctx context.Context, nonce string) (seen bool, detail string, err error)
}

// ReplayHTTPRequest describes one clean standalone HTTP request executed by the
// pure-Go PoC verifier without LLM involvement.
type ReplayHTTPRequest struct {
	Method          string            `json:"method,omitempty"`
	URL             string            `json:"url"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	FollowRedirects bool              `json:"follow_redirects,omitempty"`
	TimeoutSeconds  int               `json:"timeout_seconds,omitempty"`
}

// VerifySpec declares the structured Proof Obligation submitted by a Worker
// (via verify_poc or report_finding) for deterministic Go verification.
type VerifySpec struct {
	Mode             string             `json:"mode"`
	BaselineID       string             `json:"baseline_id,omitempty"`
	AttackID         string             `json:"attack_id,omitempty"`
	NegCtrlID        string             `json:"neg_ctrl_id,omitempty"`
	ExpectedOrigin   string             `json:"expected_origin,omitempty"`
	ExpectedHost     string             `json:"expected_host,omitempty"`
	ExpectedPattern  string             `json:"expected_pattern,omitempty"`
	ExpectedStatus   int                `json:"expected_status,omitempty"`
	OOBNonce         string             `json:"oob_nonce,omitempty"`
	PositiveReq      *ReplayHTTPRequest `json:"positive_req,omitempty"`
	NegativeReq      *ReplayHTTPRequest `json:"negative_req,omitempty"`
	Canary           string             `json:"canary,omitempty"`
	BooleanRounds    int                `json:"boolean_rounds,omitempty"`
	TimingRounds     int                `json:"timing_rounds,omitempty"`
	TimingMinDeltaMs int                `json:"timing_min_delta_ms,omitempty"`
}

// VerifyCheck records one atomic deterministic assertion inside a Verdict.
type VerifyCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// VerificationVerdict is the deterministic output produced by Verifier.Verify.
type VerificationVerdict struct {
	Status     string        `json:"status"` // verified_by_code | deterministic_reject | needs_semantic_review
	Mode       string        `json:"mode,omitempty"`
	Passed     bool          `json:"passed"`
	Summary    string        `json:"summary"`
	Checks     []VerifyCheck `json:"checks,omitempty"`
	VerifiedAt time.Time     `json:"verified_at"`
}

// Verifier executes pure-Go Proof-Carrying verification (0 LLM calls).
type Verifier struct {
	Traffic *traffic.Traffic
	Client  *http.Client
	OOB     OOBLookup
}

// NewVerifier creates a deterministic verifier backed by recorded traffic, an
// optional HTTP client (for clean PoC replay), and an optional OOB callback lookup.
func NewVerifier(tr *traffic.Traffic, client *http.Client, oob OOBLookup) *Verifier {
	if client == nil {
		client = &http.Client{
			Timeout: time.Duration(verifierDefaultTimeoutSec) * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // authorized black-box targets often use internal/staging certs
			},
		}
	}
	return &Verifier{Traffic: tr, Client: client, OOB: oob}
}

// Verify evaluates spec deterministically and returns a typed VerificationVerdict.
func (v *Verifier) Verify(ctx context.Context, spec VerifySpec) VerificationVerdict {
	mode := strings.ToLower(strings.TrimSpace(spec.Mode))
	now := time.Now().UTC()
	if mode == "" {
		return VerificationVerdict{
			Status:     VerdictNeedsSemanticReview,
			Summary:    "未提供结构化 verify_spec，交由语义复核或独立复测",
			VerifiedAt: now,
		}
	}
	var out VerificationVerdict
	switch mode {
	case VerifyModeIDORTriplet:
		out = v.verifyIDORTriplet(ctx, spec)
	case VerifyModeCORS:
		out = v.verifyCORS(ctx, spec)
	case VerifyModeOpenRedirect:
		out = v.verifyOpenRedirect(ctx, spec)
	case VerifyModeSecretLeak:
		out = v.verifySecretLeak(ctx, spec)
	case VerifyModeOOBNonce:
		out = v.verifyOOBNonce(ctx, spec)
	case VerifyModeHTTPReplay:
		out = v.verifyHTTPReplay(ctx, spec)
	case VerifyModeBooleanBlind:
		out = v.verifyBooleanBlind(ctx, spec)
	case VerifyModeTimeBlind:
		out = v.verifyTimeBlind(ctx, spec)
	default:
		out = VerificationVerdict{
			Status:  VerdictNeedsSemanticReview,
			Mode:    mode,
			Summary: fmt.Sprintf("未知 verify_spec.mode %q，转语义/人工复核", mode),
		}
	}
	out.Mode = mode
	out.VerifiedAt = now
	return out
}

// InferTrafficWitnessSpec attempts non-destructive pure-Go witness verification
// directly from report_finding's vulnclass + traffic_refs when the caller did
// not supply an explicit VerifySpec. Returns nil when semantic review is needed.
func InferTrafficWitnessSpec(vulnClass string, refs []db.TrafficRef) *VerifySpec {
	if len(refs) == 0 {
		return nil
	}
	low := strings.ToLower(strings.TrimSpace(vulnClass))
	var baselineID, proofID, verifyID string
	for _, r := range refs {
		id := strings.TrimSpace(r.TrafficID)
		if id == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(r.Role)) {
		case "baseline":
			if baselineID == "" {
				baselineID = id
			}
		case "proof":
			if proofID == "" {
				proofID = id
			}
		case "verification", "supporting":
			if verifyID == "" {
				verifyID = id
			}
		}
	}
	switch {
	case strings.Contains(low, "idor") || strings.Contains(low, "bola") || strings.Contains(low, "越权"):
		if baselineID != "" && proofID != "" && verifyID != "" {
			return &VerifySpec{
				Mode:       VerifyModeIDORTriplet,
				BaselineID: baselineID,
				AttackID:   proofID,
				NegCtrlID:  verifyID,
			}
		}
	case strings.Contains(low, "cors"):
		target := proofID
		if target == "" {
			target = refs[0].TrafficID
		}
		return &VerifySpec{Mode: VerifyModeCORS, AttackID: target}
	case strings.Contains(low, "redirect") || strings.Contains(low, "跳转"):
		target := proofID
		if target == "" {
			target = refs[0].TrafficID
		}
		return &VerifySpec{Mode: VerifyModeOpenRedirect, AttackID: target}
	case strings.Contains(low, "secret") || strings.Contains(low, "leak") || strings.Contains(low, "敏感") || strings.Contains(low, "密钥"):
		target := proofID
		if target == "" {
			target = refs[0].TrafficID
		}
		return &VerifySpec{Mode: VerifyModeSecretLeak, AttackID: target}
	}
	return nil
}

func (v *Verifier) verifyIDORTriplet(ctx context.Context, spec VerifySpec) VerificationVerdict {
	if v == nil || v.Traffic == nil {
		return VerificationVerdict{Status: VerdictNeedsSemanticReview, Summary: "流量存储不可用，无法执行 IDOR 三元组纯代码核验"}
	}
	tri, err := v.Traffic.DiffIdentityTriplet(ctx, spec.BaselineID, spec.AttackID, spec.NegCtrlID)
	if err != nil {
		return VerificationVerdict{
			Status:  VerdictDeterministicReject,
			Summary: "IDOR 三元组流量读取失败: " + err.Error(),
			Checks:  []VerifyCheck{{Name: "triplet_loaded", Passed: false, Detail: err.Error()}},
		}
	}
	var checks []VerifyCheck
	checks = append(checks, VerifyCheck{
		Name:   "request_matches",
		Passed: tri.Pair.RequestMatches,
		Detail: fmt.Sprintf("baseline(%s) vs attack(%s) method/url/headers/body match=%v", spec.BaselineID, spec.AttackID, tri.Pair.RequestMatches),
	})
	credDiff := tri.Pair.Credentials == "different"
	checks = append(checks, VerifyCheck{
		Name:   "credentials_differ",
		Passed: credDiff,
		Detail: "credentials=" + tri.Pair.Credentials,
	})
	notShell := !tri.AttackLooksLikeShell
	checks = append(checks, VerifyCheck{
		Name:   "attack_not_login_or_spa_shell",
		Passed: notShell,
		Detail: fmt.Sprintf("attack_status=%d shell=%v", tri.Pair.ComparisonStatus, tri.AttackLooksLikeShell),
	})
	negDiffers := tri.NegCtrlMatchesAttack != nil && !*tri.NegCtrlMatchesAttack
	checks = append(checks, VerifyCheck{
		Name:   "neg_ctrl_differs_from_attack",
		Passed: negDiffers,
		Detail: fmt.Sprintf("neg_ctrl(%s) status=%d matches_attack=%v", spec.NegCtrlID, tri.NegCtrlStatus, tri.NegCtrlMatchesAttack != nil && *tri.NegCtrlMatchesAttack),
	})
	if pat := strings.TrimSpace(spec.ExpectedPattern); pat != "" {
		inBase := matchesPattern(tri.BaselineBody, pat)
		inAtk := matchesPattern(tri.AttackBody, pat)
		inNeg := matchesPattern(tri.NegCtrlBody, pat)
		checks = append(checks, VerifyCheck{
			Name:   "target_private_marker",
			Passed: inBase && inAtk && !inNeg,
			Detail: fmt.Sprintf("pattern=%q in_baseline=%v in_attack=%v in_neg_ctrl=%v", pat, inBase, inAtk, inNeg),
		})
	} else {
		// Without an explicit private marker, baseline and attack must share
		// successful 2xx status and meaningfully match (equal body or non-empty overlapping 2xx).
		okStatus := tri.Pair.BaselineStatus >= 200 && tri.Pair.BaselineStatus < 300 &&
			tri.Pair.ComparisonStatus >= 200 && tri.Pair.ComparisonStatus < 300
		checks = append(checks, VerifyCheck{
			Name:   "baseline_attack_2xx",
			Passed: okStatus,
			Detail: fmt.Sprintf("baseline=%d attack=%d body_equal=%v", tri.Pair.BaselineStatus, tri.Pair.ComparisonStatus, tri.Pair.BodyEqual != nil && *tri.Pair.BodyEqual),
		})
	}
	return finalizeChecks(checks, "IDOR 三元组纯代码核验")
}

func (v *Verifier) verifyCORS(ctx context.Context, spec VerifySpec) VerificationVerdict {
	if v == nil || v.Traffic == nil {
		return VerificationVerdict{Status: VerdictNeedsSemanticReview, Summary: "流量存储不可用，无法执行 CORS 纯代码核验"}
	}
	ex, err := v.Traffic.ReadCapturedExchange(ctx, spec.AttackID)
	if err != nil {
		return VerificationVerdict{
			Status:  VerdictDeterministicReject,
			Summary: "读取 CORS 证据流量失败: " + err.Error(),
			Checks:  []VerifyCheck{{Name: "exchange_loaded", Passed: false, Detail: err.Error()}},
		}
	}
	reqOrigin := strings.TrimSpace(traffic.FindHeaderValue(ex.ReqHeaders, "Origin"))
	expectedOrigin := strings.TrimSpace(spec.ExpectedOrigin)
	if expectedOrigin == "" {
		expectedOrigin = reqOrigin
	}
	acao := strings.TrimSpace(traffic.FindHeaderValue(ex.RespHeaders, "Access-Control-Allow-Origin"))
	acac := strings.EqualFold(strings.TrimSpace(traffic.FindHeaderValue(ex.RespHeaders, "Access-Control-Allow-Credentials")), "true")

	var checks []VerifyCheck
	checks = append(checks, VerifyCheck{
		Name:   "untrusted_origin_present",
		Passed: expectedOrigin != "",
		Detail: fmt.Sprintf("request_origin=%q expected=%q", reqOrigin, expectedOrigin),
	})
	// Wildcard "*" with credentials is rejected by browsers per Fetch spec.
	notWildcardCreds := !(acao == "*" && acac)
	checks = append(checks, VerifyCheck{
		Name:   "not_wildcard_with_credentials",
		Passed: notWildcardCreds,
		Detail: fmt.Sprintf("ACAO=%q ACAC=%v", acao, acac),
	})
	reflected := expectedOrigin != "" && strings.EqualFold(acao, expectedOrigin) && acao != "*"
	// Verify expectedOrigin is not same-origin with target URL.
	crossOrigin := true
	if targetU, err := url.Parse(ex.URL); err == nil && expectedOrigin != "" && !strings.EqualFold(expectedOrigin, "null") {
		if origU, err2 := url.Parse(expectedOrigin); err2 == nil {
			if strings.EqualFold(targetU.Scheme, origU.Scheme) && strings.EqualFold(targetU.Host, origU.Host) {
				crossOrigin = false
			}
		}
	}
	checks = append(checks, VerifyCheck{
		Name:   "origin_is_cross_origin",
		Passed: crossOrigin,
		Detail: fmt.Sprintf("target=%s origin=%s", ex.URL, expectedOrigin),
	})
	checks = append(checks, VerifyCheck{
		Name:   "acao_reflects_untrusted_origin_with_creds",
		Passed: reflected && acac,
		Detail: fmt.Sprintf("ACAO=%q ACAC=%v", acao, acac),
	})
	return finalizeChecks(checks, "CORS 响应头纯代码核验")
}

func (v *Verifier) verifyOpenRedirect(ctx context.Context, spec VerifySpec) VerificationVerdict {
	if v == nil || v.Traffic == nil {
		return VerificationVerdict{Status: VerdictNeedsSemanticReview, Summary: "流量存储不可用，无法执行 Open Redirect 纯代码核验"}
	}
	ex, err := v.Traffic.ReadCapturedExchange(ctx, spec.AttackID)
	if err != nil {
		return VerificationVerdict{
			Status:  VerdictDeterministicReject,
			Summary: "读取重定向证据流量失败: " + err.Error(),
			Checks:  []VerifyCheck{{Name: "exchange_loaded", Passed: false, Detail: err.Error()}},
		}
	}
	loc := strings.TrimSpace(traffic.FindHeaderValue(ex.RespHeaders, "Location"))
	var checks []VerifyCheck
	is3xx := ex.Status >= 300 && ex.Status < 400
	checks = append(checks, VerifyCheck{
		Name:   "redirect_status_3xx",
		Passed: is3xx,
		Detail: fmt.Sprintf("status=%d location=%q", ex.Status, loc),
	})
	targetU, _ := url.Parse(ex.URL)
	var locHost string
	var externalRedirect bool
	if loc != "" && (strings.HasPrefix(loc, "http://") || strings.HasPrefix(loc, "https://") || strings.HasPrefix(loc, "//")) {
		parseable := loc
		if strings.HasPrefix(loc, "//") {
			parseable = "https:" + loc
		}
		if locU, err := url.Parse(parseable); err == nil && locU.Hostname() != "" {
			locHost = strings.ToLower(locU.Hostname())
			targetHost := ""
			if targetU != nil {
				targetHost = strings.ToLower(targetU.Hostname())
			}
			if locHost != targetHost && !strings.HasSuffix(locHost, "."+targetHost) {
				externalRedirect = true
			}
		}
	}
	checks = append(checks, VerifyCheck{
		Name:   "location_external_host",
		Passed: externalRedirect,
		Detail: fmt.Sprintf("parsed_host=%q raw_location=%q", locHost, loc),
	})
	if want := strings.ToLower(strings.TrimSpace(spec.ExpectedHost)); want != "" {
		hostOK := locHost == want || strings.HasSuffix(locHost, "."+want)
		checks = append(checks, VerifyCheck{
			Name:   "matches_expected_host",
			Passed: hostOK,
			Detail: fmt.Sprintf("want=%q got=%q", want, locHost),
		})
	}
	return finalizeChecks(checks, "Open Redirect 纯代码核验")
}

var (
	secretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`\bLTAI[0-9A-Za-z]{16,24}\b`),
		regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		regexp.MustCompile(`(?i)(?:postgres|mysql|mongodb|redis)://[^/\s:@]+:[^/\s@]{4,}@[^\s"'<>]+`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{24,}\b`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}\b`),
	}
	placeholderFragments = []string{
		"example", "your_api_key", "your-api-key", "changeme", "placeholder",
		"dummy", "redacted", "xxxx", "00000000", "<token>", "<secret>", "test_secret",
	}
)

func (v *Verifier) verifySecretLeak(ctx context.Context, spec VerifySpec) VerificationVerdict {
	if v == nil || v.Traffic == nil {
		return VerificationVerdict{Status: VerdictNeedsSemanticReview, Summary: "流量存储不可用，无法执行敏感泄露纯代码核验"}
	}
	ex, err := v.Traffic.ReadCapturedExchange(ctx, spec.AttackID)
	if err != nil {
		return VerificationVerdict{
			Status:  VerdictDeterministicReject,
			Summary: "读取敏感泄露证据流量失败: " + err.Error(),
			Checks:  []VerifyCheck{{Name: "exchange_loaded", Passed: false, Detail: err.Error()}},
		}
	}
	var checks []VerifyCheck
	bodyOK := len(ex.RespBody) > 0 && len(ex.Limitations) == 0
	checks = append(checks, VerifyCheck{
		Name:   "response_body_decoded",
		Passed: bodyOK,
		Detail: fmt.Sprintf("len=%d limitations=%v", len(ex.RespBody), ex.Limitations),
	})
	var matched string
	if pat := strings.TrimSpace(spec.ExpectedPattern); pat != "" {
		if re, err := regexp.Compile(pat); err == nil {
			matched = re.FindString(string(ex.RespBody))
		} else if bytes.Contains(ex.RespBody, []byte(pat)) {
			matched = pat
		}
	} else {
		bodyStr := string(ex.RespBody)
		for _, re := range secretPatterns {
			if m := re.FindString(bodyStr); m != "" {
				matched = m
				break
			}
		}
	}
	checks = append(checks, VerifyCheck{
		Name:   "secret_pattern_matched",
		Passed: matched != "",
		Detail: fmt.Sprintf("matched_len=%d", len(matched)),
	})
	notPlaceholder := matched != "" && !looksLikePlaceholder(matched)
	checks = append(checks, VerifyCheck{
		Name:   "not_placeholder_value",
		Passed: notPlaceholder,
		Detail: fmt.Sprintf("placeholder=%v", matched != "" && !notPlaceholder),
	})
	return finalizeChecks(checks, "敏感凭据泄露纯代码核验")
}

func looksLikePlaceholder(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	for _, p := range placeholderFragments {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

func (v *Verifier) verifyOOBNonce(ctx context.Context, spec VerifySpec) VerificationVerdict {
	nonce := strings.TrimSpace(spec.OOBNonce)
	if len(nonce) < 8 {
		return VerificationVerdict{
			Status:  VerdictDeterministicReject,
			Summary: "oob_nonce 长度不足（需至少 8 位随机唯一标识）",
			Checks:  []VerifyCheck{{Name: "nonce_entropy", Passed: false, Detail: fmt.Sprintf("len=%d", len(nonce))}},
		}
	}
	if v == nil || v.OOB == nil {
		return VerificationVerdict{
			Status:  VerdictNeedsSemanticReview,
			Summary: "未配置 OOB 回调查询源（OOBLookup），转人工/复测核验",
		}
	}
	seen, detail, err := v.OOB.HasNonce(ctx, nonce)
	if err != nil {
		return VerificationVerdict{
			Status:  VerdictNeedsSemanticReview,
			Summary: "查询 OOB 回调源出错: " + err.Error(),
		}
	}
	checks := []VerifyCheck{
		{Name: "oob_nonce_observed", Passed: seen, Detail: detail},
	}
	return finalizeChecks(checks, "OOB 带外 Nonce 纯代码核验")
}

type replayOutcome struct {
	status      int
	contentType string
	headers     []traffic.HeaderPair
	body        []byte
	bodyHash    string
	duration    time.Duration
}

func (v *Verifier) execReplay(ctx context.Context, spec *ReplayHTTPRequest) (replayOutcome, error) {
	if spec == nil || strings.TrimSpace(spec.URL) == "" {
		return replayOutcome{}, errors.New("replay request url is required")
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = http.MethodGet
	}
	timeout := time.Duration(spec.TimeoutSeconds) * time.Second
	if timeout <= 0 || timeout > 45*time.Second {
		timeout = time.Duration(verifierDefaultTimeoutSec) * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, method, spec.URL, strings.NewReader(spec.Body))
	if err != nil {
		return replayOutcome{}, err
	}
	for k, val := range spec.Headers {
		req.Header.Set(k, val)
	}
	client := *v.Client
	client.Timeout = timeout
	if !spec.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	start := time.Now()
	resp, err := client.Do(req)
	dur := time.Since(start)
	if err != nil {
		return replayOutcome{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, verifierMaxBodyBytes))
	if err != nil {
		return replayOutcome{}, err
	}
	var hdrs []traffic.HeaderPair
	for k, vals := range resp.Header {
		for _, val := range vals {
			hdrs = append(hdrs, traffic.HeaderPair{Name: k, Value: val})
		}
	}
	sum := sha256.Sum256(body)
	return replayOutcome{
		status:      resp.StatusCode,
		contentType: resp.Header.Get("Content-Type"),
		headers:     hdrs,
		body:        body,
		bodyHash:    hex.EncodeToString(sum[:8]),
		duration:    dur,
	}, nil
}

func (v *Verifier) verifyHTTPReplay(ctx context.Context, spec VerifySpec) VerificationVerdict {
	if spec.PositiveReq == nil || spec.NegativeReq == nil {
		return VerificationVerdict{
			Status:  VerdictDeterministicReject,
			Summary: "http_replay 必须同时提供 positive_req 与 negative_req（负对照）",
			Checks:  []VerifyCheck{{Name: "positive_and_negative_provided", Passed: false}},
		}
	}
	marker := strings.TrimSpace(spec.Canary)
	if marker == "" {
		marker = strings.TrimSpace(spec.ExpectedPattern)
	}
	if marker == "" {
		return VerificationVerdict{
			Status:  VerdictDeterministicReject,
			Summary: "http_replay 必须提供 canary 或 expected_pattern 作为确定性断言标尺",
			Checks:  []VerifyCheck{{Name: "marker_provided", Passed: false}},
		}
	}
	pos, err := v.execReplay(ctx, spec.PositiveReq)
	if err != nil {
		return VerificationVerdict{
			Status:  VerdictDeterministicReject,
			Summary: "正向 PoC 重放失败: " + err.Error(),
			Checks:  []VerifyCheck{{Name: "positive_replay_ok", Passed: false, Detail: err.Error()}},
		}
	}
	neg, err := v.execReplay(ctx, spec.NegativeReq)
	if err != nil {
		return VerificationVerdict{
			Status:  VerdictDeterministicReject,
			Summary: "负对照重放失败: " + err.Error(),
			Checks:  []VerifyCheck{{Name: "negative_replay_ok", Passed: false, Detail: err.Error()}},
		}
	}
	var checks []VerifyCheck
	if spec.ExpectedStatus > 0 {
		checks = append(checks, VerifyCheck{
			Name:   "expected_status",
			Passed: pos.status == spec.ExpectedStatus,
			Detail: fmt.Sprintf("want=%d got=%d", spec.ExpectedStatus, pos.status),
		})
	}
	posHit := matchesPattern(pos.body, marker)
	negHit := matchesPattern(neg.body, marker)
	checks = append(checks,
		VerifyCheck{
			Name:   "positive_matches_marker",
			Passed: posHit,
			Detail: fmt.Sprintf("status=%d body_len=%d marker=%q hit=%v", pos.status, len(pos.body), marker, posHit),
		},
		VerifyCheck{
			Name:   "negative_control_absent_marker",
			Passed: !negHit,
			Detail: fmt.Sprintf("status=%d body_len=%d marker=%q hit=%v", neg.status, len(neg.body), marker, negHit),
		},
		VerifyCheck{
			Name:   "positive_not_spa_login_shell",
			Passed: !traffic.LooksLikeLoginOrSPAShell(pos.status, pos.contentType, pos.headers, pos.body),
			Detail: fmt.Sprintf("status=%d ct=%q", pos.status, pos.contentType),
		},
	)
	return finalizeChecks(checks, "独立 HTTP PoC 重放+负对照核验")
}

func (v *Verifier) verifyBooleanBlind(ctx context.Context, spec VerifySpec) VerificationVerdict {
	if spec.PositiveReq == nil || spec.NegativeReq == nil {
		return VerificationVerdict{
			Status:  VerdictDeterministicReject,
			Summary: "boolean_blind 必须提供 positive_req（真条件）与 negative_req（假条件）",
			Checks:  []VerifyCheck{{Name: "requests_provided", Passed: false}},
		}
	}
	rounds := spec.BooleanRounds
	if rounds < 2 {
		rounds = verifierDefaultBoolRounds
	}
	if rounds > 6 {
		rounds = 6
	}
	posHashes := make([]string, 0, rounds)
	negHashes := make([]string, 0, rounds)
	posStatuses := make([]int, 0, rounds)
	negStatuses := make([]int, 0, rounds)
	var checks []VerifyCheck
	for i := 0; i < rounds; i++ {
		// Alternate (pos, neg) vs (neg, pos) across rounds so 2-node round-robin
		// load balancers cannot stay phase-locked with our probe sequence.
		var pos, neg replayOutcome
		var err error
		if i%2 == 0 {
			pos, err = v.execReplay(ctx, spec.PositiveReq)
			if err == nil {
				neg, err = v.execReplay(ctx, spec.NegativeReq)
			}
		} else {
			neg, err = v.execReplay(ctx, spec.NegativeReq)
			if err == nil {
				pos, err = v.execReplay(ctx, spec.PositiveReq)
			}
		}
		if err != nil {
			return VerificationVerdict{
				Status:  VerdictDeterministicReject,
				Summary: fmt.Sprintf("布尔盲注第 %d 轮请求失败: %v", i+1, err),
				Checks:  []VerifyCheck{{Name: "boolean_round_exec", Passed: false, Detail: err.Error()}},
			}
		}
		differs := pos.status != neg.status || pos.bodyHash != neg.bodyHash
		checks = append(checks, VerifyCheck{
			Name:   fmt.Sprintf("round_%d_separation", i+1),
			Passed: differs,
			Detail: fmt.Sprintf("true=(%d,%s,len=%d) false=(%d,%s,len=%d)", pos.status, pos.bodyHash, len(pos.body), neg.status, neg.bodyHash, len(neg.body)),
		})
		posHashes = append(posHashes, pos.bodyHash)
		negHashes = append(negHashes, neg.bodyHash)
		posStatuses = append(posStatuses, pos.status)
		negStatuses = append(negStatuses, neg.status)
	}
	// Anti-LB-drift stability check: every True round must stay consistent with
	// True (never colliding with any False hash/status pair).
	noOverlap := true
	for i := 0; i < rounds; i++ {
		for j := 0; j < rounds; j++ {
			if posStatuses[i] == negStatuses[j] && posHashes[i] == negHashes[j] {
				noOverlap = false
			}
		}
	}
	checks = append(checks, VerifyCheck{
		Name:   "no_cross_round_drift_collision",
		Passed: noOverlap,
		Detail: fmt.Sprintf("rounds=%d overlap=%v", rounds, !noOverlap),
	})
	return finalizeChecks(checks, "布尔盲注多轮交替重放核验")
}

func (v *Verifier) verifyTimeBlind(ctx context.Context, spec VerifySpec) VerificationVerdict {
	if spec.PositiveReq == nil || spec.NegativeReq == nil {
		return VerificationVerdict{
			Status:  VerdictDeterministicReject,
			Summary: "time_blind 必须提供 positive_req（延时载荷）与 negative_req（基准载荷）",
			Checks:  []VerifyCheck{{Name: "requests_provided", Passed: false}},
		}
	}
	rounds := spec.TimingRounds
	if rounds < 3 {
		rounds = verifierDefaultTimeRounds
	}
	if rounds > 9 {
		rounds = 9
	}
	minDeltaMs := spec.TimingMinDeltaMs
	if minDeltaMs <= 0 {
		minDeltaMs = verifierDefaultTimeMinMs
	}
	posMs := make([]int64, 0, rounds)
	negMs := make([]int64, 0, rounds)
	for i := 0; i < rounds; i++ {
		var neg, pos replayOutcome
		var err error
		if i%2 == 0 {
			neg, err = v.execReplay(ctx, spec.NegativeReq)
			if err == nil {
				pos, err = v.execReplay(ctx, spec.PositiveReq)
			}
		} else {
			pos, err = v.execReplay(ctx, spec.PositiveReq)
			if err == nil {
				neg, err = v.execReplay(ctx, spec.NegativeReq)
			}
		}
		if err != nil {
			return VerificationVerdict{
				Status:  VerdictDeterministicReject,
				Summary: fmt.Sprintf("时间盲注第 %d 轮请求失败: %v", i+1, err),
				Checks:  []VerifyCheck{{Name: "time_round_exec", Passed: false, Detail: err.Error()}},
			}
		}
		negMs = append(negMs, neg.duration.Milliseconds())
		posMs = append(posMs, pos.duration.Milliseconds())
	}
	medPos := medianInt64(posMs)
	medNeg := medianInt64(negMs)
	delta := medPos - medNeg
	minPos := slices.Min(posMs)
	maxNeg := slices.Max(negMs)

	checks := []VerifyCheck{
		{
			Name:   "median_delta_meets_threshold",
			Passed: delta >= int64(minDeltaMs),
			Detail: fmt.Sprintf("median_pos=%dms median_neg=%dms delta=%dms threshold=%dms", medPos, medNeg, delta, minDeltaMs),
		},
		{
			Name:   "strict_distribution_separation",
			Passed: minPos > medNeg && medPos > maxNeg,
			Detail: fmt.Sprintf("min_pos=%dms max_neg=%dms pos_samples=%v neg_samples=%v", minPos, maxNeg, posMs, negMs),
		},
	}
	return finalizeChecks(checks, "时间盲注中位数统计核验")
}

func medianInt64(vals []int64) int64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]int64(nil), vals...)
	slices.Sort(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2
}

func matchesPattern(body []byte, pat string) bool {
	if pat == "" || len(body) == 0 {
		return false
	}
	if bytes.Contains(body, []byte(pat)) {
		return true
	}
	if re, err := regexp.Compile(pat); err == nil {
		return re.Match(body)
	}
	return false
}

func finalizeChecks(checks []VerifyCheck, label string) VerificationVerdict {
	var failed []string
	for _, c := range checks {
		if !c.Passed {
			failed = append(failed, c.Name)
		}
	}
	if len(failed) == 0 {
		return VerificationVerdict{
			Status:  VerdictVerifiedByCode,
			Passed:  true,
			Summary: fmt.Sprintf("%s通过（%d/%d 项确定性断言全部满足）", label, len(checks), len(checks)),
			Checks:  checks,
		}
	}
	return VerificationVerdict{
		Status:  VerdictDeterministicReject,
		Passed:  false,
		Summary: fmt.Sprintf("%s驳回（未通过断言：%s）", label, strings.Join(failed, ", ")),
		Checks:  checks,
	}
}

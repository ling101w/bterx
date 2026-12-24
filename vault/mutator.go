package vault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dop251/goja"
)

const (
	MutatorModeDeclarative = "declarative"
	MutatorModeSandboxJS   = "sandbox_js"

	defaultMutatorJSTimeout = 1000 * time.Millisecond
)

// RequestMutator dynamically signs or transforms outgoing HTTP requests (for
// enterprise SRC APIs, mini-programs, anti-replay timestamp/nonce/HMAC gateways).
type RequestMutator struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Mode            string            `json:"mode"`                      // declarative | sandbox_js
	Algorithm       string            `json:"algorithm,omitempty"`       // hmac_sha256 | hmac_sha1 | sha256_kv_sorted | md5_kv_join | timestamp_nonce | bearer_from_jar
	Template        string            `json:"template,omitempty"`        // optional custom canonical string template; supports {{METHOD}}, {{PATH}}, {{SORTED_QUERY}}, {{BODY}}, {{TIMESTAMP}}, {{NONCE}}, {{SECRET}}
	TimestampHeader string            `json:"timestamp_header,omitempty"`// "" disables unless set; default "X-Timestamp" only when explicitly requested or OmitTimestamp=false
	OmitTimestamp   bool              `json:"omit_timestamp,omitempty"`
	NonceHeader     string            `json:"nonce_header,omitempty"`
	OmitNonce       bool              `json:"omit_nonce,omitempty"`
	OutputHeader    string            `json:"output_header,omitempty"` // default "X-Signature"
	OutputQuery     string            `json:"output_query,omitempty"`  // optional query parameter name
	JSScript        string            `json:"js_script,omitempty"`     // function mutate(req, secrets) { return { headers, query, body }; }
	SecretRef       string            `json:"secret_ref,omitempty"`
	ExtraSecrets    map[string]string `json:"-"` // resolved plaintext extra secrets (never JSON-serialized)
	PrimarySecret   string            `json:"-"` // resolved plaintext primary secret (never JSON-serialized)
}

// MutableHTTPRequest is the transport-agnostic request passed into a RequestMutator.
type MutableHTTPRequest struct {
	Method  string
	URL     *url.URL
	Headers http.Header
	Body    []byte
}

// MutatorResult summarizes what a mutator changed and captures secret values for redaction.
type MutatorResult struct {
	URL            string            `json:"resulting_url"`
	AppliedHeaders map[string]string `json:"applied_headers"`
	BodySHA256     string            `json:"body_sha256"`
	InjectedValues []string          `json:"-"`
}

// Apply transforms req in-place using either declarative signing or pure-Go goja
// sandboxed JS (zero filesystem/network/process access, strict timeout interrupt).
func (m *RequestMutator) Apply(ctx context.Context, req *MutableHTTPRequest, now time.Time) (*MutatorResult, error) {
	if m == nil {
		return nil, errors.New("request mutator is nil")
	}
	if req == nil || req.URL == nil {
		return nil, errors.New("mutable HTTP request and URL are required")
	}
	if req.Headers == nil {
		req.Headers = make(http.Header)
	}
	if now.IsZero() {
		now = time.Now()
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	nonce := randomHex(6)

	var applied map[string]string
	var err error
	switch strings.ToLower(strings.TrimSpace(m.Mode)) {
	case "", MutatorModeDeclarative:
		applied, err = m.applyDeclarative(req, ts, nonce)
	case MutatorModeSandboxJS:
		applied, err = m.applySandboxJS(ctx, req, ts, nonce)
	default:
		return nil, fmt.Errorf("unsupported mutator mode %q", m.Mode)
	}
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(req.Body)
	var secretVals []string
	if len(m.PrimarySecret) >= 4 {
		secretVals = append(secretVals, m.PrimarySecret)
	}
	for _, v := range m.ExtraSecrets {
		if len(v) >= 4 {
			secretVals = append(secretVals, v)
		}
	}
	return &MutatorResult{
		URL:            req.URL.String(),
		AppliedHeaders: applied,
		BodySHA256:     hex.EncodeToString(sum[:]),
		InjectedValues: secretVals,
	}, nil
}

// DryRunTest runs the mutator against a sample request and returns a fully redacted
// preview (masking ALL resolved secrets across headers, URL, and output).
func (m *RequestMutator) DryRunTest(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) (*MutatorResult, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid sample URL %q", rawURL)
	}
	if strings.TrimSpace(method) == "" {
		method = http.MethodGet
	}
	hdr := make(http.Header, len(headers))
	for k, v := range headers {
		hdr.Set(k, v)
	}
	req := &MutableHTTPRequest{
		Method:  strings.ToUpper(strings.TrimSpace(method)),
		URL:     u,
		Headers: hdr,
		Body:    append([]byte(nil), body...),
	}
	res, err := m.Apply(ctx, req, time.Now())
	if err != nil {
		return nil, err
	}
	// Redact ALL resolved secret values everywhere, plus sensitive header values.
	res.URL = RedactSensitiveText(res.URL, res.InjectedValues)
	redactedHeaders := make(map[string]string, len(res.AppliedHeaders))
	for k, v := range res.AppliedHeaders {
		if IsSensitiveHeader(k) {
			redactedHeaders[k] = MaskDigest(v)
		} else {
			redactedHeaders[k] = RedactSensitiveText(v, res.InjectedValues)
		}
	}
	res.AppliedHeaders = redactedHeaders
	return res, nil
}

func (m *RequestMutator) applyDeclarative(req *MutableHTTPRequest, ts, nonce string) (map[string]string, error) {
	applied := make(map[string]string)

	tsHeader := strings.TrimSpace(m.TimestampHeader)
	if tsHeader == "" && !m.OmitTimestamp {
		tsHeader = "X-Timestamp"
	}
	nonceHeader := strings.TrimSpace(m.NonceHeader)
	if nonceHeader == "" && !m.OmitNonce {
		nonceHeader = "X-Nonce"
	}
	outHeader := strings.TrimSpace(m.OutputHeader)
	if outHeader == "" && strings.TrimSpace(m.OutputQuery) == "" {
		outHeader = "X-Signature"
	}

	if !m.OmitTimestamp && tsHeader != "" {
		req.Headers.Set(tsHeader, ts)
		applied[tsHeader] = ts
	}
	if !m.OmitNonce && nonceHeader != "" {
		req.Headers.Set(nonceHeader, nonce)
		applied[nonceHeader] = nonce
	}

	qMap := map[string]string{}
	for k, vals := range req.URL.Query() {
		if len(vals) > 0 {
			qMap[k] = vals[0]
		}
	}
	if !m.OmitTimestamp {
		qMap["timestamp"] = ts
	}
	if !m.OmitNonce {
		qMap["nonce"] = nonce
	}
	sortedKV := formatSortedKV(qMap)
	bodyText := string(req.Body)

	canonical := fmt.Sprintf("%s\n%s\n%s\n%s", strings.ToUpper(req.Method), req.URL.Path, sortedKV, bodyText)
	if tmpl := strings.TrimSpace(m.Template); tmpl != "" {
		canonical = strings.NewReplacer(
			"{{METHOD}}", strings.ToUpper(req.Method),
			"{{PATH}}", req.URL.Path,
			"{{SORTED_QUERY}}", sortedKV,
			"{{BODY}}", bodyText,
			"{{TIMESTAMP}}", ts,
			"{{NONCE}}", nonce,
			"{{SECRET}}", m.PrimarySecret,
		).Replace(tmpl)
	}

	alg := strings.ToLower(strings.TrimSpace(m.Algorithm))
	var sig string
	switch alg {
	case "hmac_sha256":
		mac := hmac.New(sha256.New, []byte(m.PrimarySecret))
		_, _ = mac.Write([]byte(canonical))
		sig = hex.EncodeToString(mac.Sum(nil))
	case "hmac_sha1":
		mac := hmac.New(sha1.New, []byte(m.PrimarySecret))
		_, _ = mac.Write([]byte(canonical))
		sig = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	case "sha256_kv_sorted":
		payload := sortedKV + "&" + m.PrimarySecret
		if strings.TrimSpace(m.Template) != "" {
			payload = canonical
		}
		sum := sha256.Sum256([]byte(payload))
		sig = hex.EncodeToString(sum[:])
	case "md5_kv_join":
		payload := sortedKV + m.PrimarySecret
		if strings.TrimSpace(m.Template) != "" {
			payload = canonical
		}
		sum := md5.Sum([]byte(payload))
		sig = hex.EncodeToString(sum[:])
	case "timestamp_nonce":
		return applied, nil
	case "bearer_from_jar":
		sig = "Bearer " + m.PrimarySecret
		if outHeader == "X-Signature" {
			outHeader = "Authorization"
		}
	default:
		return nil, fmt.Errorf("unsupported declarative mutator algorithm %q", m.Algorithm)
	}

	if outHeader != "" {
		req.Headers.Set(outHeader, sig)
		applied[outHeader] = sig
	}
	if outQuery := strings.TrimSpace(m.OutputQuery); outQuery != "" {
		q := req.URL.Query()
		q.Set(outQuery, sig)
		req.URL.RawQuery = q.Encode()
	}
	return applied, nil
}

func (m *RequestMutator) applySandboxJS(ctx context.Context, req *MutableHTTPRequest, ts, nonce string) (map[string]string, error) {
	script := strings.TrimSpace(m.JSScript)
	if script == "" {
		return nil, errors.New("sandbox_js mutator requires non-empty js_script")
	}

	vm := goja.New()
	// Enforce hard CPU/wall-clock deadline via vm.Interrupt (prevents infinite loops).
	runCtx, cancel := context.WithTimeout(ctx, defaultMutatorJSTimeout)
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-runCtx.Done():
			vm.Interrupt("mutator JS execution timed out (1s limit)")
		case <-done:
		}
	}()

	// Inject safe, pure-Go crypto helpers (no filesystem, no network, no require/process).
	cryptoObj := vm.NewObject()
	_ = cryptoObj.Set("hmacSha256", func(key, data string) string {
		mac := hmac.New(sha256.New, []byte(key))
		_, _ = mac.Write([]byte(data))
		return hex.EncodeToString(mac.Sum(nil))
	})
	_ = cryptoObj.Set("hmacSha256Base64", func(key, data string) string {
		mac := hmac.New(sha256.New, []byte(key))
		_, _ = mac.Write([]byte(data))
		return base64.StdEncoding.EncodeToString(mac.Sum(nil))
	})
	_ = cryptoObj.Set("hmacSha1", func(key, data string) string {
		mac := hmac.New(sha1.New, []byte(key))
		_, _ = mac.Write([]byte(data))
		return base64.StdEncoding.EncodeToString(mac.Sum(nil))
	})
	_ = cryptoObj.Set("sha256", func(data string) string {
		sum := sha256.Sum256([]byte(data))
		return hex.EncodeToString(sum[:])
	})
	_ = cryptoObj.Set("md5", func(data string) string {
		sum := md5.Sum([]byte(data))
		return hex.EncodeToString(sum[:])
	})
	_ = cryptoObj.Set("base64Encode", func(data string) string {
		return base64.StdEncoding.EncodeToString([]byte(data))
	})
	_ = cryptoObj.Set("base64Decode", func(data string) string {
		b, err := base64.StdEncoding.DecodeString(data)
		if err != nil {
			return ""
		}
		return string(b)
	})
	_ = cryptoObj.Set("aesCbcEncrypt", func(keyStr, ivStr, plaintext string) string {
		out, err := aesCBCEncryptPKCS7([]byte(keyStr), []byte(ivStr), []byte(plaintext))
		if err != nil {
			panic(vm.ToValue("aesCbcEncrypt: " + err.Error()))
		}
		return base64.StdEncoding.EncodeToString(out)
	})
	_ = vm.Set("crypto", cryptoObj)

	if _, err := vm.RunString(script); err != nil {
		return nil, fmt.Errorf("compile mutator JS: %w", err)
	}
	mutateFn, ok := goja.AssertFunction(vm.Get("mutate"))
	if !ok {
		return nil, errors.New("mutator JS must define function mutate(req, secrets)")
	}

	flatHeaders := make(map[string]string, len(req.Headers))
	for k, vals := range req.Headers {
		if len(vals) > 0 {
			flatHeaders[k] = vals[0]
		}
	}
	flatQuery := make(map[string]string)
	for k, vals := range req.URL.Query() {
		if len(vals) > 0 {
			flatQuery[k] = vals[0]
		}
	}
	reqObj := map[string]any{
		"method":    strings.ToUpper(req.Method),
		"url":       req.URL.String(),
		"path":      req.URL.Path,
		"query":     flatQuery,
		"headers":   flatHeaders,
		"body":      string(req.Body),
		"timestamp": ts,
		"nonce":     nonce,
	}
	secretsObj := map[string]string{"primary": m.PrimarySecret}
	for k, v := range m.ExtraSecrets {
		secretsObj[k] = v
	}

	val, err := mutateFn(goja.Undefined(), vm.ToValue(reqObj), vm.ToValue(secretsObj))
	if err != nil {
		return nil, fmt.Errorf("execute mutator JS: %w", err)
	}
	if val == nil || goja.IsUndefined(val) || goja.IsNull(val) {
		return map[string]string{}, nil
	}
	exported, ok := val.Export().(map[string]any)
	if !ok {
		return nil, errors.New("mutator JS must return an object {headers?, query?, body?}")
	}

	applied := make(map[string]string)
	if rawH, ok := exported["headers"].(map[string]any); ok {
		for k, v := range rawH {
			k = strings.TrimSpace(k)
			if k == "" || v == nil {
				continue
			}
			sv := fmt.Sprint(v)
			req.Headers.Set(k, sv)
			applied[k] = sv
		}
	}
	if rawQ, ok := exported["query"].(map[string]any); ok {
		q := req.URL.Query()
		for k, v := range rawQ {
			k = strings.TrimSpace(k)
			if k == "" || v == nil {
				continue
			}
			q.Set(k, fmt.Sprint(v))
		}
		req.URL.RawQuery = q.Encode()
	}
	if rawB, ok := exported["body"]; ok && rawB != nil {
		req.Body = []byte(fmt.Sprint(rawB))
	}
	return applied, nil
}

func formatSortedKV(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, "&")
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func aesCBCEncryptPKCS7(key, iv, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("IV must be %d bytes, got %d", aes.BlockSize, len(iv))
	}
	pad := aes.BlockSize - (len(plaintext) % aes.BlockSize)
	padded := append(append([]byte(nil), plaintext...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

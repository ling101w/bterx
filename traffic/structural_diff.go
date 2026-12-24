package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/vault"
)

// StructuralJSONDiffReport provides denoised structural comparison between two
// JSON response bodies, automatically flagging volatile high-entropy/timestamp
// fields and supporting RFC 6901 JSON Pointer ignore rules.
type StructuralJSONDiffReport struct {
	StructurallyIdentical bool     `json:"structurally_identical"`
	AddedKeys             []string `json:"added_keys,omitempty"`
	RemovedKeys           []string `json:"removed_keys,omitempty"`
	TypeChanged           []string `json:"type_changed,omitempty"`
	ValueChanged          []string `json:"value_changed,omitempty"`
	VolatileFields        []string `json:"volatile_fields,omitempty"`
	IgnoredPointers       []string `json:"ignored_pointers,omitempty"`
}

// CompareJSONStructurally compares two JSON documents while filtering out
// volatile request-ID/timestamp/high-entropy token noise and optional RFC 6901
// ignore pointers (e.g. "/meta/request_id").
func CompareJSONStructurally(leftBytes, rightBytes []byte, ignorePointers []string) (*StructuralJSONDiffReport, bool) {
	left, lok := identityJSON(leftBytes)
	right, rok := identityJSON(rightBytes)
	if !lok || !rok {
		return nil, false
	}
	ignoreSet := make(map[string]bool, len(ignorePointers))
	for _, p := range ignorePointers {
		p = strings.TrimSpace(p)
		if p != "" {
			if !strings.HasPrefix(p, "/") {
				p = "/" + strings.ReplaceAll(p, ".", "/")
			}
			ignoreSet[p] = true
		}
	}

	rep := &StructuralJSONDiffReport{}
	var walk func(ptr string, l, r any, depth int)
	walk = func(ptr string, l, r any, depth int) {
		if ignoreSet[ptr] {
			rep.IgnoredPointers = append(rep.IgnoredPointers, ptr)
			return
		}
		if reflect.DeepEqual(l, r) {
			return
		}
		if depth >= identityMaxDiffDepth {
			rep.ValueChanged = append(rep.ValueChanged, ptr)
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
				childPtr := ptr + "/" + escapeJSONPointer(k)
				if ignoreSet[childPtr] {
					rep.IgnoredPointers = append(rep.IgnoredPointers, childPtr)
					continue
				}
				lv, lp := lm[k]
				rv, rp := rm[k]
				if !lp && rp {
					rep.AddedKeys = append(rep.AddedKeys, childPtr)
					continue
				}
				if lp && !rp {
					rep.RemovedKeys = append(rep.RemovedKeys, childPtr)
					continue
				}
				if !reflect.DeepEqual(lv, rv) {
					if isVolatileField(k, lv, rv) {
						rep.VolatileFields = append(rep.VolatileFields, childPtr)
						continue
					}
					walk(childPtr, lv, rv, depth+1)
				}
			}
			return
		}
		la, laok := l.([]any)
		ra, raok := r.([]any)
		if laok && raok {
			if len(la) != len(ra) {
				rep.ValueChanged = append(rep.ValueChanged, ptr+"#length")
			}
			lim := min(len(la), len(ra))
			if lim > identityMaxArraySample {
				lim = identityMaxArraySample
			}
			for i := range lim {
				walk(fmt.Sprintf("%s/%d", ptr, i), la[i], ra[i], depth+1)
			}
			return
		}
		if jsonTypeName(l) != jsonTypeName(r) {
			rep.TypeChanged = append(rep.TypeChanged, ptr)
			return
		}
		rep.ValueChanged = append(rep.ValueChanged, ptr)
	}
	walk("", left, right, 0)
	slices.Sort(rep.AddedKeys)
	slices.Sort(rep.RemovedKeys)
	slices.Sort(rep.TypeChanged)
	slices.Sort(rep.ValueChanged)
	slices.Sort(rep.VolatileFields)
	slices.Sort(rep.IgnoredPointers)
	rep.StructurallyIdentical = len(rep.AddedKeys) == 0 &&
		len(rep.RemovedKeys) == 0 &&
		len(rep.TypeChanged) == 0 &&
		len(rep.ValueChanged) == 0
	return rep, true
}

func escapeJSONPointer(seg string) string {
	return strings.ReplaceAll(strings.ReplaceAll(seg, "~", "~0"), "/", "~1")
}

func jsonTypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case json.Number, float64, int, int64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "other"
	}
}

func isVolatileField(key string, l, r any) bool {
	low := strings.ToLower(strings.TrimSpace(key))
	switch low {
	case "timestamp", "ts", "time", "now", "server_time", "nonce", "trace_id", "traceid",
		"request_id", "requestid", "req_id", "reqid", "correlation_id", "date", "expires_at",
		"csrf_token", "csrftoken", "x_request_id", "etag":
		return true
	}
	ls, lok := l.(string)
	rs, rok := r.(string)
	if lok && rok && len(ls) >= 24 && len(rs) >= 24 && len(ls) == len(rs) && isHighEntropyToken(ls) && isHighEntropyToken(rs) {
		// Only treat as volatile when key name hints at token/trace/id, not user data.
		if strings.Contains(low, "trace") || strings.Contains(low, "req") || strings.Contains(low, "nonce") || strings.Contains(low, "csrf") {
			return true
		}
	}
	return false
}

func isHighEntropyToken(s string) bool {
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	seen := make(map[rune]bool, len(s))
	for _, r := range s {
		seen[r] = true
	}
	return len(seen) >= 10
}

// ActiveIdentityProbeRequest specifies a live multi-identity replay comparison.
type ActiveIdentityProbeRequest struct {
	Method         string
	URL            string
	Headers        map[string]string
	Body           []byte
	Identities     []string // e.g. ["anonymous", "user_a", "user_b"]
	Mutator        *vault.RequestMutator
	IgnorePointers []string
}

// ActiveIdentityEntry captures one identity's response summary and structural
// diff against the first baseline identity (zero raw secrets exposed).
type ActiveIdentityEntry struct {
	IdentityID          string                    `json:"identity_id"`
	StatusCode          int                       `json:"status_code"`
	BodyLength          int                       `json:"body_length"`
	BodySHA256          string                    `json:"body_sha256"`
	LooksLikeShell      bool                      `json:"looks_like_shell"`
	StatusChanged       bool                      `json:"status_changed,omitempty"`
	BodyChanged         bool                      `json:"body_changed,omitempty"`
	BodyLengthDelta     int                       `json:"body_length_delta,omitempty"`
	StructuralJSONDiff  *StructuralJSONDiffReport `json:"structural_json_diff,omitempty"`
	Error               string                    `json:"error,omitempty"`
}

// ActiveIdentityDiffReport summarizes an active multi-role authorization probe.
type ActiveIdentityDiffReport struct {
	Method          string                `json:"method"`
	URL             string                `json:"url"`
	BaselineContext string                `json:"baseline_context"`
	Results         []ActiveIdentityEntry `json:"results"`
	Note            string                `json:"note"`
}

// RunActiveIdentityDiff executes one HTTP request across multiple sealed
// identity contexts (plus optional "anonymous") and computes denoised
// structural JSON diffs and SPA/login shell detection for each context.
func RunActiveIdentityDiff(
	ctx context.Context,
	client *http.Client,
	reqSpec ActiveIdentityProbeRequest,
	resolveJar func(contextID string) (*vault.SessionJar, error),
) (*ActiveIdentityDiffReport, error) {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	u, err := url.Parse(strings.TrimSpace(reqSpec.URL))
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid target URL %q", reqSpec.URL)
	}
	method := strings.ToUpper(strings.TrimSpace(reqSpec.Method))
	if method == "" {
		method = http.MethodGet
	}
	identities := reqSpec.Identities
	if len(identities) == 0 {
		identities = []string{"anonymous"}
	}

	report := &ActiveIdentityDiffReport{
		Method:          method,
		URL:             u.String(),
		BaselineContext: identities[0],
		Note:            "多身份响应差异仅反映接口返回对比，不单独等同于越权定论；请结合资源归属与负对照确认。",
	}

	var (
		baseStatus int
		baseBody   []byte
		baseHash   string
		baseReady  bool
	)

	for i, ctxID := range identities {
		uCopy := *u
		hdr := make(http.Header, len(reqSpec.Headers))
		for k, v := range reqSpec.Headers {
			if !vault.IsSensitiveHeader(k) {
				hdr.Set(k, v)
			}
		}
		bodyCopy := append([]byte(nil), reqSpec.Body...)

		if !strings.EqualFold(ctxID, "anonymous") && !strings.EqualFold(ctxID, "unauth") {
			if resolveJar == nil {
				report.Results = append(report.Results, ActiveIdentityEntry{IdentityID: ctxID, Error: "identity resolver unavailable"})
				continue
			}
			jar, jerr := resolveJar(ctxID)
			if jerr != nil {
				report.Results = append(report.Results, ActiveIdentityEntry{IdentityID: ctxID, Error: jerr.Error()})
				continue
			}
			jar.ApplyToHeaders(&uCopy, hdr, ctxID, time.Now())
		}

		if reqSpec.Mutator != nil {
			mReq := &vault.MutableHTTPRequest{Method: method, URL: &uCopy, Headers: hdr, Body: bodyCopy}
			if _, merr := reqSpec.Mutator.Apply(ctx, mReq, time.Now()); merr != nil {
				report.Results = append(report.Results, ActiveIdentityEntry{IdentityID: ctxID, Error: "mutator: " + merr.Error()})
				continue
			}
			bodyCopy = mReq.Body
		}

		httpReq, rerr := http.NewRequestWithContext(ctx, method, uCopy.String(), bytes.NewReader(bodyCopy))
		if rerr != nil {
			report.Results = append(report.Results, ActiveIdentityEntry{IdentityID: ctxID, Error: rerr.Error()})
			continue
		}
		httpReq.Header = hdr
		resp, derr := client.Do(httpReq)
		if derr != nil {
			report.Results = append(report.Results, ActiveIdentityEntry{IdentityID: ctxID, Error: derr.Error()})
			continue
		}
		rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, identityBodyLimit))
		_ = resp.Body.Close()
		if readErr != nil {
			report.Results = append(report.Results, ActiveIdentityEntry{IdentityID: ctxID, StatusCode: resp.StatusCode, Error: readErr.Error()})
			continue
		}

		var respPairs []HeaderPair
		for k, vals := range resp.Header {
			for _, v := range vals {
				respPairs = append(respPairs, HeaderPair{Name: k, Value: v})
			}
		}
		decoded, decErr := identityResponseBody(bytes.NewReader(rawBody), resp.Header.Get("Content-Encoding"))
		if decErr != nil {
			decoded = rawBody
		}
		sum := sha256.Sum256(decoded)
		hashHex := hex.EncodeToString(sum[:])

		entry := ActiveIdentityEntry{
			IdentityID:     ctxID,
			StatusCode:     resp.StatusCode,
			BodyLength:     len(decoded),
			BodySHA256:     hashHex,
			LooksLikeShell: LooksLikeLoginOrSPAShell(resp.StatusCode, resp.Header.Get("Content-Type"), respPairs, decoded),
		}
		if i == 0 {
			baseStatus = resp.StatusCode
			baseBody = decoded
			baseHash = hashHex
			baseReady = true
		} else if baseReady {
			entry.StatusChanged = resp.StatusCode != baseStatus
			entry.BodyChanged = hashHex != baseHash
			entry.BodyLengthDelta = len(decoded) - len(baseBody)
			if sdiff, ok := CompareJSONStructurally(baseBody, decoded, reqSpec.IgnorePointers); ok {
				entry.StructuralJSONDiff = sdiff
				if sdiff.StructurallyIdentical {
					entry.BodyChanged = false
				}
			}
		}
		report.Results = append(report.Results, entry)
	}
	return report, nil
}

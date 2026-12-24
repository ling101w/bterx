package report

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/vault"
)

// RedactionRule specifies an explicit sensitive string to replace across
// rendered reports and evidence exports.
type RedactionRule struct {
	Value       string `json:"value"`
	Replacement string `json:"replacement,omitempty"` // default "[已脱敏]"
}

// RedactionOutcome tracks how many replacements occurred and whether exported
// PoCs remain runnable.
type RedactionOutcome struct {
	Markdown          string         `json:"markdown"`
	AppliedCount      int            `json:"applied_count"`
	AutoAuthRedacted  int            `json:"auto_auth_redacted"`
	RuleHits          map[string]int `json:"rule_hits,omitempty"`
	Runnable          bool           `json:"runnable"`
}

// RedactReportFailClosed scrubs sensitive auth header values extracted from
// doc.Exchanges (when redactAuth is true or rules are non-empty) AND applies
// explicit rules across text.
//
// Fail-Closed contract: if any explicit rule matches 0 times, returns an error
// (`redaction_not_found`) so a mistyped redaction pattern never silently exports
// unredacted secrets!
func RedactReportFailClosed(text string, doc CanonicalFindingDoc, rules []RedactionRule, redactAuth bool) (*RedactionOutcome, error) {
	out := text
	hits := make(map[string]int, len(rules))
	totalApplied := 0
	autoAuthCount := 0

	// 1. Apply explicit redaction rules with fail-closed 0-match verification.
	for i, r := range rules {
		val := r.Value
		if val == "" {
			continue
		}
		rep := r.Replacement
		if rep == "" {
			rep = "[已脱敏]"
		}
		cnt := strings.Count(out, val)
		if cnt == 0 {
			return nil, fmt.Errorf("redaction_not_found: 显式脱敏规则 #%d 在导出正文中未命中，为防止误写漏脱敏已 fail-closed 中止导出", i+1)
		}
		out = strings.ReplaceAll(out, val, rep)
		hits[fmt.Sprintf("rule_%d", i+1)] = cnt
		totalApplied += cnt
	}

	// 2. Auto-propagate sensitive HTTP auth header values captured in exchanges.
	if redactAuth || len(rules) > 0 {
		seen := map[string]bool{}
		for _, ex := range doc.Exchanges {
			for k, v := range ex.ReqHeaders {
				if !vault.IsSensitiveHeader(k) {
					continue
				}
				v = strings.TrimSpace(v)
				if len(v) < 4 || seen[v] {
					continue
				}
				seen[v] = true
				if c := strings.Count(out, v); c > 0 {
					out = strings.ReplaceAll(out, v, "[已脱敏]")
					autoAuthCount += c
					totalApplied += c
				}
			}
			for k, v := range ex.RespHeaders {
				if !vault.IsSensitiveHeader(k) {
					continue
				}
				v = strings.TrimSpace(v)
				if len(v) < 4 || seen[v] {
					continue
				}
				seen[v] = true
				if c := strings.Count(out, v); c > 0 {
					out = strings.ReplaceAll(out, v, "[已脱敏]")
					autoAuthCount += c
					totalApplied += c
				}
			}
		}
	}

	runnable := totalApplied == 0
	if totalApplied > 0 {
		out += fmt.Sprintf("\n\n---\n> 🔒 **脱敏声明**：本导出已执行 Fail-Closed 凭据脱敏（共替换 %d 处敏感值），文中请求/PoC 需填入有效授权凭据后方可复现。\n", totalApplied)
	}
	return &RedactionOutcome{
		Markdown:         out,
		AppliedCount:     totalApplied,
		AutoAuthRedacted: autoAuthCount,
		RuleHits:         hits,
		Runnable:         runnable,
	}, nil
}

// RedactExchangesCopy returns a deep copy of exchanges with all sensitive auth
// headers scrubbed to "[已脱敏]".
func RedactExchangesCopy(exchanges []ReportExchange) []ReportExchange {
	if len(exchanges) == 0 {
		return nil
	}
	out := make([]ReportExchange, len(exchanges))
	for i, ex := range exchanges {
		cp := ex
		if len(ex.ReqHeaders) > 0 {
			cp.ReqHeaders = make(map[string]string, len(ex.ReqHeaders))
			for k, v := range ex.ReqHeaders {
				if vault.IsSensitiveHeader(k) {
					cp.ReqHeaders[k] = "[已脱敏]"
				} else {
					cp.ReqHeaders[k] = v
				}
			}
		}
		if len(ex.RespHeaders) > 0 {
			cp.RespHeaders = make(map[string]string, len(ex.RespHeaders))
			for k, v := range ex.RespHeaders {
				if vault.IsSensitiveHeader(k) {
					cp.RespHeaders[k] = "[已脱敏]"
				} else {
					cp.RespHeaders[k] = v
				}
			}
		}
		out[i] = cp
	}
	return out
}

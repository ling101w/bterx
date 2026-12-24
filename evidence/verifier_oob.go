package evidence

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// verifyOOBCallback implements the 8th deterministic 0-LLM verification mode:
// substitutes {{OAST_URL}} / {{OAST_DNS}} into PositiveReq (or validates an
// already-issued OASTToken) and polls the embedded OAST manager for real HTTP
// or DNS out-of-band callbacks (blind SSRF, XXE, RCE, blind SQLi).
func (v *Verifier) verifyOOBCallback(ctx context.Context, spec VerifySpec) VerificationVerdict {
	if v == nil || v.OAST == nil {
		return VerificationVerdict{
			Status:  VerdictNeedsSemanticReview,
			Summary: "OAST 回调管理器未启用，无法执行外带盲打纯代码验真",
		}
	}
	waitSec := spec.OASTWaitSeconds
	if waitSec <= 0 {
		waitSec = 5
	}
	if waitSec > 30 {
		waitSec = 30
	}

	token := strings.TrimSpace(spec.OASTToken)
	var httpURL, dnsName string
	if token == "" {
		alloc := v.OAST.Allocate(0, 5*time.Minute, "", map[string]string{"mode": VerifyModeOOBCallback})
		token = alloc.Token
		httpURL = alloc.HTTPURL
		dnsName = alloc.DNSName
	}

	var checks []VerifyCheck
	if spec.PositiveReq != nil && strings.TrimSpace(spec.PositiveReq.URL) != "" {
		repl := strings.NewReplacer("{{OAST_URL}}", httpURL, "{{OAST_DNS}}", dnsName, "{{OAST_TOKEN}}", token)
		targetURL := repl.Replace(spec.PositiveReq.URL)
		method := strings.ToUpper(strings.TrimSpace(spec.PositiveReq.Method))
		if method == "" {
			method = http.MethodGet
		}
		bodyStr := repl.Replace(spec.PositiveReq.Body)
		req, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewBufferString(bodyStr))
		if err != nil {
			return VerificationVerdict{
				Status:  VerdictDeterministicReject,
				Summary: "构造 OOB 验证请求失败: " + err.Error(),
				Checks:  []VerifyCheck{{Name: "oob_request_built", Passed: false, Detail: err.Error()}},
			}
		}
		for k, val := range spec.PositiveReq.Headers {
			req.Header.Set(k, repl.Replace(val))
		}
		resp, derr := v.Client.Do(req)
		if derr != nil {
			checks = append(checks, VerifyCheck{Name: "oob_trigger_sent", Passed: false, Detail: derr.Error()})
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			checks = append(checks, VerifyCheck{Name: "oob_trigger_sent", Passed: true, Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)})
		}
	}

	evs := v.OAST.Poll(ctx, token, 0, time.Duration(waitSec)*time.Second)
	if len(evs) > 0 {
		checks = append(checks, VerifyCheck{
			Name:   "oob_callback_observed",
			Passed: true,
			Detail: fmt.Sprintf("捕获 %d 条外带回调（首条：%s from %s）", len(evs), evs[0].Summary, evs[0].RemoteAddr),
		})
		return VerificationVerdict{
			Status:  VerdictVerifiedByCode,
			Passed:  true,
			Summary: fmt.Sprintf("OOB 外带回调实锤（token=%s，捕获 %d 条 %s 交互）", token[:12], len(evs), evs[0].Protocol),
			Checks:  checks,
		}
	}

	checks = append(checks, VerifyCheck{
		Name:   "oob_callback_observed",
		Passed: false,
		Detail: fmt.Sprintf("等待 %ds 未捕获 token=%s 的外带回调", waitSec, token[:min(len(token), 12)]),
	})
	return VerificationVerdict{
		Status:  VerdictDeterministicReject,
		Passed:  false,
		Summary: fmt.Sprintf("未捕获 OOB 外带回调（等待 %ds）", waitSec),
		Checks:  checks,
	}
}

package report

import (
	"fmt"
	"strings"
)

// SubmissionProfile controls platform-specific required fields before freezing.
const (
	ProfileDomesticSRC    = "domestic_src_v1"
	ProfileOverseasBounty = "overseas_bounty_v1"
)

// CanonicalFindingDoc is the structured finding payload used for linting,
// multi-template rendering, version diffing, redaction, and DOCX/HAR export.
type CanonicalFindingDoc struct {
	FindingID               int64                `json:"finding_id"`
	Title                   string               `json:"title"`
	VulnClass               string               `json:"vulnclass"`
	CWEID                   string               `json:"cwe_id,omitempty"`
	Severity                string               `json:"severity"`
	EffectiveSeverity       string               `json:"effective_severity,omitempty"`
	Status                  string               `json:"status"`
	CVSSVector              string               `json:"cvss_vector,omitempty"`
	CVSSScore               *float64             `json:"cvss_score,omitempty"`
	CVSSReasons             map[string]string    `json:"cvss_reasons,omitempty"`
	AffectedAsset           string               `json:"affected_asset"`
	TargetURL               string               `json:"target_url"`
	Summary                 string               `json:"summary"`
	Preconditions           string               `json:"preconditions,omitempty"`
	Mechanism               string               `json:"mechanism,omitempty"`
	ReproductionSteps       []string             `json:"reproduction_steps"`
	ImpactSummary           string               `json:"impact_summary"`
	Remediation             string               `json:"remediation"`
	PoCScript               string               `json:"poc_script,omitempty"`
	Exchanges               []ReportExchange     `json:"exchanges,omitempty"`
	RuntimeEvidencePresent  bool                 `json:"runtime_evidence_present,omitempty"`
	DistinctIdentityCount   int                  `json:"distinct_identity_count,omitempty"`
	UncleanedTestObjects    int                  `json:"uncleaned_test_objects,omitempty"`
	ResidualObjectWaiver    string               `json:"residual_object_waiver,omitempty"`
	UnreviewedImages        int                  `json:"unreviewed_images,omitempty"`
	RetestConcluded         bool                 `json:"retest_concluded,omitempty"`
	EvidenceStaleAfterFreeze bool                `json:"evidence_stale_after_freeze,omitempty"`
	EvidenceVersion         int64                `json:"evidence_version,omitempty"`
}

// ReportExchange represents one captured HTTP exchange bound to a finding.
type ReportExchange struct {
	ID           string            `json:"id"`
	IdentityID   string            `json:"identity_id,omitempty"`
	Method       string            `json:"method"`
	URL          string            `json:"url"`
	StatusCode   int               `json:"status_code"`
	ContentType  string            `json:"content_type,omitempty"`
	ReqHeaders   map[string]string `json:"req_headers,omitempty"`
	ReqBody      string            `json:"req_body,omitempty"`
	RespHeaders  map[string]string `json:"resp_headers,omitempty"`
	RespBody     string            `json:"resp_body,omitempty"`
}

// LintViolation describes one pre-freeze / pre-export quality gate issue.
type LintViolation struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // error (blocks freeze) | warning
	Message  string `json:"message"`
}

// LintResult is the deterministic output of LintFindingForFreeze (strictly
// downstream per INV-009; never blocks Worker report_finding).
type LintResult struct {
	Passed     bool            `json:"passed"`
	Violations []LintViolation `json:"violations,omitempty"`
}

// LintFindingForFreeze runs domain-specific evidence contracts, test-object
// cleanup gates, submission profile checks, and screenshot review checks.
func LintFindingForFreeze(doc CanonicalFindingDoc, profile string) LintResult {
	var vs []LintViolation
	addErr := func(code, msg string) {
		vs = append(vs, LintViolation{Code: code, Severity: "error", Message: msg})
	}
	addWarn := func(code, msg string) {
		vs = append(vs, LintViolation{Code: code, Severity: "warning", Message: msg})
	}

	if strings.TrimSpace(doc.Title) == "" {
		addErr("missing_title", "漏洞标题不能为空")
	}
	if strings.TrimSpace(doc.TargetURL) == "" && strings.TrimSpace(doc.AffectedAsset) == "" {
		addErr("missing_target", "缺少受影响目标 URL 或资产标识")
	}
	if len(doc.ReproductionSteps) == 0 {
		addErr("missing_steps", "缺少结构化复现步骤 (reproduction_steps)")
	}
	if strings.TrimSpace(doc.ImpactSummary) == "" && strings.TrimSpace(doc.Summary) == "" {
		addErr("missing_impact", "缺少影响面说明 (impact_summary)")
	}

	// Domain Evidence Contract 1: IDOR / BAC requires >= 2 distinct identities.
	vc := strings.ToLower(strings.TrimSpace(doc.VulnClass))
	if strings.Contains(vc, "idor") || strings.Contains(vc, "bola") || strings.Contains(vc, "bac") ||
		strings.Contains(vc, "broken_access_control") || strings.Contains(vc, "越权") {
		identCount := doc.DistinctIdentityCount
		if identCount == 0 {
			seen := map[string]bool{}
			for _, ex := range doc.Exchanges {
				if id := strings.TrimSpace(ex.IdentityID); id != "" {
					seen[id] = true
				}
			}
			identCount = len(seen)
		}
		if identCount < 2 {
			addErr("identity_comparison_required", "越权/IDOR 类漏洞冻结前需提供至少 2 个不同身份上下文的实测对比流量（如账号 A vs 账号 B / 匿名态）")
		}
	}

	// Domain Evidence Contract 2: JSON-only reflected "XSS" requires runtime DOM/execution proof.
	if strings.Contains(vc, "xss") && len(doc.Exchanges) > 0 {
		allJSON := true
		for _, ex := range doc.Exchanges {
			ct := strings.ToLower(strings.TrimSpace(ex.ContentType))
			if ct == "" {
				for k, v := range ex.RespHeaders {
					if strings.EqualFold(k, "content-type") {
						ct = strings.ToLower(v)
						break
					}
				}
			}
			if !strings.Contains(ct, "application/json") && !strings.Contains(ct, "+json") {
				allJSON = false
				break
			}
		}
		if allJSON && !doc.RuntimeEvidencePresent {
			addErr("evidence_context_missing", "XSS 绑定流量全部为 JSON Content-Type，缺少浏览器 DOM/脚本执行运行时实证，拒绝以 JSON 反射直接冻结")
		}
	}

	// Test-Object Cleanup Gate (Muteki objects.rs hygiene).
	if doc.UncleanedTestObjects > 0 && strings.TrimSpace(doc.ResidualObjectWaiver) == "" {
		addErr("uncleaned_test_objects_remaining", fmt.Sprintf("尚有 %d 个测试创建的脏对象未恢复清理，请先恢复或填写显式豁免说明 (residual_object_waiver)", doc.UncleanedTestObjects))
	}

	// Screenshot Human Review Signoff Gate.
	if doc.UnreviewedImages > 0 {
		addErr("image_not_reviewed", fmt.Sprintf("存在 %d 张原图截图尚未完成人工脱敏审阅确认", doc.UnreviewedImages))
	}

	// Submission profile checks.
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case ProfileDomesticSRC:
		if strings.TrimSpace(doc.AffectedAsset) == "" {
			addErr("report_profile_incomplete", "domestic_src_v1 模板要求填写受影响资产 (affected_asset)")
		}
		if strings.TrimSpace(doc.Remediation) == "" {
			addErr("report_profile_incomplete", "domestic_src_v1 模板要求填写修复建议 (remediation)")
		}
	case ProfileOverseasBounty:
		if len(doc.ReproductionSteps) == 0 {
			addErr("report_profile_incomplete", "overseas_bounty_v1 requires non-empty reproduction_steps")
		}
		if strings.TrimSpace(doc.ImpactSummary) == "" {
			addErr("report_profile_incomplete", "overseas_bounty_v1 requires impact_summary")
		}
	}

	// Balanced Markdown code fences check across text sections.
	for name, txt := range map[string]string{
		"summary": doc.Summary, "mechanism": doc.Mechanism, "remediation": doc.Remediation, "poc_script": doc.PoCScript,
	} {
		if strings.Count(txt, "```")%2 != 0 {
			addWarn("unbalanced_code_fence", fmt.Sprintf("字段 %s 包含未闭合的 Markdown 代码围栏", name))
		}
	}

	passed := true
	for _, v := range vs {
		if v.Severity == "error" {
			passed = false
			break
		}
	}
	return LintResult{Passed: passed, Violations: vs}
}

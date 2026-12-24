package report

import (
	"fmt"
	"strings"
)

// TemplateMeta describes one built-in SRC / Bug Bounty report template.
type TemplateMeta struct {
	ID          string   `json:"template_id"`
	Aliases     []string `json:"aliases,omitempty"`
	Platform    string   `json:"platform"`
	Language    string   `json:"language"` // zh | en | zh-en
	Profile     string   `json:"profile"`  // domestic_src_v1 | overseas_bounty_v1
	DisplayName string   `json:"display_name"`
}

// BuiltinTemplates lists the 6 ready-to-submit SRC & Bug Bounty templates.
var BuiltinTemplates = []TemplateMeta{
	{ID: "generic-zh-v1", Aliases: []string{"general_src"}, Platform: "generic", Language: "zh", Profile: ProfileDomesticSRC, DisplayName: "通用中文安全报告"},
	{ID: "enterprise-src-v1", Aliases: []string{"bsrc", "butian"}, Platform: "enterprise_src", Language: "zh", Profile: ProfileDomesticSRC, DisplayName: "企业 SRC / 补天标准模板"},
	{ID: "edusrc-v1", Aliases: []string{"edusrc"}, Platform: "edusrc", Language: "zh", Profile: ProfileDomesticSRC, DisplayName: "EDUSRC 教育行业模板"},
	{ID: "hackerone-en-v1", Aliases: []string{"hackerone"}, Platform: "hackerone", Language: "en", Profile: ProfileOverseasBounty, DisplayName: "HackerOne English Template"},
	{ID: "bugcrowd-en-v1", Aliases: []string{"bugcrowd"}, Platform: "bugcrowd", Language: "en", Profile: ProfileOverseasBounty, DisplayName: "Bugcrowd English Template"},
	{ID: "bilingual-src-v1", Aliases: []string{"bilingual"}, Platform: "global_src", Language: "zh-en", Profile: ProfileOverseasBounty, DisplayName: "中英双语 Global SRC 模板"},
}

// NormalizeTemplateID maps aliases (e.g. "bsrc", "butian", "hackerone") to canonical template IDs.
func NormalizeTemplateID(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	for _, t := range BuiltinTemplates {
		if t.ID == low {
			return t.ID
		}
		for _, a := range t.Aliases {
			if a == low {
				return t.ID
			}
		}
	}
	return "generic-zh-v1"
}

// RenderFindingTemplate renders doc in Markdown for templateID using dynamic
// backtick fence lengths to avoid PoC fence breakage.
func RenderFindingTemplate(templateID string, doc CanonicalFindingDoc) string {
	tpl := NormalizeTemplateID(templateID)
	var b strings.Builder

	sev := doc.EffectiveSeverity
	if sev == "" {
		sev = doc.Severity
	}
	cvssLine := "—"
	if doc.CVSSScore != nil && doc.CVSSVector != "" {
		cvssLine = fmt.Sprintf("%.1f (`%s`)", *doc.CVSSScore, doc.CVSSVector)
	} else if doc.CVSSVector != "" {
		cvssLine = "`" + doc.CVSSVector + "`"
	}

	switch tpl {
	case "hackerone-en-v1", "bugcrowd-en-v1":
		fmt.Fprintf(&b, "# %s\n\n", fallbackStr(doc.Title, doc.VulnClass))
		fmt.Fprintf(&b, "- **Vulnerability Type**: %s", fallbackStr(doc.VulnClass, "Unspecified"))
		if doc.CWEID != "" {
			fmt.Fprintf(&b, " (%s)", doc.CWEID)
		}
		fmt.Fprintf(&b, "\n- **Severity**: %s\n- **CVSS 3.1**: %s\n- **Target / Asset**: %s\n\n", strings.ToUpper(sev), cvssLine, fallbackStr(doc.TargetURL, doc.AffectedAsset))
		if doc.EvidenceStaleAfterFreeze {
			b.WriteString("> **WARNING**: Linked evidence changed after this report version was frozen. Re-verify before submission.\n\n")
		}
		fmt.Fprintf(&b, "## Summary\n\n%s\n\n", fallbackStr(doc.Summary, doc.ImpactSummary))
		if doc.Preconditions != "" {
			fmt.Fprintf(&b, "## Preconditions\n\n%s\n\n", doc.Preconditions)
		}
		b.WriteString("## Steps To Reproduce\n\n")
		for i, step := range doc.ReproductionSteps {
			fmt.Fprintf(&b, "%d. %s\n", i+1, step)
		}
		b.WriteString("\n")
		if doc.PoCScript != "" {
			fence := safeFence(doc.PoCScript)
			fmt.Fprintf(&b, "## Proof of Concept\n\n%s\n%s\n%s\n\n", fence, doc.PoCScript, fence)
		}
		fmt.Fprintf(&b, "## Impact\n\n%s\n\n", fallbackStr(doc.ImpactSummary, doc.Summary))
		fmt.Fprintf(&b, "## Remediation\n\n%s\n", fallbackStr(doc.Remediation, "Enforce server-side authorization and input validation."))

	case "bilingual-src-v1":
		fmt.Fprintf(&b, "# %s\n\n", fallbackStr(doc.Title, doc.VulnClass))
		fmt.Fprintf(&b, "| Field / 字段 | Value / 内容 |\n|---|---|\n")
		fmt.Fprintf(&b, "| Type / 漏洞类型 | %s %s |\n", doc.VulnClass, doc.CWEID)
		fmt.Fprintf(&b, "| Severity / 级别 | %s |\n", sev)
		fmt.Fprintf(&b, "| CVSS 3.1 | %s |\n", cvssLine)
		fmt.Fprintf(&b, "| Asset / 资产 | %s |\n\n", fallbackStr(doc.AffectedAsset, doc.TargetURL))
		fmt.Fprintf(&b, "## 1. 概述 / Summary\n\n%s\n\n", fallbackStr(doc.Summary, doc.ImpactSummary))
		b.WriteString("## 2. 复现步骤 / Steps to Reproduce\n\n")
		for i, step := range doc.ReproductionSteps {
			fmt.Fprintf(&b, "%d. %s\n", i+1, step)
		}
		b.WriteString("\n")
		if doc.PoCScript != "" {
			fence := safeFence(doc.PoCScript)
			fmt.Fprintf(&b, "## 3. 验证脚本 / PoC\n\n%s\n%s\n%s\n\n", fence, doc.PoCScript, fence)
		}
		fmt.Fprintf(&b, "## 4. 危害影响 / Impact\n\n%s\n\n", fallbackStr(doc.ImpactSummary, doc.Summary))
		fmt.Fprintf(&b, "## 5. 修复建议 / Remediation\n\n%s\n", fallbackStr(doc.Remediation, "建议在服务端补齐鉴权与输入校验。"))

	default: // generic-zh-v1, enterprise-src-v1, edusrc-v1
		fmt.Fprintf(&b, "# %s\n\n", fallbackStr(doc.Title, doc.VulnClass))
		if !doc.RetestConcluded {
			b.WriteString("> ⚠️ **状态提示**：本漏洞尚无已完结复测记录（未复测）。\n\n")
		}
		if doc.EvidenceStaleAfterFreeze {
			b.WriteString("> ❗ **证据变更提醒**：关联证据版本在冻结后发生变更，请复核后再对外提交。\n\n")
		}
		fmt.Fprintf(&b, "## 一、基本信息\n\n")
		fmt.Fprintf(&b, "- **漏洞类型**：%s", fallbackStr(doc.VulnClass, "未分类"))
		if doc.CWEID != "" {
			fmt.Fprintf(&b, "（%s）", doc.CWEID)
		}
		fmt.Fprintf(&b, "\n- **风险等级**：%s\n- **CVSS 3.1**：%s\n- **受影响资产**：%s\n- **目标地址**：%s\n\n",
			sev, cvssLine, fallbackStr(doc.AffectedAsset, doc.TargetURL), fallbackStr(doc.TargetURL, doc.AffectedAsset))
		fmt.Fprintf(&b, "## 二、漏洞描述与成因\n\n%s\n\n", fallbackStr(doc.Mechanism, doc.Summary))
		if doc.Preconditions != "" {
			fmt.Fprintf(&b, "## 三、前置条件\n\n%s\n\n", doc.Preconditions)
		}
		b.WriteString("## 四、复现步骤\n\n")
		for i, step := range doc.ReproductionSteps {
			fmt.Fprintf(&b, "%d. %s\n", i+1, step)
		}
		b.WriteString("\n")
		if doc.PoCScript != "" {
			fence := safeFence(doc.PoCScript)
			fmt.Fprintf(&b, "## 五、验证 PoC / 请求样例\n\n%s\n%s\n%s\n\n", fence, doc.PoCScript, fence)
		}
		fmt.Fprintf(&b, "## 六、危害评估\n\n%s\n\n", fallbackStr(doc.ImpactSummary, doc.Summary))
		fmt.Fprintf(&b, "## 七、修复建议\n\n%s\n", fallbackStr(doc.Remediation, "请在服务端实施严格的权限校验与最小权限原则。"))
	}
	return b.String()
}

// ReportVersionDiff summarizes structured changes between two frozen report
// versions alongside unresolved external SRC platform feedback items.
type ReportVersionDiff struct {
	ChangedFields      []string          `json:"changed_fields,omitempty"`
	FieldChanges       map[string][2]any `json:"field_changes,omitempty"`
	UnresolvedFeedback []string          `json:"unresolved_feedback,omitempty"`
}

// DiffReportVersions compares two CanonicalFindingDoc snapshots and lists any
// platform feedback entries still marked unresolved.
func DiffReportVersions(oldDoc, newDoc CanonicalFindingDoc, unresolvedFeedback []string) ReportVersionDiff {
	out := ReportVersionDiff{
		FieldChanges:       map[string][2]any{},
		UnresolvedFeedback: append([]string(nil), unresolvedFeedback...),
	}
	check := func(name string, a, b any) {
		if fmt.Sprint(a) != fmt.Sprint(b) {
			out.ChangedFields = append(out.ChangedFields, name)
			out.FieldChanges[name] = [2]any{a, b}
		}
	}
	check("title", oldDoc.Title, newDoc.Title)
	check("severity", oldDoc.Severity, newDoc.Severity)
	check("cvss_vector", oldDoc.CVSSVector, newDoc.CVSSVector)
	check("affected_asset", oldDoc.AffectedAsset, newDoc.AffectedAsset)
	check("target_url", oldDoc.TargetURL, newDoc.TargetURL)
	check("summary", oldDoc.Summary, newDoc.Summary)
	check("impact_summary", oldDoc.ImpactSummary, newDoc.ImpactSummary)
	check("remediation", oldDoc.Remediation, newDoc.Remediation)
	check("reproduction_steps", strings.Join(oldDoc.ReproductionSteps, "\n"), strings.Join(newDoc.ReproductionSteps, "\n"))
	check("evidence_version", oldDoc.EvidenceVersion, newDoc.EvidenceVersion)
	return out
}

func safeFence(content string) string {
	fence := "```"
	for strings.Contains(content, fence) {
		fence += "`"
	}
	return fence
}

func fallbackStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

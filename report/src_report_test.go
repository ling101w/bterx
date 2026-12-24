package report

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestReportLintContractsTemplatesRedactionDOCXAndHandoff(t *testing.T) {
	score := 8.1
	doc := CanonicalFindingDoc{
		FindingID:         101,
		Title:             "订单接口横向越权读取他人信息",
		VulnClass:         "IDOR",
		CWEID:             "CWE-639",
		Severity:          "high",
		EffectiveSeverity: "high",
		Status:            "confirmed",
		CVSSVector:        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
		CVSSScore:         &score,
		AffectedAsset:     "api.example.com",
		TargetURL:         "https://api.example.com/v1/orders/42",
		Summary:           "用户 B 凭据可直接读取用户 A 订单，携带 Authorization: Bearer live_jwt_secret_1234",
		ReproductionSteps: []string{"使用账号 A 获取订单 42", "替换为账号 B 凭据重放 GET /v1/orders/42"},
		ImpactSummary:     "可遍历全部用户订单隐私数据",
		Remediation:       "校验订单 owner_id == current_user.id",
		Exchanges: []ReportExchange{
			{ID: "ex-1", IdentityID: "user_a", Method: "GET", URL: "https://api.example.com/v1/orders/42", StatusCode: 200, ReqHeaders: map[string]string{"Authorization": "Bearer live_jwt_secret_1234"}},
			{ID: "ex-2", IdentityID: "user_b", Method: "GET", URL: "https://api.example.com/v1/orders/42", StatusCode: 200, ReqHeaders: map[string]string{"Authorization": "Bearer user_b_jwt_5678"}},
		},
	}

	// 1. Lint passes when >=2 identities and 0 uncleaned objects.
	if lr := LintFindingForFreeze(doc, ProfileDomesticSRC); !lr.Passed {
		t.Fatalf("expected lint pass, got %+v", lr)
	}
	// Single identity IDOR fails contract.
	badIDOR := doc
	badIDOR.Exchanges = doc.Exchanges[:1]
	if lr := LintFindingForFreeze(badIDOR, ProfileDomesticSRC); lr.Passed {
		t.Fatalf("expected single-identity IDOR to fail lint")
	}
	// Uncleaned test object blocks freeze without waiver.
	dirtyDoc := doc
	dirtyDoc.UncleanedTestObjects = 2
	if lr := LintFindingForFreeze(dirtyDoc, ProfileDomesticSRC); lr.Passed {
		t.Fatalf("expected uncleaned test objects to fail lint")
	}
	// JSON-only XSS without runtime proof fails contract.
	badXSS := doc
	badXSS.VulnClass = "XSS"
	badXSS.Exchanges = []ReportExchange{{ID: "ex-xss", ContentType: "application/json"}}
	if lr := LintFindingForFreeze(badXSS, ProfileDomesticSRC); lr.Passed {
		t.Fatalf("expected JSON-only XSS without runtime evidence to fail lint")
	}

	// 2. Templates + Fail-Closed Redaction.
	md := RenderFindingTemplate("bsrc", doc)
	red, err := RedactReportFailClosed(md, doc, nil, true)
	if err != nil {
		t.Fatalf("RedactReportFailClosed: %v", err)
	}
	if strings.Contains(red.Markdown, "live_jwt_secret_1234") || red.Runnable {
		t.Fatalf("expected secret redacted and runnable=false, got %+v", red)
	}
	// Explicit rule matching 0 times must fail closed!
	if _, err := RedactReportFailClosed(md, doc, []RedactionRule{{Value: "NON_EXISTENT_SECRET"}}, true); err == nil {
		t.Fatalf("expected fail-closed error when explicit redaction matches 0 times")
	}

	// 3. OOXML DOCX + Per-Finding ZIP + Image Redaction Fail-Closed.
	if _, err := BuildFindingDOCX(doc, DOCXExportOptions{HasRawImages: true, Rules: []RedactionRule{{Value: "x"}}}); err == nil {
		t.Fatalf("expected image_redaction_required error when HasRawImages && explicit rules")
	}
	docxBytes, err := BuildFindingDOCX(doc, DOCXExportOptions{TemplateID: "enterprise-src-v1", RedactAuth: true})
	if err != nil {
		t.Fatalf("BuildFindingDOCX: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(docxBytes), int64(len(docxBytes)))
	if err != nil {
		t.Fatalf("open docx zip: %v", err)
	}
	var docXML string
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			rc, _ := f.Open()
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			docXML = string(b)
		}
	}
	if !strings.Contains(docXML, "订单接口横向越权读取他人信息") || !strings.Contains(docXML, "8.1") || strings.Contains(docXML, "live_jwt_secret_1234") {
		t.Fatalf("unexpected docx document.xml content: %s", docXML)
	}

	zipBytes, err := BuildPerFindingDOCXZip([]CanonicalFindingDoc{doc}, DOCXExportOptions{TemplateID: "hackerone-en-v1", RedactAuth: true})
	if err != nil || len(zipBytes) == 0 {
		t.Fatalf("BuildPerFindingDOCXZip failed: %v", err)
	}

	// 4. HAR 1.2 + Raw HTTP redaction.
	harBytes, err := BuildHAR12(doc.Exchanges, true)
	if err != nil || strings.Contains(string(harBytes), "live_jwt_secret_1234") {
		t.Fatalf("HAR export leaked secret or failed: err=%v", err)
	}
	rawHTTP := BuildRawHTTP(doc.Exchanges, true)
	if strings.Contains(rawHTTP, "live_jwt_secret_1234") {
		t.Fatalf("Raw HTTP export leaked secret")
	}

	// 5. Hardened Team Handoff .tar.zst round-trip & secret stripping.
	archive, sha, err := ExportHandoffArchive(7, map[string]any{"name": "demo", "password": "secret_password"}, map[string][]any{
		"findings": {map[string]any{"id": 101, "authorization": "Bearer leaked_token", "title": doc.Title}},
	})
	if err != nil || len(sha) != 64 {
		t.Fatalf("ExportHandoffArchive: err=%v sha=%s", err, sha)
	}
	bundle, err := ImportHandoffArchive(archive)
	if err != nil {
		t.Fatalf("ImportHandoffArchive: %v", err)
	}
	if bundle.TaskMeta["password"] != "[stripped_on_handoff]" {
		t.Fatalf("password was not stripped on handoff: %+v", bundle.TaskMeta)
	}
	if f0 := bundle.Records["findings"][0].(map[string]any); f0["authorization"] != "[stripped_on_handoff]" {
		t.Fatalf("finding authorization was not stripped: %+v", f0)
	}
}

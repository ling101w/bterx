package report

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// DOCXExportOptions controls OOXML .docx generation.
type DOCXExportOptions struct {
	TemplateID    string
	RedactAuth    bool
	Rules         []RedactionRule
	HasRawImages  bool // if true && len(Rules)>0, fail-closed instead of corrupting binary PNG/JPEG bytes!
}

// BuildFindingDOCX generates a clean, valid OOXML (.docx) document directly in
// pure Go with XML control-char sanitization, exact title/severity/CVSS headers,
// un-retested / stale-evidence warning banners, and fail-closed image redaction
// protection (fixing both Muteki DOCX bugs!).
func BuildFindingDOCX(doc CanonicalFindingDoc, opts DOCXExportOptions) ([]byte, error) {
	if opts.HasRawImages && len(opts.Rules) > 0 {
		return nil, errors.New("image_redaction_required: 报告含原图附件且配置了显式脱敏规则，禁止对二进制图片做字节替换，请先完成图片像素打码后再导出 DOCX")
	}

	md := RenderFindingTemplate(opts.TemplateID, doc)
	if opts.RedactAuth || len(opts.Rules) > 0 {
		red, err := RedactReportFailClosed(md, doc, opts.Rules, opts.RedactAuth)
		if err != nil {
			return nil, err
		}
		md = red.Markdown
	}

	sev := fallbackStr(doc.EffectiveSeverity, doc.Severity)
	cvssStr := "—"
	if doc.CVSSScore != nil {
		cvssStr = fmt.Sprintf("%.1f (%s)", *doc.CVSSScore, doc.CVSSVector)
	}

	var paras strings.Builder
	writePara := func(text string, bold bool, colorHex string, sizeHalfPt int) {
		clean := sanitizeXMLText(text)
		var esc bytes.Buffer
		_ = xml.EscapeText(&esc, []byte(clean))
		paras.WriteString(`<w:p><w:r><w:rPr>`)
		if bold {
			paras.WriteString(`<w:b/>`)
		}
		if colorHex != "" {
			fmt.Fprintf(&paras, `<w:color w:val="%s"/>`, colorHex)
		}
		if sizeHalfPt > 0 {
			fmt.Fprintf(&paras, `<w:sz w:val="%d"/>`, sizeHalfPt)
		}
		paras.WriteString(`</w:rPr><w:t xml:space="preserve">`)
		paras.WriteString(esc.String())
		paras.WriteString(`</w:t></w:r></w:p>`)
	}

	writePara(fallbackStr(doc.Title, doc.VulnClass), true, "111827", 32)
	writePara(fmt.Sprintf("风险级别: %s  |  CVSS 3.1: %s  |  受影响资产: %s", strings.ToUpper(sev), cvssStr, fallbackStr(doc.AffectedAsset, doc.TargetURL)), true, "374151", 20)
	if !doc.RetestConcluded {
		writePara("【状态提醒】本漏洞尚未完成复测确认（未复测）", true, "B45309", 20)
	}
	if doc.EvidenceStaleAfterFreeze {
		writePara("【证据过期警告】关联证据版本在冻结后发生变更，提交前请重新核对", true, "B91C1C", 20)
	}
	for _, line := range strings.Split(md, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "## "):
			writePara(strings.TrimPrefix(trimmed, "## "), true, "1F2937", 26)
		case strings.HasPrefix(trimmed, "# "):
			// Already rendered title header above.
		default:
			writePara(line, false, "", 20)
		}
	}

	documentXML := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` +
		paras.String() +
		`<w:sectPr/></w:body></w:document>`

	contentTypesXML := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
		`</Types>`

	rootRelsXML := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
		`</Relationships>`

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := []struct{ name, body string }{
		{"[Content_Types].xml", contentTypesXML},
		{"_rels/.rels", rootRelsXML},
		{"word/document.xml", documentXML},
	}
	for _, f := range files {
		w, err := zw.Create(f.name)
		if err != nil {
			_ = zw.Close()
			return nil, err
		}
		if _, err := w.Write([]byte(f.body)); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildPerFindingDOCXZip packages one .docx per finding plus manifest.json
// ("一洞一 Word" batch export format preferred by domestic enterprise SRCs).
func BuildPerFindingDOCXZip(docs []CanonicalFindingDoc, opts DOCXExportOptions) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var manifestEntries []map[string]any

	for i, doc := range docs {
		rawDocx, err := BuildFindingDOCX(doc, opts)
		if err != nil {
			_ = zw.Close()
			return nil, fmt.Errorf("finding #%d docx: %w", doc.FindingID, err)
		}
		slug := sanitizeFilename(fallbackStr(doc.Title, doc.VulnClass))
		fname := fmt.Sprintf("finding-%03d-%d-%s.docx", i+1, doc.FindingID, slug)
		w, err := zw.Create(fname)
		if err != nil {
			_ = zw.Close()
			return nil, err
		}
		if _, err := w.Write(rawDocx); err != nil {
			_ = zw.Close()
			return nil, err
		}
		manifestEntries = append(manifestEntries, map[string]any{
			"file":       fname,
			"finding_id": doc.FindingID,
			"title":      doc.Title,
			"severity":   fallbackStr(doc.EffectiveSeverity, doc.Severity),
			"cvss_score": doc.CVSSScore,
		})
	}
	manifest, _ := json.MarshalIndent(map[string]any{
		"schema":   "bterx.src.per-finding-docx.v1",
		"template": NormalizeTemplateID(opts.TemplateID),
		"count":    len(manifestEntries),
		"files":    manifestEntries,
	}, "", "  ")
	mw, err := zw.Create("manifest.json")
	if err != nil {
		_ = zw.Close()
		return nil, err
	}
	if _, err := mw.Write(manifest); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildHAR12 exports bound HTTP exchanges as a standard HAR 1.2 JSON document
// with optional auth header redaction.
func BuildHAR12(exchanges []ReportExchange, redactAuth bool) ([]byte, error) {
	src := exchanges
	if redactAuth {
		src = RedactExchangesCopy(exchanges)
	}
	entries := make([]map[string]any, 0, len(src))
	for _, ex := range src {
		reqH := make([]map[string]string, 0, len(ex.ReqHeaders))
		for k, v := range ex.ReqHeaders {
			reqH = append(reqH, map[string]string{"name": k, "value": v})
		}
		respH := make([]map[string]string, 0, len(ex.RespHeaders))
		for k, v := range ex.RespHeaders {
			respH = append(respH, map[string]string{"name": k, "value": v})
		}
		entries = append(entries, map[string]any{
			"request": map[string]any{
				"method":      ex.Method,
				"url":         ex.URL,
				"httpVersion": "HTTP/1.1",
				"headers":     reqH,
				"postData":    map[string]any{"mimeType": "", "text": ex.ReqBody},
			},
			"response": map[string]any{
				"status":      ex.StatusCode,
				"httpVersion": "HTTP/1.1",
				"headers":     respH,
				"content":     map[string]any{"size": len(ex.RespBody), "mimeType": ex.ContentType, "text": ex.RespBody},
			},
			"_bterx": map[string]any{"exchange_id": ex.ID, "identity_id": ex.IdentityID},
		})
	}
	return json.MarshalIndent(map[string]any{
		"log": map[string]any{
			"version": "1.2",
			"creator": map[string]string{"name": "bterx", "version": "design-v2.8"},
			"entries": entries,
		},
	}, "", "  ")
}

// BuildRawHTTP concatenates bound HTTP exchanges in standard message/http format.
func BuildRawHTTP(exchanges []ReportExchange, redactAuth bool) string {
	src := exchanges
	if redactAuth {
		src = RedactExchangesCopy(exchanges)
	}
	var b strings.Builder
	for i, ex := range src {
		if i > 0 {
			b.WriteString("\r\n\r\n====================\r\n\r\n")
		}
		fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", ex.Method, ex.URL)
		for k, v := range ex.ReqHeaders {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
		b.WriteString("\r\n")
		b.WriteString(ex.ReqBody)
		fmt.Fprintf(&b, "\r\n\r\nHTTP/1.1 %d\r\n", ex.StatusCode)
		for k, v := range ex.RespHeaders {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
		b.WriteString("\r\n")
		b.WriteString(ex.RespBody)
	}
	return b.String()
}

func sanitizeXMLText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' || (r >= 0x20 && unicode.IsGraphic(r)) {
			return r
		}
		return -1
	}, s)
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if unicode.Is(unicode.Han, r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 48 {
			break
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "finding"
	}
	return res
}

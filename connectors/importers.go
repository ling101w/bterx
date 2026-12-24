package connectors

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"strings"
)

// ImportedAsset represents a normalized asset observation parsed from any connector.
type ImportedAsset struct {
	RowIndex   int               `json:"row_index"`
	AssetType  string            `json:"asset_type"` // domain | subdomain | ip | service | endpoint | cloud_resource | repository
	Value      string            `json:"value"`
	Host       string            `json:"host,omitempty"`
	IP         string            `json:"ip,omitempty"`
	Port       int               `json:"port,omitempty"`
	Method     string            `json:"method,omitempty"`
	Title      string            `json:"title,omitempty"`
	Source     string            `json:"source"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// ImportedExchange represents an HTTP request/response pair imported from HAR /
// Burp XML / Caido. Per INV-008, imported traffic NEVER counts as verified live
// coverage on its own.
type ImportedExchange struct {
	RowIndex       int               `json:"row_index"`
	Method         string            `json:"method"`
	URL            string            `json:"url"`
	StatusCode     int               `json:"status_code"`
	ReqHeaders     map[string]string `json:"req_headers,omitempty"`
	ReqBody        string            `json:"req_body,omitempty"`
	RespHeaders    map[string]string `json:"resp_headers,omitempty"`
	RespBody       string            `json:"resp_body,omitempty"`
	Source         string            `json:"source"`
	ImportedOnly   bool              `json:"imported_only"` // always true
}

// ImportResult is returned by ParseFile for both dry-run preview and real ingestion.
type ImportResult struct {
	ConnectorID            string             `json:"connector_id"`
	Assets                 []ImportedAsset    `json:"assets,omitempty"`
	Exchanges              []ImportedExchange `json:"exchanges,omitempty"`
	SkippedExternalFinding int                `json:"skipped_external_findings,omitempty"` // external findings are leads only, never confirmed Findings
	FailedRows             []int              `json:"failed_rows,omitempty"`
	Warnings               []string           `json:"warnings,omitempty"`
}

// ParseFile parses bytes using the unified importer for connectorID. If
// onlyRows is non-nil, only row indices present in onlyRows are processed
// (enabling failed-row-only retry).
func ParseFile(connectorID string, raw []byte, onlyRows map[int]bool) (*ImportResult, error) {
	id := strings.ToLower(strings.TrimSpace(connectorID))
	switch id {
	case "har", "caido":
		if id == "caido" && !strings.HasPrefix(strings.TrimSpace(string(raw)), "{") {
			return parseGenericJSONL(id, raw, onlyRows)
		}
		return parseHAR(id, raw, onlyRows)
	case "burp_xml", "burp":
		return parseBurpXML(raw, onlyRows)
	case "postman":
		return parsePostmanCollection(raw, onlyRows)
	case "bbot", "bbrf", "reconftw":
		return parseGenericJSONL(id, raw, onlyRows)
	case "cloud_inventory":
		return parseCloudInventory(raw, onlyRows)
	default:
		return nil, fmt.Errorf("unsupported file importer %q", connectorID)
	}
}

func parseHAR(source string, raw []byte, onlyRows map[int]bool) (*ImportResult, error) {
	var doc struct {
		Log struct {
			Entries []struct {
				Request struct {
					Method   string `json:"method"`
					URL      string `json:"url"`
					Headers  []struct{ Name, Value string } `json:"headers"`
					PostData struct {
						Text string `json:"text"`
					} `json:"postData"`
				} `json:"request"`
				Response struct {
					Status  int `json:"status"`
					Headers []struct{ Name, Value string } `json:"headers"`
					Content struct {
						Text     string `json:"text"`
						Encoding string `json:"encoding"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse HAR: %w", err)
	}
	res := &ImportResult{ConnectorID: source}
	for i, e := range doc.Log.Entries {
		if onlyRows != nil && !onlyRows[i] {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(e.Request.URL))
		if err != nil || u.Hostname() == "" {
			res.FailedRows = append(res.FailedRows, i)
			continue
		}
		reqH := make(map[string]string, len(e.Request.Headers))
		for _, h := range e.Request.Headers {
			reqH[h.Name] = h.Value
		}
		respH := make(map[string]string, len(e.Response.Headers))
		for _, h := range e.Response.Headers {
			respH[h.Name] = h.Value
		}
		respBody := e.Response.Content.Text
		if strings.EqualFold(e.Response.Content.Encoding, "base64") {
			if dec, derr := base64.StdEncoding.DecodeString(respBody); derr == nil {
				respBody = string(dec)
			}
		}
		res.Exchanges = append(res.Exchanges, ImportedExchange{
			RowIndex:     i,
			Method:       strings.ToUpper(e.Request.Method),
			URL:          e.Request.URL,
			StatusCode:   e.Response.Status,
			ReqHeaders:   reqH,
			ReqBody:      e.Request.PostData.Text,
			RespHeaders:  respH,
			RespBody:     respBody,
			Source:       source,
			ImportedOnly: true,
		})
		res.Assets = append(res.Assets, ImportedAsset{
			RowIndex:  i,
			AssetType: "endpoint",
			Value:     e.Request.URL,
			Host:      strings.ToLower(u.Hostname()),
			Method:    strings.ToUpper(e.Request.Method),
			Source:    source,
		})
	}
	return res, nil
}

func parseBurpXML(raw []byte, onlyRows map[int]bool) (*ImportResult, error) {
	type burpBlob struct {
		Base64 bool   `xml:"base64,attr"`
		Data   string `xml:",chardata"`
	}
	type burpItem struct {
		URL      string   `xml:"url"`
		Host     string   `xml:"host"`
		Port     int      `xml:"port"`
		Method   string   `xml:"method"`
		Status   int      `xml:"status"`
		Request  burpBlob `xml:"request"`
		Response burpBlob `xml:"response"`
	}
	var doc struct {
		Items []burpItem `xml:"item"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse Burp XML: %w", err)
	}
	res := &ImportResult{ConnectorID: "burp_xml"}
	decodeBlob := func(b burpBlob) string {
		s := strings.TrimSpace(b.Data)
		if b.Base64 {
			if dec, err := base64.StdEncoding.DecodeString(s); err == nil {
				return string(dec)
			}
		}
		return s
	}
	for i, it := range doc.Items {
		if onlyRows != nil && !onlyRows[i] {
			continue
		}
		if strings.TrimSpace(it.URL) == "" {
			res.FailedRows = append(res.FailedRows, i)
			continue
		}
		res.Exchanges = append(res.Exchanges, ImportedExchange{
			RowIndex:     i,
			Method:       strings.ToUpper(strings.TrimSpace(it.Method)),
			URL:          strings.TrimSpace(it.URL),
			StatusCode:   it.Status,
			ReqBody:      decodeBlob(it.Request),
			RespBody:     decodeBlob(it.Response),
			Source:       "burp_xml",
			ImportedOnly: true,
		})
		res.Assets = append(res.Assets, ImportedAsset{
			RowIndex:  i,
			AssetType: "endpoint",
			Value:     strings.TrimSpace(it.URL),
			Host:      strings.ToLower(strings.TrimSpace(it.Host)),
			Port:      it.Port,
			Method:    strings.ToUpper(strings.TrimSpace(it.Method)),
			Source:    "burp_xml",
		})
	}
	return res, nil
}

func parsePostmanCollection(raw []byte, onlyRows map[int]bool) (*ImportResult, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse Postman JSON: %w", err)
	}
	res := &ImportResult{ConnectorID: "postman"}
	idx := 0
	var walk func(items []any)
	walk = func(items []any) {
		for _, rawIt := range items {
			m, ok := rawIt.(map[string]any)
			if !ok {
				continue
			}
			if sub, ok := m["item"].([]any); ok {
				walk(sub)
				continue
			}
			rowIdx := idx
			idx++
			if onlyRows != nil && !onlyRows[rowIdx] {
				continue
			}
			reqObj, ok := m["request"].(map[string]any)
			if !ok {
				continue
			}
			method, _ := reqObj["method"].(string)
			rawURL := ""
			switch uv := reqObj["url"].(type) {
			case string:
				rawURL = uv
			case map[string]any:
				rawURL, _ = uv["raw"].(string)
			}
			rawURL = strings.TrimSpace(rawURL)
			if rawURL == "" {
				res.FailedRows = append(res.FailedRows, rowIdx)
				continue
			}
			host := ""
			if u, err := url.Parse(rawURL); err == nil {
				host = strings.ToLower(u.Hostname())
			}
			name, _ := m["name"].(string)
			res.Assets = append(res.Assets, ImportedAsset{
				RowIndex:  rowIdx,
				AssetType: "endpoint",
				Value:     rawURL,
				Host:      host,
				Method:    strings.ToUpper(method),
				Title:     name,
				Source:    "postman",
			})
		}
	}
	if items, ok := doc["item"].([]any); ok {
		walk(items)
	}
	return res, nil
}

func parseGenericJSONL(source string, raw []byte, onlyRows map[int]bool) (*ImportResult, error) {
	res := &ImportResult{ConnectorID: source}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	rowIdx := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		curIdx := rowIdx
		rowIdx++
		if onlyRows != nil && !onlyRows[curIdx] {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			res.FailedRows = append(res.FailedRows, curIdx)
			continue
		}
		typ := strings.ToLower(fmt.Sprint(m["type"]))
		// Epistemic guardrail: external scanner findings NEVER auto-promote into local Findings.
		if typ == "finding" || typ == "vulnerability" {
			res.SkippedExternalFinding++
			continue
		}
		dataVal := strings.TrimSpace(firstNonEmptyString(m, "data", "url", "domain", "host", "ip", "value"))
		if dataVal == "" {
			res.FailedRows = append(res.FailedRows, curIdx)
			continue
		}
		assetType := "subdomain"
		switch typ {
		case "ip_address", "ip":
			assetType = "ip"
		case "url", "http_endpoint", "endpoint":
			assetType = "endpoint"
		case "open_tcp_port", "service":
			assetType = "service"
		case "dns_name", "domain":
			assetType = "domain"
		default:
			if strings.HasPrefix(strings.ToLower(dataVal), "http://") || strings.HasPrefix(strings.ToLower(dataVal), "https://") {
				assetType = "endpoint"
			}
		}
		res.Assets = append(res.Assets, ImportedAsset{
			RowIndex:  curIdx,
			AssetType: assetType,
			Value:     dataVal,
			Source:    source,
		})
	}
	if res.SkippedExternalFinding > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("已跳过 %d 条外部扫描器 finding（外部告警仅作线索，禁止自动冒充实锤漏洞）", res.SkippedExternalFinding))
	}
	return res, nil
}

func parseCloudInventory(raw []byte, onlyRows map[int]bool) (*ImportResult, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse cloud inventory: %w", err)
	}
	arr, _ := doc["resources"].([]any)
	res := &ImportResult{ConnectorID: "cloud_inventory"}
	for i, item := range arr {
		if onlyRows != nil && !onlyRows[i] {
			continue
		}
		m, ok := item.(map[string]any)
		if !ok {
			res.FailedRows = append(res.FailedRows, i)
			continue
		}
		val := firstNonEmptyString(m, "public_ip", "endpoint", "arn", "resource_id", "instance_id", "domain")
		if val == "" {
			res.FailedRows = append(res.FailedRows, i)
			continue
		}
		res.Assets = append(res.Assets, ImportedAsset{
			RowIndex:  i,
			AssetType: "cloud_resource",
			Value:     val,
			IP:        firstNonEmptyString(m, "public_ip", "ip"),
			Source:    "cloud_inventory",
		})
	}
	return res, nil
}

func firstNonEmptyString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

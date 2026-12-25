package agent

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var (
	reFindingIPv4          = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	reFindingHost          = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::\d{2,5})?\b`)
	reFindingURLSchemeHost = regexp.MustCompile(`(?i)(?:https?:)?//[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?`)
	reFindingEndpoint      = regexp.MustCompile(`(?i)(/[a-z0-9._~-]{2,}(?:/[a-z0-9._~-]{2,}){0,4})`)
	reFindingRelEndpoint   = regexp.MustCompile(`(?i)(?:^|[\s"'(\[])((?:[a-z][a-z0-9._-]{1,32})/(?:[a-z][a-z0-9._-]{1,32})(?:/[a-z0-9._-]{1,32}){0,2})\b`)
)

var nonHostExts = map[string]bool{
	"js": true, "mjs": true, "cjs": true, "ts": true, "tsx": true, "jsx": true, "css": true, "map": true,
	"json": true, "xml": true, "yml": true, "yaml": true, "html": true, "htm": true, "txt": true, "md": true,
	"aspx": true, "ashx": true, "asmx": true, "axd": true, "php": true, "jsp": true, "py": true, "go": true,
	"sh": true, "apk": true, "ipa": true, "jar": true, "war": true, "zip": true, "tar": true, "gz": true,
	"png": true, "jpg": true, "jpeg": true, "svg": true, "ico": true, "pdf": true, "docx": true, "log": true,
	"sql": true, "db": true, "dll": true, "exe": true, "so": true, "conf": true, "ini": true, "env": true,
}

func normalizeFindingEndpoint(raw string) string {
	ep := strings.ToLower(strings.TrimRight(strings.TrimSpace(raw), ".,;:)/\"'"))
	if ep == "" {
		return ""
	}
	if !strings.HasPrefix(ep, "/") {
		ep = "/" + ep
	}
	switch ep {
	case "/", "/login", "/index.html", "/index.php", "/health", "/status", "/api", "/static", "/assets", "/robots.txt", "/v1", "/v2", "/v3":
		return ""
	}
	// Require either a multi-segment path (/a/b) or a descriptive single segment (>=5 chars).
	if strings.Count(ep, "/") == 1 && len(ep) < 6 {
		return ""
	}
	// Ignore MIME types & common static asset paths.
	for _, prefix := range []string{"/application/", "/text/", "/image/", "/multipart/", "/static/", "/assets/"} {
		if strings.HasPrefix(ep, prefix) {
			return ""
		}
	}
	if strings.HasPrefix(ep, "/x-www-form") {
		return ""
	}
	return ep
}

func extractFindingOriginSignals(text string) (ips map[string]bool, hosts map[string]bool, endpoints map[string]bool) {
	ips = map[string]bool{}
	hosts = map[string]bool{}
	endpoints = map[string]bool{}
	for _, ip := range reFindingIPv4.FindAllString(text, 8) {
		if strings.HasPrefix(ip, "127.") || strings.HasPrefix(ip, "0.") {
			continue
		}
		ips[ip] = true
	}
	for _, m := range reFindingHost.FindAllStringSubmatch(text, 16) {
		h := strings.ToLower(strings.TrimSpace(m[1]))
		if reFindingIPv4.MatchString(h) {
			continue
		}
		parts := strings.Split(h, ".")
		tld := parts[len(parts)-1]
		if len(tld) < 2 || len(tld) > 12 || nonHostExts[tld] {
			continue
		}
		// Require at least one letter in TLD (filters version strings like 10.0.20348).
		hasLetter := false
		for _, r := range tld {
			if r >= 'a' && r <= 'z' {
				hasLetter = true
				break
			}
		}
		if !hasLetter {
			continue
		}
		// Skip obvious Java/C# class names like System.Data.SqlClient.
		if parts[0] == "system" || parts[0] == "java" || parts[0] == "javax" || parts[0] == "org" && len(parts) > 3 {
			continue
		}
		hosts[h] = true
	}
	// Strip URL scheme+host prefixes before endpoint extraction so "https://host:port"
	// never leaks "/host" as a bogus endpoint while keeping any trailing "/path".
	epText := reFindingURLSchemeHost.ReplaceAllString(text, " ")
	for _, m := range reFindingEndpoint.FindAllStringSubmatch(epText, 24) {
		if ep := normalizeFindingEndpoint(m[1]); ep != "" {
			endpoints[ep] = true
		}
	}
	for _, m := range reFindingRelEndpoint.FindAllStringSubmatch(epText, 16) {
		cand := strings.ToLower(m[1])
		// Skip common MIME types like application/json, text/html, multipart/form-data.
		if strings.HasPrefix(cand, "application/") || strings.HasPrefix(cand, "text/") || strings.HasPrefix(cand, "image/") || strings.HasPrefix(cand, "multipart/") {
			continue
		}
		if ep := normalizeFindingEndpoint(cand); ep != "" {
			endpoints[ep] = true
		}
	}
	return ips, hosts, endpoints
}

func extractEvidencePayloadText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var obj struct {
		PoC    string `json:"poc"`
		Text   string `json:"text"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		parts := make([]string, 0, 3)
		for _, v := range []string{obj.PoC, obj.Text, obj.Detail} {
			if t := strings.TrimSpace(v); t != "" {
				parts = append(parts, t)
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, "\n")
		}
	}
	return string(raw)
}

// detectSameOriginFindingHint checks recent findings in the same task for
// shared origin IP, shared hostname + endpoint (cross-language vulnclass safe),
// or shared endpoint + class so parallel Workers get a clear, non-blocking
// reminder to merge duplicate findings instead of splitting them.
func (t *ToolSet) detectSameOriginFindingHint(newNodeID int64, vulnClass, summary, evidence string) string {
	if t.ts == nil {
		return ""
	}
	curIPs, curHosts, curEPs := extractFindingOriginSignals(summary + "\n" + evidence)
	if len(curIPs) == 0 && len(curHosts) == 0 && len(curEPs) == 0 {
		return ""
	}
	existing, err := t.ts.ListByKind(db.KindFinding, 80)
	if err != nil || len(existing) == 0 {
		return ""
	}
	curClass := strings.ToLower(strings.TrimSpace(vulnClass))
	var matchedIDs []int64
	matchedClues := map[string]bool{}
	for _, n := range existing {
		if n == nil || n.ID == newNodeID || n.State == db.StateFactRetracted {
			continue
		}
		var p struct {
			VulnClass string          `json:"vulnclass"`
			Name      string          `json:"name"`
			Summary   string          `json:"summary"`
			Evidence  json.RawMessage `json:"evidence"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		oEv := extractEvidencePayloadText(p.Evidence)
		oIPs, oHosts, oEPs := extractFindingOriginSignals(p.Name + "\n" + p.Summary + "\n" + oEv)
		var sharedIP, sharedHost, sharedEP string
		for _, ip := range sortedSignalKeys(curIPs) {
			if oIPs[ip] {
				sharedIP = ip
				break
			}
		}
		for _, h := range sortedSignalKeys(curHosts) {
			if oHosts[h] {
				sharedHost = h
				break
			}
		}
		for _, ep := range sortedSignalKeys(curEPs) {
			if oEPs[ep] {
				sharedEP = ep
				break
			}
		}
		sameClass := curClass != "" && strings.ToLower(strings.TrimSpace(p.VulnClass)) == curClass
		if (sharedHost != "" && sharedEP != "") || (sharedIP != "" && sharedEP != "") || (sharedEP != "" && sameClass) || (sharedIP != "" && sameClass) {
			matchedIDs = append(matchedIDs, n.ID)
			if sharedHost != "" {
				matchedClues[sharedHost] = true
			}
			if sharedIP != "" {
				matchedClues[sharedIP] = true
			}
			if sharedEP != "" {
				matchedClues[sharedEP] = true
			}
			if len(matchedIDs) >= 3 {
				break
			}
		}
	}
	if len(matchedIDs) == 0 {
		return ""
	}
	clues := sortedSignalKeys(matchedClues)
	idParts := make([]string, 0, len(matchedIDs))
	for _, id := range matchedIDs {
		idParts = append(idParts, fmt.Sprintf("#%d", id))
	}
	return fmt.Sprintf("检测到本任务已有疑似同源/同端点漏洞（%s，重合线索：%s）。若属于同一主机同接口根因（或多个别名指向同一源站），请勿拆成多条重复报洞，改为合并说明。", strings.Join(idParts, "/"), strings.Join(clues, ", "))
}

func sortedSignalKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

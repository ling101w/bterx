package agent

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var (
	reFindingIPv4     = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	reFindingEndpoint = regexp.MustCompile(`(?i)(/[a-z0-9._~-]{3,}(?:/[a-z0-9._~-]{2,}){0,3})`)
)

func extractFindingOriginSignals(text string) (ips map[string]bool, endpoints map[string]bool) {
	ips = map[string]bool{}
	endpoints = map[string]bool{}
	for _, ip := range reFindingIPv4.FindAllString(text, 8) {
		if strings.HasPrefix(ip, "127.") || strings.HasPrefix(ip, "0.") {
			continue
		}
		ips[ip] = true
	}
	for _, m := range reFindingEndpoint.FindAllStringSubmatch(text, 16) {
		ep := strings.ToLower(strings.TrimRight(m[1], ".,;:)/"))
		switch ep {
		case "/", "/login", "/index.html", "/index.php", "/health", "/status", "/api", "/static", "/assets", "/robots.txt":
			continue
		}
		// Ignore purely numeric segments or obvious date/mime snippets.
		if strings.HasPrefix(ep, "/v1") && len(ep) <= 4 {
			continue
		}
		endpoints[ep] = true
	}
	return ips, endpoints
}

// detectSameOriginFindingHint checks recent findings in the same task for
// shared origin IP or shared specific backend endpoint so Workers get a gentle,
// non-blocking reminder to merge multi-alias same-origin findings (e.g. ns1..ns6
// hitting one backend IP) instead of filing one finding per hostname.
func (t *ToolSet) detectSameOriginFindingHint(newNodeID int64, vulnClass, summary, evidence string) string {
	if t.ts == nil {
		return ""
	}
	curIPs, curEPs := extractFindingOriginSignals(summary + "\n" + evidence)
	if len(curIPs) == 0 && len(curEPs) == 0 {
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
			VulnClass string `json:"vulnclass"`
			Summary   string `json:"summary"`
			Evidence  string `json:"evidence"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		oIPs, oEPs := extractFindingOriginSignals(p.Summary + "\n" + p.Evidence)
		var sharedIP, sharedEP string
		for ip := range curIPs {
			if oIPs[ip] {
				sharedIP = ip
				break
			}
		}
		for ep := range curEPs {
			if oEPs[ep] {
				sharedEP = ep
				break
			}
		}
		sameClass := curClass != "" && strings.ToLower(strings.TrimSpace(p.VulnClass)) == curClass
		if (sharedIP != "" && sharedEP != "") || (sharedEP != "" && sameClass) || (sharedIP != "" && sameClass) {
			matchedIDs = append(matchedIDs, n.ID)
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
	clues := make([]string, 0, len(matchedClues))
	for c := range matchedClues {
		clues = append(clues, c)
	}
	idParts := make([]string, 0, len(matchedIDs))
	for _, id := range matchedIDs {
		idParts = append(idParts, fmt.Sprintf("#%d", id))
	}
	return fmt.Sprintf("检测到本任务已有疑似同源/同端点漏洞（%s，重合线索：%s）。若多个域名/别名指向同一源站 IP 或共享后端的相同根因，请勿继续按主机名逐台拆报，改为合并到 1 条漏洞中说明受影响主机清单。", strings.Join(idParts, "/"), strings.Join(clues, ", "))
}

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"zhixu/db"
)

// GoalVulnRequirement captures explicit quantitative / severity requirements
// parsed deterministically from a goal's text (e.g. "挖掘出 100 个严重（Critical）漏洞").
// When both MinCount == 0 and MinSeverity == "", prove_goal imposes no extra
// vulnerability-count gate (preserving CTF / flag / fact-only goals).
type GoalVulnRequirement struct {
	MinCount    int
	MinSeverity string
	Matched     string
}

var (
	reGoalCountZH   = regexp.MustCompile(`(\d+)\s*(?:个|条|枚|处)\s*([^0-9，。；,;！!\n]{0,24}?)(?:漏洞|弱点)`)
	reGoalCountEN   = regexp.MustCompile(`(?i)\b(\d+)\s+([^0-9,.;!\n]{0,36}?)\b(?:vulnerabilit(?:y|ies)|vulns?|findings?)\b`)
	reGoalSevZH     = regexp.MustCompile(`([^0-9，。；,;！!\n]{0,18}?)(?:漏洞|弱点)`)
	reGoalSevEN     = regexp.MustCompile(`(?i)([^0-9,.;!\n]{0,28}?)\b(?:vulnerabilit(?:y|ies)|vulns?)\b`)
	reNegatedClause = regexp.MustCompile(`(?i)(?:(?:不含|排除|禁止|不要|不接受|不包括|excluding|without)\s*(?:任何|所有|any\s+)?|非\s*)(?:(?:中低|低中|低|中|信息|low|medium|info|informational)(?:危|风险|级)?(?:[、,/及和与\s]+(?:中低|低中|低|中|信息|low|medium|info|informational)(?:危|风险|级)?)*)`)
	reWordToken     = regexp.MustCompile(`[a-z]+`)
)

var nonVulnScopeNounsZH = []string{
	"目标", "资产", "域名", "根域", "子域", "接口", "端点", "主机", "站点", "页面", "账号", "服务", "端口", "范围",
}

var nonVulnScopeNounsEN = []string{
	"target", "targets", "asset", "assets", "domain", "domains", "host", "hosts",
	"endpoint", "endpoints", "url", "urls", "page", "pages", "service", "services",
	"account", "accounts", "port", "ports", "scope",
}

func normalizeFindingSeverity(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "critical", "crit", "严重", "超危", "致命":
		return "critical"
	case "high", "高", "高危", "高风险":
		return "high"
	case "medium", "med", "moderate", "中", "中危", "中风险":
		return "medium"
	case "low", "低", "低危", "低风险":
		return "low"
	case "info", "informational", "信息":
		return "info"
	default:
		return "unknown"
	}
}

func severityRank(sev string) int {
	switch normalizeFindingSeverity(sev) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	case "info":
		return 0
	default:
		return -1
	}
}

// matchesSeverityFilter checks whether finding severity matches an optional
// filter such as "critical", "high,critical", or lower-bound syntax "high+".
func matchesSeverityFilter(sev, filter string) bool {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return true
	}
	normSev := normalizeFindingSeverity(sev)
	rank := severityRank(normSev)
	for _, part := range strings.Split(filter, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if strings.HasSuffix(p, "+") {
			base := normalizeFindingSeverity(strings.TrimSuffix(p, "+"))
			if br := severityRank(base); br >= 0 && rank >= br {
				return true
			}
			continue
		}
		if normSev == normalizeFindingSeverity(p) {
			return true
		}
	}
	return false
}

// isEligibleGoalFinding mirrors db/goal_proof.go eligibleEvidenceSQL for local
// confirmed finding nodes.
func isEligibleGoalFinding(n *db.Node) (bool, string) {
	if n == nil || n.Kind != db.KindFinding || n.State != db.StateFactConfirmed || n.Inherited {
		return false, ""
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return false, ""
	}
	if isTrueField(p["asset_note"]) || isTrueField(p["asset_triage"]) {
		return false, ""
	}
	if vm, ok := p["verification"].(map[string]any); ok {
		if st, _ := vm["status"].(string); strings.EqualFold(strings.TrimSpace(st), "deterministic_reject") {
			return false, ""
		}
	}
	rawSev, _ := p["severity"].(string)
	return true, normalizeFindingSeverity(rawSev)
}

func isTrueField(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(strings.TrimSpace(x), "true")
	default:
		return false
	}
}

// summarizeFindingSeverities tallies eligible confirmed findings of the local
// task by canonical severity bucket (always preserving critical/high/medium/low
// keys so Planner explicitly sees 0 counts).
func summarizeFindingSeverities(nodes []*db.Node) (int, map[string]int) {
	counts := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
	}
	total := 0
	for _, n := range nodes {
		ok, sev := isEligibleGoalFinding(n)
		if !ok {
			continue
		}
		total++
		counts[sev]++
	}
	return total, counts
}

func hasAnyWord(s string, words ...string) bool {
	tokens := reWordToken.FindAllString(strings.ToLower(s), -1)
	if len(tokens) == 0 {
		return false
	}
	set := make(map[string]bool, len(tokens))
	for _, tok := range tokens {
		set[tok] = true
	}
	for _, w := range words {
		if set[w] {
			return true
		}
	}
	return false
}

func containsNonVulnScopeZH(mod string) bool {
	for _, w := range nonVulnScopeNounsZH {
		if strings.Contains(mod, w) {
			return true
		}
	}
	return false
}

func containsNonVulnScopeEN(mod string) bool {
	return hasAnyWord(mod, nonVulnScopeNounsEN...)
}

// extractMinSeverityFromModifier resolves the minimum acceptable severity from a
// vulnerability modifier phrase. Compound bounds like "高危及以上" / "高/严重" /
// "high or critical" resolve to the lower bound ("high") so both high and
// critical findings qualify.
func extractMinSeverityFromModifier(mod string) string {
	cleaned := reNegatedClause.ReplaceAllString(mod, " ")
	low := strings.ToLower(cleaned)

	hasLow := strings.Contains(low, "低危") || strings.Contains(low, "低风险") || hasAnyWord(low, "low")
	hasMed := strings.Contains(low, "中危") || strings.Contains(low, "中高") || strings.Contains(low, "中/高") ||
		strings.Contains(low, "中风险") || hasAnyWord(low, "medium", "moderate")
	hasHigh := strings.Contains(low, "高危") || strings.Contains(low, "高/严重") ||
		strings.Contains(low, "高风险") || hasAnyWord(low, "high")
	hasCrit := strings.Contains(low, "严重") || strings.Contains(low, "超危") ||
		strings.Contains(low, "致命") || hasAnyWord(low, "critical")

	switch {
	case hasLow:
		return "low"
	case hasMed:
		return "medium"
	case hasHigh:
		return "high"
	case hasCrit:
		return "critical"
	default:
		return ""
	}
}

func parseGoalVulnRequirement(goalText string) GoalVulnRequirement {
	text := strings.TrimSpace(goalText)
	if text == "" {
		return GoalVulnRequirement{}
	}
	// Strip negated clauses like "（不含低危）" before scanning severity modifiers.
	cleanedText := reNegatedClause.ReplaceAllString(text, " ")

	for _, m := range reGoalCountZH.FindAllStringSubmatch(cleanedText, -1) {
		n, err := strconv.Atoi(m[1])
		if err != nil || n <= 0 {
			continue
		}
		mod := m[2]
		if containsNonVulnScopeZH(mod) {
			continue
		}
		return GoalVulnRequirement{
			MinCount:    n,
			MinSeverity: extractMinSeverityFromModifier(mod),
			Matched:     strings.TrimSpace(m[0]),
		}
	}

	for _, m := range reGoalCountEN.FindAllStringSubmatch(cleanedText, -1) {
		n, err := strconv.Atoi(m[1])
		if err != nil || n <= 0 {
			continue
		}
		mod := m[2]
		if containsNonVulnScopeEN(mod) {
			continue
		}
		return GoalVulnRequirement{
			MinCount:    n,
			MinSeverity: extractMinSeverityFromModifier(mod),
			Matched:     strings.TrimSpace(m[0]),
		}
	}

	for _, m := range reGoalSevZH.FindAllStringSubmatch(cleanedText, -1) {
		if sev := extractMinSeverityFromModifier(m[1]); sev != "" {
			return GoalVulnRequirement{
				MinCount:    1,
				MinSeverity: sev,
				Matched:     strings.TrimSpace(m[0]),
			}
		}
	}

	for _, m := range reGoalSevEN.FindAllStringSubmatch(cleanedText, -1) {
		if sev := extractMinSeverityFromModifier(m[1]); sev != "" {
			return GoalVulnRequirement{
				MinCount:    1,
				MinSeverity: sev,
				Matched:     strings.TrimSpace(m[0]),
			}
		}
	}

	return GoalVulnRequirement{}
}

// validateGoalProofRequirement deterministically rejects prove_goal when the
// goal explicitly specifies a vulnerability severity and/or count threshold that
// the task's local confirmed findings do not yet meet.
func validateGoalProofRequirement(_ context.Context, ts *db.ExplorationStore, goalID, evidenceID int64) error {
	if ts == nil {
		return nil
	}
	goalNode, err := ts.GetNode(goalID)
	if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
		return nil // let db.ProveGoal return its canonical error
	}
	var gp map[string]any
	_ = json.Unmarshal(goalNode.Payload, &gp)
	goalText, _ := gp["text"].(string)
	req := parseGoalVulnRequirement(goalText)
	if req.MinCount <= 0 && req.MinSeverity == "" {
		return nil
	}

	vulnNodes, err := ts.ListByKind(db.KindFinding, 2000)
	if err != nil {
		return fmt.Errorf("校验目标漏洞硬指标失败: %w", err)
	}
	total, bySev := summarizeFindingSeverities(vulnNodes)
	reqRank := severityRank(req.MinSeverity)
	qualifying := 0
	for _, n := range vulnNodes {
		ok, sev := isEligibleGoalFinding(n)
		if !ok {
			continue
		}
		if req.MinSeverity == "" || severityRank(sev) >= reqRank {
			qualifying++
		}
	}

	evReason := ""
	if req.MinSeverity != "" || req.MinCount > 1 {
		evNode, _ := ts.GetNode(evidenceID)
		evOK, evSev := isEligibleGoalFinding(evNode)
		if !evOK {
			evReason = fmt.Sprintf("；且提交的 evidence #%d 不是本任务已确认的有效漏洞（finding）", evidenceID)
		} else if req.MinSeverity != "" && severityRank(evSev) < reqRank {
			evReason = fmt.Sprintf("；且提交的 evidence #%d 危级为 %s，低于目标要求 %s", evidenceID, evSev, req.MinSeverity)
		}
	}

	if qualifying < req.MinCount || evReason != "" {
		sevLabel := "已确认"
		if req.MinSeverity != "" {
			sevLabel = req.MinSeverity + " 及以上"
		}
		return fmt.Errorf(
			"拒绝验收：目标要求至少 %d 个 %s 漏洞（匹配条款「%s」），当前本任务仅达标 %d 个（危级分布：critical=%d, high=%d, medium=%d, low=%d，有效总计 %d）%s。请继续深挖高质量漏洞，严禁降格目标口径或拿低/中危漏洞凑数",
			req.MinCount, sevLabel, req.Matched, qualifying,
			bySev["critical"], bySev["high"], bySev["medium"], bySev["low"], total, evReason,
		)
	}
	return nil
}

package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// DistilledCardResult describes one automatically distilled, desensitized
// learned experience card written into the host-shared offline knowledge base.
type DistilledCardResult struct {
	CardID    string `json:"card_id"`
	Path      string `json:"path"`
	IndexPath string `json:"index_path,omitempty"`
	FactCount int    `json:"fact_count"`
}

var (
	distillURLRe       = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>)\]]+`)
	distillEmailRe     = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	distillIPv4Re      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	distillJWTRe       = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	distillBearerRe    = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*bearer\s+|bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	distillSecretKVRe  = regexp.MustCompile(`(?i)((?:cookie|set-cookie|sessionid|jsessionid|phpsessid|token|access_token|refresh_token|api[_-]?key|x-api-key|secret|password|passwd|pwd)\s*[:=]\s*)[^\s;,"'\]]{4,}`)
	distillLongHexRe   = regexp.MustCompile(`\b[0-9a-fA-F]{24,}\b`)
	distillDomainRe    = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|cn|net|org|io|dev|app|cloud|gov|edu|internal|local|lan|corp|pw|me|co|ai|xyz|top|site|info|biz|uk|de|jp|sg)(?::\d{1,5})?\b`)
	distillNumericIDRe = regexp.MustCompile(`/\d{2,}\b`)
	distillUUIDRe      = regexp.MustCompile(`(?i)/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	distillSlugCleanRe = regexp.MustCompile(`[^a-z0-9_-]+`)
)

// DesensitizeLearnedText strips target hosts, IPs, emails, tokens, cookies,
// JWTs, passwords, and high-entropy IDs while preserving generic HTTP path
// shapes and security verification methodology so distilled cards never leak
// customer/target data across projects.
func DesensitizeLearnedText(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = distillJWTRe.ReplaceAllString(s, "[JWT_REDACTED]")
	s = distillBearerRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = distillSecretKVRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = distillEmailRe.ReplaceAllString(s, "<email>")
	s = distillURLRe.ReplaceAllStringFunc(s, func(u string) string {
		// Keep only generic path shape; strip scheme, host, port, and query values.
		rest := u
		if idx := strings.Index(rest, "://"); idx >= 0 {
			rest = rest[idx+3:]
		}
		slash := strings.IndexByte(rest, '/')
		if slash < 0 {
			return "<target>"
		}
		pathPart := rest[slash:]
		if q := strings.IndexByte(pathPart, '?'); q >= 0 {
			// Keep query parameter names, strip values.
			keys := []string{}
			for _, pair := range strings.Split(pathPart[q+1:], "&") {
				if eq := strings.IndexByte(pair, '='); eq > 0 {
					keys = append(keys, pair[:eq]+"=<val>")
				} else if pair != "" {
					keys = append(keys, pair)
				}
			}
			pathPart = pathPart[:q]
			if len(keys) > 0 {
				pathPart += "?" + strings.Join(keys, "&")
			}
		}
		pathPart = distillUUIDRe.ReplaceAllString(pathPart, "/{uuid}")
		pathPart = distillNumericIDRe.ReplaceAllString(pathPart, "/{id}")
		return "<target>" + pathPart
	})
	s = distillIPv4Re.ReplaceAllString(s, "<host_ip>")
	s = distillDomainRe.ReplaceAllString(s, "<target_host>")
	s = distillLongHexRe.ReplaceAllString(s, "<hex_redacted>")
	return strings.TrimSpace(s)
}

func extractDistillTokens(text string, vocab []string) []string {
	low := strings.ToLower(text)
	var out []string
	seen := map[string]bool{}
	for _, tok := range vocab {
		if !seen[tok] && strings.Contains(low, tok) {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	sort.Strings(out)
	return out
}

func safeDistillSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = distillSlugCleanRe.ReplaceAllString(s, "_")
	s = strings.Trim(s, "_-")
	if s == "" {
		return "general"
	}
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

func resolvePrimaryWritableKBDir(workDir string) string {
	for _, d := range resolveKBDirs(workDir) {
		// Prefer a dedicated knowledge directory over skills/.
		if !strings.EqualFold(filepath.Base(d), "skills") {
			return d
		}
	}
	if wd := strings.TrimSpace(workDir); wd != "" {
		return filepath.Join(filepath.Dir(wd), "knowledge")
	}
	return ""
}

// DistillConfirmedFindingCard traces the causal Fact/Intent lineage behind a
// confirmed finding, strictly strips all target-identifying hosts and secrets,
// writes a reusable INV-008 structured mechanism card to <kbDir>/learned/, and
// refreshes KNOWLEDGE_INDEX.txt so future tasks discover it via kb_query.
func DistillConfirmedFindingCard(workDir string, ts *db.ExplorationStore, f *db.DBFinding) (DistilledCardResult, error) {
	if f == nil || f.ID <= 0 {
		return DistilledCardResult{}, fmt.Errorf("finding is required")
	}
	kbRoot := resolvePrimaryWritableKBDir(workDir)
	if kbRoot == "" {
		return DistilledCardResult{}, fmt.Errorf("no writable knowledge directory resolved")
	}

	var steps []string
	var evidenceChain []string
	seenText := map[string]bool{}
	addUnique := func(dst *[]string, raw string, limit int) {
		clean := truncateRunes(DesensitizeLearnedText(raw), 240)
		if clean == "" || seenText[clean] || len(*dst) >= limit {
			return
		}
		seenText[clean] = true
		*dst = append(*dst, clean)
	}

	// Trace causal lineage in exploration graph if linked to a finding node.
	if ts != nil && f.NodeID != nil && *f.NodeID > 0 {
		if edges, err := ts.Edges(5000); err == nil {
			intentParents := map[int64][]int64{}
			intentYields := map[int64][]int64{}
			var producingIntent int64
			for _, e := range edges {
				switch e.Rel {
				case db.RelYields:
					intentYields[e.From] = append(intentYields[e.From], e.To)
					if e.To == *f.NodeID {
						producingIntent = e.From
					}
				case db.RelDerivedFrom:
					intentParents[e.To] = append(intentParents[e.To], e.From)
				}
			}

			// Walk up to 3 hops upstream from producingIntent to gather causal steps & facts.
			visitedIntents := map[int64]bool{}
			queue := []int64{}
			if producingIntent > 0 {
				queue = append(queue, producingIntent)
			}
			for depth := 0; depth < 3 && len(queue) > 0; depth++ {
				var nextQueue []int64
				for _, iid := range queue {
					if iid <= 0 || visitedIntents[iid] {
						continue
					}
					visitedIntents[iid] = true
					if inNode, nerr := ts.GetNode(iid); nerr == nil && inNode != nil {
						var ip map[string]any
						if json.Unmarshal(inNode.Payload, &ip) == nil {
							if sm, ok := ip["summary"].(string); ok {
								addUnique(&steps, sm, 8)
							}
						}
					}
					// Collect confirmed positive facts yielded by or feeding into this intent.
					candidateFacts := append([]int64{}, intentParents[iid]...)
					candidateFacts = append(candidateFacts, intentYields[iid]...)
					for _, fid := range candidateFacts {
						if fid <= 0 || fid == *f.NodeID {
							continue
						}
						fn, ferr := ts.GetNode(fid)
						if ferr != nil || fn == nil || fn.Kind != db.KindFact {
							continue
						}
						if fn.State != db.StateFactConfirmed {
							continue
						}
						var fp map[string]any
						if json.Unmarshal(fn.Payload, &fp) == nil {
							if sm, ok := fp["summary"].(string); ok {
								addUnique(&evidenceChain, sm, 10)
							}
						}
						// Follow parent intent that produced this upstream fact.
						for _, e := range edges {
							if e.Rel == db.RelYields && e.To == fid && !visitedIntents[e.From] {
								nextQueue = append(nextQueue, e.From)
							}
						}
					}
				}
				queue = nextQueue
			}
		}
	}

	vulnSlug := safeDistillSlug(f.VulnClass)
	cardID := fmt.Sprintf("learned-%s-finding-%d", vulnSlug, f.ID)
	titleText := DesensitizeLearnedText(strings.TrimSpace(f.Name))
	if titleText == "" {
		titleText = DesensitizeLearnedText(strings.TrimSpace(f.Summary))
	}
	titleText = truncateRunes(titleText, 96)
	summaryText := truncateRunes(DesensitizeLearnedText(f.Summary), 220)

	allText := strings.Join(append(append([]string{f.VulnClass, f.Name, f.Summary}, steps...), evidenceChain...), " ")
	techs := extractDistillTokens(allText, []string{
		"nginx", "apache", "tomcat", "spring", "nextjs", "graphql", "oauth", "oidc", "jwt",
		"redis", "postgres", "mysql", "mongodb", "minio", "s3", "docker", "k8s", "kubernetes",
		"node", "express", "flask", "django", "fastapi", "php", "laravel", "thinkphp", "java",
		"golang", "rails", "wordpress", "jenkins", "gitlab", "grafana", "nacos", "shiro", "vercel",
	})
	if vulnSlug != "" && vulnSlug != "general" {
		techs = append(techs, vulnSlug)
	}
	signals := extractDistillTokens(allText, []string{
		"403", "401", "200", "302", "500", "cors", "redirect", "ssrf", "idor", "bola", "sqli",
		"lfi", "rce", "ssti", "xxe", "csrf", "xss", "bypass", "waf", "path", "header", "cookie",
		"session", "upload", "export", "webhook", "proxy", "cache",
	})

	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString(fmt.Sprintf("id: %s\n", cardID))
	b.WriteString(fmt.Sprintf("title: %q\n", titleText))
	b.WriteString("scope: generic\n")
	b.WriteString("category: learned\n")
	if len(techs) > 0 {
		b.WriteString("techs: [" + strings.Join(techs, ", ") + "]\n")
	}
	if len(signals) > 0 {
		b.WriteString("signals: [" + strings.Join(signals, ", ") + "]\n")
	}
	b.WriteString(fmt.Sprintf("source: confirmed-finding#%d (desensitized %s)\n", f.ID, time.Now().UTC().Format("2006-01-02")))
	b.WriteString(fmt.Sprintf("applicable_when: \"遇到同类 %s 漏洞面或相似路由/鉴权边界时作差分核查参考\"\n", vulnSlug))
	b.WriteString("invalidation_conditions: \"目标架构、路由解析、鉴权边界或版本不同时本经验失效；一切以当前实测证据为准\"\n")
	b.WriteString(fmt.Sprintf("summary: %q\n", summaryText))
	b.WriteString("---\n\n")
	b.WriteString(fmt.Sprintf("# %s\n\n", titleText))
	b.WriteString(fmt.Sprintf("- **漏洞类别**: `%s`（严重度参考: `%s`）\n", vulnSlug, strings.ToLower(strings.TrimSpace(f.Severity))))
	b.WriteString(fmt.Sprintf("- **核心模式摘要（已脱敏）**: %s\n", summaryText))
	if len(steps) > 0 {
		b.WriteString("\n## 有效探索步骤链（已脱敏）\n")
		for _, st := range steps {
			b.WriteString("- " + st + "\n")
		}
	}
	if len(evidenceChain) > 0 {
		b.WriteString("\n## 支撑因果线索（已脱敏）\n")
		for _, ev := range evidenceChain {
			b.WriteString("- " + ev + "\n")
		}
	}
	b.WriteString("\n## 查证纪律（INV-008）\n")
	b.WriteString("- 本卡片由历史已确认发现自动脱敏提炼，仅作差分核查提示，严禁直接当作当前目标事实或验收证明。\n")

	learnedDir := filepath.Join(kbRoot, "learned")
	if err := os.MkdirAll(learnedDir, 0o755); err != nil {
		return DistilledCardResult{}, fmt.Errorf("mkdir learned dir: %w", err)
	}
	cardPath := filepath.Join(learnedDir, fmt.Sprintf("%s__finding_%d.md", vulnSlug, f.ID))
	tmpPath := cardPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(b.String()), 0o644); err != nil {
		return DistilledCardResult{}, fmt.Errorf("write learned card: %w", err)
	}
	if err := os.Rename(tmpPath, cardPath); err != nil {
		_ = os.Remove(tmpPath)
		return DistilledCardResult{}, fmt.Errorf("activate learned card: %w", err)
	}

	idxRes, idxErr := BuildKnowledgeIndex(kbRoot)
	idxPath := ""
	if idxErr == nil {
		idxPath = idxRes.IndexPath
	}
	return DistilledCardResult{
		CardID:    cardID,
		Path:      cardPath,
		IndexPath: idxPath,
		FactCount: len(evidenceChain),
	}, nil
}

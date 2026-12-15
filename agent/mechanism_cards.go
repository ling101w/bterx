package agent

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// KBFrontmatter holds optional YAML-style frontmatter metadata at the top of a
// structured knowledge / mechanism reference card (`--- ... ---`).
// Cards are strictly verification hints (never facts, authorization, or
// acceptance criteria) and carry provenance, applicability, invalidation
// conditions, and explicit scope boundaries so cross-project cards cannot leak
// across unrelated tasks.
type KBFrontmatter struct {
	ID                     string
	Title                  string
	Category               string
	Summary                string
	Source                 string
	Scope                  string // "" or "generic" | "company" | "project"
	CompanyID              string
	ProjectID              string
	ApplicableWhen         string
	InvalidationConditions string
	Priority               int
	Techs                  []string
	Signals                []string
	Skills                 []string
}

// KBScopeAuth defines explicit cross-project/company read permissions for
// kb_query and card matching. By default (zero value), only generic cards
// without company/project restrictions are readable; matching by object name
// alone is never allowed to cross project boundaries.
type KBScopeAuth struct {
	AllowedCompanyIDs []string
	AllowedProjectIDs []string
}

// Allows reports whether the caller's explicit scope permissions authorize
// reading a card with frontmatter fm (fail-closed for non-generic scopes).
func (a KBScopeAuth) Allows(fm KBFrontmatter) bool {
	scope := strings.ToLower(strings.TrimSpace(fm.Scope))
	cid := strings.TrimSpace(fm.CompanyID)
	pid := strings.TrimSpace(fm.ProjectID)
	if (scope == "" || scope == "generic") && cid == "" && pid == "" {
		return true
	}
	if scope == "company" || (scope == "" && cid != "" && pid == "") {
		if cid == "" {
			return false
		}
		for _, allowed := range a.AllowedCompanyIDs {
			if strings.EqualFold(strings.TrimSpace(allowed), cid) {
				return true
			}
		}
		return false
	}
	if scope == "project" || pid != "" {
		if pid == "" {
			return false
		}
		for _, allowed := range a.AllowedProjectIDs {
			if strings.EqualFold(strings.TrimSpace(allowed), pid) {
				return true
			}
		}
		return false
	}
	// Unknown non-generic scope fails closed.
	return false
}

// IsStructured reports whether the frontmatter declares enough metadata to act
// as a structured mechanism/review card.
func (fm KBFrontmatter) IsStructured() bool {
	return fm.ID != "" && (len(fm.Techs) > 0 || len(fm.Signals) > 0 || fm.Summary != "")
}

// MechanismCardRef is a compact reference returned for matched structured cards.
// Cards are verification hints only — never facts, authorization, or proof.
type MechanismCardRef struct {
	ID                     string
	Title                  string
	Summary                string
	Source                 string
	Scope                  string
	ApplicableWhen         string
	InvalidationConditions string
	Path                   string
	RelPath                string
	Techs                  []string
	Skills                 []string
	Score                  int
}

// parseKBFrontmatter parses a lightweight YAML-subset frontmatter block bounded
// by leading `---` and closing `---` lines. It supports scalar fields, inline
// flow lists (`[a, b]`), and single-level nested `triggers:` with `techs:` /
// `signals:` lists or dashed items. Malformed or absent frontmatter returns a
// zero KBFrontmatter and the original text untouched.
func parseKBFrontmatter(raw string) (KBFrontmatter, string) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	if !strings.HasPrefix(normalized, "---\n") {
		return KBFrontmatter{}, raw
	}
	rest := normalized[len("---\n"):]
	endIdx := strings.Index(rest, "\n---\n")
	bodyOffset := 0
	if endIdx >= 0 {
		bodyOffset = endIdx + len("\n---\n")
	} else if strings.HasSuffix(rest, "\n---") {
		endIdx = len(rest) - len("\n---")
		bodyOffset = len(rest)
	} else {
		return KBFrontmatter{}, raw
	}

	header := rest[:endIdx]
	body := rest[bodyOffset:]

	var fm KBFrontmatter
	section := ""
	activeList := ""

	appendToList := func(target, val string) {
		val = trimYAMLQuotes(strings.TrimSpace(val))
		if val == "" {
			return
		}
		switch target {
		case "techs":
			fm.Techs = append(fm.Techs, val)
		case "signals":
			fm.Signals = append(fm.Signals, val)
		case "skills":
			fm.Skills = append(fm.Skills, val)
		}
	}

	for _, rawLine := range strings.Split(header, "\n") {
		if strings.TrimSpace(rawLine) == "" || strings.HasPrefix(strings.TrimSpace(rawLine), "#") {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " \t"))
		trimmed := strings.TrimSpace(rawLine)

		// Dashed list item (`- foo`)
		if strings.HasPrefix(trimmed, "- ") && activeList != "" {
			appendToList(activeList, strings.TrimSpace(trimmed[2:]))
			continue
		}

		if indent == 0 {
			section = ""
			activeList = ""
		}

		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)

		if indent == 0 {
			switch key {
			case "id":
				fm.ID = trimYAMLQuotes(val)
			case "title":
				fm.Title = trimYAMLQuotes(val)
			case "category":
				fm.Category = trimYAMLQuotes(val)
			case "summary":
				fm.Summary = trimYAMLQuotes(val)
			case "source":
				fm.Source = trimYAMLQuotes(val)
			case "scope":
				fm.Scope = strings.ToLower(trimYAMLQuotes(val))
			case "company_id":
				fm.CompanyID = trimYAMLQuotes(val)
			case "project_id", "task_id":
				fm.ProjectID = trimYAMLQuotes(val)
			case "applicable_when":
				fm.ApplicableWhen = trimYAMLQuotes(val)
			case "invalidation_conditions", "not_applicable":
				fm.InvalidationConditions = trimYAMLQuotes(val)
			case "priority":
				if n, err := strconv.Atoi(trimYAMLQuotes(val)); err == nil {
					fm.Priority = n
				}
			case "triggers":
				section = "triggers"
				activeList = ""
			case "techs", "match_techs":
				if val == "" {
					activeList = "techs"
				} else {
					for _, item := range parseInlineYAMLList(val) {
						appendToList("techs", item)
					}
				}
			case "signals", "match_keywords":
				if val == "" {
					activeList = "signals"
				} else {
					for _, item := range parseInlineYAMLList(val) {
						appendToList("signals", item)
					}
				}
			case "skills":
				if val == "" {
					activeList = "skills"
				} else {
					for _, item := range parseInlineYAMLList(val) {
						appendToList("skills", item)
					}
				}
			}
			continue
		}

		if section == "triggers" {
			switch key {
			case "techs":
				if val == "" {
					activeList = "techs"
				} else {
					activeList = ""
					for _, item := range parseInlineYAMLList(val) {
						appendToList("techs", item)
					}
				}
			case "signals":
				if val == "" {
					activeList = "signals"
				} else {
					activeList = ""
					for _, item := range parseInlineYAMLList(val) {
						appendToList("signals", item)
					}
				}
			}
		}
	}

	fm.Techs = dedupeLowerNonEmpty(fm.Techs)
	fm.Signals = dedupeLowerNonEmpty(fm.Signals)
	fm.Skills = dedupeKeepCaseNonEmpty(fm.Skills)
	return fm, body
}

func trimYAMLQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func parseInlineYAMLList(val string) []string {
	val = strings.TrimSpace(val)
	if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
		val = strings.TrimSpace(val[1 : len(val)-1])
	}
	if val == "" {
		return nil
	}
	parts := strings.Split(val, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := trimYAMLQuotes(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func dedupeLowerNonEmpty(items []string) []string {
	seen := make(map[string]bool, len(items))
	var out []string
	for _, it := range items {
		k := strings.ToLower(strings.TrimSpace(it))
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

func dedupeKeepCaseNonEmpty(items []string) []string {
	seen := make(map[string]bool, len(items))
	var out []string
	for _, it := range items {
		t := strings.TrimSpace(it)
		k := strings.ToLower(t)
		if t == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, t)
	}
	return out
}

// MatchMechanismCards scans generic structured cards (no cross-project access).
func MatchMechanismCards(assets []*db.Asset, intentSummary string, kbDirs []string, maxCards int) []MechanismCardRef {
	return MatchMechanismCardsWithScope(assets, intentSummary, kbDirs, KBScopeAuth{}, maxCards)
}

// MatchMechanismCardsWithScope scans structured frontmatter-annotated cards
// under `<kbDir>/mechanisms` subject to explicit KBScopeAuth permissions.
func MatchMechanismCardsWithScope(assets []*db.Asset, intentSummary string, kbDirs []string, auth KBScopeAuth, maxCards int) []MechanismCardRef {
	if maxCards <= 0 {
		maxCards = 3
	}
	var techParts []string
	var textParts []string
	if s := strings.ToLower(strings.TrimSpace(intentSummary)); s != "" {
		textParts = append(textParts, s)
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		for _, tech := range a.Technologies {
			if t := strings.ToLower(strings.TrimSpace(tech)); t != "" {
				techParts = append(techParts, t)
				textParts = append(textParts, t)
			}
		}
		for _, s := range []string{a.URL, a.Domain, a.ServiceName, a.ServiceType, a.PageTitle, a.AppName} {
			if v := strings.ToLower(strings.TrimSpace(s)); v != "" {
				textParts = append(textParts, v)
			}
		}
	}
	if len(techParts) == 0 && len(textParts) == 0 {
		return nil
	}
	techCorpus := strings.Join(techParts, " ")
	textCorpus := strings.Join(textParts, " ")

	seenID := map[string]bool{}
	var matched []MechanismCardRef

	for _, root := range kbDirs {
		scanDirs := []string{filepath.Join(root, "mechanisms")}
		for _, dir := range scanDirs {
			if st, err := os.Stat(dir); err != nil || !st.IsDir() {
				continue
			}
			_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return nil
				}
				if strings.ToLower(filepath.Ext(d.Name())) != ".md" || strings.EqualFold(d.Name(), "README.md") {
					return nil
				}
				info, err := d.Info()
				if err != nil || info.Size() <= 0 || info.Size() > kbQueryMaxFileSz {
					return nil
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					return nil
				}
				fm, body := parseKBFrontmatter(string(raw))
				if !fm.IsStructured() || !auth.Allows(fm) {
					return nil
				}
				score := 0
				for _, mt := range fm.Techs {
					if strings.Contains(techCorpus, mt) {
						score += 4
					} else if strings.Contains(textCorpus, mt) {
						score += 2
					}
				}
				for _, sig := range fm.Signals {
					if strings.Contains(textCorpus, sig) {
						score += 2
					}
				}
				if score <= 0 {
					return nil
				}
				if fm.Priority > 0 {
					score += fm.Priority
				}
				key := strings.ToLower(fm.ID)
				if seenID[key] {
					return nil
				}
				seenID[key] = true
				title := fm.Title
				if title == "" {
					title = extractKBTitle(body, d.Name())
				}
				rel, err := filepath.Rel(root, path)
				if err != nil {
					rel = d.Name()
				}
				matched = append(matched, MechanismCardRef{
					ID:                     fm.ID,
					Title:                  title,
					Summary:                fm.Summary,
					Source:                 fm.Source,
					Scope:                  fm.Scope,
					ApplicableWhen:         fm.ApplicableWhen,
					InvalidationConditions: fm.InvalidationConditions,
					Path:                   path,
					RelPath:                filepath.ToSlash(rel),
					Techs:                  fm.Techs,
					Skills:                 fm.Skills,
					Score:                  score,
				})
				return nil
			})
		}
	}

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Score != matched[j].Score {
			return matched[i].Score > matched[j].Score
		}
		return matched[i].ID < matched[j].ID
	})
	if len(matched) > maxCards {
		matched = matched[:maxCards]
	}
	return matched
}

// RenderMechanismCardsBlock renders compact pointer cards ONLY when opt-in
// auto-injection is explicitly enabled. By default workers retrieve cards on
// demand via kb_query so current evidence always takes precedence.
func RenderMechanismCardsBlock(cards []MechanismCardRef) string {
	if len(cards) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【查证提示卡（仅为可选查证线索，非事实、非授权、非验收标准；当前实测证据优先，需要时再用 read(path) 精读）】")
	for _, c := range cards {
		b.WriteString(fmt.Sprintf("\n- [%s · %s]", c.ID, c.Title))
		if c.Summary != "" {
			b.WriteString(" " + truncateRunes(c.Summary, 160))
		}
		if c.Source != "" {
			b.WriteString(" | 来源: " + truncateRunes(c.Source, 60))
		}
		if c.ApplicableWhen != "" {
			b.WriteString(" | 适用: " + truncateRunes(c.ApplicableWhen, 80))
		}
		if c.InvalidationConditions != "" {
			b.WriteString(" | 失效: " + truncateRunes(c.InvalidationConditions, 80))
		}
		if len(c.Skills) > 0 {
			b.WriteString(" | 关联 skill: " + strings.Join(c.Skills, ", "))
		}
		b.WriteString(" | path: " + c.Path)
	}
	return b.String()
}

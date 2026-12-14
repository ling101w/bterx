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
// Cards that provide triggers (techs / signals) and summary can be both:
//   - matched deterministically at Worker startup (zero LLM retrieval cost), and
//   - boosted/filtered cleanly by kb_query(query, tech, signal, category).
type KBFrontmatter struct {
	ID       string
	Title    string
	Category string
	Summary  string
	Priority int
	Techs    []string
	Signals  []string
	Skills   []string
}

// IsStructured reports whether the frontmatter declares enough metadata to act
// as a structured mechanism/review card.
func (fm KBFrontmatter) IsStructured() bool {
	return fm.ID != "" && (len(fm.Techs) > 0 || len(fm.Signals) > 0 || fm.Summary != "")
}

// MechanismCardRef is a compact reference pushed into Worker context when target
// asset fingerprints or intent context match a local structured card.
// Only concise metadata + file path are injected so the Worker stays lean and
// reads full sections on demand via read(path, offset, limit).
type MechanismCardRef struct {
	ID      string
	Title   string
	Summary string
	Path    string
	RelPath string
	Techs   []string
	Skills  []string
	Score   int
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

// MatchMechanismCards scans structured frontmatter-annotated cards under
// `<kbDir>/mechanisms` (and top-level `<kbDir>/*.md` that declare structured
// frontmatter) and deterministically scores them against target asset
// technologies and the intent summary. Zero LLM calls.
func MatchMechanismCards(assets []*db.Asset, intentSummary string, kbDirs []string, maxCards int) []MechanismCardRef {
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
				if !fm.IsStructured() {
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
					ID:      fm.ID,
					Title:   title,
					Summary: fm.Summary,
					Path:    path,
					RelPath: filepath.ToSlash(rel),
					Techs:   fm.Techs,
					Skills:  fm.Skills,
					Score:   score,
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

// RenderMechanismCardsBlock renders compact pointer cards for deterministically
// matched mechanism & differential review cards. Workers read full principle &
// variation sections on demand using read(path, offset, limit).
func RenderMechanismCardsBlock(cards []MechanismCardRef) string {
	if len(cards) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【自动匹配的机理与差分核查卡（按当前资产指纹/意图确定性匹配；需要推演边界变形或验证步骤时用 read(path) 精读原文）】")
	for _, c := range cards {
		b.WriteString(fmt.Sprintf("\n- [%s · %s]", c.ID, c.Title))
		if c.Summary != "" {
			b.WriteString(" " + truncateRunes(c.Summary, 180))
		}
		if len(c.Skills) > 0 {
			b.WriteString(" | 关联 skill: " + strings.Join(c.Skills, ", "))
		}
		b.WriteString(" | path: " + c.Path)
	}
	return b.String()
}

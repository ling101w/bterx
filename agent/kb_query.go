package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	kbQueryMaxResults = 8
	kbQueryMaxChars   = 3500
	kbQueryMaxFileSz  = 256 * 1024
)

// resolveKBDirs returns deduplicated, existing local read-only knowledge/skill
// directories for kb_query. Order: ARTEX_KB_DIR env (colon/comma separated),
// then <workDir>/knowledge, <workDir>/../knowledge, <workDir>/../skills.
func resolveKBDirs(workDir string) []string {
	var candidates []string
	if env := strings.TrimSpace(os.Getenv("ARTEX_KB_DIR")); env != "" {
		for _, part := range strings.FieldsFunc(env, func(r rune) bool { return r == os.PathListSeparator || r == ',' }) {
			if p := strings.TrimSpace(part); p != "" {
				candidates = append(candidates, p)
			}
		}
	}
	if wd := strings.TrimSpace(workDir); wd != "" {
		candidates = append(candidates,
			filepath.Join(wd, "knowledge"),
			filepath.Join(filepath.Dir(wd), "knowledge"),
			filepath.Join(filepath.Dir(wd), "skills"),
		)
	}
	seen := make(map[string]bool, len(candidates))
	var out []string
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			abs = filepath.Clean(c)
		}
		if seen[abs] {
			continue
		}
		seen[abs] = true
		if st, err := os.Stat(abs); err == nil && st.IsDir() {
			out = append(out, abs)
		}
	}
	return out
}

type kbDoc struct {
	Root    string
	RelPath string
	Title   string
	Body    string
}

type kbMatch struct {
	Doc     kbDoc
	Score   int
	Snippet string
}

func scanKBDocs(dirs []string, category string) []kbDoc {
	cat := strings.ToLower(strings.TrimSpace(category))
	var docs []kbDoc
	for _, root := range dirs {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if strings.HasPrefix(name, ".") || name == "node_modules" || name == "__pycache__" {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext != ".md" && ext != ".txt" && ext != ".yaml" && ext != ".yml" {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() <= 0 || info.Size() > kbQueryMaxFileSz {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				rel = d.Name()
			}
			rel = filepath.ToSlash(rel)
			if cat != "" && !strings.Contains(strings.ToLower(rel), cat) {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			body := string(raw)
			docs = append(docs, kbDoc{
				Root:    filepath.Base(root),
				RelPath: rel,
				Title:   extractKBTitle(body, rel),
				Body:    body,
			})
			return nil
		})
	}
	sort.Slice(docs, func(i, j int) bool {
		if docs[i].Root != docs[j].Root {
			return docs[i].Root < docs[j].Root
		}
		return docs[i].RelPath < docs[j].RelPath
	})
	return docs
}

func extractKBTitle(body, fallback string) string {
	for _, line := range strings.Split(body, "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "#") {
			t := strings.TrimSpace(strings.TrimLeft(s, "#"))
			if t != "" {
				return t
			}
		}
	}
	return fallback
}

func tokenizeKBQuery(q string) []string {
	raw := strings.FieldsFunc(strings.ToLower(q), func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == ';' || r == '|' || r == '/'
	})
	seen := make(map[string]bool, len(raw))
	var out []string
	for _, tok := range raw {
		tok = strings.Trim(tok, "\"'`()[]{}")
		if len(tok) < 2 || seen[tok] {
			continue
		}
		seen[tok] = true
		out = append(out, tok)
	}
	return out
}

func scoreKBDoc(doc kbDoc, tokens []string) (int, string) {
	lowerTitle := strings.ToLower(doc.Title)
	lowerPath := strings.ToLower(doc.RelPath)
	lowerBody := strings.ToLower(doc.Body)
	score := 0
	for _, tok := range tokens {
		if strings.Contains(lowerTitle, tok) {
			score += 5
		}
		if strings.Contains(lowerPath, tok) {
			score += 4
		}
		if c := strings.Count(lowerBody, tok); c > 0 {
			if c > 6 {
				c = 6
			}
			score += c * 2
		}
	}
	if score == 0 {
		return 0, ""
	}
	return score, extractKBSnippet(doc.Body, tokens, 900)
}

func extractKBSnippet(body string, tokens []string, maxRunes int) string {
	lines := strings.Split(body, "\n")
	bestLine := 0
	bestHits := -1
	for i, line := range lines {
		low := strings.ToLower(line)
		hits := 0
		for _, tok := range tokens {
			if strings.Contains(low, tok) {
				hits++
			}
		}
		if hits > bestHits {
			bestHits = hits
			bestLine = i
		}
	}
	start := bestLine - 3
	if start < 0 {
		start = 0
	}
	var b strings.Builder
	for i := start; i < len(lines); i++ {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(lines[i])
		if len([]rune(b.String())) >= maxRunes {
			break
		}
	}
	s := strings.TrimSpace(b.String())
	if r := []rune(s); len(r) > maxRunes {
		s = string(r[:maxRunes]) + "…"
	}
	return s
}

func truncateKBOutput(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "\n...(truncated)"
}

// NewKBQueryTool creates a lightweight read-only local knowledge/skill search
// tool with constant O(1) prompt overhead and bounded snippet output.
func NewKBQueryTool(workDir string) actool.CoreTool {
	schema := obj(map[string]any{
		"query":    str("Keywords to search in local knowledge/skills cards (empty or '*' lists all available cards)."),
		"category": str("Optional path/topic filter substring."),
		"limit":    intp("Maximum cards to return (default 4, max 8)."),
	})
	desc := "Search local read-only methodology cards and reference notes under knowledge/ and skills/. Pass empty query or '*' to list available topics; pass keywords to retrieve concise matching sections."
	return readTool("kb_query", desc, schema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
		var in struct {
			Query    string `json:"query"`
			Category string `json:"category"`
			Limit    int    `json:"limit"`
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &in)
		}
		limit := in.Limit
		if limit <= 0 {
			limit = 4
		}
		if limit > kbQueryMaxResults {
			limit = kbQueryMaxResults
		}
		dirs := resolveKBDirs(workDir)
		if len(dirs) == 0 {
			return actool.Text("No local knowledge/skills directories found."), nil
		}
		docs := scanKBDocs(dirs, in.Category)
		if len(docs) == 0 {
			return actool.Text("No matching knowledge cards found."), nil
		}
		q := strings.TrimSpace(in.Query)
		if q == "" || q == "*" || strings.EqualFold(q, "list") {
			var b strings.Builder
			b.WriteString(fmt.Sprintf("Available local knowledge/skill cards (%d):\n", len(docs)))
			for _, d := range docs {
				b.WriteString(fmt.Sprintf("- [%s/%s] %s\n", d.Root, d.RelPath, d.Title))
			}
			return actool.Text(truncateKBOutput(b.String(), kbQueryMaxChars)), nil
		}

		tokens := tokenizeKBQuery(q)
		if len(tokens) == 0 {
			tokens = []string{strings.ToLower(q)}
		}
		var matches []kbMatch
		for _, d := range docs {
			sc, snip := scoreKBDoc(d, tokens)
			if sc > 0 {
				matches = append(matches, kbMatch{Doc: d, Score: sc, Snippet: snip})
			}
		}
		sort.Slice(matches, func(i, j int) bool {
			if matches[i].Score != matches[j].Score {
				return matches[i].Score > matches[j].Score
			}
			return matches[i].Doc.RelPath < matches[j].Doc.RelPath
		})
		if len(matches) == 0 {
			var b strings.Builder
			b.WriteString(fmt.Sprintf("No keyword match for %q. Available cards:\n", q))
			for _, d := range docs {
				b.WriteString(fmt.Sprintf("- [%s/%s] %s\n", d.Root, d.RelPath, d.Title))
			}
			return actool.Text(truncateKBOutput(b.String(), kbQueryMaxChars)), nil
		}
		if len(matches) > limit {
			matches = matches[:limit]
		}
		var b strings.Builder
		b.WriteString(fmt.Sprintf("Found %d matching card(s) for %q:\n", len(matches), q))
		for _, m := range matches {
			b.WriteString(fmt.Sprintf("\n### [%s/%s] %s\n%s\n", m.Doc.Root, m.Doc.RelPath, m.Doc.Title, m.Snippet))
		}
		return actool.Text(truncateKBOutput(b.String(), kbQueryMaxChars)), nil
	})
}

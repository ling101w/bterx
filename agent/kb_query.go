package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	kbQueryMaxResults    = 12
	kbQueryDefaultLimit  = 6
	kbQueryMaxChars      = 3500
	kbQueryMaxFileSz     = 512 * 1024
	kbSmallListThreshold = 30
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

// resolveWordlistsDir returns the standalone read-only wordlists directory (kept
// separate from kb_query full-text docs so dictionaries never pollute reference search).
func resolveWordlistsDir(workDir string) string {
	var candidates []string
	if env := strings.TrimSpace(os.Getenv("ARTEX_WORDLISTS_DIR")); env != "" {
		candidates = append(candidates, env)
	}
	if wd := strings.TrimSpace(workDir); wd != "" {
		candidates = append(candidates,
			filepath.Join(wd, "wordlists"),
			filepath.Join(filepath.Dir(wd), "wordlists"),
		)
	}
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			abs = filepath.Clean(c)
		}
		if st, err := os.Stat(abs); err == nil && st.IsDir() {
			return abs
		}
	}
	return ""
}

func isSkippedKBDir(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	switch strings.ToLower(name) {
	case "node_modules", "__pycache__", "wordlists", "images", "banners", "files":
		return true
	default:
		return false
	}
}

func isKBDocExt(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".md", ".txt", ".yaml", ".yml":
		return true
	default:
		return false
	}
}

type kbFileEntry struct {
	Root    string
	RootDir string
	AbsPath string
	RelPath string
	Size    int64
}

type kbDoc struct {
	Root    string
	AbsPath string
	RelPath string
	Title   string
	Body    string
}

type kbMatch struct {
	Doc     kbDoc
	Score   int
	Snippet string
}

// listKBFiles walks KB directories without reading file bodies, keeping
// discovery fast (<10ms even across thousands of HackTricks/PATT markdown files).
func listKBFiles(dirs []string, category string) []kbFileEntry {
	cat := strings.ToLower(strings.TrimSpace(category))
	var entries []kbFileEntry
	for _, root := range dirs {
		rootBase := filepath.Base(root)
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if path != root && isSkippedKBDir(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if !isKBDocExt(d.Name()) {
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
			if cat != "" && !strings.Contains(strings.ToLower(rootBase+"/"+rel), cat) {
				return nil
			}
			entries = append(entries, kbFileEntry{
				Root:    rootBase,
				RootDir: root,
				AbsPath: path,
				RelPath: rel,
				Size:    info.Size(),
			})
			return nil
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Root != entries[j].Root {
			return entries[i].Root < entries[j].Root
		}
		return entries[i].RelPath < entries[j].RelPath
	})
	return entries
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

// rgContentMatches invokes ripgrep per token (capped at 5 tokens) to quickly
// collect content-matching absolute paths without reading non-matching files.
func rgContentMatches(ctx context.Context, rgBin string, dirs []string, tokens []string) (map[string]int, bool) {
	if rgBin == "" || len(dirs) == 0 || len(tokens) == 0 {
		return nil, false
	}
	tokCap := tokens
	if len(tokCap) > 5 {
		tokCap = tokCap[:5]
	}
	hitCounts := make(map[string]int, 64)
	for _, tok := range tokCap {
		runCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		args := []string{
			"--files-with-matches",
			"--fixed-strings",
			"--ignore-case",
			"--no-messages",
			"--max-filesize", "512K",
			"--glob", "*.md",
			"--glob", "*.txt",
			"--glob", "*.yaml",
			"--glob", "*.yml",
			"--glob", "!**/wordlists/**",
			"--glob", "!**/images/**",
			"--glob", "!**/banners/**",
			"--glob", "!**/files/**",
			"-e", tok,
			"--",
		}
		args = append(args, dirs...)
		cmd := exec.CommandContext(runCtx, rgBin, args...)
		var out bytes.Buffer
		cmd.Stdout = &out
		err := cmd.Run()
		cancel()
		if err != nil {
			// Exit code 1 means "no matches" in rg, which is normal.
			var exitErr *exec.ExitError
			if !strings.Contains(err.Error(), "exit status 1") {
				if !bytes.Equal(out.Bytes(), nil) {
					_ = exitErr
				}
				if runCtx.Err() != nil {
					return nil, false
				}
				if exitErr == nil {
					// Non-exit failure (e.g. binary cannot exec) -> fall back to pure Go.
					if _, ok := err.(*exec.ExitError); !ok {
						return nil, false
					}
				}
			}
		}
		for _, line := range strings.Split(out.String(), "\n") {
			p := strings.TrimSpace(line)
			if p == "" {
				continue
			}
			if abs, aerr := filepath.Abs(p); aerr == nil {
				p = abs
			}
			hitCounts[p]++
		}
	}
	return hitCounts, true
}

func scoreKBPath(entry kbFileEntry, fullPhrase string, tokens []string) int {
	lowerPath := strings.ToLower(entry.Root + "/" + entry.RelPath)
	score := 0
	if fullPhrase != "" && strings.Contains(lowerPath, fullPhrase) {
		score += 20
	}
	matched := 0
	for _, tok := range tokens {
		if strings.Contains(lowerPath, tok) {
			score += 12
			matched++
		}
	}
	if len(tokens) > 1 && matched == len(tokens) {
		score += 10
	}
	return score
}

func scoreKBDocBody(body, title string, tokens []string) int {
	lowerTitle := strings.ToLower(title)
	lowerBody := strings.ToLower(body)
	score := 0
	matchedTokens := 0
	for _, tok := range tokens {
		hit := false
		if strings.Contains(lowerTitle, tok) {
			score += 8
			hit = true
		}
		if c := strings.Count(lowerBody, tok); c > 0 {
			if c > 6 {
				c = 6
			}
			score += c * 2
			hit = true
		}
		if hit {
			matchedTokens++
		}
	}
	if len(tokens) > 1 && matchedTokens == len(tokens) {
		score += 12
	}
	return score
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
	start := bestLine - 2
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

func formatKBListing(entries []kbFileEntry, dirs []string, wordlistsDir string) string {
	var b strings.Builder
	if len(entries) <= kbSmallListThreshold {
		b.WriteString(fmt.Sprintf("Available local knowledge/skill cards (%d):\n", len(entries)))
		for _, e := range entries {
			title := e.RelPath
			if raw, err := os.ReadFile(e.AbsPath); err == nil {
				title = extractKBTitle(string(raw), e.RelPath)
			}
			b.WriteString(fmt.Sprintf("- [%s/%s] %s (path: %s)\n", e.Root, e.RelPath, title, e.AbsPath))
		}
	} else {
		// Group large corpora (HackTricks / PayloadsAllTheThings) by top-level bucket
		// so listing stays compact while surfacing custom cards directly.
		type bucket struct {
			key   string
			count int
		}
		counts := map[string]int{}
		var custom []kbFileEntry
		for _, e := range entries {
			seg := e.RelPath
			if idx := strings.IndexByte(seg, '/'); idx > 0 {
				seg = seg[:idx]
			}
			bk := e.Root + "/" + seg
			counts[bk]++
			if strings.HasPrefix(strings.ToLower(e.RelPath), "custom/") {
				custom = append(custom, e)
			}
		}
		buckets := make([]bucket, 0, len(counts))
		for k, v := range counts {
			buckets = append(buckets, bucket{key: k, count: v})
		}
		sort.Slice(buckets, func(i, j int) bool {
			if buckets[i].count != buckets[j].count {
				return buckets[i].count > buckets[j].count
			}
			return buckets[i].key < buckets[j].key
		})
		b.WriteString(fmt.Sprintf("Offline knowledge corpus (%d docs across %d buckets):\n", len(entries), len(buckets)))
		for _, bk := range buckets {
			b.WriteString(fmt.Sprintf("- %s (%d docs)\n", bk.key, bk.count))
		}
		if len(custom) > 0 {
			b.WriteString("\nCustom quick cards:\n")
			for _, e := range custom {
				b.WriteString(fmt.Sprintf("- [%s/%s] path: %s\n", e.Root, e.RelPath, e.AbsPath))
			}
		}
		for _, d := range dirs {
			fp := filepath.Join(d, "fingerprint", "fingerprints.jsonl")
			if st, err := os.Stat(fp); err == nil && !st.IsDir() {
				b.WriteString(fmt.Sprintf("\nFingerprint dataset: %s (%d KB)\n", fp, st.Size()/1024))
				break
			}
		}
	}
	if wordlistsDir != "" {
		b.WriteString(fmt.Sprintf("\nStandalone wordlists directory (not indexed by kb_query): %s\n", wordlistsDir))
		for _, sub := range []string{"web", "passwords", "usernames"} {
			subDir := filepath.Join(wordlistsDir, sub)
			if items, err := os.ReadDir(subDir); err == nil && len(items) > 0 {
				var names []string
				for _, it := range items {
					if !it.IsDir() {
						names = append(names, it.Name())
					}
				}
				sort.Strings(names)
				if len(names) > 0 {
					b.WriteString(fmt.Sprintf("- %s/: %s\n", sub, strings.Join(names, ", ")))
				}
			}
		}
	}
	b.WriteString("\nSearch with keywords via kb_query(query=\"...\"), then read matched files with read(path, offset, limit).")
	return truncateKBOutput(b.String(), kbQueryMaxChars)
}

func searchKBFiles(ctx context.Context, dirs []string, entries []kbFileEntry, q string, tokens []string, limit int) []kbMatch {
	fullPhrase := strings.ToLower(strings.TrimSpace(q))
	byAbs := make(map[string]kbFileEntry, len(entries))
	for _, e := range entries {
		byAbs[e.AbsPath] = e
	}

	type cand struct {
		entry kbFileEntry
		score int
	}
	candMap := make(map[string]*cand, 32)
	addScore := func(e kbFileEntry, delta int) {
		if delta <= 0 {
			return
		}
		if c, ok := candMap[e.AbsPath]; ok {
			c.score += delta
		} else {
			candMap[e.AbsPath] = &cand{entry: e, score: delta}
		}
	}

	// Stage 1: path/filename matches (CyberPenda pattern: technique names live in paths).
	for _, e := range entries {
		if ps := scoreKBPath(e, fullPhrase, tokens); ps > 0 {
			addScore(e, ps)
		}
	}

	// Stage 2: content matches (rg fast path -> pure-Go fallback).
	rgBin, _ := exec.LookPath("rg")
	if hits, ok := rgContentMatches(ctx, rgBin, dirs, tokens); ok {
		for absPath, tokHits := range hits {
			e, exists := byAbs[absPath]
			if !exists {
				continue
			}
			delta := tokHits * 6
			if len(tokens) > 1 && tokHits >= len(tokens) {
				delta += 12
			}
			addScore(e, delta)
		}
	} else {
		// Pure-Go fallback when rg is unavailable.
		var matches []kbMatch
		for _, e := range entries {
			raw, err := os.ReadFile(e.AbsPath)
			if err != nil {
				continue
			}
			body := string(raw)
			title := extractKBTitle(body, e.RelPath)
			sc := scoreKBPath(e, fullPhrase, tokens) + scoreKBDocBody(body, title, tokens)
			if sc > 0 {
				matches = append(matches, kbMatch{
					Doc: kbDoc{
						Root:    e.Root,
						AbsPath: e.AbsPath,
						RelPath: e.RelPath,
						Title:   title,
						Body:    body,
					},
					Score:   sc,
					Snippet: extractKBSnippet(body, tokens, 480),
				})
			}
		}
		sort.Slice(matches, func(i, j int) bool {
			if matches[i].Score != matches[j].Score {
				return matches[i].Score > matches[j].Score
			}
			return matches[i].Doc.RelPath < matches[j].Doc.RelPath
		})
		if len(matches) > limit {
			matches = matches[:limit]
		}
		return matches
	}

	// Stage 3: lazily read only the top candidate files to refine title/body rank and build previews.
	cands := make([]cand, 0, len(candMap))
	for _, c := range candMap {
		cands = append(cands, *c)
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		if len(cands[i].entry.RelPath) != len(cands[j].entry.RelPath) {
			return len(cands[i].entry.RelPath) < len(cands[j].entry.RelPath)
		}
		return cands[i].entry.RelPath < cands[j].entry.RelPath
	})
	readCap := limit * 3
	if readCap < 18 {
		readCap = 18
	}
	if len(cands) > readCap {
		cands = cands[:readCap]
	}

	matches := make([]kbMatch, 0, len(cands))
	for _, c := range cands {
		raw, err := os.ReadFile(c.entry.AbsPath)
		if err != nil {
			continue
		}
		body := string(raw)
		title := extractKBTitle(body, c.entry.RelPath)
		finalScore := c.score + scoreKBDocBody(body, title, tokens)
		matches = append(matches, kbMatch{
			Doc: kbDoc{
				Root:    c.entry.Root,
				AbsPath: c.entry.AbsPath,
				RelPath: c.entry.RelPath,
				Title:   title,
				Body:    body,
			},
			Score:   finalScore,
			Snippet: extractKBSnippet(body, tokens, 460),
		})
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Score != matches[j].Score {
			return matches[i].Score > matches[j].Score
		}
		return matches[i].Doc.RelPath < matches[j].Doc.RelPath
	})
	if len(matches) > limit {
		matches = matches[:limit]
	}
	return matches
}

// NewKBQueryTool creates a fast two-stage read-only local knowledge/skill search
// tool (rg-accelerated when available, returning absolute paths + focused snippets
// so workers can read full reference sections on demand with zero prompt bloat).
func NewKBQueryTool(workDir string) actool.CoreTool {
	schema := obj(map[string]any{
		"query":    str("Keywords to search in offline knowledge/skills references (empty or '*' lists corpus buckets and wordlists path)."),
		"category": str("Optional path/topic filter substring (e.g. 'hacktricks', 'payloads', 'custom', 'web')."),
		"limit":    intp("Maximum matched documents to return (default 6, max 12)."),
	})
	desc := "Search offline read-only technical references (HackTricks, PayloadsAllTheThings, custom checklists, skills) with path-first ranking. Returns absolute paths + previews; use read(path, offset, limit) on promising matches for full details. Pass '*' to see available buckets and standalone wordlists directory."
	return readTool("kb_query", desc, schema, func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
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
			limit = kbQueryDefaultLimit
		}
		if limit > kbQueryMaxResults {
			limit = kbQueryMaxResults
		}
		dirs := resolveKBDirs(workDir)
		wlDir := resolveWordlistsDir(workDir)
		if len(dirs) == 0 && wlDir == "" {
			return actool.Text("No local knowledge/skills directories found."), nil
		}
		entries := listKBFiles(dirs, in.Category)
		q := strings.TrimSpace(in.Query)
		if q == "" || q == "*" || strings.EqualFold(q, "list") {
			if len(entries) == 0 && wlDir == "" {
				return actool.Text("No matching knowledge cards found."), nil
			}
			return actool.Text(formatKBListing(entries, dirs, wlDir)), nil
		}
		if len(entries) == 0 {
			return actool.Text("No matching knowledge cards found."), nil
		}

		tokens := tokenizeKBQuery(q)
		if len(tokens) == 0 {
			tokens = []string{strings.ToLower(q)}
		}
		matches := searchKBFiles(ctx, dirs, entries, q, tokens, limit)
		if len(matches) == 0 {
			var b strings.Builder
			b.WriteString(fmt.Sprintf("No keyword match for %q.\n", q))
			b.WriteString(formatKBListing(entries, dirs, wlDir))
			return actool.Text(truncateKBOutput(b.String(), kbQueryMaxChars)), nil
		}

		var b strings.Builder
		b.WriteString(fmt.Sprintf("Found %d matching reference(s) for %q:\n", len(matches), q))
		for _, m := range matches {
			b.WriteString(fmt.Sprintf("\n### [%s/%s] %s\npath: %s\n%s\n", m.Doc.Root, m.Doc.RelPath, m.Doc.Title, m.Doc.AbsPath, m.Snippet))
		}
		b.WriteString("\nTip: Matched files are read-only offline references — use read(path, offset, limit) or grep on promising paths for full details.")
		if wlDir != "" {
			b.WriteString("\nWordlists dir: " + wlDir)
		}
		return actool.Text(truncateKBOutput(b.String(), kbQueryMaxChars)), nil
	})
}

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
	Root        string
	AbsPath     string
	RelPath     string
	Title       string
	Body        string
	Frontmatter KBFrontmatter
}

type kbMatch struct {
	Doc     kbDoc
	Score   int
	Snippet string
}

type kbSearchFilter struct {
	Techs   []string
	Signals []string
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

func scoreKBFrontmatter(fm KBFrontmatter, tokens []string, filter kbSearchFilter) (score int, filterMatched bool) {
	if len(filter.Techs) == 0 && len(filter.Signals) == 0 {
		filterMatched = true
	}
	techSet := strings.Join(fm.Techs, " ")
	sigSet := strings.Join(fm.Signals, " ")
	catLow := strings.ToLower(fm.Category)
	idLow := strings.ToLower(fm.ID)
	sumLow := strings.ToLower(fm.Summary)

	if len(filter.Techs) > 0 {
		techHit := false
		for _, want := range filter.Techs {
			if strings.Contains(techSet, want) || strings.Contains(idLow, want) {
				score += 20
				techHit = true
			}
		}
		if techHit {
			filterMatched = true
		}
	}
	if len(filter.Signals) > 0 {
		sigHit := false
		for _, want := range filter.Signals {
			if strings.Contains(sigSet, want) || strings.Contains(sumLow, want) {
				score += 14
				sigHit = true
			}
		}
		if sigHit {
			filterMatched = true
		}
	}

	for _, tok := range tokens {
		if strings.Contains(techSet, tok) {
			score += 14
		}
		if strings.Contains(sigSet, tok) {
			score += 10
		}
		if catLow != "" && strings.Contains(catLow, tok) {
			score += 8
		}
		if sumLow != "" && strings.Contains(sumLow, tok) {
			score += 6
		}
	}
	if score > 0 && fm.IsStructured() {
		score += 6 + fm.Priority
	}
	return score, filterMatched
}

func formatKBListing(entries []kbFileEntry, dirs []string, wordlistsDir string, auth KBScopeAuth) string {
	var b strings.Builder
	allowedEntries := make([]kbFileEntry, 0, len(entries))
	restrictedCount := 0
	fmCache := make(map[string]KBFrontmatter, len(entries))
	bodyCache := make(map[string]string, len(entries))
	for _, e := range entries {
		// Always check frontmatter scope on mechanisms/ or small corpus so
		// cross-project/company restricted cards are never leaked by listing.
		if len(entries) <= kbSmallListThreshold || strings.HasPrefix(strings.ToLower(e.RelPath), "mechanisms/") || strings.HasPrefix(strings.ToLower(e.RelPath), "custom/") {
			if raw, err := os.ReadFile(e.AbsPath); err == nil {
				fm, body := parseKBFrontmatter(string(raw))
				if !auth.Allows(fm) {
					restrictedCount++
					continue
				}
				fmCache[e.AbsPath] = fm
				bodyCache[e.AbsPath] = body
			}
		}
		allowedEntries = append(allowedEntries, e)
	}
	entries = allowedEntries
	if len(entries) <= kbSmallListThreshold {
		b.WriteString(fmt.Sprintf("Available local knowledge/skill cards (%d):\n", len(entries)))
		for _, e := range entries {
			title := e.RelPath
			metaTag := ""
			fm := fmCache[e.AbsPath]
			body := bodyCache[e.AbsPath]
			if fm.Title != "" {
				title = fm.Title
			} else if body != "" {
				title = extractKBTitle(body, e.RelPath)
			}
			if fm.IsStructured() {
				var parts []string
				if len(fm.Techs) > 0 {
					parts = append(parts, "techs:"+strings.Join(fm.Techs, ","))
				}
				if len(fm.Skills) > 0 {
					parts = append(parts, "skills:"+strings.Join(fm.Skills, ","))
				}
				if fm.Scope != "" {
					parts = append(parts, "scope:"+fm.Scope)
				}
				if len(parts) > 0 {
					metaTag = " {" + strings.Join(parts, " | ") + "}"
				}
			}
			b.WriteString(fmt.Sprintf("- [%s/%s] %s%s (path: %s)\n", e.Root, e.RelPath, title, metaTag, e.AbsPath))
		}
	} else {
		// Group large corpora (HackTricks / PayloadsAllTheThings) by top-level bucket
		// so listing stays compact while surfacing mechanism & custom cards directly.
		type bucket struct {
			key   string
			count int
		}
		counts := map[string]int{}
		var mechanisms []kbFileEntry
		var custom []kbFileEntry
		for _, e := range entries {
			seg := e.RelPath
			if idx := strings.IndexByte(seg, '/'); idx > 0 {
				seg = seg[:idx]
			}
			bk := e.Root + "/" + seg
			counts[bk]++
			lowRel := strings.ToLower(e.RelPath)
			if strings.HasPrefix(lowRel, "mechanisms/") && !strings.HasSuffix(lowRel, "/readme.md") {
				mechanisms = append(mechanisms, e)
			} else if strings.HasPrefix(lowRel, "custom/") {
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
		if len(mechanisms) > 0 {
			b.WriteString("\nStructured mechanism & differential cards:\n")
			for _, e := range mechanisms {
				b.WriteString(fmt.Sprintf("- [%s/%s] path: %s\n", e.Root, e.RelPath, e.AbsPath))
			}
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
	if restrictedCount > 0 {
		b.WriteString(fmt.Sprintf("\nScope isolation: %d restricted project/company card(s) omitted (explicit permission required).\n", restrictedCount))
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
	b.WriteString("\nNote: Offline cards are verification hints only (not facts, authorization, or acceptance proof); current observed evidence always takes precedence.")
	b.WriteString("\nSearch with keywords via kb_query(query=\"...\"), then read matched files with read(path, offset, limit).")
	return truncateKBOutput(b.String(), kbQueryMaxChars)
}

func searchKBFiles(ctx context.Context, dirs []string, entries []kbFileEntry, q string, tokens []string, filter kbSearchFilter, auth KBScopeAuth, limit int) ([]kbMatch, int) {
	fullPhrase := strings.ToLower(strings.TrimSpace(q))
	byAbs := make(map[string]kbFileEntry, len(entries))
	for _, e := range entries {
		byAbs[e.AbsPath] = e
	}
	restrictedSkipped := 0

	// Build unified search tokens including explicit tech/signal filters so
	// ripgrep also catches structured mechanism cards cleanly.
	rgTokens := make([]string, 0, len(tokens)+len(filter.Techs)+len(filter.Signals))
	seenTok := map[string]bool{}
	for _, list := range [][]string{tokens, filter.Techs, filter.Signals} {
		for _, t := range list {
			if t == "" || seenTok[t] {
				continue
			}
			seenTok[t] = true
			rgTokens = append(rgTokens, t)
		}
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

	// Always include structured mechanism cards in candidate evaluation when
	// tech/signal filters are specified so frontmatter triggers never miss.
	if len(filter.Techs) > 0 || len(filter.Signals) > 0 {
		for _, e := range entries {
			if strings.HasPrefix(strings.ToLower(e.RelPath), "mechanisms/") {
				addScore(e, 1)
			}
		}
	}

	// Stage 1: path/filename matches (technique names live in paths).
	for _, e := range entries {
		if ps := scoreKBPath(e, fullPhrase, rgTokens); ps > 0 {
			addScore(e, ps)
		}
	}

	// Stage 2: content matches (rg fast path -> pure-Go fallback).
	rgBin, _ := exec.LookPath("rg")
	if hits, ok := rgContentMatches(ctx, rgBin, dirs, rgTokens); ok {
		for absPath, tokHits := range hits {
			e, exists := byAbs[absPath]
			if !exists {
				continue
			}
			delta := tokHits * 6
			if len(rgTokens) > 1 && tokHits >= len(rgTokens) {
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
			fm, body := parseKBFrontmatter(string(raw))
			if !auth.Allows(fm) {
				restrictedSkipped++
				continue
			}
			title := fm.Title
			if title == "" {
				title = extractKBTitle(body, e.RelPath)
			}
			fmScore, filterOK := scoreKBFrontmatter(fm, tokens, filter)
			bodyScore := scoreKBPath(e, fullPhrase, rgTokens) + scoreKBDocBody(body, title, rgTokens)
			sc := fmScore + bodyScore
			if !filterOK && bodyScore == 0 {
				continue
			}
			if (len(filter.Techs) > 0 || len(filter.Signals) > 0) && !filterOK {
				// Allow non-frontmatter docs to match explicit tech/signal filters if body contains them.
				lowAll := strings.ToLower(e.RelPath + " " + title + " " + body)
				matchedAny := false
				for _, t := range append(append([]string{}, filter.Techs...), filter.Signals...) {
					if strings.Contains(lowAll, t) {
						matchedAny = true
						break
					}
				}
				if !matchedAny {
					continue
				}
			}
			if sc > 0 {
				matches = append(matches, kbMatch{
					Doc: kbDoc{
						Root:        e.Root,
						AbsPath:     e.AbsPath,
						RelPath:     e.RelPath,
						Title:       title,
						Body:        body,
						Frontmatter: fm,
					},
					Score:   sc,
					Snippet: extractKBSnippet(body, rgTokens, 480),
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
		return matches, restrictedSkipped
	}

	// Stage 3: lazily read only the top candidate files to refine frontmatter/title/body rank and build previews.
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
	readCap := limit * 4
	if readCap < 24 {
		readCap = 24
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
		fm, body := parseKBFrontmatter(string(raw))
		if !auth.Allows(fm) {
			restrictedSkipped++
			continue
		}
		title := fm.Title
		if title == "" {
			title = extractKBTitle(body, c.entry.RelPath)
		}
		fmScore, filterOK := scoreKBFrontmatter(fm, tokens, filter)
		bodyScore := scoreKBDocBody(body, title, rgTokens)
		if (len(filter.Techs) > 0 || len(filter.Signals) > 0) && !filterOK {
			lowAll := strings.ToLower(c.entry.RelPath + " " + title + " " + body)
			matchedAny := false
			for _, t := range append(append([]string{}, filter.Techs...), filter.Signals...) {
				if strings.Contains(lowAll, t) {
					matchedAny = true
					break
				}
			}
			if !matchedAny {
				continue
			}
		}
		finalScore := c.score + fmScore + bodyScore
		if finalScore <= 1 && fmScore == 0 && bodyScore == 0 {
			continue
		}
		matches = append(matches, kbMatch{
			Doc: kbDoc{
				Root:        c.entry.Root,
				AbsPath:     c.entry.AbsPath,
				RelPath:     c.entry.RelPath,
				Title:       title,
				Body:        body,
				Frontmatter: fm,
			},
			Score:   finalScore,
			Snippet: extractKBSnippet(body, rgTokens, 460),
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
	return matches, restrictedSkipped
}

// NewKBQueryTool creates a generic-scope read-only local knowledge/skill search
// tool (no cross-project/company card access unless explicitly granted via
// NewKBQueryToolWithScope).
func NewKBQueryTool(workDir string) actool.CoreTool {
	return NewKBQueryToolWithScope(workDir, KBScopeAuth{})
}

// NewKBQueryToolWithScope creates a fast two-stage read-only local knowledge
// search tool enforcing explicit KBScopeAuth permissions (cross-project/company
// cards are withheld unless explicitly authorized). Returned cards are always
// framed as verification hints — never facts, authorization, or acceptance proof.
func NewKBQueryToolWithScope(workDir string, auth KBScopeAuth) actool.CoreTool {
	schema := obj(map[string]any{
		"query":    str("Keywords to search in offline mechanism cards, checklists, and skills (empty or '*' lists corpus buckets and wordlists path)."),
		"tech":     str("Optional technology/component filter (comma-separated, e.g. 'nginx,spring' or 'jwt,oidc'); boosts matching mechanism card frontmatter triggers."),
		"signal":   str("Optional observed response/behavior signal filter (comma-separated, e.g. '403,path_prefix' or 'waf,json')."),
		"category": str("Optional path/topic filter substring (e.g. 'mechanisms', 'hacktricks', 'custom', 'skills')."),
		"limit":    intp("Maximum matched documents to return (default 6, max 12)."),
	})
	desc := "On-demand search over offline read-only mechanism/differential cards, checklists, and skills (verification hints only — never facts, authorization, or acceptance proof; current observed evidence always takes precedence). Enforces explicit scope boundaries (cross-project cards require matching permission). Supports optional tech/signal filters. Pass '*' to list available buckets and wordlists directory."
	return readTool("kb_query", desc, schema, func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var in struct {
			Query    string `json:"query"`
			Tech     string `json:"tech"`
			Signal   string `json:"signal"`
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
		filter := kbSearchFilter{
			Techs:   tokenizeKBQuery(in.Tech),
			Signals: tokenizeKBQuery(in.Signal),
		}
		hasFilter := len(filter.Techs) > 0 || len(filter.Signals) > 0
		if !hasFilter && (q == "" || q == "*" || strings.EqualFold(q, "list")) {
			if len(entries) == 0 && wlDir == "" {
				return actool.Text("No matching knowledge cards found."), nil
			}
			return actool.Text(formatKBListing(entries, dirs, wlDir, auth)), nil
		}
		if len(entries) == 0 {
			return actool.Text("No matching knowledge cards found."), nil
		}

		var tokens []string
		if q != "" && q != "*" && !strings.EqualFold(q, "list") {
			tokens = tokenizeKBQuery(q)
			if len(tokens) == 0 {
				tokens = []string{strings.ToLower(q)}
			}
		}
		matches, restrictedSkipped := searchKBFiles(ctx, dirs, entries, q, tokens, filter, auth, limit)
		if len(matches) == 0 {
			var b strings.Builder
			b.WriteString(fmt.Sprintf("No authorized match for query=%q tech=%q signal=%q.\n", q, in.Tech, in.Signal))
			if restrictedSkipped > 0 {
				b.WriteString(fmt.Sprintf("Scope isolation: %d restricted project/company card(s) omitted (explicit permission required).\n", restrictedSkipped))
			}
			b.WriteString(formatKBListing(entries, dirs, wlDir, auth))
			return actool.Text(truncateKBOutput(b.String(), kbQueryMaxChars)), nil
		}

		var b strings.Builder
		b.WriteString("[查证提示 · 当前证据优先] 以下卡片仅为按需查证提示，不是当前目标的事实、授权或验收标准；请核对来源、适用条件与失效条件，以当前实测证据为准。\n")
		b.WriteString(fmt.Sprintf("Found %d matching reference(s)", len(matches)))
		if q != "" {
			b.WriteString(fmt.Sprintf(" for %q", q))
		}
		if in.Tech != "" {
			b.WriteString(fmt.Sprintf(" [tech=%s]", in.Tech))
		}
		if in.Signal != "" {
			b.WriteString(fmt.Sprintf(" [signal=%s]", in.Signal))
		}
		b.WriteString(":\n")
		for _, m := range matches {
			b.WriteString(fmt.Sprintf("\n### [%s/%s] %s\npath: %s\n", m.Doc.Root, m.Doc.RelPath, m.Doc.Title, m.Doc.AbsPath))
			if m.Doc.Frontmatter.IsStructured() {
				var meta []string
				if m.Doc.Frontmatter.ID != "" {
					meta = append(meta, "id="+m.Doc.Frontmatter.ID)
				}
				scopeLabel := m.Doc.Frontmatter.Scope
				if scopeLabel == "" {
					scopeLabel = "generic"
				}
				meta = append(meta, "scope="+scopeLabel)
				if len(m.Doc.Frontmatter.Techs) > 0 {
					meta = append(meta, "techs="+strings.Join(m.Doc.Frontmatter.Techs, ","))
				}
				if len(m.Doc.Frontmatter.Signals) > 0 {
					meta = append(meta, "signals="+strings.Join(m.Doc.Frontmatter.Signals, ","))
				}
				if len(m.Doc.Frontmatter.Skills) > 0 {
					meta = append(meta, "skills="+strings.Join(m.Doc.Frontmatter.Skills, ","))
				}
				if len(meta) > 0 {
					b.WriteString("meta: " + strings.Join(meta, " | ") + "\n")
				}
				if m.Doc.Frontmatter.Source != "" {
					b.WriteString("source: " + m.Doc.Frontmatter.Source + "\n")
				}
				if m.Doc.Frontmatter.ApplicableWhen != "" {
					b.WriteString("applicable_when: " + m.Doc.Frontmatter.ApplicableWhen + "\n")
				}
				if m.Doc.Frontmatter.InvalidationConditions != "" {
					b.WriteString("invalidation_conditions: " + m.Doc.Frontmatter.InvalidationConditions + "\n")
				}
				if m.Doc.Frontmatter.Summary != "" {
					b.WriteString("summary: " + m.Doc.Frontmatter.Summary + "\n")
				}
			}
			b.WriteString(m.Snippet + "\n")
		}
		if restrictedSkipped > 0 {
			b.WriteString(fmt.Sprintf("\nScope isolation: %d restricted project/company card(s) omitted.", restrictedSkipped))
		}
		b.WriteString("\nTip: Matched files are read-only verification hints — use read(path, offset, limit) for details and verify against live target evidence.")
		if wlDir != "" {
			b.WriteString("\nWordlists dir: " + wlDir)
		}
		return actool.Text(truncateKBOutput(b.String(), kbQueryMaxChars)), nil
	})
}

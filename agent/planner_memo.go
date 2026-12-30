package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	plannerMemoFileName      = "PLANNER_MEMO.md"
	plannerMemoMaxRunes      = 1000
	plannerMemoMaxBytes      = 4000
	plannerSharedIndexMaxBty = 320
)

var (
	plannerMemoLocks sync.Map // clean file path -> *sync.Mutex
	plannerMemoTagRe = regexp.MustCompile(`(?is)<planner_memo>\s*(.*?)\s*</planner_memo>`)
)

func lockPlannerMemoPath(path string) func() {
	clean := filepath.Clean(path)
	v, _ := plannerMemoLocks.LoadOrStore(clean, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func plannerMemoPath(taskDir string) string {
	return filepath.Join(taskDir, plannerMemoFileName)
}

// LoadPlannerMemo reads the latest rolling Planner handoff memo from taskDir.
// Missing files return "", nil.
func LoadPlannerMemo(taskDir string) (string, error) {
	if strings.TrimSpace(taskDir) == "" {
		return "", nil
	}
	p := plannerMemoPath(taskDir)
	unlock := lockPlannerMemoPath(p)
	defer unlock()
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// SavePlannerMemo atomically persists a bounded rolling Planner handoff memo.
func SavePlannerMemo(taskDir, memo string) error {
	if strings.TrimSpace(taskDir) == "" {
		return nil
	}
	cleaned := normalizePlannerMemo(memo)
	p := plannerMemoPath(taskDir)
	unlock := lockPlannerMemoPath(p)
	defer unlock()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(cleaned), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func normalizePlannerMemo(memo string) string {
	s := strings.TrimSpace(strings.ReplaceAll(memo, "\r\n", "\n"))
	if s == "" {
		return ""
	}
	if r := []rune(s); len(r) > plannerMemoMaxRunes {
		s = string(r[:plannerMemoMaxRunes]) + "…"
	}
	if len(s) > plannerMemoMaxBytes {
		s = truncateBytesUTF8(s, plannerMemoMaxBytes-3) + "..."
	}
	return strings.TrimSpace(s)
}

// ExtractPlannerMemo extracts the optional <planner_memo>...</planner_memo>
// handoff block from Planner's final assistant reply. Returns ("", false) when
// absent or explicitly marked UNCHANGED so silent NO_CHANGE rounds preserve the
// previous memo intact.
func ExtractPlannerMemo(finalText string) (string, bool) {
	if strings.TrimSpace(finalText) == "" {
		return "", false
	}
	matches := plannerMemoTagRe.FindAllStringSubmatch(finalText, -1)
	if len(matches) == 0 {
		return "", false
	}
	// If multiple blocks appeared, take the last (most up-to-date) one.
	body := strings.TrimSpace(matches[len(matches)-1][1])
	if body == "" {
		return "", false
	}
	low := strings.ToLower(body)
	if low == "unchanged" || low == "no_change" || low == "无变化" || low == "同上" {
		return "", false
	}
	return normalizePlannerMemo(body), true
}

// MemoParkedEntry represents one parked branch parsed from a rolling memo line:
//
//	PARKED: <target> | <path/checkpoint> | <revisit_condition1, condition2>
type MemoParkedEntry struct {
	TargetID         string
	Path             string
	RevisitCondition string
}

// ParseMemoParkedEntries extracts PARKED lines from a rolling Planner memo.
func ParseMemoParkedEntries(memo string) []MemoParkedEntry {
	if strings.TrimSpace(memo) == "" {
		return nil
	}
	var out []MemoParkedEntry
	for _, rawLine := range strings.Split(strings.ReplaceAll(memo, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		line = strings.TrimLeft(line, "-*•· ")
		if line == "" {
			continue
		}
		upper := strings.ToUpper(line)
		var rest string
		switch {
		case strings.HasPrefix(upper, "PARKED:"):
			rest = strings.TrimSpace(line[len("PARKED:"):])
		case strings.HasPrefix(upper, "PARKED："):
			rest = strings.TrimSpace(line[len("PARKED："):])
		case strings.HasPrefix(line, "挂起:") || strings.HasPrefix(line, "挂起："):
			rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "挂起:"), "挂起："))
		default:
			continue
		}
		if rest == "" {
			continue
		}
		parts := strings.Split(rest, "|")
		if len(parts) < 2 {
			continue
		}
		target := strings.TrimSpace(parts[0])
		if target == "" {
			continue
		}
		var path, cond string
		if len(parts) == 2 {
			path = target
			cond = strings.TrimSpace(parts[1])
		} else {
			path = strings.TrimSpace(parts[1])
			cond = strings.TrimSpace(strings.Join(parts[2:], " | "))
		}
		// Strip optional "need:" / "条件:" prefix from condition segment.
		for _, pfx := range []string{"need:", "need：", "条件:", "条件：", "revisit:", "revisit："} {
			if strings.HasPrefix(strings.ToLower(cond), pfx) {
				cond = strings.TrimSpace(cond[len(pfx):])
				break
			}
		}
		if cond == "" {
			continue
		}
		if path == "" {
			path = target
		}
		out = append(out, MemoParkedEntry{
			TargetID:         target,
			Path:             path,
			RevisitCondition: cond,
		})
	}
	return out
}

// MatchMemoParkedConditions checks whether factText satisfies any PARKED entry
// in a rolling Planner memo.
func MatchMemoParkedConditions(memo, factText string) []MemoParkedEntry {
	low := strings.ToLower(strings.TrimSpace(factText))
	if low == "" || strings.TrimSpace(memo) == "" {
		return nil
	}
	entries := ParseMemoParkedEntries(memo)
	var hits []MemoParkedEntry
	for _, e := range entries {
		cond := strings.ToLower(strings.TrimSpace(e.RevisitCondition))
		if cond != "" && matchRevisitConditionText(cond, low) {
			hits = append(hits, e)
		}
	}
	return hits
}

// MatchTaskParkedConditions checks newly persisted fact text against the
// rolling PLANNER_MEMO.md, returning deduplicated wakeup hits.
func MatchTaskParkedConditions(taskDir, factText string) []MemoParkedEntry {
	if strings.TrimSpace(taskDir) == "" || strings.TrimSpace(factText) == "" {
		return nil
	}
	seen := map[string]bool{}
	var hits []MemoParkedEntry
	add := func(e MemoParkedEntry) {
		key := strings.ToLower(e.TargetID + "\x00" + e.Path)
		if seen[key] {
			return
		}
		seen[key] = true
		hits = append(hits, e)
	}
	if memo, err := LoadPlannerMemo(taskDir); err == nil && memo != "" {
		for _, h := range MatchMemoParkedConditions(memo, factText) {
			add(h)
		}
	}
	return hits
}

func matchRevisitConditionText(cond, factLow string) bool {
	parts := strings.FieldsFunc(cond, func(r rune) bool {
		switch r {
		case '/', '|', ',', ';', '，', '；', '、', ' ', '\t', '\n':
			return true
		}
		return false
	})
	aliases := map[string][]string{
		"valid_session":  {"cookie", "session", "bearer", "jwt", "token", "登录成功", "有效会话", "凭据"},
		"second_account": {"账号b", "user_b", "second account", "双账号", "测试账号", "多账号"},
		"internal_ssrf":  {"ssrf", "内网", "127.0.0.1", "169.254", "metadata", "url fetch"},
		"source_leak":    {"源码", ".git", "source map", ".map", "反编译", "leak", "js bundle"},
		"waf_bypass":     {"waf", "绕过", "bypass"},
	}
	for _, tok := range parts {
		tok = strings.TrimSpace(tok)
		if len([]rune(tok)) < 2 {
			continue
		}
		if strings.Contains(factLow, tok) {
			return true
		}
		if alts, ok := aliases[tok]; ok {
			for _, a := range alts {
				if strings.Contains(factLow, a) {
					return true
				}
			}
		}
	}
	return false
}

// BuildSharedIndex scans shared_tools/ and skills/ under taskDir and workDir
// and returns a concise single-line directory index (empty when absent).
func BuildSharedIndex(workDir, taskDir string) string {
	listNames := func(dirs ...string) []string {
		seen := map[string]bool{}
		var names []string
		for _, dir := range dirs {
			if strings.TrimSpace(dir) == "" {
				continue
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				name := e.Name()
				if strings.HasPrefix(name, ".") || seen[name] {
					continue
				}
				seen[name] = true
				names = append(names, name)
			}
		}
		sort.Strings(names)
		return names
	}
	var toolDirs, skillDirs []string
	if taskDir != "" {
		toolDirs = append(toolDirs, filepath.Join(taskDir, "shared_tools"))
		skillDirs = append(skillDirs, filepath.Join(taskDir, "skills"))
	}
	if workDir != "" && filepath.Clean(workDir) != filepath.Clean(taskDir) {
		toolDirs = append(toolDirs, filepath.Join(workDir, "shared_tools"))
		skillDirs = append(skillDirs, filepath.Join(workDir, "skills"))
	}
	tools := listNames(toolDirs...)
	if taskDir != "" {
		if info, err := os.Stat(filepath.Join(taskDir, "asset_inventory.md")); err == nil && !info.IsDir() {
			tools = append(tools, "asset_inventory.md")
			sort.Strings(tools)
		}
	}
	skills := listNames(skillDirs...)
	var parts []string
	if len(tools) > 0 {
		parts = append(parts, "shared_tools:["+strings.Join(tools, ",")+"]")
	}
	if len(skills) > 0 {
		parts = append(parts, "skills:["+strings.Join(skills, ",")+"]")
	}
	if len(parts) == 0 {
		return ""
	}
	idx := strings.Join(parts, " ")
	if len(idx) > plannerSharedIndexMaxBty {
		idx = truncateBytesUTF8(idx, plannerSharedIndexMaxBty-3) + "..."
	}
	return idx
}

func truncateBytesUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	b := maxBytes
	for b > 0 && !utf8.RuneStart(s[b]) {
		b--
	}
	return s[:b]
}

// renderPlannerMemoTail formats the rolling Planner handoff memo (plus optional
// shared_index) for injection at the tail of Planner's per-round user input.
func renderPlannerMemoTail(memo, sharedIndex string) string {
	var b strings.Builder
	if strings.TrimSpace(memo) == "" {
		b.WriteString("\n[PLANNER_MEMO] （空）\n")
	} else {
		b.WriteString("\n[PLANNER_MEMO]（仅保留上轮要点 + 本轮动作 + PARKED；客观事实以 graph_overview 为准）\n")
		b.WriteString(strings.TrimSpace(memo))
		b.WriteByte('\n')
	}
	if strings.TrimSpace(sharedIndex) != "" {
		b.WriteString("SHARED: " + strings.TrimSpace(sharedIndex) + "\n")
	}
	b.WriteString("（有变化时在回复末用 <planner_memo>...</planner_memo> 覆写 ≤500 字，固定精简三块：① 上轮要点 ② 本轮动作 ③ `PARKED: target | 断点 | 唤醒词1, 唤醒词2`，禁反复复述早期历史；无变化不输出，自动沿用。）")
	return b.String()
}

// PersistPlannerMemoFromReply extracts any <planner_memo> block from finalText
// and saves it to taskDir. No-op when absent or UNCHANGED.
func PersistPlannerMemoFromReply(taskDir, finalText string) (bool, error) {
	memo, ok := ExtractPlannerMemo(finalText)
	if !ok {
		return false, nil
	}
	if err := SavePlannerMemo(taskDir, memo); err != nil {
		return false, fmt.Errorf("save planner memo: %w", err)
	}
	return true, nil
}

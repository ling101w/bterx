package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

const (
	plannerMemoFileName = "PLANNER_MEMO.md"
	plannerMemoMaxRunes = 900
	plannerMemoMaxBytes = 3200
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

// MatchTaskParkedConditions checks newly persisted fact text against both the
// rolling PLANNER_MEMO.md and (for backward compatibility with legacy tasks)
// PLAYBOOK.json, returning deduplicated wakeup hits.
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
	if pb, err := LoadPlaybook(taskDir); err == nil {
		for _, h := range MatchParkedRevisitConditions(pb, factText) {
			add(MemoParkedEntry{
				TargetID:         h.TargetID,
				Path:             h.Path,
				RevisitCondition: h.RevisitCondition,
			})
		}
	}
	return hits
}

// renderPlannerMemoTail formats the rolling Planner handoff memo (plus optional
// shared_index) for injection at the tail of Planner's per-round user input.
func renderPlannerMemoTail(memo, sharedIndex string) string {
	var b strings.Builder
	if strings.TrimSpace(memo) == "" {
		b.WriteString("\n[PLANNER_MEMO] （空）\n")
	} else {
		b.WriteString("\n[PLANNER_MEMO]（上轮战略备忘；客观事实以 graph_overview 为准）\n")
		b.WriteString(strings.TrimSpace(memo))
		b.WriteByte('\n')
	}
	if strings.TrimSpace(sharedIndex) != "" {
		b.WriteString("SHARED: " + strings.TrimSpace(sharedIndex) + "\n")
	}
	b.WriteString("（仅当主线/全局踩坑/挂起项变化时，在本轮回复末尾用 <planner_memo>...</planner_memo> 基于最新 graph_overview 覆写 ≤600 字；挂起格式：`PARKED: target | 路径断点 | 唤醒词1, 唤醒词2`；无变化不必输出，自动沿用。）")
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

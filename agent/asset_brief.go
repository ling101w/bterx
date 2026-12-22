package agent

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
)

const (
	assetBriefDirName        = "briefs"
	assetBriefMaxBytes       = 12 * 1024 // 12KB hard tail-preserving cap per asset
	assetBriefInjectMaxRunes = 3000      // max total runes injected into Worker launch input
	assetBriefMaxReadAssets  = 3         // inject at most 3 anchored asset briefs per intent
	assetBriefMaxWriteAssets = 8         // skip broad sweep intents anchoring >8 assets
	assetBriefTruncPrefix    = "...[早期轮次已截断]\n"
)

var assetBriefLocks sync.Map // clean file path -> *sync.Mutex
var assetBriefZone = time.FixedZone("UTC+8", 8*3600)

func lockAssetBriefPath(path string) func() {
	clean := filepath.Clean(path)
	v, _ := assetBriefLocks.LoadOrStore(clean, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func assetBriefPath(taskDir string, assetID int64) string {
	if strings.TrimSpace(taskDir) == "" || assetID <= 0 {
		return ""
	}
	return filepath.Join(taskDir, assetBriefDirName, fmt.Sprintf("asset_%d.md", assetID))
}

// LoadAssetBrief reads <taskDir>/briefs/asset_<assetID>.md.
// Missing files return "", nil.
func LoadAssetBrief(taskDir string, assetID int64) (string, error) {
	p := assetBriefPath(taskDir, assetID)
	if p == "" {
		return "", nil
	}
	unlock := lockAssetBriefPath(p)
	defer unlock()
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	return string(raw), nil
}

// AppendAssetBrief appends one round summary section to
// <taskDir>/briefs/asset_<assetID>.md with per-path locking, atomic rename,
// and a 12KB tail-preserving cap so recent rounds are never truncated away.
func AppendAssetBrief(taskDir string, assetID, intentID int64, round int, heading, body string) error {
	p := assetBriefPath(taskDir, assetID)
	body = strings.TrimSpace(body)
	if p == "" || body == "" {
		return nil
	}
	if round < 1 {
		round = 1
	}
	heading = strings.TrimSpace(heading)
	if heading == "" {
		heading = "阶段推进记录"
	}
	stamp := time.Now().In(assetBriefZone).Format("01-02 15:04")
	var entry strings.Builder
	if intentID > 0 {
		fmt.Fprintf(&entry, "## Round %d · Intent #%d (%s) — %s\n", round, intentID, stamp, heading)
	} else {
		fmt.Fprintf(&entry, "## Round %d (%s) — %s\n", round, stamp, heading)
	}
	entry.WriteString(body)
	entry.WriteString("\n")

	unlock := lockAssetBriefPath(p)
	defer unlock()

	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	existing := ""
	if raw, err := os.ReadFile(p); err == nil {
		existing = strings.TrimRight(string(raw), "\r\n")
	} else if !os.IsNotExist(err) {
		return err
	}
	combined := entry.String()
	if existing != "" {
		combined = existing + "\n\n" + combined
	}
	combined = capTailBytes(combined, assetBriefMaxBytes, assetBriefTruncPrefix)

	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(combined), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// capTailBytes preserves the newest tail of s so len(out) <= maxBytes without
// splitting multi-byte UTF-8 runes. When trimming occurs, it aligns to the next
// newline when possible and prepends prefix.
func capTailBytes(s string, maxBytes int, prefix string) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	budget := maxBytes - len(prefix)
	if budget <= 0 {
		return prefix[:min(len(prefix), maxBytes)]
	}
	start := len(s) - budget
	if start < 0 {
		start = 0
	}
	// Advance past UTF-8 continuation bytes so we start on a rune boundary.
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	tail := s[start:]
	// Prefer starting on a clean line boundary if a newline appears within the
	// first quarter of the tail.
	if idx := strings.IndexByte(tail, '\n'); idx >= 0 && idx < len(tail)/4 {
		tail = tail[idx+1:]
	}
	return prefix + tail
}

func dedupPositiveIDs(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[int64]bool, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// CountPriorAssetRounds counts completed/settled prior intents in ts that share
// at least one target asset ID with assetIDs (excluding intent itself).
func CountPriorAssetRounds(ts *db.ExplorationStore, intent *db.Node, assetIDs []int64) int {
	if ts == nil {
		return 0
	}
	targetIDs := dedupPositiveIDs(assetIDs)
	if len(targetIDs) == 0 && intent != nil && intent.ID > 0 {
		if m, err := ts.NodeAssets([]int64{intent.ID}); err == nil {
			targetIDs = dedupPositiveIDs(m[intent.ID])
		}
	}
	if len(targetIDs) == 0 {
		return 0
	}
	targetSet := make(map[int64]bool, len(targetIDs))
	for _, id := range targetIDs {
		targetSet[id] = true
	}

	intents, err := ts.ListByKind("intent", 200)
	if err != nil || len(intents) == 0 {
		return 0
	}
	var cands []*db.Node
	candIDs := make([]int64, 0, len(intents))
	for _, n := range intents {
		if n == nil || (intent != nil && n.ID == intent.ID) {
			continue
		}
		switch n.State {
		case "done", "exhausted", "stopped", "blocked":
			cands = append(cands, n)
			candIDs = append(candIDs, n.ID)
		}
	}
	if len(cands) == 0 {
		return 0
	}
	anchors, _ := ts.NodeAssets(candIDs)
	count := 0
	for _, n := range cands {
		matched := false
		for _, aid := range intentAssetIDs(n) {
			if targetSet[aid] {
				matched = true
				break
			}
		}
		if !matched {
			for _, aid := range anchors[n.ID] {
				if targetSet[aid] {
					matched = true
					break
				}
			}
		}
		if matched {
			count++
		}
	}
	return count
}

// RenderAssetPivotDirective returns the trusted system-level round >= 2 pivot
// discipline block when an asset is entering its second or later exploration
// round. Returns "" on round <= 1.
func RenderAssetPivotDirective(round int) string {
	if round < 2 {
		return ""
	}
	return fmt.Sprintf(
		"\n\n【第 %d 轮换面纪律（同资产非首轮）】\n"+
			"本资产此前已完成 %d 轮探索。严禁原样复跑上一轮常规指纹/同路径扫测或重复简报中已验证失败的相同请求；"+
			"优先切入正交新面：未测隐藏 JS/API 路由、换账号/低权限越权与 IDOR、换参数位置/Content-Type/HTTP 方法或协议头、业务逻辑状态机与二阶链路（若持有新凭据或新绕过手法可对旧接口定向复核）。",
		round, round-1,
	)
}

// RenderAssetBriefsExcerpt loads tail-preserved markdown excerpts for up to 3
// anchored assets within maxRunes total runes. Returns "" if no brief exists.
func RenderAssetBriefsExcerpt(taskDir string, assetIDs []int64, maxRunes int) string {
	ids := dedupPositiveIDs(assetIDs)
	if strings.TrimSpace(taskDir) == "" || len(ids) == 0 {
		return ""
	}
	if maxRunes <= 0 {
		maxRunes = assetBriefInjectMaxRunes
	}
	if len(ids) > assetBriefMaxReadAssets {
		ids = ids[:assetBriefMaxReadAssets]
	}
	type briefEntry struct {
		id   int64
		text string
	}
	var loaded []briefEntry
	for _, id := range ids {
		txt, err := LoadAssetBrief(taskDir, id)
		if err != nil {
			continue
		}
		txt = strings.TrimSpace(txt)
		if txt != "" {
			loaded = append(loaded, briefEntry{id: id, text: txt})
		}
	}
	if len(loaded) == 0 {
		return ""
	}
	perAssetBudget := maxRunes / len(loaded)
	if perAssetBudget < 400 {
		perAssetBudget = 400
	}
	var sb strings.Builder
	for i, item := range loaded {
		if i > 0 {
			sb.WriteString("\n\n")
		}
		fmt.Fprintf(&sb, "### Asset #%d 历史轮次简报\n", item.id)
		sb.WriteString(tailRunes(item.text, perAssetBudget))
	}
	return tailRunes(sb.String(), maxRunes)
}

// RenderAssetBriefsBlock combines the round >= 2 pivot directive (when
// applicable) with per-asset brief excerpts. Useful for standalone rendering
// and testing.
func RenderAssetBriefsBlock(taskDir string, assetIDs []int64, round int) string {
	pivot := strings.TrimSpace(RenderAssetPivotDirective(round))
	excerpt := strings.TrimSpace(RenderAssetBriefsExcerpt(taskDir, assetIDs, assetBriefInjectMaxRunes))
	if pivot == "" && excerpt == "" {
		return ""
	}
	var sb strings.Builder
	if pivot != "" {
		sb.WriteString(pivot)
	}
	if excerpt != "" {
		if sb.Len() > 0 {
			sb.WriteString("\n\n")
		}
		sb.WriteString(excerpt)
	}
	return sb.String()
}

func tailRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	prefix := []rune("...[较早记录省略]\n")
	if maxRunes <= len(prefix)+8 {
		return string(r[len(r)-maxRunes:])
	}
	tail := string(r[len(r)-(maxRunes-len(prefix)):])
	if idx := strings.IndexByte(tail, '\n'); idx >= 0 && idx < len(tail)/4 {
		tail = tail[idx+1:]
	}
	return string(prefix) + tail
}

// RecordIntentAssetBriefs synthesizes a deterministic round handoff from the
// intent's yielded findings/facts, optional final text fallback, and run artifacts,
// and appends it to each anchored asset's <taskDir>/briefs/asset_<id>.md file.
func RecordIntentAssetBriefs(taskDir string, ts *db.ExplorationStore, intent *db.Node, assetIDs []int64, round int, runDir string, reason harness.TerminalReason, runErr error, finalSummary ...string) {
	if strings.TrimSpace(taskDir) == "" || intent == nil || intent.ID <= 0 {
		return
	}
	ids := dedupPositiveIDs(assetIDs)
	if len(ids) == 0 && ts != nil {
		if m, err := ts.NodeAssets([]int64{intent.ID}); err == nil {
			ids = dedupPositiveIDs(m[intent.ID])
		}
	}
	// Skip unanchored intents or broad multi-asset sweep intents to keep
	// per-asset briefs focused and high-signal.
	if len(ids) == 0 || len(ids) > assetBriefMaxWriteAssets {
		return
	}

	var findings []*db.Node
	var facts []*db.Node
	if ts != nil {
		if edges, err := ts.EdgesTouching([]int64{intent.ID}); err == nil {
			seenNode := make(map[int64]bool)
			var childIDs []int64
			for _, e := range edges {
				if e.Rel == db.RelYields && e.From == intent.ID && e.To > 0 && !seenNode[e.To] {
					seenNode[e.To] = true
					childIDs = append(childIDs, e.To)
				}
			}
			sort.Slice(childIDs, func(i, j int) bool { return childIDs[i] < childIDs[j] })
			for _, nid := range childIDs {
				n, err := ts.GetNode(nid)
				if err != nil || n == nil || n.State == "retracted" {
					continue
				}
				switch n.Kind {
				case "finding":
					findings = append(findings, n)
				case "fact":
					if !isAssetTriagePayload(n.Payload) {
						facts = append(facts, n)
					}
				}
			}
		}
	}

	wp, _ := LoadWorkpad(runDir)
	hasWP := WorkpadIsSubstantive(wp)
	diskFiles := listRunDirArtifacts(runDir, 6)
	summaryText := ""
	if len(finalSummary) > 0 {
		summaryText = compactBriefSummary(finalSummary[0], 420)
	}
	// Avoid polluting asset briefs if an intent errored/cancelled immediately
	// before producing any graph writes, disk artifacts, summary text, or legacy workpad state.
	if len(findings) == 0 && len(facts) == 0 && !hasWP && len(diskFiles) == 0 && summaryText == "" && runErr != nil {
		return
	}

	var body strings.Builder
	if len(findings) > 0 {
		body.WriteString("### 确认发现\n")
		limit := min(len(findings), 6)
		for _, n := range findings[len(findings)-limit:] {
			var p struct {
				Summary  string `json:"summary"`
				Title    string `json:"title"`
				Severity string `json:"severity"`
			}
			_ = json.Unmarshal(n.Payload, &p)
			label := strings.TrimSpace(p.Summary)
			if label == "" {
				label = strings.TrimSpace(p.Title)
			}
			if label == "" {
				label = firstLine(string(n.Payload), 160)
			}
			if p.Severity != "" {
				fmt.Fprintf(&body, "- #%d [%s] %s\n", n.ID, p.Severity, firstLine(label, 180))
			} else {
				fmt.Fprintf(&body, "- #%d %s\n", n.ID, firstLine(label, 180))
			}
		}
	}
	if len(facts) > 0 {
		body.WriteString("### 关键事实与边界\n")
		limit := min(len(facts), 8)
		for _, n := range facts[len(facts)-limit:] {
			var p struct {
				Summary    string `json:"summary"`
				Confidence string `json:"confidence"`
			}
			_ = json.Unmarshal(n.Payload, &p)
			label := strings.TrimSpace(p.Summary)
			if label == "" {
				label = firstLine(string(n.Payload), 160)
			}
			conf := strings.TrimSpace(p.Confidence)
			if conf == "" {
				conf = "observed"
			}
			fmt.Fprintf(&body, "- #%d [%s] %s\n", n.ID, conf, firstLine(label, 180))
		}
	}
	if hasWP {
		if st := strings.TrimSpace(wp.Stage); st != "" {
			fmt.Fprintf(&body, "- 阶段: %s\n", firstLine(st, 140))
		}
		if len(wp.DeadEnds) > 0 {
			body.WriteString("### 本轮已试窄边界（勿原样复跑）\n")
			for i, de := range wp.DeadEnds {
				if i >= 6 {
					break
				}
				if s := strings.TrimSpace(de); s != "" {
					fmt.Fprintf(&body, "- %s\n", firstLine(s, 180))
				}
			}
		}
		if len(wp.NextActions) > 0 {
			body.WriteString("### 留给下轮的线索\n")
			for i, na := range wp.NextActions {
				if i >= 4 {
					break
				}
				if s := strings.TrimSpace(na); s != "" {
					fmt.Fprintf(&body, "- %s\n", firstLine(s, 180))
				}
			}
		}
		if len(wp.Artifacts) > 0 {
			body.WriteString("### 本轮目录产物 (i" + strconv.FormatInt(intent.ID, 10) + "/)\n")
			for i, a := range wp.Artifacts {
				if i >= 4 {
					break
				}
				if strings.TrimSpace(a.Path) != "" {
					fmt.Fprintf(&body, "- `%s`: %s\n", strings.TrimSpace(a.Path), firstLine(a.Note, 120))
				}
			}
		}
	}
	if (!hasWP || len(wp.Artifacts) == 0) && len(diskFiles) > 0 {
		body.WriteString("### 本轮目录产物 (i" + strconv.FormatInt(intent.ID, 10) + "/)\n")
		for _, f := range diskFiles {
			fmt.Fprintf(&body, "- `%s`\n", f)
		}
	}
	if len(findings) == 0 && len(facts) == 0 && summaryText != "" {
		body.WriteString("### 本轮退场摘要（未落库兜底）\n")
		fmt.Fprintf(&body, "- %s\n", summaryText)
	}
	if body.Len() == 0 {
		rLabel := string(reason)
		if rLabel == "" {
			rLabel = "finished"
		}
		if reason == harness.ReasonTimeout || reason == harness.ReasonMaxTurns || reason == harness.ReasonAbortedStreaming {
			fmt.Fprintf(&body, "- 本轮未写回新事实/发现（退出原因: %s）；可能因超时或中断未能落库，请先核对终端轨迹与目录产物再决定继续深入或换面。\n", rLabel)
		} else {
			fmt.Fprintf(&body, "- 本轮结束但未写回新事实/发现（退出原因: %s）；请先核对终端轨迹确认覆盖边界后再决定下步方向。\n", rLabel)
		}
	}

	heading := firstLine(strings.TrimSpace(intentSummaryText(intent)), 90)
	if heading == "" {
		heading = "意图执行"
	}
	if reason != "" {
		heading += " [" + string(reason) + "]"
	}
	for _, aid := range ids {
		if err := AppendAssetBrief(taskDir, aid, intent.ID, round, heading, body.String()); err != nil {
			log.Printf("[asset-brief] append asset=%d intent=%d: %v", aid, intent.ID, err)
		}
	}
}

func compactBriefSummary(raw string, maxRunes int) string {
	s := strings.TrimSpace(raw)
	if s == "" || maxRunes <= 0 {
		return ""
	}
	lines := strings.Split(s, "\n")
	parts := make([]string, 0, len(lines))
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			parts = append(parts, ln)
		}
	}
	joined := strings.Join(parts, " | ")
	if runes := []rune(joined); len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "…"
	}
	return joined
}

func listRunDirArtifacts(runDir string, limit int) []string {
	if strings.TrimSpace(runDir) == "" || limit <= 0 {
		return nil
	}
	entries, err := os.ReadDir(runDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || strings.EqualFold(name, workpadFileName) || name == "cmd-output" {
			continue
		}
		if info, err := e.Info(); err == nil {
			if e.IsDir() {
				out = append(out, name+"/")
			} else {
				out = append(out, fmt.Sprintf("%s (%dB)", name, info.Size()))
			}
		}
		if len(out) >= limit {
			break
		}
	}
	return out
}

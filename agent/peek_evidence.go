package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"zhixu/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	peekEvidenceDefaultMaxBytes = 8192
	peekEvidenceHardMaxBytes    = 16384
)

// PeekEvidenceResult is a bounded primary-evidence view of one intent or fact,
// grounded in real host-persisted tool executions, .tool-results/ artifacts,
// briefs, and Pi session logs (not solely model subjective summaries).
type PeekEvidenceResult struct {
	TargetRef        string               `json:"target_ref"`
	ResolvedNodeID   int64                `json:"resolved_node_id,omitempty"`
	ResolvedNodeKind string               `json:"resolved_node_kind,omitempty"`
	IntentID         int64                `json:"intent_id,omitempty"`
	NodeSummary      string               `json:"node_summary,omitempty"`
	NodeState        string               `json:"node_state,omitempty"`
	Provenance       string               `json:"evidence_provenance,omitempty"`
	ToolResults      []PeekToolRecord     `json:"tool_results,omitempty"`
	Artifacts        []PeekArtifactRecord `json:"artifacts,omitempty"`
	BriefExcerpt     string               `json:"brief_excerpt,omitempty"`
	Truncated        bool                 `json:"truncated,omitempty"`
}

// PeekToolRecord summarizes one real non-summary tool invocation from DB activity
// or Pi session.jsonl.
type PeekToolRecord struct {
	ActivityID int64  `json:"activity_id,omitempty"`
	Tool       string `json:"tool"`
	IsError    bool   `json:"is_error,omitempty"`
	Summary    string `json:"summary,omitempty"`
	Output     string `json:"output,omitempty"`
}

// PeekArtifactRecord holds a bounded excerpt of a host-persisted .tool-results file.
type PeekArtifactRecord struct {
	ID      string `json:"id,omitempty"`
	Path    string `json:"path"`
	Bytes   int64  `json:"bytes"`
	Excerpt string `json:"excerpt"`
}

func parsePeekTargetID(raw string) int64 {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "#")
	for _, p := range []string{"intent#", "intent_", "intent-", "fact#", "fact_", "fact-", "dead_end#", "finding#", "step_", "i"} {
		if strings.HasPrefix(s, p) {
			if n, err := strconv.ParseInt(strings.TrimPrefix(s, p), 10, 64); err == nil && n > 0 {
				return n
			}
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return n
	}
	return 0
}

// PeekIntentEvidence inspects primary host-persisted execution evidence for an
// intent ID or a fact/dead_end/finding ID (automatically tracing back to its
// producing intent via yields edges). Output is strictly bounded to maxBytes.
func PeekIntentEvidence(taskDir string, ts *db.ExplorationStore, targetRef string, maxBytes int) (*PeekEvidenceResult, error) {
	if ts == nil {
		return nil, fmt.Errorf("exploration store unavailable")
	}
	nodeID := parsePeekTargetID(targetRef)
	if nodeID <= 0 {
		return nil, fmt.Errorf("invalid target_id %q: pass an intent_id or fact_id (e.g. 12, i12, fact#45)", targetRef)
	}
	if maxBytes <= 0 {
		maxBytes = peekEvidenceDefaultMaxBytes
	}
	if maxBytes > peekEvidenceHardMaxBytes {
		maxBytes = peekEvidenceHardMaxBytes
	}

	node, err := ts.GetNode(nodeID)
	if err != nil {
		return nil, err
	}
	if node == nil {
		return nil, fmt.Errorf("node #%d not found in this exploration", nodeID)
	}

	res := &PeekEvidenceResult{
		TargetRef:        strings.TrimSpace(targetRef),
		ResolvedNodeID:   node.ID,
		ResolvedNodeKind: node.Kind,
		NodeState:        node.State,
	}
	var payload map[string]any
	_ = json.Unmarshal(node.Payload, &payload)
	if sm, ok := payload["summary"].(string); ok {
		res.NodeSummary = truncateRunes(strings.TrimSpace(sm), 220)
	}
	if prov, ok := payload["evidence_provenance"].(string); ok {
		res.Provenance = prov
	}

	var citedArtifacts []ArtifactRecord
	if rawArts, ok := payload["verified_artifacts"]; ok && rawArts != nil {
		if b, merr := json.Marshal(rawArts); merr == nil {
			_ = json.Unmarshal(b, &citedArtifacts)
		}
	}

	intentID := int64(0)
	if node.Kind == db.KindIntent {
		intentID = node.ID
	} else {
		// Trace back producing intent via intent --yields--> node edge.
		if edges, eErr := ts.Edges(5000); eErr == nil {
			for _, e := range edges {
				if e.Rel == db.RelYields && e.To == node.ID {
					intentID = e.From
					break
				}
			}
		}
	}
	res.IntentID = intentID

	budget := maxBytes
	consume := func(n int) bool {
		if n <= 0 {
			return true
		}
		if budget-n < 0 {
			res.Truncated = true
			return false
		}
		budget -= n
		return true
	}

	// 1. Primary DB activity tool_results (real executed commands & outputs).
	if intentID > 0 {
		if acts, aErr := ts.RecentIntentToolResults(intentID, 16); aErr == nil {
			for _, a := range acts {
				out := strings.TrimSpace(a.Detail)
				if out == "" {
					out = strings.TrimSpace(a.Summary)
				}
				out = truncateRunes(out, 420)
				rec := PeekToolRecord{
					ActivityID: a.ID,
					Tool:       a.Tool,
					IsError:    a.IsError,
					Summary:    truncateRunes(strings.TrimSpace(a.Summary), 160),
					Output:     out,
				}
				if !consume(len(rec.Summary) + len(rec.Output) + 48) {
					break
				}
				res.ToolResults = append(res.ToolResults, rec)
			}
		}
	}

	// 2. Host-persisted .tool-results/ artifacts (cited artifacts first, then newest in runDir).
	absTaskDir := ""
	if strings.TrimSpace(taskDir) != "" {
		if a, aerr := filepath.Abs(taskDir); aerr == nil {
			absTaskDir = filepath.Clean(a)
		}
	}
	safeInsideTaskDir := func(p string) (string, bool) {
		if absTaskDir == "" || strings.TrimSpace(p) == "" {
			return "", false
		}
		absP, err := filepath.Abs(p)
		if err != nil {
			return "", false
		}
		absP = filepath.Clean(absP)
		rel, err := filepath.Rel(absTaskDir, absP)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", false
		}
		return absP, true
	}

	seenArtifactPaths := map[string]bool{}
	addArtifactFile := func(id, fullPath string) {
		cleanPath, ok := safeInsideTaskDir(fullPath)
		if !ok || seenArtifactPaths[cleanPath] || budget <= 128 {
			return
		}
		st, err := os.Stat(cleanPath)
		if err != nil || st.IsDir() {
			return
		}
		raw, err := os.ReadFile(cleanPath)
		if err != nil {
			return
		}
		seenArtifactPaths[cleanPath] = true
		excerpt := truncateRunes(strings.TrimSpace(string(raw)), 700)
		relDisp, _ := filepath.Rel(absTaskDir, cleanPath)
		rec := PeekArtifactRecord{
			ID:      id,
			Path:    filepath.ToSlash(relDisp),
			Bytes:   st.Size(),
			Excerpt: excerpt,
		}
		if !consume(len(rec.Excerpt) + len(rec.Path) + 48) {
			return
		}
		res.Artifacts = append(res.Artifacts, rec)
	}

	for _, art := range citedArtifacts {
		if art.Path != "" {
			p := art.Path
			if !filepath.IsAbs(p) && intentID > 0 && absTaskDir != "" {
				p = filepath.Join(absTaskDir, fmt.Sprintf("i%d", intentID), p)
			}
			addArtifactFile(art.ID, p)
		}
	}
	if intentID > 0 && absTaskDir != "" && budget > 256 {
		toolResDir := filepath.Join(absTaskDir, fmt.Sprintf("i%d", intentID), ".tool-results")
		if entries, err := os.ReadDir(toolResDir); err == nil && len(entries) > 0 {
			type fileWithTime struct {
				path  string
				mtime int64
			}
			var files []fileWithTime
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				if info, ierr := e.Info(); ierr == nil {
					files = append(files, fileWithTime{
						path:  filepath.Join(toolResDir, e.Name()),
						mtime: info.ModTime().UnixNano(),
					})
				}
			}
			sort.Slice(files, func(i, j int) bool { return files[i].mtime > files[j].mtime })
			for i, f := range files {
				if i >= 6 || budget <= 256 {
					break
				}
				addArtifactFile("", f.path)
			}
		}
	}

	// 3. Fallback: inspect Pi session.jsonl tail tool events if DB tool_results were empty.
	// Check both container-mode (<taskDir>/i<id>/.pi-agent/session.jsonl) and
	// host-mode (<workDir>/pi-sessions/exp<expID>-worker-i<id>*.jsonl) paths.
	if len(res.ToolResults) == 0 && intentID > 0 && absTaskDir != "" && budget > 256 {
		sessCandidates := []string{
			filepath.Join(absTaskDir, fmt.Sprintf("i%d", intentID), ".pi-agent", "session.jsonl"),
		}
		if workDir := filepath.Dir(filepath.Dir(absTaskDir)); workDir != "" && ts.ID() > 0 {
			pattern := filepath.Join(workDir, "pi-sessions", fmt.Sprintf("exp%d-worker-i%d*.jsonl", ts.ID(), intentID))
			if matches, gerr := filepath.Glob(pattern); gerr == nil && len(matches) > 0 {
				sort.Slice(matches, func(i, j int) bool {
					fi, _ := os.Stat(matches[i])
					fj, _ := os.Stat(matches[j])
					if fi == nil || fj == nil {
						return matches[i] > matches[j]
					}
					return fi.ModTime().UnixNano() > fj.ModTime().UnixNano()
				})
				sessCandidates = append(sessCandidates, matches...)
			}
		}
		for _, sessPath := range sessCandidates {
			recs := extractPiSessionToolTail(sessPath, 8)
			if len(recs) == 0 {
				continue
			}
			for _, rec := range recs {
				if !consume(len(rec.Summary) + len(rec.Output) + 48) {
					break
				}
				res.ToolResults = append(res.ToolResults, rec)
			}
			if len(res.ToolResults) > 0 {
				break
			}
		}
	}

	// 4. Optional live PG asset projection excerpt if the intent/fact is anchored to an asset.
	if budget > 256 {
		if anchors, aerr := ts.NodeAnchors([]int64{node.ID}); aerr == nil {
			for _, aid := range anchors[node.ID] {
				rawText := RenderProjectedAssetBriefs(ts, absTaskDir, []int64{aid}, 0, 600)
				if strings.TrimSpace(rawText) == "" && absTaskDir != "" {
					briefPath := filepath.Join(absTaskDir, "briefs", fmt.Sprintf("asset_%d.md", aid))
					if raw, rerr := os.ReadFile(briefPath); rerr == nil && len(raw) > 0 {
						rawText = string(raw)
					}
				}
				if strings.TrimSpace(rawText) != "" {
					excerpt := truncateRunes(strings.TrimSpace(rawText), 600)
					if consume(len(excerpt) + 32) {
						res.BriefExcerpt = excerpt
					}
					break
				}
			}
		}
	}

	return res, nil
}

func extractPiSessionToolTail(sessPath string, capN int) []PeekToolRecord {
	f, err := os.Open(sessPath)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var all []PeekToolRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		var row map[string]any
		if json.Unmarshal(sc.Bytes(), &row) != nil {
			continue
		}
		role, _ := row["role"].(string)
		if role != "toolResult" && role != "tool" {
			continue
		}
		toolName, _ := row["toolName"].(string)
		if toolName == "" {
			toolName, _ = row["tool"].(string)
		}
		if !ShouldTrackArtifactTool(toolName) {
			continue
		}
		isErr, _ := row["isError"].(bool)
		text := ""
		if s, ok := row["content"].(string); ok {
			text = s
		} else if arr, ok := row["content"].([]any); ok {
			var parts []string
			for _, it := range arr {
				if m, ok := it.(map[string]any); ok {
					if t, ok := m["text"].(string); ok {
						parts = append(parts, t)
					}
				}
			}
			text = strings.Join(parts, "\n")
		}
		all = append(all, PeekToolRecord{
			Tool:    toolName,
			IsError: isErr,
			Output:  truncateRunes(strings.TrimSpace(text), 360),
		})
	}
	if len(all) > capN {
		all = all[len(all)-capN:]
	}
	return all
}

func (t *ToolSet) peekIntentEvidenceTool() actool.CoreTool {
	return t.readExpTool(PeekIntentEvidenceToolName,
		"一手原始证据透视工具（对标 Muteki peek_step，输出严格封顶 8KB）：传入 intent_id 或 fact_id（如 12、i12、fact#45），直接核查该方向真实执行过的底层命令、宿主机落盘 .tool-results/ 原始输出与资产交接稿，用于识别“未看源码靠黑盒脑补”或“片面阴性结论”的毒 Fact。",
		obj(map[string]any{
			"target_id": str("必填：要核查的意图 ID 或事实 ID（如 \"12\"、\"i12\"、\"fact#45\"）"),
			"max_bytes": intp("可选：返回字节上限（默认 8192，最大 16384）"),
		}, "target_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetID string `json:"target_id"`
				MaxBytes int    `json:"max_bytes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			res, err := PeekIntentEvidence(t.taskDir, t.ts, a.TargetID, a.MaxBytes)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		})
}

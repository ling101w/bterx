package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxArtifactRecords     = 512
	maxArtifactInlineBytes = 64 << 10 // 64 KiB persisted per non-spilled tool result
)

// ArtifactRecord is a host-minted, immutable provenance descriptor for one
// real tool output produced inside the current Worker intent run.
type ArtifactRecord struct {
	ID        string `json:"id"`
	Tool      string `json:"tool"`
	SHA256    string `json:"sha256"`
	Bytes     int64  `json:"bytes"`
	Path      string `json:"path,omitempty"`
	IsError   bool   `json:"is_error,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

// ArtifactRegistry tracks real tool outputs emitted during one Worker intent
// run and validates `artifact_ids` cited by `report_finding` / `record_fact`.
// IDs embed a per-run random nonce hash so the LLM cannot predict or forge an
// artifact ID that was not actually produced by a tool call in this run.
type ArtifactRegistry struct {
	runDir string
	nonce  [16]byte

	mu      sync.RWMutex
	seq     int
	order   []string
	byID    map[string]ArtifactRecord
	byPath  map[string]string
	okCount int
}

// NewArtifactRegistry creates a fresh per-intent registry anchored to runDir.
func NewArtifactRegistry(runDir string) *ArtifactRegistry {
	r := &ArtifactRegistry{
		runDir: strings.TrimSpace(runDir),
		byID:   make(map[string]ArtifactRecord),
		byPath: make(map[string]string),
	}
	_, _ = rand.Read(r.nonce[:])
	return r
}

// ShouldTrackArtifactTool reports whether outputs from toolName should receive
// a verifiable artifact_id. Pure blackboard mutations, lookup helpers, and file
// writes are excluded so only actual execution/probe/inspection outputs can be
// cited as evidence.
func ShouldTrackArtifactTool(toolName string) bool {
	name := strings.ToLower(strings.TrimSpace(toolName))
	if name == "" {
		return false
	}
	switch name {
	case "record_fact", "record_dead_end", "report_finding", "insert_assets", "save_material",
		"record_intelligence", "update_workpad", "get_workpad",
		"list_facts", "list_findings", "finding_list", "list_assets",
		"list_asset_notes", "list_materials", "node_detail", "graph_overview",
		"query_graph_history", "peek_intent_evidence", "challenge_fact",
		"write", "edit", "todowrite":
		return false
	default:
		return true
	}
}

// Register persists (or binds to an existing spill file under runDir) one real
// tool output and returns its unforgeable host-issued ArtifactRecord.
func (r *ArtifactRegistry) Register(toolName, resultText, spillRelPath string, isError bool) (ArtifactRecord, bool) {
	if r == nil || !ShouldTrackArtifactTool(toolName) {
		return ArtifactRecord{}, false
	}
	spillRelPath = strings.TrimSpace(spillRelPath)
	if spillRelPath == "" && strings.TrimSpace(resultText) == "" {
		return ArtifactRecord{}, false
	}

	var (
		hashHex string
		size    int64
		relPath string
	)
	if spillRelPath != "" && r.runDir != "" {
		if abs, cleanRel, ok := r.resolveWithinRunDir(spillRelPath); ok {
			if h, n, err := hashFileSHA256(abs); err == nil {
				hashHex, size, relPath = h, n, cleanRel
			}
		}
	}
	var inlineBytes []byte
	if hashHex == "" {
		raw := []byte(resultText)
		if len(raw) > maxArtifactInlineBytes {
			raw = raw[:maxArtifactInlineBytes]
		}
		sum := sha256.Sum256(raw)
		hashHex = hex.EncodeToString(sum[:])
		size = int64(len(raw))
		inlineBytes = raw
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.seq++
	seq := r.seq
	idHash := sha256.New()
	_, _ = idHash.Write(r.nonce[:])
	_, _ = fmt.Fprintf(idHash, ":%d:%s:%s", seq, strings.ToLower(strings.TrimSpace(toolName)), hashHex)
	idSuffix := hex.EncodeToString(idHash.Sum(nil))[:8]
	id := fmt.Sprintf("art-%04d-%s", seq, idSuffix)

	if relPath == "" && r.runDir != "" && len(inlineBytes) > 0 {
		artDir := filepath.Join(r.runDir, ".artifacts")
		if err := os.MkdirAll(artDir, 0o700); err == nil {
			cand := filepath.Join(artDir, id+".txt")
			if err := os.WriteFile(cand, inlineBytes, 0o600); err == nil {
				relPath = filepath.ToSlash(filepath.Join(".artifacts", id+".txt"))
			}
		}
	}

	rec := ArtifactRecord{
		ID:        id,
		Tool:      strings.TrimSpace(toolName),
		SHA256:    hashHex,
		Bytes:     size,
		Path:      relPath,
		IsError:   isError,
		CreatedAt: time.Now().Unix(),
	}
	if len(r.order) >= maxArtifactRecords {
		evictID := r.order[0]
		r.order = r.order[1:]
		if old, exists := r.byID[evictID]; exists {
			if old.Path != "" {
				delete(r.byPath, old.Path)
			}
			delete(r.byID, evictID)
		}
	}
	r.order = append(r.order, id)
	r.byID[id] = rec
	if relPath != "" {
		r.byPath[relPath] = id
	}
	if !isError {
		r.okCount++
	}
	return rec, true
}

// Count returns total registered artifacts in this run.
func (r *ArtifactRegistry) Count() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byID)
}

// HasSuccessful reports whether at least one non-error tracked tool artifact
// has been recorded during this run.
func (r *ArtifactRegistry) HasSuccessful() bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.okCount > 0
}

// RecentSummary formats up to n most recent artifact IDs for actionable error
// feedback when the model omits or mis-types an artifact reference.
func (r *ArtifactRegistry) RecentSummary(n int) string {
	if r == nil || n <= 0 {
		return ""
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.order) == 0 {
		return ""
	}
	start := len(r.order) - n
	if start < 0 {
		start = 0
	}
	parts := make([]string, 0, len(r.order)-start)
	for i := len(r.order) - 1; i >= start; i-- {
		rec := r.byID[r.order[i]]
		parts = append(parts, fmt.Sprintf("%s(%s)", rec.ID, rec.Tool))
	}
	return strings.Join(parts, ", ")
}

// IsSelfReportArtifact reports whether a tool/artifact provenance name looks
// like a model-authored summary or self-report rather than real target output.
func IsSelfReportArtifact(nameOrPath, sourceKind string) bool {
	check := func(raw string) bool {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" {
			return false
		}
		for _, marker := range []string{
			"subagent_report", "subagent-report", "self_report", "self-report",
			"model_summary", "agent_summary", "report_result", "report-result",
		} {
			if strings.Contains(low, marker) {
				return true
			}
		}
		return false
	}
	return check(nameOrPath) || check(sourceKind)
}

// VerifyIDs validates that every requested artifact_id (or relative spill path
// under .tool-results/ / .artifacts/) belongs to THIS run, is non-empty, is not
// a model self-report, and if file-backed still matches its recorded SHA-256.
func (r *ArtifactRegistry) VerifyIDs(ids []string) ([]ArtifactRecord, error) {
	cleaned := normalizeArtifactIDs(ids)
	if len(cleaned) == 0 {
		return nil, nil
	}
	if r == nil {
		return nil, fmt.Errorf("artifact_ids 校验不可用：当前运行未启用宿主机产物注册表")
	}

	r.mu.RLock()
	records := make([]ArtifactRecord, 0, len(cleaned))
	for _, raw := range cleaned {
		rec, ok := r.byID[raw]
		if !ok {
			normPath := filepath.ToSlash(filepath.Clean(raw))
			if mappedID, found := r.byPath[normPath]; found {
				rec, ok = r.byID[mappedID]
			}
		}
		if !ok {
			hint := r.recentSummaryLocked(5)
			r.mu.RUnlock()
			if hint != "" {
				return nil, fmt.Errorf("artifact_id %q 不属于本轮宿主机真实落盘产物（严禁编造或跨轮借用）；本轮可用最近产物：[%s]", raw, hint)
			}
			return nil, fmt.Errorf("artifact_id %q 不属于本轮宿主机真实落盘产物（当前尚无已登记产物）", raw)
		}
		if rec.Bytes <= 0 {
			r.mu.RUnlock()
			return nil, fmt.Errorf("artifact_id %q 为 0 字节空产物，禁止作为实证引用", rec.ID)
		}
		if IsSelfReportArtifact(rec.Path, rec.Tool) {
			r.mu.RUnlock()
			return nil, fmt.Errorf("artifact_id %q 属于模型自述汇总产物，禁止作为实测证据引用", rec.ID)
		}
		records = append(records, rec)
	}
	r.mu.RUnlock()

	// Verify file-backed artifacts have not been deleted or tampered with on disk.
	if r.runDir != "" {
		for _, rec := range records {
			if rec.Path == "" {
				continue
			}
			abs, _, ok := r.resolveWithinRunDir(rec.Path)
			if !ok {
				return nil, fmt.Errorf("artifact_id %q 路径越界，校验失败", rec.ID)
			}
			gotHash, _, err := hashFileSHA256(abs)
			if err != nil {
				return nil, fmt.Errorf("artifact_id %q 落盘文件不可读: %v", rec.ID, err)
			}
			if gotHash != rec.SHA256 {
				return nil, fmt.Errorf("artifact_id %q 落盘内容 SHA-256 与宿主原始记录不匹配（疑似被篡改）", rec.ID)
			}
		}
	}
	return records, nil
}

func (r *ArtifactRegistry) recentSummaryLocked(n int) string {
	if len(r.order) == 0 || n <= 0 {
		return ""
	}
	start := len(r.order) - n
	if start < 0 {
		start = 0
	}
	parts := make([]string, 0, len(r.order)-start)
	for i := len(r.order) - 1; i >= start; i-- {
		rec := r.byID[r.order[i]]
		parts = append(parts, fmt.Sprintf("%s(%s)", rec.ID, rec.Tool))
	}
	return strings.Join(parts, ", ")
}

func (r *ArtifactRegistry) resolveWithinRunDir(rel string) (abs string, cleanRel string, ok bool) {
	if strings.TrimSpace(r.runDir) == "" || strings.TrimSpace(rel) == "" {
		return "", "", false
	}
	if filepath.IsAbs(rel) {
		return "", "", false
	}
	root := filepath.Clean(r.runDir)
	joined := filepath.Clean(filepath.Join(root, filepath.FromSlash(rel)))
	rRel, err := filepath.Rel(root, joined)
	if err != nil || rRel == "." || rRel == ".." || strings.HasPrefix(rRel, ".."+string(filepath.Separator)) {
		return "", "", false
	}
	return joined, filepath.ToSlash(rRel), true
}

func normalizeArtifactIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func hashFileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func formatVerifiedArtifactsNote(recs []ArtifactRecord) string {
	if len(recs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(recs))
	for _, r := range recs {
		short := r.SHA256
		if len(short) > 12 {
			short = short[:12]
		}
		parts = append(parts, fmt.Sprintf("%s(%s,sha256=%s,%dB)", r.ID, r.Tool, short, r.Bytes))
	}
	return "[verified_artifacts: " + strings.Join(parts, "; ") + "]"
}

package agent

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const (
	// KnowledgeIndexFileName is the deterministic sorted relative path manifest
	// written at the root of an offline knowledge directory so both kb_query and
	// shell/rg workers can discover thousands of docs in <2ms without full walks.
	KnowledgeIndexFileName = "KNOWLEDGE_INDEX.txt"

	// KnowledgeCommitsFileName records optional synced git repository revisions
	// produced by cmd/kb-sync (tab-separated: name, repo, revision, synced_at).
	KnowledgeCommitsFileName = "knowledge-commits.tsv"

	knowledgeIndexMaxBuckets = 10
)

// KBDirsOverride optionally supplies a persisted UI override list (colon or
// comma separated) of read-only offline knowledge directories. Empty falls back
// to ARTEX_KB_DIR and auto-discovery (<workDir>/knowledge, ../knowledge, ../skills).
var KBDirsOverride func() string

// KnowledgeBucketStat summarizes document counts under one top-level KB bucket.
type KnowledgeBucketStat struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// KnowledgeCommitEntry records one upstream knowledge pack revision from
// knowledge-commits.tsv when synced via cmd/kb-sync.
type KnowledgeCommitEntry struct {
	Name     string `json:"name,omitempty"`
	Repo     string `json:"repo"`
	Revision string `json:"revision"`
	SyncedAt string `json:"synced_at,omitempty"`
}

// KnowledgeIndexInfo summarizes the host-shared read-only offline knowledge
// directories and KNOWLEDGE_INDEX.txt status for system settings & CLI hints.
type KnowledgeIndexInfo struct {
	Ready        bool                   `json:"ready"`
	Dirs         []string               `json:"dirs,omitempty"`
	DocCount     int                    `json:"doc_count"`
	BucketCount  int                    `json:"bucket_count"`
	TopBuckets   []KnowledgeBucketStat  `json:"top_buckets,omitempty"`
	IndexFiles   []string               `json:"index_files,omitempty"`
	Commits      []KnowledgeCommitEntry `json:"commits,omitempty"`
	WordlistsDir string                 `json:"wordlists_dir,omitempty"`
}

// KnowledgeIndexBuildResult describes one generated KNOWLEDGE_INDEX.txt file.
type KnowledgeIndexBuildResult struct {
	Dir       string `json:"dir"`
	IndexPath string `json:"index_path"`
	DocCount  int    `json:"doc_count"`
}

// SplitKBDirList parses a colon- or comma-separated list of directory paths.
func SplitKBDirList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == os.PathListSeparator || r == ','
	}) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ResolveKBDirsForWorkDir exports resolved read-only knowledge directories for
// server/container configuration wiring.
func ResolveKBDirsForWorkDir(workDir string) []string {
	return resolveKBDirs(workDir)
}

func isKBIndexMetaFile(name string) bool {
	return strings.EqualFold(name, KnowledgeIndexFileName) ||
		strings.EqualFold(name, KnowledgeCommitsFileName)
}

type cachedKBIndex struct {
	mtimeNano int64
	size      int64
	entries   []kbFileEntry
}

var kbIndexMemCache struct {
	mu    sync.RWMutex
	byDir map[string]cachedKBIndex
}

// InvalidateKBIndexCache clears any cached KNOWLEDGE_INDEX.txt entries for dir
// (or all directories when dir is empty).
func InvalidateKBIndexCache(dir string) {
	kbIndexMemCache.mu.Lock()
	defer kbIndexMemCache.mu.Unlock()
	if strings.TrimSpace(dir) == "" {
		kbIndexMemCache.byDir = nil
		return
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = filepath.Clean(dir)
	}
	delete(kbIndexMemCache.byDir, abs)
}

func walkKBDirEntries(root string) []kbFileEntry {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = filepath.Clean(root)
	}
	rootBase := filepath.Base(absRoot)
	var entries []kbFileEntry
	_ = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != absRoot && isSkippedKBDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if isKBIndexMetaFile(d.Name()) || !isKBDocExt(d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() <= 0 || info.Size() > kbQueryMaxFileSz {
			return nil
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil {
			rel = d.Name()
		}
		rel = filepath.ToSlash(rel)
		entries = append(entries, kbFileEntry{
			Root:    rootBase,
			RootDir: absRoot,
			AbsPath: path,
			RelPath: rel,
			Size:    info.Size(),
		})
		return nil
	})
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].RelPath < entries[j].RelPath
	})
	return entries
}

func loadKBEntriesFromIndexFile(absRoot string) ([]kbFileEntry, bool) {
	idxPath := filepath.Join(absRoot, KnowledgeIndexFileName)
	st, err := os.Stat(idxPath)
	if err != nil || st.IsDir() {
		return nil, false
	}
	mtime := st.ModTime().UnixNano()
	sz := st.Size()

	kbIndexMemCache.mu.RLock()
	if cached, ok := kbIndexMemCache.byDir[absRoot]; ok && cached.mtimeNano == mtime && cached.size == sz {
		out := cached.entries
		kbIndexMemCache.mu.RUnlock()
		return out, true
	}
	kbIndexMemCache.mu.RUnlock()

	f, err := os.Open(idxPath)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()

	rootBase := filepath.Base(absRoot)
	var entries []kbFileEntry
	seen := make(map[string]bool, 128)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.ContainsRune(line, '\x00') {
			continue
		}
		rel := filepath.ToSlash(filepath.Clean(filepath.FromSlash(line)))
		if rel == "." || rel == ".." || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "../") {
			continue
		}
		base := filepath.Base(rel)
		if isKBIndexMetaFile(base) || !isKBDocExt(base) {
			continue
		}
		// Reject paths nested inside skipped directories.
		skip := false
		for _, seg := range strings.Split(rel, "/") {
			if seg != base && isSkippedKBDir(seg) {
				skip = true
				break
			}
		}
		if skip || seen[rel] {
			continue
		}
		joined := filepath.Clean(filepath.Join(absRoot, filepath.FromSlash(rel)))
		checkRel, relErr := filepath.Rel(absRoot, joined)
		if relErr != nil || checkRel == ".." || strings.HasPrefix(checkRel, ".."+string(filepath.Separator)) {
			continue
		}
		seen[rel] = true
		entries = append(entries, kbFileEntry{
			Root:    rootBase,
			RootDir: absRoot,
			AbsPath: joined,
			RelPath: rel,
			Size:    1,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, false
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].RelPath < entries[j].RelPath
	})

	kbIndexMemCache.mu.Lock()
	if kbIndexMemCache.byDir == nil {
		kbIndexMemCache.byDir = make(map[string]cachedKBIndex)
	}
	kbIndexMemCache.byDir[absRoot] = cachedKBIndex{
		mtimeNano: mtime,
		size:      sz,
		entries:   entries,
	}
	kbIndexMemCache.mu.Unlock()
	return entries, true
}

func loadKBEntriesForDir(root, cat string) []kbFileEntry {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = filepath.Clean(root)
	}
	all, ok := loadKBEntriesFromIndexFile(absRoot)
	if !ok {
		all = walkKBDirEntries(absRoot)
	}
	if cat == "" {
		out := make([]kbFileEntry, len(all))
		copy(out, all)
		return out
	}
	out := make([]kbFileEntry, 0, len(all))
	for _, e := range all {
		if strings.Contains(strings.ToLower(e.Root+"/"+e.RelPath), cat) {
			out = append(out, e)
		}
	}
	return out
}

// BuildKnowledgeIndex scans dir for eligible offline knowledge documents
// (.md/.txt/.yaml/.yml, excluding binary/skipped directories and oversized files)
// and atomically writes a sorted KNOWLEDGE_INDEX.txt manifest at dir root.
func BuildKnowledgeIndex(dir string) (KnowledgeIndexBuildResult, error) {
	absRoot, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil {
		return KnowledgeIndexBuildResult{}, fmt.Errorf("resolve knowledge dir: %w", err)
	}
	st, err := os.Stat(absRoot)
	if err != nil {
		return KnowledgeIndexBuildResult{}, fmt.Errorf("stat knowledge dir %s: %w", absRoot, err)
	}
	if !st.IsDir() {
		return KnowledgeIndexBuildResult{}, fmt.Errorf("knowledge path is not a directory: %s", absRoot)
	}

	entries := walkKBDirEntries(absRoot)
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.RelPath)
		b.WriteByte('\n')
	}
	idxPath := filepath.Join(absRoot, KnowledgeIndexFileName)
	tmpPath := idxPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(b.String()), 0o644); err != nil {
		return KnowledgeIndexBuildResult{}, fmt.Errorf("write temp knowledge index: %w", err)
	}
	if err := os.Rename(tmpPath, idxPath); err != nil {
		_ = os.Remove(tmpPath)
		return KnowledgeIndexBuildResult{}, fmt.Errorf("replace knowledge index: %w", err)
	}
	InvalidateKBIndexCache(absRoot)
	return KnowledgeIndexBuildResult{
		Dir:       absRoot,
		IndexPath: idxPath,
		DocCount:  len(entries),
	}, nil
}

// RebuildKnowledgeIndexes regenerates KNOWLEDGE_INDEX.txt for all resolved KB
// directories associated with workDir.
func RebuildKnowledgeIndexes(workDir string) ([]KnowledgeIndexBuildResult, error) {
	dirs := resolveKBDirs(workDir)
	if len(dirs) == 0 {
		return nil, fmt.Errorf("未找到可用的离线知识库目录（请先创建 knowledge 目录或配置 kb_dir）")
	}
	results := make([]KnowledgeIndexBuildResult, 0, len(dirs))
	var firstErr error
	for _, d := range dirs {
		res, err := BuildKnowledgeIndex(d)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		results = append(results, res)
	}
	if len(results) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return results, nil
}

func parseKnowledgeCommitsTSV(path string) []KnowledgeCommitEntry {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var out []KnowledgeCommitEntry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		switch {
		case len(cols) >= 4:
			out = append(out, KnowledgeCommitEntry{
				Name:     strings.TrimSpace(cols[0]),
				Repo:     strings.TrimSpace(cols[1]),
				Revision: strings.TrimSpace(cols[2]),
				SyncedAt: strings.TrimSpace(cols[3]),
			})
		case len(cols) == 3:
			out = append(out, KnowledgeCommitEntry{
				Name:     strings.TrimSpace(cols[0]),
				Repo:     strings.TrimSpace(cols[1]),
				Revision: strings.TrimSpace(cols[2]),
			})
		case len(cols) == 2:
			out = append(out, KnowledgeCommitEntry{
				Repo:     strings.TrimSpace(cols[0]),
				Revision: strings.TrimSpace(cols[1]),
			})
		}
	}
	return out
}

func detectKnowledgeIndexFiles(dirs []string) []string {
	var out []string
	for _, d := range dirs {
		p := filepath.Join(d, KnowledgeIndexFileName)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			out = append(out, p)
		}
	}
	return out
}

// ResolveKnowledgeIndexInfo inspects the host-shared read-only offline
// knowledge directories, bucket distribution, KNOWLEDGE_INDEX.txt files, and
// optional knowledge-commits.tsv provenance.
func ResolveKnowledgeIndexInfo(workDir string) KnowledgeIndexInfo {
	dirs := resolveKBDirs(workDir)
	wlDir := resolveWordlistsDir(workDir)
	info := KnowledgeIndexInfo{
		Dirs:         dirs,
		WordlistsDir: wlDir,
	}
	if len(dirs) == 0 {
		return info
	}
	entries := listKBFiles(dirs, "")
	info.DocCount = len(entries)
	info.IndexFiles = detectKnowledgeIndexFiles(dirs)
	info.Ready = len(entries) > 0 || len(info.IndexFiles) > 0

	counts := make(map[string]int, 16)
	for _, e := range entries {
		seg := e.RelPath
		if idx := strings.IndexByte(seg, '/'); idx > 0 {
			seg = seg[:idx]
		}
		bk := e.Root + "/" + seg
		counts[bk]++
	}
	buckets := make([]KnowledgeBucketStat, 0, len(counts))
	for k, v := range counts {
		buckets = append(buckets, KnowledgeBucketStat{Name: k, Count: v})
	}
	sort.Slice(buckets, func(i, j int) bool {
		if buckets[i].Count != buckets[j].Count {
			return buckets[i].Count > buckets[j].Count
		}
		return buckets[i].Name < buckets[j].Name
	})
	info.BucketCount = len(buckets)
	if len(buckets) > knowledgeIndexMaxBuckets {
		buckets = buckets[:knowledgeIndexMaxBuckets]
	}
	info.TopBuckets = buckets

	for _, d := range dirs {
		commitsPath := filepath.Join(d, KnowledgeCommitsFileName)
		if items := parseKnowledgeCommitsTSV(commitsPath); len(items) > 0 {
			info.Commits = append(info.Commits, items...)
		}
	}
	return info
}

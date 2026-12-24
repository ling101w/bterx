package agent

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const kbBrowseMaxDocBytes = 256 * 1024

// KBBrowseItem represents one indexed or matched document in the read-only
// host-shared offline knowledge base browser.
type KBBrowseItem struct {
	Root    string `json:"root"`
	Bucket  string `json:"bucket"`
	RelPath string `json:"rel_path"`
	Title   string `json:"title"`
	Snippet string `json:"snippet,omitempty"`
	Score   int    `json:"score,omitempty"`
	Size    int64  `json:"size,omitempty"`
}

// KBBrowseResponse is returned by GET /api/knowledge/browse.
type KBBrowseResponse struct {
	Info    KnowledgeIndexInfo    `json:"info"`
	Buckets []KnowledgeBucketStat `json:"buckets"`
	Query   string                `json:"query,omitempty"`
	Bucket  string                `json:"bucket,omitempty"`
	Total   int                   `json:"total"`
	Offset  int                   `json:"offset"`
	Limit   int                   `json:"limit"`
	Items   []KBBrowseItem        `json:"items"`
}

// KBDocResponse is returned by GET /api/knowledge/doc.
type KBDocResponse struct {
	Root      string `json:"root"`
	Bucket    string `json:"bucket"`
	RelPath   string `json:"rel_path"`
	Title     string `json:"title"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated"`
	Size      int64  `json:"size"`
	Ext       string `json:"ext"`
}

func kbEntryBucket(e kbFileEntry) string {
	seg := e.RelPath
	if idx := strings.IndexByte(seg, '/'); idx > 0 {
		seg = seg[:idx]
	}
	return e.Root + "/" + seg
}

// BrowseKnowledgeBase lists or searches documents from the host-shared offline
// knowledge base (reusing the <2ms mtime-cached KNOWLEDGE_INDEX.txt manifest).
func BrowseKnowledgeBase(ctx context.Context, workDir, query, bucket string, offset, limit int) KBBrowseResponse {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	info := ResolveKnowledgeIndexInfo(workDir)
	dirs := resolveKBDirs(workDir)
	resp := KBBrowseResponse{
		Info:    info,
		Buckets: []KnowledgeBucketStat{},
		Query:   strings.TrimSpace(query),
		Bucket:  strings.TrimSpace(bucket),
		Offset:  offset,
		Limit:   limit,
		Items:   []KBBrowseItem{},
	}
	if len(dirs) == 0 {
		return resp
	}

	allEntries := listKBFiles(dirs, "")
	counts := make(map[string]int, 16)
	for _, e := range allEntries {
		counts[kbEntryBucket(e)]++
	}
	buckets := make([]KnowledgeBucketStat, 0, len(counts))
	for k, v := range counts {
		buckets = append(buckets, KnowledgeBucketStat{Name: k, Count: v})
	}
	// Surface high-signal curated/learned buckets first, then by doc count descending.
	bucketPriority := func(name string) int {
		lower := strings.ToLower(name)
		switch {
		case strings.HasSuffix(lower, "/learned"):
			return 0
		case strings.HasSuffix(lower, "/mechanisms"):
			return 1
		case strings.HasSuffix(lower, "/custom"):
			return 2
		default:
			return 3
		}
	}
	sort.Slice(buckets, func(i, j int) bool {
		pi, pj := bucketPriority(buckets[i].Name), bucketPriority(buckets[j].Name)
		if pi != pj {
			return pi < pj
		}
		if buckets[i].Count != buckets[j].Count {
			return buckets[i].Count > buckets[j].Count
		}
		return buckets[i].Name < buckets[j].Name
	})
	resp.Buckets = buckets

	bucketFilter := strings.TrimSpace(bucket)
	filtered := allEntries
	if bucketFilter != "" {
		filtered = make([]kbFileEntry, 0, 128)
		for _, e := range allEntries {
			bk := kbEntryBucket(e)
			if strings.EqualFold(bk, bucketFilter) || strings.EqualFold(e.Root, bucketFilter) {
				filtered = append(filtered, e)
			}
		}
	}

	q := strings.TrimSpace(query)
	if q == "" {
		resp.Total = len(filtered)
		if offset >= len(filtered) {
			return resp
		}
		end := offset + limit
		if end > len(filtered) {
			end = len(filtered)
		}
		for _, e := range filtered[offset:end] {
			resp.Items = append(resp.Items, KBBrowseItem{
				Root:    e.Root,
				Bucket:  kbEntryBucket(e),
				RelPath: e.RelPath,
				Title:   filepath.Base(e.RelPath),
				Size:    e.Size,
			})
		}
		return resp
	}

	tokens := tokenizeKBQuery(q)
	if len(tokens) == 0 {
		tokens = []string{strings.ToLower(q)}
	}
	// Search with generous cap so pagination works cleanly across top matches.
	maxFetch := offset + limit
	if maxFetch < 100 {
		maxFetch = 100
	}
	if maxFetch > 300 {
		maxFetch = 300
	}
	matches, totalMatched := searchKBFiles(ctx, dirs, filtered, q, tokens, kbSearchFilter{}, KBScopeAuth{}, maxFetch)
	resp.Total = totalMatched
	if resp.Total < len(matches) {
		resp.Total = len(matches)
	}
	if offset >= len(matches) {
		return resp
	}
	end := offset + limit
	if end > len(matches) {
		end = len(matches)
	}
	for _, m := range matches[offset:end] {
		seg := m.Doc.RelPath
		if idx := strings.IndexByte(seg, '/'); idx > 0 {
			seg = seg[:idx]
		}
		resp.Items = append(resp.Items, KBBrowseItem{
			Root:    m.Doc.Root,
			Bucket:  m.Doc.Root + "/" + seg,
			RelPath: m.Doc.RelPath,
			Title:   m.Doc.Title,
			Snippet: m.Snippet,
			Score:   m.Score,
		})
	}
	return resp
}

// ReadKnowledgeDoc safely reads one document strictly inside the configured
// read-only offline knowledge directories (rejecting traversal & symlink escape).
func ReadKnowledgeDoc(workDir, rootName, relPath string) (*KBDocResponse, error) {
	rel := filepath.ToSlash(strings.TrimSpace(relPath))
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\x00") {
		return nil, fmt.Errorf("invalid document path")
	}
	cleaned := filepath.Clean(filepath.FromSlash(rel))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) || filepath.IsAbs(cleaned) {
		return nil, fmt.Errorf("path traversal rejected")
	}
	if !isKBDocExt(cleaned) {
		return nil, fmt.Errorf("unsupported document extension")
	}

	dirs := resolveKBDirs(workDir)
	if len(dirs) == 0 {
		return nil, fmt.Errorf("no offline knowledge base mounted")
	}
	rootName = strings.TrimSpace(rootName)
	var matchedRoot string
	var matchedRealFile string
	var matchedStat os.FileInfo

	for _, d := range dirs {
		base := filepath.Base(d)
		if rootName != "" && base != rootName {
			continue
		}
		rootReal, err := filepath.EvalSymlinks(d)
		if err != nil {
			continue
		}
		rootReal, err = filepath.Abs(rootReal)
		if err != nil {
			continue
		}
		cand := filepath.Join(rootReal, cleaned)
		candReal, err := filepath.EvalSymlinks(cand)
		if err != nil {
			continue
		}
		candReal, err = filepath.Abs(candReal)
		if err != nil {
			continue
		}
		relCheck, err := filepath.Rel(rootReal, candReal)
		if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(os.PathSeparator)) || filepath.IsAbs(relCheck) {
			return nil, fmt.Errorf("symlink escape rejected")
		}
		st, err := os.Stat(candReal)
		if err != nil || st.IsDir() {
			continue
		}
		matchedRoot = base
		matchedRealFile = candReal
		matchedStat = st
		break
	}
	if matchedRealFile == "" {
		return nil, fmt.Errorf("document not found")
	}

	f, err := os.Open(matchedRealFile)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	buf, err := io.ReadAll(io.LimitReader(f, kbBrowseMaxDocBytes+1))
	if err != nil {
		return nil, err
	}
	truncated := false
	if len(buf) > kbBrowseMaxDocBytes {
		buf = buf[:kbBrowseMaxDocBytes]
		truncated = true
	}
	content := string(buf)
	slashRel := filepath.ToSlash(cleaned)
	seg := slashRel
	if idx := strings.IndexByte(seg, '/'); idx > 0 {
		seg = seg[:idx]
	}
	return &KBDocResponse{
		Root:      matchedRoot,
		Bucket:    matchedRoot + "/" + seg,
		RelPath:   slashRel,
		Title:     extractKBTitle(content, filepath.Base(slashRel)),
		Content:   content,
		Truncated: truncated,
		Size:      matchedStat.Size(),
		Ext:       strings.ToLower(filepath.Ext(slashRel)),
	}, nil
}

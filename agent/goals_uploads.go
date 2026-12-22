package agent

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	maxGoalAttachments          = 8
	maxGoalAttachmentBytes      = 2 << 20 // 2 MiB per uploaded text file
	maxGoalAttachmentProseRunes = 600
)

var (
	// Matches uploaded staging/task/session paths embedded in task descriptions,
	// e.g. "- /data/drafts/<id>/uploads/targets.txt（12 KB）" or bare paths.
	uploadPathCandidateRe = regexp.MustCompile(`(?:/[^\s"'<>|（）()【】\[\]，,;；]+)+`)
	safeUploadScopeIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// GoalAttachmentInfo summarizes one safely-inspected uploaded text attachment.
type GoalAttachmentInfo struct {
	Name          string
	Path          string
	Size          int64
	HostCount     int
	Summary       string
	SampleTargets []string
	ProsePreview  string
}

// GoalAttachmentReport aggregates safely read uploaded text attachments referenced
// in a task description so Goal Agent and parse_scope_targets / batch_import_scope
// can handle file-uploaded multi-asset inventories without exposing arbitrary disk read.
type GoalAttachmentReport struct {
	Files                []GoalAttachmentInfo
	CombinedText         string
	TotalAttachmentHosts int
}

// FormatForPrompt renders a compact summary of uploaded text attachments for Goal Agent.
func (r GoalAttachmentReport) FormatForPrompt() string {
	if len(r.Files) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("[已自动安全读取 %d 个上传文本附件，共解析出 %d 个去重目标", len(r.Files), r.TotalAttachmentHosts))
	b.WriteString("；`parse_scope_targets` 与 `batch_import_scope` 省略 text 时已自动包含这些附件内容]\n")
	for _, f := range r.Files {
		b.WriteString(fmt.Sprintf("- 附件 `%s`（%d B）：", f.Name, f.Size))
		if f.HostCount > 0 {
			b.WriteString(fmt.Sprintf("解析到 %d 个目标", f.HostCount))
			if f.Summary != "" {
				b.WriteString("，" + f.Summary)
			}
			if len(f.SampleTargets) > 0 {
				b.WriteString("；样本：" + strings.Join(f.SampleTargets, ", "))
			}
		} else {
			b.WriteString("未识别到纯主机/URL/IP/CIDR 列表（可能是说明文档或业务材料）")
		}
		b.WriteString("\n")
		if f.ProsePreview != "" {
			b.WriteString("  附件非主机文本预览：")
			b.WriteString(strings.ReplaceAll(f.ProsePreview, "\n", " / "))
			b.WriteString("\n")
		}
	}
	return strings.TrimSpace(b.String())
}

// ExtractUploadedScopeSources locates uploaded text files referenced in desc that live
// strictly inside <workDir>/{drafts,tasks,sessions}/<safe_id>/uploads/, parses any
// host/URL/IP/CIDR inventories inside them, and builds a combined scope text for Goals.
func ExtractUploadedScopeSources(workDir, desc string) GoalAttachmentReport {
	out := GoalAttachmentReport{CombinedText: desc}
	workDir = strings.TrimSpace(workDir)
	if workDir == "" || strings.TrimSpace(desc) == "" {
		return out
	}
	realWorkDir, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		realWorkDir = filepath.Clean(workDir)
	}

	candidates := extractUploadPathCandidates(desc)
	if len(candidates) == 0 {
		return out
	}

	seenPaths := make(map[string]bool)
	globalSeenTargets := make(map[string]bool)
	var extraChunks []string

	for _, cand := range candidates {
		if len(out.Files) >= maxGoalAttachments {
			break
		}
		resolved, info, ok := resolveAllowedUploadFile(realWorkDir, cand)
		if !ok || seenPaths[resolved] {
			continue
		}
		seenPaths[resolved] = true

		content, ok := readSafeTextUpload(resolved)
		if !ok {
			continue
		}

		entries, prose := parseAttachmentTargets(resolved, content)
		var uniqueTargets []autoScopeEntry
		fileSeen := make(map[string]bool)
		for _, e := range entries {
			key := e.Kind + "|" + strings.ToLower(e.Value)
			if !fileSeen[key] {
				fileSeen[key] = true
				uniqueTargets = append(uniqueTargets, e)
			}
			if !globalSeenTargets[key] {
				globalSeenTargets[key] = true
				out.TotalAttachmentHosts++
			}
		}

		sampleN := min(len(uniqueTargets), 8)
		samples := make([]string, 0, sampleN)
		for i := 0; i < sampleN; i++ {
			samples = append(samples, uniqueTargets[i].Value)
		}

		preview := strings.TrimSpace(prose)
		if r := []rune(preview); len(r) > maxGoalAttachmentProseRunes {
			preview = string(r[:maxGoalAttachmentProseRunes]) + "…"
		}

		out.Files = append(out.Files, GoalAttachmentInfo{
			Name:          filepath.Base(resolved),
			Path:          resolved,
			Size:          info.Size(),
			HostCount:     len(uniqueTargets),
			Summary:       formatAutoScopeSummary(uniqueTargets),
			SampleTargets: samples,
			ProsePreview:  preview,
		})

		if len(uniqueTargets) > 0 {
			var lines []string
			for _, e := range uniqueTargets {
				lines = append(lines, e.Value)
			}
			extraChunks = append(extraChunks, strings.Join(lines, "\n"))
		}
	}

	if len(extraChunks) > 0 {
		out.CombinedText = strings.TrimSpace(desc) + "\n\n" + strings.Join(extraChunks, "\n")
	}
	return out
}

func extractUploadPathCandidates(desc string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range uploadPathCandidateRe.FindAllString(desc, -1) {
		p := strings.TrimRight(raw, ".,;:!?\"'”）)]】")
		if p == "" || !strings.Contains(p, "/uploads/") {
			continue
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func resolveAllowedUploadFile(realWorkDir, candidate string) (string, os.FileInfo, bool) {
	if !filepath.IsAbs(candidate) {
		return "", nil, false
	}
	clean := filepath.Clean(candidate)
	realPath, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", nil, false
	}
	rel, err := filepath.Rel(realWorkDir, realPath)
	if err != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
		return "", nil, false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	// Must match {drafts|tasks|sessions}/<safe_id>/uploads/<filename...>
	if len(parts) < 4 {
		return "", nil, false
	}
	switch parts[0] {
	case "drafts", "tasks", "sessions":
	default:
		return "", nil, false
	}
	if !safeUploadScopeIDRe.MatchString(parts[1]) || parts[2] != "uploads" {
		return "", nil, false
	}
	st, err := os.Stat(realPath)
	if err != nil || st.IsDir() || !st.Mode().IsRegular() || st.Size() <= 0 {
		return "", nil, false
	}
	if isDisallowedBinaryExt(filepath.Ext(realPath)) {
		return "", nil, false
	}
	return realPath, st, true
}

func isDisallowedBinaryExt(ext string) bool {
	switch strings.ToLower(strings.TrimSpace(ext)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg",
		".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
		".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
		".exe", ".dll", ".so", ".dylib", ".bin", ".apk", ".ipa", ".jar", ".war",
		".mp3", ".mp4", ".mov", ".avi", ".mkv", ".woff", ".woff2", ".ttf", ".otf",
		".pcap", ".pcapng", ".db", ".sqlite", ".sqlite3":
		return true
	default:
		return false
	}
}

func readSafeTextUpload(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			log.Printf("[goals-upload] close %s: %v", path, closeErr)
		}
	}()
	data, err := io.ReadAll(io.LimitReader(f, maxGoalAttachmentBytes))
	if err != nil || len(data) == 0 {
		return "", false
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return "", false
	}
	return string(data), true
}

// parseAttachmentTargets extracts target entries from uploaded text files.
// Plain text lists preserve prose lines via parseLargeHostList; structured CSV/TSV/JSON/JSONL
// files additionally extract host/IP/CIDR tokens embedded across columns/fields.
func parseAttachmentTargets(path, content string) ([]autoScopeEntry, string) {
	entries, prose, _ := parseLargeHostList(content)
	ext := strings.ToLower(filepath.Ext(path))
	structured := ext == ".csv" || ext == ".tsv" || ext == ".json" || ext == ".jsonl" || ext == ".yaml" || ext == ".yml"
	if !structured && len(entries) > 0 {
		return entries, prose
	}
	extra := extractStructuredTargets(content)
	if len(extra) == 0 {
		return entries, prose
	}
	seen := make(map[string]bool, len(entries)+len(extra))
	merged := make([]autoScopeEntry, 0, len(entries)+len(extra))
	for _, e := range entries {
		key := e.Kind + "|" + strings.ToLower(e.Value)
		if !seen[key] {
			seen[key] = true
			merged = append(merged, e)
		}
	}
	for _, e := range extra {
		key := e.Kind + "|" + strings.ToLower(e.Value)
		if !seen[key] {
			seen[key] = true
			merged = append(merged, e)
		}
	}
	return merged, prose
}

func extractStructuredTargets(content string) []autoScopeEntry {
	var out []autoScopeEntry
	seen := make(map[string]bool)
	addEntry := func(e autoScopeEntry) {
		key := e.Kind + "|" + strings.ToLower(e.Value)
		if !seen[key] {
			seen[key] = true
			out = append(out, e)
		}
	}
	for _, h := range ExtractTargetHosts(content, 0) {
		if e, ok := parseHostListToken(h); ok {
			addEntry(e)
		}
	}
	for _, tok := range strings.FieldsFunc(content, func(r rune) bool {
		switch r {
		case ' ', '\t', '\r', '\n', ',', '，', ';', '；', '|', '"', '\'', '[', ']', '{', '}', '(', ')':
			return true
		default:
			return false
		}
	}) {
		if strings.Contains(tok, "/") && !strings.Contains(tok, "://") {
			if _, ipNet, err := net.ParseCIDR(strings.TrimSpace(tok)); err == nil && ipNet != nil {
				addEntry(autoScopeEntry{Kind: "cidr", Value: ipNet.String(), Root: "ip/cidr"})
			}
		}
	}
	return out
}

// Command kb-sync synchronizes offline read-only security reference and
// detection template repositories via git sparse-checkout (stripping heavy
// media and binary assets) and builds a deterministic KNOWLEDGE_INDEX.txt
// manifest plus knowledge-commits.tsv provenance file for ARTEX kb_query.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"zhixu/agent"
)

type knowledgePackSpec struct {
	Key                 string
	Name                string
	Repo                string
	Ref                 string   // optional branch/tag/commit; empty = remote default HEAD
	ExtraSparseExcludes []string // optional per-pack --no-cone exclude patterns
}

var builtinKnowledgePacks = []knowledgePackSpec{
	{
		Key:  "payloads-all-the-things",
		Name: "PayloadsAllTheThings",
		Repo: "https://github.com/swisskyrepo/PayloadsAllTheThings.git",
		ExtraSparseExcludes: []string{
			"!/_LEARNING_AND_SOCIALS/",
			"!/CONTRIBUTING.md",
		},
	},
	{
		Key:  "nuclei-templates",
		Name: "nuclei-templates",
		Repo: "https://github.com/projectdiscovery/nuclei-templates.git",
		ExtraSparseExcludes: []string{
			"!/file/",
			"!/code/",
			"!/helpers/",
			"!/workflows/",
			"!/ssl/",
			"!/dns/",
			"!/headless/",
			"!/network/",
			"!/javascript/",
			"!/http/osint/",
			"!/http/misconfiguration/installer/",
			"!/http/misconfiguration/wordpress/",
			"!/http/technologies/wordpress/",
			"!/http/vulnerabilities/wordpress/",
			"!/http/cves/19*/",
			"!/http/cves/200*/",
			"!/http/cves/201*/",
			"!/http/cves/2020/",
			"!/http/cves/2021/",
			"!/http/cves/2022/",
		},
	},
}

const minRetainedCVEYear = 2023

// sparseExcludePatterns skips heavy media, archives, and binary blobs so
// host-shared knowledge directories remain pure lightweight text docs.
var sparseExcludePatterns = []string{
	"/*",
	"!*.png",
	"!*.jpg",
	"!*.jpeg",
	"!*.gif",
	"!*.webp",
	"!*.svg",
	"!*.ico",
	"!*.mp4",
	"!*.mov",
	"!*.avi",
	"!*.pdf",
	"!*.zip",
	"!*.tar",
	"!*.gz",
	"!*.bz2",
	"!*.xz",
	"!*.7z",
	"!*.jar",
	"!*.war",
	"!*.exe",
	"!*.dll",
	"!*.so",
	"!*.dylib",
	"!*.bin",
	"!*.pcap",
	"!*.pcapng",
}

type multiRepoFlag []string

func (m *multiRepoFlag) String() string { return strings.Join(*m, ",") }
func (m *multiRepoFlag) Set(v string) error {
	if s := strings.TrimSpace(v); s != "" {
		*m = append(*m, s)
	}
	return nil
}

func parseCustomRepoSpec(raw string) (knowledgePackSpec, error) {
	raw = strings.TrimSpace(raw)
	eq := strings.IndexByte(raw, '=')
	if eq <= 0 || eq == len(raw)-1 {
		return knowledgePackSpec{}, fmt.Errorf("invalid -repo %q: expected <name>=<git-url>[@<ref>]", raw)
	}
	name := strings.TrimSpace(raw[:eq])
	rhs := strings.TrimSpace(raw[eq+1:])
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return knowledgePackSpec{}, fmt.Errorf("invalid -repo name %q", name)
	}
	repo := rhs
	ref := ""
	// Allow optional @ref suffix only when not part of SSH user@host (i.e. after last '/' or ':').
	lastSep := strings.LastIndexAny(rhs, "/:")
	if at := strings.LastIndexByte(rhs, '@'); at > lastSep && at < len(rhs)-1 {
		repo = strings.TrimSpace(rhs[:at])
		ref = strings.TrimSpace(rhs[at+1:])
	}
	if repo == "" {
		return knowledgePackSpec{}, fmt.Errorf("invalid -repo %q: empty repository URL", raw)
	}
	return knowledgePackSpec{
		Key:  strings.ToLower(name),
		Name: name,
		Repo: repo,
		Ref:  ref,
	}, nil
}

func selectPacks(packsFlag string, customRepos []string) ([]knowledgePackSpec, error) {
	var selected []knowledgePackSpec
	seen := make(map[string]bool)

	byKey := make(map[string]knowledgePackSpec, len(builtinKnowledgePacks))
	for _, p := range builtinKnowledgePacks {
		byKey[strings.ToLower(p.Key)] = p
		byKey[strings.ToLower(p.Name)] = p
	}

	normFlag := strings.ToLower(strings.TrimSpace(packsFlag))
	switch normFlag {
	case "", "all":
		for _, p := range builtinKnowledgePacks {
			selected = append(selected, p)
			seen[strings.ToLower(p.Name)] = true
		}
	case "none":
		// Skip built-in presets; only custom -repo entries (if any) will sync.
	default:
		for _, tok := range strings.Split(packsFlag, ",") {
			key := strings.ToLower(strings.TrimSpace(tok))
			if key == "" {
				continue
			}
			p, ok := byKey[key]
			if !ok {
				return nil, fmt.Errorf("unknown preset pack %q (available: payloads-all-the-things, nuclei-templates, all, none)", tok)
			}
			if !seen[strings.ToLower(p.Name)] {
				selected = append(selected, p)
				seen[strings.ToLower(p.Name)] = true
			}
		}
	}

	for _, raw := range customRepos {
		spec, err := parseCustomRepoSpec(raw)
		if err != nil {
			return nil, err
		}
		if seen[strings.ToLower(spec.Name)] {
			return nil, fmt.Errorf("duplicate pack name %q", spec.Name)
		}
		seen[strings.ToLower(spec.Name)] = true
		selected = append(selected, spec)
	}
	return selected, nil
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}

func syncOnePack(ctx context.Context, outDir string, spec knowledgePackSpec, keepGit bool) (agent.KnowledgeCommitEntry, error) {
	destDir := filepath.Join(outDir, spec.Name)
	stageDir := destDir + ".sync-tmp"
	if err := os.RemoveAll(stageDir); err != nil {
		return agent.KnowledgeCommitEntry{}, fmt.Errorf("clean stage dir: %w", err)
	}
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return agent.KnowledgeCommitEntry{}, fmt.Errorf("mkdir stage dir: %w", err)
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	if out, err := runGit(ctx, stageDir, "init", "-q"); err != nil {
		return agent.KnowledgeCommitEntry{}, fmt.Errorf("git init %s: %w (%s)", spec.Name, err, out)
	}
	if out, err := runGit(ctx, stageDir, "remote", "add", "origin", spec.Repo); err != nil {
		return agent.KnowledgeCommitEntry{}, fmt.Errorf("git remote add %s: %w (%s)", spec.Name, err, out)
	}
	sparsePatterns := make([]string, 0, len(sparseExcludePatterns)+len(spec.ExtraSparseExcludes))
	sparsePatterns = append(sparsePatterns, sparseExcludePatterns...)
	sparsePatterns = append(sparsePatterns, spec.ExtraSparseExcludes...)
	sparseArgs := append([]string{"sparse-checkout", "set", "--no-cone"}, sparsePatterns...)
	if out, err := runGit(ctx, stageDir, sparseArgs...); err != nil {
		return agent.KnowledgeCommitEntry{}, fmt.Errorf("git sparse-checkout %s: %w (%s)", spec.Name, err, out)
	}

	fetchArgs := []string{"fetch", "--filter=blob:none", "--depth=1", "origin"}
	if spec.Ref != "" {
		fetchArgs = append(fetchArgs, spec.Ref)
	} else {
		fetchArgs = append(fetchArgs, "HEAD")
	}
	if out, err := runGit(ctx, stageDir, fetchArgs...); err != nil {
		// Some local/older git servers do not support partial clone filter; retry plain shallow fetch.
		fallbackArgs := []string{"fetch", "--depth=1", "origin"}
		if spec.Ref != "" {
			fallbackArgs = append(fallbackArgs, spec.Ref)
		} else {
			fallbackArgs = append(fallbackArgs, "HEAD")
		}
		if out2, err2 := runGit(ctx, stageDir, fallbackArgs...); err2 != nil {
			return agent.KnowledgeCommitEntry{}, fmt.Errorf("git fetch %s failed: %w (%s; fallback: %s)", spec.Name, err2, out, out2)
		}
	}
	if out, err := runGit(ctx, stageDir, "checkout", "--detach", "FETCH_HEAD"); err != nil {
		return agent.KnowledgeCommitEntry{}, fmt.Errorf("git checkout %s: %w (%s)", spec.Name, err, out)
	}
	rev, err := runGit(ctx, stageDir, "rev-parse", "HEAD")
	if err != nil {
		return agent.KnowledgeCommitEntry{}, fmt.Errorf("git rev-parse %s: %w", spec.Name, err)
	}
	if !keepGit {
		if err := os.RemoveAll(filepath.Join(stageDir, ".git")); err != nil {
			return agent.KnowledgeCommitEntry{}, fmt.Errorf("strip .git %s: %w", spec.Name, err)
		}
	}
	switch strings.ToLower(spec.Name) {
	case "nuclei-templates":
		_, _ = pruneNucleiTemplatesDir(stageDir)
	case "payloadsallthethings":
		_, _ = prunePayloadsDir(stageDir)
	}

	// Atomically replace destination directory.
	backupDir := destDir + ".sync-old"
	_ = os.RemoveAll(backupDir)
	hadOld := false
	if _, statErr := os.Stat(destDir); statErr == nil {
		if err := os.Rename(destDir, backupDir); err != nil {
			return agent.KnowledgeCommitEntry{}, fmt.Errorf("backup old pack %s: %w", spec.Name, err)
		}
		hadOld = true
	}
	if err := os.Rename(stageDir, destDir); err != nil {
		if hadOld {
			_ = os.Rename(backupDir, destDir)
		}
		return agent.KnowledgeCommitEntry{}, fmt.Errorf("activate pack %s: %w", spec.Name, err)
	}
	cleanupStage = false
	if hadOld {
		_ = os.RemoveAll(backupDir)
	}

	return agent.KnowledgeCommitEntry{
		Name:     spec.Name,
		Repo:     spec.Repo,
		Revision: strings.TrimSpace(rev),
		SyncedAt: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func writeCommitsManifest(outDir string, entries []agent.KnowledgeCommitEntry) error {
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name < entries[j].Name
	})
	var b strings.Builder
	b.WriteString("# name\trepo\trevision\tsynced_at\n")
	for _, e := range entries {
		b.WriteString(fmt.Sprintf("%s\t%s\t%s\t%s\n", e.Name, e.Repo, e.Revision, e.SyncedAt))
	}
	path := filepath.Join(outDir, agent.KnowledgeCommitsFileName)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func isLowValueWordPressCVE(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	if len(raw) > 4096 {
		raw = raw[:4096]
	}
	lower := strings.ToLower(string(raw))
	if !strings.Contains(lower, "wordpress") && !strings.Contains(lower, "wp-content") && !strings.Contains(lower, "wp-plugin") {
		return false
	}
	// Keep 2023+ high/critical WordPress CVEs; drop info/low/medium plugin clutter.
	for _, line := range strings.Split(lower, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "severity:") {
			sev := strings.TrimSpace(strings.TrimPrefix(trimmed, "severity:"))
			sev = strings.Trim(sev, `"'`)
			return sev != "high" && sev != "critical"
		}
	}
	return false
}

func removePathIfExists(p string) (int, error) {
	if _, err := os.Lstat(p); os.IsNotExist(err) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	if err := os.RemoveAll(p); err != nil {
		return 0, err
	}
	return 1, nil
}

func prunePayloadsDir(dir string) (int, error) {
	removed := 0
	for _, rel := range []string{"_LEARNING_AND_SOCIALS", "CONTRIBUTING.md"} {
		n, err := removePathIfExists(filepath.Join(dir, rel))
		if err != nil {
			return removed, err
		}
		removed += n
	}
	return removed, nil
}

func pruneNucleiTemplatesDir(dir string) (int, error) {
	removed := 0
	for _, rel := range []string{
		"file", "code", "helpers", "workflows", "ssl", "dns", "headless", "network", "javascript",
		filepath.Join("http", "osint"),
		filepath.Join("http", "misconfiguration", "installer"),
		filepath.Join("http", "misconfiguration", "wordpress"),
		filepath.Join("http", "technologies", "wordpress"),
		filepath.Join("http", "vulnerabilities", "wordpress"),
	} {
		n, err := removePathIfExists(filepath.Join(dir, rel))
		if err != nil {
			return removed, err
		}
		removed += n
	}

	cvesRoot := filepath.Join(dir, "http", "cves")
	entries, err := os.ReadDir(cvesRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return removed, nil
		}
		return removed, err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		year := 0
		for i := 0; i < len(name); i++ {
			if name[i] < '0' || name[i] > '9' {
				year = -1
				break
			}
			year = year*10 + int(name[i]-'0')
		}
		yearDir := filepath.Join(cvesRoot, name)
		if year > 0 && year < minRetainedCVEYear {
			n, err := removePathIfExists(yearDir)
			if err != nil {
				return removed, err
			}
			removed += n
			continue
		}
		if year >= minRetainedCVEYear {
			_ = filepath.WalkDir(yearDir, func(path string, d os.DirEntry, walkErr error) error {
				if walkErr != nil || d.IsDir() {
					return nil
				}
				ext := strings.ToLower(filepath.Ext(d.Name()))
				if ext != ".yaml" && ext != ".yml" {
					return nil
				}
				if isLowValueWordPressCVE(path) {
					if os.Remove(path) == nil {
						removed++
					}
				}
				return nil
			})
		}
	}
	return removed, nil
}

// pruneKnowledgeDir removes retired/duplicate files, non-Web/index-polluting
// HackTricks subtrees, internal-AD packs, and non-Web/pre-2023 Nuclei templates
// while explicitly preserving packs/Awesome-POC and custom/mechanisms/learned docs.
func pruneKnowledgeDir(root string) (int, error) {
	removed := 0

	// 1. Retired SQLite CVE index & duplicate root PayloadsAllTheThings.
	if n, err := removePathIfExists(filepath.Join(root, "cve-index.db")); err != nil {
		return removed, err
	} else {
		removed += n
	}
	packsPayloads := filepath.Join(root, "packs", "PayloadsAllTheThings")
	if st, err := os.Stat(packsPayloads); err == nil && st.IsDir() {
		if n, err := removePathIfExists(filepath.Join(root, "payloads-all-the-things")); err != nil {
			return removed, err
		} else {
			removed += n
		}
		if n, err := prunePayloadsDir(packsPayloads); err != nil {
			return removed, err
		} else {
			removed += n
		}
	}
	if st, err := os.Stat(filepath.Join(root, "PayloadsAllTheThings")); err == nil && st.IsDir() {
		if n, err := prunePayloadsDir(filepath.Join(root, "PayloadsAllTheThings")); err != nil {
			return removed, err
		} else {
			removed += n
		}
	}

	// Remove duplicate custom/<file> when identical filename already exists at root.
	if customEntries, err := os.ReadDir(filepath.Join(root, "custom")); err == nil {
		for _, e := range customEntries {
			if e.IsDir() {
				continue
			}
			if _, err := os.Stat(filepath.Join(root, e.Name())); err == nil {
				if n, err := removePathIfExists(filepath.Join(root, "custom", e.Name())); err == nil {
					removed += n
				}
			}
		}
	}

	// 2. Non-Web & index-polluting HackTricks subtrees/files.
	htSrc := filepath.Join(root, "hacktricks", "src")
	if st, err := os.Stat(htSrc); err == nil && st.IsDir() {
		for _, rel := range []string{
			"binary-exploitation",
			"windows-hardening",
			"macos-hardening",
			"linux-hardening",
			"hardware-physical-access",
			"stego",
			"reversing",
			"blockchain",
			"privacy",
			"todo",
			"SUMMARY.md",
			"ads.txt",
			"robots.txt",
			"LICENSE.md",
		} {
			if n, err := removePathIfExists(filepath.Join(htSrc, rel)); err != nil {
				return removed, err
			} else {
				removed += n
			}
		}
	}

	// 3. Internal AD/lateral-movement pack.
	for _, rel := range []string{
		filepath.Join("packs", "InternalAllTheThings"),
		"InternalAllTheThings",
	} {
		if n, err := removePathIfExists(filepath.Join(root, rel)); err != nil {
			return removed, err
		} else {
			removed += n
		}
	}

	// 4 & 5. Nuclei templates pruning (preserving packs/Awesome-POC untouched).
	for _, rel := range []string{
		filepath.Join("packs", "nuclei-templates"),
		"nuclei-templates",
	} {
		cand := filepath.Join(root, rel)
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			if n, err := pruneNucleiTemplatesDir(cand); err != nil {
				return removed, err
			} else {
				removed += n
			}
		}
	}
	return removed, nil
}

func runSync(ctx context.Context, outDir, packsFlag string, customRepos []string, indexOnly, prune, keepGit bool, perRepoTimeout time.Duration) (agent.KnowledgeIndexBuildResult, []agent.KnowledgeCommitEntry, error) {
	if strings.TrimSpace(outDir) == "" {
		return agent.KnowledgeIndexBuildResult{}, nil, fmt.Errorf("-out directory is required")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return agent.KnowledgeIndexBuildResult{}, nil, fmt.Errorf("create output dir %s: %w", outDir, err)
	}

	var commits []agent.KnowledgeCommitEntry
	if !indexOnly {
		if _, err := exec.LookPath("git"); err != nil {
			return agent.KnowledgeIndexBuildResult{}, nil, fmt.Errorf("git binary not found in PATH: %w", err)
		}
		specs, err := selectPacks(packsFlag, customRepos)
		if err != nil {
			return agent.KnowledgeIndexBuildResult{}, nil, err
		}
		for _, spec := range specs {
			log.Printf("[kb-sync] syncing %s from %s ...", spec.Name, spec.Repo)
			rctx, cancel := context.WithTimeout(ctx, perRepoTimeout)
			entry, err := syncOnePack(rctx, outDir, spec, keepGit)
			cancel()
			if err != nil {
				return agent.KnowledgeIndexBuildResult{}, commits, err
			}
			shortRev := entry.Revision
			if len(shortRev) > 12 {
				shortRev = shortRev[:12]
			}
			log.Printf("[kb-sync] synced %s @ %s", spec.Name, shortRev)
			commits = append(commits, entry)
		}
		if len(commits) > 0 {
			if err := writeCommitsManifest(outDir, commits); err != nil {
				return agent.KnowledgeIndexBuildResult{}, commits, fmt.Errorf("write %s: %w", agent.KnowledgeCommitsFileName, err)
			}
		}
	}
	if prune {
		n, err := pruneKnowledgeDir(outDir)
		if err != nil {
			return agent.KnowledgeIndexBuildResult{}, commits, fmt.Errorf("prune %s: %w", outDir, err)
		}
		log.Printf("[kb-sync] pruned %d stale/noisy entry(s) in %s", n, outDir)
	}

	res, err := agent.BuildKnowledgeIndex(outDir)
	if err != nil {
		return agent.KnowledgeIndexBuildResult{}, commits, err
	}
	// If syncing/indexing a knowledge root containing packs/, also keep packs/KNOWLEDGE_INDEX.txt fresh.
	packsSub := filepath.Join(outDir, "packs")
	if st, err := os.Stat(packsSub); err == nil && st.IsDir() {
		if _, err := os.Stat(filepath.Join(packsSub, agent.KnowledgeIndexFileName)); err == nil {
			_, _ = agent.BuildKnowledgeIndex(packsSub)
		}
	}
	return res, commits, nil
}

func main() {
	outDir := flag.String("out", "knowledge/packs", "output directory for synced read-only knowledge packs and KNOWLEDGE_INDEX.txt")
	packs := flag.String("packs", "all", "comma-separated preset packs (payloads-all-the-things, nuclei-templates, all, none)")
	indexOnly := flag.Bool("index-only", false, "skip git sync and only rebuild KNOWLEDGE_INDEX.txt for -out")
	prune := flag.Bool("prune", false, "prune retired/duplicate/non-Web/pre-2023/low-value WordPress noise before indexing (preserves packs/Awesome-POC)")
	keepGit := flag.Bool("keep-git", false, "keep .git metadata inside synced pack directories")
	timeout := flag.Duration("timeout", 5*time.Minute, "per-repository git sync timeout")
	var customRepos multiRepoFlag
	flag.Var(&customRepos, "repo", "repeatable custom git repository in <name>=<git-url>[@<ref>] form (e.g. team-sop=https://.../sop.git@main)")
	flag.Parse()

	res, commits, err := runSync(context.Background(), *outDir, *packs, customRepos, *indexOnly, *prune, *keepGit, *timeout)
	if err != nil {
		log.Fatalf("[kb-sync] failed: %v", err)
	}
	fmt.Printf("kb-sync complete: %d docs indexed -> %s (synced %d pack(s))\n", res.DocCount, res.IndexPath, len(commits))
}

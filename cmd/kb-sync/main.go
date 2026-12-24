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

	"github.com/Autumn-27/artex/agent"
)

type knowledgePackSpec struct {
	Key  string
	Name string
	Repo string
	Ref  string // optional branch/tag/commit; empty = remote default HEAD
}

var builtinKnowledgePacks = []knowledgePackSpec{
	{
		Key:  "payloads-all-the-things",
		Name: "PayloadsAllTheThings",
		Repo: "https://github.com/swisskyrepo/PayloadsAllTheThings.git",
	},
	{
		Key:  "internal-all-the-things",
		Name: "InternalAllTheThings",
		Repo: "https://github.com/swisskyrepo/InternalAllTheThings.git",
	},
	{
		Key:  "nuclei-templates",
		Name: "nuclei-templates",
		Repo: "https://github.com/projectdiscovery/nuclei-templates.git",
	},
}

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
				return nil, fmt.Errorf("unknown preset pack %q (available: payloads-all-the-things, internal-all-the-things, nuclei-templates, all, none)", tok)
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
	sparseArgs := append([]string{"sparse-checkout", "set", "--no-cone"}, sparseExcludePatterns...)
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

func runSync(ctx context.Context, outDir, packsFlag string, customRepos []string, indexOnly, keepGit bool, perRepoTimeout time.Duration) (agent.KnowledgeIndexBuildResult, []agent.KnowledgeCommitEntry, error) {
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

	res, err := agent.BuildKnowledgeIndex(outDir)
	if err != nil {
		return agent.KnowledgeIndexBuildResult{}, commits, err
	}
	return res, commits, nil
}

func main() {
	outDir := flag.String("out", "knowledge/packs", "output directory for synced read-only knowledge packs and KNOWLEDGE_INDEX.txt")
	packs := flag.String("packs", "all", "comma-separated preset packs (payloads-all-the-things, internal-all-the-things, nuclei-templates, all, none)")
	indexOnly := flag.Bool("index-only", false, "skip git sync and only rebuild KNOWLEDGE_INDEX.txt for -out")
	keepGit := flag.Bool("keep-git", false, "keep .git metadata inside synced pack directories")
	timeout := flag.Duration("timeout", 5*time.Minute, "per-repository git sync timeout")
	var customRepos multiRepoFlag
	flag.Var(&customRepos, "repo", "repeatable custom git repository in <name>=<git-url>[@<ref>] form (e.g. team-sop=https://.../sop.git@main)")
	flag.Parse()

	res, commits, err := runSync(context.Background(), *outDir, *packs, customRepos, *indexOnly, *keepGit, *timeout)
	if err != nil {
		log.Fatalf("[kb-sync] failed: %v", err)
	}
	fmt.Printf("kb-sync complete: %d docs indexed -> %s (synced %d pack(s))\n", res.DocCount, res.IndexPath, len(commits))
}

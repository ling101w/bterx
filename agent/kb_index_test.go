package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestBuildAndLoadKnowledgeIndexFastPath(t *testing.T) {
	root := t.TempDir()
	workDir := filepath.Join(root, "data")
	kbDir := filepath.Join(root, "knowledge")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{
		"PayloadsAllTheThings/SQL Injection/README.md",
		"nuclei-templates/http/cves/2024/CVE-2024-0001.yaml",
		"mechanisms/path-norm.md",
		"wordlists/common.txt",
		"images/diagram.png",
		".hidden/secret.md",
	} {
		p := filepath.Join(kbDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		content := "# Sample\nReference body for " + rel + "\n"
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(kbDir, KnowledgeCommitsFileName), []byte("# name\trepo\trevision\tsynced_at\nPayloadsAllTheThings\thttps://github.com/swisskyrepo/PayloadsAllTheThings.git\tabcdef123456\t2026-12-24T00:00:00Z\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := BuildKnowledgeIndex(kbDir)
	if err != nil {
		t.Fatalf("BuildKnowledgeIndex: %v", err)
	}
	if res.DocCount != 3 {
		t.Fatalf("DocCount=%d, want 3 (should exclude wordlists, images, .hidden, commits.tsv)", res.DocCount)
	}
	idxRaw, err := os.ReadFile(res.IndexPath)
	if err != nil {
		t.Fatalf("read index: %v", err)
	}
	idxText := string(idxRaw)
	for _, want := range []string{
		"PayloadsAllTheThings/SQL Injection/README.md",
		"nuclei-templates/http/cves/2024/CVE-2024-0001.yaml",
		"mechanisms/path-norm.md",
	} {
		if !strings.Contains(idxText, want) {
			t.Fatalf("index missing %q:\n%s", want, idxText)
		}
	}
	for _, forbid := range []string{"wordlists/common.txt", "images/diagram.png", ".hidden/secret.md", KnowledgeIndexFileName} {
		if strings.Contains(idxText, forbid) {
			t.Fatalf("index should not contain %q:\n%s", forbid, idxText)
		}
	}

	// Inject a traversal line into KNOWLEDGE_INDEX.txt to verify loader rejects it.
	crafted := idxText + "../escape.md\n/etc/passwd\n"
	if err := os.WriteFile(res.IndexPath, []byte(crafted), 0o644); err != nil {
		t.Fatal(err)
	}
	InvalidateKBIndexCache(kbDir)

	prevOverride := KBDirsOverride
	KBDirsOverride = func() string { return kbDir }
	t.Cleanup(func() {
		KBDirsOverride = prevOverride
		InvalidateKBIndexCache("")
	})
	t.Setenv("ARTEX_KB_DIR", "")

	info := ResolveKnowledgeIndexInfo(workDir)
	if !info.Ready || info.DocCount != 3 || info.BucketCount != 3 {
		t.Fatalf("unexpected ResolveKnowledgeIndexInfo: %+v", info)
	}
	if len(info.IndexFiles) != 1 || info.IndexFiles[0] != res.IndexPath {
		t.Fatalf("expected index file %q, got %+v", res.IndexPath, info.IndexFiles)
	}
	if len(info.Commits) != 1 || info.Commits[0].Revision != "abcdef123456" {
		t.Fatalf("expected parsed commits manifest, got %+v", info.Commits)
	}

	tool := NewKBQueryTool(workDir)
	listRes, err := tool.Call(context.Background(), json.RawMessage(`{"query":"*"}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("kb_query list: %v", err)
	}
	listOut := listRes.Flatten()
	if !strings.Contains(listOut, res.IndexPath) {
		t.Fatalf("expected listing to surface KNOWLEDGE_INDEX.txt path %q, got:\n%s", res.IndexPath, listOut)
	}

	searchRes, err := tool.Call(context.Background(), json.RawMessage(`{"query":"CVE-2024-0001"}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("kb_query search: %v", err)
	}
	if !strings.Contains(searchRes.Flatten(), "CVE-2024-0001.yaml") {
		t.Fatalf("expected search hit for CVE-2024-0001.yaml, got:\n%s", searchRes.Flatten())
	}
}

func TestContainerKnowledgeMountsAndPathRewrite(t *testing.T) {
	root := t.TempDir()
	hostTaskDir := filepath.Join(root, "task-1")
	kb1 := filepath.Join(root, "a", "knowledge")
	kb2 := filepath.Join(root, "b", "knowledge")
	wlDir := filepath.Join(root, "wordlists")
	for _, d := range []string{hostTaskDir, kb1, kb2, wlDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(kb1, "guide.md"), []byte("# Guide\ncontent\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildKnowledgeIndex(kb1); err != nil {
		t.Fatal(err)
	}

	cfg := WorkerContainerConfig{
		Enabled:       true,
		Image:         "bterx-worker:latest",
		WordlistsDir:  wlDir,
		KnowledgeDirs: []string{kb1, kb2},
	}.normalized()

	mgr := NewTaskContainerManager(cfg)
	args := mgr.buildRunArgsWithConfig(cfg, "bterx-worker-test", hostTaskDir, "/tmp/bterx-uds-test")
	joined := strings.Join(args, " ")

	for _, want := range []string{
		kb1 + ":/opt/knowledge/knowledge:ro",
		kb2 + ":/opt/knowledge/knowledge-2:ro",
		"ARTEX_KB_DIR=/opt/knowledge/knowledge:/opt/knowledge/knowledge-2",
		"ARTEX_KNOWLEDGE_INDEX=/opt/knowledge/knowledge/KNOWLEDGE_INDEX.txt",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("docker run args missing %q:\n%s", want, joined)
		}
	}

	pm := newContainerPathMap(hostTaskDir, defaultWorkerContainerWorkRoot)
	pm.AddReadOnlyMount(wlDir, defaultWorkerContainerWordlists)
	for _, km := range resolveContainerKnowledgeMounts(cfg.KnowledgeDirs) {
		pm.AddReadOnlyMount(km.hostDir, km.containerDir)
	}

	hostGuide := filepath.Join(kb1, "guide.md")
	if got := pm.ToContainer(hostGuide); got != "/opt/knowledge/knowledge/guide.md" {
		t.Fatalf("ToContainer=%q, want /opt/knowledge/knowledge/guide.md", got)
	}
	if got := pm.ToHost("/opt/knowledge/knowledge/guide.md"); got != hostGuide {
		t.Fatalf("ToHost=%q, want %q", got, hostGuide)
	}
	if got := pm.ToHost("/opt/knowledge/knowledge/../../etc/passwd"); got != "/opt/knowledge/knowledge/../../etc/passwd" {
		t.Fatalf("traversal must not resolve to host path, got %q", got)
	}

	sample := "path: " + hostGuide + "\nWordlists dir: " + wlDir + "\nIndex: " + filepath.Join(kb1, KnowledgeIndexFileName)
	rewritten := pm.RewriteTextPathsToContainer(sample)
	if !strings.Contains(rewritten, "/opt/knowledge/knowledge/guide.md") ||
		!strings.Contains(rewritten, "/opt/wordlists") ||
		!strings.Contains(rewritten, "/opt/knowledge/knowledge/KNOWLEDGE_INDEX.txt") {
		t.Fatalf("RewriteTextPathsToContainer did not rewrite expected paths:\n%s", rewritten)
	}
}

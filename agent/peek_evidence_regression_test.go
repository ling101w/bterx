package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"zhixu/db"
)

func TestPeekIntentEvidenceResolvesRelativeCitedArtifacts(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("peek-art", "verify relative artifact resolution", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	es := d.Exploration(task.ExplorationID)
	intentID, err := es.AddNode(db.KindIntent, map[string]any{"summary": "test endpoint"}, 5, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	workDir := t.TempDir()
	taskDir := filepath.Join(workDir, "tasks", strconv.FormatInt(task.ID, 10))
	artDir := filepath.Join(taskDir, "i"+strconv.FormatInt(intentID, 10), ".artifacts")
	if err := os.MkdirAll(artDir, 0o755); err != nil {
		t.Fatal(err)
	}
	artRel := filepath.ToSlash(filepath.Join(".artifacts", "art-0001-beef.txt"))
	if err := os.WriteFile(filepath.Join(artDir, "art-0001-beef.txt"), []byte("HTTP/1.1 200 OK\nsecret-marker-xyz"), 0o644); err != nil {
		t.Fatal(err)
	}

	factID, err := es.AddNode(db.KindFact, map[string]any{
		"summary": "confirmed response",
		"verified_artifacts": []map[string]any{
			{"id": "art-0001-beef", "path": artRel},
		},
	}, 5, db.StateFactConfirmed, "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Link(intentID, db.RelYields, factID); err != nil {
		t.Fatal(err)
	}

	res, err := PeekIntentEvidence(taskDir, es, "fact#"+strconv.FormatInt(factID, 10), 4096)
	if err != nil {
		t.Fatalf("PeekIntentEvidence: %v", err)
	}
	if len(res.Artifacts) != 1 {
		t.Fatalf("expected 1 resolved cited artifact, got %d (%+v)", len(res.Artifacts), res.Artifacts)
	}
	if !strings.Contains(res.Artifacts[0].Excerpt, "secret-marker-xyz") {
		t.Fatalf("unexpected artifact excerpt: %q", res.Artifacts[0].Excerpt)
	}
}

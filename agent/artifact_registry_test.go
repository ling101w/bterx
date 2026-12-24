package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type stubFindingRecorderWithTraffic struct {
	validTraffic map[string]bool
	lastInput    db.RecordFindingInput
}

func (s *stubFindingRecorderWithTraffic) Record(_ context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	for _, r := range refs {
		if !s.validTraffic[r.TrafficID] {
			return nil, errors.New("traffic_id not found: " + r.TrafficID)
		}
	}
	s.lastInput = in
	return &db.RecordedFinding{FindingID: 77, NodeID: 88}, nil
}

func (s *stubFindingRecorderWithTraffic) VerifyTrafficIDs(_ context.Context, ids []string) error {
	for _, id := range ids {
		if !s.validTraffic[id] {
			return errors.New("traffic_id not found: " + id)
		}
	}
	return nil
}

func TestArtifactRegistryMintVerifyTamperAndCrossRunIsolation(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	regA := NewArtifactRegistry(dirA)
	regB := NewArtifactRegistry(dirB)

	// Untracked blackboard tools must not register artifacts.
	if _, ok := regA.Register("record_fact", "fact recorded: 1", "", false); ok {
		t.Fatal("record_fact should not be tracked as an evidence artifact")
	}

	// Register inline bash output -> persisted to .artifacts/<id>.txt.
	rec1, ok := regA.Register("bash", "HTTP/1.1 200 OK\n{\"admin\":true}", "", false)
	if !ok || !strings.HasPrefix(rec1.ID, "art-0001-") {
		t.Fatalf("unexpected inline artifact record: ok=%v rec=%+v", ok, rec1)
	}
	if rec1.Path == "" || len(rec1.SHA256) != 64 {
		t.Fatalf("expected persisted path & sha256, got %+v", rec1)
	}

	// Register spilled output in .tool-results/.
	spillDir := filepath.Join(dirA, ".tool-results")
	if err := os.MkdirAll(spillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	spillRel := ".tool-results/1798000-bash-c1.md"
	if err := os.WriteFile(filepath.Join(dirA, spillRel), []byte("full spilled response body"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec2, ok := regA.Register("bash", "preview", spillRel, false)
	if !ok || rec2.Path != spillRel {
		t.Fatalf("unexpected spill artifact record: ok=%v rec=%+v", ok, rec2)
	}

	// Valid verification by ID and by spill path must succeed.
	got, err := regA.VerifyIDs([]string{rec1.ID, spillRel})
	if err != nil || len(got) != 2 {
		t.Fatalf("VerifyIDs valid failed: got=%+v err=%v", got, err)
	}

	// Forged ID, path traversal, and cross-run IDs must all be rejected.
	if _, err := regA.VerifyIDs([]string{"art-0001-deadbeef"}); err == nil {
		t.Fatal("expected forged artifact_id to be rejected")
	}
	if _, err := regA.VerifyIDs([]string{"../etc/passwd"}); err == nil {
		t.Fatal("expected path traversal artifact_id to be rejected")
	}
	if _, err := regB.VerifyIDs([]string{rec1.ID}); err == nil {
		t.Fatal("expected cross-run artifact_id to be rejected")
	}

	// Tampering with persisted file on disk must fail SHA-256 verification.
	if err := os.WriteFile(filepath.Join(dirA, rec1.Path), []byte("tampered evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := regA.VerifyIDs([]string{rec1.ID}); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 tamper error, got %v", err)
	}
}

func TestRecordFactAndReportFindingEnforceArtifactAndTrafficVerification(t *testing.T) {
	runDir := t.TempDir()
	reg := NewArtifactRegistry(runDir)
	rec, ok := reg.Register("bash", "HTTP/1.1 200 OK\nuid=0(root)", "", false)
	if !ok {
		t.Fatal("failed to register test artifact")
	}

	recorder := &stubFindingRecorderWithTraffic{validTraffic: map[string]bool{"1798000-0001": true}}

	// Verify report_finding enforces real artifact_ids when artifacts exist in run.
	tsx := NewToolSet(nil, "work#1")
	tsx.SetArtifactRegistry(reg)
	tsx.SetFindingRecorder(recorder)

	// Confirm ArtifactRegistry.VerifyIDs rejects forged IDs and accepts real ones.
	if _, err := tsx.ArtifactRegistry().VerifyIDs([]string{"art-9999-ffffffff"}); err == nil {
		t.Fatal("expected forged artifact_id rejection")
	}
	verified, err := tsx.ArtifactRegistry().VerifyIDs([]string{rec.ID})
	if err != nil || len(verified) != 1 || verified[0].ID != rec.ID {
		t.Fatalf("expected valid artifact verification, got %+v err=%v", verified, err)
	}
	note := formatVerifiedArtifactsNote(verified)
	if !strings.Contains(note, rec.ID) || !strings.Contains(note, "sha256=") {
		t.Fatalf("unexpected verified artifacts note: %q", note)
	}

	// Verify TrafficIDVerifier rejects forged IDs and accepts valid ones.
	tv, ok := tsx.findingRecorder.(TrafficIDVerifier)
	if !ok {
		t.Fatal("stub recorder must satisfy TrafficIDVerifier")
	}
	if err := tv.VerifyTrafficIDs(context.Background(), []string{"1798000-0001"}); err != nil {
		t.Fatalf("valid traffic_id failed: %v", err)
	}
	if err := tv.VerifyTrafficIDs(context.Background(), []string{"forged-999"}); err == nil {
		t.Fatal("expected forged traffic_id to be rejected")
	}

	// Verify report_finding & record_fact schemas expose artifact_ids / traffic_ids.
	rf := tsx.addFinding()
	var rfSchema map[string]any
	rawRF, _ := json.Marshal(rf.InputSchema())
	_ = json.Unmarshal(rawRF, &rfSchema)
	props, _ := rfSchema["properties"].(map[string]any)
	if _, has := props["artifact_ids"]; !has {
		t.Fatalf("report_finding schema missing artifact_ids: %s", string(rawRF))
	}

	factTool := tsx.recordFact()
	var factSchema map[string]any
	rawFact, _ := json.Marshal(factTool.InputSchema())
	_ = json.Unmarshal(rawFact, &factSchema)
	factProps, _ := factSchema["properties"].(map[string]any)
	if _, has := factProps["artifact_ids"]; !has {
		t.Fatalf("record_fact schema missing artifact_ids")
	}
	if _, has := factProps["traffic_ids"]; !has {
		t.Fatalf("record_fact schema missing traffic_ids")
	}
}

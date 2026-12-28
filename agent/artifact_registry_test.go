package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zhixu/db"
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
	if !ok || !strings.HasPrefix(rec1.ID, "art-0001-") || len(rec1.ID) != len("art-0001-xxxx") {
		t.Fatalf("unexpected inline artifact record (want 4-hex suffix): ok=%v rec=%+v", ok, rec1)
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

	// Forged ID (both 4-hex and 8-hex), path traversal, and cross-run IDs must all be rejected.
	if _, err := regA.VerifyIDs([]string{"art-0001-dead"}); err == nil {
		t.Fatal("expected forged 4-hex artifact_id to be rejected")
	}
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

func TestArtifactRegistryPersistsAcrossResumeAndRejectsTamperedManifest(t *testing.T) {
	SetArtifactSealKey([]byte("test-host-seal-key-32-bytes-0001"))
	t.Cleanup(func() { SetArtifactSealKey(nil) })

	runDir := t.TempDir()
	reg1 := NewArtifactRegistry(runDir)
	rec1, ok := reg1.Register("bash", "HTTP/1.1 200 OK\n{\"secret\":\"demo\"}", "", false)
	if !ok {
		t.Fatal("failed to register rec1")
	}
	spillDir := filepath.Join(runDir, ".tool-results")
	if err := os.MkdirAll(spillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	spillRel := ".tool-results/1798001-bash-c2.md"
	if err := os.WriteFile(filepath.Join(runDir, spillRel), []byte("spilled scan output"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec2, ok := reg1.Register("bash", "preview", spillRel, false)
	if !ok {
		t.Fatal("failed to register rec2")
	}

	// Simulate Worker resume after proxy pause or server hot-restart in same runDir.
	reg2 := NewArtifactRegistry(runDir)
	got, err := reg2.VerifyIDs([]string{rec1.ID, rec2.ID, spillRel})
	if err != nil || len(got) != 3 {
		t.Fatalf("resumed registry failed to verify prior artifacts: got=%+v err=%v", got, err)
	}
	// Newly registered artifacts must continue sequence numbers without colliding.
	rec3, ok := reg2.Register("bash", "follow-up check", "", false)
	if !ok || !strings.HasPrefix(rec3.ID, "art-0003-") {
		t.Fatalf("expected resumed seq art-0003-*, got ok=%v rec=%+v", ok, rec3)
	}

	// Copying manifest into a different runDir must fail HMAC/runDir validation.
	otherDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(otherDir, ".artifacts"), 0o700); err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(runDir, ".artifacts", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherDir, ".artifacts", "manifest.json"), manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	regOther := NewArtifactRegistry(otherDir)
	if _, err := regOther.VerifyIDs([]string{rec1.ID}); err == nil {
		t.Fatal("copied manifest from another runDir must be rejected")
	}

	// Tampering with manifest.json on disk must cause HMAC rejection.
	tampered := strings.Replace(string(manifestBytes), `"bash"`, `"forged"`, 1)
	if err := os.WriteFile(filepath.Join(runDir, ".artifacts", "manifest.json"), []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	regTampered := NewArtifactRegistry(runDir)
	if _, err := regTampered.VerifyIDs([]string{rec1.ID}); err == nil {
		t.Fatal("tampered sealed manifest must be rejected")
	}
}

func TestArtifactRegistryReloadsLegacy8HexManifest(t *testing.T) {
	runDir := t.TempDir()
	var nonce [16]byte
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	body := []byte("HTTP/1.1 200 OK\nlegacy")
	sum := sha256.Sum256(body)
	hashHex := hex.EncodeToString(sum[:])
	legacyID := mintLegacyArtifactID(nonce, 1, "bash", hashHex)
	artDir := filepath.Join(runDir, ".artifacts")
	if err := os.MkdirAll(artDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rel := ".artifacts/" + legacyID + ".txt"
	if err := os.WriteFile(filepath.Join(runDir, filepath.FromSlash(rel)), body, 0o600); err != nil {
		t.Fatal(err)
	}
	m := persistedArtifactManifest{
		Version: 1,
		RunDir:  filepath.Clean(runDir),
		Nonce:   hex.EncodeToString(nonce[:]),
		Seq:     1,
		Records: []ArtifactRecord{{
			ID:     legacyID,
			Tool:   "bash",
			SHA256: hashHex,
			Bytes:  int64(len(body)),
			Path:   rel,
		}},
	}
	raw, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(artDir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reg := NewArtifactRegistry(runDir)
	got, err := reg.VerifyIDs([]string{legacyID})
	if err != nil || len(got) != 1 || got[0].ID != legacyID {
		t.Fatalf("expected legacy 8-hex artifact to reload & verify, got=%+v err=%v", got, err)
	}
}

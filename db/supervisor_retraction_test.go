package db

import (
	"encoding/json"
	"testing"
	"time"
)

func TestApplyFactRetractionPayloadPreservesOriginalAndAppendsHistory(t *testing.T) {
	origRaw := []byte(`{"summary":"文档章节 A 引用路径有效","detail":"初查记录","evidence":"curl 200","confidence":"observed"}`)
	t1 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 15, 10, 5, 0, 0, time.UTC)

	// Empty reason must be rejected.
	if _, _, _, err := ApplyFactRetractionPayload(origRaw, StateFactConfirmed, StateFactDisputed, "   ", "planner", 0, t1); err == nil {
		t.Fatal("expected error for empty retraction reason")
	}

	// Step 1: confirmed -> disputed with reason #1.
	p1, _, n1, err := ApplyFactRetractionPayload(origRaw, StateFactConfirmed, StateFactDisputed, "二次复核发现存在冲突响应，待补证", "planner", 101, t1)
	if err != nil {
		t.Fatalf("first revision failed: %v", err)
	}
	if n1 != 1 {
		t.Fatalf("expected history length 1, got %d", n1)
	}

	// Step 2: disputed -> retracted with reason #2 MUST NOT overwrite reason #1 or original fields.
	p2, _, n2, err := ApplyFactRetractionPayload(p1, StateFactDisputed, StateFactRetracted, "已证实为统一回退页误判", "supervisor", 202, t2)
	if err != nil {
		t.Fatalf("second revision failed: %v", err)
	}
	if n2 != 2 {
		t.Fatalf("expected history length 2, got %d", n2)
	}

	var doc struct {
		Summary       string `json:"summary"`
		Detail        string `json:"detail"`
		Evidence      string `json:"evidence"`
		OriginalState string `json:"original_state"`
		Retraction    struct {
			Seq       int    `json:"seq"`
			State     string `json:"state"`
			PrevState string `json:"prev_state"`
			Reason    string `json:"reason"`
			By        string `json:"by"`
		} `json:"retraction"`
		History []struct {
			Seq                int    `json:"seq"`
			State              string `json:"state"`
			PrevState          string `json:"prev_state"`
			Reason             string `json:"reason"`
			By                 string `json:"by"`
			EvidenceActivityID int64  `json:"evidence_activity_id"`
		} `json:"retraction_history"`
	}
	if err := json.Unmarshal(p2, &doc); err != nil {
		t.Fatalf("unmarshal updated payload: %v", err)
	}
	// Original fact content must remain intact (never treated as a delete key).
	if doc.Summary != "文档章节 A 引用路径有效" || doc.Detail != "初查记录" || doc.Evidence != "curl 200" {
		t.Fatalf("original fact content was altered: %+v", doc)
	}
	if doc.OriginalState != StateFactConfirmed {
		t.Fatalf("expected original_state=%q, got %q", StateFactConfirmed, doc.OriginalState)
	}
	if len(doc.History) != 2 {
		t.Fatalf("expected 2 appended history entries, got %d", len(doc.History))
	}
	if doc.History[0].Seq != 1 || doc.History[0].PrevState != StateFactConfirmed || doc.History[0].State != StateFactDisputed ||
		doc.History[0].Reason != "二次复核发现存在冲突响应，待补证" || doc.History[0].EvidenceActivityID != 101 {
		t.Fatalf("history[0] lost or corrupted: %+v", doc.History[0])
	}
	if doc.History[1].Seq != 2 || doc.History[1].PrevState != StateFactDisputed || doc.History[1].State != StateFactRetracted ||
		doc.History[1].Reason != "已证实为统一回退页误判" || doc.History[1].EvidenceActivityID != 202 {
		t.Fatalf("history[1] unexpected: %+v", doc.History[1])
	}
	if doc.Retraction.Seq != 2 || doc.Retraction.State != StateFactRetracted {
		t.Fatalf("latest retraction alias mismatch: %+v", doc.Retraction)
	}
}

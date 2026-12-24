package db

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestV28SRCModulesStoreLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()

	task, err := d.CreateTask("v2.8 SRC test", "example.com", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	defer d.DeleteTask(task.ID)

	// 1. Cross-task strong-signature dedup + CVSS update.
	f1, err := d.AddFinding(task.ID, 0, "IDOR", "Order Leak A", "high", "summary", "ev", "worker", nil)
	if err != nil {
		t.Fatalf("AddFinding 1: %v", err)
	}
	f2, err := d.AddFinding(task.ID, 0, "IDOR", "Order Leak B", "high", "summary", "ev", "worker", nil)
	if err != nil {
		t.Fatalf("AddFinding 2: %v", err)
	}
	sig := ComputeStrongFindingSignature("IDOR", "https://api.example.com/v1/orders/12345/items/550e8400-e29b-41d4-a716-446655440000", "id")
	if sig != "idor|/v1/orders/{int}/items/{uuid}|id" {
		t.Fatalf("unexpected strong signature: %q", sig)
	}
	if err := d.UpdateFindingCVSS(ctx, f1, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, map[string]string{"AV": "net"}, "CWE-639", sig); err != nil {
		t.Fatalf("UpdateFindingCVSS: %v", err)
	}
	if err := d.UpdateFindingCVSS(ctx, f2, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, nil, "CWE-639", sig); err != nil {
		t.Fatalf("UpdateFindingCVSS 2: %v", err)
	}
	cols, err := d.FindStrongSignatureCollisions(ctx, sig, f2, 10)
	if err != nil || len(cols) != 1 || cols[0].FindingID != f1 {
		t.Fatalf("expected collision with f1=%d, got err=%v cols=%+v", f1, err, cols)
	}

	// 2. Coverage audit (imported traffic cannot mark verified + low_denominator_warning).
	impItem := &CoverageItem{
		TaskID:        task.ID,
		Method:        "POST",
		RouteTemplate: "/api/orders/999",
		State:         "verified",
		SourceKind:    "import",
		EvidenceRefs:  []string{"har-1"},
	}
	if err := d.UpsertCoverageItem(ctx, impItem); err != nil {
		t.Fatalf("UpsertCoverageItem import: %v", err)
	}
	if impItem.State != "claimed" {
		t.Fatalf("imported traffic must downgrade verified->claimed, got %q", impItem.State)
	}
	liveItem := &CoverageItem{
		TaskID:        task.ID,
		Method:        "GET",
		RouteTemplate: "/api/users/42",
		State:         "verified",
		SourceKind:    "live",
		EvidenceRefs:  []string{"ex-1"},
	}
	if err := d.UpsertCoverageItem(ctx, liveItem); err != nil {
		t.Fatalf("UpsertCoverageItem live: %v", err)
	}
	audit, err := d.AuditTaskCoverage(ctx, task.ID)
	if err != nil {
		t.Fatalf("AuditTaskCoverage: %v", err)
	}
	if audit.Verified != 1 || audit.Claimed != 1 || !audit.LowDenominatorWarn || audit.Status != "coverage_incomplete" {
		t.Fatalf("unexpected coverage audit: %+v", audit)
	}

	// 3. Object fenced lease mutual exclusion across workers + restoration.
	lease1, err := d.AcquireObjectLease(ctx, task.ID, "order", "17", "worker-A", 10*time.Minute, json.RawMessage(`{"status":"open"}`))
	if err != nil || lease1.FencingToken != 1 {
		t.Fatalf("AcquireObjectLease 1: err=%v lease=%+v", err, lease1)
	}
	if _, err := d.AcquireObjectLease(ctx, task.ID, "order", "17", "worker-B", 10*time.Minute, nil); err == nil || !strings.Contains(err.Error(), "object_lease_conflict") {
		t.Fatalf("expected object_lease_conflict for worker-B, got %v", err)
	}
	uncleaned, err := d.ListUncleanedObjectExperiments(ctx, task.ID)
	if err != nil || len(uncleaned) != 1 {
		t.Fatalf("expected 1 uncleaned test object, got %+v", uncleaned)
	}
	if err := d.RestoreObjectExperiment(ctx, task.ID, "order", "17", lease1.FencingToken, "restored", "deleted test order", "", json.RawMessage(`{"deleted":true}`)); err != nil {
		t.Fatalf("RestoreObjectExperiment: %v", err)
	}
	uncleaned2, _ := d.ListUncleanedObjectExperiments(ctx, task.ID)
	if len(uncleaned2) != 0 {
		t.Fatalf("expected 0 uncleaned objects after restore, got %d", len(uncleaned2))
	}

	// 4. Project memory append+dedup & optimistic concurrency.
	mem1, err := d.SaveProjectMemory(ctx, "company:demo", nil, &task.ID, "replace", "No DoS", "Uses JWT RS256", "operator", 0)
	if err != nil || mem1.Revision != 1 || !mem1.ReferenceOnly {
		t.Fatalf("SaveProjectMemory 1: %v / %+v", err, mem1)
	}
	mem2, err := d.SaveProjectMemory(ctx, "company:demo", nil, &task.ID, "append", "No DoS", "Uses JWT RS256\nWAF blocks sqlmap UA", "agent", 1)
	if err != nil || mem2.Revision != 2 || strings.Count(mem2.Notes, "Uses JWT RS256") != 1 {
		t.Fatalf("SaveProjectMemory append dedup failed: err=%v mem=%+v", err, mem2)
	}
	if _, err := d.SaveProjectMemory(ctx, "company:demo", nil, &task.ID, "append", "", "stale write", "agent", 1); err == nil {
		t.Fatalf("expected revision_conflict on stale baseRevision=1")
	}

	// 5. Report versions + platform feedback + workbench suggestions & todos.
	rv := &FindingReportVersion{FindingID: f1, TemplateID: "enterprise-src-v1", State: "frozen", ContentMD: "# Report v1", EvidenceVersion: 1}
	if err := d.CreateFindingReportVersion(ctx, rv); err != nil || rv.VersionSeq != 1 {
		t.Fatalf("CreateFindingReportVersion: %v / %+v", err, rv)
	}
	fb := &FindingPlatformFeedback{FindingID: f1, Kind: "supplement_request", Content: "请补充复现视频或脱敏报文"}
	if err := d.AddFindingFeedback(ctx, fb); err != nil {
		t.Fatalf("AddFindingFeedback: %v", err)
	}
	sug := &WorkbenchSuggestion{TaskID: task.ID, Kind: "supplement_evidence", Title: "补齐负对照流量", Rationale: "缺少不存在 ID 负对照"}
	if err := d.CreateWorkbenchSuggestion(ctx, sug); err != nil {
		t.Fatalf("CreateWorkbenchSuggestion: %v", err)
	}
	if _, err := d.ResolveWorkbenchSuggestion(ctx, sug.ID, "accepted", "ex-neg-1", sug.Revision); err != nil {
		t.Fatalf("ResolveWorkbenchSuggestion: %v", err)
	}
	todo := &WorkbenchTodo{TaskID: task.ID, Title: "验证 /api/admin 越权"}
	if err := d.SaveWorkbenchTodo(ctx, todo); err != nil || todo.ID <= 0 {
		t.Fatalf("SaveWorkbenchTodo: %v", err)
	}
}

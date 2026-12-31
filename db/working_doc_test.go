package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func wdocTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestWorkingDocumentOrthogonalStatusValidityAndTruthMaintenance(t *testing.T) {
	d := wdocTestDB(t)
	task, err := d.CreateTask("wdoc-tms", "verify orthogonal status and validity", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	defer d.DeleteTask(task.ID)
	es := d.Exploration(task.ExplorationID)
	ctx := context.Background()

	f1, err := es.AddNode(KindFact, map[string]any{"summary": "设备属于公司云桌面"}, 5, StateFactConfirmed, "work#1", nil)
	if err != nil {
		t.Fatalf("add f1: %v", err)
	}
	f2, err := es.AddNode(KindFact, map[string]any{"summary": "导出进入内部数据处理平台"}, 5, StateFactConfirmed, "work#1", nil)
	if err != nil {
		t.Fatalf("add f2: %v", err)
	}

	// 1. Reject validity value mistakenly passed into business status.
	_, err = d.PatchWorkingDocument(ctx, task.ID, task.ExplorationID, WorkingDocPatchRequest{
		Ops: []WorkingDocPatchOp{{
			Op:         "upsert",
			Section:    WDocSecDecision,
			Status:     WDocValidityNeedsReview,
			Summary:    "暂停陌生设备排查",
			RefNodeIDs: []int64{f1},
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "validity") {
		t.Fatalf("expected validity-in-status rejection, got %v", err)
	}

	// 2. Reject hallucinated ref_node_ids not present in this task's graph.
	_, err = d.PatchWorkingDocument(ctx, task.ID, task.ExplorationID, WorkingDocPatchRequest{
		Ops: []WorkingDocPatchOp{{
			Op:         "upsert",
			Section:    WDocSecUnderstanding,
			Summary:    "当前系统由三模块组成",
			RefNodeIDs: []int64{99999999},
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected missing ref_node_ids error, got %v", err)
	}

	// 3. Valid patch creating Understanding (chronological log lint warning),
	//    Hypothesis, Parked Decision, and Open Question.
	rev0 := int64(0)
	res, err := d.PatchWorkingDocument(ctx, task.ID, task.ExplorationID, WorkingDocPatchRequest{
		BaseRevision: &rev0,
		Ops: []WorkingDocPatchOp{
			{
				Op:         "upsert",
				Section:    WDocSecUnderstanding,
				Summary:    "先完成了设备核查，随后完成了导出范围统计，接着执行了平台定位。",
				RefNodeIDs: []int64{f1, f2},
			},
			{
				Op:         "upsert",
				Section:    WDocSecHypothesis,
				Status:     WDocStatusWeakened,
				Summary:    "账号被外部盗用",
				RefNodeIDs: []int64{f2},
				OpposeRefs: []int64{f1},
				Missing:    "实际操作人确认",
			},
			{
				Op:         "upsert",
				Section:    WDocSecDecision,
				Status:     WDocStatusParked,
				Summary:    "暂停陌生设备方向排查",
				Reason:     "设备属于公司资产",
				RefNodeIDs: []int64{f1},
				ReopenWhen: "新身份异常证据",
			},
			{
				Op:         "upsert",
				Section:    WDocSecOpenQuestion,
				Status:     WDocStatusOpen,
				Summary:    "内部数据平台是否发生后续外传？",
				RefNodeIDs: []int64{f2},
				IfFound:    "若确认外传则升级 S1；否则转向审批额度核验",
			},
		},
	})
	if err != nil {
		t.Fatalf("PatchWorkingDocument: %v", err)
	}
	if res.Revision != 1 || len(res.AppliedKeys) != 4 {
		t.Fatalf("unexpected patch result: %+v", res)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "流水账") {
		t.Fatalf("expected non-blocking chronological log lint warning for understanding, got %+v", res.Warnings)
	}

	// 4. Stale base_revision triggers ErrWorkingDocRevisionConflict.
	_, err = d.PatchWorkingDocument(ctx, task.ID, task.ExplorationID, WorkingDocPatchRequest{
		BaseRevision: &rev0,
		Ops:          []WorkingDocPatchOp{{Op: "ack_valid", Key: "D1"}},
	})
	var conflict *ErrWorkingDocRevisionConflict
	if !errors.As(err, &conflict) || conflict.Actual != 1 {
		t.Fatalf("expected revision conflict actual=1, got %v", err)
	}

	// 5. RetractFact(f1) MUST flip validity='needs_review' on U1, H1 (via oppose_refs),
	//    and D1 WITHOUT overwriting D1's business status='parked' or H1's status='weakened'.
	if _, err := es.RetractFact(f1, StateFactRetracted, "资产台账映射错误", "planner", 0); err != nil {
		t.Fatalf("RetractFact: %v", err)
	}
	doc, err := d.LoadWorkingDocument(ctx, task.ID)
	if err != nil {
		t.Fatalf("LoadWorkingDocument: %v", err)
	}
	byKey := map[string]WorkingDocEntry{}
	for _, e := range doc.Entries {
		byKey[e.Key] = e
	}
	if byKey["D1"].Status != WDocStatusParked || byKey["D1"].Validity != WDocValidityNeedsReview {
		t.Fatalf("D1 must keep status=parked while flipping validity=needs_review, got %+v", byKey["D1"])
	}
	if !strings.Contains(byKey["D1"].StaleReason, fmt.Sprintf("#%d", f1)) {
		t.Fatalf("D1 missing stale_reason referencing f1: %+v", byKey["D1"])
	}
	if byKey["H1"].Status != WDocStatusWeakened || byKey["H1"].Validity != WDocValidityNeedsReview {
		t.Fatalf("H1 must keep status=weakened while flipping validity=needs_review via oppose_refs, got %+v", byKey["H1"])
	}
	if byKey["Q1"].Validity != WDocValidityValid {
		t.Fatalf("Q1 only references f2 and must stay valid, got %+v", byKey["Q1"])
	}

	// 6. ack_valid restores validity='valid' while keeping status='parked' untouched.
	rev1 := int64(1)
	if _, err := d.PatchWorkingDocument(ctx, task.ID, task.ExplorationID, WorkingDocPatchRequest{
		BaseRevision: &rev1,
		Ops:          []WorkingDocPatchOp{{Op: "ack_valid", Key: "D1", Note: "经独立网段核验暂缓结论仍成立"}},
	}); err != nil {
		t.Fatalf("ack_valid: %v", err)
	}
	doc2, _ := d.LoadWorkingDocument(ctx, task.ID)
	for _, e := range doc2.Entries {
		if e.Key == "D1" && (e.Status != WDocStatusParked || e.Validity != WDocValidityValid || e.StaleReason != "") {
			t.Fatalf("ack_valid must preserve status=parked and clear needs_review, got %+v", e)
		}
	}

	// 7. SupersedeFactStandalone(f2) marks Q1 needs_review while preserving status='open'.
	if _, err := es.SupersedeFactStandalone(f2, "Challenger 核实原始日志未进内部平台", "challenger"); err != nil {
		t.Fatalf("SupersedeFactStandalone: %v", err)
	}
	staleList, err := d.ListWorkingDocNeedsReview(ctx, task.ID)
	if err != nil {
		t.Fatalf("ListWorkingDocNeedsReview: %v", err)
	}
	foundQ1 := false
	for _, e := range staleList {
		if e.Key == "Q1" && e.Status == WDocStatusOpen && e.Validity == WDocValidityNeedsReview {
			foundQ1 = true
		}
	}
	if !foundQ1 {
		t.Fatalf("expected Q1(status=open, validity=needs_review) after SupersedeFactStandalone, got %+v", staleList)
	}
}

func TestWorkingDocumentUnboundedStorage(t *testing.T) {
	d := wdocTestDB(t)
	task, err := d.CreateTask("wdoc-storage", "verify storage never forces deletion", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	defer d.DeleteTask(task.ID)
	ctx := context.Background()

	// Insert 30 entries across 2 patches: Storage must accept all 30 without any cap rejection.
	for batch := 0; batch < 2; batch++ {
		var ops []WorkingDocPatchOp
		for i := 0; i < 15; i++ {
			ops = append(ops, WorkingDocPatchOp{
				Op:      "upsert",
				Section: WDocSecDecision,
				Status:  WDocStatusParked,
				Summary: fmt.Sprintf("长期保留的决策条目 #%d-%d（存储不因上下文预算迫使删改）", batch, i),
			})
		}
		if _, err := d.PatchWorkingDocument(ctx, task.ID, task.ExplorationID, WorkingDocPatchRequest{Ops: ops}); err != nil {
			t.Fatalf("batch %d failed: %v", batch, err)
		}
	}
	doc, err := d.LoadWorkingDocument(ctx, task.ID)
	if err != nil {
		t.Fatalf("LoadWorkingDocument: %v", err)
	}
	if len(doc.Entries) != 30 {
		t.Fatalf("expected all 30 entries preserved in Storage, got %d", len(doc.Entries))
	}
}

func TestWorkingDocumentParkedReopenWhenLintAndRescue(t *testing.T) {
	d := wdocTestDB(t)
	task, err := d.CreateTask("wdoc-reopen-lint", "verify parked reopen_when lint and rescue", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	defer d.DeleteTask(task.ID)
	ctx := context.Background()

	// 1. Legacy template stuffed into summary -> auto-rescue into body.ReopenWhen + warning.
	res1, err := d.PatchWorkingDocument(ctx, task.ID, task.ExplorationID, WorkingDocPatchRequest{
		Ops: []WorkingDocPatchOp{{
			Op:      "upsert",
			Section: WDocSecDecision,
			Status:  WDocStatusParked,
			Summary: "PARKED: /draw 深挖 | 断点: 仅反射 XSS | 唤醒词: 模板渲染, 文件读取",
		}},
	})
	if err != nil {
		t.Fatalf("upsert rescue: %v", err)
	}
	if len(res1.Warnings) == 0 || !strings.Contains(res1.Warnings[0], "reopen_when") {
		t.Fatalf("expected rescue warning mentioning reopen_when, got %+v", res1.Warnings)
	}
	parked, err := d.ListWorkingDocParkedDecisions(ctx, task.ID)
	if err != nil || len(parked) != 1 || parked[0].Body.ReopenWhen != "模板渲染, 文件读取" {
		t.Fatalf("expected rescued reopen_when='模板渲染, 文件读取', got %+v err=%v", parked, err)
	}

	// 2. Parked decision with no reopen_when anywhere -> emits missing-reopen_when warning.
	res2, err := d.PatchWorkingDocument(ctx, task.ID, task.ExplorationID, WorkingDocPatchRequest{
		Ops: []WorkingDocPatchOp{{
			Op:      "upsert",
			Section: WDocSecDecision,
			Status:  WDocStatusParked,
			Summary: "暂缓探测管理后台",
		}},
	})
	if err != nil {
		t.Fatalf("upsert missing reopen_when: %v", err)
	}
	if len(res2.Warnings) == 0 || !strings.Contains(res2.Warnings[0], "缺少 reopen_when") {
		t.Fatalf("expected missing reopen_when warning, got %+v", res2.Warnings)
	}
}

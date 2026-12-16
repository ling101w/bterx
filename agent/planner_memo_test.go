package agent

import (
	"strings"
	"testing"
)

func TestPlannerMemoExtractSaveAndPreserveOnSilentRound(t *testing.T) {
	dir := t.TempDir()

	// 1. Extract explicit <planner_memo> block and persist atomically.
	reply := "已派发两条主线意图。\n\n<planner_memo>\n主线: 深挖 pay.corp.test 导出越权 + ops.corp.test 后台\n规则: *.corp.test WAF>10rps->429，保持低频 JSON\nPARKED: admin.corp.test | /api/v2/export 401 anon | second_account, valid_session\n</planner_memo>"
	saved, err := PersistPlannerMemoFromReply(dir, reply)
	if err != nil || !saved {
		t.Fatalf("PersistPlannerMemoFromReply = (%v, %v), want (true, nil)", saved, err)
	}
	loaded, err := LoadPlannerMemo(dir)
	if err != nil {
		t.Fatalf("LoadPlannerMemo: %v", err)
	}
	if !strings.Contains(loaded, "pay.corp.test") || !strings.Contains(loaded, "PARKED: admin.corp.test") {
		t.Fatalf("unexpected loaded memo:\n%s", loaded)
	}

	// 2. Silent NO_CHANGE round without <planner_memo> MUST preserve previous memo.
	saved2, err := PersistPlannerMemoFromReply(dir, "在跑意图健康推进中，NO_CHANGE。")
	if err != nil || saved2 {
		t.Fatalf("silent round should not overwrite memo: (%v, %v)", saved2, err)
	}
	loaded2, _ := LoadPlannerMemo(dir)
	if loaded2 != loaded {
		t.Fatalf("memo changed on silent round: got %q, want %q", loaded2, loaded)
	}

	// 3. Explicit UNCHANGED tag also preserves previous memo.
	saved3, err := PersistPlannerMemoFromReply(dir, "<planner_memo>UNCHANGED</planner_memo>")
	if err != nil || saved3 {
		t.Fatalf("UNCHANGED tag should not overwrite memo: (%v, %v)", saved3, err)
	}
	loaded3, _ := LoadPlannerMemo(dir)
	if loaded3 != loaded {
		t.Fatalf("memo changed on UNCHANGED tag")
	}
}

func TestPlannerMemoParkedParsingAndRevisitWakeup(t *testing.T) {
	dir := t.TempDir()
	memo := strings.Join([]string{
		"主线: 核心支付与运维面并行",
		"- PARKED: admin.corp.test | /api/v2/export 401 anon | need: second_account, valid_session",
		"挂起：internal.corp.test | metadata token read | internal_ssrf",
		"PARKED: billing.corp.test | /debug/vars 403 | waf_bypass, header_override",
	}, "\n")
	if err := SavePlannerMemo(dir, memo); err != nil {
		t.Fatalf("SavePlannerMemo: %v", err)
	}

	entries := ParseMemoParkedEntries(memo)
	if len(entries) != 3 {
		t.Fatalf("parsed %d entries (%+v), want 3", len(entries), entries)
	}

	hits := MatchTaskParkedConditions(dir, "在测试环境拿到有效登录态 Cookie 和账号B凭据")
	if len(hits) != 1 || hits[0].TargetID != "admin.corp.test" {
		t.Fatalf("expected admin.corp.test matched by valid_session/second_account, got %+v", hits)
	}

	hits2 := MatchTaskParkedConditions(dir, "发现图片代理接口存在 SSRF 可访问 127.0.0.1")
	if len(hits2) != 1 || hits2[0].TargetID != "internal.corp.test" {
		t.Fatalf("expected internal.corp.test matched by internal_ssrf, got %+v", hits2)
	}

	hits3 := MatchTaskParkedConditions(dir, "证实 X-Original-URL 存在 WAF 绕过特征")
	if len(hits3) != 1 || hits3[0].TargetID != "billing.corp.test" {
		t.Fatalf("expected billing.corp.test matched by waf_bypass, got %+v", hits3)
	}

	tail := renderPlannerMemoTail(memo, "shared_tools:[probe.py]")
	if !strings.Contains(tail, "[PLANNER_MEMO]") || !strings.Contains(tail, "SHARED: shared_tools:[probe.py]") || !strings.Contains(tail, "<planner_memo>") {
		t.Fatalf("unexpected renderPlannerMemoTail:\n%s", tail)
	}
}

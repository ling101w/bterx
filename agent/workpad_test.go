package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestWorkpadUpdateDigestAndRelayPreservesSteers(t *testing.T) {
	taskDir := t.TempDir()
	intentID := int64(42)
	runDir := filepath.Join(taskDir, "i42")

	ts := NewToolSet(&db.ExplorationStore{}, "work#1")
	ts.SetWorkpadRunDir(runDir)
	upd := ts.updateWorkpadTool()

	// Empty workpad is not substantive.
	emptyWP, err := LoadWorkpad(runDir)
	if err != nil {
		t.Fatalf("LoadWorkpad empty: %v", err)
	}
	if WorkpadIsSubstantive(emptyWP) || WorkpadDigest(emptyWP) != "" {
		t.Fatalf("empty workpad should not be substantive: %+v", emptyWP)
	}

	// Planner steer alone does not mark workpad as worker-authored substantive state.
	if _, err := RecordWorkpadSteer(taskDir, intentID, "先别扫静态目录，重点看 /api/internal"); err != nil {
		t.Fatalf("RecordWorkpadSteer: %v", err)
	}
	steeredOnly, err := LoadWorkpad(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if WorkpadIsSubstantive(steeredOnly) {
		t.Fatalf("steer-only workpad should not be substantive: %+v", steeredOnly)
	}
	if len(steeredOnly.PlannerSteers) != 1 {
		t.Fatalf("expected 1 steer, got %+v", steeredOnly.PlannerSteers)
	}

	// Worker updates local tactical graph.
	res, err := upd.Call(context.Background(), json.RawMessage(`{
		"stage": "已取得后台会话，正在排查内网服务",
		"upsert_nodes": [
			{"id":"h1","summary":"发现管理接口鉴权绕过","status":"proven","evidence_ref":"cmd-output/auth.txt"},
			{"id":"h2","parent_id":"h1","summary":"尝试访问 172.18.0.7:8080 内部 API","status":"active"}
		],
		"artifacts": [{"path":"probe.py","note":"已封装带 cookie 的内网探针脚本"}],
		"dead_ends": ["path_cactilog 需 poller cron，当前未启动"],
		"next_actions": ["运行 probe.py 枚举 172.18.0.7:8080 路由"]
	}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("update_workpad failed: res=%+v err=%v", res, err)
	}

	wp, err := LoadWorkpad(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if !WorkpadIsSubstantive(wp) {
		t.Fatalf("expected substantive workpad: %+v", wp)
	}
	if len(wp.PlannerSteers) != 1 {
		t.Fatalf("update_workpad should preserve planner_steers, got %+v", wp.PlannerSteers)
	}
	dig := WorkpadDigest(wp)
	if !strings.Contains(dig, "已取得后台会话") || !strings.Contains(dig, "活跃1/证实1") {
		t.Fatalf("unexpected digest: %q", dig)
	}

	// Bump relay and verify replace_all still preserves RelayCount and PlannerSteers.
	relay, err := BumpWorkpadRelay(runDir)
	if err != nil || relay != 1 {
		t.Fatalf("BumpWorkpadRelay = (%d, %v), want (1, nil)", relay, err)
	}
	for _, msg := range []string{"steer-2", "steer-3", "steer-4"} {
		if _, err := RecordWorkpadSteer(taskDir, intentID, msg); err != nil {
			t.Fatal(err)
		}
	}
	res, err = upd.Call(context.Background(), json.RawMessage(`{
		"replace_all": true,
		"stage": "第二棒聚焦 172.18.0.7",
		"upsert_nodes": [{"id":"h3","summary":"确认 172.18.0.7 返回内部指标","status":"active"}]
	}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("replace_all failed: res=%+v err=%v", res, err)
	}
	wp2, err := LoadWorkpad(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if wp2.RelayCount != 1 {
		t.Fatalf("replace_all lost RelayCount: got %d", wp2.RelayCount)
	}
	if len(wp2.PlannerSteers) != workpadMaxPlannerSteers || wp2.PlannerSteers[len(wp2.PlannerSteers)-1].Message != "steer-4" {
		t.Fatalf("planner_steers cap/order wrong: %+v", wp2.PlannerSteers)
	}
	rendered := RenderWorkpadBlock(wp2)
	if !strings.Contains(rendered, "规划者最新纠偏指令") || !strings.Contains(rendered, "steer-4") {
		t.Fatalf("RenderWorkpadBlock missing pinned steers: %s", rendered)
	}
	if got := WorkerRelaySessionID(7, 42, 0); got != "exp7-worker-i42" {
		t.Fatalf("relay 0 sessionID = %q", got)
	}
	if got := WorkerRelaySessionID(7, 42, 2); got != "exp7-worker-i42-r2" {
		t.Fatalf("relay 2 sessionID = %q", got)
	}
}

func TestWorkpadPlannerPolicyAndStatusValidation(t *testing.T) {
	// ADR-005 retired WORKPAD tools from Planner; verify policy keeps it blocked.
	if plannerToolNames[WorkpadGetToolName] {
		t.Fatalf("plannerToolNames must not allow retired %s", WorkpadGetToolName)
	}
	if _, err := applyWorkpadUpdate(Workpad{}, workpadUpdateInput{
		UpsertNodes: []WorkpadNode{{ID: "h1", Summary: "bad status", Status: "mystery"}},
	}); err == nil {
		t.Fatal("expected invalid workpad status to fail")
	}
}

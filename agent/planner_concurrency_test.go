package agent

import (
	"strings"
	"testing"
)

func TestPlannerCompactOverviewPreservesWorkerSlots(t *testing.T) {
	raw := map[string]any{
		"frontier_open": 0,
		"worker_slots": map[string]any{
			"total": 3,
			"busy":  1,
			"idle":  2,
		},
	}
	compact := plannerCompactOverview(raw)
	slots, ok := compact["worker_slots"].(map[string]any)
	if !ok {
		t.Fatalf("worker_slots missing from compacted overview: %+v", compact)
	}
	if slots["total"] != 3 || slots["busy"] != 1 || slots["idle"] != 2 {
		t.Fatalf("unexpected worker_slots: %+v", slots)
	}
}

func TestCommanderAndWorkerEfficiencyGuidance(t *testing.T) {
	if !strings.Contains(plannerCommanderInstruction, "worker_slots.idle") {
		t.Fatal("plannerCommanderInstruction missing idle worker slot guidance")
	}
	if !strings.Contains(plannerCommanderInstruction, "精简翻图往返") {
		t.Fatal("plannerCommanderInstruction missing reduced trace-polling guidance")
	}
	if !strings.Contains(workerDefaultTmpl, "批量化脚本验证") {
		t.Fatal("workerDefaultTmpl missing batched script execution guidance")
	}
}

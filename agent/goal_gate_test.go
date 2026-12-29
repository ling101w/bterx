package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"zhixu/db"
)

func TestParseGoalVulnRequirement(t *testing.T) {
	cases := []struct {
		name     string
		text     string
		wantCnt  int
		wantSev  string
	}{
		{
			name:    "task 169 exact goal with scope counts before target count",
			text:    "在已登记的 2954 个目标（openai.com/openai.org 等 29 个根域/分组）范围内，挖掘出 100 个可核验的严重（Critical）漏洞",
			wantCnt: 100,
			wantSev: "critical",
		},
		{
			name:    "no comma between scope count and vuln count",
			text:    "对 2954 个目标挖掘 10 个高危漏洞",
			wantCnt: 10,
			wantSev: "high",
		},
		{
			name:    "v2 upgrades test high authz vuln",
			text:    "发现至少 1 个高危越权漏洞",
			wantCnt: 1,
			wantSev: "high",
		},
		{
			name:    "high or critical compound Chinese",
			text:    "挖掘 5 个高危及以上漏洞",
			wantCnt: 5,
			wantSev: "high",
		},
		{
			name:    "high slash critical compound Chinese",
			text:    "产出 3 个高/严重漏洞",
			wantCnt: 3,
			wantSev: "high",
		},
		{
			name:    "medium and high compound Chinese",
			text:    "挖掘 4 个中高危漏洞",
			wantCnt: 4,
			wantSev: "medium",
		},
		{
			name:    "count without severity",
			text:    "找出 20 个可核验漏洞",
			wantCnt: 20,
			wantSev: "",
		},
		{
			name:    "severity without explicit count",
			text:    "挖掘任意严重（Critical）漏洞",
			wantCnt: 1,
			wantSev: "critical",
		},
		{
			name:    "negated lower severity ignored",
			text:    "挖掘 2 个高危漏洞（不含中低危）",
			wantCnt: 2,
			wantSev: "high",
		},
		{
			name:    "Chinese non-auth prefix does not erase vuln requirement",
			text:    "针对非登录态接口挖掘 5 个高危漏洞",
			wantCnt: 5,
			wantSev: "high",
		},
		{
			name:    "Chinese illegal prefix does not erase critical requirement",
			text:    "排查非法越权导致的 2 个严重漏洞",
			wantCnt: 2,
			wantSev: "critical",
		},
		{
			name:    "English no-auth phrase does not erase critical requirement",
			text:    "Verify no auth bypass and find 3 critical vulnerabilities",
			wantCnt: 3,
			wantSev: "critical",
		},
		{
			name:    "English critical count",
			text:    "Discover 100 verifiable critical vulnerabilities across 2954 targets",
			wantCnt: 100,
			wantSev: "critical",
		},
		{
			name:    "English high or critical compound",
			text:    "Find at least 5 high or critical vulnerabilities",
			wantCnt: 5,
			wantSev: "high",
		},
		{
			name:    "non-vuln CTF flag goal untouched",
			text:    "获取 /flag.txt 中的 flag",
			wantCnt: 0,
			wantSev: "",
		},
		{
			name:    "non-vuln document confirmed goal untouched",
			text:    "document confirmed",
			wantCnt: 0,
			wantSev: "",
		},
		{
			name:    "scope count only without vuln count untouched",
			text:    "对 2954 个目标完成安全测试并输出报告",
			wantCnt: 0,
			wantSev: "",
		},
		{
			name:    "endpoint count before vuln noun does not trigger false count",
			text:    "审计 10 个接口的鉴权漏洞",
			wantCnt: 0,
			wantSev: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseGoalVulnRequirement(tc.text)
			if got.MinCount != tc.wantCnt || got.MinSeverity != tc.wantSev {
				t.Fatalf("parseGoalVulnRequirement(%q) = {MinCount:%d, MinSeverity:%q}, want {%d, %q}",
					tc.text, got.MinCount, got.MinSeverity, tc.wantCnt, tc.wantSev)
			}
		})
	}
}

func TestProveGoalRejectsUnmetSeverityCountAndSurfacesSeverityOverview(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("goal-gate", "100 critical gate test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	es := d.Exploration(task.ExplorationID)
	goalID, err := es.AddGoal(map[string]any{
		"text": "在已登记的 2954 个目标范围内，挖掘出 2 个可核验的严重（Critical）漏洞",
	}, "goals")
	if err != nil {
		t.Fatal(err)
	}

	longSummary := strings.Repeat("尾斜杠307泄露内部网关分片", 30) // >300 runes
	medID, err := es.AddNode(db.KindFinding, map[string]any{
		"summary":   longSummary,
		"severity":  "medium",
		"vulnclass": "info-leak",
	}, 5, db.StateFactConfirmed, "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	highID, err := es.AddNode(db.KindFinding, map[string]any{
		"summary":   "高危越权导出",
		"severity":  "high",
		"vulnclass": "idor",
	}, 8, db.StateFactConfirmed, "work#2", nil)
	if err != nil {
		t.Fatal(err)
	}
	// A deterministic_reject critical finding MUST NOT be counted.
	if _, err := es.AddNode(db.KindFinding, map[string]any{
		"summary":      "被确定性验真驳回的假严重洞",
		"severity":     "critical",
		"verification": map[string]any{"status": "deterministic_reject"},
	}, 9, db.StateFactConfirmed, "work#3", nil); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(es, "planner")
	ts.SetTaskID(task.ID)

	// 1. graph_overview exposes findings_by_severity + finding_list severity.
	ov := ts.graphOverviewData()
	if gotTotal, _ := ov["findings_total"].(int); gotTotal != 2 {
		t.Fatalf("findings_total = %v, want 2 (excluding deterministic_reject)", ov["findings_total"])
	}
	sevMap, ok := ov["findings_by_severity"].(map[string]int)
	if !ok {
		t.Fatalf("findings_by_severity missing or wrong type: %#v", ov["findings_by_severity"])
	}
	if sevMap["critical"] != 0 || sevMap["high"] != 1 || sevMap["medium"] != 1 || sevMap["low"] != 0 {
		t.Fatalf("findings_by_severity = %#v, want critical=0 high=1 medium=1 low=0", sevMap)
	}
	flist, _ := ov["finding_list"].([]map[string]any)
	if len(flist) == 0 || flist[0]["severity"] == nil {
		t.Fatalf("finding_list must preserve severity: %#v", flist)
	}

	// 2. list_findings supports severity filtering and compacts huge summaries.
	resAll, err := ts.listFindings().Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil || resAll.IsError {
		t.Fatalf("list_findings {} failed: err=%v res=%+v", err, resAll)
	}
	var allItems []map[string]any
	if err := json.Unmarshal([]byte(resAll.Flatten()), &allItems); err != nil {
		t.Fatalf("unmarshal list_findings: %v", err)
	}
	for _, it := range allItems {
		if int64(it["id"].(float64)) == medID {
			if len([]rune(it["summary"].(string))) > 190 {
				t.Fatalf("list_findings did not compact oversized summary: len=%d", len([]rune(it["summary"].(string))))
			}
		}
	}

	resHighPlus, err := ts.listFindings().Call(t.Context(), json.RawMessage(`{"severity":"high+"}`), nil)
	if err != nil || resHighPlus.IsError {
		t.Fatalf("list_findings high+ failed: err=%v res=%+v", err, resHighPlus)
	}
	var highItems []map[string]any
	_ = json.Unmarshal([]byte(resHighPlus.Flatten()), &highItems)
	for _, it := range highItems {
		if it["severity"] == "medium" {
			t.Fatalf("list_findings high+ leaked medium item: %#v", it)
		}
	}

	// 3. prove_goal MUST reject medium finding when 2 critical findings are required.
	in := json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"100 findings reached"}`, goalID, medID))
	pr, err := ts.proveGoal().Call(t.Context(), in, nil)
	if err != nil || !pr.IsError || ts.GoalMet {
		t.Fatalf("prove_goal must reject unmet critical goal: err=%v res=%+v goalMet=%v", err, pr, ts.GoalMet)
	}
	if !strings.Contains(pr.Flatten(), "critical=0") || !strings.Contains(pr.Flatten(), "拒绝验收") {
		t.Fatalf("unexpected reject message: %s", pr.Flatten())
	}
	gNode, _ := es.GetNode(goalID)
	if gNode.State != "open" {
		t.Fatalf("goal state mutated to %q despite rejection", gNode.State)
	}

	// 4. Add 1 real critical finding — still only 1/2, MUST still reject.
	crit1, err := es.AddNode(db.KindFinding, map[string]any{
		"summary":  "RCE #1",
		"severity": "critical",
	}, 10, db.StateFactConfirmed, "work#4", nil)
	if err != nil {
		t.Fatal(err)
	}
	inCrit1 := json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d}`, goalID, crit1))
	pr, err = ts.proveGoal().Call(t.Context(), inCrit1, nil)
	if err != nil || !pr.IsError || ts.GoalMet {
		t.Fatalf("prove_goal must reject 1/2 critical findings: err=%v res=%+v", err, pr)
	}

	// 5. Add 2nd real critical finding — submitting highID as evidence still fails,
	//    submitting crit2 succeeds and marks goal met!
	crit2, err := es.AddNode(db.KindFinding, map[string]any{
		"summary":  "RCE #2",
		"severity": "critical",
	}, 10, db.StateFactConfirmed, "work#5", nil)
	if err != nil {
		t.Fatal(err)
	}
	inHigh := json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d}`, goalID, highID))
	pr, err = ts.proveGoal().Call(t.Context(), inHigh, nil)
	if err != nil || !pr.IsError || ts.GoalMet {
		t.Fatalf("prove_goal must reject below-severity evidence even when count is met: err=%v res=%+v", err, pr)
	}

	inCrit2 := json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"2 critical confirmed"}`, goalID, crit2))
	pr, err = ts.proveGoal().Call(t.Context(), inCrit2, nil)
	if err != nil || pr.IsError || !ts.GoalMet {
		t.Fatalf("prove_goal should succeed with 2 critical findings: err=%v res=%+v goalMet=%v", err, pr, ts.GoalMet)
	}
}

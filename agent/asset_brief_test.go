package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRenderAssetPivotDirective(t *testing.T) {
	if got := RenderAssetPivotDirective(1); got != "" {
		t.Fatalf("expected empty pivot directive on round 1, got %q", got)
	}
	if got := RenderAssetPivotDirective(2); !strings.Contains(got, "【第 2 轮换面纪律") {
		t.Fatalf("expected round 2 pivot directive, got %q", got)
	}
}

func TestProjectAssetBriefsCountRoundsAndExitSummaryPG(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("asset-proj-rounds", "同资产纯PG实时投影与轮次计数测试", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	as := d.Assets()
	assetID, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://brief.corp.test/app", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	i1ID, err := es.AddNode(db.KindIntent, map[string]any{"summary": "首轮测试登录与导出接口", "asset_ids": []int64{assetID}}, 5, "done", "planner", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	factID, err := es.AddNode(db.KindFact, map[string]any{"summary": "/api/export 匿名返回 401，存在 X-Tenant-Id 头", "confidence": "observed"}, 5, db.StateFactConfirmed, "work#1", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	_ = es.Link(i1ID, db.RelYields, factID)
	findID, err := es.AddNode(db.KindFinding, map[string]any{"summary": "低权限用户可越权导出他人订单", "severity": "high"}, 5, "confirmed", "work#1", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	_ = es.Link(i1ID, db.RelYields, findID)

	// Zero-yield intent saves tiny .exit-summary.txt fallback surfaced by live PG projection.
	iZeroID, err := es.AddNode(db.KindIntent, map[string]any{"summary": "零写回超时复核", "asset_ids": []int64{assetID}}, 5, "exhausted", "planner", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	taskDir := t.TempDir()
	runDir1 := filepath.Join(taskDir, fmt.Sprintf("i%d", i1ID))
	_ = os.MkdirAll(runDir1, 0o755)
	_ = os.WriteFile(filepath.Join(runDir1, "probe.py"), []byte("# ok"), 0o644)
	iZeroNode, _ := es.GetNode(iZeroID)
	SaveIntentExitSummary(es, iZeroNode, filepath.Join(taskDir, fmt.Sprintf("i%d", iZeroID)), "超时前确认 /api/v3/debug 存在路由")

	// No static briefs/asset_<id>.md file is written anymore.
	if _, err := os.Stat(filepath.Join(taskDir, "briefs")); !os.IsNotExist(err) {
		t.Fatalf("expected no static briefs/ directory on disk")
	}

	i2ID, err := es.AddNode(db.KindIntent, map[string]any{"summary": "二轮换 GraphQL 切面深挖", "asset_ids": []int64{assetID}}, 5, "open", "planner", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	i2Node, _ := es.GetNode(i2ID)
	if prior := CountPriorAssetRounds(es, i2Node, []int64{assetID}); prior != 2 {
		t.Fatalf("CountPriorAssetRounds = %d, want 2", prior)
	}

	proj := ProjectAssetBriefs(es, taskDir, []int64{assetID}, i2ID, 4500)
	if !proj.BodyDelivered {
		t.Fatalf("expected full delivery, got:\n%s", proj.Text)
	}
	for _, want := range []string{"实时投影交接", "body_delivered: true", "低权限用户可越权导出他人订单", "/api/export 匿名返回 401", "probe.py", "/api/v3/debug"} {
		if !strings.Contains(proj.Text, want) {
			t.Fatalf("live PG projection missing %q:\n%s", want, proj.Text)
		}
	}

	ckpt := buildPiCheckpoint(es, i2Node, filepath.Join(taskDir, fmt.Sprintf("i%d", i2ID)))
	if !strings.Contains(ckpt, "probe.py") || !strings.Contains(ckpt, "/api/v3/debug") {
		t.Fatalf("buildPiCheckpoint missing live projected prior-round artifacts/summary:\n%s", ckpt)
	}
}

func TestProjectAssetBriefsExcludesRetractedAndSupersededImmediatelyPG(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("asset-proj-retract", "PG实时投影剔除撤回/替换毒Fact测试", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	as := d.Assets()
	assetID, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://proj.corp.test/api", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	i1ID, err := es.AddNode(db.KindIntent, map[string]any{"summary": "首轮探测", "asset_ids": []int64{assetID}}, 5, "done", "planner", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	goodFactID, err := es.AddNode(db.KindFact, map[string]any{"summary": "实测 /api/v2/me 返回租户字段 tenant_id", "confidence": "observed"}, 5, db.StateFactConfirmed, "work#1", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	toxicRetractID, err := es.AddNode(db.KindFact, map[string]any{"summary": "TOXIC_RETRACT_CLAIM: 全站无鉴权接口", "confidence": "observed"}, 5, db.StateFactConfirmed, "work#1", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	toxicSuperID, err := es.AddNode(db.KindFact, map[string]any{"summary": "TOXIC_SUPERSEDED_CLAIM: 旧假设403为硬封禁", "confidence": "observed"}, 5, db.StateFactConfirmed, "work#1", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	deadEndID, err := es.AddNode(db.KindDeadEnd, map[string]any{
		"coverage_key": "proj.corp.test::/login::default-creds",
		"tested_scope": "POST /login 默认弱口令 admin/admin",
		"observed":     "HTTP 429 限速锁死",
	}, 3, db.StateDeadEndActive, "work#1", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	_ = es.Link(i1ID, db.RelYields, goodFactID)
	_ = es.Link(i1ID, db.RelYields, toxicRetractID)
	_ = es.Link(i1ID, db.RelYields, toxicSuperID)
	_ = es.Link(i1ID, db.RelYields, deadEndID)

	if _, err := es.RetractFact(toxicRetractID, db.StateFactRetracted, "证伪误报", "planner", 0); err != nil {
		t.Fatalf("RetractFact: %v", err)
	}
	newFactID, err := es.AddNode(db.KindFact, map[string]any{"summary": "新证：加 X-Forwarded-For 后 /admin 可达", "confidence": "observed"}, 5, db.StateFactConfirmed, "challenger", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := es.SupersedeFactStandalone(toxicSuperID, "一手原始输出反证", "challenger"); err != nil {
		t.Fatalf("SupersedeFactStandalone: %v", err)
	}

	taskDir := t.TempDir()
	proj := ProjectAssetBriefs(es, taskDir, []int64{assetID}, 0, 4500)
	if !proj.BodyDelivered || proj.TotalOmitted != 0 {
		t.Fatalf("expected full delivery, got delivered=%v omitted=%d", proj.BodyDelivered, proj.TotalOmitted)
	}
	if strings.Contains(proj.Text, "TOXIC_RETRACT_CLAIM") || strings.Contains(proj.Text, "TOXIC_SUPERSEDED_CLAIM") {
		t.Fatalf("retracted/superseded toxic fact leaked into live projection:\n%s", proj.Text)
	}
	for _, want := range []string{"tenant_id", fmt.Sprintf("#%d", newFactID), "X-Forwarded-For", "dead_end:proj.corp.test::/login::default-creds", "HTTP 429 限速锁死"} {
		if !strings.Contains(proj.Text, want) {
			t.Fatalf("live projection missing %q:\n%s", want, proj.Text)
		}
	}

	i2Node := &db.Node{ID: 99999, Payload: json.RawMessage(fmt.Sprintf(`{"summary":"二轮","asset_ids":[%d]}`, assetID))}
	ckpt := buildPiCheckpoint(es, i2Node, filepath.Join(taskDir, "i99999"))
	if strings.Contains(ckpt, "TOXIC_RETRACT_CLAIM") || strings.Contains(ckpt, "TOXIC_SUPERSEDED_CLAIM") {
		t.Fatalf("retracted/superseded toxic fact leaked into buildPiCheckpoint:\n%s", ckpt)
	}
	if strings.Count(ckpt, "实测 /api/v2/me 返回租户字段 tenant_id") != 1 {
		t.Fatalf("expected fact rendered exactly once in buildPiCheckpoint, got count=%d:\n%s",
			strings.Count(ckpt, "实测 /api/v2/me 返回租户字段 tenant_id"), ckpt)
	}
}

func TestProjectAssetBriefsExplicitOmittedIDsNoSilentTruncationPG(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("asset-proj-budget", "PG实时投影防静默截断测试", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	as := d.Assets()
	assetID, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://big.corp.test/app", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	findID, err := es.AddNode(db.KindFinding, map[string]any{"summary": "核心高危 SSRF 已验证", "severity": "high"}, 5, "confirmed", "work#1", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := es.AddNode(db.KindFact, map[string]any{
			"summary":    fmt.Sprintf("端点 #%02d /api/v1/module_%02d/resource 存在复杂租户鉴权与业务状态转换详情 %s", i, i, strings.Repeat("详细观测数据", 12)),
			"confidence": "observed",
		}, 5, db.StateFactConfirmed, "work#1", []int64{assetID}); err != nil {
			t.Fatal(err)
		}
	}

	proj := ProjectAssetBriefs(es, t.TempDir(), []int64{assetID}, 0, 950)
	if proj.BodyDelivered {
		t.Fatalf("expected partial delivery (body_delivered=false) under tight budget, got full:\n%s", proj.Text)
	}
	if len(proj.OmittedFacts) == 0 || proj.TotalOmitted != len(proj.OmittedFacts) {
		t.Fatalf("expected omitted_facts recorded, got facts=%v total=%d", proj.OmittedFacts, proj.TotalOmitted)
	}
	if !strings.Contains(proj.Text, fmt.Sprintf("#%d", findID)) || !strings.Contains(proj.Text, "核心高危 SSRF 已验证") {
		t.Fatalf("expected high-priority finding preserved:\n%s", proj.Text)
	}
	for _, want := range []string{"body_delivered: false", "未展开节点清单", "omitted_facts:", "node_detail(id)", fmt.Sprintf("#%d", proj.OmittedFacts[0])} {
		if !strings.Contains(proj.Text, want) {
			t.Fatalf("projection missing explicit omission marker %q:\n%s", want, proj.Text)
		}
	}
}

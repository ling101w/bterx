package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
)

func TestAssetBriefAppendAndTailTruncation(t *testing.T) {
	taskDir := t.TempDir()

	if err := AppendAssetBrief(taskDir, 101, 1, 1, "首轮侦察", "- 发现 /api/v1/export"); err != nil {
		t.Fatalf("AppendAssetBrief round 1: %v", err)
	}
	got, err := LoadAssetBrief(taskDir, 101)
	if err != nil {
		t.Fatalf("LoadAssetBrief: %v", err)
	}
	if !strings.Contains(got, "## Round 1 · Intent #1") || !strings.Contains(got, "/api/v1/export") {
		t.Fatalf("unexpected brief content:\n%s", got)
	}

	// Append >12KB of multi-byte UTF-8 Chinese text across several rounds; verify
	// file stays <= 12KB, remains valid UTF-8, and keeps the newest round intact.
	chunk := strings.Repeat("中文边界日志测试数据-0123456789\n", 80)
	for r := 2; r <= 8; r++ {
		body := fmt.Sprintf("第%d轮记录\n%sNEWEST_MARKER_%d", r, chunk, r)
		if err := AppendAssetBrief(taskDir, 101, int64(r), r, fmt.Sprintf("轮次%d", r), body); err != nil {
			t.Fatalf("AppendAssetBrief round %d: %v", r, err)
		}
	}
	capped, err := LoadAssetBrief(taskDir, 101)
	if err != nil {
		t.Fatalf("LoadAssetBrief after cap: %v", err)
	}
	if len(capped) > assetBriefMaxBytes {
		t.Fatalf("brief exceeded cap: got %d bytes, want <= %d", len(capped), assetBriefMaxBytes)
	}
	if !utf8.ValidString(capped) {
		t.Fatalf("capped brief is not valid UTF-8")
	}
	if !strings.HasPrefix(capped, assetBriefTruncPrefix) {
		t.Fatalf("expected truncation prefix %q, got head %q", assetBriefTruncPrefix, capped[:min(40, len(capped))])
	}
	if !strings.Contains(capped, "NEWEST_MARKER_8") {
		t.Fatalf("tail-preserving truncation dropped newest round marker")
	}
	if strings.Contains(capped, "/api/v1/export") {
		t.Fatalf("expected oldest round to be trimmed from head")
	}
}

func TestRenderAssetBriefsBlockRoundPivot(t *testing.T) {
	taskDir := t.TempDir()

	// Round 1 with no prior brief: zero overhead.
	if blk := RenderAssetBriefsBlock(taskDir, []int64{77}, 1); blk != "" {
		t.Fatalf("expected empty block on round 1 without brief, got:\n%s", blk)
	}

	// Round 2 even before any brief file exists: still enforces pivot discipline.
	blk2 := RenderAssetBriefsBlock(taskDir, []int64{77}, 2)
	if !strings.Contains(blk2, "【第 2 轮换面纪律") {
		t.Fatalf("expected round 2 pivot directive, got:\n%s", blk2)
	}

	// Round 2 with existing brief: includes both directive and asset brief excerpt.
	if err := AppendAssetBrief(taskDir, 77, 10, 1, "认证面探测", "- /login 已确认存在限速"); err != nil {
		t.Fatal(err)
	}
	blk2WithBrief := RenderAssetBriefsBlock(taskDir, []int64{77}, 2)
	if !strings.Contains(blk2WithBrief, "【第 2 轮换面纪律") || !strings.Contains(blk2WithBrief, "Asset #77") || !strings.Contains(blk2WithBrief, "/login 已确认存在限速") {
		t.Fatalf("unexpected round 2 block with brief:\n%s", blk2WithBrief)
	}
}

func TestAssetBriefCountRoundsAndRecordPG(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("asset-brief-test", "同资产跨轮简报与换面纪律测试", nil, 0, 0)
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
	i1ID, err := es.AddNode("intent", map[string]any{"summary": "首轮测试登录与导出接口", "asset_ids": []int64{assetID}}, 5, "done", "planner", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}

	factID, err := es.AddNode("fact", map[string]any{"summary": "/api/export 匿名返回 401，存在 X-Tenant-Id 头", "confidence": "observed"}, 5, "confirmed", "work#1", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	_ = es.Link(i1ID, db.RelYields, factID)

	findID, err := es.AddNode("finding", map[string]any{"summary": "低权限用户可越权导出他人订单", "severity": "high"}, 5, "confirmed", "work#1", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	_ = es.Link(i1ID, db.RelYields, findID)

	taskDir := t.TempDir()
	runDir1 := filepath.Join(taskDir, fmt.Sprintf("i%d", i1ID))
	if err := os.MkdirAll(runDir1, 0o755); err != nil {
		t.Fatal(err)
	}
	wpRaw := `{"stage":"导出接口越权已验证","dead_ends":["/api/login 爆破触发 429 限速"],"next_actions":["换 GraphQL 端点测跨租户变更"]}`
	if err := os.WriteFile(filepath.Join(runDir1, workpadFileName), []byte(wpRaw), 0o644); err != nil {
		t.Fatal(err)
	}

	i1Node, err := es.GetNode(i1ID)
	if err != nil {
		t.Fatal(err)
	}
	RecordIntentAssetBriefs(taskDir, es, i1Node, []int64{assetID}, 1, runDir1, harness.ReasonCompleted, nil)

	briefText, err := LoadAssetBrief(taskDir, assetID)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"实时投影交接", "body_delivered: true", "低权限用户可越权导出他人订单", "/api/export 匿名返回 401", "/api/login 爆破触发 429 限速", "换 GraphQL 端点测跨租户变更"} {
		if !strings.Contains(briefText, want) {
			t.Fatalf("asset brief missing %q:\n%s", want, briefText)
		}
	}

	// Create Intent 2 targeting the same asset: CountPriorAssetRounds must return 1 (so Round 2).
	i2ID, err := es.AddNode("intent", map[string]any{"summary": "二轮换 GraphQL 切面深挖", "asset_ids": []int64{assetID}}, 5, "open", "planner", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	i2Node, err := es.GetNode(i2ID)
	if err != nil {
		t.Fatal(err)
	}

	prior := CountPriorAssetRounds(es, i2Node, []int64{assetID})
	if prior != 1 {
		t.Fatalf("CountPriorAssetRounds = %d, want 1", prior)
	}

	// Verify buildPiCheckpoint embeds the per-asset brief excerpt on compaction.
	runDir2 := filepath.Join(taskDir, fmt.Sprintf("i%d", i2ID))
	_ = os.MkdirAll(runDir2, 0o755)
	ckpt := buildPiCheckpoint(es, i2Node, runDir2)
	if !strings.Contains(ckpt, "同资产历史轮次简报") || !strings.Contains(ckpt, "换 GraphQL 端点测跨租户变更") {
		t.Fatalf("buildPiCheckpoint missing asset brief excerpt:\n%s", ckpt)
	}
}

func TestRecordIntentAssetBriefsZeroWritebackFallbackNoFalseNegative(t *testing.T) {
	taskDir := t.TempDir()
	runDir1 := filepath.Join(taskDir, "i101")
	if err := os.MkdirAll(runDir1, 0o755); err != nil {
		t.Fatal(err)
	}
	intent1 := &db.Node{ID: 101, Payload: json.RawMessage(`{"summary":"首轮验证接口鉴权"}`)}

	// Case 1: 0 facts/findings, but worker produced final summary text before timeout.
	RecordIntentAssetBriefs(
		taskDir, nil, intent1, []int64{77}, 1, runDir1,
		harness.ReasonTimeout, nil,
		"已确认 /api/v1/export 返回 401，发现 X-Debug 头存在差异\n下一步测租户隔离",
	)
	brief1, err := LoadAssetBrief(taskDir, 77)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(brief1, "本轮退场摘要（未落库兜底）") || !strings.Contains(brief1, "/api/v1/export") {
		t.Fatalf("expected fallback summary in brief:\n%s", brief1)
	}
	if strings.Contains(brief1, "避开同类入口") {
		t.Fatalf("brief must not mislead next round to avoid entry:\n%s", brief1)
	}

	// Case 2: 0 facts/findings AND empty summary on timeout -> anti-false-negative guidance.
	runDir2 := filepath.Join(taskDir, "i102")
	if err := os.MkdirAll(runDir2, 0o755); err != nil {
		t.Fatal(err)
	}
	intent2 := &db.Node{ID: 102, Payload: json.RawMessage(`{"summary":"二轮复测"}`)}
	RecordIntentAssetBriefs(taskDir, nil, intent2, []int64{78}, 1, runDir2, harness.ReasonTimeout, nil, "")
	brief2, err := LoadAssetBrief(taskDir, 78)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(brief2, "避开同类入口") {
		t.Fatalf("timeout brief must not instruct avoiding entry:\n%s", brief2)
	}
	if !strings.Contains(brief2, "核对终端轨迹与目录产物") {
		t.Fatalf("expected neutral trace-check guidance in brief:\n%s", brief2)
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

	taskDir := t.TempDir()
	i1Node, _ := es.GetNode(i1ID)
	RecordIntentAssetBriefs(taskDir, es, i1Node, []int64{assetID}, 1, filepath.Join(taskDir, fmt.Sprintf("i%d", i1ID)), harness.ReasonCompleted, nil)

	// Retract one toxic fact and supersede the other in PG WITHOUT touching disk briefs.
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

	// Next Worker launch calls ProjectAssetBriefs directly -> toxic claims vanish immediately!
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

	// Pi compaction checkpoint must also exclude both retracted and superseded facts,
	// and must not duplicate already-rendered facts in the appended asset brief excerpt.
	i2Node := &db.Node{ID: 99999, Payload: json.RawMessage(fmt.Sprintf(`{"summary":"二轮","asset_ids":[%d]}`, assetID))}
	ckpt := buildPiCheckpoint(es, i2Node, filepath.Join(taskDir, "i99999"))
	if strings.Contains(ckpt, "TOXIC_RETRACT_CLAIM") || strings.Contains(ckpt, "TOXIC_SUPERSEDED_CLAIM") {
		t.Fatalf("retracted/superseded toxic fact leaked into buildPiCheckpoint:\n%s", ckpt)
	}
	if strings.Count(ckpt, "实测 /api/v2/me 返回租户字段 tenant_id") != 1 {
		t.Fatalf("expected fact rendered exactly once in buildPiCheckpoint (no duplication), got count=%d:\n%s",
			strings.Count(ckpt, "实测 /api/v2/me 返回租户字段 tenant_id"), ckpt)
	}
	// Verify RecordIntentAssetBriefs captures a settling intent even while PG state is still "running".
	iRunID, err := es.AddNode(db.KindIntent, map[string]any{"summary": "刚结束尚未落done的运行中意图", "asset_ids": []int64{assetID}}, 5, "running", "work#2", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	iRunNode, _ := es.GetNode(iRunID)
	RecordIntentAssetBriefs(taskDir, es, iRunNode, []int64{assetID}, 2, filepath.Join(taskDir, fmt.Sprintf("i%d", iRunID)), harness.ReasonTimeout, nil, "超时前已发现新入口 /api/v3/debug")
	snap, err := LoadAssetBrief(taskDir, assetID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(snap, fmt.Sprintf("Intent #%d", iRunID)) || !strings.Contains(snap, "/api/v3/debug") {
		t.Fatalf("settling running intent missing from materialized disk snapshot:\n%s", snap)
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
	var factIDs []int64
	for i := 0; i < 16; i++ {
		fid, err := es.AddNode(db.KindFact, map[string]any{
			"summary":    fmt.Sprintf("端点 #%02d /api/v1/module_%02d/resource 存在复杂租户鉴权与业务状态转换详情 %s", i, i, strings.Repeat("详细观测数据", 12)),
			"confidence": "observed",
		}, 5, db.StateFactConfirmed, "work#1", []int64{assetID})
		if err != nil {
			t.Fatal(err)
		}
		factIDs = append(factIDs, fid)
	}

	proj := ProjectAssetBriefs(es, t.TempDir(), []int64{assetID}, 0, 950)
	if proj.BodyDelivered {
		t.Fatalf("expected partial delivery (body_delivered=false) under tight budget, got full:\n%s", proj.Text)
	}
	if len(proj.OmittedFacts) == 0 || proj.TotalOmitted != len(proj.OmittedFacts) {
		t.Fatalf("expected omitted_facts recorded, got facts=%v total=%d", proj.OmittedFacts, proj.TotalOmitted)
	}
	// High-priority finding must be preserved first.
	if !strings.Contains(proj.Text, fmt.Sprintf("#%d", findID)) || !strings.Contains(proj.Text, "核心高危 SSRF 已验证") {
		t.Fatalf("expected high-priority finding preserved:\n%s", proj.Text)
	}
	for _, want := range []string{"body_delivered: false", "未展开节点清单", "omitted_facts:", "node_detail(id)", fmt.Sprintf("#%d", proj.OmittedFacts[0])} {
		if !strings.Contains(proj.Text, want) {
			t.Fatalf("projection missing explicit omission marker %q:\n%s", want, proj.Text)
		}
	}
	_ = factIDs
}

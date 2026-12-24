package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	ListMaterialsToolName = "list_materials"
	GetMaterialToolName   = "get_material"
	SaveMaterialToolName  = "save_material"
)

// Missing host/setting means off. Rechecked on every write for running sessions.
var IntelligenceEnabled func() bool
var IntelligenceRecord func(context.Context, int64, int64, string, db.IntelligenceInput) (int64, error)
var IntelligenceList func(context.Context, db.IntelligenceFilter) (*db.IntelligencePage, error)
var IntelligenceGet func(context.Context, int64, int64) (*db.Intelligence, error)
var MaterialSave func(context.Context, int64, int64, string, db.IntelligenceInput) (int64, error)
var CredentialRecorded func()
var CredentialMaterialBridge func(ctx context.Context, taskID, intelID int64, summary, content string)

func intelligenceEnabled() bool { return IntelligenceEnabled != nil && IntelligenceEnabled() }
func intelligenceSchema() map[string]any {
	return obj(map[string]any{
		"kind":       map[string]any{"type": "string", "enum": []string{"credential", "lead", "sensitive_data"}},
		"title":      str("简短标题，禁止包含密码、Token 或敏感数据原文"),
		"content":    str("实际获取的信息。凭据用 JSON 字符串保存账号/密码/Token 等；敏感数据仅少量样例、数量和文件位置，禁止整库粘贴"),
		"evidence":   str("真实来源：命令/请求/响应/文件位置及关键观察，禁止编造"),
		"confidence": map[string]any{"type": "string", "enum": []string{"observed", "inferred"}},
		"status":     str("凭据 unverified/verified/invalid；线索 pending/in_progress/dismissed/converted；敏感数据 suspected/confirmed/dismissed。省略时保守默认，verified 需要真实认证成功证据"),
		"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
	}, "kind", "title", "content", "evidence", "confidence")
}
func (t *ToolSet) saveIntelligence(ctx context.Context, nodeID int64, in db.IntelligenceInput) (int64, error) {
	if !intelligenceEnabled() || IntelligenceRecord == nil {
		return 0, fmt.Errorf("任务情报自动记录已关闭")
	}
	taskID := t.taskID
	if taskID <= 0 {
		taskID = RunInfoFrom(ctx).TaskID
	}
	if taskID <= 0 {
		return 0, fmt.Errorf("任务情报需要当前任务上下文")
	}
	if nodeID <= 0 {
		nodeID = t.ownerNode
	}
	if nodeID <= 0 {
		nodeID = RunInfoFrom(ctx).IntentID
	}
	id, err := IntelligenceRecord(ctx, taskID, nodeID, t.worker, in)
	if err == nil {
		t.writes.Intelligence++
	}
	return id, err
}
func (t *ToolSet) recordIntelligence() actool.CoreTool {
	return writeTool("record_intelligence", "记录当前任务实际获取的凭据、重要线索或敏感数据。任务和执行来源由系统绑定；凭据发现不等于验证成功。重复记录会去重。已有 insert_assets.auth 自动登记凭据，无需重复调用。", intelligenceSchema(), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var in db.IntelligenceInput
		if err := json.Unmarshal(raw, &in); err != nil {
			return actool.Errorf("无效情报参数"), nil
		}
		id, err := t.saveIntelligence(ctx, 0, in)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return actool.Text(fmt.Sprintf("intelligence recorded: %d", id)), nil
	})
}

// listMaterialsTool exposes a redacted index of task materials/credentials
// (accounts, Cookies, JWTs, API keys, leads) stored in task_intelligence. Safe
// for Planner, Worker, and MainAgent — raw secret contents are never returned here.
func (t *ToolSet) listMaterialsTool() actool.CoreTool {
	return readTool(ListMaterialsToolName,
		"查看当前任务（及直接关联父任务）物料/凭据库的脱敏目录（测试账号、Cookie、JWT、API Key、敏感线索等，不含明文秘密）。Planner 据此了解可用身份物料；Worker 查到 id 后调 get_material(id) 取真实凭据使用。",
		obj(map[string]any{
			"kind":   map[string]any{"type": "string", "enum": []string{"credential", "lead", "sensitive_data"}, "description": "可选：按物料类型过滤（默认查全部）"},
			"query":  str("可选：按标题/域名关键字过滤"),
			"limit":  intp("返回上限，默认 20，最大 50"),
		}),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if IntelligenceList == nil {
				return actool.Text(`{"items":[],"total":0,"note":"物料库存储未初始化"}`), nil
			}
			taskID := t.taskID
			if taskID <= 0 {
				taskID = RunInfoFrom(ctx).TaskID
			}
			if taskID <= 0 {
				return actool.Errorf("list_materials 需要当前任务上下文"), nil
			}
			var a struct {
				Kind  string `json:"kind"`
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &a)
			if a.Limit <= 0 || a.Limit > 50 {
				a.Limit = 20
			}
			page, err := IntelligenceList(ctx, db.IntelligenceFilter{
				TaskID: taskID,
				Kind:   strings.TrimSpace(a.Kind),
				Query:  strings.TrimSpace(a.Query),
				Limit:  a.Limit,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			items := make([]map[string]any, 0, len(page.Items))
			for _, it := range page.Items {
				row := map[string]any{
					"id":         it.ID,
					"kind":       it.Kind,
					"title":      redactIdentitySummary(it.Title),
					"status":     it.Status,
					"confidence": it.Confidence,
				}
				if len(it.AssetIDs) > 0 {
					row["asset_ids"] = it.AssetIDs
				}
				if it.Inherited {
					row["inherited"] = true
					row["source_task_id"] = it.TaskID
				}
				items = append(items, row)
			}
			return jsonResult(map[string]any{
				"total":  page.Total,
				"counts": page.Counts,
				"items":  items,
			})
		})
}

// getMaterialTool fetches the full content of one task material/credential by
// id for Workers and MainAgent (blocked from Planner to avoid bloating or
// leaking raw secrets into planning rounds).
func (t *ToolSet) getMaterialTool() actool.CoreTool {
	return readTool(GetMaterialToolName,
		"按 id 读取当前任务物料/凭据库中的完整内容（测试账号、Cookie、JWT、API Key、来源证据等），供 Worker 直接在请求/越权测试中使用。",
		obj(map[string]any{
			"id": idp("list_materials 返回的物料 id"),
		}, "id"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if IntelligenceGet == nil {
				return actool.Errorf("get_material 当前不可用：物料库未初始化"), nil
			}
			taskID := t.taskID
			if taskID <= 0 {
				taskID = RunInfoFrom(ctx).TaskID
			}
			if taskID <= 0 {
				return actool.Errorf("get_material 需要当前任务上下文"), nil
			}
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			if err := json.Unmarshal(raw, &a); err != nil || pid(a.ID) <= 0 {
				return actool.Errorf("id 必须为正整数"), nil
			}
			item, err := IntelligenceGet(ctx, taskID, pid(a.ID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(item)
		})
}

// saveMaterialTool lets Workers or operators (MainAgent) deposit test accounts,
// Cookies, JWTs, API keys, or reusable task materials into the shared vault
// independently of automatic intelligence extraction settings.
func (t *ToolSet) saveMaterialTool() actool.CoreTool {
	return writeTool(SaveMaterialToolName,
		"向当前任务共享物料/凭据库存入一条可复用的测试账号、Cookie、JWT、API Key 或关键物料，方便同任务其他 Worker 通过 list_materials / get_material 直接复用（title 禁止含密码/Token 原文，原文放 content）。",
		intelligenceSchema(),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in db.IntelligenceInput
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("无效物料参数: " + err.Error()), nil
			}
			if strings.TrimSpace(in.Kind) == "" {
				in.Kind = "credential"
			}
			if strings.TrimSpace(in.Confidence) == "" {
				in.Confidence = "observed"
			}
			taskID := t.taskID
			if taskID <= 0 {
				taskID = RunInfoFrom(ctx).TaskID
			}
			if taskID <= 0 {
				return actool.Errorf("save_material 需要当前任务上下文"), nil
			}
			nodeID := t.ownerNode
			if nodeID <= 0 {
				nodeID = RunInfoFrom(ctx).IntentID
			}
			saver := MaterialSave
			if saver == nil {
				saver = IntelligenceRecord
			}
			if saver == nil {
				return actool.Errorf("物料库存储未初始化"), nil
			}
			id, err := saver(ctx, taskID, nodeID, t.worker, in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			t.writes.Intelligence++
			return jsonResult(map[string]any{"ok": true, "material_id": id, "kind": in.Kind, "title": in.Title})
		})
}

// buildWorkerResourceIndex builds a compact 1-line startup index telling a
// Worker how many asset_notes and task materials exist for this intent/task, so
// it knows to pull them via list_asset_notes / list_materials without bloating
// the system prompt with raw notes or secrets.
func buildWorkerResourceIndex(ctx context.Context, taskID int64, ts *db.ExplorationStore, assetIDs []int64) string {
	var parts []string
	if ts != nil && len(assetIDs) > 0 {
		if notes, err := ts.AssetNotesForAssets(assetIDs, 6); err == nil && len(notes) > 0 {
			parts = append(parts, fmt.Sprintf("本资产有 %d 条前人备注（含 WAF/鉴权踩坑，调 list_asset_notes 查看）", len(notes)))
		}
	}
	if taskID > 0 && IntelligenceList != nil {
		if page, err := IntelligenceList(ctx, db.IntelligenceFilter{TaskID: taskID, Limit: 5}); err == nil && page != nil && page.Total > 0 {
			credN := page.Counts["credential"]
			if credN > 0 {
				parts = append(parts, fmt.Sprintf("任务物料库有 %d 份物料（含 %d 份凭据/账号，调 list_materials / get_material 取用）", page.Total, credN))
			} else {
				parts = append(parts, fmt.Sprintf("任务物料库有 %d 份共享物料（调 list_materials / get_material 取用）", page.Total))
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "\n\n【可用线索/物料索引（1 行目录，正文按需调工具拉取）】：\n" + strings.Join(parts, "；")
}
func intelligenceWorkflow(ctx context.Context, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	enabled := intelligenceEnabled() && RunInfoFrom(ctx).TaskID > 0
	out := make([]actool.CoreTool, 0, len(tools))
	hasRecord := false
	hasFact := false
	for _, tool := range tools {
		if tool.Name() == "record_intelligence" {
			if !enabled {
				continue
			}
			hasRecord = true
		}
		if tool.Name() == "record_fact" {
			raw, _ := json.Marshal(tool.InputSchema())
			var schema map[string]any
			if json.Unmarshal(raw, &schema) == nil {
				props, _ := schema["properties"].(map[string]any)
				if props != nil {
					delete(props, "intelligence")
					if enabled {
						props["intelligence"] = map[string]any{"type": "array", "maxItems": 20, "description": "随事实一次写回情报，与 save_material 共享任务物料库；单独存凭据/物料用 save_material", "items": intelligenceSchema()}
						hasFact = true
					}
				}
				tool = DecorateTool(tool, tool.Description(), schema)
			}
		}
		out = append(out, tool)
	}
	guide := ""
	if enabled && (hasRecord || hasFact) {
		guide = "\n\n**任务情报记录已开启**：发现凭据、值得跟进的线索或真实敏感数据时立即结构化写回，不等用户追问；结束前检查遗漏。record_fact 可附 intelligence 数组一起写回，每条事实/批量 facts 的元素均支持；单独记录凭据/物料用 save_material。insert_assets.auth 已由后端自动登记，勿重复调用。只记录新增、有价值的信息，普通指纹/端口状态仍仅作 fact。title 禁止包含秘密原文；正文带实际内容和来源。凭据默认未验证，只有真实认证成功才标 verified；推断必须 inferred；敏感数据写类型、数量、少量样例、文件位置，勿粘整库。"
	}
	return out, guide
}

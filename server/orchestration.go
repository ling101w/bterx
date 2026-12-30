package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"zhixu/agent"
	"zhixu/db"
	"zhixu/intercept"
	"zhixu/traffic"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// jsonResult marshals v to a JSON tool result.
func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// 本文件实现 P2「跨任务编排工具集」(docs/跑分编排 §2 P2)。这些是 host 工具——需要
// 访问 Manager(任意任务的 Store)、Engine(暂停)、以及建任务流程,所以住在 server 层。
// 读类工具把「现有 per-task 工具」重定向到目标任务的 store 上跑(建一个临时 ToolSet
// 并 Call 其对应工具),从而复用完全相同的逻辑;控制类(spawn/pause)直接调 Manager/Engine。
// 它们像流量工具一样 seed 进 tools 表、按 agent 绑定(只绑给编排 agent 才可见)。

// hostTools is the runtime host-tool provider fed to ToolAugment: traffic tools
// (gated by capture) + cross-task orchestration tools + user-defined custom tools.
// The second return is the names of custom tools flagged `deferred` (schema
// withheld, routed via SearchExtraTools/ExecuteExtraTool). Per-agent binding still
// decides who actually sees any of them.
//
//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools() ([]actool.CoreTool, map[string][]string) {
	tools := append(s.m.HostTools(), s.orchestrationTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.platformTools()...) // 平台操作工具(建改 skill/工具/MCP，给 Auto 用)
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] 加载失败: %v", err)
		return tools, nil
	}
	tools = append(tools, custom...)
	// deferred custom tools → name -> its bound agent keys. ToolAugment turns a
	// name into a deferred entry only for agents it's actually bound to (so we don't
	// advertise a tool the per-agent binding will drop from the callable set).
	deferred := map[string][]string{}
	rows, _ := s.m.pg.ListCustomTools()
	for _, t := range rows {
		if t.Deferred && t.Enabled {
			deferred[t.Key] = t.Agents
		}
	}
	return tools, deferred
}

// orchestrationTools returns the cross-task tool set. Bound per-agent via the
// tools table (default: no binding — opt-in for orchestration agents).
func (s *Server) orchestrationTools() []actool.CoreTool {
	base := []actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolPauseTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolBindFindingTraffic(),
	}
	base = append(base, s.findingCaseTools()...)
	return base
}

// --- schema helpers ---

func strParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// taskIDParam accepts either a string ("5") or an integer (5) using JSON Schema
// anyOf so OpenAI, Anthropic, DeepSeek, GLM, and Gemini-compatible gateways all
// accept the schema without rejecting array-typed "type" fields.
func taskIDParam(desc string) map[string]any {
	return map[string]any{
		"anyOf": []map[string]any{
			{"type": "string"},
			{"type": "integer"},
		},
		"description": desc,
	}
}

// parseTaskIDParam normalizes a task_id argument that may arrive as a JSON
// string ("5") or a JSON integer (5).
func parseTaskIDParam(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil && n > 0 {
		return strconv.FormatInt(n, 10)
	}
	return ""
}

// parseProfileID reads an LLM profile id from a tool arg that may arrive as a JSON
// number (5) or a numeric string ("5"); returns 0 when absent/unparseable.
func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// delegateToTask resolves the `task_id` in the input, builds a ToolSet bound to
// that task's store, strips task_id, and calls the chosen per-task tool — so the
// cross-task read reuses the exact in-task logic against another task.
func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID json.RawMessage `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	taskID := parseTaskIDParam(head.TaskID)
	if taskID == "" {
		return actool.Errorf("task_id 为必填"), nil
	}
	t, ok := s.m.Task(taskID)
	if !ok {
		return actool.Errorf("task 不存在: " + taskID), nil
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tsx.SetNotify(t.Notify)         // 通用唤醒（无专用回调的写操作走它；读工具为 no-op）
	tsx.SetNotifyHint(t.NotifyHint) // add_hint → 记一条「人新增了 N 条战略提示：…」触发并唤醒 planner
	return pick(tsx).Call(ctx, inner, nil)
}

// --- tools ---

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"列出所有任务(id/描述/目标/状态/运行时长/父任务/LLM 配置)，编排 agent 用它掌握全局、看哪些任务卡太久、各自用哪个 LLM。运行时长只累计实际执行时间，暂停、排队和终态后的时间不计入。llm_profile：任务 planner/worker 用的配置名，(激活配置)=跟随全局激活。",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			// id -> name to resolve each task's pinned LLM profile.
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				lifecycle := t.lifecycleSnapshot()
				dur := taskRunSeconds(lifecycle.ActiveRunSeconds, lifecycle.RunSegmentStartedAt, time.Now().Unix(), status, lifecycle.Paused, lifecycle.Queued)
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(激活配置)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d(已删除)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

// toolListLLMProfiles lists the available LLM profiles (name/model/active) so an
// orchestration agent can pick one for spawn_task's llm_profile. Never leaks keys.
func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"列出可用的 LLM 配置(profile)：id、名称、模型、格式、是否为当前激活配置。用 id 给 spawn_task 的 llm_profile_id 参数指定子任务专属 LLM（如侦察用便宜模型、利用用强模型）。不含 API Key。",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"新建一个子任务并启动探索引擎，返回 task_id。用于把一件事(如一道题/一个目标)派成独立任务。parent_ref 可选：填当前编排关联的父任务 id 做父子关联。",
		objSchema(map[string]any{
			"description":            strParam("任务描述(简短标题)"),
			"goal":                   strParam("任务目标(要达成什么)"),
			"parent_ref":             strParam("可选：父任务 id(做父子关联)"),
			"source_task_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": fmt.Sprintf("可选：只读继承的来源任务 id 列表(最多 %d 个)。子任务可只读引用这些任务已探明的资产/结论作为起点；与 parent_ref 的纯父子指针不同，这是内容继承。", db.MaxTaskSourceCount)},
			"llm_profile_id":         map[string]any{"type": "integer", "description": "可选：指定本子任务 planner/worker 用的 LLM 配置 id(见 list_llm_profiles)；留空则继承父任务、再回退全局激活配置"},
			"timeout_seconds":        map[string]any{"type": "integer", "description": "可选：任务级超时(秒)。到点后触发优雅收尾并进入 timeout 终态；留空或 0 = 不限时"},
			"plan_heartbeat_seconds": map[string]any{"type": "integer", "description": "可选：planner 心跳触发间隔(秒)。距上轮规划结束/任务开始满该值且期间无触发 → 触发一轮规划(兜底死锁 + 唤醒去监督飞行中的 worker)。留空或 0 = 默认 600(10min)；显式配置下限 60s；"},
			"seed_first_intent":      map[string]any{"type": "boolean", "description": "可选：创建时直接下发一条种子意图(内容=描述+目标)让 worker 免等首轮 planner 直接开跑；省略时智能判断（单目标默认 true，检测到 ≥2 个不同域名/IP 的多资产清单自动 false 交由 Planner 首轮并行拆单）；显式传 true/false 则严格按传参生效。"},
		}, "description", "goal"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Description          string          `json:"description"`
				Goal                 string          `json:"goal"`
				ParentRef            string          `json:"parent_ref"`
				SourceTaskIDs        []string        `json:"source_task_ids"`
				LLMProfileID         json.RawMessage `json:"llm_profile_id"`
				TimeoutSeconds       int             `json:"timeout_seconds"`
				PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
				SeedFirstIntent      *bool           `json:"seed_first_intent"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Description) == "" {
				a.Description = "未命名任务"
			}
			if strings.TrimSpace(a.Goal) == "" {
				return actool.Errorf("goal 为必填"), nil
			}
			if a.TimeoutSeconds < 0 {
				a.TimeoutSeconds = 0
			}
			// 只读继承来源任务：数量上限 + 每个 id 有效/去重/存在，校验规则与 HTTP 建任务一致。
			if len(a.SourceTaskIDs) > db.MaxTaskSourceCount {
				return actool.Errorf(fmt.Sprintf("关联任务最多选择 %d 个", db.MaxTaskSourceCount)), nil
			}
			sourceIDs := make([]int64, 0, len(a.SourceTaskIDs))
			seenSources := map[int64]bool{}
			for _, raw := range a.SourceTaskIDs {
				id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
				if err != nil || id <= 0 || seenSources[id] {
					return actool.Errorf("关联任务 id 无效或重复"), nil
				}
				if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
					return actool.Errorf(fmt.Sprintf("关联任务 #%d 不存在", id)), nil
				}
				seenSources[id] = true
				sourceIDs = append(sourceIDs, id)
			}
			// LLM profile resolution: explicit id > inherit parent's pin > active(nil).
			var pin *int64
			if id := parseProfileID(a.LLMProfileID); id > 0 {
				if _, ok := s.loadProfileConfig(id); !ok {
					return actool.Errorf(fmt.Sprintf("LLM 配置 #%d 不存在或未设置 API Key", id)), nil
				}
				pin = &id
			} else if a.ParentRef != "" {
				if pt, ok := s.m.Task(a.ParentRef); ok {
					pin = pt.LLMProfileID
				}
			}
			var llmIDs []int64
			if pin != nil {
				llmIDs = []int64{*pin}
			}
			name := ""
			autoTitleEnabled := s.m.pg.GetBool(db.SettingTaskAutoTitle, false)
			if autoTitleEnabled {
				if err := ctx.Err(); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				active, activeErr := s.m.pg.ActiveProfile()
				if activeErr != nil {
					log.Printf("[auto-title] active profile lookup failed: %v", activeErr)
				} else if active == nil {
					log.Printf("[auto-title] no active profile")
				} else if prov, _, providerOK := s.providerForProfile(active.ID); providerOK {
					titleCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
					defer cancel()
					generated, titleErr := agent.GenerateAutoTitle(titleCtx, prov, a.Description+"\n"+a.Goal)
					if err := ctx.Err(); err != nil {
						return actool.Errorf(err.Error()), nil
					}
					if titleErr == nil {
						name = generated
					} else {
						log.Printf("[auto-title] task title generation failed: %v", titleErr)
					}
				} else {
					log.Printf("[auto-title] task provider unavailable for active profile %d", active.ID)
				}
			}
			if autoTitleEnabled {
				if err := ctx.Err(); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			t, err := s.m.CreateTaskWithOptions(a.Description, a.Goal, db.TaskCreateOptions{
				Name:                 name,
				SourceTaskIDs:        sourceIDs,
				LLMProfileIDs:        llmIDs,
				TimeoutSeconds:       a.TimeoutSeconds,
				PlanHeartbeatSeconds: a.PlanHeartbeatSeconds,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.ParentRef != "" {
				t.ParentRef = a.ParentRef
				if id, e := strconv.ParseInt(t.ID, 10, 64); e == nil {
					_ = s.m.PG().SetParentRef(id, a.ParentRef)
				}
			}
			// 共享的建后流程,与 HTTP 建任务(server.go createTask)复用同一段 launchTask:
			// seed + 后台可见地做目标分解(第0轮/LLM步骤/逐条goal + Goal 判定 worker_first/planner_first) + engine.Run。
			// seed_first_intent 省略(nil)时交由第 0 轮 Goal Agent 结合附件清单/范围/目标数与代码硬护栏共同判定。
			s.launchTask(t, a.Description+" "+a.Goal, a.SeedFirstIntent)
			return actool.Text(fmt.Sprintf("task created: %s", t.ID)), nil
		})
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "暂停指定任务(停止其 planner/worker 循环)。",
		objSchema(map[string]any{"task_id": taskIDParam("要暂停的任务 id")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			taskID := parseTaskIDParam(a.TaskID)
			t, ok := s.m.Task(taskID)
			if !ok {
				return actool.Errorf("task 不存在: " + taskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + taskID), nil
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "读指定任务的探索图总览(同 graph_overview：资产计数/frontier/发现/覆盖等)，用 task_id 指定任务。",
		objSchema(map[string]any{"task_id": taskIDParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "读指定任务的确认漏洞(含 flag/PoC；每条带 id/task_id/intent_id/vulnclass/severity/摘要/状态)，用 task_id 指定任务。",
		objSchema(map[string]any{"task_id": taskIDParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	return wrTool("add_task_hint", "给指定任务注入战略提示(该任务的 planner 下轮生成意图时会读到)。\n"+
		"★优先批量：多条提示放进 hints 数组一次提交（返回 ids 数组，与 hints 等长同序，失败项 id=0）；单条则省略 hints 直接给顶层 text。",
		objSchema(map[string]any{
			"task_id":      taskIDParam("任务 id"),
			"hints":        map[string]any{"type": "array", "description": "【优先用这个】提示数组，每个元素字段同顶层（text/asset_ids/traffic_refs）。", "items": objSchema(map[string]any{"text": strParam("提示内容"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()})},
			"text":         strParam("[单条] 提示内容"),
			"traffic_refs": agent.HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "锚定的资产 id（可选，0/1/多个；该任务内的资产 id）"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"看指定任务里某个 work(意图)的执行过程：get_task_worker_trace(task_id, intent_id) 看步骤摘要；再带 step_ids=[...] 取那几步完整内容(一次最多 5 个,多传只返回前 5 个)。",
		objSchema(map[string]any{
			"task_id":   taskIDParam("任务 id"),
			"intent_id": map[string]any{"type": "integer", "description": "意图 id(该任务里的 work)"},
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：要取完整内容的步骤 id(一次最多 5 个,多传只返回前 5 个,其余在 omitted_step_ids 里列出)"},
		}, "task_id", "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "列出指定任务里跑过哪些 work(意图) + 各自步数，用于发现哪些 work 值得翻看(再用 get_task_worker_trace)。",
		objSchema(map[string]any{"task_id": taskIDParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "在指定任务里按关键字搜索所有 work 的执行过程(返回命中步骤摘要 + intent_id)。",
		objSchema(map[string]any{"task_id": taskIDParam("任务 id"), "q": strParam("搜索关键字")}, "task_id", "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"读指定任务里某个探索图节点的完整内容(发现/事实/意图/目标：摘要 + 详情/证据/PoC)。id 为探索节点 id(如 report_finding 返回、或 list_task_findings 里的 id)。写漏洞报告前用它取该漏洞的完整证据。",
		objSchema(map[string]any{
			"task_id": taskIDParam("任务 id"),
			"id":      map[string]any{"type": "integer", "description": "探索图节点 id(非资产 id)"},
		}, "task_id", "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).NodeDetailTool)
		})
}

// toolUpdateFindingReport writes/overwrites a finding's detailed Markdown report.
// finding_id is the id report_finding returned ("finding recorded: <id>", the
// finding node id). The write (SetFindingReportByNodeID) is keyed by node_id and
// task-agnostic, so this host tool needs no task_id / exploration store.
func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"为已登记的漏洞写入/更新【详细报告】(Markdown 全文,整段覆盖旧内容)。finding_id 传 report_finding 返回的那个 id(\"finding recorded: <id>\" 里的数字)。报告建议包含:漏洞概述、影响与危害、复现步骤、证据/PoC、修复建议。",
		objSchema(map[string]any{
			"finding_id":       map[string]any{"type": "integer", "description": "目标漏洞 id(report_finding 返回的 id)"},
			"report":           strParam("详细报告全文,Markdown 格式"),
			"evidence_version": map[string]any{"type": "integer", "description": "get_finding_traffic 返回的证据 version；用于防止报告覆盖新的证据变更"},
		}, "finding_id", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				FindingID       json.RawMessage `json:"finding_id"`
				Report          string          `json:"report"`
			}
			_ = json.Unmarshal(in, &a)
			nodeID := parseProfileID(a.FindingID) // 复用「数字或数字字符串」解析
			if nodeID <= 0 {
				return actool.Errorf("finding_id 无效"), nil
			}
			fid, err := s.m.pg.FindingIDByNodeID(nodeID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if fid > 0 {
				if err := s.checkCaseReviewScope(ctx, "update_finding_report", findingCaseRequest{FindingID: json.RawMessage(i64s(fid))}); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f, err := s.m.pg.GetFinding(fid); err == nil && f != nil && f.TaskID != nil {
					if err := s.archiveFindingScreenshots(*f.TaskID, a.Report); err != nil {
						return actool.Errorf("归档报告截图失败: " + err.Error()), nil
					}
				}
				if conversationID := intercept.ConvIDFromContext(ctx); conversationID > 0 {
					if err := s.m.pg.SetFindingReportConversationID(fid, conversationID); err != nil {
						return actool.Errorf("关联报告对话失败: " + err.Error()), nil
					}
				}
			}
			n, err := s.m.pg.SetFindingReportVersionByNodeID(ctx, nodeID, a.Report, a.EvidenceVersion)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == 0 {
				return actool.Errorf(fmt.Sprintf("未找到 finding_id=%d 对应的漏洞记录(先用 report_finding 登记)", nodeID)), nil
			}
			return actool.Text(fmt.Sprintf("finding %d report updated (%d chars)", nodeID, len(a.Report))), nil
		})
}

// deriveTaskStatus mirrors resolvedTaskStatus for the list_tasks tool.
func (s *Server) deriveTaskStatus(t *Task) string {
	return s.resolvedTaskStatus(t)
}


// seedOrchestrationTools synchronizes all built-in server/orchestration/platform
// tools and built-in prompts directly from Go code ("Code as Source of Truth"),
// replacing 20+ legacy v1..v21 one-shot migration patches while preserving every
// user customization (tools.user_customized=true and agent_prompts.updated_by!='system').
func (s *Server) seedOrchestrationTools() {
	pg := s.m.PG()
	autoAgents := json.RawMessage(`["auto"]`)
	autoAndReporter := json.RawMessage(`["auto","reporter"]`)
	reporterOnly := json.RawMessage(`["reporter"]`)
	trafficReaderAgents := json.RawMessage(`["auto","reporter","worker","planner","mainagent","pentest"]`)
	retesterOnly := json.RawMessage(`["retester"]`)

	liveKeys := make([]string, 0, 96)
	for _, sd := range agent.BuiltinToolSeeds() {
		liveKeys = append(liveKeys, sd.Key)
	}
	for _, t := range traffic.SeedToolMetas() {
		liveKeys = append(liveKeys, t.Name())
	}

	for _, t := range s.orchestrationTools() {
		schema, err := json.Marshal(t.InputSchema())
		if err != nil {
			log.Printf("[tools] marshal %s schema failed: %v", t.Name(), err)
			continue
		}
		bindings := autoAgents
		switch t.Name() {
		case "bind_finding_traffic", "search_finding_duplicates", "get_finding_record",
			"merge_finding_records", "suggest_finding_merge",
			"complete_finding_case_review", "update_finding_case_report":
			bindings = reporterOnly
		case "get_finding_traffic":
			bindings = trafficReaderAgents
		case "update_finding_report", "get_task_node_detail", "list_task_findings",
			"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
			"get_task_graph":
			bindings = autoAndReporter
		default:
			if strings.Contains(t.Name(), "finding_case") {
				bindings = reporterOnly
			}
		}
		if err := pg.SyncSystemTool(t.Name(), t.Description(), schema, bindings); err != nil {
			log.Printf("[tools] sync %s failed: %v", t.Name(), err)
		}
		liveKeys = append(liveKeys, t.Name())
	}
	for _, t := range s.platformTools() {
		schema, err := json.Marshal(t.InputSchema())
		if err != nil {
			log.Printf("[tools] marshal %s schema failed: %v", t.Name(), err)
			continue
		}
		if err := pg.SyncSystemTool(t.Name(), t.Description(), schema, autoAgents); err != nil {
			log.Printf("[tools] sync %s failed: %v", t.Name(), err)
		}
		liveKeys = append(liveKeys, t.Name())
	}
	for _, t := range s.findingRetestTools() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := pg.SyncSystemTool(t.Name(), t.Description(), schema, retesterOnly); err != nil {
			log.Printf("[tools] sync %s failed: %v", t.Name(), err)
		}
		liveKeys = append(liveKeys, t.Name())
	}

	// Ensure default reporter agent exists on fresh DB (one-shot so manual deletion sticks)
	// and keep uncustomized reporter prompt + trigger synced with code.
	s.seedReporterAgent()
	if rep, err := pg.GetAgentByKey("reporter"); err == nil && rep != nil {
		if updated, perr := pg.SyncSystemPrompt(rep.ID, agent.ReporterDefaultPrompt); perr != nil {
			log.Printf("[prompts] sync reporter 失败: %v", perr)
		} else if updated {
			log.Printf("[prompts] reporter 默认提示词已从代码同步最新")
		}
	}
	s.upgradeReporterTriggerMessage()
	if s.m.pg.GetBool(settingBrowserScreenshot, false) {
		if err := s.setReporterBrowserScreenshotVisibility(true); err != nil {
			log.Printf("[reporter] 截图 MCP 启动配置同步失败: %v", err)
		}
	}

	// Preserve dedicated domain migrations & interrupted review recovery.
	s.seedFindingTrafficTools()
	s.seedFindingWorkflowTools()
	s.seedFindingCaseTools()
	s.retireLegacyAgents()

	// Automatically prune retired, uncustomized built-in system tools no longer in Go code.
	if pruned, err := pg.PruneRetiredSystemTools(liveKeys); err != nil {
		log.Printf("[tools] prune retired system tools failed: %v", err)
	} else if pruned > 0 {
		log.Printf("[tools] 已自动清理 %d 条已退役未定制内置工具", pruned)
	}
}

// runOnceMigration executes a one-shot startup migration atomically via
// db.DB.RunOnceMigration. If fn returns any error, the transaction rolls back,
// flag is NOT persisted, and the error is logged so the next startup retries.
func (s *Server) runOnceMigration(flag string, fn func(tx *db.MigrationTx) error) bool {
	ctx := s.ctx
	if ctx == nil || ctx.Err() != nil {
		ctx = context.Background()
	}
	ran, err := s.m.pg.RunOnceMigration(ctx, flag, fn)
	if err != nil {
		log.Printf("[migration] %s failed (rolled back, flag unset): %v", flag, err)
		return false
	}
	return ran
}

// retireLegacyAgents disables legacy chain_reviewer and experimental standalone
// reviewer agents once on existing databases so they do not compete with the
// unified Planner/Dreamer/Challenger loop.
func (s *Server) retireLegacyAgents() {
	const flag = "retire_legacy_agents_v2"
	var disabledTriggers, disabledAgents int64
	ran := s.runOnceMigration(flag, func(tx *db.MigrationTx) error {
		res, err := tx.Exec(`UPDATE agent_triggers SET enabled=false, updated_at=now() WHERE agent_key=$1 AND enabled=true`, agent.ChainReviewerKey)
		if err != nil {
			return err
		}
		disabledTriggers, err = res.RowsAffected()
		if err != nil {
			return err
		}
		res, err = tx.Exec(`UPDATE agents SET enabled=false, updated_at=now() WHERE key IN ($1, 'reviewer') AND enabled=true`, agent.ChainReviewerKey)
		if err != nil {
			return err
		}
		disabledAgents, err = res.RowsAffected()
		return err
	})
	if !ran {
		return
	}
	if disabledTriggers > 0 {
		log.Printf("[agents] 已停用 %d 条旧版 chain_reviewer 触发器", disabledTriggers)
	}
	if disabledAgents > 0 {
		log.Printf("[agents] 已停用 %d 个退役旧版 agent（chain_reviewer / reviewer）", disabledAgents)
	}
}

// reporterToolCallMessage 聚焦真实证据、实测严重等级与独立可运行 Python 复现 PoC，直连 run_dir/intent_id 免盘搜，同源重复走精炼快速通道。
const reporterToolCallMessage = "上面刚有一个漏洞被 report_finding 登记。请读取返回 JSON 的 finding_node_id（探索节点 ID）、intent_id 与 run_dir，" +
	"先用 get_task_node_detail(task_id, id=finding_node_id) 读取完整证据；如需回溯步骤直接用该 intent_id 或 run_dir（严禁 find / 全盘检索，无需查流量库或绑定流量）。" +
	"若命中【同源/重复快速通道】或已有同根因主报告，限 ≤6 步工具调用完成精炼增量报告并注明关联主漏洞；低危/信息类保持精炼，严禁泛化最坏后果模板。" +
	"独立漏洞报告必须包含清晰复现步骤与可直接运行的 Python 3 复现 PoC 脚本。" +
	"最后调用 update_finding_report(finding_id=finding_node_id, report) 保存。不要和独立漏洞 finding_id 混用。"

const reporterToolCallMessageV5 = "上面刚有一个漏洞被 report_finding 登记。请读取返回 JSON 的 finding_node_id（探索节点 ID），" +
	"先用 get_task_node_detail(task_id, id=finding_node_id) 读取完整证据并按需查阅任务执行轨迹（无需查流量库或绑定流量）。" +
	"若为低危/信息类保持报告精炼，严禁套用与目标架构不符的泛化最坏后果模板。" +
	"报告必须包含清晰的复现步骤与可直接独立运行的 Python 3 复现 PoC 脚本。" +
	"最后调用 update_finding_report(finding_id=finding_node_id, report) 保存。不要和独立漏洞 finding_id 混用。"

const reporterToolCallMessageV4 = "上面刚有一个漏洞被 report_finding 登记。请读取返回 JSON 的 finding_id（独立漏洞记录 ID）与 finding_node_id（探索节点 ID），" +
	"先用 get_task_node_detail(task_id, id=finding_node_id) 读取完整证据并按需查阅任务执行轨迹（无需查流量库或绑定流量）。" +
	"撰写报告前务必调用一次 cvss_evaluate(finding_id=finding_id, vector, metric_reasons, evidence_status, cwe_id, vuln_class, route, param) 计算并持久化 FIRST CVSS 3.1 评分与向量（若为低危/信息类保持报告精炼、禁套与目标架构不符的泛化最坏后果模板）。" +
	"报告必须包含清晰的复现步骤与可直接独立运行的 Python 3 复现 PoC 脚本。" +
	"最后调用 update_finding_report(finding_id=finding_node_id, report) 保存。不要混用两种编号。"

const reporterToolCallMessageV3 = "上面刚有一个漏洞被 report_finding 登记。请读取返回 JSON 的 finding_id（独立漏洞记录 ID）与 finding_node_id（探索节点 ID），" +
	"先用 get_finding_traffic(finding_id) 读取当前证据清单及其 version（空清单是正常情况，照常写报告）；" +
	"若运行指引启用自动绑定，在读取前先核实并关联本次漏洞的流量。节点详情使用 finding_node_id。" +
	"撰写报告前务必调用一次 cvss_evaluate(finding_id=finding_id, vector, metric_reasons, evidence_status, cwe_id, vuln_class, route, param) 计算并持久化 FIRST CVSS 3.1 评分与向量（若为低危/信息类保持报告精炼、禁套与目标架构不符的泛化最坏后果模板）。" +
	"最后调用 update_finding_report(finding_id=finding_node_id, report, evidence_version=实际读取版本) 保存，" +
	"evidence_version 必须传，否则报告会被永久标记为待更新。不要混用两种编号。"

const reporterToolCallMessageV2 = "上面刚有一个漏洞被 report_finding 登记。请读取返回 JSON 的 finding_id（独立漏洞记录 ID）与 finding_node_id（探索节点 ID），" +
	"先用 get_finding_traffic(finding_id) 读取当前证据清单及其 version（空清单是正常情况，照常写报告）；" +
	"若运行指引启用自动绑定，在读取前先核实并关联本次漏洞的流量。节点详情使用 finding_node_id。" +
	"最后调用 update_finding_report(finding_id=finding_node_id, report, evidence_version=实际读取版本) 保存，" +
	"evidence_version 必须传，否则报告会被永久标记为待更新。不要混用两种编号。"

const reporterToolCallMessageV1 = "上面刚有一个漏洞被 report_finding 登记。请从触发上下文里取出 finding_id" +
	"（工具返回 \"finding recorded: <id>\" 里的数字）与任务 id，按你的职责撰写该漏洞的详细报告，" +
	"最后调用 update_finding_report(finding_id, report) 保存。"

// upgradeReporterTriggerMessage upgrades unedited legacy default reporter trigger
// messages to the current code default while preserving user-customized triggers.
func (s *Server) upgradeReporterTriggerMessage() {
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || t.ToolCallMessage == reporterToolCallMessage {
			continue
		}
		if t.ToolCallMessage == reporterToolCallMessageV1 || t.ToolCallMessage == reporterToolCallMessageV2 || t.ToolCallMessage == reporterToolCallMessageV3 || t.ToolCallMessage == reporterToolCallMessageV4 || t.ToolCallMessage == reporterToolCallMessageV5 || strings.Contains(t.ToolCallMessage, "update_finding_reproduction") {
			t.ToolCallMessage = reporterToolCallMessage
			if err := s.m.pg.UpdateTrigger(t); err != nil {
				log.Printf("[reporter] sync trigger %d failed: %v", t.ID, err)
			}
		}
	}
}

// seedReporterAgent 预置一个「报告撰写」自定义 agent(builtin=false，可在 UI 编辑/删除)：
// 一次性(settings flag 守卫)：用户删掉后不再重建。
func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	var created bool
	ran := s.runOnceMigration(flag, func(tx *db.MigrationTx) error {
		exist, err := tx.GetAgentByKey("reporter")
		if err != nil {
			return err
		}
		if exist != nil {
			return nil
		}
		a, err := tx.CreateAgent("reporter", "报告撰写",
			"漏洞详细报告撰写：发现漏洞时自动触发，查取证据与执行过程后写 Markdown 报告并回写。")
		if err != nil {
			return fmt.Errorf("create reporter agent: %w", err)
		}
		if err := tx.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
			return fmt.Errorf("seed reporter prompt: %w", err)
		}
		if err := tx.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
			return fmt.Errorf("set reporter trigger behavior: %w", err)
		}
		if _, err := tx.CreateTrigger(&db.AgentTrigger{
			AgentKey:        "reporter",
			Enabled:         true,
			OnToolCall:      true,
			ToolNames:       []string{"report_finding"},
			ToolCallMessage: reporterToolCallMessage,
		}); err != nil {
			return fmt.Errorf("create reporter trigger: %w", err)
		}
		created = true
		return nil
	})
	if ran && created {
		log.Printf("[reporter] 已预置「报告撰写」agent + finding 触发器")
	}
}

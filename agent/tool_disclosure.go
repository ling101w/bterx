package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// Progressive tool disclosure gateway constants (aligned with ADR-003/ADR-004).
const (
	ToolsDiscoverToolName = "bterx_tools_discover"
	ToolsCallToolName     = "bterx_tools_call"
)

// ToolSubdomain partitions secondary/specialized SRC tools into compact
// discoverable sub-domains so core Worker tool schemas remain tiny.
type ToolSubdomain struct {
	Domain      string
	Description string
	Tools       []actool.CoreTool
}

// ToolDisclosureGateway wraps a set of lazy/secondary tools behind two compact
// gateway tools (`bterx_tools_discover` and `bterx_tools_call`).
//
// Invariants enforced:
// - INV-001: Only tools explicitly registered for the agent's role are
//   discoverable/callable (Planner never gets execution domains).
// - INV-006: Every inner call executed through `bterx_tools_call` can be
//   intercepted by OnBeforeCall / OnAfterCall hooks (PreToolUse / PostToolUse /
//   settlement gate / ArtifactRegistry).
type ToolDisclosureGateway struct {
	domains map[string]ToolSubdomain
	byName  map[string]actool.CoreTool
	domainOf map[string]string
	// Optional host guardrails invoked for every inner bterx_tools_call.
	OnBeforeCall func(ctx context.Context, toolName string, input json.RawMessage) (blocked bool, reason string, modified json.RawMessage)
	OnAfterCall  func(ctx context.Context, toolName string, input json.RawMessage, output string, isError bool) (artifactID string)
}

// NewToolDisclosureGateway constructs a gateway from role-filtered sub-domains.
func NewToolDisclosureGateway(subdomains []ToolSubdomain) *ToolDisclosureGateway {
	g := &ToolDisclosureGateway{
		domains:  make(map[string]ToolSubdomain, len(subdomains)),
		byName:   make(map[string]actool.CoreTool),
		domainOf: make(map[string]string),
	}
	for _, sd := range subdomains {
		d := strings.ToLower(strings.TrimSpace(sd.Domain))
		if d == "" || len(sd.Tools) == 0 {
			continue
		}
		g.domains[d] = ToolSubdomain{
			Domain:      d,
			Description: sd.Description,
			Tools:       append([]actool.CoreTool(nil), sd.Tools...),
		}
		for _, t := range sd.Tools {
			if t == nil || strings.TrimSpace(t.Name()) == "" {
				continue
			}
			g.byName[t.Name()] = t
			g.domainOf[t.Name()] = d
		}
	}
	return g
}

// HasTools reports whether the gateway owns at least one lazy tool.
func (g *ToolDisclosureGateway) HasTools() bool {
	return g != nil && len(g.byName) > 0
}

// GatewayTools returns the 2 compact entry tools to register eagerly on Pi/Norma.
func (g *ToolDisclosureGateway) GatewayTools() []actool.CoreTool {
	if !g.HasTools() {
		return nil
	}
	return []actool.CoreTool{g.discoverTool(), g.callTool()}
}

// SubdomainForTool returns the progressive-disclosure sub-domain for a secondary
// SRC tool name, or "" if the tool belongs to the eager core set.
func SubdomainForTool(name string) (domain string, desc string) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "http_send", "race_probe", "oast_allocate", "oast_poll", "mutator_save", "mutator_test", "mutator_list",
		"traffic_search", "traffic_get", "traffic_blob", "ws_probe":
		return "traffic-exploit", "单步受控 HTTP 发包、并发竞态探测、OAST 外带回调、动态加签器、流量检索与 WS/SSE 探测"
	case "identity_list", "identity_import_session", "identity_diff", "login_recipe_save", "login_recipe_replay":
		return "identity", "密封多身份上下文、Cookie/TOTP 导入、主动多角色越权对比与 401/403 自动重登配方"
	case "openapi_ingest", "openapi_compare", "graphql_grpc_ingest", "graphql_bfla_matrix", "connector_list", "connector_import", "connector_query":
		return "surface-ingest", "OpenAPI 影子 API 差分、GraphQL/gRPC 摄取与 BFLA 矩阵、多源连接器与文件导入"
	case "coverage_seed", "coverage_audit", "coverage_record", "object_lease_acquire", "object_lease_restore", "object_lease_list":
		return "coverage-objects", "细粒度攻击面覆盖率审计、环境阻塞项记录与活体业务测试对象互斥租约/清理账本"
	case "project_memory_read", "project_memory_save", "list_asset_notes", "record_asset_note":
		return "memory-intel", "跨任务企业/项目长期记忆与单任务资产备注（仅作查证参考，遵守 INV-008）"
	case "cvss_evaluate", "report_lint", "report_freeze", "report_diff", "retest_record":
		return "reports-retest", "确定性 CVSS 3.1 评分、报告证据契约检查、版本冻结差分与修复复测"
	default:
		return "", ""
	}
}

// PartitionToolsForDisclosure splits tools into eager core tools + a compact
// ToolDisclosureGateway holding secondary specialized SRC tools.
func PartitionToolsForDisclosure(all []actool.CoreTool) (eager []actool.CoreTool, gw *ToolDisclosureGateway) {
	grouped := map[string]*ToolSubdomain{}
	var order []string
	for _, t := range all {
		if t == nil {
			continue
		}
		dom, desc := SubdomainForTool(t.Name())
		if dom == "" {
			eager = append(eager, t)
			continue
		}
		sd := grouped[dom]
		if sd == nil {
			sd = &ToolSubdomain{Domain: dom, Description: desc}
			grouped[dom] = sd
			order = append(order, dom)
		}
		sd.Tools = append(sd.Tools, t)
	}
	if len(order) == 0 {
		return eager, nil
	}
	sort.Strings(order)
	subdomains := make([]ToolSubdomain, 0, len(order))
	for _, d := range order {
		subdomains = append(subdomains, *grouped[d])
	}
	return eager, NewToolDisclosureGateway(subdomains)
}

func (g *ToolDisclosureGateway) discoverTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: ToolsDiscoverToolName,
		Description: "渐进式披露发现本角色可用的扩展 SRC 领域工具 Schema。不传参数时返回紧凑子域清单（0 冗长 Schema）；" +
			"传入 domain / query / tools 时返回精确 JSON Schema，随后通过 bterx_tools_call 调用。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"domain": map[string]any{"type": "string", "description": "可选：指定子域名（如 traffic-exploit / identity / surface-ingest / coverage-objects / memory-intel / reports-retest）"},
				"query":  map[string]any{"type": "string", "description": "可选：按名称或描述关键字搜索工具"},
				"tools":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：按精确工具名列表获取 Schema"},
			},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Domain string   `json:"domain"`
				Query  string   `json:"query"`
				Tools  []string `json:"tools"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &args)
			}
			domFilter := strings.ToLower(strings.TrimSpace(args.Domain))
			queryFilter := strings.ToLower(strings.TrimSpace(args.Query))

			// Overview mode: compact subdomain index only.
			if domFilter == "" && queryFilter == "" && len(args.Tools) == 0 {
				keys := make([]string, 0, len(g.domains))
				for k := range g.domains {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				overview := make([]map[string]any, 0, len(keys))
				for _, k := range keys {
					sd := g.domains[k]
					names := make([]string, 0, len(sd.Tools))
					for _, t := range sd.Tools {
						names = append(names, t.Name())
					}
					sort.Strings(names)
					overview = append(overview, map[string]any{
						"domain":      sd.Domain,
						"description": sd.Description,
						"tool_count":  len(names),
						"tools":       names,
					})
				}
				return jsonResult(map[string]any{
					"mode":       "subdomain_overview",
					"subdomains": overview,
					"invoke_via": ToolsCallToolName,
				})
			}

			var matched []actool.CoreTool
			seen := map[string]bool{}
			addMatch := func(t actool.CoreTool) {
				if t != nil && !seen[t.Name()] {
					seen[t.Name()] = true
					matched = append(matched, t)
				}
			}

			if len(args.Tools) > 0 {
				for _, name := range args.Tools {
					if t := g.byName[strings.TrimSpace(name)]; t != nil {
						addMatch(t)
					}
				}
			} else if domFilter != "" {
				if sd, ok := g.domains[domFilter]; ok {
					for _, t := range sd.Tools {
						if queryFilter == "" || strings.Contains(strings.ToLower(t.Name()+" "+t.Description()), queryFilter) {
							addMatch(t)
						}
					}
				}
			} else if queryFilter != "" {
				for _, t := range g.byName {
					if strings.Contains(strings.ToLower(t.Name()+" "+t.Description()), queryFilter) {
						addMatch(t)
					}
				}
			}

			sort.Slice(matched, func(i, j int) bool { return matched[i].Name() < matched[j].Name() })
			specs := make([]map[string]any, 0, len(matched))
			for _, t := range matched {
				specs = append(specs, map[string]any{
					"name":        t.Name(),
					"domain":      g.domainOf[t.Name()],
					"description": t.Description(),
					"schema":      t.InputSchema(),
				})
			}
			return jsonResult(map[string]any{
				"mode":       "tool_schemas",
				"count":      len(specs),
				"tools":      specs,
				"invoke_via": ToolsCallToolName,
			})
		},
	})
}

func (g *ToolDisclosureGateway) callTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        ToolsCallToolName,
		Description: "按需调用已通过 bterx_tools_discover 发现的扩展 SRC 工具；所有调用均经过宿主机 PreToolUse/PostToolUse 护栏与产物登记。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"tool":      map[string]any{"type": "string", "description": "精确工具名称"},
				"arguments": map[string]any{"type": "object", "description": "工具参数 JSON 对象"},
			},
			"required": []any{"tool"},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Tool      string          `json:"tool"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode bterx_tools_call: " + err.Error()), nil
			}
			name := strings.TrimSpace(args.Tool)
			target := g.byName[name]
			if target == nil {
				return actool.Errorf(fmt.Sprintf("工具 %q 不存在或不在当前角色权限范围内；请先调用 %s 查看可用工具", name, ToolsDiscoverToolName)), nil
			}
			callArgs := args.Arguments
			if len(callArgs) == 0 || string(callArgs) == "null" {
				callArgs = json.RawMessage(`{}`)
			}
			if g.OnBeforeCall != nil {
				blocked, reason, modified := g.OnBeforeCall(ctx, name, callArgs)
				if blocked {
					if strings.TrimSpace(reason) == "" {
						reason = "blocked by PreToolUse guardrail"
					}
					return actool.Errorf("工具调用被拦截 (" + name + "): " + reason), nil
				}
				if len(modified) > 0 && json.Valid(modified) {
					callArgs = modified
				}
			}
			res, err := target.Call(ctx, callArgs, tc)
			if err != nil {
				if g.OnAfterCall != nil {
					g.OnAfterCall(ctx, name, callArgs, err.Error(), true)
				}
				return actool.Errorf(err.Error()), nil
			}
			outText := res.Flatten()
			if g.OnAfterCall != nil {
				if artID := g.OnAfterCall(ctx, name, callArgs, outText, res.IsError); artID != "" {
					outText = outText + "\n[artifact_id=" + artID + "]"
				}
			}
			if res.IsError {
				return actool.Errorf(outText), nil
			}
			return actool.Text(outText), nil
		},
	})
}

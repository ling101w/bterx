package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/oast"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/vault"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// SRCToolDeps injects host-owned dependencies for Worker-only v2.8 SRC tools.
// All tools returned by NewWorkerSRCTools belong to secondary progressive
// disclosure sub-domains (see SubdomainForTool), so they never bloat eager
// Worker prompts and are strictly excluded from Planner (INV-001).
type SRCToolDeps struct {
	PG             *db.DB
	Keyring        *vault.Keyring
	OAST           *oast.Manager
	TaskID         int64
	ProxyAddrFn    func() string
	ResolveJar         func(ctx context.Context, contextID string) (*vault.SessionJar, error)
	ResolveMutator     func(ctx context.Context, mutatorID string) (*vault.RequestMutator, error)
	SaveJar            func(ctx context.Context, contextID string, jar *vault.SessionJar)
	ReauthTracker      *vault.ReauthTracker
	ResolveLoginRecipe func(ctx context.Context, contextID string) (*vault.LoginRecipe, error)
}

// NewWorkerSRCTools builds the secondary SRC tool suite for Worker agents.
func NewWorkerSRCTools(deps SRCToolDeps) []actool.CoreTool {
	var tools []actool.CoreTool

	// 1. traffic-exploit: managed http_send + synchronized race_probe + ws_probe + OAST
	tools = append(tools, NewHTTPSendTool(HTTPSendDeps{
		ProxyURL: deps.ProxyAddrFn,
		ResolveIdentity: func(contextID string) (*vault.SessionJar, error) {
			if deps.ResolveJar == nil {
				return nil, fmt.Errorf("identity vault unavailable")
			}
			return deps.ResolveJar(context.Background(), contextID)
		},
		SaveIdentity: func(contextID string, jar *vault.SessionJar) {
			if deps.SaveJar != nil {
				deps.SaveJar(context.Background(), contextID, jar)
			}
		},
		ResolveMutator: func(mutatorID string) (*vault.RequestMutator, error) {
			if deps.ResolveMutator == nil {
				return nil, fmt.Errorf("mutator vault unavailable")
			}
			return deps.ResolveMutator(context.Background(), mutatorID)
		},
		ReauthTracker: deps.ReauthTracker,
		ResolveLoginRecipe: func(contextID string) (*vault.LoginRecipe, error) {
			if deps.ResolveLoginRecipe == nil {
				return nil, nil
			}
			return deps.ResolveLoginRecipe(context.Background(), contextID)
		},
	}))
	tools = append(tools, newRaceProbeTool(deps), newWSProbeTool(deps))
	if deps.OAST != nil {
		tools = append(tools, newOASTAllocateTool(deps), newOASTPollTool(deps))
	}

	// 2. surface-ingest: OpenAPI shadow-API diff + GraphQL/gRPC schema & BFLA matrix
	tools = append(tools,
		newOpenAPIIngestTool(deps),
		newOpenAPICompareTool(),
		newGraphQLGRPCIngestTool(deps),
		newGraphQLBFLAMatrixTool(),
	)

	// 3. identity + mutators + coverage-objects + memory-intel
	if deps.PG != nil {
		tools = append(tools,
			newIdentityListTool(deps),
			newIdentityDiffTool(deps),
			newMutatorListTool(deps),
		)
		// coverage-objects: coverage audit/record + live object lease/restore
		tools = append(tools,
			newCoverageAuditTool(deps),
			newCoverageRecordTool(deps),
			newObjectLeaseAcquireTool(deps),
			newObjectLeaseRestoreTool(deps),
		)
		// memory-intel: persistent company/project memory (INV-008 reference_only)
		tools = append(tools, newProjectMemoryReadTool(deps), newProjectMemorySaveTool(deps))
	}
	if deps.PG != nil || deps.ResolveMutator != nil {
		tools = append(tools, newMutatorTestTool(deps))
	}

	// 4. reports-retest: deterministic FIRST CVSS 3.1 calculator (persists to PG when finding_id is passed)
	tools = append(tools, NewCVSSEvaluateToolWithPG(deps.PG))

	return tools
}

// CVSSPersistFunc persists a validated CVSS 3.1 evaluation onto the findings
// table and optionally returns cross-task strong-signature collisions.
type CVSSPersistFunc func(ctx context.Context, findingOrNodeID int64, vector string, score float64, reasons map[string]string, cweID, strongSig string) (resolvedFindingID int64, collisions []db.StrongSignatureCollision, err error)

// NewCVSSEvaluateTool exposes the deterministic FIRST CVSS 3.1 evaluator tool
// without DB persistence (used for schema seeding or PG-less unit tests).
func NewCVSSEvaluateTool() actool.CoreTool {
	return newCVSSEvaluateTool(nil)
}

// NewCVSSEvaluateToolWithPG exposes the deterministic FIRST CVSS 3.1 evaluator
// tool wired to persist cvss_vector / cvss_score / cvss_reasons / cwe_id /
// strong_signature directly into PG whenever finding_id is provided.
func NewCVSSEvaluateToolWithPG(pg *db.DB) actool.CoreTool {
	if pg == nil {
		return newCVSSEvaluateTool(nil)
	}
	return newCVSSEvaluateTool(func(ctx context.Context, findingOrNodeID int64, vector string, score float64, reasons map[string]string, cweID, strongSig string) (int64, []db.StrongSignatureCollision, error) {
		resolvedID := findingOrNodeID
		f, err := pg.GetFinding(resolvedID)
		if err != nil {
			return 0, nil, err
		}
		if f == nil {
			// Fallback: caller passed exploration finding_node_id instead of independent finding_id.
			fid, ferr := pg.FindingIDByNodeID(findingOrNodeID)
			if ferr != nil {
				return 0, nil, ferr
			}
			if fid <= 0 {
				return 0, nil, fmt.Errorf("finding #%d not found", findingOrNodeID)
			}
			resolvedID = fid
		}
		if err := pg.UpdateFindingCVSS(ctx, resolvedID, vector, score, reasons, cweID, strongSig); err != nil {
			return 0, nil, err
		}
		var collisions []db.StrongSignatureCollision
		if strongSig != "" {
			if cols, cerr := pg.FindStrongSignatureCollisions(ctx, strongSig, resolvedID, 10); cerr == nil {
				collisions = cols
			}
		}
		return resolvedID, collisions, nil
	})
}

// NewMainAgentSRCTools returns compact read-only SRC workbench inspection tools
// plus structured suggestion creation for the human-facing MainAgent chat.
func NewMainAgentSRCTools(deps SRCToolDeps) []actool.CoreTool {
	var tools []actool.CoreTool
	if deps.PG != nil {
		tools = append(tools,
			newIdentityListTool(deps),
			newCoverageAuditTool(deps),
			newProjectMemoryReadTool(deps),
			newWorkbenchCreateSuggestionTool(deps),
		)
	}
	tools = append(tools, NewCVSSEvaluateToolWithPG(deps.PG))
	return tools
}

func newWorkbenchCreateSuggestionTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "workbench_create_suggestion",
		Description: "向当前任务的 SRC 协同工作台建议收件箱推送一条结构化跟进建议（供操作员一键采纳或忽略）。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"kind":    map[string]any{"type": "string", "description": "建议类别，如 next_probe / auth_check / coverage_gap"},
				"title":   map[string]any{"type": "string", "description": "简短建议标题"},
				"summary": map[string]any{"type": "string", "description": "具体依据与建议动作"},
			},
			"required": []any{"title"},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Kind    string `json:"kind"`
				Title   string `json:"title"`
				Summary string `json:"summary"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid workbench_create_suggestion args: " + err.Error()), nil
			}
			if strings.TrimSpace(args.Title) == "" {
				return actool.Errorf("title is required"), nil
			}
			kind := strings.TrimSpace(args.Kind)
			if kind == "" {
				kind = "next_probe"
			}
			sug := &db.WorkbenchSuggestion{
				TaskID:    deps.TaskID,
				Kind:      kind,
				Title:     strings.TrimSpace(args.Title),
				Rationale: strings.TrimSpace(args.Summary),
			}
			if err := deps.PG.CreateWorkbenchSuggestion(ctx, sug); err != nil {
				return actool.Errorf("workbench_create_suggestion failed: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(sug, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

// BuildWorkerSRCWorkbenchIndex queries lightweight metadata from the task's SRC
// workbench tables (zero plaintext secrets). Returns "" when nothing is
// configured (0 token overhead); otherwise returns a crisp 1-line startup index
// telling Worker what identities, mutators, coverage gaps, dirty objects,
// long-term memory, and human suggestions are available via bterx_tools_discover.
func BuildWorkerSRCWorkbenchIndex(ctx context.Context, deps *SRCToolDeps) string {
	if deps == nil || deps.PG == nil || deps.TaskID <= 0 {
		return ""
	}
	var parts []string
	if ids, err := deps.PG.ListTaskIdentities(ctx, deps.TaskID); err == nil && len(ids) > 0 {
		names := make([]string, 0, min(len(ids), 6))
		for i, r := range ids {
			if i >= 6 {
				break
			}
			if strings.TrimSpace(r.Role) != "" {
				names = append(names, fmt.Sprintf("%s(%s)", r.ContextID, r.Role))
			} else {
				names = append(names, r.ContextID)
			}
		}
		parts = append(parts, fmt.Sprintf("已配 %d 个密封身份[%s]（可用 bterx_tools_call 调 identity_diff / http_send，或在录包代理请求头传 X-Bterx-Identity:%d:<id> 透明注入）",
			len(ids), strings.Join(names, ","), deps.TaskID))
	}
	if muts, err := deps.PG.ListTaskMutators(ctx, deps.TaskID); err == nil && len(muts) > 0 {
		names := make([]string, 0, min(len(muts), 4))
		for i, m := range muts {
			if i >= 4 {
				break
			}
			names = append(names, fmt.Sprintf("%s(%s)", m.MutatorID, m.Mode))
		}
		parts = append(parts, fmt.Sprintf("已配 %d 个动态加签器[%s]（可传 mutator_id 或 X-Bterx-Mutator:%d:<id> 自动重算签名）",
			len(muts), strings.Join(names, ","), deps.TaskID))
	}
	if cov, err := deps.PG.AuditTaskCoverage(ctx, deps.TaskID); err == nil && cov != nil && (cov.Total > 0 || len(cov.OpenBlockers) > 0) {
		unverified := cov.Pending + cov.Claimed
		parts = append(parts, fmt.Sprintf("攻击面覆盖率: 总 %d / 已实测 %d / 待测或仅导入 %d / 阻塞 %d（调 coverage_audit / coverage_record）",
			cov.Total, cov.Verified, unverified, len(cov.OpenBlockers)))
	}
	if objs, err := deps.PG.ListUncleanedObjectExperiments(ctx, deps.TaskID); err == nil && len(objs) > 0 {
		parts = append(parts, fmt.Sprintf("有 %d 个未清理活体测试对象（写修改类越权前调 object_lease_acquire，完结调 object_lease_restore）", len(objs)))
	}
	if mem, err := deps.PG.GetProjectMemory(ctx, fmt.Sprintf("task:%d", deps.TaskID)); err == nil && mem != nil {
		pref := strings.TrimSpace(mem.Preferences)
		notes := strings.TrimSpace(mem.Notes)
		if pref != "" {
			parts = append(parts, fmt.Sprintf("项目短偏好（rev %d，INV-008 reference_only 仅作查证/策略参考）：%s", mem.Revision, truncateRunes(pref, 400)))
		}
		if notes != "" {
			parts = append(parts, fmt.Sprintf("存在项目长期技术笔记(rev %d，INV-008 reference_only，调 project_memory_read 按需查证)", mem.Revision))
		}
	}
	if sugs, err := deps.PG.ListWorkbenchSuggestions(ctx, deps.TaskID, "pending"); err == nil && len(sugs) > 0 {
		parts = append(parts, fmt.Sprintf("工作台有 %d 条待跟进人工/协同建议", len(sugs)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "SRC 工作台已配置以下实时上下文（通过 bterx_tools_discover → bterx_tools_call 取用，严禁编造或打印凭据明文）：\n- " + strings.Join(parts, "\n- ")
}

// BuildPlannerSRCWorkbenchSummary returns a compact, strictly read-only summary
// of the task's SRC workbench state for Planner & MainAgent (INV-001 compliant,
// zero execution tools, zero plaintext secrets, 0 chars when nothing is set).
func BuildPlannerSRCWorkbenchSummary(ctx context.Context, pg *db.DB, taskID int64) string {
	if pg == nil || taskID <= 0 {
		return ""
	}
	var lines []string
	if ids, err := pg.ListTaskIdentities(ctx, taskID); err == nil && len(ids) > 0 {
		roles := make([]string, 0, min(len(ids), 6))
		for i, r := range ids {
			if i >= 6 {
				break
			}
			if r.Role != "" {
				roles = append(roles, fmt.Sprintf("%s(%s)", r.ContextID, r.Role))
			} else {
				roles = append(roles, r.ContextID)
			}
		}
		lines = append(lines, fmt.Sprintf("密封多身份(%d): %s（派发越权/IDOR 意图时可明确让 Worker 使用对应 context_id 做 identity_diff）", len(ids), strings.Join(roles, ", ")))
	}
	if muts, err := pg.ListTaskMutators(ctx, taskID); err == nil && len(muts) > 0 {
		names := make([]string, 0, min(len(muts), 4))
		for i, m := range muts {
			if i >= 4 {
				break
			}
			names = append(names, m.MutatorID)
		}
		lines = append(lines, fmt.Sprintf("动态加签器(%d): %s", len(muts), strings.Join(names, ", ")))
	}
	if cov, err := pg.AuditTaskCoverage(ctx, taskID); err == nil && cov != nil && (cov.Total > 0 || len(cov.OpenBlockers) > 0) {
		lines = append(lines, fmt.Sprintf("SRC 细粒度覆盖率: 总 %d · 已实测 %d (%.0f%%) · 未实测 %d · 阻塞项 %d",
			cov.Total, cov.Verified, cov.VerifiedRatio*100, cov.Pending+cov.Claimed, len(cov.OpenBlockers)))
	}
	if objs, err := pg.ListUncleanedObjectExperiments(ctx, taskID); err == nil && len(objs) > 0 {
		lines = append(lines, fmt.Sprintf("未清理测试对象: %d 个（收尾前提醒恢复或豁免）", len(objs)))
	}
	if sugs, err := pg.ListWorkbenchSuggestions(ctx, taskID, "pending"); err == nil && len(sugs) > 0 {
		titles := make([]string, 0, min(len(sugs), 3))
		for i, s := range sugs {
			if i >= 3 {
				break
			}
			titles = append(titles, s.Title)
		}
		lines = append(lines, fmt.Sprintf("待处理工作台建议(%d): %s", len(sugs), strings.Join(titles, " | ")))
	}
	if mem, err := pg.GetProjectMemory(ctx, fmt.Sprintf("task:%d", taskID)); err == nil && mem != nil && (strings.TrimSpace(mem.Preferences) != "" || strings.TrimSpace(mem.Notes) != "") {
		lines = append(lines, fmt.Sprintf("存在项目长期记忆(rev %d，仅作线索参考)", mem.Revision))
	}
	if len(lines) == 0 {
		return ""
	}
	return "【SRC 协同工作台态势（只读元数据，供规划/协同参考）】\n- " + strings.Join(lines, "\n- ")
}

func newRaceProbeTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "race_probe",
		Description: "执行真实并发竞态窗口探测（HTTP/1.1 预连末字节同步屏障或 HTTP/2 单连接同步屏障），返回去噪响应聚类结果。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"method":            map[string]any{"type": "string", "description": "HTTP 方法，默认 POST"},
				"url":               map[string]any{"type": "string", "description": "目标完整 URL"},
				"headers":           map[string]any{"type": "object", "description": "自定义请求头"},
				"body":              map[string]any{"type": "string", "description": "请求体"},
				"concurrency":       map[string]any{"type": "integer", "description": "并发槽位数（2..20，默认 5）"},
				"prefer_http2":      map[string]any{"type": "boolean", "description": "优先尝试 HTTP/2 单连接同步屏障"},
				"identity_context":  map[string]any{"type": "string", "description": "密封身份上下文名（可选）"},
				"mutator_id":        map[string]any{"type": "string", "description": "动态加签器 ID（可选）"},
				"per_slot_mutator":  map[string]any{"type": "boolean", "description": "是否为每个并发槽位独立签发 nonce/timestamp"},
				"timeout_seconds":   map[string]any{"type": "integer", "description": "单次探测超时秒数"},
			},
			"required": []any{"url"},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Method          string            `json:"method"`
				URL             string            `json:"url"`
				Headers         map[string]string `json:"headers"`
				Body            string            `json:"body"`
				Concurrency     int               `json:"concurrency"`
				PreferHTTP2     bool              `json:"prefer_http2"`
				IdentityContext string            `json:"identity_context"`
				MutatorID       string            `json:"mutator_id"`
				PerSlotMutator  bool              `json:"per_slot_mutator"`
				TimeoutSeconds  int               `json:"timeout_seconds"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid race_probe args: " + err.Error()), nil
			}
			spec := evidence.RaceProbeSpec{
				Method:         args.Method,
				URL:            args.URL,
				Headers:        args.Headers,
				Body:           args.Body,
				Concurrency:    args.Concurrency,
				PreferHTTP2:    args.PreferHTTP2,
				PerSlotMutator: args.PerSlotMutator,
				TimeoutSeconds: args.TimeoutSeconds,
			}
			if strings.TrimSpace(args.IdentityContext) != "" && deps.ResolveJar != nil {
				jar, err := deps.ResolveJar(ctx, args.IdentityContext)
				if err != nil {
					return actool.Errorf("resolve identity failed: " + err.Error()), nil
				}
				spec.IdentityID = args.IdentityContext
				spec.Identity = jar
			}
			if strings.TrimSpace(args.MutatorID) != "" && deps.ResolveMutator != nil {
				mut, err := deps.ResolveMutator(ctx, args.MutatorID)
				if err != nil {
					return actool.Errorf("resolve mutator failed: " + err.Error()), nil
				}
				spec.Mutator = mut
			}
			res, err := evidence.RunRaceProbe(ctx, spec)
			if err != nil {
				return actool.Errorf("race_probe failed: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newOASTAllocateTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "oast_allocate",
		Description: "申请带 HMAC 关联令牌的原生 OAST 外带回调地址（支持 HTTP / DNS），用于盲测外带验证。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"label":   map[string]any{"type": "string", "description": "探测标签，例如 blind-ssrf-avatar"},
				"ttl_sec": map[string]any{"type": "integer", "description": "令牌有效期（秒），默认 3600"},
			},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Label             string            `json:"label"`
				TTLSec            int               `json:"ttl_sec"`
				TriggerExchangeID string            `json:"trigger_exchange_id"`
				Correlation       map[string]string `json:"correlation"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &args)
			}
			corr := args.Correlation
			if strings.TrimSpace(args.Label) != "" {
				if corr == nil {
					corr = map[string]string{}
				}
				corr["label"] = strings.TrimSpace(args.Label)
			}
			alloc := deps.OAST.Allocate(deps.TaskID, time.Duration(args.TTLSec)*time.Second, args.TriggerExchangeID, corr)
			b, _ := json.MarshalIndent(alloc, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newOASTPollTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "oast_poll",
		Description: "按 OAST token 轮询已收到的外带 DNS/HTTP 回调事件。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"token":   map[string]any{"type": "string", "description": "oast_allocate 返回的 token"},
				"wait_ms": map[string]any{"type": "integer", "description": "最长等待毫秒数（默认 3000，上限 15000）"},
			},
			"required": []any{"token"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Token    string `json:"token"`
				AfterSeq int64  `json:"after_seq"`
				WaitMs   int    `json:"wait_ms"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid oast_poll args: " + err.Error()), nil
			}
			wait := time.Duration(args.WaitMs) * time.Millisecond
			if wait <= 0 {
				wait = 3 * time.Second
			}
			if wait > 15*time.Second {
				wait = 15 * time.Second
			}
			events := deps.OAST.Poll(ctx, strings.TrimSpace(args.Token), args.AfterSeq, wait)
			b, _ := json.MarshalIndent(map[string]any{
				"token":       strings.TrimSpace(args.Token),
				"event_count": len(events),
				"events":      events,
			}, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newIdentityListTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "identity_list",
		Description: "列出当前任务可用的密封多身份上下文元数据（仅 Cookie 数量/角色/租户/过期状态，零明文凭据）。",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			rows, err := deps.PG.ListTaskIdentities(ctx, deps.TaskID)
			if err != nil {
				return actool.Errorf("identity_list failed: " + err.Error()), nil
			}
			type safeRow struct {
				ContextID          string `json:"context_id"`
				Role               string `json:"role"`
				Tenant             string `json:"tenant"`
				AccountLabel       string `json:"account_label"`
				HeaderDomain       string `json:"header_domain"`
				CookieCount        int    `json:"cookie_count"`
				ExpiredCookieCount int    `json:"expired_cookie_count"`
				TOTPConfigured     bool   `json:"totp_configured"`
				ProbeStatus        string `json:"probe_status"`
			}
			out := make([]safeRow, 0, len(rows))
			for _, r := range rows {
				out = append(out, safeRow{
					ContextID:          r.ContextID,
					Role:               r.Role,
					Tenant:             r.Tenant,
					AccountLabel:       r.AccountLabel,
					HeaderDomain:       r.HeaderDomain,
					CookieCount:        r.CookieCount,
					ExpiredCookieCount: r.ExpiredCookieCount,
					TOTPConfigured:     r.TOTPConfigured,
					ProbeStatus:        r.ProbeStatus,
				})
			}
			b, _ := json.MarshalIndent(map[string]any{"identities": out}, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newIdentityDiffTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "identity_diff",
		Description: "对同一接口跨多个密封身份（含 anonymous）执行主动重放，并输出去噪后的 JSON 结构差分与登录壳识别结果。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"method":          map[string]any{"type": "string", "description": "HTTP 方法，默认 GET"},
				"url":             map[string]any{"type": "string", "description": "目标完整 URL"},
				"headers":         map[string]any{"type": "object"},
				"body":            map[string]any{"type": "string"},
				"identities":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "身份上下文名列表，如 [\"anonymous\",\"userA\",\"userB\"]"},
				"mutator_id":      map[string]any{"type": "string"},
				"ignore_pointers": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			},
			"required": []any{"url", "identities"},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Method         string            `json:"method"`
				URL            string            `json:"url"`
				Headers        map[string]string `json:"headers"`
				Body           string            `json:"body"`
				Identities     []string          `json:"identities"`
				MutatorID      string            `json:"mutator_id"`
				IgnorePointers []string          `json:"ignore_pointers"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid identity_diff args: " + err.Error()), nil
			}
			client := &http.Client{Timeout: 15 * time.Second}
			if deps.ProxyAddrFn != nil {
				if p := strings.TrimSpace(deps.ProxyAddrFn()); p != "" {
					if pu, err := url.Parse(p); err == nil {
						client.Transport = &http.Transport{Proxy: http.ProxyURL(pu)}
					}
				}
			}
			reqSpec := traffic.ActiveIdentityProbeRequest{
				Method:         args.Method,
				URL:            args.URL,
				Headers:        args.Headers,
				Body:           []byte(args.Body),
				Identities:     args.Identities,
				IgnorePointers: args.IgnorePointers,
			}
			if strings.TrimSpace(args.MutatorID) != "" && deps.ResolveMutator != nil {
				mut, err := deps.ResolveMutator(ctx, args.MutatorID)
				if err != nil {
					return actool.Errorf("resolve mutator failed: " + err.Error()), nil
				}
				reqSpec.Mutator = mut
			}
			rep, err := traffic.RunActiveIdentityDiff(ctx, client, reqSpec, func(id string) (*vault.SessionJar, error) {
				if deps.ResolveJar == nil {
					return nil, fmt.Errorf("identity vault unavailable")
				}
				return deps.ResolveJar(ctx, id)
			})
			if err != nil {
				return actool.Errorf("identity_diff failed: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(rep, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newCoverageAuditTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "coverage_audit",
		Description: "审计当前任务的细粒度接口/功能覆盖率（严格区分导入面与实测 verified 面，并提示低分母风险与环境阻塞项）。",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			rep, err := deps.PG.AuditTaskCoverage(ctx, deps.TaskID)
			if err != nil {
				return actool.Errorf("coverage_audit failed: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(rep, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newCoverageRecordTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "coverage_record",
		Description: "登记或更新一条攻击面覆盖率项（若标记 verified 必须附带实测 evidence_refs，纯导入流量自动降级为 claimed）。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"method":         map[string]any{"type": "string"},
				"route_template": map[string]any{"type": "string"},
				"priority":       map[string]any{"type": "string", "enum": []any{"high", "medium", "low"}},
				"state":          map[string]any{"type": "string", "enum": []any{"pending", "claimed", "verified", "blocked", "out_of_scope"}},
				"source_kind":    map[string]any{"type": "string"},
				"evidence_refs":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"notes":          map[string]any{"type": "string"},
			},
			"required": []any{"route_template"},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var item db.CoverageItem
			if err := json.Unmarshal(in, &item); err != nil {
				return actool.Errorf("invalid coverage_record args: " + err.Error()), nil
			}
			item.TaskID = deps.TaskID
			if item.SourceKind == "" {
				item.SourceKind = "live"
			}
			if err := deps.PG.UpsertCoverageItem(ctx, &item); err != nil {
				return actool.Errorf("coverage_record failed: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(item, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newObjectLeaseAcquireTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "object_lease_acquire",
		Description: "为跨身份状态修改测试申请活体业务对象互斥租约（返回单调 fencing_token 并快照修改前状态，避免多 Worker 污染同一对象）。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"object_type":     map[string]any{"type": "string", "description": "业务对象类型，如 order / profile / project"},
				"object_id":       map[string]any{"type": "string", "description": "业务对象主键"},
				"owner_worker":    map[string]any{"type": "string"},
				"ttl_sec":         map[string]any{"type": "integer", "description": "租约时长（秒），默认 900"},
				"before_snapshot": map[string]any{"type": "object", "description": "修改前对象状态快照"},
			},
			"required": []any{"object_type", "object_id"},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				ObjectType     string          `json:"object_type"`
				ObjectID       string          `json:"object_id"`
				OwnerWorker    string          `json:"owner_worker"`
				TTLSec         int             `json:"ttl_sec"`
				BeforeSnapshot json.RawMessage `json:"before_snapshot"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid object_lease_acquire args: " + err.Error()), nil
			}
			owner := strings.TrimSpace(args.OwnerWorker)
			if owner == "" {
				owner = "worker"
			}
			exp, err := deps.PG.AcquireObjectLease(ctx, deps.TaskID, args.ObjectType, args.ObjectID, owner, time.Duration(args.TTLSec)*time.Second, args.BeforeSnapshot)
			if err != nil {
				return actool.Errorf("object_lease_acquire failed: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(exp, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newObjectLeaseRestoreTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "object_lease_restore",
		Description: "记录测试对象恢复/清理结果并释放互斥租约（报告冻结前要求所有脏对象已 restored 或显式 waived）。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"object_type":    map[string]any{"type": "string"},
				"object_id":      map[string]any{"type": "string"},
				"fencing_token":  map[string]any{"type": "integer"},
				"status":         map[string]any{"type": "string", "enum": []any{"restored", "waived", "not_applicable", "failed"}},
				"note":           map[string]any{"type": "string"},
				"waiver_reason":  map[string]any{"type": "string"},
				"after_snapshot": map[string]any{"type": "object"},
			},
			"required": []any{"object_type", "object_id", "status"},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				ObjectType    string          `json:"object_type"`
				ObjectID      string          `json:"object_id"`
				FencingToken  int64           `json:"fencing_token"`
				Status        string          `json:"status"`
				Note          string          `json:"note"`
				WaiverReason  string          `json:"waiver_reason"`
				AfterSnapshot json.RawMessage `json:"after_snapshot"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid object_lease_restore args: " + err.Error()), nil
			}
			if err := deps.PG.RestoreObjectExperiment(ctx, deps.TaskID, args.ObjectType, args.ObjectID, args.FencingToken, args.Status, args.Note, args.WaiverReason, args.AfterSnapshot); err != nil {
				return actool.Errorf("object_lease_restore failed: " + err.Error()), nil
			}
			return actool.Text(fmt.Sprintf(`{"ok":true,"object_type":%q,"object_id":%q,"status":%q}`, args.ObjectType, args.ObjectID, args.Status)), nil
		},
	})
}

func newProjectMemoryReadTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "project_memory_read",
		Description: "读取持久化项目/企业长期记忆（严格遵守 INV-008：仅作背景查证线索，不可替代当轮实测证据）。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"scope_key": map[string]any{"type": "string", "description": "记忆作用域键，默认 task:<task_id>"},
			},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				ScopeKey string `json:"scope_key"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &args)
			}
			key := strings.TrimSpace(args.ScopeKey)
			if key == "" {
				key = fmt.Sprintf("task:%d", deps.TaskID)
			}
			mem, err := deps.PG.GetProjectMemory(ctx, key)
			if err != nil {
				return actool.Errorf("project_memory_read failed: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(map[string]any{
				"scope_key":      key,
				"reference_only": true,
				"epistemic_note": "历史长期记忆仅作线索参考（INV-008），禁止直接当作当前漏洞证明。",
				"memory":         mem,
			}, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newProjectMemorySaveTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "project_memory_save",
		Description: "追加或更新项目长期记忆（支持按行去重 append 与乐观锁 base_revision 校验，严禁写入明文凭据）。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"scope_key":     map[string]any{"type": "string"},
				"mode":          map[string]any{"type": "string", "enum": []any{"append", "replace"}},
				"preferences":   map[string]any{"type": "string"},
				"notes":         map[string]any{"type": "string"},
				"base_revision": map[string]any{"type": "integer"},
			},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				ScopeKey     string `json:"scope_key"`
				Mode         string `json:"mode"`
				Preferences  string `json:"preferences"`
				Notes        string `json:"notes"`
				BaseRevision int64  `json:"base_revision"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid project_memory_save args: " + err.Error()), nil
			}
			key := strings.TrimSpace(args.ScopeKey)
			if key == "" {
				key = fmt.Sprintf("task:%d", deps.TaskID)
			}
			mode := strings.TrimSpace(args.Mode)
			if mode == "" {
				mode = "append"
			}
			tid := deps.TaskID
			mem, err := deps.PG.SaveProjectMemory(ctx, key, nil, &tid, mode, args.Preferences, args.Notes, "worker", args.BaseRevision)
			if err != nil {
				return actool.Errorf("project_memory_save failed: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(mem, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newCVSSEvaluateTool(persist CVSSPersistFunc) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "cvss_evaluate",
		Description: "按 FIRST CVSS 3.1 官方规范精确计算基础分并校验 8 项指标理由（防止心算偏差与越级夸大）；传入 finding_id 时同步将 cvss_vector、cvss_score、cvss_reasons、cwe_id 与强去重签名持久化写入 findings 表。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"finding_id":         map[string]any{"type": "integer", "description": "可选：独立漏洞记录 finding_id（兼容 finding_node_id）；传入时自动将评分持久化落库"},
				"vector":             map[string]any{"type": "string", "description": "CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:..."},
				"metric_reasons":     map[string]any{"type": "object", "description": "8 项基础指标逐项理由映射（AV/AC/PR/UI/S/C/I/A）"},
				"cwe_id":             map[string]any{"type": "string", "description": "可选：标准 CWE 编号，如 CWE-639"},
				"vuln_class":         map[string]any{"type": "string", "description": "可选：漏洞类别（用于生成跨任务强去重签名）"},
				"route":              map[string]any{"type": "string", "description": "可选：受影响路由或 URL（用于生成强去重签名）"},
				"param":              map[string]any{"type": "string", "description": "可选：触发参数名（用于生成强去重签名）"},
				"claimed_base_score": map[string]any{"type": "number", "description": "可选：自报基础分（与精确计算偏差 >0.2 时报错提醒修正）"},
				"evidence_status":    map[string]any{"type": "string", "enum": []any{"confirmed", "pending", "possible"}, "description": "实证状态（confirmed 10.0 / pending 6.9 / possible 3.9 封顶）"},
			},
			"required": []any{"vector", "metric_reasons"},
		},
		ReadOnly: func(in json.RawMessage) bool {
			var a struct {
				FindingID json.RawMessage `json:"finding_id"`
			}
			_ = json.Unmarshal(in, &a)
			return pid(a.FindingID) <= 0
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				FindingID        json.RawMessage   `json:"finding_id"`
				Vector           string            `json:"vector"`
				MetricReasons    map[string]string `json:"metric_reasons"`
				CWEID            string            `json:"cwe_id"`
				VulnClass        string            `json:"vuln_class"`
				Route            string            `json:"route"`
				Param            string            `json:"param"`
				ClaimedBaseScore *float64          `json:"claimed_base_score"`
				ClaimedScore     *float64          `json:"claimed_score"` // legacy alias
				EvidenceStatus   string            `json:"evidence_status"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid cvss_evaluate args: " + err.Error()), nil
			}
			claimed := args.ClaimedBaseScore
			if claimed == nil {
				claimed = args.ClaimedScore
			}
			res, err := evidence.EvaluateCVSS31(evidence.CVSSInput{
				Vector:           args.Vector,
				MetricReasons:    args.MetricReasons,
				RequireReasons:   true,
				ClaimedBaseScore: claimed,
			})
			if err != nil {
				return actool.Errorf("cvss_evaluate rejected: " + err.Error()), nil
			}
			eff := evidence.EffectiveSeverityCap(res.BaseScore, args.EvidenceStatus)
			strongSig := db.ComputeStrongFindingSignature(args.VulnClass, args.Route, args.Param)
			out := map[string]any{
				"cvss":      res,
				"effective": eff,
			}
			if strongSig != "" {
				out["strong_signature"] = strongSig
			}
			if fid := pid(args.FindingID); fid > 0 && persist != nil {
				resolvedID, collisions, perr := persist(ctx, fid, res.Vector, res.BaseScore, res.MetricReasons, args.CWEID, strongSig)
				if perr != nil {
					return actool.Errorf("cvss_evaluate persist failed: " + perr.Error()), nil
				}
				out["persisted"] = true
				out["finding_id"] = resolvedID
				if len(collisions) > 0 {
					out["duplicate_collisions"] = collisions
				}
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newWSProbeTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "ws_probe",
		Description: "有界 WebSocket / SSE 流式协议探测工具：支持透明注入密封身份（输出自动脱敏）、发送 WS 消息帧、SSE Last-Event-ID 断线续传重放，返回握手状态、帧序列与断连缺口。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"protocol":        map[string]any{"type": "string", "enum": []any{"ws", "sse"}, "description": "协议类型：ws 或 sse"},
				"url":             map[string]any{"type": "string", "description": "完整目标 ws:// / wss:// / http(s):// URL"},
				"headers":         map[string]any{"type": "object", "description": "可选自定义请求头"},
				"send_messages":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "仅 WS：握手后依次发送的消息帧"},
				"last_event_id":   map[string]any{"type": "string", "description": "仅 SSE：重连续传用的 Last-Event-ID"},
				"max_frames":      map[string]any{"type": "integer", "description": "最多捕获帧数（1~64，默认 16）"},
				"timeout_seconds": map[string]any{"type": "integer", "description": "超时秒数（1~60，默认 10）"},
				"identity_id":     map[string]any{"type": "string", "description": "可选：注入的密封身份 context_id"},
			},
			"required": []any{"protocol", "url"},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				traffic.StreamProbeRequest
				IdentityID string `json:"identity_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid ws_probe args: " + err.Error()), nil
			}
			sReq := args.StreamProbeRequest
			sReq.IdentityID = strings.TrimSpace(args.IdentityID)
			if deps.ProxyAddrFn != nil {
				sReq.ProxyURL = strings.TrimSpace(deps.ProxyAddrFn())
			}
			if sReq.IdentityID != "" {
				if deps.ResolveJar == nil {
					return actool.Errorf("identity vault unavailable"), nil
				}
				jar, err := deps.ResolveJar(ctx, sReq.IdentityID)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("resolve identity %q failed: %v", sReq.IdentityID, err)), nil
				}
				sReq.Identity = jar
			}
			res, err := traffic.ProbeProtocolStream(ctx, sReq)
			if err != nil {
				return actool.Errorf("ws_probe failed: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newMutatorListTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "mutator_list",
		Description: "列出当前任务已配置的动态加签器元数据（零明文密钥；配合 http_send 的 mutator_id 或代理头 X-Bterx-Mutator 使用）。",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			rows, err := deps.PG.ListTaskMutators(ctx, deps.TaskID)
			if err != nil {
				return actool.Errorf("mutator_list failed: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(rows))
			for _, r := range rows {
				out = append(out, map[string]any{
					"mutator_id":         r.MutatorID,
					"name":               r.Name,
					"mode":               r.Mode,
					"has_sealed_secrets": strings.TrimSpace(r.SealedSecrets) != "",
					"updated_at":         r.UpdatedAt,
				})
			}
			b, _ := json.MarshalIndent(map[string]any{
				"task_id":  deps.TaskID,
				"count":    len(out),
				"mutators": out,
			}, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newMutatorTestTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "mutator_test",
		Description: "离线干跑指定动态加签器（纯 Go goja 1s 沙箱，不发真实网络包，输出自动打码全部密钥），用于验证签名头/参数改写是否符合预期。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"mutator_id": map[string]any{"type": "string", "description": "加签器 mutator_id（先用 mutator_list 查询）"},
				"method":     map[string]any{"type": "string", "description": "HTTP 方法，默认 GET"},
				"url":        map[string]any{"type": "string", "description": "目标请求 URL"},
				"headers":    map[string]any{"type": "object", "description": "可选原始请求头"},
				"body":       map[string]any{"type": "string", "description": "可选原始请求体"},
			},
			"required": []any{"mutator_id", "url"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				MutatorID string            `json:"mutator_id"`
				Method    string            `json:"method"`
				URL       string            `json:"url"`
				Headers   map[string]string `json:"headers"`
				Body      string            `json:"body"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid mutator_test args: " + err.Error()), nil
			}
			mid := strings.TrimSpace(args.MutatorID)
			if mid == "" || strings.TrimSpace(args.URL) == "" {
				return actool.Errorf("mutator_id and url are required"), nil
			}
			if deps.ResolveMutator == nil {
				return actool.Errorf("mutator vault unavailable"), nil
			}
			mut, err := deps.ResolveMutator(ctx, mid)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("resolve mutator %q failed: %v", mid, err)), nil
			}
			method := strings.TrimSpace(args.Method)
			if method == "" {
				method = http.MethodGet
			}
			res, err := mut.DryRunTest(ctx, method, strings.TrimSpace(args.URL), args.Headers, []byte(args.Body))
			if err != nil {
				return actool.Errorf("mutator_test failed: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newOpenAPIIngestTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "openapi_ingest",
		Description: "解析 OpenAPI 3.x / Swagger 2.0（JSON 或 YAML，强制拒绝外部 $ref 防 SSRF），提取路由/参数/鉴权声明，并可选择性回写 pending 覆盖率项。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"spec_text":     map[string]any{"type": "string", "description": "OpenAPI / Swagger 原始 JSON 或 YAML 文本"},
				"seed_coverage": map[string]any{"type": "boolean", "description": "可选：是否将解析到的操作以 pending 状态写入覆盖率台账（默认 false）"},
			},
			"required": []any{"spec_text"},
		},
		ReadOnly: func(in json.RawMessage) bool {
			var a struct {
				SeedCoverage bool `json:"seed_coverage"`
			}
			_ = json.Unmarshal(in, &a)
			return !a.SeedCoverage
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				SpecText     string `json:"spec_text"`
				SeedCoverage bool   `json:"seed_coverage"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid openapi_ingest args: " + err.Error()), nil
			}
			if len(args.SpecText) > 8<<20 {
				return actool.Errorf("spec_text exceeds 8 MiB limit"), nil
			}
			doc, err := ParseOpenAPISpec([]byte(args.SpecText))
			if err != nil {
				return actool.Errorf("openapi_ingest failed: " + err.Error()), nil
			}
			seeded := 0
			if args.SeedCoverage && deps.PG != nil && deps.TaskID > 0 {
				for _, op := range doc.Operations {
					it := &db.CoverageItem{
						TaskID:        deps.TaskID,
						Method:        op.Method,
						RouteTemplate: op.PathTemplate,
						State:         "pending",
						SourceKind:    "openapi",
					}
					if deps.PG.UpsertCoverageItem(ctx, it) == nil {
						seeded++
					}
				}
			}
			ops := doc.Operations
			truncated := false
			if len(ops) > 200 {
				ops = ops[:200]
				truncated = true
			}
			b, _ := json.MarshalIndent(map[string]any{
				"title":           doc.Title,
				"version":         doc.Version,
				"server_prefixes": doc.ServerPrefixes,
				"status":          doc.Status,
				"unresolved_refs": doc.UnresolvedRefs,
				"operation_count": len(doc.Operations),
				"truncated":       truncated,
				"seeded_coverage": seeded,
				"operations":      ops,
			}, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newOpenAPICompareTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "openapi_compare",
		Description: "将 OpenAPI / Swagger 声明与实测观测到的 HTTP 流量比对，识别影子 API、未声明参数、鉴权漂移、未声明状态码与未探测操作（差异仅作高价值线索，不直接等同漏洞）。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"spec_text": map[string]any{"type": "string", "description": "OpenAPI / Swagger 原始 JSON 或 YAML 文本"},
				"observed": map[string]any{
					"type":        "array",
					"description": "观测到的 HTTP 请求数组，每项含 id/method/url/status_code/has_auth/query_keys/body_keys/resp_keys",
					"items":       map[string]any{"type": "object"},
				},
			},
			"required": []any{"spec_text"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				SpecText string                 `json:"spec_text"`
				Observed []ObservedHTTPExchange `json:"observed"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid openapi_compare args: " + err.Error()), nil
			}
			if len(args.SpecText) > 8<<20 {
				return actool.Errorf("spec_text exceeds 8 MiB limit"), nil
			}
			doc, err := ParseOpenAPISpec([]byte(args.SpecText))
			if err != nil {
				return actool.Errorf("openapi_compare parse failed: " + err.Error()), nil
			}
			diff := CompareOpenAPIWithTraffic(doc, args.Observed)
			b, _ := json.MarshalIndent(map[string]any{
				"spec_title":      doc.Title,
				"spec_operations": len(doc.Operations),
				"observed_count":  len(args.Observed),
				"comparison":      diff,
			}, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newGraphQLGRPCIngestTool(deps SRCToolDeps) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "graphql_grpc_ingest",
		Description: "解析 GraphQL Introspection JSON 或 gRPC .proto 源码，提取 Query/Mutation/Subscription/RPC 操作清单，并可选回写 pending 覆盖率项。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"protocol":      map[string]any{"type": "string", "enum": []any{"graphql", "grpc"}, "description": "协议类型：graphql（默认）或 grpc"},
				"payload":       map[string]any{"type": "string", "description": "GraphQL Introspection JSON 或 .proto 源码"},
				"seed_coverage": map[string]any{"type": "boolean", "description": "可选：是否将提取到的操作写入覆盖率台账（默认 false）"},
			},
			"required": []any{"payload"},
		},
		ReadOnly: func(in json.RawMessage) bool {
			var a struct {
				SeedCoverage bool `json:"seed_coverage"`
			}
			_ = json.Unmarshal(in, &a)
			return !a.SeedCoverage
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Protocol     string `json:"protocol"`
				Payload      string `json:"payload"`
				SeedCoverage bool   `json:"seed_coverage"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid graphql_grpc_ingest args: " + err.Error()), nil
			}
			if len(args.Payload) > 4<<20 {
				return actool.Errorf("payload exceeds 4 MiB limit"), nil
			}
			proto := strings.ToLower(strings.TrimSpace(args.Protocol))
			if proto == "" {
				proto = "graphql"
			}
			var (
				ops []GraphQLGRPCOperation
				err error
			)
			switch proto {
			case "grpc":
				ops = ParseProtoText(args.Payload)
			case "graphql":
				ops, err = ParseGraphQLIntrospection([]byte(args.Payload))
				if err != nil {
					return actool.Errorf("graphql_grpc_ingest failed: " + err.Error()), nil
				}
			default:
				return actool.Errorf(fmt.Sprintf("unsupported protocol %q (use graphql or grpc)", args.Protocol)), nil
			}
			seeded := 0
			if args.SeedCoverage && deps.PG != nil && deps.TaskID > 0 {
				for _, op := range ops {
					route := op.Name
					if op.Service != "" {
						route = op.Service + "/" + op.Name
					}
					it := &db.CoverageItem{
						TaskID:        deps.TaskID,
						Method:        strings.ToUpper(op.Kind),
						RouteTemplate: "/" + proto + "/" + route,
						State:         "pending",
						SourceKind:    proto,
					}
					if deps.PG.UpsertCoverageItem(ctx, it) == nil {
						seeded++
					}
				}
			}
			view := ops
			truncated := false
			if len(view) > 200 {
				view = view[:200]
				truncated = true
			}
			b, _ := json.MarshalIndent(map[string]any{
				"protocol":        proto,
				"operation_count": len(ops),
				"truncated":       truncated,
				"seeded_coverage": seeded,
				"operations":      view,
			}, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

func newGraphQLBFLAMatrixTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "graphql_bfla_matrix",
		Description: "基于 GraphQL Introspection / gRPC .proto 与多身份实测调用记录，按真实 POST Body（operationName/根字段）与 GraphQL errors+data 语义生成 BFLA 越权矩阵。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"protocol": map[string]any{"type": "string", "enum": []any{"graphql", "grpc"}, "description": "协议类型：graphql（默认）或 grpc"},
				"payload":  map[string]any{"type": "string", "description": "GraphQL Introspection JSON 或 .proto 源码"},
				"calls": map[string]any{
					"type":        "array",
					"description": "观测到的多身份调用记录（exchange_id/identity_id/url/request_body/status_code/content_type/response_body）",
					"items":       map[string]any{"type": "object"},
				},
			},
			"required": []any{"payload", "calls"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Protocol string `json:"protocol"`
				Payload  string `json:"payload"`
				Calls    []struct {
					ExchangeID   string `json:"exchange_id"`
					IdentityID   string `json:"identity_id"`
					URL          string `json:"url"`
					RequestBody  string `json:"request_body"`
					StatusCode   int    `json:"status_code"`
					ContentType  string `json:"content_type"`
					ResponseBody string `json:"response_body"`
				} `json:"calls"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid graphql_bfla_matrix args: " + err.Error()), nil
			}
			if len(args.Payload) > 4<<20 {
				return actool.Errorf("payload exceeds 4 MiB limit"), nil
			}
			proto := strings.ToLower(strings.TrimSpace(args.Protocol))
			if proto == "" {
				proto = "graphql"
			}
			var (
				ops []GraphQLGRPCOperation
				err error
			)
			switch proto {
			case "grpc":
				ops = ParseProtoText(args.Payload)
			case "graphql":
				ops, err = ParseGraphQLIntrospection([]byte(args.Payload))
				if err != nil {
					return actool.Errorf("graphql_bfla_matrix parse failed: " + err.Error()), nil
				}
			default:
				return actool.Errorf(fmt.Sprintf("unsupported protocol %q (use graphql or grpc)", args.Protocol)), nil
			}
			obs := make([]GraphQLObservedCall, 0, len(args.Calls))
			for _, c := range args.Calls {
				obs = append(obs, GraphQLObservedCall{
					ExchangeID:   c.ExchangeID,
					IdentityID:   c.IdentityID,
					URL:          c.URL,
					RequestBody:  []byte(c.RequestBody),
					StatusCode:   c.StatusCode,
					ContentType:  c.ContentType,
					ResponseBody: []byte(c.ResponseBody),
				})
			}
			matrix := BuildGraphQLGRPCBFLAMatrix(ops, obs)
			candidates := 0
			for _, row := range matrix {
				if row.BFLACandidate {
					candidates++
				}
			}
			b, _ := json.MarshalIndent(map[string]any{
				"protocol":         proto,
				"total_operations": len(ops),
				"bfla_candidates":  candidates,
				"matrix":           matrix,
			}, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

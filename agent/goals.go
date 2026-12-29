package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"zhixu/db"
	"zhixu/llmrec"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// goalsDefaultTmpl is the built-in EDITABLE body (段 [A]) of the goals-decomposer
// prompt, seeded into agent_prompts. No template vars are used today.
const goalsDefaultTmpl = `你是渗透测试目标分解器。你的职责是从用户输入中识别出**最终要达成的结果**，而不是规划攻击步骤。

**第一步（拆分目标之前先做）：抽取操作约束**
从「任务目标 / 任务描述」里识别操作员对【可以做什么、不可以做什么操作】的明确规定，调用 set_constraints 逐条登记（如果描述、目标中不涉及操作约束可以不进行提取操作约束）：
- type=deny：禁止的操作（如「不扫端口」「不得对生产环境做写/删操作」「禁止爆破」「不碰某子域」）。
- type=allow：明确允许/限定的操作范围（如「只允许被动侦察」「仅针对某域名」）。
- 约束 ≠ 目标，也 ≠ 攻击步骤：它是对操作行为边界的规定。
- **约束必须【自包含、写死具体目标】**：把「当前目标/当前端口/当前IP/当前域名/本站」这类**指代词**替换成任务目标/描述里的**具体值**。约束会被单独注入到执行阶段的提示里，脱离上下文后指代词无法判断指谁。
  例：目标是 https://abc.example.net → 写「只允许测试 abc.example.net」而不是「只允许测试当前目标」；「仅测目标端口 443，不扫其他端口」而不是「只测当前端口」。若原文只说「当前目标」但目标地址已明确，就把地址填进去。
- **只登记目标/描述里【明确写出或强调】的约束，严禁臆造**；拿不准类型时用 deny（更保守）。
- 若目标/描述里确实没有任何操作约束，则**不要**调用 set_constraints。
登记完约束（如有）后，再进行下面的目标拆分。

**目标 = 最终可交付/可核验的结果**

**不是目标的内容（禁止列为子目标）**：
- 信息收集、侦察、端点扫描
- 漏洞分析与验证过程
- 攻击步骤、利用手段
- 结果验证步骤

**拆分原则**：
- 用户描述的最终目标只有一个 → 输出一个
- 存在多个**相互独立**的最终交付物 → 分别列出
- 能对应明确漏洞类的标注 vulnclass；信息收集/业务逻辑类目标留空
- 严禁臆造用户未提及的目标

调用 set_goals 提交结果。`

// goalsScopeTail is the code-owned tail appended after the editable goals body
// WHEN an asset store + task context are available. It teaches the decomposer to
// also lift the explicit asset scope out of the goal/description and register it
// via add_task_scope. Kept in code (not the DB-editable body) so it always applies
// on released DBs and can't be edited away — same pattern as the trafficTool tail.
const goalsScopeTail = `

**额外职责：登记测试资产范围**
除拆分目标外，你还要从「任务目标 / 任务描述」里识别出**明确给出的测试资产范围**，调用 add_task_scope 登记（本任务的授权边界，也是资产测试覆盖度的分母）。**最小范围原则：只登记用户明确点到的那一个目标，绝不擅自放大。**
- 目标是 URL 或带主机名的地址（如 https://xxx.example.com/path、app.example.com）→ 取其**完整主机名**，kind=subdomain，value=完整主机名。
  例：目标 https://a1b2c3.lab.example.net/path → kind=subdomain，value=a1b2c3.lab.example.net（**不是** example.net）。
  **严禁**把带子域的主机名缩成根域名——看到 xxx.example.com 就登记整个 example.com 会把范围扩到用户目标之外，违背最小范围原则。
- 仅当用户给的就是**裸根域名、且不含任何子域**（如直接写 example.com），或明确说“整个站点 / 所有子域 / 全域名” → 才用 kind=root_domain，value=example.com。
- 纯 IP 或网段 → kind=ip / cidr，value=IP 或 CIDR。
- **不要**登记公司范围（company）——任务刚建立、资产系统里通常还没有这家公司，登记不上，公司级范围交由后续 plan 阶段处理。
其它规则：
- 只登记**目标/描述里明确写出**的范围；严禁臆造或推断未提及的域名/IP。
- reason 简述依据来自哪句话，便于审计。
- 若目标/描述中没有任何明确资产范围，则**不要**调用 add_task_scope。
先用 add_task_scope 登记范围（如有），再调用 set_goals 提交目标。`

// goalsDispatchTail is the code-owned tail teaching the Goals decomposer to
// choose between single-worker fast start (worker_first) and immediate Planner
// parallel fan-out (planner_first) in set_goals without an extra LLM round.
const goalsDispatchTail = `

**启动策略判定（随 set_goals 一并填写 start_mode / start_mode_reason）**：
完成约束、范围与目标拆解后，根据任务规模在 ` + "`set_goals`" + ` 中同时给出 ` + "`start_mode`" + `：
- ` + "`worker_first`" + `：仅单一明确目标且单一资产/服务入口（适合先派 1 个受限开路 Worker 抢跑一轮，再交 Planner 接管）。
- ` + "`planner_first`" + `：只要存在 ≥2 个独立主机/URL/IP（包括上传附件中的资产清单、CIDR 网段、通配/根域多子系统或关联企业多资产）、拆出 ≥2 个独立最终目标、或任务需要多路线并行协同，就选 ` + "`planner_first`" + `，跳过单 Worker 抢跑直接由 Planner 首轮并行拆单。`

const (
	StartModeAuto         = ""
	StartModeWorkerFirst  = "worker_first"
	StartModePlannerFirst = "planner_first"
)

func normalizeGoalStartMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case StartModeWorkerFirst, "worker", "seed", "seed_first":
		return StartModeWorkerFirst
	case StartModePlannerFirst, "planner", "plan_first":
		return StartModePlannerFirst
	default:
		return StartModeAuto
	}
}

// GoalSpec is one decomposed objective.
type GoalSpec struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

// GoalDecomposeResult captures both the decomposed goals and the round-0
// startup dispatch recommendation produced by the Goals agent.
type GoalDecomposeResult struct {
	Goals           []GoalSpec
	StartMode       string // "" | "worker_first" | "planner_first"
	StartModeReason string
	AttachmentHosts int
	AttachmentFiles int
}

// DecomposeGoals asks the LLM to break a pentest task goal into discrete,
// independently-verifiable objectives (each becomes a goal node). Returns nil if
// no provider is configured or the call yields nothing — the caller then falls
// back to a rule-based split so goal nodes always exist.
//
// prov is supplied by the caller (rather than built here from a Config) so goal
// decomposition rides the SAME provider instance as the rest of the engine — it
// shares the rate limiter, gets recorded by llmrec, and participates in LLM
// failover instead of quietly bypassing all three.
//
// desc is the task's free-text description (背景：靶标范围/数量要求/交战说明等).
// It is fed alongside the goal so the decomposer no longer splits blind — the
// prompt still forbids inventing anything the two texts don't state.
//
// emit, when non-nil, receives every LLM step (thinking/tool_use/result) with
// Worker="planner" so the round-0 goal-decomposition activity is visible in the UI.
//
// as + taskID, when non-nil/positive, wire the add_task_scope tool so the
// decomposer can register the explicit asset scope it extracts from the goal.
//
// ts is the task's exploration store: set_goals writes the decomposed goal nodes
// straight into it (the same managed tool the main agent uses to add goals at
// runtime). The returned specs are read back from the store so callers can emit
// per-goal activity and detect the "LLM produced nothing" case for their fallback.
func DecomposeGoals(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	return DecomposeGoalsWithProvider(ctx, prov, dataDir, goalText, desc, as, ts, taskID, false, 0, emit)
}

// DecomposeGoalsWithProvider is the task-runtime variant used when a task has an
// ordered provider chain. It preserves the same tools and write behavior while
// letting the caller own provider selection/failover. maxTokens is the profile's
// per-reply output cap (0 = send none).
func DecomposeGoalsWithProvider(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, emit func(db.Activity)) []GoalSpec {
	return DecomposeGoalsDetailed(ctx, prov, dataDir, goalText, desc, as, ts, taskID, nonStreaming, maxTokens, emit).Goals
}

// DecomposeGoalsDetailed runs the round-0 Goals agent (constraints, scope/uploads,
// goals, and startup dispatch recommendation) and returns both decomposed goals and
// structured start_mode metadata for post-goal engine dispatch.
func DecomposeGoalsDetailed(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, emit func(db.Activity)) GoalDecomposeResult {
	attReport := ExtractUploadedScopeSources(dataDir, desc)
	res := GoalDecomposeResult{
		AttachmentHosts: attReport.TotalAttachmentHosts,
		AttachmentFiles: len(attReport.Files),
	}
	if prov == nil {
		return res
	}
	// 目标拆解是一次性调用：不挂 transcript store，所以 agentcore 不会往 ctx 上挂
	// session id（它只在有 writer 时才挂，见 agentcore.Prompt）。而按 session-id 头
	// 做提示缓存/粘性路由的网关（opencode zen 缺 x-opencode-session 直接 400
	// MissingSessionID）读的就是 ctx 上这个值——不补就是「对话正常、拆解 400」。
	// 显式挂一个稳定 id：同一探索的拆解请求共享它（利于命中缓存），且命名与
	// planner/worker 不冲突，能被 llmrec.parseSession 正确归因。
	if ts != nil {
		ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-goals", ts.ID()))
		ctx = llmrec.WithExplorationID(ctx, ts.ID())
	}
	ctx = llmrec.WithWorker(ctx, "goals")
	if taskID > 0 {
		ctx = llmrec.WithTaskID(ctx, strconv.FormatInt(taskID, 10))
	}
	// worker="goals" tags the goal nodes' provenance; ts/taskID let set_goals link
	// each goal under the task root. This is the catalog's real set_goals tool, so a
	// web-edited description/schema on it applies here too.
	tsx := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "goals"}
	// Description rides in the user message (same channel as the goal), NOT via the
	// {{.EngagementDescription}} template var — else a prompt that references the var
	// would inject the description twice. System prompt stays pure static instructions.
	sys := renderSystem("goals", goalsDefaultTmpl, GoalsVars{DataDir: dataDir, Now: nowStr()})
	// set_constraints 始终可用(不依赖 asset store):正文已含「先抽操作约束再拆目标」这步
	// (可在 agent 编辑页改措辞),这里只需接上工具。
	tools := []actool.CoreTool{tsx.setGoals(), tsx.setConstraints()}
	scopeSourceText := attReport.CombinedText
	parsedEntries, nonHostProse, parsedSummary := parseLargeHostList(desc)
	hasLargeHostList := len(parsedEntries) >= autoScopeLargeListMinHosts
	if as != nil && taskID > 0 {
		tools = append(tools,
			tsx.addTaskScope(),
			tsx.parseScopeTargetsTool(scopeSourceText),
			tsx.batchImportScopeTool(scopeSourceText),
		)
		sys += goalsScopeTail
		sys += "\n- **批量目标小工具（按需调用，由你决策）**：当任务描述或上传的文本附件包含大批量主机/URL/IP/CIDR 清单时，先调 `parse_scope_targets` 核查解析预览与文字约束，确认后调 `batch_import_scope`（可在 `exclude_hosts` 排除禁止测试的主机）一次性批量登记范围，无需逐条手抄 `add_task_scope`。"
	}
	sys += goalsDispatchTail

	userMsg := "任务目标：\n" + goalText
	if hasLargeHostList && as != nil && taskID > 0 {
		var descBuf strings.Builder
		if strings.TrimSpace(nonHostProse) != "" {
			descBuf.WriteString(nonHostProse)
			descBuf.WriteString("\n\n")
		}
		descBuf.WriteString("[任务描述中包含大批量主机/目标清单：")
		descBuf.WriteString(parsedSummary)
		descBuf.WriteString("。框架未擅自写库——请先核对上方文字约束，再按需调用 `parse_scope_targets` 核查并用 `batch_import_scope(exclude_hosts=[...])` 一次性批量登记范围，随后调用 `set_goals` 提交最终目标与 start_mode。]")
		userMsg += "\n\n任务描述（背景信息，大批量纯主机清单已折叠，供小工具直接读取）：\n" + descBuf.String()
	} else if d := strings.TrimSpace(desc); d != "" {
		userMsg += "\n\n任务描述（背景信息，可能含靶标范围/数量要求/交战说明；仅供参考，不要臆造其中未提及的内容）：\n" + d
	}
	if attSummary := attReport.FormatForPrompt(); attSummary != "" {
		userMsg += "\n\n" + attSummary
	}
	if as != nil && taskID > 0 {
		if existingScopes, err := as.ListTaskScopeWithSources(taskID); err == nil && len(existingScopes) > 0 {
			var scopeNote []string
			for _, sc := range existingScopes {
				if sc.Kind == "company" {
					scopeNote = append(scopeNote, "企业:"+sc.CompanyName)
				} else if sc.Value != "" {
					scopeNote = append(scopeNote, sc.Kind+":"+sc.Value)
				}
				if len(scopeNote) >= 10 {
					break
				}
			}
			if len(scopeNote) > 0 {
				userMsg += fmt.Sprintf("\n\n[当前任务已预关联范围/企业共 %d 条：%s]", len(existingScopes), strings.Join(scopeNote, ", "))
			}
		}
	}
	// Use captureRun so every LLM step is emitted as an activity record (visible in
	// the plan tab under the round-0 marker). Falls back gracefully when emit is nil.
	captureEmit := func(r db.Activity) {
		if emit != nil {
			r.Worker = "planner"
			emit(r)
		}
	}
	captureRun(ctx, agentcore.Options{
		Provider:               prov,
		SystemPrompt:           []string{sys},
		Tools:                  tools,
		PermissionMode:         acperm.ModeBypass,
		DisableBackgroundTasks: true,
		// 3 步(抽约束 → 登记范围 → 拆目标)各需一次工具调用,给足回合避免收尾前漏调 set_goals。
		MaxTurns:     8,
		NonStreaming: nonStreaming, // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    maxTokens,    // 0 = 不发上限,由服务端默认值决定
	}, userMsg, captureEmit)
	tsx.goalMu.Lock()
	res.StartMode = tsx.goalStartMode
	res.StartModeReason = tsx.goalStartModeReason
	tsx.goalMu.Unlock()
	// set_goals persisted the goals directly; read them back so the caller sees what
	// was written (empty slice ⇒ the LLM produced nothing ⇒ caller falls back).
	if ts == nil {
		return res
	}
	nodes, _ := ts.ListByKind(db.KindGoal, 10000)
	var out []GoalSpec
	for _, n := range nodes {
		var p struct {
			Text      string `json:"text"`
			VulnClass string `json:"vulnclass"`
		}
		if err := json.Unmarshal(n.Payload, &p); err != nil {
			continue
		}
		if strings.TrimSpace(p.Text) != "" {
			out = append(out, GoalSpec{Text: p.Text, VulnClass: p.VulnClass})
		}
	}
	res.Goals = out
	return res
}

const (
	// autoScopeLargeListMinHosts is the minimum count of unique targets parsed
	// from pure host-list lines in the task description required to activate
	// deterministic Go batch registration instead of multi-turn LLM scope calls.
	autoScopeLargeListMinHosts = 15
	autoScopeMaxProseRunes     = 4000
	autoScopeSummaryMaxBuckets = 20
)

type autoScopeEntry struct {
	Kind  string // root_domain | subdomain | ip | cidr
	Value string
	Root  string // grouping key for summary (root_domain or "ip/cidr")
}

type autoScopeResult struct {
	Entries      []autoScopeEntry
	Registered   int
	NonHostProse string
	Summary      string
}

var hostListMarkerRe = regexp.MustCompile(`^\s*(?:[-*•·]+|\d+[.)、]|\[\d+\])\s+`)

func parseHostListToken(raw string) (autoScopeEntry, bool) {
	tok := strings.TrimSpace(raw)
	tok = strings.Trim(tok, `"'()[]<>`)
	if tok == "" {
		return autoScopeEntry{}, false
	}
	// 1. Explicit CIDR (e.g. 10.0.0.0/24).
	if strings.Contains(tok, "/") && !strings.Contains(tok, "://") {
		if _, ipNet, err := net.ParseCIDR(tok); err == nil && ipNet != nil {
			return autoScopeEntry{Kind: "cidr", Value: ipNet.String(), Root: "ip/cidr"}, true
		}
		return autoScopeEntry{}, false
	}
	// 2. Explicit wildcard domain (*.example.com) → root_domain scope.
	wildcard := false
	if strings.HasPrefix(tok, "*.") {
		wildcard = true
	}
	// 3. Explicit URL (http(s)://host[:port]/...).
	candidate := tok
	if strings.HasPrefix(strings.ToLower(tok), "http://") || strings.HasPrefix(strings.ToLower(tok), "https://") {
		u, err := url.Parse(tok)
		if err != nil || u.Hostname() == "" {
			return autoScopeEntry{}, false
		}
		candidate = u.Hostname()
	} else if h, _, err := net.SplitHostPort(tok); err == nil && h != "" {
		candidate = h
	}
	host, ok := isPlausibleTargetHost(candidate)
	if !ok {
		return autoScopeEntry{}, false
	}
	if ip := net.ParseIP(host); ip != nil {
		return autoScopeEntry{Kind: "ip", Value: host, Root: "ip/cidr"}, true
	}
	root, isApex := db.RootDomain(host)
	if root == "" {
		root = host
	}
	if wildcard || isApex {
		return autoScopeEntry{Kind: "root_domain", Value: root, Root: root}, true
	}
	return autoScopeEntry{Kind: "subdomain", Value: host, Root: root}, true
}

func splitHostListTokens(line string) []string {
	s := hostListMarkerRe.ReplaceAllString(strings.TrimSpace(line), "")
	return strings.FieldsFunc(s, func(r rune) bool {
		switch r {
		case ' ', '\t', '\r', '\n', ',', '，', ';', '；', '|':
			return true
		default:
			return false
		}
	})
}

// parseLargeHostList inspects desc line by line, extracting targets ONLY from
// pure host/URL/IP/CIDR lines while preserving every prose/constraint line
// verbatim so negative instructions (e.g. "禁止测试 prod.example.com") are never
// misclassified as authorized scope.
func parseLargeHostList(desc string) (entries []autoScopeEntry, nonHostProse string, summary string) {
	if strings.TrimSpace(desc) == "" {
		return nil, "", ""
	}
	seen := make(map[string]bool)
	var proseLines []string
	for _, rawLine := range strings.Split(strings.ReplaceAll(desc, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		toks := splitHostListTokens(trimmed)
		if len(toks) == 0 {
			proseLines = append(proseLines, trimmed)
			continue
		}
		lineEntries := make([]autoScopeEntry, 0, len(toks))
		allValid := true
		for _, tok := range toks {
			e, ok := parseHostListToken(tok)
			if !ok {
				allValid = false
				break
			}
			lineEntries = append(lineEntries, e)
		}
		if !allValid {
			proseLines = append(proseLines, trimmed)
			continue
		}
		for _, e := range lineEntries {
			key := e.Kind + "|" + e.Value
			if seen[key] {
				continue
			}
			seen[key] = true
			entries = append(entries, e)
		}
	}
	prose := strings.Join(proseLines, "\n")
	if r := []rune(prose); len(r) > autoScopeMaxProseRunes {
		prose = string(r[:autoScopeMaxProseRunes]) + "…(已截断)"
	}
	return entries, prose, formatAutoScopeSummary(entries)
}

func formatAutoScopeSummary(entries []autoScopeEntry) string {
	if len(entries) == 0 {
		return ""
	}
	type bucket struct {
		root  string
		count int
	}
	counts := make(map[string]int)
	for _, e := range entries {
		k := e.Root
		if k == "" {
			k = e.Value
		}
		counts[k]++
	}
	buckets := make([]bucket, 0, len(counts))
	for r, c := range counts {
		buckets = append(buckets, bucket{root: r, count: c})
	}
	sort.Slice(buckets, func(i, j int) bool {
		if buckets[i].count != buckets[j].count {
			return buckets[i].count > buckets[j].count
		}
		return buckets[i].root < buckets[j].root
	})
	shown := buckets
	more := 0
	if len(shown) > autoScopeSummaryMaxBuckets {
		more = len(shown) - autoScopeSummaryMaxBuckets
		shown = shown[:autoScopeSummaryMaxBuckets]
	}
	parts := make([]string, 0, len(shown))
	for _, b := range shown {
		parts = append(parts, fmt.Sprintf("%s×%d", b.root, b.count))
	}
	tail := ""
	if more > 0 {
		tail = fmt.Sprintf(" 等共 %d 个根域/分组", len(buckets))
	}
	return fmt.Sprintf("共 %d 个目标（覆盖 %d 个根域/分组：%s%s）", len(entries), len(buckets), strings.Join(parts, ", "), tail)
}

// autoRegisterLargeHostScope deterministically registers large host lists from
// desc straight into task_scope when count >= minHosts. Returns (res, true)
// when activated, or (zero, false) to keep the standard LLM add_task_scope flow.
func autoRegisterLargeHostScope(as *db.AssetStore, taskID int64, desc string, minHosts int) (autoScopeResult, bool) {
	if as == nil || taskID <= 0 {
		return autoScopeResult{}, false
	}
	if minHosts <= 0 {
		minHosts = autoScopeLargeListMinHosts
	}
	entries, prose, summary := parseLargeHostList(desc)
	if len(entries) < minHosts {
		return autoScopeResult{}, false
	}
	registered := 0
	for _, e := range entries {
		if _, err := as.AddAgentScope(taskID, e.Kind, e.Value, "auto_scope: large target list in task description", "auto"); err == nil {
			registered++
		}
	}
	if registered == 0 {
		return autoScopeResult{}, false
	}
	return autoScopeResult{
		Entries:      entries,
		Registered:   registered,
		NonHostProse: prose,
		Summary:      summary,
	}, true
}

const (
	ParseScopeTargetsToolName = "parse_scope_targets"
	BatchImportScopeToolName  = "batch_import_scope"
)

// parseScopeTargetsTool exposes pure-Go target-list parsing to the Goals agent
// so the Agent decides whether and how to batch-import scope instead of the
// framework mutating task_scope behind its back.
func (t *ToolSet) parseScopeTargetsTool(defaultText string) actool.CoreTool {
	return readTool(ParseScopeTargetsToolName,
		"解析纯主机/URL/IP/CIDR 目标清单（不写库）。省略 text 时自动读取当前任务描述，返回解析数量、根域分组摘要、前 20 条样本与非主机文字约束。",
		obj(map[string]any{
			"text": str("可选：要解析的文本；省略时默认解析当前任务描述"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(in, &a)
			src := a.Text
			if strings.TrimSpace(src) == "" {
				src = defaultText
			}
			entries, prose, summary := parseLargeHostList(src)
			sampleN := min(len(entries), 20)
			samples := make([]map[string]string, 0, sampleN)
			for i := 0; i < sampleN; i++ {
				samples = append(samples, map[string]string{
					"kind":  entries[i].Kind,
					"value": entries[i].Value,
				})
			}
			return jsonResult(map[string]any{
				"count":          len(entries),
				"summary":        summary,
				"sample_entries": samples,
				"non_host_prose": prose,
			})
		})
}

// batchImportScopeTool lets the Goals agent bulk-register parsed target hosts
// into task_scope in one call while explicitly excluding any denied hosts.
func (t *ToolSet) batchImportScopeTool(defaultText string) actool.CoreTool {
	return writeTool(BatchImportScopeToolName,
		"按需批量登记任务测试范围（从纯主机/URL/IP/CIDR 清单一次写入 task_scope）。省略 text 时自动读取当前任务描述；可通过 exclude_hosts 排除禁止测试的主机/域名。",
		obj(map[string]any{
			"text":          str("可选：要批量导入的清单文本；省略时默认读取当前任务描述"),
			"exclude_hosts": arrOf(str("可选：需排除的禁止测试主机/域名/IP（大小写不敏感）")),
			"reason":        str("可选：登记理由说明"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("batch_import_scope 未启用：缺少任务资产上下文"), nil
			}
			var a struct {
				Text         string   `json:"text"`
				ExcludeHosts []string `json:"exclude_hosts"`
				Reason       string   `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			src := a.Text
			if strings.TrimSpace(src) == "" {
				src = defaultText
			}
			entries, _, _ := parseLargeHostList(src)
			if len(entries) == 0 {
				return actool.Text(`{"registered":0,"note":"未在文本中识别到纯主机/URL/IP/CIDR 行，请改用 add_task_scope 手动登记"}`), nil
			}
			excluded := make(map[string]bool, len(a.ExcludeHosts))
			for _, h := range a.ExcludeHosts {
				h = strings.ToLower(strings.TrimSpace(h))
				if h != "" {
					excluded[h] = true
				}
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				reason = "goals_tool: batch_import_scope"
			}
			var kept []autoScopeEntry
			registered := 0
			skippedExcluded := 0
			for _, e := range entries {
				valLow := strings.ToLower(strings.TrimSpace(e.Value))
				if excluded[valLow] {
					skippedExcluded++
					continue
				}
				if _, err := t.as.AddAgentScope(t.taskID, e.Kind, e.Value, reason, "agent"); err == nil {
					registered++
					kept = append(kept, e)
				}
			}
			return jsonResult(map[string]any{
				"registered":       registered,
				"skipped_excluded": skippedExcluded,
				"summary":          formatAutoScopeSummary(kept),
			})
		})
}

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zhixu/db"
	"zhixu/evidence"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // 上游：本意图派生自哪些节点（多个事实可共同产生一个意图）
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // 下游：本意图产生了哪些事实/发现
		}
		if bt, ok := p["budget_tier"].(string); ok && bt != "" {
			m["budget_tier"] = bt
		}
		if rs, ok := p["run_seconds"]; ok && rs != nil {
			m["run_seconds"] = rs
		}
		if ck, ok := p["coverage_key"].(string); ok && ck != "" {
			m["coverage_key"] = ck
		}
		if eo, ok := p["expected_observable"].(string); ok && eo != "" {
			m["expected_observable"] = truncateRunes(eo, 100)
		}
		if sc, ok := p["stop_condition"].(string); ok && sc != "" {
			m["stop_condition"] = truncateRunes(sc, 100)
		}
		if rf, ok := p["reopened_from"]; ok && rf != nil {
			m["reopened_from"] = rf
		}
		out = append(out, m)
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	findingRecorder FindingRecorder
	artifactReg     *ArtifactRegistry
	as              *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs              *db.CompanyStore // company store (optional)
	ts              *db.ExplorationStore
	worker          string
	taskID          int64  // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	taskDir         string // <workDir>/tasks/<taskID>, for host-side primary evidence inspection (peek_intent_evidence)
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode           int64
	goalMu              sync.Mutex // serializes the result of concurrent proof/goal tools
	GoalProven          bool       // true when prove_goal succeeded for at least one goal in this run
	GoalMet             bool
	Reason              string
	goalStartMode       string // optional worker_first | planner_first emitted by Goals agent
	goalStartModeReason string
	writes              WriteCounts
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork    func(intentID int64, msg string) error
	escalateWork func(intentID, targetProfileID int64, reason string) error
	// Commander callbacks wired by Planner for active model tiering and live
	// runtime anomaly visibility. nil = unavailable / no-op.
	listProfiles     func() []PlannerLLMProfile
	validateProfile  func(profileID int64) (model string, ok bool)
	runningTelemetry func() []IntentTelemetryInfo
	workerCapacity   func() int
	extendDeadline     func(addSeconds int, reason string) (DeadlineExtensionResult, error)
	dreamerProposals   func() []DreamerProposal
	findingCaseSummary func() *db.TaskFindingCaseSummary
	workingDocStore    WorkingDocStore
	verifier           *evidence.Verifier
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal, if set, wakes the planner AND records ONE "人新增了 N 个目标：…" trigger
	// for a whole set_goals call (batch-aware — one call, one trigger, not one per goal)
	// so the next round spells out the added goals (instead of the planner having to
	// spot new open goals in the overview). Wired ONLY for the main agent; nil for the
	// goals decomposer (round-0 has no running planner to inform) and workers → those
	// fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "人新增了 N 条战略提示：…"
	// trigger for a whole add_hint call (batch-aware — one call, one trigger) so the next
	// round is told the round was fired by a new hint and spells the hint out, instead of
	// the planner having to spot it folded into the graph overview. Wired for the main
	// agent + cross-task orchestration; nil elsewhere → falls back to the bare notify.
	notifyHint func(texts []string)
}

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func([]string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Intelligence int
	Facts        int
	Assets       int
	Findings     int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings + w.Intelligence }

// String renders the per-kind breakdown for logs, e.g. "事实1 资产25 漏洞0".
func (w WriteCounts) String() string {
	summary := fmt.Sprintf("事实%d 资产%d 漏洞%d", w.Facts, w.Assets, w.Findings)
	if w.Intelligence > 0 {
		summary += fmt.Sprintf(" 情报%d", w.Intelligence)
	}
	return summary
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetWorkingDocStore wires the structured Working Document PG store into the toolset.
func (t *ToolSet) SetWorkingDocStore(s WorkingDocStore) { t.workingDocStore = s }

// SetTaskDir wires <workDir>/tasks/<taskID> so peek_intent_evidence can inspect
// host-persisted .tool-results/ and pi session logs safely inside the task dir.
func (t *ToolSet) SetTaskDir(dir string) { t.taskDir = strings.TrimSpace(dir) }

// SetVerifier wires the pure-Go Proof-Carrying verifier for verify_poc and
// deterministic report_finding validation.
func (t *ToolSet) SetVerifier(v *evidence.Verifier) { t.verifier = v }

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own范围定义 keep it either way — in lockstep with insertAssets'
// auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Anchors preserve explicit asset
// references and make them available in this task context.
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). These explicit references also contribute to task visibility.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func arrOf(items map[string]any) map[string]any {
	return map[string]any{"type": "array", "items": items}
}
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// inside a task (auto/pentest/reporter/自定义 agent/旁路提问). Refusing there
// keeps a mis-bound tool a bad tool call; without the guard it was a nil deref,
// and tool handlers run on the harness's own goroutine, so the panic is out of
// reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + " 需要任务上下文（探索图）：当前 agent 不在某个任务内运行，取不到任务的探索图，该工具不可用。请在任务内使用它，或改用带 task_id 的跨任务读取工具（get_task_node_detail / list_task_findings / get_task_graph 等）。"), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(探索链路图)探索态势蒸馏摘要：资产计数、无接口的站点、frontier、发现、hints(人类/主 agent 的战略提示，生成意图时须纳入)。规划时先调它。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return jsonResult(t.graphOverviewData())
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	out := map[string]any{}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		gsum = append(gsum, map[string]any{"id": g.ID, "state": g.State, "text": p["text"]})
	}
	out["goals"] = gsum
	// hints: 人类/主 agent 通过 add_hint 挂上图的战略提示；folded in so the
	// planner reads them every round when generating intents (否则只写不读).
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"]}
		if h.Origin != "" {
			hint["origin"] = h.Origin
		}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// lineage from the exploration edges: an intent's parents (what it
	// derived_from — possibly several facts combined) and its yields (the
	// facts/findings it produced). factFrom maps a fact → the intent that
	// produced it. This is the relationship layer the flat lists lacked.
	edges, _ := t.ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 30
	fr, _ := t.ts.Frontier(openIntentsCap) // priority DESC, id ASC —— 优先级最高的前 N 条；真实总数见 frontier_open
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	all, _ := t.ts.ListByKind(db.KindIntent, 300)
	var running, recentDone, recentStopped []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // 最新在前（all 按 id 降序）；折叠的已剔除，输出时截最新 N
		case "stopped":
			if len(recentStopped) < 6 {
				recentStopped = append(recentStopped, n)
			}
		}
	}
	tmByIntent := map[int64]IntentTelemetryInfo{}
	if t.runningTelemetry != nil {
		for _, tm := range t.runningTelemetry() {
			tmByIntent[tm.IntentID] = tm
		}
	}
	runningCompact := compactIntents(running, parentsOf, yieldsOf)
	for i, n := range running {
		if i >= len(runningCompact) {
			break
		}
		var ip map[string]any
		if json.Unmarshal(n.Payload, &ip) == nil {
			if pin, ok := ip["pinned_profile_id"]; ok && pin != nil {
				runningCompact[i]["pinned_profile_id"] = pin
			}
		}
		if tm, ok := tmByIntent[n.ID]; ok {
			if tm.Lane != "" {
				runningCompact[i]["lane"] = tm.Lane
			}
			if tm.TargetHost != "" {
				runningCompact[i]["target_host"] = tm.TargetHost
			}
			runningCompact[i]["running_seconds"] = tm.RunningSeconds
			runningCompact[i]["idle_seconds"] = tm.IdleSeconds
			runningCompact[i]["since_last_progress_seconds"] = tm.SinceLastProgressSeconds
			runningCompact[i]["tool_calls"] = tm.ToolCalls
			if tm.ToolBudget > 0 {
				runningCompact[i]["tool_budget"] = tm.ToolBudget
			}
			runningCompact[i]["tool_calls_since_progress"] = tm.ToolCallsSinceProgress
			runningCompact[i]["tool_errors"] = tm.ToolErrors
			runningCompact[i]["consecutive_errors"] = tm.ConsecutiveErrors
			runningCompact[i]["repeated_tool_calls"] = tm.RepeatedToolCalls
			if tm.LastTool != "" {
				runningCompact[i]["last_tool"] = tm.LastTool
			}
			if tm.LastProgressNote != "" {
				runningCompact[i]["last_progress_note"] = tm.LastProgressNote
			}
			if len(tm.RecentSteps) > 0 {
				runningCompact[i]["recent_steps"] = tm.RecentSteps
			}
			runningCompact[i]["facts_written"] = tm.FactsWritten
			if tm.CheckInMinutes > 0 {
				runningCompact[i]["check_in_minutes"] = tm.CheckInMinutes
			}
			if tm.CheckInCount > 0 {
				runningCompact[i]["check_in_count"] = tm.CheckInCount
			}
			if len(tm.Alerts) > 0 {
				runningCompact[i]["alerts"] = tm.Alerts
			}
			if tm.EscalationStage != "" {
				runningCompact[i]["escalation_stage"] = tm.EscalationStage
			}
		}
	}
	out["running_intents"] = runningCompact
	if len(recentStopped) > 0 {
		stoppedOut := make([]map[string]any, 0, len(recentStopped))
		for _, n := range recentStopped {
			m := compactNode(n)
			if r := strings.TrimSpace(n.DeleteReason); r != "" {
				m["stop_reason"] = truncateRunes(r, 140)
			}
			stoppedOut = append(stoppedOut, m)
		}
		out["recent_stopped_intents"] = stoppedOut
	}
	// done_intents_total：已结束意图（done/blocked/exhausted）总数，与 recent_done_intents
	// 平行命名——后者只是它的最新窗口截断视图。两键并排即自描述："看到的是 N/总数"，
	// 让 planner 去重时别把"没显示"当成"没派过"，无需在提示词里另行解释。
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open：开放意图真实总数（open_intents 只是其中优先级最高的前 N 条截断视图）。
	frontierOpen := len(fr)
	if fo, err := t.ts.CountOpenIntents(); err == nil {
		frontierOpen = fo
	}
	out["frontier_open"] = frontierOpen
	// worker_slots：让规划者直观感知本任务的并发槽位与空闲度（避免多 Worker 任务长期只跑 1 条意图）。
	if t.workerCapacity != nil {
		if total := t.workerCapacity(); total > 0 {
			busy := len(running)
			idle := total - busy - frontierOpen
			if idle < 0 {
				idle = 0
			}
			out["worker_slots"] = map[string]any{
				"total": total,
				"busy":  busy,
				"idle":  idle,
			}
		}
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 2000)
	factNodes, _ := t.ts.ListByKind(db.KindFact, 1000) // newest first
	confirmedFindings, findingsBySev := summarizeFindingSeverities(vulnNodes)
	out["findings_total"] = confirmedFindings        // 本任务有效确认漏洞总数（不含驳回/撤回项）
	out["findings_by_severity"] = findingsBySev      // 按危级分桶计数（critical/high/medium/low），目标核验严禁拿裸总数充当严重/高危数
	out["facts"] = len(factNodes)                    // 探索事实/结论数（含否定结论）
	// findings 是任务里最高价值的产物 → 概览带最新一窗（≤10 条，vulnNodes 已按 id 降序即最新在前），
	// 让 planner 每轮判目标时一眼看到最近确认的漏洞及其危级；全量/按危级筛选用 list_findings 取。
	// 每条保留 {id, severity?, summary, from_intent?}；完整 evidence/assets 用 node_detail(id)。
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID}
		if sv, _ := fp["severity"].(string); strings.TrimSpace(sv) != "" {
			m["severity"] = normalizeFindingSeverity(sv)
		}
		if sm, ok := fp["summary"].(string); ok {
			m["summary"] = truncateRunes(sm, 240)
		} else if fp["summary"] != nil {
			m["summary"] = fp["summary"]
		}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本漏洞由哪个意图产生
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	// recent_facts：非折叠事实里最新的一窗（≤N，factNodes 按 id 降序即最新在前）。已折进
	// digest 且仍冷的（hidden）走 cold_digests，不在此重复。每条 {id, summary, from_intent?,
	// confidence?}；evidence 等详情用 node_detail(id)。更早的用 list_facts 翻。
	const recentFactsCap = 20
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	var retractedFacts []map[string]any
	var supersededFacts []map[string]any
	for _, n := range factNodes {
		if isAssetTriagePayload(n.Payload) {
			continue // Planner 语义评级节点直出在 chain_view.value_tier，不占 recent_facts 窗口
		}
		if n.State == db.StateFactRetracted {
			if len(retractedFacts) < 6 {
				rm := compactNode(n)
				var fp map[string]any
				if json.Unmarshal(n.Payload, &fp) == nil {
					if r, ok := fp["retraction"].(map[string]any); ok {
						if reason, _ := r["reason"].(string); reason != "" {
							rm["reason"] = truncateRunes(reason, 140)
						}
					}
				}
				retractedFacts = append(retractedFacts, rm)
			}
			continue // 已撤回的假事实不进入 recent_facts，仅在 retracted_facts 留墓碑防重踩
		}
		if n.State == db.StateFactSuperseded {
			if len(supersededFacts) < 6 {
				sm := compactNode(n)
				var fp map[string]any
				if json.Unmarshal(n.Payload, &fp) == nil {
					if by := fp["superseded_by"]; by != nil {
						sm["superseded_by"] = by
					}
					if reason, _ := fp["superseded_reason"].(string); reason != "" {
						sm["reason"] = truncateRunes(reason, 140)
					}
				}
				supersededFacts = append(supersededFacts, sm)
			}
			continue // 已被新证据替换的旧事实不污染正向活跃事实列表
		}
		if len(recentFacts) >= recentFactsCap {
			continue
		}
		if hidden(n.ID) {
			continue // 已折进 digest 且仍冷 —— 见 cold_digests
		}
		m := compactNode(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本事实由哪个意图产生
		}
		if n.State == db.StateFactUnverified || n.State == db.StateFactDisputed {
			m["state"] = n.State
		}
		// confidence 带进概览：让规划者一眼看出哪条结论只是 inferred（尤其否定结论
		// 别当铁案）；evidence 较长，留给 node_detail(id)。
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
			if actID, ok := fp["evidence_activity_id"]; ok && actID != nil {
				m["evidence_activity_id"] = actID
			}
			if note, ok := fp["asset_note"].(bool); ok && note {
				m["asset_note"] = true
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	if len(retractedFacts) > 0 {
		out["retracted_facts"] = retractedFacts
	}
	if len(supersededFacts) > 0 {
		out["superseded_facts"] = supersededFacts
	}
	// Bounded dead-ends isolated from positive facts so negative exclusions never
	// pollute positive primitives or get referenced as positive parent_ids.
	deadEnds, derr := t.ts.ListByKind(db.KindDeadEnd, 200)
	if derr == nil && len(deadEnds) > 0 {
		activeDeadEnds := make([]map[string]any, 0, 12)
		for _, n := range deadEnds {
			if n == nil || n.State != db.StateDeadEndActive {
				continue
			}
			var dp map[string]any
			_ = json.Unmarshal(n.Payload, &dp)
			entry := map[string]any{
				"id":           n.ID,
				"coverage_key": dp["coverage_key"],
				"tested_scope": truncateRunes(fmt.Sprint(dp["tested_scope"]), 120),
				"observed":     truncateRunes(fmt.Sprint(dp["observed"]), 120),
			}
			if from := factFrom[n.ID]; from > 0 {
				entry["from_intent"] = from
			}
			activeDeadEnds = append(activeDeadEnds, entry)
			if len(activeDeadEnds) >= 12 {
				break
			}
		}
		if len(activeDeadEnds) > 0 {
			out["dead_ends"] = activeDeadEnds
		}
	}
	// Monotonic graph watermark + incremental delta since last Planner decision.
	if gseq, err := t.ts.GraphSeq(); err == nil {
		lastSeq, _ := t.ts.LastDecidedSeq()
		out["graph_seq"] = gseq
		out["last_decided_seq"] = lastSeq
		if gseq > lastSeq {
			if changed, derr := t.ts.ListNodesUpdatedAfter(lastSeq, 25); derr == nil && len(changed) > 0 {
				delta := make([]map[string]any, 0, len(changed))
				for _, cn := range changed {
					if cn == nil || cn.Kind == db.KindDigest {
						continue
					}
					dm := map[string]any{
						"id":          cn.ID,
						"kind":        cn.Kind,
						"state":       cn.State,
						"updated_seq": cn.UpdatedSeq,
					}
					var cp map[string]any
					if json.Unmarshal(cn.Payload, &cp) == nil {
						if sm, ok := cp["summary"].(string); ok && sm != "" {
							dm["summary"] = truncateRunes(sm, 120)
						} else if txt, ok := cp["text"].(string); ok && txt != "" {
							dm["summary"] = truncateRunes(txt, 120)
						}
						if ck, ok := cp["coverage_key"].(string); ok && ck != "" {
							dm["coverage_key"] = ck
						}
					}
					delta = append(delta, dm)
				}
				if len(delta) > 0 {
					out["delta_since_last_decision"] = delta
				}
			}
		}
	}
	if barren, berr := t.ts.ComputeBarrenStreak(); berr == nil && (barren.BarrenStreak > 0 || len(barren.HighImpactRootFacts) > 0) {
		out["stagnation"] = barren
	}
	// L1 分层探索链路视图：按主资产/分支归拢活跃意图、漏洞、近期事实、跨资产关联与墓碑，
	// 并为悬空高价值线索（含近期未测资产）预留固定配额，避免被老分支挤掉。
	anchorIDs := make([]int64, 0, len(all)+len(factNodes)+len(vulnNodes))
	for _, n := range all {
		anchorIDs = append(anchorIDs, n.ID)
	}
	for i, n := range factNodes {
		if i >= 60 {
			break
		}
		anchorIDs = append(anchorIDs, n.ID)
	}
	for i, n := range vulnNodes {
		if i >= 20 {
			break
		}
		anchorIDs = append(anchorIDs, n.ID)
	}
	nodeAnchors, _ := t.ts.NodeAnchors(anchorIDs)
	assetMeta := map[int64]chainAssetMeta{}
	var untestedMeta []chainAssetMeta
	if t.as != nil && t.taskID > 0 {
		referencedAssets := map[int64]bool{}
		for _, aids := range nodeAnchors {
			for _, aid := range aids {
				if aid > 0 {
					referencedAssets[aid] = true
				}
			}
		}
		for _, n := range all {
			if aid := primaryAssetForNode(n.ID, n.Payload, nodeAnchors); aid > 0 {
				referencedAssets[aid] = true
			}
		}
		if !t.coverageDisabled {
			if untested, _, err := t.as.ListUntestedAssetsWithSources(t.taskID, "", 6, 0); err == nil {
				for _, u := range untested {
					if u.ID > 0 {
						referencedAssets[u.ID] = true
						untestedMeta = append(untestedMeta, chainAssetMeta{ID: u.ID, Type: u.Type, Label: u.Label})
					}
				}
			}
		}
		if len(referencedAssets) > 0 {
			ids := make([]int64, 0, len(referencedAssets))
			for aid := range referencedAssets {
				ids = append(ids, aid)
			}
			if assets, err := t.as.GetByIDsInScope(t.taskID, ids); err == nil {
				for _, a := range assets {
					if a == nil {
						continue
					}
					lbl := strings.TrimSpace(a.URL)
					if lbl == "" {
						lbl = strings.TrimSpace(a.Domain)
					}
					if lbl == "" {
						lbl = strings.TrimSpace(a.IP)
					}
					if lbl == "" {
						lbl = strings.TrimSpace(a.AppName)
					}
					meta := chainAssetMeta{
						ID:           a.ID,
						Type:         a.Type,
						Label:        lbl,
						Technologies: a.Technologies,
					}
					if a.StatusCode != nil {
						meta.StatusCode = *a.StatusCode
					}
					if a.Port != nil {
						meta.Port = *a.Port
					}
					assetMeta[a.ID] = meta
				}
			}
		}
	}
	chain, _ := buildLayeredChainView(all, factNodes, vulnNodes, edges, nodeAnchors, tmByIntent, assetMeta, untestedMeta, nil)
	if len(chain) > 0 {
		out["chain_view"] = chain
	}
	if ledger := buildSurfaceLedger(all, factNodes, vulnNodes, deadEnds, factFrom, nodeAnchors, assetMeta, 32); len(ledger) > 0 {
		out["surface_ledger"] = ledger
	}
	if t.findingCaseSummary != nil {
		if fcs := t.findingCaseSummary(); fcs != nil && (fcs.RawFindings > 0 || fcs.ActiveCases > 0) {
			out["finding_case_summary"] = fcs
		}
	}
	if clues := extractCrossAssetClues(factNodes, nodeAnchors, 8); len(clues) > 0 {
		out["cross_asset_clues"] = clues
	}
	if idMatrix := extractIdentityMatrix(factNodes, nodeAnchors, assetMeta); idMatrix != nil {
		out["identity_matrix"] = idMatrix
	}
	if t.dreamerProposals != nil {
		if props := t.dreamerProposals(); len(props) > 0 {
			out["dreamer_leads"] = props
		}
	}
	if t.listProfiles != nil {
		if profs := t.listProfiles(); len(profs) > 1 {
			out["llm_profiles"] = profs
		}
	}
	// recent_done_intents：非折叠的已结束意图里最新的一窗（≤N，recentDone 已按 id 降序）。
	// 更早的看 done_intents_total 计数 + node_detail(id)。
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	doneCompact := compactIntents(recentDone, parentsOf, yieldsOf)
	doneIDs := make([]int64, 0, len(recentDone))
	for _, n := range recentDone {
		if n != nil && n.ID > 0 {
			doneIDs = append(doneIDs, n.ID)
		}
	}
	resultSummaries, _ := t.ts.LatestResultSummaries(doneIDs)
	for i, n := range recentDone {
		if r := strings.TrimSpace(n.DeleteReason); r != "" {
			doneCompact[i]["stop_reason"] = truncateRunes(r, 120)
		} else if r := strings.TrimSpace(n.BlockedReason); r != "" {
			doneCompact[i]["stop_reason"] = truncateRunes(r, 120)
		}
		if ws := strings.TrimSpace(resultSummaries[n.ID]); ws != "" {
			doneCompact[i]["worker_summary"] = truncateRunes(ws, 180)
		}
	}
	out["recent_done_intents"] = doneCompact
	// cold-digest §6.1: 折叠冷区的 digest body，按最新成员时间降序取前 N；被截的更旧 digest
	// 只给裸 id（仍可 expand_digest 展开），避免冷区唯一出口被无限拉长。
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] —— 直接读 body (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // 被截断的更旧 digest 的 id；用 expand_digest(id) 展开
		}
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	out["related_tasks"] = t.relatedTaskOverviews()
	// coverage：粗略的资产测试覆盖度参考——范围(task_scope)内的资产里，被 fact 碰过的
	// 占比 + by_type(按类型的 总数/已测)。要看未测的具体资产由 agent 按需调 list_untested_assets 自行判断。仅任务上下文有。
	// 资产覆盖度功能关闭时(coverageDisabled)：只保留 host_count(目标主机数的感知信息)，
	// 丢弃 denominator/tested/pct/by_type/note 等覆盖度度量，避免污染上下文、也不诱导
	// 已隐藏的 add_task_scope/list_untested_assets。
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "coverage资产测试覆盖度（包括接口等各种相关资产），粗略估计、仅供参考：包含当前任务与直接关联任务的 scope、事实锚点；关联 scope 只读。容器型资产/大量枚举会让它偏低，勿据此认为已测完；可用 add_task_scope 增补本任务范围、list_untested_assets 看未测资产【通常不调用list_untested_assets，按照任务推进即可】；"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "范围未锚定"
					} else {
						m["pct"] = cov.Pct
					}
				}
				if scopes, err := t.as.ListTaskScopeWithSources(t.taskID); err == nil && len(scopes) > 0 {
					const maxOverviewScopes = 50
					if len(scopes) > maxOverviewScopes {
						scopes = scopes[:maxOverviewScopes]
					}
					scopeRows := make([]map[string]any, 0, len(scopes))
					for _, sc := range scopes {
						entry := map[string]any{"kind": sc.Kind}
						if sc.TaskID != t.taskID {
							entry["inherited"] = true
							entry["source_task_id"] = sc.TaskID
						}
						switch {
						case sc.Domain != "":
							entry["value"] = sc.Domain
						case sc.Net != "":
							entry["value"] = sc.Net
						case sc.Value != "":
							entry["value"] = sc.Value
						case sc.CompanyID != nil:
							entry["company_id"] = *sc.CompanyID
							if sc.CompanyName != "" {
								entry["company_name"] = sc.CompanyName
							}
							if t.cs != nil {
								if rules, err := t.cs.GetScope(*sc.CompanyID); err == nil && len(rules) > 0 {
									expanded := make([]map[string]any, 0, len(rules))
									var keywords []string
									for _, r := range rules {
										val := strings.TrimSpace(r.Raw)
										if val == "" {
											switch r.Kind {
											case "domain":
												val = r.Domain
											case "ip":
												val = strings.TrimSuffix(strings.TrimSuffix(r.Net, "/32"), "/128")
											case "cidr":
												val = r.Net
											default:
												val = r.Value
											}
										}
										expanded = append(expanded, map[string]any{
											"kind":  r.Kind,
											"value": val,
										})
										if r.Kind == "keyword" && val != "" {
											keywords = append(keywords, val)
										}
									}
									entry["company_scope"] = expanded
									if len(keywords) > 0 {
										entry["company_keywords"] = keywords
									}
								}
							}
						}
						scopeRows = append(scopeRows, entry)
					}
					m["scope"] = scopeRows
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// 只给主机总数，不再把 host 列表平铺进 graph_overview（大范围任务里那是每轮
				// 都重复携带的大量字符串，对规划决策价值有限）；具体主机按需 list_assets 查。
				m["host_count"] = len(hosts)
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	return out
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id":                   source.Task.TaskID,
			"inherited":                        true,
			"negative_conclusions_recheckable": true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // 被截断的更旧 digest 的 id；expand_digest(id) 展开
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	if vm, ok := p["verification"].(map[string]any); ok {
		if st, ok := vm["status"].(string); ok && st != "" {
			m["verification_status"] = st
		}
	}
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "列本任务及直接关联任务的【确认漏洞】(紧凑：id+task_id+intent_id+vulnclass+severity+截断摘要+状态；全文用 node_detail(id))。可选 severity（如 critical/high/high+/critical,high）与 limit 过滤防截断。关联任务条目带 source_task_id/inherited=true 且只读。",
		obj(map[string]any{
			"severity": str("可选：按危级过滤，支持 critical/high/medium/low/info、逗号组合(critical,high)或下限写法(high+ / medium+)"),
			"limit":    intp("可选：最多返回条数（1~500，默认全部匹配项）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Severity string `json:"severity"`
				Limit    int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			sevFilter := strings.TrimSpace(a.Severity)
			limit := a.Limit
			if limit < 0 {
				limit = 0
			}
			if limit > 500 {
				limit = 500
			}
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> 产生它的 intent id
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if sevFilter != "" {
					sev, _ := m["severity"].(string)
					if !matchesSeverityFilter(sev, sevFilter) {
						continue
					}
				}
				if s, ok := m["summary"].(string); ok {
					m["summary"] = truncateRunes(s, 180)
				}
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
				if limit > 0 && len(out) >= limit {
					break
				}
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "分页列本任务及直接关联任务的【探索事实/结论】，最新在前(紧凑：id+摘要+状态，摘要过长会截断，全文用 node_detail(id))。参数均可选：limit(默认 20，上限 100)、before(游标，传上一页返回的 next_before 取更旧的一页；省略/0=最新一页)、q(按摘要关键词过滤)。返回 {facts, total, has_more, next_before}：total 是过滤后的总数，has_more=true 时用 next_before 继续翻页。关联任务条目带 source_task_id/inherited=true 且只读。漏洞看 list_findings。",
		obj(map[string]any{
			"limit":  intp("返回条数，默认 20，上限 100"),
			"before": intp("分页游标：只返回 id 小于该值的更旧事实；省略或 0 = 最新一页"),
			"q":      str("按事实摘要关键词过滤（不区分大小写）；省略 = 不过滤"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // 传回它取下一页(更旧的)
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "按 id 取本任务或直接关联任务的【探索图节点】完整内容。继承节点带 source_task_id/inherited=true 且只读。仅限上下文投影或探索图读取工具返回的探索节点 id；资产请用 list_assets/asset_neighbors。",
		obj(map[string]any{"id": idp("探索图节点 id(非资产 id)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id 必填"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("未找到探索节点 %d。若你想查的是资产，请用 list_assets / asset_neighbors（资产与探索节点是不同的 id 空间，资产 id 不能传给 node_detail）。", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

// intentItem 是 add_intent 批量/单条的一条探索方向。
type intentItem struct {
	Summary            string            `json:"summary"`
	AssetIDs           []json.RawMessage `json:"asset_ids"`
	ParentIDs          []json.RawMessage `json:"parent_ids"`
	Priority           int               `json:"priority"`
	PinnedProfileID    json.RawMessage   `json:"pinned_profile_id"`
	ModelReason        string            `json:"model_reason"`
	BudgetTier         string            `json:"budget_tier"`
	RunSeconds         json.RawMessage   `json:"run_seconds"`
	TargetHost         string            `json:"target_host"`
	ToolBudget         json.RawMessage   `json:"tool_budget"`
	CheckInMinutes     json.RawMessage   `json:"check_in_minutes"`
	IdempotencyKey     string            `json:"idempotency_key"`
	CoverageKey        string            `json:"coverage_key"`
	ExpectedObservable string            `json:"expected_observable"`
	StopCondition      string            `json:"stop_condition"`
	ReopenReason       string            `json:"reopen_reason"`
}

// intentDedupSignature computes a stable deduplication signature for active
// intents so duplicate trigger deliveries or retries do not dispatch duplicate
// work for the same active direction.
func intentDedupSignature(summary string, assetIDs []int64, idempotencyKey string) string {
	if k := strings.ToLower(strings.TrimSpace(idempotencyKey)); k != "" {
		return "key:" + k
	}
	normSum := strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(summary))), " ")
	if normSum == "" {
		return ""
	}
	ids := append([]int64(nil), assetIDs...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var b strings.Builder
	b.WriteString("sum:")
	b.WriteString(normSum)
	if len(ids) > 0 {
		b.WriteString("|assets:")
		for i, id := range ids {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.FormatInt(id, 10))
		}
	}
	return b.String()
}

// checkDuplicateCoverageIntent enforces full-lifecycle coverage deduplication:
//   - Active states (open/running/paused): returns existing intent ID cleanly.
//   - Concluded states (done/blocked) matching the same coverage_key (or
//     idempotency_key): rejects re-dispatch unless the caller provides both a
//     non-empty reopen_reason AND at least one NEW upstream parent_id not
//     already present on the prior intent (returning reopenedFromID).
func (t *ToolSet) checkDuplicateCoverageIntent(summary string, anchors []int64, idempotencyKey, coverageKey, reopenReason string, newParents []int64) (activeDupID int64, reopenedFromID int64, err error) {
	if t.ts == nil {
		return 0, 0, nil
	}
	wantSig := intentDedupSignature(summary, anchors, idempotencyKey)
	wantCov := normalizeCoverageKey(coverageKey)
	wantIdem := strings.ToLower(strings.TrimSpace(idempotencyKey))
	if wantSig == "" && wantCov == "" {
		return 0, 0, nil
	}
	existing, listErr := t.ts.ListByKind(db.KindIntent, 300)
	if listErr != nil {
		return 0, 0, nil
	}
	var finishedMatch *db.Node
	for _, n := range existing {
		if n == nil {
			continue
		}
		var p struct {
			Summary        string            `json:"summary"`
			AssetIDs       []json.RawMessage `json:"asset_ids"`
			IdempotencyKey string            `json:"idempotency_key"`
			CoverageKey    string            `json:"coverage_key"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		pCov := normalizeCoverageKey(p.CoverageKey)
		pIdem := strings.ToLower(strings.TrimSpace(p.IdempotencyKey))
		sameCoverage := (wantCov != "" && pCov != "" && pCov == wantCov) ||
			(wantIdem != "" && pIdem != "" && pIdem == wantIdem)
		sameSig := wantSig != "" && intentDedupSignature(p.Summary, dedupInt64(pidList(p.AssetIDs)), p.IdempotencyKey) == wantSig

		switch n.State {
		case "open", "running", "paused":
			if sameCoverage || sameSig {
				return n.ID, 0, nil
			}
		case "done", "blocked":
			if sameCoverage && finishedMatch == nil {
				finishedMatch = n
			}
		}
	}
	if finishedMatch == nil {
		return 0, 0, nil
	}
	priorParents, _ := t.ts.IntentParentIDs(finishedMatch.ID)
	priorSet := make(map[int64]bool, len(priorParents))
	for _, pidv := range priorParents {
		priorSet[pidv] = true
	}
	hasNewParent := false
	for _, pidv := range newParents {
		if pidv > 0 && !priorSet[pidv] {
			hasNewParent = true
			break
		}
	}
	keyLabel := wantCov
	if keyLabel == "" {
		keyLabel = wantIdem
	}
	if strings.TrimSpace(reopenReason) == "" || !hasNewParent {
		return 0, 0, fmt.Errorf("coverage_key %q 已在意图 #%d (%s) 中完成/覆盖；如需重开同一覆盖面，必须提供 reopen_reason 并引用至少一个新产出的上游 parent_ids（原上游：%v）",
			keyLabel, finishedMatch.ID, finishedMatch.State, priorParents)
	}
	return 0, finishedMatch.ID, nil
}

// addOneIntent 创建一条意图节点并连上游血缘，返回 id。
// 约束：意图只能锚在已确认知识上——每个 parent_id 必须是已存在的 fact/finding
// 节点（不能挂在别的意图/目标/提示上）。顶层全新方向留空 parent_ids，兜底连 origin fact。
// 这样"每个意图都连到 fact 节点、且是发现驱动而非凭空规划"从创建路径上被强制。
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	return t.addOneIntentContext(context.Background(), it)
}

func (t *ToolSet) addOneIntentContext(ctx context.Context, it intentItem) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if taskClockFrom(ctx).Final {
		return 0, fmt.Errorf("终局禁止新增意图")
	}
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary 不能为空")
	}
	pinnedID := pid(it.PinnedProfileID)
	var pinnedModel string
	if pinnedID > 0 && t.validateProfile != nil {
		model, ok := t.validateProfile(pinnedID)
		if !ok {
			return 0, fmt.Errorf("pinned_profile_id #%d 不存在或配置无效（请先看 llm_profiles 或调 list_llm_profiles）", pinnedID)
		}
		pinnedModel = model
	}
	budgetTier, runSeconds, err := NormalizeIntentBudget(it.BudgetTier, int(pid(it.RunSeconds)))
	if err != nil {
		return 0, err
	}
	toolBudget, err := NormalizeToolBudget(int(pid(it.ToolBudget)))
	if err != nil {
		return 0, err
	}
	checkInMin, err := NormalizeCheckInMinutes(int(pid(it.CheckInMinutes)))
	if err != nil {
		return 0, err
	}
	// 先校验锚点（建节点前，避免坏锚点留下孤儿意图）。
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d 不存在于本任务或直接关联任务：parent_ids 必须是已存在的【事实(fact)/发现(finding)】节点 id；顶层全新方向请留空 parent_ids", pidv)
		}
		if n.Kind == db.KindDeadEnd {
			return 0, fmt.Errorf("parent_id %d 是有界死胡同(dead_end)节点，禁止作为新意图的正向锚点；请锚定正向 fact/finding 或留空 parent_ids", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d 是 %q 节点，不能作为意图锚点：意图只能锚在已确认的【事实(fact)/发现(finding)】上，不能挂在意图/目标/提示上；顶层全新方向请留空 parent_ids", pidv, n.Kind)
		}
		if n.Kind == db.KindFact && (n.State == db.StateFactRetracted || n.State == db.StateFactSuperseded) {
			return 0, fmt.Errorf("parent_id %d 是已被%s的事实节点，不能作为新意图的锚点", pidv, n.State)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := pidList(it.AssetIDs)
	seenAnchors := map[int64]bool{}
	uniqueAnchors := anchors[:0]
	for _, id := range anchors {
		if !seenAnchors[id] {
			seenAnchors[id] = true
			uniqueAnchors = append(uniqueAnchors, id)
		}
	}
	anchors = uniqueAnchors
	if t.as != nil && t.taskID > 0 && len(anchors) > 0 {
		visible, err := t.as.GetByIDsInScope(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("资产可见范围校验失败：%w", err)
		}
		if len(visible) != len(anchors) {
			return 0, fmt.Errorf("目标资产不属于本任务或直接关联任务；如需使用全局资产，请由用户开启「共享全局资产」")
		}
	}
	// 资产拦截：意图绑定的资产若命中系统资产拦截规则，则禁止下发该意图。
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("资产拦截校验失败：%w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "意图「%s」绑定的资产未通过测试范围校验，请停止对相关资产进行测试：", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	dupID, reopenedFrom, dupErr := t.checkDuplicateCoverageIntent(it.Summary, anchors, it.IdempotencyKey, it.CoverageKey, it.ReopenReason, parents)
	if dupErr != nil {
		return 0, dupErr
	}
	if dupID > 0 {
		return dupID, nil
	}
	payload := map[string]any{"summary": it.Summary}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if ik := strings.TrimSpace(it.IdempotencyKey); ik != "" {
		payload["idempotency_key"] = ik
	}
	if ck := normalizeCoverageKey(it.CoverageKey); ck != "" {
		payload["coverage_key"] = ck
	}
	if eo := strings.TrimSpace(it.ExpectedObservable); eo != "" {
		payload["expected_observable"] = eo
	}
	if sc := strings.TrimSpace(it.StopCondition); sc != "" {
		payload["stop_condition"] = sc
	}
	if rr := strings.TrimSpace(it.ReopenReason); rr != "" {
		payload["reopen_reason"] = rr
	}
	if reopenedFrom > 0 {
		payload["reopened_from"] = reopenedFrom
	}
	if pinnedID > 0 {
		payload["pinned_profile_id"] = pinnedID
		if pinnedModel != "" {
			payload["pinned_model"] = pinnedModel
		}
		if mr := strings.TrimSpace(it.ModelReason); mr != "" {
			payload["model_reason"] = mr
		}
	}
	if budgetTier != "" {
		payload["budget_tier"] = budgetTier
	}
	if toolBudget > 0 {
		payload["tool_budget"] = toolBudget
	}
	if runSeconds > 0 {
		payload["run_seconds"] = runSeconds
	}
	if h := strings.TrimSpace(it.TargetHost); h != "" {
		payload["target_host"] = h
	}
	if checkInMin > 0 {
		payload["check_in_minutes"] = checkInMin
	}
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			parents = []int64{origin}
		}
	}
	origin := "planner"
	if t.worker == "challenger" {
		origin = "challenger"
	}
	return t.ts.AddIntentWithParentsContext(ctx, payload, priority, anchors, parents, origin)
}

// buildSurfaceLedger deterministically summarizes per-asset exploration progress
// (intents done/running, facts, dead_ends, findings, compact status) directly
// inside graph_overview so Planner never has to repeatedly call list_facts on
// already-closed hosts across wakeup rounds.
func buildSurfaceLedger(
	intents, facts, findings, deadEnds []*db.Node,
	factFrom map[int64]int64,
	nodeAnchors map[int64][]int64,
	assetMeta map[int64]chainAssetMeta,
	limit int,
) []map[string]any {
	type acc struct {
		assetID        int64
		label          string
		intentsDone    int
		intentsRunning int
		facts          int
		deadEnds       int
		findings       int
		lastNodeID     int64
	}
	byAsset := map[int64]*acc{}
	get := func(aid int64) *acc {
		if aid <= 0 {
			return nil
		}
		a := byAsset[aid]
		if a == nil {
			lbl := fmt.Sprintf("asset#%d", aid)
			if m, ok := assetMeta[aid]; ok && strings.TrimSpace(m.Label) != "" {
				lbl = m.Label
			}
			a = &acc{assetID: aid, label: truncateRunes(lbl, 80)}
			byAsset[aid] = a
		}
		return a
	}
	intentPrimaryAsset := map[int64]int64{}
	for _, n := range intents {
		if n == nil {
			continue
		}
		aid := primaryAssetForNode(n.ID, n.Payload, nodeAnchors)
		if aid <= 0 {
			continue
		}
		intentPrimaryAsset[n.ID] = aid
		a := get(aid)
		if n.ID > a.lastNodeID {
			a.lastNodeID = n.ID
		}
		switch n.State {
		case "running":
			a.intentsRunning++
		case "done", "exhausted", "stopped", "blocked":
			a.intentsDone++
		}
	}
	resolveAsset := func(n *db.Node) int64 {
		if n == nil {
			return 0
		}
		if aid := primaryAssetForNode(n.ID, n.Payload, nodeAnchors); aid > 0 {
			return aid
		}
		if from := factFrom[n.ID]; from > 0 {
			return intentPrimaryAsset[from]
		}
		return 0
	}
	for _, n := range facts {
		if n == nil || n.State == db.StateFactRetracted || n.State == db.StateFactSuperseded || isAssetTriagePayload(n.Payload) {
			continue
		}
		if a := get(resolveAsset(n)); a != nil {
			a.facts++
			if n.ID > a.lastNodeID {
				a.lastNodeID = n.ID
			}
		}
	}
	for _, n := range findings {
		if n == nil || n.State == "dismissed" {
			continue
		}
		if a := get(resolveAsset(n)); a != nil {
			a.findings++
			if n.ID > a.lastNodeID {
				a.lastNodeID = n.ID
			}
		}
	}
	for _, n := range deadEnds {
		if n == nil || n.State != db.StateDeadEndActive {
			continue
		}
		if a := get(resolveAsset(n)); a != nil {
			a.deadEnds++
			if n.ID > a.lastNodeID {
				a.lastNodeID = n.ID
			}
		}
	}
	if len(byAsset) == 0 {
		return nil
	}
	rows := make([]*acc, 0, len(byAsset))
	for _, a := range byAsset {
		rows = append(rows, a)
	}
	sort.Slice(rows, func(i, j int) bool {
		// Prioritize actively running, then closed/high-activity surfaces, then recent.
		ai, aj := rows[i], rows[j]
		if (ai.intentsRunning > 0) != (aj.intentsRunning > 0) {
			return ai.intentsRunning > 0
		}
		ti := ai.intentsDone + ai.deadEnds + ai.findings*2
		tj := aj.intentsDone + aj.deadEnds + aj.findings*2
		if ti != tj {
			return ti > tj
		}
		return ai.lastNodeID > aj.lastNodeID
	})
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	out := make([]map[string]any, 0, len(rows))
	for _, a := range rows {
		status := "probed"
		switch {
		case a.intentsRunning > 0:
			status = "active"
		case a.findings > 0:
			status = "finding_hit"
		case a.intentsDone >= 2 && a.deadEnds >= 1 && a.findings == 0:
			status = "closed_negative"
		}
		entry := map[string]any{
			"asset_id": a.assetID,
			"label":    a.label,
			"done":     a.intentsDone,
			"facts":    a.facts,
			"deads":    a.deadEnds,
			"findings": a.findings,
			"status":   status,
		}
		if a.intentsRunning > 0 {
			entry["running"] = a.intentsRunning
		}
		out = append(out, entry)
	}
	return out
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent",
		"派发探索意图写入 frontier。优先用 intents 数组批量提交（单条用顶层 summary）。常规留空 pinned_profile_id 走快模型，复杂攻坚再升档。默认按 budget_tier 分配墙钟与步数（quick=10m/80步仅用于纯探活或单点复核；常规探索与利用默认 standard=20m/180步或省略；复杂深挖用 deep=40m/300步；终局用 endgame=60m/400步），仅确需覆盖档位时再显式指定 tool_budget（30~600次）。",
		obj(map[string]any{
			"intents":             map[string]any{"type": "array", "description": "批量派单数组，字段同顶层", "items": map[string]any{"type": "object"}},
			"summary":             str("[单条] 一句话目标：做什么+为什么"),
			"asset_ids":           map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "目标资产 id 列表"},
			"parent_ids":          map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "上游活跃正向 fact/finding id（禁止填 dead_end / intent id，全新方向请留空）"},
			"priority":            intp("优先级 0-10，默认 5"),
			"pinned_profile_id":   idp("可选：升档模型 profile id"),
			"model_reason":        str("可选：换模型理由"),
			"tool_budget":         intp("可选覆盖：显式工具调用预算(30~600，通常省略改用 budget_tier)"),
			"budget_tier":         map[string]any{"type": "string", "enum": []string{BudgetTierQuick, BudgetTierStandard, BudgetTierDeep, BudgetTierEndgame}, "description": "预算档位（quick 仅探活/复核=10m/80步；常规用 standard=20m/180步或省略；深挖用 deep=40m/300步；终局用 endgame=60m/400步）"},
			"run_seconds":         intp("墙钟秒数上限(180~3600，超界自动夹紧)"),
			"target_host":         str("主目标主机/域名"),
			"check_in_minutes":    intp("复查间隔(5~60m，超界自动夹紧)"),
			"idempotency_key":     str("幂等键"),
			"coverage_key":        str("全生命周期去重键 <host>::<surface>::<hyp>"),
			"expected_observable": str("预期有效观测指标"),
			"stop_condition":      str("有界停止条件"),
			"reopen_reason":       str("重开同 coverage_key 理由(需配新 parent_ids)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if taskClockFrom(ctx).Final {
				return actool.Errorf("终局禁止新增意图"), nil
			}
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // 单条模式：顶层 summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			if a.Intents != nil && len(a.Intents) == 0 && strings.TrimSpace(a.Summary) == "" {
				return actool.Errorf("intents 不能为空数组：若无需新增意图请直接调用 planner_decision 或结束本轮；若需派单请提供至少 1 条带 summary 的意图"), nil
			}
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdAny := false
			for i, it := range items {
				id, err := t.addOneIntentContext(ctx, it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				createdAny = true
			}

			// 人经主 agent 直投意图 → 若任务已 done（无 open 目标的 goalless 分支），把它
			// 拉回 running，worker 才能领这条意图执行。resumeTask 仅由主 agent 的 Chat 接入
			// (SetResumeTask)；planner 的 ToolSet 为 nil，故 planner 自己调 add_intent 时此段
			// no-op，不影响其正常产意图。意图节点已在上面建好(open)，复活时不会被误判抽干。
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "列出本任务的目标节点及其状态（open/met），用于判断是否达成。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "用本任务已确认的事实或发现证明目标（注意：全部目标 met 将立即中止全部在跑 Worker 并结束任务）。关联任务证据、共享备注、未确认节点及不满足目标危级/数量硬指标的证据一律拒收。",
		obj(map[string]any{
			"goal_id":     idp("目标节点 id"),
			"evidence_id": idp("证明它的发现/事实节点 id"),
			"reason":      str("为什么这个证据满足该目标"),
		}, "goal_id", "evidence_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id 和 evidence_id 必填"), nil
			}
			t.goalMu.Lock()
			defer t.goalMu.Unlock()
			if err := validateGoalProofRequirement(ctx, t.ts, goal, ev); err != nil {
				return actool.Errorf("prove_goal: " + err.Error()), nil
			}
			all, err := t.ts.ProveGoal(ctx, goal, ev)
			if err != nil {
				return actool.Errorf("prove_goal: " + err.Error()), nil
			}
			t.GoalProven = true
			t.GoalMet, t.Reason = all, ""
			if all {
				t.Reason = fmt.Sprintf("所有目标均有已确认的本任务证据（最后核验 goal %d）", goal)
				return actool.Text(t.Reason), nil
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return t.writeExpTool("goal_met", "复核本任务所有目标的有效证明。无目标或缺少有效证明时拒绝完成。",
		obj(map[string]any{"reason": str("达成理由")}, "reason"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			t.goalMu.Lock()
			defer t.goalMu.Unlock()
			ok, err := t.ts.AllGoalsProven(ctx)
			if err != nil {
				return actool.Errorf("goal_met: " + err.Error()), nil
			}
			if !ok {
				t.GoalMet, t.Reason = false, ""
				return actool.Errorf(db.ErrUnprovenGoals.Error()), nil
			}
			t.GoalMet = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met"), nil
		})
}

// --- worker write tools ---

// VerifyPoCToolName is the pure-Go deterministic Proof-Carrying verification
// tool bound to downstream Finding agents (reporter / retester), NOT workers,
// so workers stay focused on exploitation while downstream agents handle
// traffic binding, verification, and reporting.
const VerifyPoCToolName = "verify_poc"

func verifySpecSchema() map[string]any {
	reqSchema := obj(map[string]any{
		"method":           str("HTTP 方法，默认 GET"),
		"url":              str("完整目标 URL"),
		"headers":          map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "可选请求头"},
		"body":             str("可选请求体"),
		"follow_redirects": map[string]any{"type": "boolean", "description": "是否跟随 3xx 跳转（默认 false）"},
		"timeout_seconds":  intp("单次超时秒数（默认 15，最大 45）"),
	}, "url")
	return obj(map[string]any{
		"mode":                map[string]any{"type": "string", "enum": []string{evidence.VerifyModeIDORTriplet, evidence.VerifyModeCORS, evidence.VerifyModeOpenRedirect, evidence.VerifyModeSecretLeak, evidence.VerifyModeHTTPReplay, evidence.VerifyModeBooleanBlind, evidence.VerifyModeTimeBlind}, "description": "纯代码核验模式：idor_triplet / cors / open_redirect / secret_leak / http_replay / boolean_blind / time_blind"},
		"baseline_id":         str("idor_triplet：账号 A 基准流量 ID"),
		"attack_id":           str("idor_triplet / cors / open_redirect / secret_leak：攻击/证明流量 ID"),
		"neg_ctrl_id":         str("idor_triplet：不存在资源 ID 的负对照流量 ID"),
		"expected_origin":     str("cors：期望被反射的非信任 Origin"),
		"expected_host":       str("open_redirect：期望跳转到的外部域名"),
		"expected_pattern":    str("可选：期望在正向响应出现（且负对照不出现）的字面量或正则"),
		"expected_status":     intp("http_replay：可选期望状态码"),
		"canary":              str("http_replay：动态 Canary 标记（正向命中、负对照未命中）"),
		"positive_req":        reqSchema,
		"negative_req":        reqSchema,
		"boolean_rounds":      intp("boolean_blind：交错正反轮数（默认 3，最多 6）"),
		"timing_rounds":       intp("time_blind：交错计时轮数（默认 5，最多 9）"),
		"timing_min_delta_ms": intp("time_blind：中位数最小延迟差毫秒（默认 1500）"),
	}, "mode")
}

// NewVerifyPoCTool constructs a standalone pure-Go Proof-Carrying verify_poc tool
// for downstream finding verification (e.g. Finding Verifier / Reporter / Retester).
func NewVerifyPoCTool(v *evidence.Verifier) actool.CoreTool {
	ts := &ToolSet{verifier: v}
	return ts.verifyPoCTool()
}

func (t *ToolSet) verifyPoCTool() actool.CoreTool {
	return readTool(VerifyPoCToolName,
		"纯 Go Proof-Carrying 确定性验真器（0 LLM，供下游报告/复测 Agent 使用）：对已录制流量（idor_triplet/cors/open_redirect/secret_leak）或独立 HTTP 重放+负对照（http_replay/boolean_blind/time_blind）跑确定性断言，自动排除 SPA 200 壳、占位符密钥、LB 轮询漂移和网络抖动假阳性。",
		verifySpecSchema(),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.verifier == nil {
				return actool.Errorf("verify_poc 当前不可用：未装配确定性验真器"), nil
			}
			var spec evidence.VerifySpec
			if err := json.Unmarshal(in, &spec); err != nil {
				return actool.Errorf("verify_spec 解析失败: " + err.Error()), nil
			}
			verdict := t.verifier.Verify(ctx, spec)
			return jsonResult(verdict)
		})
}

func (t *ToolSet) SetArtifactRegistry(r *ArtifactRegistry) { t.artifactReg = r }
func (t *ToolSet) ArtifactRegistry() *ArtifactRegistry     { return t.artifactReg }

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeTool("report_finding", "登记已实锤漏洞并优先入库（下游 Agent 接手流量补绑与成文）。任务内传 intent_id；须带本轮工具输出的 artifact_ids 或 traffic_refs（宿主机强校验防编造）；多子域/别名指向同一源站 IP 或共享后端的同根因漏洞应合并为 1 条并列出受影响主机。返回 finding_id 与 finding_node_id。", obj(map[string]any{
		"vulnclass": str("漏洞类别"), "name": str("漏洞名称"), "severity": str("critical|high|medium|low"), "summary": str("发现摘要"),
		"intent_id": idp("当前意图 id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "受影响资产 id"},
		"evidence":         str("可复现证据/PoC"),
		"artifact_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "本轮工具artifact_id"},
		"evidence_hint_id": idp("可选：关联提示节点id"),
		"traffic_refs": map[string]any{"type": "array", "description": "可选：流量引用",
			"items": obj(map[string]any{"traffic_id": str("流量ID"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("说明")}, "traffic_id")},
	}, "vulnclass", "severity", "summary"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence string
			IntentID                                     json.RawMessage   `json:"intent_id"`
			AssetIDs                                     []json.RawMessage `json:"asset_ids"`
			ArtifactIDs                                  []string          `json:"artifact_ids"`
			TrafficRefs                                  []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                               json.RawMessage   `json:"evidence_hint_id"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.ts == nil {
			return actool.Errorf("report_finding 需要任务上下文；平台对话请通过 add_task_hint 向对应任务交接漏洞，并在提示中携带已有的 traffic_refs，由任务 Agent 登记。已登记漏洞可用 bind_finding_traffic 补绑。"), nil
		}
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
			return actool.Errorf("evidence_hint_id 必须为有效的提示节点 ID；无交接提示时省略"), nil
		}
		refs, err := t.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var verifiedArtifacts []ArtifactRecord
		if len(a.ArtifactIDs) > 0 {
			verifiedArtifacts, err = t.artifactReg.VerifyIDs(a.ArtifactIDs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
		} else if len(refs) == 0 && t.artifactReg != nil && t.artifactReg.HasSuccessful() {
			if findingTrafficBindingEnabled() {
				return actool.Errorf(fmt.Sprintf("report_finding 必须引用至少一条本轮宿主机真实落盘的 artifact_ids 或 traffic_refs（防编造证据）。本轮最近可用 artifact_ids：[%s]；请核对后带 artifact_ids 或 traffic_refs 重新提交。", t.artifactReg.RecentSummary(5))), nil
			}
			return actool.Errorf(fmt.Sprintf("report_finding 必须引用至少一条本轮宿主机真实落盘的 artifact_ids（防编造证据）。本轮最近可用 artifact_ids：[%s]；请核对后带 artifact_ids 重新提交。", t.artifactReg.RecentSummary(5))), nil
		}
		evidenceText := a.Evidence
		if note := formatVerifiedArtifactsNote(verifiedArtifacts); note != "" {
			if strings.TrimSpace(evidenceText) != "" {
				evidenceText = strings.TrimRight(evidenceText, "\n") + "\n" + note
			} else {
				evidenceText = note
			}
		}
		// Priority: persist finding immediately so Worker never loses valid discoveries.
		// Downstream reporter/retester agents handle traffic binding, verification, and reporting.
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID), VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: evidenceText, Worker: t.worker, AssetIDs: pidList(a.AssetIDs)}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("流量证据存储不可用；未登记漏洞"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		} else if t.notify != nil {
			t.notify()
		}
		t.writes.Findings++
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		sameOriginHint := t.detectSameOriginFindingHint(recorded.NodeID, a.VulnClass, a.Summary, evidenceText)
		resolvedIntentID := input.IntentID
		if resolvedIntentID <= 0 {
			resolvedIntentID = t.ownerNode
		}
		intentRunDir := ""
		if strings.TrimSpace(t.taskDir) != "" && resolvedIntentID > 0 {
			intentRunDir = filepath.Join(t.taskDir, fmt.Sprintf("i%d", resolvedIntentID))
		}
		result := struct {
			*db.RecordedFinding
			IntentID               int64            `json:"intent_id,omitempty"`
			RunDir                 string           `json:"run_dir,omitempty"`
			EvidenceStatus         string           `json:"evidence_status"`
			EvidenceNote           string           `json:"evidence_note,omitempty"`
			VerifiedArtifacts      []ArtifactRecord `json:"verified_artifacts,omitempty"`
			PossibleSameOriginHint string           `json:"possible_same_origin_hint,omitempty"`
		}{
			RecordedFinding:        recorded,
			IntentID:               resolvedIntentID,
			RunDir:                 intentRunDir,
			EvidenceStatus:         "bound",
			VerifiedArtifacts:      verifiedArtifacts,
			PossibleSameOriginHint: sameOriginHint,
		}
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "漏洞已保存，未绑定流量。TCP/无包情形可正常继续；若已有核实的 HTTP 流量，请用可用的 bind_finding_traffic 或漏洞页面补绑，再完成证据交接。不要重复创建漏洞。"
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "漏洞已保存。Agent 自动绑定流量已关闭，可在页面人工关联流量。"
			}
		}
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem 是 record_fact 批量/单条的一条事实。
type factItem struct {
	Intelligence       []db.IntelligenceInput `json:"intelligence"`
	Summary            string                 `json:"summary"`
	Detail             string                 `json:"detail"`
	Evidence           string                 `json:"evidence"`             // 一行关键证据（命令+关键输出行），支撑结论、便于事后核对
	EvidenceActivityID json.RawMessage        `json:"evidence_activity_id"` // 可选：关联本任务的真实执行记录 ID，供 Supervisor/Planner 下钻原文
	ArtifactIDs        []string               `json:"artifact_ids"`         // 可选：本轮工具输出宿主机签发的不可伪造 artifact_id（强校验）
	TrafficIDs         []string               `json:"traffic_ids"`          // 可选：宿主机抓包库真实 traffic_id（强校验）
	Confidence         string                 `json:"confidence"`          // observed（直接看到）| inferred（据现象推断）
	AssetNote          bool                   `json:"asset_note"`          // 可选：标记为同资产实时共享的特征/踩坑备注，自动推送给后续同资产 Worker
	SupersedesFactIDs  []json.RawMessage      `json:"supersedes_fact_ids"` // 可选：用本条带实证的新事实原子替换旧错误/过时 fact（建立 supersedes 边）
	SupersedeReason    string                 `json:"supersede_reason"`    // 可选：替换旧事实的依据说明
	IntentID           json.RawMessage        `json:"intent_id"`
	AssetIDs           []json.RawMessage      `json:"asset_ids"`
}

// isHighImpactFactClaim detects assertions whose false positives most heavily
// pollute downstream planning (e.g. claimed auth bypass, privilege access,
// confirmed vulnerability or valid credential).
func isHighImpactFactClaim(summary, detail string) bool {
	text := strings.ToLower(strings.TrimSpace(summary + " " + detail))
	if text == "" {
		return false
	}
	markers := []string{
		"绕过", "越权", "未授权", "接管", "提权", "拿到了", "获取凭据", "已登录", "验证成功", "可利用", "存在漏洞",
		"bypass", "idor", "unauth", "unauthorized access", "privilege", "admin access", "confirmed vuln", "valid credential",
	}
	for _, m := range markers {
		if strings.Contains(text, m) {
			return true
		}
	}
	return false
}

// classifyFactInitialState applies the deterministic write-time anti-hallucination
// gate: observed or high-impact claims without concrete evidence or a verified
// non-error activity record are persisted as StateFactUnverified instead of
// StateFactConfirmed so downstream planners/supervisors treat them cautiously.
func classifyFactInitialState(it factItem, verifiedAct *db.Activity) (state, downgradeReason string) {
	hasEvidenceText := strings.TrimSpace(it.Evidence) != ""
	hasVerifiedSuccessAct := verifiedAct != nil && !verifiedAct.IsError
	if hasEvidenceText || hasVerifiedSuccessAct {
		return db.StateFactConfirmed, ""
	}
	conf := strings.ToLower(strings.TrimSpace(it.Confidence))
	if conf == "observed" {
		return db.StateFactUnverified, "claimed observed without evidence or verified non-error activity"
	}
	if isHighImpactFactClaim(it.Summary, it.Detail) {
		return db.StateFactUnverified, "high-impact claim missing verifiable evidence"
	}
	return db.StateFactConfirmed, ""
}

// recordOneFact 写一条 fact 节点并连到意图（intent→yields→fact）。defaultIntent 为
// 批量时的默认意图（本条未给 intent_id 时用）。
func (t *ToolSet) recordOneFact(ctx context.Context, it factItem, defaultIntent int64) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary 不能为空")
	}
	payload := map[string]any{"summary": it.Summary}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if c := strings.TrimSpace(it.Confidence); c != "" {
		payload["confidence"] = c
	}
	if it.AssetNote {
		payload["asset_note"] = true
	}
	var verifiedAct *db.Activity
	if actID := pid(it.EvidenceActivityID); actID > 0 {
		act, err := t.ts.VerifyActivityBelongsToExploration(actID)
		if err != nil {
			return 0, fmt.Errorf("校验 evidence_activity_id 失败: %w", err)
		}
		if act == nil {
			return 0, fmt.Errorf("evidence_activity_id %d 不存在于本任务执行记录", actID)
		}
		verifiedAct = act
		payload["evidence_activity_id"] = actID
	}
	var hasVerifiedArtifact bool
	if len(it.ArtifactIDs) > 0 {
		recs, err := t.artifactReg.VerifyIDs(it.ArtifactIDs)
		if err != nil {
			return 0, err
		}
		if len(recs) > 0 {
			payload["verified_artifacts"] = recs
			for _, rec := range recs {
				if !rec.IsError {
					hasVerifiedArtifact = true
					break
				}
			}
		}
	}
	var hasVerifiedTraffic bool
	if cleanedTraffic := normalizeArtifactIDs(it.TrafficIDs); len(cleanedTraffic) > 0 {
		tv, ok := t.findingRecorder.(TrafficIDVerifier)
		if !ok || tv == nil {
			return 0, fmt.Errorf("流量证据存储不可用，无法校验 traffic_ids")
		}
		if err := tv.VerifyTrafficIDs(ctx, cleanedTraffic); err != nil {
			return 0, fmt.Errorf("校验 traffic_ids 失败: %w", err)
		}
		payload["verified_traffic_ids"] = cleanedTraffic
		hasVerifiedTraffic = true
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, fmt.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）")
		}
	}
	state, downgradeReason := classifyFactInitialState(it, verifiedAct)
	if state == db.StateFactUnverified && (hasVerifiedArtifact || hasVerifiedTraffic) {
		state = db.StateFactConfirmed
		downgradeReason = ""
	}
	switch {
	case hasVerifiedArtifact:
		payload["evidence_provenance"] = "artifact_verified"
	case hasVerifiedTraffic:
		payload["evidence_provenance"] = "traffic_verified"
	case verifiedAct != nil && !verifiedAct.IsError:
		payload["evidence_provenance"] = "activity_verified"
	case strings.TrimSpace(it.Evidence) != "":
		payload["evidence_provenance"] = "text_only"
	}
	if downgradeReason != "" {
		payload["downgrade_reason"] = downgradeReason
	}
	supersedeIDs := dedupInt64(pidList(it.SupersedesFactIDs))
	if len(supersedeIDs) > 0 {
		if !hasVerifiedArtifact && !hasVerifiedTraffic && (verifiedAct == nil || verifiedAct.IsError) {
			return 0, fmt.Errorf("使用 supersedes_fact_ids 替换旧事实时必须附带真实 artifact_ids、traffic_ids 或非报错的 evidence_activity_id 证据")
		}
		payload["supersedes_fact_ids"] = supersedeIDs
		if sr := strings.TrimSpace(it.SupersedeReason); sr != "" {
			payload["supersede_reason"] = sr
		}
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	id, err := t.ts.AddNode(db.KindFact, payload, 5, state, t.worker, pidList(it.AssetIDs))
	if err != nil {
		return 0, err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	if len(supersedeIDs) > 0 {
		reason := strings.TrimSpace(it.SupersedeReason)
		if reason == "" {
			reason = fmt.Sprintf("被新实证事实 #%d 推翻替换：%s", id, truncateRunes(it.Summary, 100))
		}
		if _, serr := t.ts.SupersedeFacts(id, supersedeIDs, reason, t.worker); serr != nil {
			return 0, fmt.Errorf("事实 #%d 已保存，但替换旧事实失败: %w", id, serr)
		}
	}
	t.writes.Facts++
	return id, nil
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpTool("record_fact", "将探索事实/结论写入探索图并关联 intent_id（正向观察或客观失败边界）。\n"+
		"规则：同一轮多个观察合并为一条事实（summary 一句概括 + detail 放细节，仅彼此独立结论用 facts 数组）；附一行简洁 evidence（可带本轮工具输出的 artifact_ids 或 traffic_ids 强校验引用，observed 缺少 evidence 会自动降级为 unverified）与 confidence（observed|inferred）；未命中/失败只写窄范围失败边界，禁写绝对否定；可复用资产特征/WAF 踩坑设 asset_note=true 并传 asset_ids。",
		obj(map[string]any{
			"facts":                map[string]any{"type": "array", "description": "【有多条不同结论时用】事实数组，元素字段同下方顶层字段（summary/detail/evidence/artifact_ids/traffic_ids/evidence_activity_id/confidence/asset_note/intent_id/asset_ids）；省略 intent_id 则用顶层 intent_id。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"summary":              str("对本次探索结论的【总结性一句话】（是对 detail 的概括）"),
			"intent_id":            idp("产生本事实的意图 id（你领到的意图；批量时作为各条默认）"),
			"detail":               str("本事实的相关细节：把这次探索的多个观察事实都写进这里"),
			"evidence":             str("【一行】关键证据：命令 + 最能证明结论的那一两行输出。务必简洁，不要粘大段输出（细节放 detail）。"),
			"artifact_ids":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：本轮工具输出宿主机签发的 artifact_id（强校验，严禁编造）"},
			"traffic_ids":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：宿主机抓包库真实 traffic_id（强校验，严禁编造）"},
			"evidence_activity_id": idp("可选：支撑本事实的本任务真实执行记录 id，便于 Supervisor/Planner 一键下钻原始输出"),
			"confidence":           str("observed（输出里直接看到）| inferred（据现象推断）。否定结论务必如实标注。"),
			"asset_note":           map[string]any{"type": "boolean", "description": "可选：若本条为同资产可复用的特征/踩坑（如 WAF、软 200 鉴权失败、特殊入口规范），设为 true 并传 asset_ids，后续同资产 Worker 将自动注入。"},
			"supersedes_fact_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：若本条实测新事实推翻或修正了前序错误/过时 fact（或 dead_end），传入其节点 id；必须附带真实 artifact_ids / traffic_ids / evidence_activity_id，写入时原子将其置为 superseded 并建立 supersedes 因果边。"},
			"supersede_reason":     str("可选：替换旧事实的依据说明"),
			"asset_ids":            map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "相关资产 id（可选，0/1/多个）：该事实涉及哪些资产"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // 单条模式 + 批量默认 intent_id
			}
			_ = json.Unmarshal(in, &a)
			if a.Facts != nil && len(a.Facts) == 0 && strings.TrimSpace(a.Summary) == "" {
				return actool.Errorf("facts 不能为空数组：请提供至少 1 条带 summary 的事实，或使用顶层 summary 单条写入"), nil
			}
			batch := len(a.Facts) > 0
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // 顶层 intent_id = 批量默认

			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.recordOneFact(ctx, it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				if intelligenceEnabled() {
					if len(it.Intelligence) > 20 {
						errs[strconv.Itoa(i)] = "事实已保存，情报每次最多 20 条"
						continue
					}
					for _, intel := range it.Intelligence {
						if len(intel.AssetIDs) == 0 {
							intel.AssetIDs = pidList(it.AssetIDs)
						}
						if _, err := t.saveIntelligence(ctx, id, intel); err != nil {
							errs[strconv.Itoa(i)] = fmt.Sprintf("事实 #%d 已保存，情报未保存：%s", id, err)
							break
						}
					}
				}
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("fact recorded: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint 挂一条 hint 节点(active/human)到探索图,可锚定资产,返回 id。
func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("Agent 自动绑定流量已关闭，未保存携带 traffic_refs 的提示；可在系统设置开启，或仅交接文字")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// 唤醒 planner 不在此处逐条做——由 addHint 在整批写完后统一触发一次（带上提示文本），
	// 避免一次 add_hint 多条提示逐条刷屏 planner 的触发行。
	return t.ts.AddNode(db.KindHint, payload, 0, "active", "human", anchors)
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
}

// addOneGoal 挂一条 goal 节点(open)到探索图:连到任务根(origin fact,rel spawns)。
// origin 取 t.worker(缺省 system):goals 拆解器写入的记 "goals"、主 agent 运行时记
// "human"。唤醒 planner 由 setGoals 在整批写完后统一做(见下),这里只负责落库。
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals 给【本任务】新增探索目标(goal 节点)。既是目标拆解器的提交工具,也是主
// agent 运行时补目标的工具——同一个受管工具,可在 web 端改描述/schema、按 agent 绑定。
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"给【本任务】新增探索目标(goal)。目标=最终可交付/可核验的结果,不是攻击步骤或侦察动作。\n"+
			"★优先批量:多个目标放进 goals 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 goals 直接给顶层 text。\n"+
			"vulnclass 可选:对应漏洞类(如 SQLi/IDOR),业务逻辑类目标留空。目标是否达成由系统判定标记 met,本工具只负责新增。",
		obj(map[string]any{
			"goals":             map[string]any{"type": "array", "description": "【优先用这个】要新增的目标数组,按顺序处理。每个元素:text(必填,一个独立可验证的最终目标)+ vulnclass(可选)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":              str("[单条] 一个独立可验证的最终目标"),
			"vulnclass":         str("[单条] 对应漏洞类(若明确),如 SQLi/IDOR;业务逻辑目标可留空"),
			"start_mode":        str("可选（仅目标拆解阶段使用）：worker_first=单目标单资产先派 1 个受限开路 Worker 抢跑一轮再交 Planner；planner_first=多资产/附件清单/网段/企业资产/多独立目标时跳过单 Worker 抢跑，直接由 Planner 首轮并行拆单"),
			"start_mode_reason": str("可选：选择 worker_first 或 planner_first 的简短理由"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Goals           []goalItem `json:"goals"`
				StartMode       string     `json:"start_mode"`
				StartModeReason string     `json:"start_mode_reason"`
				goalItem                   // 单条模式:顶层 text/vulnclass
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if mode := normalizeGoalStartMode(a.StartMode); mode != "" {
				t.goalMu.Lock()
				t.goalStartMode = mode
				t.goalStartModeReason = strings.TrimSpace(a.StartModeReason)
				t.goalMu.Unlock()
			}
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner(整批一次)。优先 notifyGoal:一次 set_goals 记一条「人新增了
				// N 个目标:…」触发,不逐条刷屏;拆解器/worker 无此回调 → 退回纯 notify(拆解器
				// round-0 连 notify 也没接,即无操作,因为此时 planner 尚未启动)。
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// 主 agent 运行时新增目标 → 把已完成/暂停的任务拉回 running 继续跑(终态门会
				// 吞掉普通 notify,必须显式复活)。仅 mainagent 接了此回调;拆解器/worker 为 nil。
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if !batch { // 单条:保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint 落一条操作约束到 task_constraints。origin 取 t.worker(缺省 system):
// 拆解器写 "goals"、主 agent 写 "human"。
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // 默认按禁止处理:未标注类型时更保守
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type 必须是 allow 或 deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints 给【本任务】新增操作约束(allow=允许做什么 / deny=禁止做什么)。既是目标
// 拆解器 round-0 抽约束的提交工具,也是主 agent 运行时补约束的工具——同一受管工具,可在 web
// 端改描述/schema、按 agent 绑定。约束会被注入 planner/worker 的系统提示以约束探索边界。
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"给【本任务】新增操作约束,用来框定探索边界:type=allow(允许做的操作)或 deny(禁止做的操作)。\n"+
			"约束=对『可以/不可以做哪些操作』的规定(如『仅测当前端口,不扫其他端口』『禁止对生产库做写操作』『只允许被动侦察』),不是目标、也不是攻击步骤。\n"+
			"★优先批量:多条放进 constraints 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 constraints 直接给顶层 text/type。\n"+
			"只登记任务目标/描述里【明确写出】的约束,不要臆造;拿不准类型时用 deny(更保守)。",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "【优先用这个】要新增的约束数组,按顺序处理。每个元素:text(必填,一条约束)+ type(allow|deny)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":        str("[单条] 一条操作约束的内容"),
			"type":        str("[单条] allow(允许)或 deny(禁止);缺省按 deny 处理"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // 单条模式:顶层 text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // 单条:保持简单返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "把人类/主 agent 的战略提示挂到探索图，规划者下次生成意图时会读到它。\n"+
		"★优先批量：多条提示放进 hints 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 hints 等长同序（失败项 id=0，详情见 errors）。单条则省略 hints 直接给顶层 text。",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "【优先用这个】要新增的提示数组，按顺序处理。每个元素字段同下方顶层字段（text/asset_ids/traffic_refs）。返回 ids 与本数组等长、同序。", "items": obj(map[string]any{"text": str("提示内容"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[单条] 提示内容，如'重点挖认证后接口'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "锚定的资产 id（可选，0/1/多个）"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // 单条模式：顶层 text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner（整批一次）。优先 notifyHint：一次 add_hint 记一条「人新增了
				// N 条战略提示：…」触发，让 planner 明确"本轮由新增 hint 触发"并看到提示内容；
				// 未接该回调时退回纯 notify（bare wake，hint 仍折在图里供其自行读取）。
				switch {
				case t.notifyHint != nil:
					t.notifyHint(addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a running (or queued/paused) intent
// and record a concise stop_reason tombstone so future rounds don't re-dispatch it.
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "终止一条正在运行（或尚未执行）的意图(work)。用于叫停空转、连错、重复循环或无意义的探索；被终止的意图标记为 stopped 并保留 stop_reason 墓碑，不再自动重领。先看 running_intents.recent_steps / last_progress_note，必要时再用 get_worker_trace 核实再决定。",
		obj(map[string]any{
			"intent_id": idp("要终止的意图 id（= work 句柄）"),
			"reason":    str("可选但强烈建议：一句话止损原因（写入墓碑，防止后续轮次重复派发同一方向）"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Reason   string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			switch node.State {
			case "open", "paused":
				if ok, err := t.ts.CompareAndSetIntentState(id, node.State, "stopped"); err != nil {
					return actool.Errorf(err.Error()), nil
				} else if !ok {
					return actool.Errorf("意图状态已变更，请刷新后重试"), nil
				}
			default:
				if err := t.killWork(id); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if reason := strings.TrimSpace(a.Reason); reason != "" {
				_ = t.ts.SetIntentStopReason(id, reason)
			}
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 发送终止信号", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction or live intel
// into a running work WITHOUT killing it, optionally persisting it as an asset note.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "【罕见动作，仅在告警/偏离/同步客观新事实时使用】给一条正在运行的意图(work)实时同步已验证事实或预算/范围约束变化，不打断它、不丢已有进展。禁止对健康推进中的 Worker 下达手把手解题步骤或下一步战术微操指令；若方向完全错误应改用 kill_work 再换面重派。可选 also_asset_note=true 同时存为同资产共享备注。",
		obj(map[string]any{
			"intent_id":       idp("要同步事实或纠偏的意图 id（= work 句柄）"),
			"message":         str("给 worker 的客观已验证事实或范围/预算约束变化（禁止下达微观解题步骤指令）"),
			"also_asset_note": map[string]any{"type": "boolean", "description": "可选：若为 true，同时将本条情报存为本任务资产备注，供后续 Worker 按需通过 list_asset_notes 查阅（不跨任务串读）"},
			"asset_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：also_asset_note=true 时锚定的资产 id（省略则继承该意图的 asset_ids）"},
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work 当前不可用"), nil
			}
			var a struct {
				IntentID      json.RawMessage   `json:"intent_id"`
				Message       string            `json:"message"`
				AlsoAssetNote bool              `json:"also_asset_note"`
				AssetIDs      []json.RawMessage `json:"asset_ids"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			msg := strings.TrimSpace(a.Message)
			if msg == "" {
				return actool.Errorf("message 必填"), nil
			}
			if err := t.steerWork(id, msg); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.AlsoAssetNote {
				aids := dedupInt64(pidList(a.AssetIDs))
				if len(aids) == 0 {
					aids = intentAssetIDs(node)
				}
				if len(aids) > 0 {
					if noteID, noteErr := t.ts.AddNode(db.KindFact, map[string]any{
						"summary":    truncateRunes(msg, 180),
						"detail":     msg,
						"asset_note": true,
						"confidence": "observed",
					}, 6, db.StateFactConfirmed, "planner", aids); noteErr == nil {
						t.writes.Facts++
						return actool.Text(fmt.Sprintf("已向意图 %d 的 work 注入纠偏指令（下一步生效），并同步登记资产共享备注 #%d", id, noteID)), nil
					}
				}
			}
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 注入纠偏指令（下一步生效）", id)), nil
		})
}

// getWorkerOutput returns a work's final (or截至中止时的) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "取本任务或直接关联任务某条意图(work)的最终输出结论。关联任务结果带 source_task_id/inherited=true 且只读。正常结束返回其总结；被终止(stopped)/异常的 work 返回其截至中止时的最后输出。",
		obj(map[string]any{"intent_id": idp("意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			acts, _, err := t.ts.ActivityListWithSources(id, 0, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var chosen, fallback *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					chosen = &acts[i]
					fallback = &acts[i]
				case "text":
					fallback = &acts[i]
				}
			}
			pick := chosen
			if pick == nil {
				pick = fallback
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "（该 work 尚无任何输出）",
					}, intentNode.SourceTaskID))
				}
				return actool.Text("（该 work 尚无任何输出）"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{
				"intent_id": id, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError,
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 160),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"查看某条意图(work)的执行过程与输出。三种用法：\n"+
			"① 只传 intent_id → 返回该 work 每一步的摘要流（summary≤160字，含 step_id；只是动作轮廓，不含完整输出）；\n"+
			"② intent_id + q → 只返回命中关键字的步骤摘要（在摘要和完整输出里都搜；仍只给 summary，要看内容用③）；\n"+
			"③ intent_id + step_ids → 返回这些步骤的完整内容(detail)；一次最多取 5 个，超出只返回前 5 个并在 notice/omitted_step_ids 里告知未取的。\n"+
			"典型流程：先①/②定位可疑步骤的 step_id，再用③取其完整输出。不含思考(thinking)步骤。支持直接关联任务的历史 trace；其结果带 source_task_id/inherited=true 且只读。",
		obj(map[string]any{
			"intent_id": idp("意图 id（= work 句柄）"),
			"q":         str("关键字：只返回摘要/完整输出命中它的步骤（可选；与 step_ids 互斥）"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要取完整内容的 step_id（来自①/②返回；一次最多取 5 个，多传只返回前 5 个，其余在 omitted_step_ids 里列出）"},
			"limit":     intp("摘要流/检索的返回上限（可选）"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return actool.Errorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 5
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"每次最多取 %d 个步骤的完整内容，本次已返回前 %d 个（%v），未取的 %d 个为 %v。"+
							"若这些内容已足够定位，则无需再取剩余步骤；确需继续时，用这些 step_id 再调一次。",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】在【本任务其他 work 的执行过程】里按关键字(q)检索——用于找回某个 worker 见过、却没写进 fact 的东西（某路径/token/报错等）。"+
			"已自动排除你自己这条意图的步骤（那些本就在你上下文里）。"+
			"只返回命中步骤的摘要(summary≤100字)，每条带 intent_id；据此再用 get_worker_trace(intent_id, step_ids=[...]) 取完整内容。",
		obj(map[string]any{
			"q":     str("关键字（在所有 work 步骤的摘要+完整输出里搜）"),
			"limit": intp("返回上限，默认 100（可选）"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q 必填"), nil
			}
			// 排除调用者自身这条意图的步骤（worker 的自有 trace 已在其上下文里）。
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 160),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】列出本任务里【已跑过的 work（意图）】索引：intent_id + 一句话方向(summary) + 状态。"+
			"你(worker)看不到探索图，用它来发现有哪些 work 值得翻看——再用 get_worker_trace(intent_id) 看其步骤、get_worker_trace(intent_id, step_ids=[...]) 取详情。"+
			"只列已执行的(running/done/exhausted/blocked/stopped)，不含还没跑的 open。注意：你的任务边界仍是你领到的那条意图，看别的 work 只为复用观察/避免重复劳动。",
		obj(map[string]any{
			"q":     str("按 summary 关键字过滤（可选）"),
			"limit": intp("返回上限，默认 50（可选）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// ExtendTaskDeadlineToolName is the planner-only tool for bounded task-level
// deadline extension when an active breakthrough is nearing timeout.
const ExtendTaskDeadlineToolName = "extend_task_deadline"

// DeadlineExtensionResult summarizes a task deadline extension committed by the engine.
type DeadlineExtensionResult struct {
	AddedSeconds              int   `json:"added_seconds"`
	NewDeadlineUnix           int64 `json:"new_deadline_unix"`
	RemainingSeconds          int   `json:"remaining_seconds"`
	RemainingAllowanceSeconds int   `json:"remaining_extension_allowance_seconds"`
}

// SetExtendDeadline wires the engine's task-level deadline extension callback.
func (t *ToolSet) SetExtendDeadline(fn func(addSeconds int, reason string) (DeadlineExtensionResult, error)) {
	t.extendDeadline = fn
}

func (t *ToolSet) extendTaskDeadlineTool() actool.CoreTool {
	return t.writeExpTool(ExtendTaskDeadlineToolName,
		"为当前限时任务申请有限动态续时（单次 60~600 秒，单任务最多 2 次、累计上限不超过原超时 1/3 且封顶 15 分钟）。仅在已拿到实质利用原语、部分发现或明确临门一脚但剩余时间不足时调用；严禁无突破时连续续时。",
		obj(map[string]any{
			"add_seconds": intp("本次申请延长的秒数（60~600 秒，默认 300 秒；超出范围会自动夹逼）"),
			"reason":      str("必填：简明说明当前已验证的关键进展及为何需要这段续时（例如：已定位目标表并正在逐行提取凭证）"),
		}, "reason"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if taskClockFrom(ctx).Final {
				return actool.Errorf("任务已进入终局收尾阶段，不能再续时"), nil
			}
			if t.extendDeadline == nil {
				return actool.Errorf("extend_task_deadline 当前不可用"), nil
			}
			var a struct {
				AddSeconds int    `json:"add_seconds"`
				Reason     string `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				return actool.Errorf("reason 必填：请说明当前具体突破进展及续时依据"), nil
			}
			addSec := a.AddSeconds
			if addSec <= 0 {
				addSec = 300
			}
			res, err := t.extendDeadline(addSec, reason)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"ok":                                    true,
				"added_seconds":                         res.AddedSeconds,
				"new_deadline_unix":                     res.NewDeadlineUnix,
				"new_deadline_at":                       time.Unix(res.NewDeadlineUnix, 0).Format(time.RFC3339),
				"remaining_seconds":                     res.RemainingSeconds,
				"remaining_extension_allowance_seconds": res.RemainingAllowanceSeconds,
				"reason":                                reason,
			})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		t.queryGraphHistoryTool(), t.peekIntentEvidenceTool(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.addIntent(), t.proveGoal(),
		t.killWorkTool(), t.steerWorkTool(), t.escalateWorkTool(),
		t.listMaterialsTool(),
		// A planner cannot create its own findings or widen the task scope.
		// list_assets：规划时按 DSL 检索全资产库（配合 list_untested_assets 的"范围内未测"视角，
		// 补上"按域名/指纹/端口/状态码等条件在整库里查"的能力）。
		t.listAssets(),
		// list_untested_assets：按需查本任务范围内未测资产(类型+分页)，自行决定补测。
		t.listUntestedAssets(),
		// Unified Task Commander tools: retract/challenge suspect facts,
		// persist asset-scoped shared notes, and extend active breakthrough deadlines
		// within bounded caps. (Strategic handoff memo uses zero-tool <planner_memo>.)
		t.retractFactTool(),
		t.challengeFactTool(),
		t.recordAssetNoteTool(),
		t.extendTaskDeadlineTool(),
		t.updateWorkingDocTool(),
	}
}

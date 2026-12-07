package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	WorkpadUpdateToolName = "update_workpad"
	WorkpadGetToolName    = "get_worker_workpad"

	workpadFileName         = "WORKPAD.json"
	workpadMaxBytes         = 6144 // 6KB hard cap so fresh-relay & planner reads stay cheap
	workpadMaxStageRunes    = 160
	workpadMaxNodes         = 12
	workpadMaxNodeIDRunes   = 32
	workpadMaxNodeSumRunes  = 200
	workpadMaxRefRunes      = 140
	workpadMaxArtifacts     = 10
	workpadMaxPathRunes     = 120
	workpadMaxNoteRunes     = 160
	workpadMaxDeadEnds      = 10
	workpadMaxDeadEndRunes  = 200
	workpadMaxNextActions   = 4
	workpadMaxActionRunes   = 200
	workpadMaxPlannerSteers = 3
	workpadMaxSteerRunes    = 260
)

const (
	WorkpadStatusActive    = "active"
	WorkpadStatusProven    = "proven"
	WorkpadStatusDisproved = "disproved"
	WorkpadStatusBlocked   = "blocked"
)

// Workpad is the per-intent local tactical blackboard persisted at
// <workDir>/tasks/<taskID>/i<intentID>/WORKPAD.json.
//
// Design goals:
//   - Keep intermediate hypotheses, local scripts, and ruled-out payloads out of
//     the global exploration graph while surviving lease renewals and Watchdog
//     recycles via fresh-context relay (zero context rot).
//   - Give Planner a compact structured summary (workpad_digest / get_worker_workpad)
//     for long-running workers instead of scanning hundreds of raw trace steps.
//   - Persist Planner's steer_work directives in PlannerSteers (runtime-owned)
//     so mid-flight steering is never lost across a fresh-context relay.
type Workpad struct {
	Stage         string            `json:"stage,omitempty"`
	Nodes         []WorkpadNode     `json:"nodes,omitempty"`
	Artifacts     []WorkpadArtifact `json:"artifacts,omitempty"`
	DeadEnds      []string          `json:"dead_ends,omitempty"`
	NextActions   []string          `json:"next_actions,omitempty"`
	PlannerSteers []WorkpadSteer    `json:"planner_steers,omitempty"`
	RelayCount    int               `json:"relay_count,omitempty"`
	UpdatedAt     string            `json:"updated_at,omitempty"`
}

// WorkpadNode is one local tactical hypothesis or verified milestone inside a
// Worker's private graph. ParentID links causal derivations inside the intent.
type WorkpadNode struct {
	ID          string `json:"id"`
	ParentID    string `json:"parent_id,omitempty"`
	Summary     string `json:"summary"`
	Status      string `json:"status"` // active | proven | disproved | blocked
	EvidenceRef string `json:"evidence_ref,omitempty"`
}

// WorkpadArtifact indexes one reusable file/script inside the intent's runDir.
type WorkpadArtifact struct {
	Path string `json:"path"`
	Note string `json:"note"`
}

// WorkpadSteer records one Planner steer_work directive pinned by the runtime.
type WorkpadSteer struct {
	At      string `json:"at"`
	Message string `json:"message"`
}

var workpadLocks sync.Map // clean file path -> *sync.Mutex

func lockWorkpadPath(path string) func() {
	clean := filepath.Clean(path)
	v, _ := workpadLocks.LoadOrStore(clean, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func workpadPath(runDir string) string {
	return filepath.Join(runDir, workpadFileName)
}

func workpadPathForIntent(taskDir string, intentID int64) string {
	if strings.TrimSpace(taskDir) == "" || intentID <= 0 {
		return ""
	}
	return filepath.Join(taskDir, "i"+strconv.FormatInt(intentID, 10), workpadFileName)
}

// LoadWorkpad reads WORKPAD.json from runDir. Missing files return an empty Workpad.
func LoadWorkpad(runDir string) (Workpad, error) {
	if strings.TrimSpace(runDir) == "" {
		return Workpad{}, nil
	}
	return loadWorkpadAt(workpadPath(runDir))
}

func loadWorkpadAt(path string) (Workpad, error) {
	if strings.TrimSpace(path) == "" {
		return Workpad{}, nil
	}
	unlock := lockWorkpadPath(path)
	defer unlock()
	return loadWorkpadUnlocked(path)
}

func loadWorkpadUnlocked(path string) (Workpad, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Workpad{}, nil
		}
		return Workpad{}, err
	}
	var wp Workpad
	if err := json.Unmarshal(raw, &wp); err != nil {
		return Workpad{}, err
	}
	return wp, nil
}

func saveWorkpadUnlocked(path string, wp Workpad) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(wp)
	if err != nil {
		return err
	}
	if len(b) > workpadMaxBytes {
		return fmt.Errorf("WORKPAD.json 超过 %d 字节硬上限（当前 %d 字节）：请精简已关闭节点、长描述或旧死路后重试", workpadMaxBytes, len(b))
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// WorkpadIsSubstantive reports whether the Worker itself has written tactical
// state to WORKPAD.json (ignoring runtime-only fields like PlannerSteers).
func WorkpadIsSubstantive(wp Workpad) bool {
	return strings.TrimSpace(wp.Stage) != "" ||
		len(wp.Nodes) > 0 ||
		len(wp.Artifacts) > 0 ||
		len(wp.DeadEnds) > 0 ||
		len(wp.NextActions) > 0
}

// WorkpadDigest formats a compact <=180-rune status summary suitable for
// graph_overview.running_intents without pulling the entire WORKPAD.json.
func WorkpadDigest(wp Workpad) string {
	if !WorkpadIsSubstantive(wp) {
		return ""
	}
	var active, proven, disproved, blocked int
	for _, n := range wp.Nodes {
		switch n.Status {
		case WorkpadStatusActive:
			active++
		case WorkpadStatusProven:
			proven++
		case WorkpadStatusDisproved:
			disproved++
		case WorkpadStatusBlocked:
			blocked++
		}
	}
	parts := make([]string, 0, 4)
	if st := strings.TrimSpace(wp.Stage); st != "" {
		parts = append(parts, truncateRunes(st, 64))
	}
	if len(wp.Nodes) > 0 {
		parts = append(parts, fmt.Sprintf("图节点(活跃%d/证实%d/证伪%d/阻塞%d)", active, proven, disproved, blocked))
	}
	if len(wp.Artifacts) > 0 {
		parts = append(parts, fmt.Sprintf("产物%d", len(wp.Artifacts)))
	}
	if len(wp.DeadEnds) > 0 {
		parts = append(parts, fmt.Sprintf("死路%d", len(wp.DeadEnds)))
	}
	if len(wp.NextActions) > 0 {
		parts = append(parts, "下步:"+truncateRunes(strings.TrimSpace(wp.NextActions[0]), 48))
	}
	return truncateRunes(strings.Join(parts, " | "), 180)
}

// RenderWorkpadBlock formats WORKPAD.json for injection into a fresh-context
// Worker relay so the new segment inherits tactical memory without chat rot.
func RenderWorkpadBlock(wp Workpad) string {
	if !WorkpadIsSubstantive(wp) && len(wp.PlannerSteers) == 0 {
		return ""
	}
	raw, err := json.Marshal(wp)
	if err != nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n\n【局部战术黑板 WORKPAD.json（清爽换班接力记忆，工作目录中的历史脚本/文件已完整保留）】\n")
	if len(wp.PlannerSteers) > 0 {
		sb.WriteString("**最高优先：规划者最新纠偏指令（务必优先遵守）**：\n")
		for _, st := range wp.PlannerSteers {
			sb.WriteString("- [")
			sb.WriteString(st.At)
			sb.WriteString("] ")
			sb.WriteString(st.Message)
			sb.WriteString("\n")
		}
	}
	sb.WriteString("请直接承接下面的 stage / nodes / artifacts / dead_ends / next_actions 继续往深推进，禁止重复 dead_ends 中已证伪的路径；有新突破及时同步全局 record_fact / report_finding 并按需更新 update_workpad：\n")
	sb.Write(raw)
	return sb.String()
}

// RecordWorkpadSteer atomically appends a Planner steer_work directive into
// the target intent's WORKPAD.json so fresh-context relays never lose steering.
func RecordWorkpadSteer(taskDir string, intentID int64, msg string) (Workpad, error) {
	p := workpadPathForIntent(taskDir, intentID)
	msg = strings.TrimSpace(msg)
	if p == "" || msg == "" {
		return Workpad{}, nil
	}
	unlock := lockWorkpadPath(p)
	defer unlock()
	wp, err := loadWorkpadUnlocked(p)
	if err != nil {
		wp = Workpad{}
	}
	wp.PlannerSteers = append(wp.PlannerSteers, WorkpadSteer{
		At:      time.Now().Format("15:04:05"),
		Message: truncateRunes(msg, workpadMaxSteerRunes),
	})
	if len(wp.PlannerSteers) > workpadMaxPlannerSteers {
		wp.PlannerSteers = wp.PlannerSteers[len(wp.PlannerSteers)-workpadMaxPlannerSteers:]
	}
	wp.UpdatedAt = time.Now().Format(time.RFC3339)
	// Never fail steer_work because of byte-cap: trim oldest steer or dead_end only if over cap.
	if err := saveWorkpadUnlocked(p, wp); err != nil {
		if len(wp.PlannerSteers) > 1 {
			wp.PlannerSteers = wp.PlannerSteers[len(wp.PlannerSteers)-1:]
			_ = saveWorkpadUnlocked(p, wp)
		}
		return wp, err
	}
	return wp, nil
}

// BumpWorkpadRelay increments RelayCount in runDir/WORKPAD.json when a Worker
// transitions onto a fresh transcript segment.
func BumpWorkpadRelay(runDir string) (int, error) {
	if strings.TrimSpace(runDir) == "" {
		return 0, nil
	}
	p := workpadPath(runDir)
	unlock := lockWorkpadPath(p)
	defer unlock()
	wp, err := loadWorkpadUnlocked(p)
	if err != nil {
		return 0, err
	}
	wp.RelayCount++
	wp.UpdatedAt = time.Now().Format(time.RFC3339)
	if err := saveWorkpadUnlocked(p, wp); err != nil {
		return wp.RelayCount, err
	}
	return wp.RelayCount, nil
}

func normalizeWorkpadStatus(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", WorkpadStatusActive:
		return WorkpadStatusActive, nil
	case WorkpadStatusProven:
		return WorkpadStatusProven, nil
	case WorkpadStatusDisproved:
		return WorkpadStatusDisproved, nil
	case WorkpadStatusBlocked:
		return WorkpadStatusBlocked, nil
	default:
		return "", fmt.Errorf("status 必须是 active / proven / disproved / blocked，收到 %q", s)
	}
}

type workpadUpdateInput struct {
	Stage         *string           `json:"stage"`
	UpsertNodes   []WorkpadNode     `json:"upsert_nodes"`
	RemoveNodes   []string          `json:"remove_nodes"`
	Artifacts     []WorkpadArtifact `json:"artifacts"`
	DeadEnds      []string          `json:"dead_ends"`
	NextActions   []string          `json:"next_actions"`
	ReplaceAll    bool              `json:"replace_all"`
}

func applyWorkpadUpdate(cur Workpad, in workpadUpdateInput) (Workpad, error) {
	out := cur
	if in.ReplaceAll {
		// Preserve runtime-owned PlannerSteers and RelayCount even on replace_all.
		out = Workpad{
			PlannerSteers: cur.PlannerSteers,
			RelayCount:    cur.RelayCount,
		}
	}
	if in.Stage != nil {
		st := strings.TrimSpace(*in.Stage)
		out.Stage = truncateRunes(st, workpadMaxStageRunes)
	}
	if len(in.RemoveNodes) > 0 {
		drop := make(map[string]bool, len(in.RemoveNodes))
		for _, id := range in.RemoveNodes {
			if s := strings.TrimSpace(id); s != "" {
				drop[s] = true
			}
		}
		kept := make([]WorkpadNode, 0, len(out.Nodes))
		for _, n := range out.Nodes {
			if !drop[n.ID] {
				kept = append(kept, n)
			}
		}
		out.Nodes = kept
	}
	if len(in.UpsertNodes) > 0 {
		idxByID := make(map[string]int, len(out.Nodes))
		for i, n := range out.Nodes {
			idxByID[n.ID] = i
		}
		for _, raw := range in.UpsertNodes {
			id := truncateRunes(strings.TrimSpace(raw.ID), workpadMaxNodeIDRunes)
			sum := truncateRunes(strings.TrimSpace(raw.Summary), workpadMaxNodeSumRunes)
			if id == "" || sum == "" {
				return cur, fmt.Errorf("upsert_nodes 每项必须提供非空 id 与 summary")
			}
			st, err := normalizeWorkpadStatus(raw.Status)
			if err != nil {
				return cur, err
			}
			node := WorkpadNode{
				ID:          id,
				ParentID:    truncateRunes(strings.TrimSpace(raw.ParentID), workpadMaxNodeIDRunes),
				Summary:     sum,
				Status:      st,
				EvidenceRef: truncateRunes(strings.TrimSpace(raw.EvidenceRef), workpadMaxRefRunes),
			}
			if idx, ok := idxByID[id]; ok {
				out.Nodes[idx] = node
			} else {
				idxByID[id] = len(out.Nodes)
				out.Nodes = append(out.Nodes, node)
			}
		}
		if len(out.Nodes) > workpadMaxNodes {
			out.Nodes = out.Nodes[len(out.Nodes)-workpadMaxNodes:]
		}
	}
	if in.Artifacts != nil {
		arts := make([]WorkpadArtifact, 0, len(in.Artifacts))
		seen := map[string]bool{}
		for _, a := range in.Artifacts {
			p := truncateRunes(strings.TrimSpace(a.Path), workpadMaxPathRunes)
			if p == "" || seen[p] {
				continue
			}
			seen[p] = true
			arts = append(arts, WorkpadArtifact{
				Path: p,
				Note: truncateRunes(strings.TrimSpace(a.Note), workpadMaxNoteRunes),
			})
			if len(arts) >= workpadMaxArtifacts {
				break
			}
		}
		out.Artifacts = arts
	}
	if in.DeadEnds != nil {
		ends := make([]string, 0, len(in.DeadEnds))
		seen := map[string]bool{}
		for _, d := range in.DeadEnds {
			s := truncateRunes(strings.TrimSpace(d), workpadMaxDeadEndRunes)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			ends = append(ends, s)
			if len(ends) >= workpadMaxDeadEnds {
				break
			}
		}
		out.DeadEnds = ends
	}
	if in.NextActions != nil {
		acts := make([]string, 0, len(in.NextActions))
		for _, a := range in.NextActions {
			s := truncateRunes(strings.TrimSpace(a), workpadMaxActionRunes)
			if s == "" {
				continue
			}
			acts = append(acts, s)
			if len(acts) >= workpadMaxNextActions {
				break
			}
		}
		out.NextActions = acts
	}
	out.UpdatedAt = time.Now().Format(time.RFC3339)
	return out, nil
}

// SetWorkpadRunDir installs the per-intent runDir where Worker's update_workpad
// reads and writes WORKPAD.json.
func (t *ToolSet) SetWorkpadRunDir(runDir string) { t.workpadRunDir = runDir }

// updateWorkpadTool exposes update_workpad to Workers so long-running intents
// maintain a compact local tactical graph (WORKPAD.json, <=6KB) for both
// fresh-context lease relays and Planner inspection before steering.
func (t *ToolSet) updateWorkpadTool() actool.CoreTool {
	return t.writeExpTool(WorkpadUpdateToolName,
		"更新本意图的局部战术黑板（WORKPAD.json，硬上限 6KB）：用于记录本战线的局部假设图（nodes: id/parent_id/summary/status/evidence_ref）、工作目录脚本账本（artifacts）、已证伪死路（dead_ends）与下一棒起手动作（next_actions）。短任务无需调用；跑久了、阶段切换或租约收尾时调用，既能让下次清爽换班无缝衔接不丢手感，也能让规划者快速看懂你的战局再做精准纠偏。不会覆盖规划者纠偏记录。",
		obj(map[string]any{
			"stage": str("当前所处战术阶段一句话总结（≤160字）"),
			"upsert_nodes": arrOf(obj(map[string]any{
				"id":           str("局部节点 ID（如 h1 / n1 / auth1）"),
				"parent_id":    str("可选：因果上游局部节点 ID，构成局部思维图"),
				"summary":      str("假设、阶段突破或关键机理（≤200字）"),
				"status":       str("active / proven / disproved / blocked"),
				"evidence_ref": str("可选：证据引用（如本地脚本路径、cmd-output 文件或关键回显摘要，≤140字）"),
			}, "id", "summary")),
			"remove_nodes": arrOf(str("要清理的局部节点 ID")),
			"artifacts": arrOf(obj(map[string]any{
				"path": str("工作目录相对路径（如 exp.py / scan.txt）"),
				"note": str("用途与当前完成状态（≤160字）"),
			}, "path")),
			"dead_ends":    arrOf(str("已彻底证伪的路径/payload 与原因（≤10条），防止换班后重踩")),
			"next_actions": arrOf(str("按优先级排列的下一步具体动作（≤4条），供下一棒起手直接执行")),
			"replace_all":  map[string]any{"type": "boolean", "description": "可选：true 时整板重写（保留 planner_steers 与 relay_count）"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if strings.TrimSpace(t.workpadRunDir) == "" {
				return actool.Errorf("当前运行上下文未配置 WORKPAD 目录"), nil
			}
			var req workpadUpdateInput
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("update_workpad 参数解析失败: %v", err)), nil
			}
			p := workpadPath(t.workpadRunDir)
			unlock := lockWorkpadPath(p)
			defer unlock()
			cur, err := loadWorkpadUnlocked(p)
			if err != nil {
				cur = Workpad{}
			}
			next, err := applyWorkpadUpdate(cur, req)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := saveWorkpadUnlocked(p, next); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, _ := json.Marshal(next)
			res, _ := json.Marshal(map[string]any{
				"ok":      true,
				"bytes":   len(raw),
				"cap":     workpadMaxBytes,
				"digest":  WorkpadDigest(next),
				"workpad": next,
			})
			return actool.Text(string(res)), nil
		})
}

// getWorkerWorkpadTool lets Planner / MainAgent inspect a Worker's local
// WORKPAD.json tactical graph directly before deciding steer_work / kill_work.
func (t *ToolSet) getWorkerWorkpadTool() actool.CoreTool {
	return t.readExpTool(WorkpadGetToolName,
		"读取某条意图(work)的局部战术黑板 WORKPAD.json（含 stage、局部假设图 nodes、工作目录脚本账本 artifacts、已证伪死路 dead_ends、next_actions 与 planner_steers）。适用于运行时间较长或已续租（workpad_ready=true）的 Worker：先看小黑板快速掌握战局再决定 steer_work/kill_work，仅在需核验原始命令输出时再下钻 get_worker_trace；若 workpad_ready=false（短跑/早期），直接用 get_worker_trace 看原始步骤。",
		obj(map[string]any{
			"intent_id": idp("意图 id（= work 句柄）"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图"), nil
			}
			p := workpadPathForIntent(t.playbookTaskDir, id)
			if p == "" {
				return actool.Text(`{"workpad_ready":false,"hint":"当前未配置任务目录，请改用 get_worker_trace 查看原始执行步骤"}`), nil
			}
			wp, err := loadWorkpadAt(p)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("读取 WORKPAD.json 失败: %v", err)), nil
			}
			ready := WorkpadIsSubstantive(wp)
			out := map[string]any{
				"intent_id":     id,
				"state":         node.State,
				"workpad_ready": ready,
				"digest":        WorkpadDigest(wp),
				"workpad":       wp,
			}
			if !ready {
				out["hint"] = "该 Worker 尚未写入局部战术黑板（通常属短跑或早期阶段），请直接调用 get_worker_trace 查看原始命令与输出。"
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}

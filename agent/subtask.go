package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	SubtaskToolName              = "delegate_subtask"
	subtaskMaxCallsPerIntent     = 6 // per worker lease; resets naturally on lease renewal
	subtaskMaxParallelBatch      = 3 // max concurrent 1-level sub-workers in a single batch call
	subtaskMinTimeoutSeconds     = 60
	subtaskDefaultTimeoutSeconds = 180
	subtaskMaxTimeoutSeconds     = 300
	subtaskMaxTurns              = 12
	subtaskMaxOutputRunes        = 2400
)

// SubtaskRequest defines a bounded 1-level synchronous helper delegation from a
// Worker to a short-lived sub-worker. The sub-worker runs inside the parent
// intent's workspace under the exact same Guard/Interceptor, cannot spawn
// further sub-workers, cannot mutate the exploration graph directly, and
// returns a compact summary so the parent keeps its context clean.
type SubtaskRequest struct {
	Role           string `json:"role"`
	Task           string `json:"task"`
	ReadOnly       bool   `json:"read_only"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// SubtaskRunner executes one bounded synchronous sub-worker request.
type SubtaskRunner func(ctx context.Context, req SubtaskRequest) (string, error)

// SetSubtaskRunner installs the per-intent delegate_subtask implementation.
func (t *ToolSet) SetSubtaskRunner(fn SubtaskRunner) { t.subtaskRunner = fn }

// SetSubtaskProvider configures an optional fast/cheap provider (e.g. default
// Flash model) used by delegate_subtask sub-workers so heavy side-jobs like JS
// bundle analysis or log parsing stay fast and inexpensive. nil falls back to
// the parent Worker's own provider.
func (w *Worker) SetSubtaskProvider(fn func() (llm.Provider, string)) { w.subtaskProvFn = fn }

func normalizeSubtaskRole(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	var b strings.Builder
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' {
			b.WriteRune(r)
		} else if r == ' ' || r == '/' {
			b.WriteByte('_')
		}
		if b.Len() >= 32 {
			break
		}
	}
	s := strings.Trim(b.String(), "_-")
	if s == "" {
		return "helper"
	}
	return s
}

func clampSubtaskTimeout(sec int) time.Duration {
	if sec <= 0 {
		sec = subtaskDefaultTimeoutSeconds
	}
	if sec < subtaskMinTimeoutSeconds {
		sec = subtaskMinTimeoutSeconds
	}
	if sec > subtaskMaxTimeoutSeconds {
		sec = subtaskMaxTimeoutSeconds
	}
	return time.Duration(sec) * time.Second
}

// subtaskTools builds a strictly 1-level execution toolset: no delegate_subtask
// (impossible to fork-bomb), no graph write tools (parent owns all graph writes).
func subtaskTools(readOnly bool) []actool.CoreTool {
	if readOnly {
		return defaultToolsExcept("MultiEdit", "Glob", "Grep", "Write", "Edit")
	}
	return defaultToolsExcept("MultiEdit", "Glob", "Grep")
}

func subtaskSystemPrompt(role, runDir, egressAddr, recordAddr, constraintText string, readOnly bool) string {
	var sb strings.Builder
	sb.WriteString("你是渗透测试主 Worker 临时委派的 1 层短命副手（角色：")
	sb.WriteString(role)
	sb.WriteString("）。\n")
	sb.WriteString("你的唯一职责：在有限步数与时间内高效完成主 Worker 交给你的这一项具体子任务，然后返回精炼、带直接证据（文件路径、行号、命令关键输出、提取出的接口/签名/结论）的中文汇总。\n")
	sb.WriteString("严格边界：\n")
	sb.WriteString("1. 你没有图谱写回权限，也禁止发散探索任务之外的方向；把结论交给主 Worker 由它复核落库。\n")
	sb.WriteString("2. 优先用脚本/命令行精准过滤提取，禁止把大段源码/HTML 原样倾倒进回复；严禁对大体积压缩单行 JS/JSON 执行回溯正则 `grep -E '.{50,}...'` 或跨任务全目录 `grep -r`，一律用 python3 按窗口/偏移读取防止 OOM。\n")
	if readOnly {
		sb.WriteString("3. 当前为只读模式（read_only=true）：禁止修改或写入任何文件。\n")
	} else {
		sb.WriteString("3. 如需保存临时脚本或结果文件，一律写到工作目录 " + runDir + " 下，禁止写 /tmp。\n")
	}
	if egressAddr != "" {
		sb.WriteString("4. 目标流量默认经出口代理 " + egressAddr + " 转发（不经 MITM 干扰）。\n")
	}
	if recordAddr != "" {
		sb.WriteString("5. 若需将某次验证请求录进流量库留证，请在命令前加 `bterx-capture `（或使用 `$ARTEX_RECORD_PROXY`）。\n")
	}
	if strings.TrimSpace(constraintText) != "" {
		sb.WriteString(constraintText)
	}
	return sb.String()
}

func finalizeSubtaskOutput(runDir string, callNum int, role, raw string) (summary, artifactPath string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "(副手未产出文本结论)", ""
	}
	runes := []rune(raw)
	if len(runes) <= subtaskMaxOutputRunes {
		return raw, ""
	}
	summary = string(runes[:subtaskMaxOutputRunes]) + "\n…[已截断，完整结果见 artifact_path]"
	if runDir != "" {
		dir := filepath.Join(runDir, ".subtasks")
		if err := os.MkdirAll(dir, 0o755); err == nil {
			p := filepath.Join(dir, fmt.Sprintf("sub-%d-%s.md", callNum, role))
			if err := os.WriteFile(p, []byte(raw), 0o644); err == nil {
				artifactPath = p
			}
		}
	}
	return summary, artifactPath
}

func (t *ToolSet) delegateSubtask() actool.CoreTool {
	singleItem := obj(map[string]any{
		"role":            str("副手角色名（如 js_auditor / dir_fuzzer / recon_scout / log_parser / code_auditor / probe_chatter）"),
		"task":            str("清晰、自包含的子任务说明：要处理哪些文件/目标、具体要回答什么问题、期望返回什么格式的证据"),
		"read_only":       map[string]any{"type": "boolean", "description": "可选：true 时仅开放只读工具（禁用 Write/Edit），适合纯代码审计/日志分析"},
		"timeout_seconds": intp("可选：子任务超时秒数（60~300，默认 180），同时受主意图剩余时间夹逼"),
	}, "role", "task")
	return t.writeExpTool(SubtaskToolName,
		"委派 1 层短命副手（独立上下文、便宜快模型、最多 12 轮、60~300 秒、每轮租约限 6 次）处理高上下文消耗的专项脏活，例如：大体积目录/网段探测、检索大型 JS/源码、分析长日志、多目标首轮快速指纹汇总或批量对话试探。支持单条调用（传 role+task），也支持传 tasks 数组（1~3 项）在同一轮**并行**派发多个不同角色的副手并汇总返回。副手共享本意图工作目录与全部安全拦截规则，不修改全局探索图、严禁嵌套再开副手。",
		obj(map[string]any{
			"role":            str("单条调用：副手角色名（如 js_auditor / recon_scout / log_parser / code_auditor）"),
			"task":            str("单条调用：清晰、自包含的子任务说明"),
			"read_only":       map[string]any{"type": "boolean", "description": "可选：true 时仅开放只读工具（禁用 Write/Edit）"},
			"timeout_seconds": intp("可选：子任务超时秒数（60~300，默认 180）"),
			"tasks":           arrOf(singleItem),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.subtaskRunner == nil {
				return actool.Errorf("当前运行模式未启用 delegate_subtask 副手能力"), nil
			}
			var payload struct {
				SubtaskRequest
				Tasks []SubtaskRequest `json:"tasks"`
			}
			if err := json.Unmarshal(in, &payload); err != nil {
				return actool.Errorf(fmt.Sprintf("delegate_subtask 参数解析失败: %v", err)), nil
			}
			// Parallel batch mode when tasks[] is provided.
			if len(payload.Tasks) > 0 {
				if len(payload.Tasks) > subtaskMaxParallelBatch {
					return actool.Errorf(fmt.Sprintf("单次并行 tasks 最多 %d 项（收到 %d 项），请精简后分批派发", subtaskMaxParallelBatch, len(payload.Tasks))), nil
				}
				batch := make([]SubtaskRequest, len(payload.Tasks))
				for i, item := range payload.Tasks {
					item.Role = normalizeSubtaskRole(item.Role)
					item.Task = strings.TrimSpace(item.Task)
					if item.Task == "" {
						return actool.Errorf(fmt.Sprintf("tasks[%d].task 不能为空：请给出具体、自包含的子任务说明", i)), nil
					}
					batch[i] = item
				}
				results := make([]any, len(batch))
				var okCount atomic.Int32
				var wg sync.WaitGroup
				for i, item := range batch {
					wg.Add(1)
					go func(idx int, req SubtaskRequest) {
						defer wg.Done()
						out, err := t.subtaskRunner(ctx, req)
						if err != nil {
							results[idx] = map[string]any{
								"index": idx,
								"ok":    false,
								"role":  req.Role,
								"error": err.Error(),
							}
							return
						}
						var parsed map[string]any
						if json.Unmarshal([]byte(out), &parsed) == nil {
							parsed["index"] = idx
							if okVal, _ := parsed["ok"].(bool); okVal {
								okCount.Add(1)
							}
							results[idx] = parsed
							return
						}
						okCount.Add(1)
						results[idx] = map[string]any{
							"index":   idx,
							"ok":      true,
							"role":    req.Role,
							"summary": out,
						}
					}(i, item)
				}
				wg.Wait()
				b, _ := json.Marshal(map[string]any{
					"ok":         int(okCount.Load()) > 0,
					"batch_size": len(batch),
					"succeeded":  int(okCount.Load()),
					"results":    results,
				})
				return actool.Text(string(b)), nil
			}
			// Backward-compatible single subtask mode.
			req := payload.SubtaskRequest
			req.Role = normalizeSubtaskRole(req.Role)
			req.Task = strings.TrimSpace(req.Task)
			if req.Task == "" {
				return actool.Errorf("task 不能为空：请给出具体、自包含的子任务说明（或传 tasks 数组并行派发）"), nil
			}
			out, err := t.subtaskRunner(ctx, req)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("副手执行失败: %v", err)), nil
			}
			return actool.Text(out), nil
		})
}

func (w *Worker) newSubtaskRunner(parentName string, intentID int64, runDir, egressAddr, recordAddr, recordCA, captureBinDir, constraintText string, hooks harness.HookRunner, emit func(db.Activity)) SubtaskRunner {
	var used atomic.Int32
	return func(ctx context.Context, req SubtaskRequest) (string, error) {
		n := int(used.Add(1))
		if n > subtaskMaxCallsPerIntent {
			used.Add(-1)
			return "", fmt.Errorf("本意图 delegate_subtask 调用已达上限（%d 次），请直接使用已有结果完成主意图", subtaskMaxCallsPerIntent)
		}
		role := normalizeSubtaskRole(req.Role)
		timeout := clampSubtaskTimeout(req.TimeoutSeconds)
		subCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		subCtx = intercept.WithReviewContext(subCtx, runDir, intercept.ReviewBackground{})

		prov, model := w.prov, w.model
		if w.subtaskProvFn != nil {
			if fp, fm := w.subtaskProvFn(); fp != nil {
				prov = fp
				if fm != "" {
					model = fm
				}
			}
		}
		if prov == nil {
			return "", fmt.Errorf("无可用的副手 LLM Provider")
		}

		subWorkerLabel := fmt.Sprintf("%s/sub:%s#%d", parentName, role, n)
		emitSub := func(r db.Activity) {
			if emit != nil {
				nid := intentID
				r.NodeID, r.Worker = &nid, subWorkerLabel
				emit(r)
			}
		}
		emitSub(db.Activity{
			Kind:    "text",
			Summary: fmt.Sprintf("启动副手 [%s] (%d/%d, 上限 %ds)", role, n, subtaskMaxCallsPerIntent, int(timeout.Seconds())),
			Detail:  req.Task,
		})

		wfProxy, wfCA := egressAddr, ""
		if forceWorkerMITMProxy() && recordAddr != "" {
			wfProxy, wfCA = recordAddr, recordCA
		}
		opts := agentcore.Options{
			Provider:       prov,
			SystemPrompt:   []string{subtaskSystemPrompt(role, runDir, egressAddr, recordAddr, constraintText, req.ReadOnly)},
			Tools:          subtaskTools(req.ReadOnly),
			PermissionMode: permission.ModeBypass,
			EnableWebFetch: true,
			WebFetchProxy:  wfProxy,
			WebFetchCACert: wfCA,
			BashEnv:        workerBashEnv(egressAddr, recordAddr, recordCA, captureBinDir),
			WorkingDir:     runDir,
			MaxTurns:       subtaskMaxTurns,
			MaxDuration:    timeout,
			ToolOutputDir:  cmdOutDir(runDir),
			Compaction:     compactionConfig(w.compactionWindow()),
			NonStreaming:   w.nonStreaming(),
			MaxTokens:      w.maxTokens(),
		}
		if hooks != nil {
			opts.Hooks = hooks
		}

		started := time.Now()
		sess := agentcore.NewSession(opts)
		defer sess.Close()
		finalText, reason, runErr := captureRunSession(subCtx, sess, req.Task, emitSub)
		durMs := time.Since(started).Milliseconds()
		summary, artifactPath := finalizeSubtaskOutput(runDir, n, role, finalText)

		res := map[string]any{
			"ok":              runErr == nil,
			"role":            role,
			"model":           model,
			"reason":          string(reason),
			"duration_ms":     durMs,
			"calls_used":      n,
			"calls_remaining": max(0, subtaskMaxCallsPerIntent-n),
			"summary":         summary,
		}
		if artifactPath != "" {
			res["artifact_path"] = artifactPath
		}
		if runErr != nil {
			res["error"] = runErr.Error()
		}
		b, _ := json.Marshal(res)
		return string(b), nil
	}
}

package agent

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"zhixu/db"
	"zhixu/intercept"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// WorkerConfigResolver resolves the active LLM Config and profile name for this
// worker run (used by external Coding-Agent runtimes such as pi --mode rpc).
type WorkerConfigResolver func() (cfg Config, profileName string, ok bool)

// WorkerUsageRecorder records one assistant turn's token usage into the
// persistent llm_usage ledger when running on an external runtime like pi.
type WorkerUsageRecorder func(taskID int64, explorationID int64, worker, model, profileName string, latencyMs, inputTokens, outputTokens, cacheRead, cacheWrite int, status string)

// steerDrainer is optionally implemented by hooks (server.steerHooks) so
// external worker runtimes can forward Planner steer_work messages live.
type steerDrainer interface {
	DrainSteer() (string, bool)
}

// WorkerRuntimeOverride optionally supplies a persisted UI runtime override
// ("pi" or "norma"; empty falls back to ARTEX_WORKER_RUNTIME env / default pi).
var WorkerRuntimeOverride func() string

// piWorkerEnabled reports whether Workers execute on the native `pi --mode rpc`
// runtime. Default is true (pi); set ARTEX_WORKER_RUNTIME=norma (or builtin /
// off / false / 0) or configure runtime in Settings to switch to norma.
func piWorkerEnabled() bool {
	mode := ""
	if WorkerRuntimeOverride != nil {
		mode = strings.ToLower(strings.TrimSpace(WorkerRuntimeOverride()))
	}
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_WORKER_RUNTIME")))
	}
	switch mode {
	case "norma", "builtin", "off", "false", "0":
		return false
	default:
		return true
	}
}

// WorkerRuntimeMode reports the active worker execution runtime ("pi" or "norma").
func WorkerRuntimeMode() string {
	if piWorkerEnabled() {
		return "pi"
	}
	return "norma"
}

func resolvePiBinary(workDir string) (string, error) {
	if env := strings.TrimSpace(os.Getenv("ARTEX_PI_BIN")); env != "" {
		if st, err := os.Stat(env); err == nil && !st.IsDir() {
			return env, nil
		}
		return "", fmt.Errorf("ARTEX_PI_BIN=%q not found", env)
	}
	candidates := []string{}
	if wd := strings.TrimSpace(workDir); wd != "" {
		candidates = append(candidates,
			filepath.Join(filepath.Dir(wd), "pi-runtime", "node_modules", ".bin", "pi"),
			filepath.Join(wd, "pi-runtime", "node_modules", ".bin", "pi"),
		)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	if p, err := exec.LookPath("pi"); err == nil {
		return p, nil
	}
	return "", errors.New("pi binary not found (set ARTEX_PI_BIN or install @mariozechner/pi-coding-agent under pi-runtime/)")
}

func piStrictIsolation() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("ARTEX_PI_STRICT_ISOLATION")))
	return v == "1" || v == "true" || v == "yes"
}

func piContextFilesEnabled() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("ARTEX_PI_CONTEXT_FILES")))
	return v == "1" || v == "true" || v == "yes"
}

func splitEnvPathList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == os.PathListSeparator || r == ','
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// resolvePiSkillDirs returns deduplicated existing skill directories mounted
// into native pi via --skill, letting pi natively discover SKILL.md resources.
func resolvePiSkillDirs(workDir, configuredSkillDir string) []string {
	var candidates []string
	candidates = append(candidates, splitEnvPathList(os.Getenv("ARTEX_PI_SKILL_DIRS"))...)
	candidates = append(candidates, splitEnvPathList(os.Getenv("ARTEX_SKILL_DIR"))...)
	if s := strings.TrimSpace(configuredSkillDir); s != "" {
		candidates = append(candidates, s)
	}
	if wd := strings.TrimSpace(workDir); wd != "" {
		candidates = append(candidates,
			filepath.Join(wd, "skills"),
			filepath.Join(filepath.Dir(wd), "skills"),
		)
	}
	seen := make(map[string]bool, len(candidates))
	var out []string
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			abs = filepath.Clean(c)
		}
		if seen[abs] {
			continue
		}
		seen[abs] = true
		if st, err := os.Stat(abs); err == nil && st.IsDir() {
			out = append(out, abs)
		}
	}
	return out
}

func isPiExtFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".js", ".mjs", ".ts", ".mts":
		return true
	default:
		return false
	}
}

// resolvePiExtensionPaths collects optional user/project pi extensions
// (ARTEX_PI_EXTENSIONS, ARTEX_PI_EXTENSIONS_DIR, <workDir>/pi-extensions,
// <workDir>/../pi-extensions) so native pi workers can attach rich domain tools.
func resolvePiExtensionPaths(workDir string) []string {
	seen := map[string]bool{}
	var out []string
	addFile := func(p string) {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = filepath.Clean(p)
		}
		if seen[abs] {
			return
		}
		if st, err := os.Stat(abs); err == nil && !st.IsDir() {
			seen[abs] = true
			out = append(out, abs)
		}
	}
	for _, p := range splitEnvPathList(os.Getenv("ARTEX_PI_EXTENSIONS")) {
		addFile(p)
	}
	var dirs []string
	dirs = append(dirs, splitEnvPathList(os.Getenv("ARTEX_PI_EXTENSIONS_DIR"))...)
	if wd := strings.TrimSpace(workDir); wd != "" {
		dirs = append(dirs,
			filepath.Join(wd, "pi-extensions"),
			filepath.Join(filepath.Dir(wd), "pi-extensions"),
		)
	}
	seenDir := map[string]bool{}
	for _, d := range dirs {
		absDir, err := filepath.Abs(d)
		if err != nil {
			absDir = filepath.Clean(d)
		}
		if seenDir[absDir] {
			continue
		}
		seenDir[absDir] = true
		entries, err := os.ReadDir(absDir)
		if err != nil {
			continue
		}
		var names []string
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if isPiExtFile(e.Name()) {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			addFile(filepath.Join(absDir, n))
		}
	}
	return out
}

// canonicalPiHookToolName maps pi's lowercase built-in tool names to the
// canonical BTERX/norma names expected by guard and intercept rules.
func canonicalPiHookToolName(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "bash":
		return "Bash"
	case "write":
		return "Write"
	case "edit":
		return "Edit"
	case "read":
		return "Read"
	case "grep":
		return "Grep"
	case "find":
		return "Glob"
	case "ls":
		return "LS"
	case "webfetch":
		return "WebFetch"
	default:
		return strings.TrimSpace(name)
	}
}

// buildPiArgs constructs the CLI flags for `pi --mode rpc`.
// By default (strictIsolation=false), native pi capabilities stay enabled:
// built-in extensions, MCP, prompt templates, BTERX skill directories (--skill),
// and user pi-extensions (-e) are all available without a restrictive --tools
// allowlist; only --no-themes, --offline, and (unless opted in) --no-context-files
// are kept for clean headless execution.
func buildPiArgs(
	sessionFile, model, thinkingLevel, sysPath, bridgeExtPath string,
	bridgeTools, skillDirs, extraExts []string,
	strictIsolation, enableContextFiles bool,
) []string {
	args := []string{
		"--mode", "rpc",
		"--session", sessionFile,
		"--no-themes",
		"--offline",
	}
	if !enableContextFiles {
		args = append(args, "--no-context-files")
	}
	if strictIsolation {
		args = append(args, "--no-extensions", "--no-skills", "--no-prompt-templates")
	}
	args = append(args,
		"--provider", "bterx",
		"--model", model,
		"--thinking", thinkingLevel,
	)
	if strictIsolation {
		enabledTools := append([]string{"read", "bash", "edit", "write", "grep", "find", "ls"}, bridgeTools...)
		args = append(args, "--tools", strings.Join(enabledTools, ","))
	} else {
		for _, sd := range skillDirs {
			if strings.TrimSpace(sd) != "" {
				args = append(args, "--skill", sd)
			}
		}
	}
	args = append(args, "--append-system-prompt", sysPath, "-e", bridgeExtPath)
	if !strictIsolation {
		for _, ex := range extraExts {
			if strings.TrimSpace(ex) != "" && ex != bridgeExtPath {
				args = append(args, "-e", ex)
			}
		}
	}
	return args
}

// extractShadowedBashHints recovers user-defined kind="shell" CLI declarations
// (and optional interactive-shell guidance) that server/assembly.go appends to
// Norma's "Bash" tool description. Because Pi uses its own native `bash` tool
// and shadows Norma's "Bash", forwarding these blocks into Pi's system prompt
// ensures custom `kind="shell"` tools configured in /system/tools/ work in Pi mode.
func extractShadowedBashHints(tools []actool.CoreTool) string {
	const (
		shellMarker       = "以下工具已安装在此 bash 环境中，可直接通过 Bash 调用："
		interactiveMarker = "需要【交互输入】的程序"
	)
	for _, t := range tools {
		if t == nil || t.Name() != "Bash" {
			continue
		}
		desc := t.Description()
		var blocks []string
		if idx := strings.Index(desc, shellMarker); idx >= 0 {
			rest := desc[idx:]
			if cut := strings.Index(rest, "\n\n"+interactiveMarker); cut >= 0 {
				rest = rest[:cut]
			}
			blocks = append(blocks, strings.TrimSpace(rest))
		}
		if idx := strings.Index(desc, interactiveMarker); idx >= 0 {
			blocks = append(blocks, strings.TrimSpace(desc[idx:]))
		}
		if len(blocks) == 0 {
			return ""
		}
		return "\n\n" + strings.Join(blocks, "\n\n")
	}
	return ""
}

// isPiNativeShadowedTool identifies norma built-in shell/file tools that pi
// already provides natively (read, bash, edit, write, grep, find, ls), so we
// avoid registering duplicate overlapping tools over the HTTP bridge.
func isPiNativeShadowedTool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "bash", "read", "write", "edit", "multiedit", "ls", "glob", "grep", "sleep", "todowrite", "webfetch", "websearch":
		return true
	default:
		return false
	}
}

const bterxPiBridgeJS = `// Auto-generated bterx <-> pi-coding-agent RPC bridge extension.
// 1. Dynamically fetches all bterx blackboard/kb_query tools from localhost HTTP bridge.
// 2. Spills oversized tool_result outputs (>24KB) to .tool-results/ with head+tail previews.
// 3. Takes over session_before_compact via deterministic /checkpoint from bterx PG facts/findings.
import { mkdir, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";

const DEFAULT_MAX_INLINE_CHARS = 24000;
const HEAD_PREVIEW_CHARS = 600;
const TAIL_PREVIEW_CHARS = 400;

function nowClockStamp() {
  try {
    const fmt = new Intl.DateTimeFormat("zh-CN", {
      timeZone: "Asia/Shanghai",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
    return "⏱ 现在(UTC+8) " + fmt.format(new Date());
  } catch {
    return "⏱ " + new Date().toISOString().slice(11, 16) + " UTC";
  }
}

function appendClockToContent(content, stamp) {
  if (!Array.isArray(content) || content.length === 0) return content;
  const next = content.map((b) => (b && typeof b === "object" ? { ...b } : b));
  for (let i = next.length - 1; i >= 0; i--) {
    if (next[i] && next[i].type === "text" && typeof next[i].text === "string") {
      next[i].text = next[i].text + "\n" + stamp;
      return next;
    }
  }
  return content;
}

function sanitizeFileSegment(value) {
  return String(value || "x").replace(/[^a-zA-Z0-9._-]/g, "-").slice(0, 64);
}

function serializeToolContent(content) {
  if (!Array.isArray(content) || content.length === 0) {
    return { text: "", hasContent: false };
  }
  const chunks = [];
  for (const block of content) {
    if (block && block.type === "text") {
      chunks.push(typeof block.text === "string" ? block.text : "");
    } else if (block) {
      chunks.push(JSON.stringify(block));
    }
  }
  return { text: chunks.join("\n\n"), hasContent: true };
}

function shouldSkipSpill(toolName, input) {
  const name = String(toolName || "").toLowerCase();
  if (name === "kb_query") return true;
  if (name === "read" && input && typeof input === "object") {
    const rawPath = String(input.path || input.file_path || "").trim();
    if (rawPath) {
      const base = basename(rawPath);
      if (base === "SKILL.md" || base === "WORKPAD.json") return true;
    }
  }
  return false;
}

export default async function (pi) {
  const baseUrl = (process.env.BTERX_BRIDGE_URL || "").replace(/\/+$/, "");
  const token = process.env.BTERX_BRIDGE_TOKEN || "";
  if (!baseUrl) {
    throw new Error("BTERX_BRIDGE_URL is not set");
  }
  const headers = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = "Bearer " + token;

  const resp = await fetch(baseUrl + "/tools", { method: "GET", headers });
  if (!resp.ok) {
    throw new Error("bterx bridge /tools failed: HTTP " + resp.status);
  }
  const spec = await resp.json();
  const tools = Array.isArray(spec?.tools) ? spec.tools : [];
  for (const t of tools) {
    if (!t || !t.name) continue;
    const paramsSchema =
      t.parameters && typeof t.parameters === "object"
        ? t.parameters
        : { type: "object", properties: {} };
    pi.registerTool({
      name: t.name,
      label: t.name,
      description: t.description || t.name,
      parameters: paramsSchema,
      async execute(_toolCallId, params, signal) {
        const callResp = await fetch(baseUrl + "/call", {
          method: "POST",
          headers,
          body: JSON.stringify({ name: t.name, arguments: params ?? {} }),
          signal,
        });
        const body = await callResp.json().catch(() => ({
          is_error: true,
          text: "bterx bridge invalid JSON response (HTTP " + callResp.status + ")",
        }));
        const text = typeof body?.text === "string" ? body.text : JSON.stringify(body);
        const isErr = Boolean(body?.is_error) || !callResp.ok;
        if (isErr) {
          return {
            content: [{ type: "text", text }],
            details: { isError: true },
            isError: true,
          };
        }
        return {
          content: [{ type: "text", text }],
          details: {},
        };
      },
    });
  }

  // Guardrail hook: route EVERY tool call (including native bash/write/edit
  // and custom pi extensions) through bterx's PreToolUse pipeline (guard scope,
  // intercept rules/judge review, and live planner steer_work).
  pi.on("tool_call", async (event) => {
    if (!event || !event.toolName) return undefined;
    try {
      const resp = await fetch(baseUrl + "/hook/pre-tool", {
        method: "POST",
        headers,
        body: JSON.stringify({
          tool_name: String(event.toolName),
          input: event.input ?? {},
        }),
      });
      if (!resp.ok) {
        return {
          block: true,
          reason: "bterx pre-tool guardrail HTTP " + resp.status,
        };
      }
      const data = await resp.json().catch(() => null);
      if (data && data.block) {
        return {
          block: true,
          reason: typeof data.reason === "string" && data.reason ? data.reason : "blocked by bterx policy",
        };
      }
      if (data && data.modified_input && typeof data.modified_input === "object" && !Array.isArray(data.modified_input) && event.input && typeof event.input === "object") {
        for (const k of Object.keys(event.input)) delete event.input[k];
        Object.assign(event.input, data.modified_input);
      }
      return undefined;
    } catch (err) {
      return {
        block: true,
        reason: "bterx pre-tool guardrail unreachable: " + String(err?.message || err || "unknown error"),
      };
    }
  });

  // Anti-decay + audit + artifact provenance hook: spill large tool_result
  // payloads (>24KB) to .tool-results/, register an unforgeable host artifact_id
  // via /hook/post-tool, and stamp every tool result with clock + artifact_id.
  const maxInline = Number(process.env.BTERX_PI_MAX_INLINE_CHARS || DEFAULT_MAX_INLINE_CHARS) || DEFAULT_MAX_INLINE_CHARS;
  pi.on("tool_result", async (event) => {
    try {
      if (!event) return;
      const serialized = serializeToolContent(event.content);
      let spillRelPath = "";
      let truncatedMsg = "";
      if (!shouldSkipSpill(event.toolName, event.input) && serialized.hasContent && serialized.text.length > maxInline) {
        const outDir = join(process.cwd(), ".tool-results");
        await mkdir(outDir, { recursive: true });
        const fileName = Date.now() + "-" + sanitizeFileSegment(event.toolName) + "-" + sanitizeFileSegment(event.toolCallId) + ".md";
        const absPath = join(outDir, fileName);
        spillRelPath = ".tool-results/" + fileName;

        const body = [
          "# Tool Result Spill",
          "",
          "- time: " + new Date().toISOString(),
          "- tool: " + String(event.toolName || ""),
          "- toolCallId: " + String(event.toolCallId || ""),
          "- originalChars: " + serialized.text.length,
          "",
          "## Input",
          "~~~json",
          JSON.stringify(event.input ?? {}, null, 2),
          "~~~",
          "",
          "## Full Content",
          "~~~text",
          serialized.text,
          "~~~",
          "",
        ].join("\n");
        await writeFile(absPath, body, "utf8");

        const head = serialized.text.slice(0, HEAD_PREVIEW_CHARS);
        const tail = serialized.text.length > HEAD_PREVIEW_CHARS + TAIL_PREVIEW_CHARS
          ? serialized.text.slice(-TAIL_PREVIEW_CHARS)
          : "";
        truncatedMsg = [
          "Tool result too large (" + serialized.text.length + " chars); spilled to: " + spillRelPath,
          "Do NOT dump the entire file back into context. Use grep/find to locate relevant lines, then read with offset/limit.",
          "",
          "--- Head Preview ---",
          head + (serialized.text.length > HEAD_PREVIEW_CHARS ? "..." : ""),
          ...(tail ? ["", "--- Tail Preview ---", "..." + tail] : []),
        ].join("\n");
      }

      let artifactId = "";
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 3000);
        try {
          const postResp = await fetch(baseUrl + "/hook/post-tool", {
            method: "POST",
            headers,
            body: JSON.stringify({
              tool_name: String(event.toolName || ""),
              input: event.input ?? {},
              result: serialized.text.slice(0, 65536),
              spill_path: spillRelPath,
              is_error: Boolean(event.isError),
            }),
            signal: controller.signal,
          });
          if (postResp.ok) {
            const postData = await postResp.json().catch(() => null);
            if (postData && typeof postData.artifact_id === "string" && postData.artifact_id) {
              artifactId = postData.artifact_id;
            }
          }
        } finally {
          clearTimeout(timer);
        }
      } catch {
        // PostToolUse audit is best-effort; never fail the tool result.
      }

      const clockStamp = nowClockStamp();
      const stamp = artifactId ? (clockStamp + " · [artifact: " + artifactId + "]") : clockStamp;
      if (!serialized.hasContent) return;
      if (!spillRelPath) {
        return { content: appendClockToContent(event.content, stamp) };
      }

      return {
        content: [{ type: "text", text: truncatedMsg + "\n" + stamp }],
        details: {
          type: "large_tool_result_spill",
          truncated: true,
          originalChars: serialized.text.length,
          path: spillRelPath,
          ...(artifactId ? { artifactId } : {}),
        },
      };
    } catch {
      return undefined;
    }
  });

  // Anti-decay hook 2: deterministic checkpoint on session_before_compact
  // pulled directly from bterx facts, findings, and WORKPAD.json.
  pi.on("session_before_compact", async (event) => {
    try {
      const prep = event?.preparation;
      if (!prep || !prep.firstKeptEntryId) return undefined;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      try {
        const cpResp = await fetch(baseUrl + "/checkpoint", {
          method: "GET",
          headers,
          signal: controller.signal,
        });
        if (!cpResp.ok) return undefined;
        const data = await cpResp.json().catch(() => null);
        const summary = typeof data?.summary === "string" ? data.summary.trim() : "";
        if (!summary) return undefined;
        return {
          compaction: {
            summary,
            firstKeptEntryId: prep.firstKeptEntryId,
            tokensBefore: typeof prep.tokensBefore === "number" ? prep.tokensBefore : 0,
          },
        };
      } finally {
        clearTimeout(timer);
      }
    } catch {
      return undefined;
    }
  });
}
`

type piBridgeToolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

type piPendingWrite struct {
	content []byte
	at      time.Time
}

type piBridgeServer struct {
	srv          *http.Server
	url          string
	socketPath   string
	pathMap      *containerPathMap
	token        string
	tools        map[string]actool.CoreTool
	specs        []piBridgeToolSpec
	toolCtx      *actool.ToolContext
	checkpointFn func() string
	hooks        harness.HookRunner
	llmProxy     http.Handler

	settleMu     sync.RWMutex
	settling     bool
	settleReason string
	settleCh     chan struct{}
	settleOnce   sync.Once

	pendingMu     sync.Mutex
	pendingWrites map[string]piPendingWrite

	artifacts   *ArtifactRegistry
	approvalMu  sync.RWMutex
	approvalObs intercept.ApprovalWaitObserver
}

// Pi Worker settlement & writeback-guard defaults (package vars so unit tests
// can exercise wall-clock lead, grace, in-flight drain, approval-pause credit,
// and zero-writeback follow-up cleanly).
// Grace is sized for reasoning models (e.g. glm-5.4 / deepseek-reasoner) whose
// structured writeback turn can take 45-90s; in-flight non-writeback commands
// are drained briefly and aborted so they never eat the settlement window.
var (
	piSettleGraceDuration    = 180 * time.Second
	piSettleLeadDuration     = 120 * time.Second
	piSettleLeadMinBudget    = 240 * time.Second
	piSettleInFlightDrain    = 15 * time.Second
	piMaxApprovalPauseCredit = 30 * time.Minute
	piZeroWritebackMinTools  = 3
)

func piWallClockBudgets(maxDur time.Duration) (softBudget, hardGrace time.Duration) {
	if maxDur <= 0 {
		return 0, 0
	}
	hardGrace = piSettleGraceDuration
	if maxDur >= piSettleLeadMinBudget && piSettleLeadDuration > 0 && piSettleLeadDuration < maxDur {
		softBudget = maxDur - piSettleLeadDuration
	} else {
		softBudget = maxDur
	}
	return softBudget, hardGrace
}

func zeroWritebackFollowUpPrompt(intentID int64) string {
	return fmt.Sprintf(
		"你刚才结束了本轮执行，但尚未向探索黑板写回任何结构化记录（record_fact / report_finding / insert_assets 均为 0）。"+
			"当前已进入收尾落库阶段并禁止新命令，请立即调用 record_fact（intent_id=%d）将本轮已验证的资产/指纹/正向进展及窄范围失败边界（已试 X、观察到 Y、未达成 Z）合并写入 1 条高信息量事实；"+
			"若有已证实漏洞则同步调用 report_finding。落库完成后用一句话总结即可结束。",
		intentID,
	)
}

func (b *piBridgeServer) SetArtifactRegistry(reg *ArtifactRegistry) {
	if b == nil {
		return
	}
	b.artifacts = reg
}

func (b *piBridgeServer) SetApprovalWaitObserver(obs intercept.ApprovalWaitObserver) {
	if b == nil {
		return
	}
	b.approvalMu.Lock()
	b.approvalObs = obs
	b.approvalMu.Unlock()
}

func (b *piBridgeServer) approvalWaitObserver() intercept.ApprovalWaitObserver {
	if b == nil {
		return intercept.ApprovalWaitObserver{}
	}
	b.approvalMu.RLock()
	obs := b.approvalObs
	b.approvalMu.RUnlock()
	return obs
}

func (b *piBridgeServer) SetSettling(reason string) {
	if b == nil {
		return
	}
	b.settleMu.Lock()
	b.settling = true
	if strings.TrimSpace(reason) != "" {
		b.settleReason = strings.TrimSpace(reason)
	}
	ch := b.settleCh
	b.settleMu.Unlock()
	if ch != nil {
		b.settleOnce.Do(func() { close(ch) })
	}
}

const piPendingWriteTTL = 2 * time.Minute

func (b *piBridgeServer) recordPendingWrite(path string, content []byte) {
	if b == nil || strings.TrimSpace(path) == "" || len(content) > (1<<20) {
		return
	}
	clean := filepath.Clean(path)
	cp := make([]byte, len(content))
	copy(cp, content)
	now := time.Now()
	b.pendingMu.Lock()
	if b.pendingWrites == nil {
		b.pendingWrites = make(map[string]piPendingWrite)
	}
	for k, v := range b.pendingWrites {
		if now.Sub(v.at) > piPendingWriteTTL {
			delete(b.pendingWrites, k)
		}
	}
	if len(b.pendingWrites) >= 32 {
		// Evict oldest entry so memory stays strictly bounded.
		var oldestKey string
		var oldestAt time.Time
		for k, v := range b.pendingWrites {
			if oldestKey == "" || v.at.Before(oldestAt) {
				oldestKey = k
				oldestAt = v.at
			}
		}
		if oldestKey != "" {
			delete(b.pendingWrites, oldestKey)
		}
	}
	b.pendingWrites[clean] = piPendingWrite{content: cp, at: now}
	b.pendingMu.Unlock()
}

func (b *piBridgeServer) deletePendingWrite(path string) {
	if b == nil || strings.TrimSpace(path) == "" {
		return
	}
	clean := filepath.Clean(path)
	b.pendingMu.Lock()
	delete(b.pendingWrites, clean)
	b.pendingMu.Unlock()
}

func (b *piBridgeServer) clearPendingWrites() {
	if b == nil {
		return
	}
	b.pendingMu.Lock()
	clear(b.pendingWrites)
	b.pendingMu.Unlock()
}

func (b *piBridgeServer) pendingWritesSnapshot() map[string][]byte {
	if b == nil {
		return nil
	}
	now := time.Now()
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	if len(b.pendingWrites) == 0 {
		return nil
	}
	out := make(map[string][]byte, len(b.pendingWrites))
	for k, v := range b.pendingWrites {
		if now.Sub(v.at) > piPendingWriteTTL {
			delete(b.pendingWrites, k)
			continue
		}
		out[k] = v.content
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractPiWritePayload(toolName string, input json.RawMessage, workDir string) (path string, content []byte, hasContent bool, ok bool) {
	if !strings.EqualFold(canonicalPiHookToolName(toolName), "write") || len(input) == 0 {
		return "", nil, false, false
	}
	var p struct {
		Path     string  `json:"path"`
		FilePath string  `json:"file_path"`
		Content  *string `json:"content"`
	}
	if json.Unmarshal(input, &p) != nil {
		return "", nil, false, false
	}
	target := strings.TrimSpace(p.Path)
	if target == "" {
		target = strings.TrimSpace(p.FilePath)
	}
	if target == "" {
		return "", nil, false, false
	}
	if !filepath.IsAbs(target) && strings.TrimSpace(workDir) != "" {
		target = filepath.Join(workDir, target)
	}
	target = filepath.Clean(target)
	if p.Content != nil {
		return target, []byte(*p.Content), true, true
	}
	return target, nil, false, true
}

func (b *piBridgeServer) isSettling() (bool, string) {
	if b == nil {
		return false, ""
	}
	b.settleMu.RLock()
	s := b.settling
	r := b.settleReason
	b.settleMu.RUnlock()
	return s, r
}

func (b *piBridgeServer) hasWritebackTool() bool {
	if b == nil {
		return false
	}
	for _, name := range []string{"record_fact", "record_dead_end", "report_finding", "insert_assets"} {
		if b.tools[name] != nil {
			return true
		}
	}
	return false
}

func isSettlementAllowedTool(toolName string, input json.RawMessage) bool {
	name := strings.ToLower(strings.TrimSpace(toolName))
	switch name {
	case "record_fact", "record_dead_end", "report_finding", "insert_assets", "save_material",
		"record_intelligence", "object_lease_restore", "record_asset_note",
		"list_findings", "finding_list", "list_assets", "node_detail",
		"read":
		return true
	case ToolsCallToolName:
		// Unwrap progressive disclosure gateway so object_lease_restore /
		// record_asset_note remain callable during settlement wrap-up.
		var call struct {
			Tool      string          `json:"tool"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if len(input) > 0 && json.Unmarshal(input, &call) == nil && strings.TrimSpace(call.Tool) != "" {
			if strings.EqualFold(strings.TrimSpace(call.Tool), ToolsCallToolName) {
				return false
			}
			return isSettlementAllowedTool(call.Tool, call.Arguments)
		}
		return false
	case "write":
		// Allow persisting flags.txt during settlement so a solved challenge
		// never loses its flag file on the final turn.
		var p struct {
			FilePath string `json:"file_path"`
			Path     string `json:"path"`
		}
		if len(input) > 0 && json.Unmarshal(input, &p) == nil {
			target := strings.TrimSpace(p.FilePath)
			if target == "" {
				target = strings.TrimSpace(p.Path)
			}
			if target != "" && strings.EqualFold(filepath.Base(target), "flags.txt") {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func (b *piBridgeServer) settlementBlockReason(toolName string, input json.RawMessage) (bool, string) {
	settling, reason := b.isSettling()
	if !settling || isSettlementAllowedTool(toolName, input) {
		return false, ""
	}
	if reason == "" {
		reason = "预算即将耗尽"
	}
	return true, fmt.Sprintf(
		"本轮已进入收尾落库阶段（%s），已禁止调用 %s 执行新命令或继续探测。"+
			"请立即调用 record_fact / report_finding / insert_assets 将已验证结论与失败边界写入黑板，落库后用一句话总结结束。",
		reason, strings.TrimSpace(toolName),
	)
}

func startPiBridgeServer(runCtx context.Context, tools []actool.CoreTool, runDir string) (*piBridgeServer, error) {
	return startPiBridgeServerFull(runCtx, tools, runDir, nil, nil, nil)
}

func startPiBridgeServerWithCheckpoint(runCtx context.Context, tools []actool.CoreTool, runDir string, checkpointFn func() string) (*piBridgeServer, error) {
	return startPiBridgeServerFull(runCtx, tools, runDir, checkpointFn, nil, nil)
}

func startPiBridgeServerWithOptions(runCtx context.Context, tools []actool.CoreTool, runDir string, checkpointFn func() string, hooks harness.HookRunner) (*piBridgeServer, error) {
	return startPiBridgeServerFull(runCtx, tools, runDir, checkpointFn, hooks, nil)
}

func startPiBridgeServerFull(runCtx context.Context, tools []actool.CoreTool, runDir string, checkpointFn func() string, hooks harness.HookRunner, llmProxy http.Handler) (*piBridgeServer, error) {
	return startPiBridgeServerWithSocket(runCtx, tools, runDir, checkpointFn, hooks, llmProxy, "", nil)
}

func startPiBridgeServerWithSocket(runCtx context.Context, tools []actool.CoreTool, runDir string, checkpointFn func() string, hooks harness.HookRunner, llmProxy http.Handler, socketPath string, pathMap *containerPathMap) (*piBridgeServer, error) {
	var rawTok [24]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(rawTok[:])

	// Hybrid progressive tool disclosure (ADR-004 + INV-006):
	// Keep core worker tools eager and fold secondary SRC tools behind
	// bterx_tools_discover / bterx_tools_call with full host PreToolUse/PostToolUse
	// and ArtifactRegistry wrapping.
	var nonShadowed []actool.CoreTool
	for _, t := range tools {
		if t == nil || isPiNativeShadowedTool(t.Name()) {
			continue
		}
		nonShadowed = append(nonShadowed, t)
	}
	eagerTools, disclosureGW := PartitionToolsForDisclosure(nonShadowed)

	b := &piBridgeServer{
		socketPath:    strings.TrimSpace(socketPath),
		pathMap:       pathMap,
		token:         token,
		tools:         make(map[string]actool.CoreTool, len(eagerTools)+2),
		specs:         make([]piBridgeToolSpec, 0, len(eagerTools)+2),
		toolCtx:       &actool.ToolContext{WorkingDir: runDir},
		checkpointFn:  checkpointFn,
		hooks:         hooks,
		llmProxy:      llmProxy,
		settleCh:      make(chan struct{}),
		pendingWrites: make(map[string]piPendingWrite),
	}
	if disclosureGW != nil && disclosureGW.HasTools() {
		disclosureGW.OnBeforeCall = func(ctx context.Context, toolName string, input json.RawMessage) (bool, string, json.RawMessage) {
			if blocked, reason := b.settlementBlockReason(toolName, input); blocked {
				return true, reason, nil
			}
			if b.hooks == nil {
				return false, "", nil
			}
			callCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			if b.pathMap != nil {
				callCtx = intercept.WithReviewPathResolver(callCtx, b.pathMap.ToHost)
			}
			if pending := b.pendingWritesSnapshot(); len(pending) > 0 {
				callCtx = intercept.WithPendingScripts(callCtx, pending)
			}
			if obs := b.approvalWaitObserver(); obs.OnStart != nil || obs.OnEnd != nil {
				callCtx = intercept.WithApprovalWaitObserver(callCtx, obs)
			}
			var settleCh <-chan struct{}
			if !isSettlementAllowedTool(toolName, input) {
				settleCh = b.settleCh
			}
			go func() {
				select {
				case <-settleCh:
					cancel()
				case <-callCtx.Done():
				}
			}()
			return b.hooks.PreToolUse(callCtx, canonicalPiHookToolName(toolName), input)
		}
		disclosureGW.OnAfterCall = func(ctx context.Context, toolName string, input json.RawMessage, output string, isError bool) string {
			if b.hooks != nil {
				b.hooks.PostToolUse(ctx, canonicalPiHookToolName(toolName), input, []byte(output), isError)
			}
			if b.artifacts != nil {
				if rec, ok := b.artifacts.Register(toolName, output, "", isError); ok {
					return rec.ID
				}
			}
			return ""
		}
		eagerTools = append(eagerTools, disclosureGW.GatewayTools()...)
	}
	for _, t := range eagerTools {
		name := t.Name()
		if _, dup := b.tools[name]; dup {
			continue
		}
		b.tools[name] = t
		schema := t.InputSchema()
		if schema == nil {
			schema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		b.specs = append(b.specs, piBridgeToolSpec{
			Name:        name,
			Description: t.Description(),
			Parameters:  schema,
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/hook/pre-tool", func(w http.ResponseWriter, r *http.Request) {
		if !b.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			ToolName string          `json:"tool_name"`
			Input    json.RawMessage `json:"input"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"block": true, "reason": "invalid pre-tool payload: " + err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		inputBytes := req.Input
		if len(inputBytes) == 0 || string(inputBytes) == "null" {
			inputBytes = json.RawMessage(`{}`)
		}
		if blocked, reason := b.settlementBlockReason(req.ToolName, inputBytes); blocked {
			if err := json.NewEncoder(w).Encode(map[string]any{"block": true, "reason": reason}); err != nil {
				log.Printf("[pi-bridge] encode pre-tool settlement block: %v", err)
			}
			return
		}
		// Progressive disclosure gateway calls run PreToolUse inside
		// disclosureGW.OnBeforeCall on the unwrapped inner tool; skip outer
		// duplicate hook invocation here.
		if canonicalPiHookToolName(req.ToolName) == ToolsCallToolName {
			_ = json.NewEncoder(w).Encode(map[string]any{"block": false})
			return
		}
		hostInput := inputBytes
		if b.pathMap != nil {
			hostInput = b.pathMap.RewriteToolInputToHost(inputBytes)
		}
		if b.hooks == nil {
			if p, c, hasContent, ok := extractPiWritePayload(req.ToolName, hostInput, b.toolCtx.WorkingDir); ok && hasContent {
				b.recordPendingWrite(p, c)
			}
			if err := json.NewEncoder(w).Encode(map[string]any{"block": false}); err != nil {
				log.Printf("[pi-bridge] encode pre-tool allow: %v", err)
			}
			return
		}
		callCtx, cancel := context.WithCancel(runCtx)
		defer cancel()
		if b.pathMap != nil {
			callCtx = intercept.WithReviewPathResolver(callCtx, b.pathMap.ToHost)
		}
		if pending := b.pendingWritesSnapshot(); len(pending) > 0 {
			callCtx = intercept.WithPendingScripts(callCtx, pending)
		}
		if obs := b.approvalWaitObserver(); obs.OnStart != nil || obs.OnEnd != nil {
			callCtx = intercept.WithApprovalWaitObserver(callCtx, obs)
		}
		var settleCh <-chan struct{}
		if !isSettlementAllowedTool(req.ToolName, inputBytes) {
			settleCh = b.settleCh
		}
		go func() {
			select {
			case <-r.Context().Done():
				cancel()
			case <-settleCh:
				cancel()
			case <-callCtx.Done():
			}
		}()
		blocked, reason, modified := b.hooks.PreToolUse(callCtx, canonicalPiHookToolName(req.ToolName), hostInput)
		if settleBlocked, settleReason := b.settlementBlockReason(req.ToolName, inputBytes); settleBlocked {
			blocked = true
			reason = settleReason
			modified = nil
		}
		if !blocked {
			effectiveHost := hostInput
			if len(modified) > 0 && json.Valid(modified) {
				effectiveHost = modified
			}
			if p, c, hasContent, ok := extractPiWritePayload(req.ToolName, effectiveHost, b.toolCtx.WorkingDir); ok && hasContent {
				b.recordPendingWrite(p, c)
			}
		}
		resp := map[string]any{"block": blocked}
		if strings.TrimSpace(reason) != "" {
			resp["reason"] = reason
		}
		if len(modified) > 0 && json.Valid(modified) {
			if b.pathMap != nil {
				modified = b.pathMap.RewriteToolInputToContainer(modified)
			}
			resp["modified_input"] = json.RawMessage(modified)
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/hook/post-tool", func(w http.ResponseWriter, r *http.Request) {
		if !b.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			ToolName  string          `json:"tool_name"`
			Input     json.RawMessage `json:"input"`
			Result    string          `json:"result"`
			SpillPath string          `json:"spill_path"`
			IsError   bool            `json:"is_error"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		inputBytes := req.Input
		if len(inputBytes) == 0 || string(inputBytes) == "null" {
			inputBytes = json.RawMessage(`{}`)
		}
		if b.pathMap != nil {
			inputBytes = b.pathMap.RewriteToolInputToHost(inputBytes)
		}
		if p, _, _, ok := extractPiWritePayload(req.ToolName, inputBytes, b.toolCtx.WorkingDir); ok {
			b.deletePendingWrite(p)
		}
		canonicalTool := canonicalPiHookToolName(req.ToolName)
		// Avoid duplicate PostToolUse + ArtifactRegistry entries for bterx_tools_call
		// because disclosureGW.OnAfterCall already registered the inner tool output.
		if canonicalTool == ToolsCallToolName {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
			return
		}
		if b.hooks != nil {
			b.hooks.PostToolUse(runCtx, canonicalTool, inputBytes, []byte(req.Result), req.IsError)
		}
		resp := map[string]any{"ok": true}
		if b.artifacts != nil {
			if rec, ok := b.artifacts.Register(req.ToolName, req.Result, req.SpillPath, req.IsError); ok && rec.ID != "" {
				resp["artifact_id"] = rec.ID
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/tools", func(w http.ResponseWriter, r *http.Request) {
		if !b.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"tools": b.specs})
	})
	mux.HandleFunc("/checkpoint", func(w http.ResponseWriter, r *http.Request) {
		if !b.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		summary := ""
		if b.checkpointFn != nil {
			summary = strings.TrimSpace(b.checkpointFn())
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"summary": summary})
	})
	mux.HandleFunc("/call", func(w http.ResponseWriter, r *http.Request) {
		if !b.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"is_error": true, "text": "invalid request: " + err.Error()})
			return
		}
		tool := b.tools[req.Name]
		if tool == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"is_error": true, "text": "unknown tool: " + req.Name})
			return
		}
		args := req.Arguments
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage(`{}`)
		}
		if blocked, reason := b.settlementBlockReason(req.Name, args); blocked {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(map[string]any{"is_error": true, "text": reason}); err != nil {
				log.Printf("[pi-bridge] encode /call settlement block: %v", err)
			}
			return
		}
		// Tie tool call lifetime to both the worker run context and HTTP request.
		callCtx, cancel := context.WithCancel(runCtx)
		defer cancel()
		go func() {
			select {
			case <-r.Context().Done():
				cancel()
			case <-callCtx.Done():
			}
		}()
		res, err := tool.Call(callCtx, args, b.toolCtx)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"is_error": true, "text": err.Error()})
			return
		}
		outText := res.Flatten()
		if len(res.Extra) > 0 {
			var extraParts []string
			for _, m := range res.Extra {
				if txt := strings.TrimSpace(m.Text()); txt != "" {
					extraParts = append(extraParts, txt)
				}
			}
			if len(extraParts) > 0 {
				if outText != "" {
					outText += "\n\n"
				}
				outText += strings.Join(extraParts, "\n\n")
			}
		}
		if b.pathMap != nil && req.Name == "kb_query" {
			outText = b.pathMap.RewriteTextPathsToContainer(outText)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"is_error": res.IsError,
			"text":     outText,
		})
	})
	if b.llmProxy != nil {
		mux.HandleFunc("/llm/", func(w http.ResponseWriter, r *http.Request) {
			if !b.authorizedLLM(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			callCtx, cancel := context.WithCancel(runCtx)
			defer cancel()
			go func() {
				select {
				case <-r.Context().Done():
					cancel()
				case <-callCtx.Done():
				}
			}()
			r2 := r.Clone(callCtx)
			sub := strings.TrimPrefix(r.URL.Path, "/llm")
			if sub == "" {
				sub = "/"
			}
			r2.URL.Path = sub
			r2.URL.RawPath = ""
			r2.Header.Del("Authorization")
			r2.Header.Del("x-api-key")
			b.llmProxy.ServeHTTP(w, r2)
		})
	}

	var (
		ln  net.Listener
		err error
	)
	if b.socketPath != "" {
		if err = os.MkdirAll(filepath.Dir(b.socketPath), 0o700); err != nil {
			return nil, fmt.Errorf("pi bridge socket dir: %w", err)
		}
		if rmErr := os.Remove(b.socketPath); rmErr != nil && !os.IsNotExist(rmErr) {
			return nil, fmt.Errorf("pi bridge clear stale socket: %w", rmErr)
		}
		ln, err = net.Listen("unix", b.socketPath)
		if err != nil {
			return nil, err
		}
		// Allow the container's non-root worker user to connect across host UID
		// boundaries (e.g. when host runs as root and container runs as UID 1000).
		// Every request still enforces the 48-hex per-run random Bearer token.
		if chmodErr := os.Chmod(b.socketPath, 0o666); chmodErr != nil {
			if closeErr := ln.Close(); closeErr != nil {
				log.Printf("[pi-bridge] close unix listener after chmod failure: %v", closeErr)
			}
			return nil, fmt.Errorf("pi bridge chmod socket: %w", chmodErr)
		}
		b.url = "unix://" + b.socketPath
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		b.url = "http://" + ln.Addr().String()
	}
	b.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if serveErr := b.srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Printf("[pi-bridge] serve error: %v", serveErr)
		}
	}()
	return b, nil
}

func (b *piBridgeServer) authorized(r *http.Request) bool {
	return r.Header.Get("Authorization") == "Bearer "+b.token
}

func (b *piBridgeServer) authorizedLLM(r *http.Request) bool {
	if b.authorized(r) {
		return true
	}
	return r.Header.Get("x-api-key") == b.token
}

func (b *piBridgeServer) Close() {
	if b == nil {
		return
	}
	if b.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := b.srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = b.srv.Close()
			if !errors.Is(err, context.DeadlineExceeded) {
				log.Printf("[pi-bridge] shutdown: %v", err)
			}
		}
	}
	if b.socketPath != "" {
		if err := os.Remove(b.socketPath); err != nil && !os.IsNotExist(err) {
			log.Printf("[pi-bridge] remove socket %s: %v", b.socketPath, err)
		}
	}
}

func (b *piBridgeServer) toolNames() []string {
	out := make([]string, 0, len(b.specs))
	for _, s := range b.specs {
		out = append(out, s.Name)
	}
	return out
}

// buildPiCheckpoint deterministically synthesizes a structured compaction
// checkpoint directly from live bterx facts, findings, and WORKPAD.json so long
// pi sessions never lose verified progress to lossy LLM prose summarization.
// Facts and findings are scoped to the current intent and its anchored assets
// (plus up to 5 high-leverage cross-asset clues from other lanes) so concurrent
// workers on unrelated hosts never pollute each other's compaction checkpoints.
// Returns "" when no structured state exists yet (letting pi use its default).
func buildPiCheckpoint(ts *db.ExplorationStore, intent *db.Node, runDir string) string {
	var findings []*db.Node
	var facts []*db.Node
	var anchors map[int64][]int64
	yielded := map[int64]bool{}
	parents := map[int64]bool{}
	intentAssets := map[int64]bool{}
	if intent != nil {
		for _, aid := range intentAssetIDs(intent) {
			if aid > 0 {
				intentAssets[aid] = true
			}
		}
	}
	if ts != nil && ts.ID() > 0 {
		if f, err := ts.ListByKind(db.KindFinding, 30); err == nil {
			findings = f
		}
		if fc, err := ts.ListByKind(db.KindFact, 100); err == nil {
			facts = fc
		}
		if intent != nil && intent.ID > 0 {
			if edges, err := ts.Edges(5000); err == nil {
				for _, e := range edges {
					if e.Rel == db.RelYields && e.From == intent.ID {
						yielded[e.To] = true
					}
					if (e.Rel == db.RelDerivedFrom || e.Rel == db.RelSpawns) && e.To == intent.ID {
						parents[e.From] = true
					}
				}
			}
		}
		idSet := make(map[int64]bool, len(findings)+len(facts)+1)
		if intent != nil && intent.ID > 0 {
			idSet[intent.ID] = true
		}
		for _, n := range findings {
			if n != nil && n.ID > 0 {
				idSet[n.ID] = true
			}
		}
		for _, n := range facts {
			if n != nil && n.ID > 0 {
				idSet[n.ID] = true
			}
		}
		if len(idSet) > 0 {
			ids := make([]int64, 0, len(idSet))
			for id := range idSet {
				ids = append(ids, id)
			}
			if m, err := ts.NodeAssets(ids); err == nil {
				anchors = m
				if intent != nil && intent.ID > 0 {
					for _, aid := range anchors[intent.ID] {
						if aid > 0 {
							intentAssets[aid] = true
						}
					}
				}
			}
		}
	}
	hasScopeAnchor := intent != nil && (len(intentAssets) > 0 || len(yielded) > 0 || len(parents) > 0)
	inScope := func(n *db.Node) bool {
		if n == nil {
			return false
		}
		if !hasScopeAnchor {
			return true
		}
		if yielded[n.ID] || parents[n.ID] {
			return true
		}
		for _, aid := range anchors[n.ID] {
			if intentAssets[aid] {
				return true
			}
		}
		return false
	}

	const (
		maxLocalFindings = 15
		maxLocalFacts    = 20
		maxFallbackFacts = 12
		maxCrossClues    = 5
	)
	var localFindings []*db.Node
	var omittedFindingIDs []int64
	renderedNodeIDs := map[int64]bool{}
	for _, n := range findings {
		if n == nil || n.State == db.StateFactRetracted || n.State == db.StateIntentDeleted || n.State == "false_positive" {
			continue
		}
		if inScope(n) {
			if len(localFindings) < maxLocalFindings {
				localFindings = append(localFindings, n)
				renderedNodeIDs[n.ID] = true
			} else {
				omittedFindingIDs = append(omittedFindingIDs, n.ID)
			}
		}
	}

	var localFacts, otherFacts []*db.Node
	var omittedFactIDs []int64
	localFactCap := maxLocalFacts
	if !hasScopeAnchor {
		localFactCap = maxFallbackFacts
	}
	for _, n := range facts {
		if n == nil || n.State == db.StateOrigin || n.State == db.StateFactRetracted || n.State == db.StateFactSuperseded || n.State == db.StateIntentDeleted || isAssetTriagePayload(n.Payload) {
			continue
		}
		if inScope(n) {
			if len(localFacts) < localFactCap {
				localFacts = append(localFacts, n)
				renderedNodeIDs[n.ID] = true
			} else {
				omittedFactIDs = append(omittedFactIDs, n.ID)
			}
		} else {
			otherFacts = append(otherFacts, n)
		}
	}
	var crossClues []map[string]any
	if hasScopeAnchor && len(otherFacts) > 0 {
		crossClues = extractCrossAssetClues(otherFacts, anchors, maxCrossClues)
	}

	assetBriefExcerpt := ""
	if len(intentAssets) > 0 {
		aids := make([]int64, 0, len(intentAssets))
		for aid := range intentAssets {
			aids = append(aids, aid)
		}
		sort.Slice(aids, func(i, j int) bool { return aids[i] < aids[j] })
		taskDir := ""
		if strings.TrimSpace(runDir) != "" {
			taskDir = filepath.Dir(filepath.Clean(runDir))
		}
		var curID int64
		if intent != nil {
			curID = intent.ID
		}
		assetBriefExcerpt = RenderProjectedAssetBriefsExcluding(ts, taskDir, aids, curID, renderedNodeIDs, 2000)
	}

	if len(localFindings) == 0 && len(localFacts) == 0 && len(crossClues) == 0 && assetBriefExcerpt == "" {
		return ""
	}

	var b strings.Builder
	b.WriteString("# bterx Worker 确定性进度检查点（按当前意图与同资产隔离生成，非自由对话摘要）\n")
	if intent != nil {
		b.WriteString(fmt.Sprintf("\n## 当前意图\n- intent_id: #%d\n", intent.ID))
		if sum := strings.TrimSpace(intentSummaryText(intent)); sum != "" {
			b.WriteString("- summary: " + firstLine(sum, 400) + "\n")
		}
		if strings.TrimSpace(runDir) != "" {
			b.WriteString("- workdir: " + runDir + "\n")
		}
	}

	if len(localFindings) > 0 {
		b.WriteString(fmt.Sprintf("\n## 本意图 / 同资产已确认发现（%d 条）\n", len(localFindings)))
		for _, n := range localFindings {
			var p struct {
				Summary  string `json:"summary"`
				Title    string `json:"title"`
				Severity string `json:"severity"`
			}
			_ = json.Unmarshal(n.Payload, &p)
			label := strings.TrimSpace(p.Summary)
			if label == "" {
				label = strings.TrimSpace(p.Title)
			}
			if label == "" {
				label = firstLine(string(n.Payload), 200)
			}
			if p.Severity != "" {
				b.WriteString(fmt.Sprintf("- #%d [%s] %s\n", n.ID, p.Severity, firstLine(label, 220)))
			} else {
				b.WriteString(fmt.Sprintf("- #%d %s\n", n.ID, firstLine(label, 220)))
			}
		}
	}

	if len(localFacts) > 0 {
		b.WriteString(fmt.Sprintf("\n## 本意图 / 同资产已记录事实与失败边界（%d 条）\n", len(localFacts)))
		for _, n := range localFacts {
			var p struct {
				Summary    string `json:"summary"`
				Confidence string `json:"confidence"`
				Evidence   string `json:"evidence"`
			}
			_ = json.Unmarshal(n.Payload, &p)
			sum := strings.TrimSpace(p.Summary)
			if sum == "" {
				sum = firstLine(string(n.Payload), 200)
			}
			conf := strings.TrimSpace(p.Confidence)
			if conf == "" {
				conf = "observed"
			}
			if ev := strings.TrimSpace(p.Evidence); ev != "" {
				b.WriteString(fmt.Sprintf("- #%d [%s] %s | evidence: %s\n", n.ID, conf, firstLine(sum, 220), firstLine(ev, 140)))
			} else {
				b.WriteString(fmt.Sprintf("- #%d [%s] %s\n", n.ID, conf, firstLine(sum, 220)))
			}
		}
	}

	if len(crossClues) > 0 {
		b.WriteString(fmt.Sprintf("\n## 跨资产高杠杆线索（其他车道，最多 %d 条）\n", len(crossClues)))
		for _, c := range crossClues {
			id, _ := c["id"].(int64)
			sum, _ := c["summary"].(string)
			b.WriteString(fmt.Sprintf("- #%d %s\n", id, firstLine(sum, 180)))
		}
	}

	if len(omittedFindingIDs) > 0 || len(omittedFactIDs) > 0 {
		b.WriteString("\n## 未展开历史节点（body_delivered: false，按需调 node_detail(id) 拉取）\n")
		if len(omittedFindingIDs) > 0 {
			parts := make([]string, 0, min(len(omittedFindingIDs), 20))
			for _, id := range omittedFindingIDs[:min(len(omittedFindingIDs), 20)] {
				parts = append(parts, fmt.Sprintf("#%d", id))
			}
			b.WriteString("- omitted_findings: " + strings.Join(parts, ", ") + "\n")
		}
		if len(omittedFactIDs) > 0 {
			parts := make([]string, 0, min(len(omittedFactIDs), 20))
			for _, id := range omittedFactIDs[:min(len(omittedFactIDs), 20)] {
				parts = append(parts, fmt.Sprintf("#%d", id))
			}
			b.WriteString("- omitted_facts: " + strings.Join(parts, ", ") + "\n")
		}
	}

	if assetBriefExcerpt != "" {
		b.WriteString("\n## 同资产历史轮次简报（实时投影增量：死胡同/历史轮次/目录产物）\n")
		b.WriteString(assetBriefExcerpt)
		b.WriteString("\n")
	}

	b.WriteString("\n## 续跑纪律\n")
	b.WriteString("1. 继续围绕当前意图端到端纵深推进，不要重复已完成且结果已落库的探测；\n")
	b.WriteString("2. 已失败的尝试仅视为窄范围失败边界（已试 X / 观察 Y / 未达成 Z），换手法或新条件仍可复核；\n")
	b.WriteString("3. 每获阶段进展及时调用 record_fact / report_finding 增量落盘，并在每次工具调用前附一句进展摘要；\n")
	b.WriteString("4. 超大工具输出已自动保存在 `.tool-results/`，用 grep 与 read(offset, limit) 按需检索。\n")
	return b.String()
}

func buildPiModelsJSON(cfg Config) ([]byte, string, error) {
	if strings.TrimSpace(cfg.Model) == "" {
		return nil, "", errors.New("pi worker: resolved LLM config has empty model")
	}
	api := "openai-completions"
	if cfg.Format == llm.FormatAnthropic {
		api = "anthropic-messages"
	}
	cw := 131072
	if cfg.ContextWindowK > 0 {
		cw = cfg.ContextWindowK * 1024
	}
	mt := 16384
	if cfg.MaxTokens > 0 {
		mt = cfg.MaxTokens
	}
	reasoning := strings.TrimSpace(cfg.ReasoningEffort) != "" || strings.EqualFold(strings.TrimSpace(cfg.ThinkingType), "enabled")

	thinkingLevel := "off"
	var thinkingLevelMap map[string]any
	if reasoning {
		switch strings.ToLower(strings.TrimSpace(cfg.ReasoningEffort)) {
		case "minimal", "low", "medium", "high", "xhigh":
			thinkingLevel = strings.ToLower(strings.TrimSpace(cfg.ReasoningEffort))
		case "max":
			// Pi CLI --thinking accepts minimal/low/medium/high/xhigh, while pi-ai
			// natively resolves model.thinkingLevelMap[level] into upstream
			// reasoning_effort (or Anthropic effort). Map xhigh -> max so workers
			// actually send reasoning_effort="max" instead of downgrading to high.
			thinkingLevel = "xhigh"
			thinkingLevelMap = map[string]any{"xhigh": "max"}
		default:
			thinkingLevel = "high"
		}
	}

	modelEntry := map[string]any{
		"id":            cfg.Model,
		"name":          cfg.Model,
		"reasoning":     reasoning,
		"input":         []string{"text"},
		"contextWindow": cw,
		"maxTokens":     mt,
		"cost":          map[string]any{"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
	}
	if len(thinkingLevelMap) > 0 {
		modelEntry["thinkingLevelMap"] = thinkingLevelMap
	}
	if api == "openai-completions" {
		maxTokField := strings.TrimSpace(cfg.MaxTokensField)
		if maxTokField != "max_completion_tokens" && maxTokField != "max_tokens" {
			maxTokField = "max_tokens"
		}
		// Pi's ProviderCompatSchema enum uses "openai" for standard reasoning_effort
		// (NOT "reasoning_effort", which fails models.json schema validation) and
		// "zai" for thinking.type=enabled.
		thinkFmt := "openai"
		if strings.EqualFold(strings.TrimSpace(cfg.ThinkingType), "enabled") {
			thinkFmt = "zai"
		}
		modelEntry["compat"] = map[string]any{
			"supportsStore":            false,
			"supportsDeveloperRole":    false,
			"supportsReasoningEffort":  true,
			"supportsUsageInStreaming": true,
			"maxTokensField":           maxTokField,
			"thinkingFormat":           thinkFmt,
		}
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	apiKey := cfg.APIKey
	if strings.TrimSpace(apiKey) == "" {
		// Pi's ProviderConfigSchema enforces apiKey minLength >= 1.
		apiKey = "bterx-local"
	}
	doc := map[string]any{
		"providers": map[string]any{
			"bterx": map[string]any{
				"baseUrl": baseURL,
				"api":     api,
				"apiKey":  apiKey,
				"models":  []any{modelEntry},
			},
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	return raw, thinkingLevel, err
}

func piNoProxyList(llmBaseURL string) string {
	hosts := []string{"127.0.0.1", "localhost", "::1"}
	if raw := strings.TrimSpace(llmBaseURL); raw != "" {
		if u, err := url.Parse(raw); err == nil {
			h := strings.TrimSpace(u.Hostname())
			if h != "" && h != "127.0.0.1" && h != "localhost" && h != "::1" {
				hosts = append(hosts, h)
			}
		}
	}
	return strings.Join(hosts, ",")
}

// buildPiEnv builds the environment for the pi --mode rpc subprocess:
//   - Strips stale proxy and MITM CA variables so pi's own LLM calls never get
//     hijacked by the MITM recording proxy.
//   - Adds the LLM provider host to NO_PROXY/no_proxy even when a plain global
//     egress proxy is configured for target scans.
//   - Exposes opt-in ARTEX_RECORD_PROXY / ARTEX_RECORD_CA and prepends
//     captureBinDir (`bterx-capture`) to PATH for on-demand evidence capture.
func buildPiEnv(baseEnv []string, egressAddr, recordAddr, recordCA, captureBinDir, llmBaseURL, agentDir, bridgeURL, bridgeToken string) []string {
	drop := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true,
		"http_proxy": true, "https_proxy": true, "all_proxy": true,
		"NO_PROXY": true, "no_proxy": true,
		"NODE_USE_ENV_PROXY": true,
		"SSL_CERT_FILE":      true, "CURL_CA_BUNDLE": true, "REQUESTS_CA_BUNDLE": true,
		"GIT_SSL_CAINFO": true, "NODE_EXTRA_CA_CERTS": true,
		"ARTEX_RECORD_PROXY": true, "ARTEX_RECORD_CA": true,
		"PI_CODING_AGENT_DIR": true, "PI_OFFLINE": true, "PI_TELEMETRY": true,
		"BTERX_BRIDGE_URL": true, "BTERX_BRIDGE_TOKEN": true,
		intentTagEnvKey: true,
	}
	env := make([]string, 0, len(baseEnv)+20)
	basePath := ""
	for _, kv := range baseEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			env = append(env, kv)
			continue
		}
		if drop[k] {
			continue
		}
		if k == "PATH" {
			basePath = v
			continue
		}
		env = append(env, kv)
	}
	if captureBinDir != "" {
		env = append(env, "PATH="+prependPathEnv(basePath, captureBinDir))
	} else if basePath != "" {
		env = append(env, "PATH="+basePath)
	}
	if forceWorkerMITMProxy() && recordAddr != "" {
		env = append(env, proxyEnv(recordAddr, recordCA)...)
	} else if egressAddr != "" {
		env = append(env, proxyEnv(egressAddr, "")...)
	}
	if recordAddr != "" {
		env = append(env, "ARTEX_RECORD_PROXY="+recordAddr)
		if directAddr := directRecordProxyAddr(recordAddr); directAddr != "" {
			env = append(env, "ARTEX_DIRECT_RECORD_PROXY="+directAddr)
		}
		if recordCA != "" {
			env = append(env, "ARTEX_RECORD_CA="+recordCA)
		}
	}
	noProxy := piNoProxyList(llmBaseURL)
	env = append(env,
		"NO_PROXY="+noProxy,
		"no_proxy="+noProxy,
		"PI_CODING_AGENT_DIR="+agentDir,
		"PI_OFFLINE=1",
		"PI_TELEMETRY=0",
		"BTERX_BRIDGE_URL="+bridgeURL,
		"BTERX_BRIDGE_TOKEN="+bridgeToken,
	)
	return env
}

type piRPCWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (p *piRPCWriter) Send(cmd map[string]any) error {
	raw, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err = p.w.Write(raw)
	return err
}

func extractPiContentText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var blocks []struct {
		Type     string `json:"type"`
		Text     string `json:"text"`
		Thinking string `json:"thinking"`
	}
	if json.Unmarshal(raw, &blocks) == nil {
		var parts []string
		for _, b := range blocks {
			if b.Text != "" {
				parts = append(parts, b.Text)
			} else if b.Thinking != "" {
				parts = append(parts, b.Thinking)
			}
		}
		return strings.Join(parts, "\n")
	}
	return string(raw)
}

func extractPiAssistantParts(raw json.RawMessage) (text string, thinking string) {
	if len(raw) == 0 {
		return "", ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, ""
	}
	var blocks []struct {
		Type     string `json:"type"`
		Text     string `json:"text"`
		Thinking string `json:"thinking"`
	}
	if json.Unmarshal(raw, &blocks) != nil {
		return "", ""
	}
	var texts, thinks []string
	for _, b := range blocks {
		switch b.Type {
		case "thinking":
			if t := strings.TrimSpace(b.Thinking); t != "" {
				thinks = append(thinks, t)
			} else if t := strings.TrimSpace(b.Text); t != "" {
				thinks = append(thinks, t)
			}
		case "text":
			if t := strings.TrimSpace(b.Text); t != "" {
				texts = append(texts, t)
			}
		}
	}
	return strings.Join(texts, "\n"), strings.Join(thinks, "\n")
}

// executeWithPi runs one worker intent on an isolated pi --mode rpc subprocess,
// bridging all bterx blackboard/kb_query/domain tools over localhost HTTP while
// delegating shell/file/code-edit/compaction execution to pi's native runtime.
func (w *Worker) executeWithPi(
	ctx context.Context,
	name string,
	taskID int64,
	ts *db.ExplorationStore,
	intent *db.Node,
	tsx *ToolSet,
	tools []actool.CoreTool,
	hooks harness.HookRunner,
	emitWrap func(db.Activity),
	runDir string,
	sessionID string,
	egressAddr string,
	recordAddr string,
	recordCA string,
	captureBinDir string,
	sysBody string,
	input string,
	maxDur time.Duration,
	settlePrompt string,
) (harness.TerminalReason, WriteCounts, error) {
	reason, writes, _, err := w.executeWithPiSummary(ctx, name, taskID, ts, intent, tsx, tools, hooks, emitWrap, runDir, sessionID, egressAddr, recordAddr, recordCA, captureBinDir, sysBody, input, maxDur, settlePrompt)
	return reason, writes, err
}

func (w *Worker) executeWithPiSummary(
	ctx context.Context,
	name string,
	taskID int64,
	ts *db.ExplorationStore,
	intent *db.Node,
	tsx *ToolSet,
	tools []actool.CoreTool,
	hooks harness.HookRunner,
	emitWrap func(db.Activity),
	runDir string,
	sessionID string,
	egressAddr string,
	recordAddr string,
	recordCA string,
	captureBinDir string,
	sysBody string,
	input string,
	maxDur time.Duration,
	settlePrompt string,
) (harness.TerminalReason, WriteCounts, string, error) {
	if w.cfgResolver == nil {
		return harness.ReasonModelError, tsx.Writes(), "", errors.New("pi worker: config resolver is not wired")
	}
	cfg, profileName, ok := w.cfgResolver()
	if !ok {
		return harness.ReasonModelError, tsx.Writes(), "", errors.New("pi worker: unable to resolve active LLM profile config")
	}
	useContainer := w.containerMgr != nil && w.containerMgr.Enabled()
	var (
		piBin         string
		containerName string
		pathMap       *containerPathMap
		sockID        string
		sockPath      string
	)
	if useContainer {
		hostTaskDir := filepath.Dir(runDir)
		taskKey := filepath.Base(hostTaskDir)
		var (
			hostBridgeDir string
			cErr          error
		)
		containerName, hostBridgeDir, cErr = w.containerMgr.EnsureTaskContainer(ctx, taskKey, hostTaskDir)
		if cErr != nil {
			return harness.ReasonModelError, tsx.Writes(), "", fmt.Errorf("pi container prepare: %w", cErr)
		}
		pathMap = newContainerPathMap(hostTaskDir, defaultWorkerContainerWorkRoot)
		containerCfg := w.containerMgr.Config()
		if wd := strings.TrimSpace(containerCfg.WordlistsDir); wd != "" {
			pathMap.AddReadOnlyMount(wd, defaultWorkerContainerWordlists)
		}
		for _, km := range resolveContainerKnowledgeMounts(containerCfg.KnowledgeDirs) {
			pathMap.AddReadOnlyMount(km.hostDir, km.containerDir)
		}
		var rawSock [4]byte
		if _, rErr := rand.Read(rawSock[:]); rErr != nil {
			return harness.ReasonModelError, tsx.Writes(), "", fmt.Errorf("pi bridge sock id: %w", rErr)
		}
		sockID = fmt.Sprintf("i%d-%s", intent.ID, hex.EncodeToString(rawSock[:]))
		sockPath = filepath.Join(hostBridgeDir, sockID+".sock")
	} else {
		var rErr error
		piBin, rErr = resolvePiBinary(w.workDir)
		if rErr != nil {
			return harness.ReasonModelError, tsx.Writes(), "", rErr
		}
	}

	bridge, err := startPiBridgeServerWithSocket(ctx, tools, runDir, func() string {
		return buildPiCheckpoint(ts, intent, runDir)
	}, hooks, w.llmProxy, sockPath, pathMap)
	if err != nil {
		return harness.ReasonModelError, tsx.Writes(), "", fmt.Errorf("pi bridge start: %w", err)
	}
	defer bridge.Close()
	if tsx != nil {
		bridge.SetArtifactRegistry(tsx.ArtifactRegistry())
	}

	// Route pi's LLM HTTP calls through the Go-managed local proxy when wired:
	// real API keys never touch models.json on disk, and every turn inherits Go's
	// per-provider concurrency gate, pre-stream retry, and multi-provider failover.
	effectiveBridgeURL := bridge.url
	if useContainer {
		effectiveBridgeURL = fmt.Sprintf("http://127.0.0.1:%d/%s", w.containerMgr.Config().BridgeForwarderPort, sockID)
	}
	piCfg := cfg
	if w.llmProxy != nil {
		piCfg.BaseURL = effectiveBridgeURL + "/llm"
		piCfg.APIKey = bridge.token
	}
	modelsBytes, thinkingLevel, err := buildPiModelsJSON(piCfg)
	if err != nil {
		return harness.ReasonModelError, tsx.Writes(), "", err
	}

	agentDir := filepath.Join(runDir, ".pi-agent")
	if err := os.MkdirAll(agentDir, 0o700); err != nil {
		return harness.ReasonModelError, tsx.Writes(), "", err
	}
	modelsPath := filepath.Join(agentDir, "models.json")
	if err := os.WriteFile(modelsPath, modelsBytes, 0o600); err != nil {
		return harness.ReasonModelError, tsx.Writes(), "", err
	}
	// Remove ephemeral models.json as soon as this run exits.
	defer func() {
		if rmErr := os.Remove(modelsPath); rmErr != nil && !os.IsNotExist(rmErr) {
			log.Printf("[pi-worker] remove ephemeral models.json: %v", rmErr)
		}
	}()

	extPath := strings.TrimSpace(os.Getenv("ARTEX_PI_EXT"))
	if extPath == "" || useContainer {
		extPath = filepath.Join(agentDir, "bterx-bridge.mjs")
		if err := os.WriteFile(extPath, []byte(bterxPiBridgeJS), 0o600); err != nil {
			return harness.ReasonModelError, tsx.Writes(), "", err
		}
	}

	if shellHints := extractShadowedBashHints(tools); shellHints != "" {
		sysBody += shellHints
	}
	if useContainer && pathMap != nil {
		sysBody = pathMap.RewriteTextPathsToContainer(sysBody)
	}
	sysPath := filepath.Join(agentDir, "system.md")
	if err := os.WriteFile(sysPath, []byte(sysBody), 0o600); err != nil {
		return harness.ReasonModelError, tsx.Writes(), "", err
	}

	if strings.TrimSpace(sessionID) == "" {
		sessionID = WorkerSessionID(ts.ID(), intent.ID)
	}
	var (
		cmd          *exec.Cmd
		procHandle   intentProcHandle
		containerTag string
	)
	if useContainer {
		containerRunDir := pathMap.ToContainer(runDir)
		containerAgentDir := pathMap.ToContainer(agentDir)
		// Include sessionID (carrying relay segment -rN) so strong-model escalation
		// starts a clean terminal-evidence-only session instead of reusing the weak model's transcript.
		containerSessionFile := containerAgentDir + "/" + sanitizeTagComponent(sessionID, 96) + ".jsonl"
		args := buildPiArgs(
			containerSessionFile,
			piCfg.Model,
			thinkingLevel,
			pathMap.ToContainer(sysPath),
			pathMap.ToContainer(extPath),
			bridge.toolNames(),
			nil,
			nil,
			piStrictIsolation(),
			piContextFilesEnabled(),
		)
		wordlistsInContainer := ""
		containerCfg := w.containerMgr.Config()
		if containerCfg.WordlistsDir != "" {
			wordlistsInContainer = defaultWorkerContainerWordlists
		}
		kbDirEnv, kbIndexEnv := containerKnowledgeEnv(resolveContainerKnowledgeMounts(containerCfg.KnowledgeDirs))
		containerEnv := buildContainerPiEnv(
			containerCfg.ContainerProxy,
			effectiveBridgeURL,
			bridge.token,
			containerAgentDir,
			wordlistsInContainer,
			kbDirEnv,
			kbIndexEnv,
		)
		containerTag = newIntentProcessTag(fmt.Sprintf("%d", taskID), intent.ID)
		containerEnv = appendIntentTagEnv(containerEnv, containerTag)
		dockerBin, execArgs := w.containerMgr.BuildExecArgs(containerName, containerRunDir, containerEnv, args)
		cmd = exec.Command(dockerBin, execArgs...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	} else {
		sessionFile := piSessionFilePath(w.workDir, sessionID)
		if mkErr := os.MkdirAll(filepath.Dir(sessionFile), 0o700); mkErr != nil {
			log.Printf("[pi-worker] mkdir session dir: %v", mkErr)
		}

		skillDirs := resolvePiSkillDirs(w.workDir, w.skillDir)
		extraExts := resolvePiExtensionPaths(w.workDir)
		args := buildPiArgs(
			sessionFile,
			piCfg.Model,
			thinkingLevel,
			sysPath,
			extPath,
			bridge.toolNames(),
			skillDirs,
			extraExts,
			piStrictIsolation(),
			piContextFilesEnabled(),
		)

		env := buildPiEnv(os.Environ(), egressAddr, recordAddr, recordCA, captureBinDir, piCfg.BaseURL, agentDir, bridge.url, bridge.token)
		cmd, procHandle = prepareHostPiCommand(piBin, args, runDir, env, fmt.Sprintf("%d", taskID), intent.ID)
	}

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return harness.ReasonModelError, tsx.Writes(), "", err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return harness.ReasonModelError, tsx.Writes(), "", err
	}
	var stderrBuf strings.Builder
	var stderrMu sync.Mutex
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return harness.ReasonModelError, tsx.Writes(), "", err
	}

	if err := cmd.Start(); err != nil {
		return harness.ReasonModelError, tsx.Writes(), "", fmt.Errorf("pi start: %w", err)
	}

	pidNum := cmd.Process.Pid
	var killMu sync.Mutex
	killGroup := func() {
		killMu.Lock()
		defer killMu.Unlock()
		procHandle.Cleanup(pidNum)
		if useContainer && w.containerMgr != nil && containerName != "" && containerTag != "" {
			w.containerMgr.ReapIntentInContainer(context.Background(), containerName, containerTag)
		}
	}
	defer func() {
		_ = stdinPipe.Close()
		killGroup()
		_ = cmd.Wait()
	}()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := stderrPipe.Read(buf)
			if n > 0 {
				stderrMu.Lock()
				if stderrBuf.Len() < 8192 {
					stderrBuf.Write(buf[:n])
				}
				stderrMu.Unlock()
			}
			if rerr != nil {
				return
			}
		}
	}()

	rpc := &piRPCWriter{w: stdinPipe}
	_ = rpc.Send(map[string]any{"id": "cfg-compact", "type": "set_auto_compaction", "enabled": true})
	_ = rpc.Send(map[string]any{"id": "cfg-retry", "type": "set_auto_retry", "enabled": true})
	if err := rpc.Send(map[string]any{"id": "prompt-1", "type": "prompt", "message": input}); err != nil {
		return harness.ReasonModelError, tsx.Writes(), "", fmt.Errorf("pi prompt send: %w", err)
	}

	doneCh := make(chan struct{})
	watcherDone := make(chan struct{})
	defer func() {
		close(doneCh)
		<-watcherDone
	}()
	var emitMu sync.Mutex
	origEmit := emitWrap
	emitWrap = func(a db.Activity) {
		if origEmit == nil {
			return
		}
		emitMu.Lock()
		origEmit(a)
		emitMu.Unlock()
	}
	armHardKillCh := make(chan time.Duration, 4)
	inFlightClearCh := make(chan struct{}, 1)
	inFlightBusyCh := make(chan struct{}, 1)
	approvalStartCh := make(chan struct{}, 8)
	approvalEndCh := make(chan time.Duration, 8)
	bridge.SetApprovalWaitObserver(intercept.ApprovalWaitObserver{
		OnStart: func() {
			select {
			case approvalStartCh <- struct{}{}:
			case <-doneCh:
			default:
			}
		},
		OnEnd: func(waited time.Duration) {
			select {
			case approvalEndCh <- waited:
			case <-doneCh:
			default:
			}
		},
	})

	var (
		stateMu                  sync.Mutex
		timedOut                 bool
		abortedByCt              bool
		activeNonWritebackTools  int
		abortedInFlightForSettle bool
		settleFollowUpSent       bool
	)

	resolveSettleMsg := func() string {
		msg := strings.TrimSpace(settlePrompt)
		if msg == "" {
			return settleWrapUpPrompt
		}
		return msg
	}

	// Watcher: context cancellation, wall-clock settlement grace (pausing the
	// soft budget clock during human-approval waits, and draining/aborting long
	// in-flight commands so they never consume the writeback window), and live
	// steer_work polling.
	softBudget, hardGrace := piWallClockBudgets(maxDur)
	go func() {
		defer close(watcherDone)
		var budgetCh <-chan time.Time
		var budgetTimer *time.Timer
		budgetRemaining := softBudget
		budgetStartedAt := time.Now()
		if softBudget > 0 {
			budgetTimer = time.NewTimer(softBudget)
			budgetCh = budgetTimer.C
		}
		var hardKillCh <-chan time.Time
		var hardKillTimer *time.Timer
		var drainCh <-chan time.Time
		var drainTimer *time.Timer
		var pauseCapCh <-chan time.Time
		var pauseCapTimer *time.Timer
		approvalPaused := 0
		var pauseStartedAt time.Time
		var totalApprovalCredit time.Duration
		resetHardKill := func(d time.Duration) {
			if d <= 0 {
				return
			}
			if hardKillTimer != nil {
				hardKillTimer.Stop()
			}
			hardKillTimer = time.NewTimer(d)
			hardKillCh = hardKillTimer.C
		}
		stopTimers := func() {
			if budgetTimer != nil {
				budgetTimer.Stop()
				budgetTimer = nil
				budgetCh = nil
			}
			if hardKillTimer != nil {
				hardKillTimer.Stop()
				hardKillTimer = nil
				hardKillCh = nil
			}
			if drainTimer != nil {
				drainTimer.Stop()
				drainTimer = nil
				drainCh = nil
			}
			if pauseCapTimer != nil {
				pauseCapTimer.Stop()
				pauseCapTimer = nil
				pauseCapCh = nil
			}
		}
		defer stopTimers()

		effectiveGrace := func() time.Duration {
			if hardGrace > 0 {
				return hardGrace
			}
			return piSettleGraceDuration
		}

		steerTick := time.NewTicker(1500 * time.Millisecond)
		defer steerTick.Stop()

		sd, _ := hooks.(steerDrainer)
		for {
			select {
			case <-doneCh:
				return
			case <-ctx.Done():
				stateMu.Lock()
				abortedByCt = true
				stateMu.Unlock()
				if err := rpc.Send(map[string]any{"id": "abort-ctx", "type": "abort"}); err != nil {
					log.Printf("[pi-worker %s] send abort-ctx: %v", name, err)
				}
				select {
				case <-doneCh:
				case <-time.After(3 * time.Second):
					killGroup()
				}
				return
			case <-approvalStartCh:
				if softBudget <= 0 || piMaxApprovalPauseCredit <= 0 {
					continue
				}
				stateMu.Lock()
				alreadySettling := timedOut
				stateMu.Unlock()
				if alreadySettling {
					continue
				}
				if approvalPaused == 0 {
					if budgetTimer == nil {
						continue
					}
					remCredit := piMaxApprovalPauseCredit - totalApprovalCredit
					if remCredit <= 0 {
						continue
					}
					elapsed := time.Since(budgetStartedAt)
					budgetRemaining -= elapsed
					if budgetRemaining < 0 {
						budgetRemaining = 0
					}
					budgetTimer.Stop()
					budgetTimer = nil
					budgetCh = nil
					pauseStartedAt = time.Now()
					pauseCapTimer = time.NewTimer(remCredit)
					pauseCapCh = pauseCapTimer.C
					log.Printf("[pi-worker %s] 进入人工审批等待，已冻结墙钟预算（剩余 %v）", name, budgetRemaining.Round(time.Second))
				}
				approvalPaused++
			case <-approvalEndCh:
				if approvalPaused <= 0 {
					continue
				}
				approvalPaused--
				if approvalPaused > 0 {
					continue
				}
				if pauseCapTimer != nil {
					pauseCapTimer.Stop()
					pauseCapTimer = nil
					pauseCapCh = nil
				}
				frozen := time.Since(pauseStartedAt)
				if frozen < 0 {
					frozen = 0
				}
				totalApprovalCredit += frozen
				stateMu.Lock()
				alreadySettling := timedOut
				stateMu.Unlock()
				if !alreadySettling && softBudget > 0 {
					resumeDur := budgetRemaining
					if resumeDur < time.Millisecond {
						resumeDur = time.Millisecond
					}
					budgetTimer = time.NewTimer(resumeDur)
					budgetCh = budgetTimer.C
					budgetStartedAt = time.Now()
					if frozen >= 500*time.Millisecond {
						note := fmt.Sprintf("[BudgetPause] 人工审批等待 %v 已从墙钟预算扣除（剩余 %v，累计冻结 %v）", frozen.Round(100*time.Millisecond), budgetRemaining.Round(time.Second), totalApprovalCredit.Round(100*time.Millisecond))
						log.Printf("[pi-worker %s] %s", name, note)
						emitWrap(db.Activity{Kind: "text", Summary: note, Detail: note})
					}
				}
			case <-pauseCapCh:
				pauseCapTimer = nil
				pauseCapCh = nil
				if approvalPaused > 0 {
					totalApprovalCredit = piMaxApprovalPauseCredit
					approvalPaused = 0
					stateMu.Lock()
					alreadySettling := timedOut
					stateMu.Unlock()
					if !alreadySettling && softBudget > 0 {
						resumeDur := budgetRemaining
						if resumeDur < time.Millisecond {
							resumeDur = time.Millisecond
						}
						budgetTimer = time.NewTimer(resumeDur)
						budgetCh = budgetTimer.C
						budgetStartedAt = time.Now()
						log.Printf("[pi-worker %s] 人工审批冻结达上限 %v，恢复墙钟计时（剩余 %v）", name, piMaxApprovalPauseCredit, budgetRemaining.Round(time.Second))
					}
				}
			case <-budgetCh:
				if pauseCapTimer != nil {
					pauseCapTimer.Stop()
					pauseCapTimer = nil
					pauseCapCh = nil
				}
				approvalPaused = 0
				stateMu.Lock()
				timedOut = true
				inFlight := activeNonWritebackTools
				stateMu.Unlock()
				bridge.SetSettling("墙钟预算即将用尽")
				if err := rpc.Send(map[string]any{"id": "settle-steer", "type": "steer", "message": resolveSettleMsg()}); err != nil {
					log.Printf("[pi-worker %s] send settle-steer: %v", name, err)
				}
				grace := effectiveGrace()
				if inFlight > 0 && piSettleInFlightDrain > 0 {
					drainTimer = time.NewTimer(piSettleInFlightDrain)
					drainCh = drainTimer.C
					// Outer safety cap while waiting for in-flight command drain/abort.
					resetHardKill(piSettleInFlightDrain + grace)
				} else {
					resetHardKill(grace)
				}
				budgetTimer = nil
				budgetCh = nil
			case <-inFlightBusyCh:
				if drainTimer == nil && piSettleInFlightDrain > 0 {
					stateMu.Lock()
					busy := timedOut && activeNonWritebackTools > 0 && !abortedInFlightForSettle && !abortedByCt
					stateMu.Unlock()
					if busy {
						drainTimer = time.NewTimer(piSettleInFlightDrain)
						drainCh = drainTimer.C
					}
				}
			case <-inFlightClearCh:
				if drainTimer != nil {
					drainTimer.Stop()
					drainTimer = nil
					drainCh = nil
					// In-flight command finished on its own; grant a full fresh
					// settlement grace window starting now.
					resetHardKill(effectiveGrace())
				}
			case <-drainCh:
				drainTimer = nil
				drainCh = nil
				stateMu.Lock()
				stillBusy := activeNonWritebackTools > 0 && !abortedByCt
				if stillBusy {
					abortedInFlightForSettle = true
				}
				stateMu.Unlock()
				if stillBusy {
					log.Printf("[pi-worker %s] 墙钟收尾等待 %v 仍有在途探测命令，主动中止以腾出落库回合", name, piSettleInFlightDrain)
					if err := rpc.Send(map[string]any{"id": "abort-inflight-for-settle", "type": "abort"}); err != nil {
						log.Printf("[pi-worker %s] send abort-inflight-for-settle: %v", name, err)
					}
					resetHardKill(effectiveGrace())
				}
			case grace := <-armHardKillCh:
				if grace > 0 {
					resetHardKill(grace)
				}
			case <-hardKillCh:
				if err := rpc.Send(map[string]any{"id": "abort-timeout", "type": "abort"}); err != nil {
					log.Printf("[pi-worker %s] send abort-timeout: %v", name, err)
				}
				select {
				case <-doneCh:
				case <-time.After(3 * time.Second):
					killGroup()
				}
				return
			case <-steerTick.C:
				if sd != nil {
					if sm, ok := sd.DrainSteer(); ok && strings.TrimSpace(sm) != "" {
						if err := rpc.Send(map[string]any{"id": "steer-live", "type": "steer", "message": sm}); err != nil {
							log.Printf("[pi-worker %s] send steer-live: %v", name, err)
						}
					}
				}
			}
		}
	}()

	toolBudgetCalls, toolBudgetGrace, _ := IntentToolCallBudget(intent)
	reader := bufio.NewReaderSize(stdoutPipe, 1<<20)
	turnStartAt := time.Now()
	var (
		totIn, totOut, totCacheRead, totCacheWrite int
		finalText                                  string
		lastErrMsg                                 string
		lastStopReason                             string
		sawAgentEnd                                bool
		piToolCalls                                int
		toolBudgetWarned                           bool
		toolBudgetHit                              bool
		zeroWritebackPrompted                      bool
	)
	refusalGuard := NewRefusalAuditGuard()

	for {
		line, rerr := reader.ReadBytes('\n')
		trimmed := strings.TrimSpace(strings.TrimSuffix(string(line), "\r"))
		if trimmed != "" {
			var ev struct {
				Type         string          `json:"type"`
				ID           string          `json:"id"`
				Command      string          `json:"command"`
				Success      bool            `json:"success"`
				Error        string          `json:"error"`
				ToolCallID   string          `json:"toolCallId"`
				ToolName     string          `json:"toolName"`
				Args         json.RawMessage `json:"args"`
				Result       json.RawMessage `json:"result"`
				IsError      bool            `json:"isError"`
				ErrorMessage string          `json:"errorMessage"`
				FinalError   string          `json:"finalError"`
				Message      *struct {
					Role         string          `json:"role"`
					Content      json.RawMessage `json:"content"`
					StopReason   string          `json:"stopReason"`
					ErrorMessage string          `json:"errorMessage"`
					Usage        *struct {
						Input      int `json:"input"`
						Output     int `json:"output"`
						CacheRead  int `json:"cacheRead"`
						CacheWrite int `json:"cacheWrite"`
					} `json:"usage"`
				} `json:"message"`
			}
			if json.Unmarshal([]byte(trimmed), &ev) == nil {
				switch ev.Type {
				case "response":
					if ev.ID == "prompt-1" && !ev.Success {
						if ev.Error != "" {
							lastErrMsg = ev.Error
						} else {
							lastErrMsg = "pi prompt-1 rejected"
						}
						sawAgentEnd = true
					}
				case "turn_start":
					turnStartAt = time.Now()
					bridge.clearPendingWrites()
				case "tool_execution_start":
					piToolCalls++
					if !isSettlementAllowedTool(ev.ToolName, ev.Args) {
						stateMu.Lock()
						activeNonWritebackTools++
						needDrain := timedOut && !abortedInFlightForSettle
						stateMu.Unlock()
						if needDrain {
							select {
							case inFlightBusyCh <- struct{}{}:
							default:
							}
						}
					}
					argStr := string(ev.Args)
					emitWrap(db.Activity{
						Kind:      "tool_use",
						Tool:      ev.ToolName,
						ToolUseID: ev.ToolCallID,
						Summary:   ev.ToolName + " " + firstLine(argStr, 200),
						Detail:    argStr,
					})
					if toolBudgetCalls > 0 {
						if piToolCalls == toolBudgetCalls && !toolBudgetWarned {
							toolBudgetWarned = true
							bridge.SetSettling(fmt.Sprintf("工具调用已达 %d 次预算上限", toolBudgetCalls))
							if err := rpc.Send(map[string]any{
								"id":      "tool-budget-wrapup",
								"type":    "steer",
								"message": ToolBudgetWrapUpMessage(toolBudgetCalls, toolBudgetGrace),
							}); err != nil {
								log.Printf("[pi-worker %s] send tool-budget-wrapup: %v", name, err)
							}
						} else if piToolCalls >= toolBudgetCalls+toolBudgetGrace && !toolBudgetHit {
							toolBudgetHit = true
							go func() {
								if err := rpc.Send(map[string]any{"id": "abort-tool-budget", "type": "abort"}); err != nil {
									log.Printf("[pi-worker %s] send abort-tool-budget: %v", name, err)
								}
								select {
								case <-doneCh:
								case <-time.After(4 * time.Second):
									killGroup()
								}
							}()
						}
					}
				case "tool_execution_end":
					if !isSettlementAllowedTool(ev.ToolName, ev.Args) {
						stateMu.Lock()
						if activeNonWritebackTools > 0 {
							activeNonWritebackTools--
						}
						cleared := activeNonWritebackTools == 0
						stateMu.Unlock()
						if cleared {
							select {
							case inFlightClearCh <- struct{}{}:
							default:
							}
						}
					}
					var resWrap struct {
						Content json.RawMessage `json:"content"`
						Details struct {
							IsError bool `json:"isError"`
						} `json:"details"`
						IsError bool `json:"isError"`
					}
					resText := ""
					if json.Unmarshal(ev.Result, &resWrap) == nil && len(resWrap.Content) > 0 {
						resText = extractPiContentText(resWrap.Content)
					} else {
						resText = extractPiContentText(ev.Result)
					}
					toolIsErr := ev.IsError || resWrap.IsError || resWrap.Details.IsError
					emitWrap(db.Activity{
						Kind:      "tool_result",
						Tool:      ev.ToolName,
						ToolUseID: ev.ToolCallID,
						IsError:   toolIsErr,
						Summary:   smartToolSummary(resText, toolIsErr, 240),
						Detail:    resText,
					})
				case "message_end":
					if ev.Message != nil && ev.Message.Role == "assistant" {
						txt, think := extractPiAssistantParts(ev.Message.Content)
						if think != "" {
							emitWrap(db.Activity{Kind: "thinking", Summary: firstLine(think, 200), Detail: think})
						}
						if txt != "" {
							finalText = txt
							emitWrap(db.Activity{Kind: "text", Summary: firstLine(txt, 200), Detail: txt})
						}
						latMs := int(time.Since(turnStartAt).Milliseconds())
						if latMs < 0 {
							latMs = 0
						}
						status := "ok"
						lastStopReason = ev.Message.StopReason
						stateMu.Lock()
						suppressSettleAbortErr := abortedInFlightForSettle && ev.Message.StopReason == "aborted"
						stateMu.Unlock()
						if !suppressSettleAbortErr && (ev.Message.StopReason == "error" || ev.Message.ErrorMessage != "") {
							status = "error"
							if msg := strings.TrimSpace(ev.Message.ErrorMessage); msg != "" {
								lastErrMsg = msg
							} else {
								lastErrMsg = "assistant turn ended with stopReason=error"
							}
						} else if !suppressSettleAbortErr {
							// A subsequent successful assistant turn (e.g. after pi's
							// set_auto_retry recovers from a transient 429/4055 rate
							// limit) clears any earlier error so the run completes cleanly.
							lastErrMsg = ""
						}
						var inT, outT, crT, cwT int
						if ev.Message.Usage != nil {
							// Normalize pi-ai's exclusive usage.input (uncached only)
							// to the canonical total-input contract shared by norma/llm
							// and the WebUI (InputTokens = uncached + cacheRead + cacheWrite,
							// CacheReadTokens ⊆ InputTokens).
							crT = ev.Message.Usage.CacheRead
							cwT = ev.Message.Usage.CacheWrite
							inT = ev.Message.Usage.Input + crT + cwT
							outT = ev.Message.Usage.Output
							totIn += inT
							totOut += outT
							totCacheRead += crT
							totCacheWrite += cwT
						}
						if w.usageRecorder != nil {
							w.usageRecorder(taskID, explorationID(ts), "worker", cfg.Model, profileName, latMs, inT, outT, crT, cwT, status)
						}
						turnStartAt = time.Now()
					}
				case "auto_retry_end":
					if ev.Success {
						lastErrMsg = ""
					} else if ev.FinalError != "" {
						lastErrMsg = ev.FinalError
					}
				case "extension_error":
					log.Printf("[pi-worker %s] extension_error: %s", name, ev.Error)
				case "agent_end":
					stateMu.Lock()
					curTimedOut := timedOut
					curAborted := abortedByCt
					curAbortedInFlight := abortedInFlightForSettle
					curSettleFollowUpSent := settleFollowUpSent
					stateMu.Unlock()
					if curTimedOut && curAbortedInFlight && !curSettleFollowUpSent && !curAborted && ctx.Err() == nil && bridge.hasWritebackTool() {
						stateMu.Lock()
						abortedInFlightForSettle = false
						settleFollowUpSent = true
						activeNonWritebackTools = 0
						stateMu.Unlock()
						lastErrMsg = ""
						grace := hardGrace
						if grace <= 0 {
							grace = piSettleGraceDuration
						}
						select {
						case armHardKillCh <- grace:
						default:
						}
						settleMsg := resolveSettleMsg()
						if sendErr := rpc.Send(map[string]any{
							"id":      "settle-followup",
							"type":    "prompt",
							"message": settleMsg,
						}); sendErr != nil {
							log.Printf("[pi-worker %s] send settle-followup: %v", name, sendErr)
							sawAgentEnd = true
						} else {
							emitWrap(db.Activity{
								Kind:    "text",
								Summary: "[Settlement] 已中止超时在途命令，进入完整收尾落库回合",
								Detail:  settleMsg,
							})
						}
					} else if !curTimedOut && !curAborted && !toolBudgetHit && lastErrMsg == "" && ctx.Err() == nil &&
						!zeroWritebackPrompted && piToolCalls >= piZeroWritebackMinTools &&
						tsx.Writes().Total() == 0 && bridge.hasWritebackTool() {
						zeroWritebackPrompted = true
						bridge.SetSettling("本轮已执行多项探测但尚未向黑板写回记录")
						select {
						case armHardKillCh <- piSettleGraceDuration:
						default:
						}
						if sendErr := rpc.Send(map[string]any{
							"id":      "writeback-followup",
							"type":    "prompt",
							"message": zeroWritebackFollowUpPrompt(intent.ID),
						}); sendErr != nil {
							log.Printf("[pi-worker %s] send writeback-followup: %v", name, sendErr)
							sawAgentEnd = true
						} else {
							emitWrap(db.Activity{
								Kind:    "text",
								Summary: fmt.Sprintf("[WritebackGuard] 本轮已调用 %d 次工具但图写回为 0，已触发强制落库收尾回合", piToolCalls),
								Detail:  zeroWritebackFollowUpPrompt(intent.ID),
							})
						}
					} else if !curTimedOut && !curAborted && ctx.Err() == nil && IsRefusalStopReason(lastStopReason, lastErrMsg) {
						dec := refusalGuard.RecordAndDecide(taskID, fmt.Sprintf("i%d", intent.ID), intentSummaryText(intent))
						if dec.AllowClarify {
							lastErrMsg = ""
							lastStopReason = ""
							if sendErr := rpc.Send(map[string]any{
								"id":      "refusal-clarify",
								"type":    "prompt",
								"message": dec.ClarificationPrompt,
							}); sendErr != nil {
								log.Printf("[pi-worker %s] send refusal-clarify: %v", name, sendErr)
								sawAgentEnd = true
							} else {
								emitWrap(db.Activity{
									Kind:    "text",
									Summary: "[RefusalGuard] 检测到模型安全拒答，已发送单次授权审计澄清",
									Detail:  dec.ClarificationPrompt,
								})
							}
						} else {
							lastErrMsg = "LLM 连续安全拒答（已停止自动重试，请切换模型或人工介入）"
							emitWrap(db.Activity{
								Kind:    "text",
								Summary: "[RefusalGuard] 模型二次拒答，终止重试等待换模型或人工介入",
								Detail:  lastErrMsg,
							})
							sawAgentEnd = true
						}
					} else {
						sawAgentEnd = true
					}
				}
			}
		}
		if sawAgentEnd || rerr != nil {
			break
		}
	}

	stateMu.Lock()
	wasTimedOut := timedOut
	wasAborted := abortedByCt
	stateMu.Unlock()

	usage := &llm.Usage{
		InputTokens:      totIn,
		OutputTokens:     totOut,
		CacheReadTokens:  totCacheRead,
		CacheWriteTokens: totCacheWrite,
	}

	if wasAborted || ctx.Err() != nil {
		emitWrap(activityWithUsage(db.Activity{
			Kind:    "result",
			Summary: "pi worker 被取消",
			Detail:  fmt.Sprintf("ctx=%v", ctx.Err()),
		}, usage))
		return harness.ReasonAbortedStreaming, tsx.Writes(), finalText, ctx.Err()
	}
	if wasTimedOut || toolBudgetHit {
		sum := finalText
		if sum == "" {
			if toolBudgetHit {
				sum = fmt.Sprintf("pi worker 到达工具调用预算上限（%d+%d 次）并完成收尾", toolBudgetCalls, toolBudgetGrace)
			} else {
				sum = "pi worker 到达预算上限并完成收尾"
			}
		}
		emitWrap(activityWithUsage(db.Activity{
			Kind:    "result",
			Summary: firstLine(sum, 400),
			Detail:  sum,
		}, usage))
		if toolBudgetHit && !wasTimedOut {
			return harness.ReasonMaxTurns, tsx.Writes(), finalText, nil
		}
		return harness.ReasonTimeout, tsx.Writes(), finalText, nil
	}
	if lastErrMsg != "" || !sawAgentEnd {
		stderrMu.Lock()
		se := strings.TrimSpace(stderrBuf.String())
		stderrMu.Unlock()
		errMsg := lastErrMsg
		if errMsg == "" {
			errMsg = se
		}
		if errMsg == "" {
			errMsg = "pi worker exited unexpectedly before agent_end"
		}
		emitWrap(activityWithUsage(db.Activity{
			Kind:    "result",
			IsError: true,
			Summary: "pi 执行出错: " + firstLine(errMsg, 320),
			Detail:  errMsg,
		}, usage))
		return harness.ReasonModelError, tsx.Writes(), finalText, errors.New(errMsg)
	}

	sum := finalText
	if sum == "" {
		sum = "pi worker 完成本意图"
	}
	emitWrap(activityWithUsage(db.Activity{
		Kind:    "result",
		Summary: firstLine(sum, 400),
		Detail:  sum,
	}, usage))
	return harness.ReasonCompleted, tsx.Writes(), finalText, nil
}

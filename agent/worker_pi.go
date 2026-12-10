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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/db"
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

func piWorkerEnabled() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_WORKER_RUNTIME")), "pi")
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
// Dynamically fetches all bterx control-plane/blackboard tools from the
// per-run localhost HTTP bridge and registers them as native pi tools.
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
}
`

type piBridgeToolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

type piBridgeServer struct {
	srv     *http.Server
	url     string
	token   string
	tools   map[string]actool.CoreTool
	specs   []piBridgeToolSpec
	toolCtx *actool.ToolContext
}

func startPiBridgeServer(runCtx context.Context, tools []actool.CoreTool, runDir string) (*piBridgeServer, error) {
	var rawTok [24]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(rawTok[:])

	toolMap := make(map[string]actool.CoreTool, len(tools))
	specs := make([]piBridgeToolSpec, 0, len(tools))
	for _, t := range tools {
		if t == nil || isPiNativeShadowedTool(t.Name()) {
			continue
		}
		name := t.Name()
		if _, dup := toolMap[name]; dup {
			continue
		}
		toolMap[name] = t
		schema := t.InputSchema()
		if schema == nil {
			schema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		specs = append(specs, piBridgeToolSpec{
			Name:        name,
			Description: t.Description(),
			Parameters:  schema,
		})
	}

	b := &piBridgeServer{
		token:   token,
		tools:   toolMap,
		specs:   specs,
		toolCtx: &actool.ToolContext{WorkingDir: runDir},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/tools", func(w http.ResponseWriter, r *http.Request) {
		if !b.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"tools": b.specs})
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
		_ = json.NewEncoder(w).Encode(map[string]any{
			"is_error": res.IsError,
			"text":     outText,
		})
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b.url = "http://" + ln.Addr().String()
	b.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = b.srv.Serve(ln) }()
	return b, nil
}

func (b *piBridgeServer) authorized(r *http.Request) bool {
	return r.Header.Get("Authorization") == "Bearer "+b.token
}

func (b *piBridgeServer) Close() {
	if b != nil && b.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = b.srv.Shutdown(ctx)
	}
}

func (b *piBridgeServer) toolNames() []string {
	out := make([]string, 0, len(b.specs))
	for _, s := range b.specs {
		out = append(out, s.Name)
	}
	return out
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
	if reasoning {
		switch strings.ToLower(strings.TrimSpace(cfg.ReasoningEffort)) {
		case "minimal", "low", "medium", "high", "xhigh":
			thinkingLevel = strings.ToLower(strings.TrimSpace(cfg.ReasoningEffort))
		case "max":
			thinkingLevel = "high"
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
	if api == "openai-completions" {
		maxTokField := strings.TrimSpace(cfg.MaxTokensField)
		if maxTokField == "" {
			maxTokField = "max_tokens"
		}
		thinkFmt := "reasoning_effort"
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
	doc := map[string]any{
		"providers": map[string]any{
			"bterx": map[string]any{
				"baseUrl": baseURL,
				"api":     api,
				"apiKey":  cfg.APIKey,
				"models":  []any{modelEntry},
			},
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	return raw, thinkingLevel, err
}

func buildPiEnv(baseEnv []string, proxyAddr, caCert, agentDir, bridgeURL, bridgeToken string) []string {
	drop := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true,
		"http_proxy": true, "https_proxy": true, "all_proxy": true,
		"NO_PROXY": true, "no_proxy": true,
		"PI_CODING_AGENT_DIR": true, "PI_OFFLINE": true, "PI_TELEMETRY": true,
		"BTERX_BRIDGE_URL": true, "BTERX_BRIDGE_TOKEN": true,
	}
	env := make([]string, 0, len(baseEnv)+16)
	for _, kv := range baseEnv {
		if k, _, ok := strings.Cut(kv, "="); ok && drop[k] {
			continue
		}
		env = append(env, kv)
	}
	if penv := proxyEnv(proxyAddr, caCert); len(penv) > 0 {
		env = append(env, penv...)
	}
	env = append(env,
		"NO_PROXY=127.0.0.1,localhost,::1",
		"no_proxy=127.0.0.1,localhost,::1",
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
	proxyAddr string,
	sysBody string,
	input string,
	maxDur time.Duration,
	settlePrompt string,
) (harness.TerminalReason, WriteCounts, error) {
	if w.cfgResolver == nil {
		return harness.ReasonModelError, tsx.Writes(), errors.New("pi worker: config resolver is not wired")
	}
	cfg, profileName, ok := w.cfgResolver()
	if !ok {
		return harness.ReasonModelError, tsx.Writes(), errors.New("pi worker: unable to resolve active LLM profile config")
	}
	piBin, err := resolvePiBinary(w.workDir)
	if err != nil {
		return harness.ReasonModelError, tsx.Writes(), err
	}

	modelsBytes, thinkingLevel, err := buildPiModelsJSON(cfg)
	if err != nil {
		return harness.ReasonModelError, tsx.Writes(), err
	}

	agentDir := filepath.Join(runDir, ".pi-agent")
	if err := os.MkdirAll(agentDir, 0o700); err != nil {
		return harness.ReasonModelError, tsx.Writes(), err
	}
	modelsPath := filepath.Join(agentDir, "models.json")
	if err := os.WriteFile(modelsPath, modelsBytes, 0o600); err != nil {
		return harness.ReasonModelError, tsx.Writes(), err
	}
	// Remove API-key-bearing ephemeral models.json as soon as this run exits.
	defer func() { _ = os.Remove(modelsPath) }()

	extPath := strings.TrimSpace(os.Getenv("ARTEX_PI_EXT"))
	if extPath == "" {
		extPath = filepath.Join(agentDir, "bterx-bridge.mjs")
		if err := os.WriteFile(extPath, []byte(bterxPiBridgeJS), 0o600); err != nil {
			return harness.ReasonModelError, tsx.Writes(), err
		}
	}

	sysPath := filepath.Join(agentDir, "system.md")
	if err := os.WriteFile(sysPath, []byte(sysBody), 0o600); err != nil {
		return harness.ReasonModelError, tsx.Writes(), err
	}

	bridge, err := startPiBridgeServer(ctx, tools, runDir)
	if err != nil {
		return harness.ReasonModelError, tsx.Writes(), fmt.Errorf("pi bridge start: %w", err)
	}
	defer bridge.Close()

	sessionDir := filepath.Join(w.workDir, "pi-sessions")
	_ = os.MkdirAll(sessionDir, 0o700)
	if strings.TrimSpace(sessionID) == "" {
		sessionID = WorkerSessionID(ts.ID(), intent.ID)
	}
	sessionFile := filepath.Join(sessionDir, sessionID+".jsonl")

	enabledTools := append([]string{"read", "bash", "edit", "write", "grep", "find", "ls"}, bridge.toolNames()...)
	args := []string{
		"--mode", "rpc",
		"--session", sessionFile,
		"--no-extensions",
		"--no-skills",
		"--no-prompt-templates",
		"--no-themes",
		"--no-context-files",
		"--offline",
		"--provider", "bterx",
		"--model", cfg.Model,
		"--thinking", thinkingLevel,
		"--tools", strings.Join(enabledTools, ","),
		"--append-system-prompt", sysPath,
		"-e", extPath,
	}

	cmd := exec.Command(piBin, args...)
	cmd.Dir = runDir
	cmd.Env = buildPiEnv(os.Environ(), proxyAddr, w.proxyCACert, agentDir, bridge.url, bridge.token)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return harness.ReasonModelError, tsx.Writes(), err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return harness.ReasonModelError, tsx.Writes(), err
	}
	var stderrBuf strings.Builder
	var stderrMu sync.Mutex
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return harness.ReasonModelError, tsx.Writes(), err
	}

	if err := cmd.Start(); err != nil {
		return harness.ReasonModelError, tsx.Writes(), fmt.Errorf("pi start: %w", err)
	}

	pidNum := cmd.Process.Pid
	killGroup := func() {
		if pidNum > 0 {
			_ = syscall.Kill(-pidNum, syscall.SIGKILL)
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
		return harness.ReasonModelError, tsx.Writes(), fmt.Errorf("pi prompt send: %w", err)
	}

	doneCh := make(chan struct{})
	defer close(doneCh)

	var (
		stateMu     sync.Mutex
		timedOut    bool
		abortedByCt bool
	)

	// Watcher: context cancellation, wall-clock settlement grace, and live steer_work polling.
	go func() {
		var budgetCh <-chan time.Time
		var budgetTimer *time.Timer
		if maxDur > 0 {
			budgetTimer = time.NewTimer(maxDur)
			defer budgetTimer.Stop()
			budgetCh = budgetTimer.C
		}
		var hardKillCh <-chan time.Time
		var hardKillTimer *time.Timer
		steerTick := time.NewTicker(1500 * time.Millisecond)
		defer steerTick.Stop()

		sd, _ := hooks.(steerDrainer)
		for {
			select {
			case <-doneCh:
				if hardKillTimer != nil {
					hardKillTimer.Stop()
				}
				return
			case <-ctx.Done():
				stateMu.Lock()
				abortedByCt = true
				stateMu.Unlock()
				_ = rpc.Send(map[string]any{"id": "abort-ctx", "type": "abort"})
				select {
				case <-doneCh:
				case <-time.After(3 * time.Second):
					killGroup()
				}
				return
			case <-budgetCh:
				stateMu.Lock()
				timedOut = true
				stateMu.Unlock()
				msg := strings.TrimSpace(settlePrompt)
				if msg == "" {
					msg = settleWrapUpPrompt
				}
				_ = rpc.Send(map[string]any{"id": "settle-steer", "type": "steer", "message": msg})
				hardKillTimer = time.NewTimer(45 * time.Second)
				hardKillCh = hardKillTimer.C
				budgetCh = nil
			case <-hardKillCh:
				_ = rpc.Send(map[string]any{"id": "abort-timeout", "type": "abort"})
				select {
				case <-doneCh:
				case <-time.After(3 * time.Second):
					killGroup()
				}
				return
			case <-steerTick.C:
				if sd != nil {
					if sm, ok := sd.DrainSteer(); ok && strings.TrimSpace(sm) != "" {
						_ = rpc.Send(map[string]any{"id": "steer-live", "type": "steer", "message": sm})
					}
				}
			}
		}
	}()

	reader := bufio.NewReaderSize(stdoutPipe, 1<<20)
	turnStartAt := time.Now()
	var (
		totIn, totOut, totCacheRead, totCacheWrite int
		finalText                                  string
		lastErrMsg                                 string
		promptAccepted                             bool
		sawAgentEnd                                bool
	)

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
					if ev.ID == "prompt-1" {
						promptAccepted = ev.Success
						if !ev.Success && ev.Error != "" {
							lastErrMsg = ev.Error
							sawAgentEnd = true
						}
					}
				case "turn_start":
					turnStartAt = time.Now()
				case "tool_execution_start":
					argStr := string(ev.Args)
					emitWrap(db.Activity{
						Kind:      "tool_use",
						Tool:      ev.ToolName,
						ToolUseID: ev.ToolCallID,
						Summary:   ev.ToolName + " " + firstLine(argStr, 200),
						Detail:    argStr,
					})
				case "tool_execution_end":
					var resWrap struct {
						Content json.RawMessage `json:"content"`
					}
					resText := ""
					if json.Unmarshal(ev.Result, &resWrap) == nil && len(resWrap.Content) > 0 {
						resText = extractPiContentText(resWrap.Content)
					} else {
						resText = extractPiContentText(ev.Result)
					}
					emitWrap(db.Activity{
						Kind:      "tool_result",
						Tool:      ev.ToolName,
						ToolUseID: ev.ToolCallID,
						IsError:   ev.IsError,
						Summary:   firstLine(resText, 240),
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
						if ev.Message.StopReason == "error" || ev.Message.ErrorMessage != "" {
							status = "error"
							if ev.Message.ErrorMessage != "" {
								lastErrMsg = ev.Message.ErrorMessage
							}
						}
						var inT, outT, crT, cwT int
						if ev.Message.Usage != nil {
							inT = ev.Message.Usage.Input
							outT = ev.Message.Usage.Output
							crT = ev.Message.Usage.CacheRead
							cwT = ev.Message.Usage.CacheWrite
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
				case "extension_error":
					log.Printf("[pi-worker %s] extension_error: %s", name, ev.Error)
				case "agent_end":
					sawAgentEnd = true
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
		return harness.ReasonAbortedStreaming, tsx.Writes(), ctx.Err()
	}
	if wasTimedOut {
		sum := finalText
		if sum == "" {
			sum = "pi worker 到达预算上限并完成收尾"
		}
		emitWrap(activityWithUsage(db.Activity{
			Kind:    "result",
			Summary: firstLine(sum, 400),
			Detail:  sum,
		}, usage))
		return harness.ReasonTimeout, tsx.Writes(), nil
	}
	if lastErrMsg != "" || (!sawAgentEnd && !promptAccepted) {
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
		return harness.ReasonModelError, tsx.Writes(), errors.New(errMsg)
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
	return harness.ReasonCompleted, tsx.Writes(), nil
}

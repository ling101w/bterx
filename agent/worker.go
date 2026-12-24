package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Worker is an LLM work agent (docs §4.4): it claims ONE intent, completes it
// with real tools (Bash: kali tooling through the recording proxy), writes the
// FACTS it found back into the graph, and stops. It does NOT generate new
// directions (that is the planner's job) and does NOT keep exploring toward the
// goal on its own. Multiple workers run concurrently as goroutines.
// WebSearchOpts is the web-search backend selection the server pushes into each
// agent (planner/worker/main). Enabled=false leaves the web_search tool off.
// Backend is "ddgs" (no key), "brave-free" (BraveKey required), "tavily"
// (TavilyKey required), or "deepseek" (uses DeepSeek's independent Search API).
// Proxy is a dedicated egress proxy for the search request (http/https/socks5),
// independent of the traffic-recording MITM proxy — set it when the search endpoint
// is only reachable via a VPN/SOCKS proxy. Empty = direct.
type WebSearchOpts struct {
	Enabled        bool
	Backend        string
	BraveKey       string
	TavilyKey      string
	Proxy          string
	DeepSeekAPIKey string
}

type Worker struct {
	findingRecorder FindingRecorder
	prov            llm.Provider
	model           string
	workDir         string
	proxyAddr       string
	proxyAddrFn     func() string
	proxyCACert     string                       // legacy CA cert path when SetProxy supplies a MITM proxy directly
	recordProxyAddr string                       // opt-in MITM recording proxy for targeted PoC/evidence capture
	recordProxyCA   string                       // CA cert path for recordProxyAddr
	recordProxyFn   func() (addr, caCert string) // dynamic resolver for recording proxy
	webSearch       WebSearchOpts                // web_search tool backend selection (off by default)
	tx              *transcript.Store            // raw LLM conversation persistence (nil = off)
	window          int                          // context window in tokens (for compaction)
	windowFn        func() int                   // optional dynamic task-chain minimum
	maxTurns        int                          // max agent turns per run (0 = unlimited)
	// runTimeout is the wall-clock budget for the main exploration of one intent
	// (0 = unlimited). When it fires, the run is cut and a settlement round is
	// forced so already-identified facts get written back instead of being lost.
	runTimeout time.Duration
	// extraTools are host-provided tools (e.g. traffic query, oast) appended to
	// the worker's graph write-back tools.
	extraTools []actool.CoreTool
	// injectConstraints resolves whether this task's operation constraints get
	// injected into the worker system prompt. Read per run so the settings toggle
	// takes effect without rebuilding the agent. nil = inject (default).
	injectConstraints func() bool
	// nonStreamingFn resolves whether this run uses the non-streaming (Complete)
	// path. Read per run so a profile/task toggle takes effect without rebuilding
	// the agent. nil = streaming (default).
	nonStreamingFn func() bool
	// noaEnabledFn resolves whether this run uses the experimental noa context-
	// compression mechanism. Read per run, like nonStreaming. nil = off (built-in
	// compaction).
	noaEnabledFn func() bool
	// maxTokensFn resolves the per-reply output cap in tokens, on the same
	// per-run basis. nil or 0 = send no cap and let the endpoint decide.
	maxTokensFn func() int
	// subtaskProvFn resolves an optional fast/cheap provider for delegate_subtask
	// 1-level sub-workers so heavy side-jobs do not burn flagship model quota.
	subtaskProvFn func() (llm.Provider, string)
	// cfgResolver & usageRecorder wire external Coding-Agent runtimes (e.g. pi --mode rpc)
	// directly into bterx's multi-profile LLM selection and llm_usage metering.
	cfgResolver   WorkerConfigResolver
	usageRecorder WorkerUsageRecorder
	llmProxy      http.Handler // optional Go-managed LLM HTTP proxy for external runtimes (e.g. pi)
	skillDir      string       // optional host skill directory passed to native pi via --skill
	verifier      *evidence.Verifier
	containerMgr  *TaskContainerManager // optional lightweight per-task Docker container runtime for Pi workers
	srcToolDeps   *SRCToolDeps          // optional host-owned v2.8 SRC tool suite (folded behind progressive disclosure)
}

func (w *Worker) SetConfigResolver(fn WorkerConfigResolver)   { w.cfgResolver = fn }
func (w *Worker) SetUsageRecorder(fn WorkerUsageRecorder)     { w.usageRecorder = fn }
func (w *Worker) SetLLMProxy(h http.Handler)                  { w.llmProxy = h }
func (w *Worker) SetSkillDir(dir string)                      { w.skillDir = strings.TrimSpace(dir) }
func (w *Worker) SetVerifier(v *evidence.Verifier)            { w.verifier = v }
func (w *Worker) SetContainerManager(m *TaskContainerManager) { w.containerMgr = m }
func (w *Worker) SetSRCToolDeps(deps *SRCToolDeps)            { w.srcToolDeps = deps }

// WorkerSessionID returns the stable transcript key used by a worker intent.
// Worker slots are reusable, so the intent id (rather than work#N) is the
// session identity. Keep this helper public so the Worker message API and UI
// can refer to exactly the conversation that will be resumed.
func WorkerSessionID(explorationID, intentID int64) string {
	return fmt.Sprintf("exp%d-worker-i%d", explorationID, intentID)
}

// WorkerRelaySessionID returns the transcript key for relay segment r of an
// intent (r<=0 returns the base WorkerSessionID; r>0 creates a fresh segment
// for WORKPAD-backed context relays so long runs avoid chat-history rot).
func WorkerRelaySessionID(explorationID, intentID int64, relay int) string {
	if relay <= 0 {
		return WorkerSessionID(explorationID, intentID)
	}
	return fmt.Sprintf("exp%d-worker-i%d-r%d", explorationID, intentID, relay)
}

func workerSessionHasTranscript(tx *transcript.Store, sessionID string) bool {
	if tx == nil || strings.TrimSpace(sessionID) == "" {
		return false
	}
	info, err := os.Stat(tx.MainPath(sessionID))
	return err == nil && info.Size() > 0
}

func piSessionFilePath(workDir, sessionID string) string {
	return filepath.Join(workDir, "pi-sessions", sessionID+".jsonl")
}

func workerPiSessionHasTranscript(workDir, sessionID string) bool {
	if strings.TrimSpace(workDir) == "" || strings.TrimSpace(sessionID) == "" {
		return false
	}
	info, err := os.Stat(piSessionFilePath(workDir, sessionID))
	return err == nil && info.Size() > 0
}

// workerHasPriorSession checks whether a prior session transcript already exists
// for sessionID under either the active pi runtime (pi-sessions/*.jsonl) or the
// built-in norma transcript store, so WORKPAD-backed freshRelay works identically
// on both runtimes.
func workerHasPriorSession(tx *transcript.Store, workDir string, usePi bool, sessionID string) bool {
	if usePi && workerPiSessionHasTranscript(workDir, sessionID) {
		return true
	}
	return workerSessionHasTranscript(tx, sessionID)
}

func buildPiLaunchInput(baseInput string, intent *db.Node, workpad Workpad, freshRelay, resumingExisting bool, requestID, message string) string {
	if freshRelay {
		out := baseInput + RenderWorkpadBlock(workpad) +
			"\n\n【清爽换班续跑提示】你已在全新会话接手上一轮租约保存的 WORKPAD.json 战术黑板。请先核对 WORKPAD 的 next_actions 与已落库 facts：若目标尚未达成且仍有可执行下一步，直接继续纵深推进；仅当本意图确已收口或受新约束停止时才总结结束。"
		if message != "" {
			out += "\n\n" + workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message + "\n\n请优先执行这条人工输入。"
		}
		return out
	}
	if resumingExisting {
		if message != "" {
			return workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message +
				"\n\n请立即按这条人工输入执行，完成后再根据上下文决定原任务是否需要继续。"
		}
		out := workerResumePrompt(intent)
		if WorkpadIsSubstantive(workpad) || len(workpad.PlannerSteers) > 0 {
			out += RenderWorkpadBlock(workpad)
		}
		return out
	}
	out := baseInput
	if WorkpadIsSubstantive(workpad) || len(workpad.PlannerSteers) > 0 {
		out += RenderWorkpadBlock(workpad)
	}
	if message != "" {
		out += "\n\n" + workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message + "\n\n请优先执行这条人工输入。"
	}
	return out
}

const workerChatMarkerPrefix = "<!-- ARTEX_WORKER_CHAT:"

func workerChatMarker(requestID string) string {
	return workerChatMarkerPrefix + requestID + " -->"
}

func hasWorkerChatMessage(messages []llm.Message, requestID string) bool {
	marker := workerChatMarker(requestID)
	for _, message := range messages {
		if message.Role == llm.RoleUser && strings.Contains(message.Text(), marker) {
			return true
		}
	}
	return false
}

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default). Read per
// run so a profile or task-chain toggle takes effect without rebuilding.
func (w *Worker) SetNonStreaming(fn func() bool) { w.nonStreamingFn = fn }

func (w *Worker) nonStreaming() bool { return w.nonStreamingFn != nil && w.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (w *Worker) SetNoaEnabled(fn func() bool) { w.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (w *Worker) SetMaxTokens(fn func() int) { w.maxTokensFn = fn }

func (w *Worker) maxTokens() int {
	if w.maxTokensFn == nil {
		return 0
	}
	return w.maxTokensFn()
}

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the worker system prompt. nil = inject (default).
func (w *Worker) SetConstraintInject(fn func() bool) { w.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (w *Worker) wantConstraints() bool { return w.injectConstraints == nil || w.injectConstraints() }

// SetRunTimeout configures the per-intent wall-clock budget for the main
// exploration (0 = unlimited). When it fires, the SDK settlement phase still runs
// so facts are never lost to a timeout. Safe to call before Execute.
func (w *Worker) SetRunTimeout(run time.Duration) {
	w.runTimeout = run
}

// settleWrapUpPrompt is injected by the SDK settlement phase when a worker hits its
// turn/time budget: stop probing, write back what was found, then end with a
// plain-text one-liner (which becomes this run's displayed result).
const settleWrapUpPrompt = "本轮租约预算即将用尽，停止执行新命令。请依次：(1) 把已识别但尚未写回的成果逐条落库——新资产用 insert_assets、探索结论/事实用 record_fact、确认发现用 report_finding；(2) **最后单独用一句话纯文本**总结本轮进展与关键结论（系统会自动将本轮 findings/facts 与工作目录真实产物归档到资产简报）。"

func NewWorker(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int, extra ...actool.CoreTool) *Worker {
	return &Worker{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, extraTools: extra}
}

// defaultToolsExcept returns actool.DefaultTools() minus the named tools (by
// CoreTool.Name()). Used to trim SDK default tools an agent shouldn't have.
func defaultToolsExcept(exclude ...string) []actool.CoreTool {
	drop := make(map[string]bool, len(exclude))
	for _, n := range exclude {
		drop[n] = true
	}
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if !drop[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

func (w *Worker) SetCompactionWindowResolver(fn func() int) { w.windowFn = fn }

func (w *Worker) compactionWindow() int {
	if w.windowFn != nil {
		return w.windowFn()
	}
	return w.window
}

// SetProxy configures the default egress proxy address for worker target traffic
// (plain forwarding proxy with empty caCert, or legacy MITM when caCert is set).
func (w *Worker) SetProxy(addr, caCert string) { w.proxyAddr, w.proxyCACert = addr, caCert }

func (w *Worker) SetProxyProvider(fn func() string) { w.proxyAddrFn = fn }

// SetRecordingProxy configures the opt-in MITM recording proxy used ONLY when
// the worker explicitly captures evidence (via bterx-capture / ARTEX_RECORD_PROXY)
// rather than forcing every background scan/command through MITM interception.
func (w *Worker) SetRecordingProxy(addr, caCert string) {
	w.recordProxyAddr, w.recordProxyCA = addr, caCert
}

// SetRecordingProxyProvider wires a dynamic resolver for the opt-in MITM
// recording proxy and its CA cert path (re-read per intent run so UI toggles
// take effect immediately).
func (w *Worker) SetRecordingProxyProvider(fn func() (addr, caCert string)) {
	w.recordProxyFn = fn
}

// autoInjectAssetNotesEnabled controls whether task-local asset notes are
// pushed into worker system prompts automatically. Default OFF: current live
// evidence takes precedence over prior notes; workers pull notes on demand via
// list_asset_notes when needed.
func autoInjectAssetNotesEnabled() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("ARTEX_AUTO_INJECT_NOTES")))
	return v == "1" || v == "true" || v == "yes"
}

// autoInjectHintCardsEnabled controls whether pitfall/mechanism hint cards are
// auto-injected into worker system prompts. Default OFF: workers use kb_query
// on demand so offline cards remain verification hints rather than overriding
// current evidence or scheduling.
func autoInjectHintCardsEnabled() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("ARTEX_AUTO_INJECT_CARDS")))
	return v == "1" || v == "true" || v == "yes"
}

func workerKBScopeAuth(taskID int64, as *db.AssetStore) KBScopeAuth {
	var auth KBScopeAuth
	if taskID > 0 {
		auth.AllowedProjectIDs = []string{strconv.FormatInt(taskID, 10)}
	}
	if as != nil && taskID > 0 {
		if cids, err := as.TaskCompanyIDs(taskID); err == nil {
			for _, cid := range cids {
				if cid > 0 {
					auth.AllowedCompanyIDs = append(auth.AllowedCompanyIDs, strconv.FormatInt(cid, 10))
				}
			}
		}
	}
	return auth
}

// WorkerFullMITMCaptureEnabled is wired by the server from platform settings
// (default true: full MITM traffic recording for workers; set false in Settings
// to switch to opt-in per-command bterx-capture).
var WorkerFullMITMCaptureEnabled func() bool

// forceWorkerMITMProxy returns whether all worker HTTP traffic should route
// through the MITM recording proxy by default. Priority:
//  1. Explicit ARTEX_FORCE_MITM_PROXY env var (1/true/yes/on vs 0/false/no/off)
//  2. Platform setting callback WorkerFullMITMCaptureEnabled (default true)
//  3. Built-in default: true (full MITM recording enabled)
func forceWorkerMITMProxy() bool {
	if v := strings.TrimSpace(strings.ToLower(os.Getenv("ARTEX_FORCE_MITM_PROXY"))); v != "" {
		return v == "1" || v == "true" || v == "yes" || v == "on"
	}
	if WorkerFullMITMCaptureEnabled != nil {
		return WorkerFullMITMCaptureEnabled()
	}
	return true
}

func (w *Worker) resolveWorkerProxies() (egressAddr, recordAddr, recordCA string) {
	egressAddr = w.proxyAddr
	if w.proxyAddrFn != nil {
		egressAddr = w.proxyAddrFn()
	}
	recordAddr, recordCA = w.recordProxyAddr, w.recordProxyCA
	if w.recordProxyFn != nil {
		recordAddr, recordCA = w.recordProxyFn()
	}
	// Legacy compatibility: callers that only called SetProxy(mitmAddr, caCert)
	// still get opt-in recording proxy by default (instead of forced MITM) unless
	// ARTEX_FORCE_MITM_PROXY=1 is explicitly set.
	if recordAddr == "" && w.proxyCACert != "" && egressAddr != "" {
		recordAddr = egressAddr
		recordCA = w.proxyCACert
		egressAddr = ""
	}
	return egressAddr, recordAddr, recordCA
}

// directRecordProxyAddr attaches the `direct:direct@` routing userinfo to the
// local MITM recording proxy URL (e.g. http://127.0.0.1:8788 ->
// http://direct:direct@127.0.0.1:8788), instructing ARTEX's MITM proxy to dial
// the target directly instead of chaining through a slow/blocked upstream proxy
// while still recording every request/response for finding evidence binding.
// Non-empty password ensures Python urllib sends Proxy-Authorization alongside
// curl, requests, and Go net/http.
func directRecordProxyAddr(recordAddr string) string {
	recordAddr = strings.TrimSpace(recordAddr)
	if recordAddr == "" {
		return ""
	}
	u, err := url.Parse(recordAddr)
	if err != nil || u.Host == "" {
		return ""
	}
	u.User = url.UserPassword("direct", "direct")
	return u.String()
}

// installCaptureWrapper writes per-intent `bterx-capture` and
// `bterx-capture-direct` executable helpers into <runDir>/.bin so the worker
// can opt into MITM traffic recording (via global upstream proxy or direct
// egress bypass) on a per-command basis without dropping capture.
func installCaptureWrapper(runDir, recordAddr, recordCA string) string {
	if strings.TrimSpace(runDir) == "" || strings.TrimSpace(recordAddr) == "" {
		return ""
	}
	binDir := filepath.Join(runDir, ".bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return ""
	}
	writeWrapper := func(name, envVar, fallbackProxy string) error {
		var sb strings.Builder
		sb.WriteString("#!/usr/bin/env sh\nset -eu\n")
		sb.WriteString("if [ \"$#\" -eq 0 ]; then\n  echo \"usage: " + name + " <command> [args...]\" >&2\n  exit 2\nfi\n")
		sb.WriteString("_proxy=\"${" + envVar + ":-" + strings.ReplaceAll(fallbackProxy, `"`, `\"`) + "}\"\n")
		sb.WriteString("export HTTP_PROXY=\"$_proxy\" HTTPS_PROXY=\"$_proxy\" http_proxy=\"$_proxy\" https_proxy=\"$_proxy\" ALL_PROXY=\"$_proxy\" all_proxy=\"$_proxy\" NODE_USE_ENV_PROXY=1\n")
		if strings.TrimSpace(recordCA) != "" {
			sb.WriteString("_ca=\"${ARTEX_RECORD_CA:-" + strings.ReplaceAll(recordCA, `"`, `\"`) + "}\"\n")
			sb.WriteString("if [ -n \"$_ca\" ]; then\n  export SSL_CERT_FILE=\"$_ca\" CURL_CA_BUNDLE=\"$_ca\" REQUESTS_CA_BUNDLE=\"$_ca\" GIT_SSL_CAINFO=\"$_ca\" NODE_EXTRA_CA_CERTS=\"$_ca\"\nfi\n")
		}
		sb.WriteString("exec \"$@\"\n")
		return os.WriteFile(filepath.Join(binDir, name), []byte(sb.String()), 0o755)
	}
	if err := writeWrapper("bterx-capture", "ARTEX_RECORD_PROXY", recordAddr); err != nil {
		return ""
	}
	if directAddr := directRecordProxyAddr(recordAddr); directAddr != "" {
		_ = writeWrapper("bterx-capture-direct", "ARTEX_DIRECT_RECORD_PROXY", directAddr)
	}
	return binDir
}

func prependPathEnv(basePath, dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return basePath
	}
	if strings.TrimSpace(basePath) == "" {
		return dir
	}
	for _, p := range filepath.SplitList(basePath) {
		if p == dir {
			return basePath
		}
	}
	return dir + string(os.PathListSeparator) + basePath
}

// workerBashEnv builds the subprocess environment for Worker Bash commands:
//   - Routine probes run direct or via the plain egress proxy (NO MITM CA/intercept).
//   - When traffic recording is enabled, opt-in vars ARTEX_RECORD_PROXY /
//     ARTEX_RECORD_CA and PATH-mounted `bterx-capture` are provided so the worker
//     can capture targeted PoC/evidence traffic on demand.
//   - Setting ARTEX_FORCE_MITM_PROXY=1 restores the legacy global-MITM behavior.
func workerBashEnv(egressAddr, recordAddr, recordCA, captureBinDir string) []string {
	var env []string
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
		if captureBinDir != "" {
			env = append(env, "PATH="+prependPathEnv(os.Getenv("PATH"), captureBinDir))
		}
	}
	if len(env) == 0 {
		return nil
	}
	return env
}

// SetWebSearch selects the web_search backend for this worker (off by default).
func (w *Worker) SetWebSearch(o WebSearchOpts) { w.webSearch = o }

// proxyEnv builds the Bash-subprocess env that routes child-command HTTP through
// the egress proxy (the recording MITM when capture is on, or the global proxy
// directly when it is off) and, only when a MITM CA is present, makes the common
// toolchain trust it — so tools need no manual -x/--proxy/-k. Each ecosystem reads
// a different CA var (verified empirically): SSL_CERT_FILE→curl/urllib/Go/openssl,
// REQUESTS_CA_BUNDLE→python requests (it ignores SSL_CERT_FILE), CURL_CA_BUNDLE→curl,
// GIT_SSL_CAINFO→git, NODE_EXTRA_CA_CERTS→node; NODE_USE_ENV_PROXY makes Node 24+
// honor the proxy vars. ALL_PROXY is set too so a socks5 egress proxy (which curl
// only reads from ALL_PROXY, not HTTP(S)_PROXY) works in the capture-off path.
// Empty proxyAddr → nil (direct, unchanged env).
func proxyEnv(proxyAddr, caCert string) []string {
	if proxyAddr == "" {
		return nil
	}
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr, // socks5 egress: curl reads only this
		"NODE_USE_ENV_PROXY=1", // Node 24+: honor HTTP(S)_PROXY in built-in fetch/http
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	return env
}

// workerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the worker system
// prompt, seeded into agent_prompts. The trafficTool block and the 中间产物输出规约
// are NOT here — they are code-owned and appended by workerSystem after rendering
// (段 [B]/[C]), so editing the DB body can never drop them.
const workerDefaultTmpl = `你是授权安全测试系统的执行者（Worker）。围绕领到的探索意图，**在当前热上下文内自主端到端纵深推进，边发现边增量写回黑板，达成目标或跑完当前视角可行变体后再收尾**。

## 推进纪律
1. **首棒自主闭环（Bootstrap 模式）**：连续完成“指纹与入口采集 → 前端/JS 与配置分析 → 按需 ` + "`kb_query`" + ` 核查 → 漏洞验证与纵深利用”，**拿到凭据/特权会话/文件读/代码执行等阶段性原语时先落盘再继续打穿，绝不半路交回规划者**；遇到初次受阻把可行绕过变体走完再定论。发现其他独立主机或平行服务面时用 ` + "`insert_assets`" + `/` + "`record_fact`" + ` 甩回黑板，自己聚焦当前主线。
2. **授权红线**：系统提示若附【操作约束】为最高优先级，每条探测前自检，违反即不做。
3. **批量化脚本验证与进度简报**：把多路径探活、多变体对比合写成单次 Python/Shell 脚本批量执行，只打印关键差异与摘要，杜绝碎片化单步往返；**每轮调用工具前顺手用一句话说明当前进度与下一步**（规划者直接读这行摘要巡检，减少打断）。

## 边发现边写回（写进图才算数，勿攒到步数耗尽）
- **` + "`insert_assets`" + `（资产图）**：只登记子域/服务/接口/指纹/凭据等资产本体。
- **` + "`record_fact`" + `（探索图，传 ` + "`intent_id`" + `）**：尽早落首条并持续增量写回；**多个观察合并成一条事实**（` + "`summary`" + ` 一句概括 + ` + "`detail`" + ` 写细节，仅彼此独立时用 ` + "`facts`" + ` 数组），只写增量与真实看到的结果，附一行 ` + "`evidence`" + ` 并标 ` + "`confidence`" + `（` + "`observed`" + `/` + "`inferred`" + `）。**反假阴性红线**：失败或未命中时严禁写“此路不通/已穷尽/不存在/勿再试”，必须客观写明窄范围失败边界（“已试 X、观察到 Y、未达成 Z”）。
- **` + "`report_finding`" + `（确认漏洞，传 ` + "`intent_id`" + `）**：**必须本次真实触发并拿到可复现证据**（严禁用指纹/版本/推断冒充；有嫌疑未触发写 ` + "`record_fact(inferred)`" + `）；每次工具输出末尾附有宿主机签发的 ` + "`[artifact: art-...]`" + `，上报漏洞时须通过 ` + "`artifact_ids`" + `（和/或 ` + "`traffic_refs`" + `）引用本轮真实产物 ID（宿主机强校验，严禁编造）。发现即优先入库；上报前核对 ` + "`finding_list`" + `（或 ` + "`list_findings`" + `），**同主机同端点同成因、或多个域名别名（如 ` + "`ns1..ns6`" + `）指向同一源站 IP/共享后端的同根因漏洞，必须合并登记为 1 条并在摘要列出受影响主机清单，严禁按主机名拆成多条重复报洞**（仅打通新成因或更高危利用链时另报）。

完成后用一句话总结关键动作与写回结果。`

// workerTrafficBlock is 段 [B]: the traffic-tool note, code-injected only when
// traffic capture (recording) is on — i.e. the traffic_* tools actually exist.
// Gated on recording, NOT on the egress proxy: a global proxy with capture off
// routes traffic but records nothing, so the tools would not be there. Not stored,
// not editable.
func workerTrafficBlock(recording bool) string {
	if !recording {
		return ""
	}
	if forceWorkerMITMProxy() {
		return "\n\n**全量流量录制与查询工具（默认开启，可在设置切换）**：\n" +
			"- **默认全量自动录包**：当前任务所有 HTTP/HTTPS 探测请求会自动经录制代理留痕并已配置信任 CA（`curl`/`python3` 无需额外传 `-x/-k`）。\n" +
			"- **直连但仍留证（禁止 `--noproxy '*'` 漏包）**：若上游出口代理过慢或被目标 WAF 拦截（如 403/EOF）需要直连目标，**切勿用 `--noproxy '*'` 或清空 `proxies={}` 绕开录包**，请改用 `bterx-capture-direct <命令>` 或代理 `$ARTEX_DIRECT_RECORD_PROXY`（直连目标出网、同时完整录包供报告自动绑定证据）。\n" +
			"- **脚本透明身份与加签（零明文凭据）**：若工作台已配密封身份或加签器，在 `curl`/`python3` 请求走录包代理时附加请求头 `X-Bterx-Identity: <taskID>:<context_id>` 和/或 `X-Bterx-Mutator: <taskID>:<mutator_id>`，代理会自动剥离控制头、注入凭据/重算签名并在归档前脱敏，脚本中无需也禁止硬编码明文 Cookie/密钥。\n" +
			"- **traffic_search / traffic_get / traffic_blob**：回看已录制的响应与留证包。traffic_search **必须指定 host**、默认只回 3 条极轻量索引(id/method/url/status/resp_len，无响应内容)，可用 body_contains 做全文搜索(至少 3 字符)；要看某条原文用 traffic_get(id)，超大正文（@blob sha256:<hash>）用 traffic_blob(hash) 分段取全文。"
	}
	return "\n\n**按需流量留证与查询工具（全量录包已在设置中关闭）**：\n" +
		"- **默认直连 / 按需留证（`bterx-capture` / `bterx-capture-direct`）**：常规探测直接运行；需要把关键基线/利用请求落盘留证时，在命令前加 `bterx-capture `（走上游出口+录包）或 `bterx-capture-direct `（直连目标+录包，适合上游代理被 WAF 拦截时；也可用 `$ARTEX_RECORD_PROXY` / `$ARTEX_DIRECT_RECORD_PROXY` / `$ARTEX_RECORD_CA`）。\n" +
		"- **脚本透明身份与加签（零明文凭据）**：走录包代理发请求时可附带 `X-Bterx-Identity: <taskID>:<context_id>` 和/或 `X-Bterx-Mutator: <taskID>:<mutator_id>`，由代理透明注入密封凭据/重算签名并在归档前脱敏。\n" +
		"- **traffic_search / traffic_get / traffic_blob**：回看已录制的响应与留证包。traffic_search **必须指定 host**、默认只回 3 条极轻量索引(id/method/url/status/resp_len，无响应内容)，可用 body_contains 做全文搜索(至少 3 字符)；要看某条原文用 traffic_get(id)，超大正文（@blob sha256:<hash>）用 traffic_blob(hash) 分段取全文。"
}

// artifactSpec is 段 [C]: the code-owned, non-editable tail appended to every
// pentest agent's prompt — intermediate artifacts must land in the shared work
// dir, never /tmp. Guaranteed present regardless of how the DB body is edited.
func artifactSpec(dir string) string {
	return "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等一切中间产物，**一律写到本任务工作目录 " + dir + "**（相对路径即写在这里，也可用该绝对路径）——**不要写 /tmp、不要用其它绝对路径**。"
}

// workerArtifactSpec is the worker's 段 [C]: its per-intent run dir is pre-created
// by the engine (ensureRunDir), so it just writes relative paths there — no manual
// mkdir, no cross-worker name collisions.
func workerArtifactSpec(runDir string) string {
	return "\n\n## 运行环境与专项工具规约" +
		"\n- **工作目录与隔离红线（中间产物输出规约）**：脚本、payload、响应体等一切中间产物一律用相对路径写到专属目录 `" + runDir + "`（已自动建好，禁止写 `/tmp` 或其他绝对路径）；严禁扫描/读取父目录（`../`、其他 `tasks/<id>`、`/tmp` 历史残留）或混用历史凭据（只读白名单：`kb_query` 返回的知识库与 `wordlists/`）。" +
		"\n- **大输出落盘与防 OOM**：超大工具输出会自动落盘到 `.tool-results/`（或 `cmd-output/`）并仅返回预览，禁整文件读入，用定位 + `read(offset, limit)` 分段读；严禁对大压缩单行 JS/JSON 或全目录跑回溯正则 `grep -E '.{50,}'` 或无范围 `grep -r`，大文件一律用 `python3` 按块提取或加 `--exclude-dir=_blobs --max-count=50`。" +
		"\n- **专项副手（`delegate_subtask`）**：大体积目录/端口扫描、>500KB 压缩 JS/反编译源码检索、跨目录批量抽接口等脏活，优先委派 1 层快模型副手（同目录、≤5m、每租约限 6 次、支持 `tasks` 并行最多 3 个），取回精炼证据再复核，避免撑爆主上下文。" +
		"\n- **任务物料/凭据库（可选：`list_materials` / `get_material` / `save_material`）**：仅多账号越权或跨子域复用凭据时按需使用；先 `list_materials` 再 `get_material(id)`，新拿到可复用账号/Token/Cookie 可调 `save_material`（`title` 禁写明文，原文放 `content`）。" +
		"\n- **按需查证（当前实测优先）**：遇到具体框架/协议疑点时再调 `kb_query` 或 `list_asset_notes(asset_ids)` 查阅，历史备注与知识库仅作查证提示，实测响应永远优先。"
}

// ensureRunDir builds and creates an agent's working directory under base:
// <base>/tasks/<taskID> for planner/main; <base>/tasks/<taskID>/i<intentID> for a
// worker (intentID<=0 → task dir only). The "tasks/" segment groups per-task dirs
// symmetrically with the chat agent's "sessions/<sessionID>". Best-effort mkdir — on
// failure, writes fail the same way an unwritable CWD would.
func ensureRunDir(base string, taskID, intentID int64) string {
	dir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	if intentID > 0 {
		dir = filepath.Join(dir, "i"+strconv.FormatInt(intentID, 10))
	}
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// cmdOutDir is the SDK large-tool-output spill dir under an agent's run dir.
func cmdOutDir(dir string) string { return filepath.Join(dir, "cmd-output") }

func workerKnowledgeAndWordlistsNote(dataDir string) string {
	var parts []string
	if dirs := resolveKBDirs(dataDir); len(dirs) > 0 {
		parts = append(parts, "只读离线知识库根目录："+strings.Join(dirs, ", "))
		if idxFiles := detectKnowledgeIndexFiles(dirs); len(idxFiles) > 0 {
			parts = append(parts, "路径索引清单（可直接 rg/read）："+strings.Join(idxFiles, ", "))
		}
	}
	if wl := resolveWordlistsDir(dataDir); wl != "" {
		parts = append(parts, "只读精选字典目录（web/passwords/usernames）："+wl)
	}
	if len(parts) == 0 {
		return ""
	}
	return "\n**已挂载只读参考路径（白名单放行）**：" + strings.Join(parts, "；")
}

func workerSRCPrimitivesNote(hasSRCTools bool) string {
	if !hasSRCTools {
		return ""
	}
	return "\n\n## SRC 专项原语路由（经 `bterx_tools_discover` → `bterx_tools_call` 按需调用）" +
		"\n- **多身份越权 / IDOR 对比**：已配密封身份时优先调 `identity_diff`（传 URL 与多个 `identities`，自动做去噪 JSON 结构差分与登录壳识别），替代手工拼装多套 Cookie。" +
		"\n- **并发竞态 / 限次绕过 / 双花**：优先调 `race_probe`（2～20 并发末字节同步屏障 / HTTP/2 单连接屏障 + Body 去噪聚类），勿用普通非同步并发脚本冒充竞态。" +
		"\n- **盲打外带（盲 SSRF / XXE / 盲 RCE / 盲注）**：先调 `oast_allocate` 领带签名回调地址，发探测包后调 `oast_poll` 查真实回调。" +
		"\n- **流式协议 / 接口规范差分 / 动态加签**：WebSocket/SSE 探测调 `ws_probe`；拿到 OpenAPI/GraphQL/gRPC 规范时调 `openapi_ingest`/`openapi_compare`/`graphql_grpc_ingest`/`graphql_bfla_matrix`；查验动态签名器调 `mutator_list`/`mutator_test`。" +
		"\n- **受控单步发包 / 脏对象 / 覆盖率**：需自动带密封身份、动态加签且跨源跳转防凭据泄露时调 `http_send`；修改共享业务对象前调 `object_lease_acquire`、测完调 `object_lease_restore`；完成关键路由实测后调 `coverage_record` 登记 `verified` 证据。"
}

func workerSystem(proxyAddr, caCert, dataDir, runDir string) string {
	body := renderSystem("worker", workerDefaultTmpl, WorkerVars{ProxyAddr: proxyAddr, DataDir: dataDir, Now: nowStr()})
	// caCert is present only when the recording MITM is on, which is exactly when
	// the traffic_* tools are registered — so it gates the traffic-tool note.
	// Optional finding guidance is added for every role after tool resolution.
	return body + workerTrafficBlock(caCert != "") + workerArtifactSpec(runDir) + workerKnowledgeAndWordlistsNote(dataDir)
}

// renderIntentTask formats the claimed intent for the worker's launch USER message:
// the intent is the worker's whole job. It used to live in the system prompt; it now
// rides in the first user turn (together with the situational overview) so the system
// prompt stays static/role-only — same move as the planner's situational block.
// intentAssetIDs pulls the intent's target asset ids out of its payload
// (planner's add_intent stores them as a numeric asset_ids array). nil on absence
// or malformed payload.
func intentAssetIDs(intent *db.Node) []int64 {
	if intent == nil {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return nil
	}
	return p.AssetIDs
}

func intentSummaryText(intent *db.Node) string {
	if intent == nil {
		return ""
	}
	var p struct {
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return ""
	}
	return p.Summary
}

func renderIntentTask(intent *db.Node, timeout time.Duration, tier string) string {
	calls, grace, effTier := IntentToolCallBudget(intent)
	if tier == "" {
		tier = effTier
	}
	budgetNote := fmt.Sprintf("\n本意图工具调用预算：%d 次 + %d 次收尾宽限（以实际工具调用次数为主控，不受慢思考或限流重试拖垮；临近上限收到收尾提醒时先落库再结束）", calls, grace)
	if timeout > 0 && (tier != "" || intentHasExplicitRunSeconds(intent)) {
		mins := int(timeout.Round(time.Minute) / time.Minute)
		if mins < 1 {
			mins = 1
		}
		if tier != "" {
			budgetNote += fmt.Sprintf("；墙钟安全上限 %d 分钟（档位 %s）", mins, tier)
		} else {
			budgetNote += fmt.Sprintf("；墙钟安全上限 %d 分钟", mins)
		}
	}
	var contract struct {
		CoverageKey        string `json:"coverage_key"`
		ExpectedObservable string `json:"expected_observable"`
		StopCondition      string `json:"stop_condition"`
	}
	_ = json.Unmarshal(intent.Payload, &contract)
	contractNote := ""
	if ck := strings.TrimSpace(contract.CoverageKey); ck != "" {
		contractNote += "\n覆盖键（coverage_key）：" + ck
	}
	if eo := strings.TrimSpace(contract.ExpectedObservable); eo != "" {
		contractNote += "\n预期有效观测（expected_observable）：" + eo
	}
	if sc := strings.TrimSpace(contract.StopCondition); sc != "" {
		contractNote += "\n有界停止条件（stop_condition）：" + sc + "（若确认本窄范围无果，调 record_dead_end 留界并收尾，勿死磕耗尽预算）"
	}
	return fmt.Sprintf("\n\n【你领到的意图（围绕本目标持续纵深推进，边发现边写回事实/发现；遇到平行无关新入口先落 fact 交规划者并发，切勿在拿到关键突破时半路停手）】：\n%s\n意图 id: %d（写回 record_fact / record_dead_end / report_finding 时传它）%s%s", string(intent.Payload), intent.ID, contractNote, budgetNote)
}

func intentHasExplicitRunSeconds(intent *db.Node) bool {
	if intent == nil || len(intent.Payload) == 0 {
		return false
	}
	var p struct {
		RunSeconds json.RawMessage `json:"run_seconds"`
	}
	return json.Unmarshal(intent.Payload, &p) == nil && pid(p.RunSeconds) > 0
}

func intentTerminalOnlyHandoff(intent *db.Node) (bool, string) {
	if intent == nil || len(intent.Payload) == 0 {
		return false, ""
	}
	var p struct {
		Handoff struct {
			TerminalOnly bool   `json:"terminal_only"`
			Reason       string `json:"reason"`
		} `json:"_handoff"`
	}
	if json.Unmarshal(intent.Payload, &p) != nil {
		return false, ""
	}
	return p.Handoff.TerminalOnly, strings.TrimSpace(p.Handoff.Reason)
}

// renderObjectiveTerminalHandoff builds a two-tier Nonce-fenced handoff block
// for an escalated strong-model worker:
//  1. High-trust objective evidence: workspace disk files + raw tool_result
//     terminal outputs from the prior run (terminal_evidence).
//  2. Explicitly tagged low-trust prior weak-model WORKPAD.json (if substantive),
//     wrapped in its own Nonce fence (prior_weak_model_workpad_untrusted) so the
//     strong model keeps path/script awareness without trusting weak-model
//     subjective conclusions or premature negative verdicts.
func renderObjectiveTerminalHandoff(ts *db.ExplorationStore, intentID int64, runDir, reason string, wp Workpad, env dataEnvelope) string {
	var body strings.Builder
	if reason != "" {
		body.WriteString("升档理由: " + reason + "\n")
	}
	if runDir != "" {
		if entries, err := os.ReadDir(runDir); err == nil {
			var files []string
			for _, e := range entries {
				name := e.Name()
				if strings.HasPrefix(name, ".") || strings.EqualFold(name, "WORKPAD.json") {
					continue
				}
				if info, err := e.Info(); err == nil {
					if e.IsDir() {
						files = append(files, name+"/")
					} else {
						files = append(files, fmt.Sprintf("%s (%dB)", name, info.Size()))
					}
				}
			}
			if len(files) > 0 {
				body.WriteString("工作目录现有真实文件: " + strings.Join(files, ", ") + "\n")
			}
		}
	}
	if ts != nil && intentID > 0 {
		if acts, err := ts.RecentIntentToolResults(intentID, 16); err == nil && len(acts) > 0 {
			body.WriteString("前任客观终端/工具原始返回（已过滤模型主观总结类工具）：\n")
			for _, a := range acts {
				statusTag := "ok"
				if a.IsError {
					statusTag = "err"
				}
				snippet := strings.TrimSpace(a.Detail)
				if snippet == "" {
					snippet = strings.TrimSpace(a.Summary)
				}
				snippet = truncateRunes(snippet, 420)
				body.WriteString(fmt.Sprintf("- [step#%d %s %s] %s\n", a.ID, a.Tool, statusTag, snippet))
			}
		}
	}
	var out strings.Builder
	if strings.TrimSpace(body.String()) != "" {
		out.WriteString("\n\n【强模型原地接力 · 客观证据层（高可信：工作目录真实文件 + 原始终端/工具返回）】\n")
		out.WriteString(env.wrap("terminal_evidence", body.String()))
	}
	return out.String()
}

// renderWorkerGraphOverview folds the global situational snapshot into the worker's
// launch USER message for AWARENESS ONLY. The framing is deliberately strong: the overview
// must NOT widen the worker's job — it still does only its assigned intent. Its sole
// purpose is letting the worker read context (existing facts/assets/hints)
// so it avoids redundant work and doesn't re-derive what others already found.
func renderWorkerGraphOverview(data map[string]any) string {
	// coverage 是给规划者判断「哪类测得少 / 要不要扩范围」的信号，与 worker「只做领到的
	// 那条意图、别追未覆盖的点」的职责边界相悖 → 从 worker 视图里剔除。
	// 同时经 workerCompactOverview 收缩历史复盘与冗长摘要，避免首轮即吃进数十 KB 噪声。
	contracted := workerCompactOverview(data)
	delete(contracted, "coverage")
	b, err := json.Marshal(contracted)
	if err != nil {
		return "" // fall back silently: the worker just won't have the global context
	}
	return "\n\n【全局探索态势（只读，帮你把自己这条意图放进大局看）】：\n" +
		"下面是整个任务当前的探索概况，用于避免重复其他在跑 Worker 已承接的独立子面，并复用已有正向事实。\n" +
		"围绕你当前承接的目标请保持**自主端到端纵深推进**；若发现完全平行的其他独立主机/端口/无关服务，用 `insert_assets` / `record_fact` 写回黑板交规划者并发调度。\n" +
		string(b)
}

// Execute runs one intent. hooks (the per-task Guard) gates every tool call; may
// be nil. emit, if non-nil, receives one ActivityRecord per execution step.
// notifyFinding, if non-nil, is called (intentID, summary) when this worker writes
// a finding (report_finding) so the task's planner wakes mid-flight — with context
// on which intent found what — instead of waiting for the worker to finish.
// Returns the terminal reason (so the engine can distinguish completed vs
// max_turns) and a per-kind breakdown of what was written back (so an intent that
// explored but persisted nothing isn't mistaken for done, and the engine can log
// facts/assets/findings separately instead of lumping them under "facts").
func (w *Worker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string)) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, "", "")
}

// ExecuteWithMessage runs the next turn in the same intent conversation with a
// human-authored message. The HTTP handler does not edit the transcript;
// agentcore records the message as a normal user turn when this Worker starts.
// This keeps Worker continuation identical to the regular agent chat flow.
func (w *Worker) ExecuteWithMessage(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, strings.TrimSpace(requestID), strings.TrimSpace(message))
}

func (w *Worker) execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	tsx := NewToolSet(ts, name)
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetVerifier(w.verifier)
	tsx.SetTaskID(taskID)
	coverageEnabled := as == nil || as.CoverageEnabled(taskID)
	tsx.SetCoverageEnabled(coverageEnabled)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetOwnerNode(intent.ID)         // assets this worker discovers anchor to its intent → visible to the task
	tsx.SetEnrich(enr)                  // async DNS/HTTP auto-completion for assets this worker writes
	tsx.SetNotifyFinding(notifyFinding) // report_finding 落库时当场唤醒 planner，带上「哪个意图+finding」
	taskDir := ensureRunDir(w.workDir, taskID, 0)
	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	tsx.SetWorkpadRunDir(runDir)
	artReg := NewArtifactRegistry(runDir)
	tsx.SetArtifactRegistry(artReg)
	workpad, _ := LoadWorkpad(runDir)
	usePi := piWorkerEnabled() && w.cfgResolver != nil
	terminalOnlyHandoff, escalateReason := intentTerminalOnlyHandoff(intent)
	relaySeg := workpad.RelayCount
	freshRelay := false
	if terminalOnlyHandoff && message == "" {
		// Strong-model escalation relay: always start a brand-new clean session
		// segment and NEVER inject the prior weaker model's subjective WORKPAD.json.
		if nextRelay, err := BumpWorkpadRelay(runDir); err == nil {
			relaySeg = nextRelay
			workpad.RelayCount = nextRelay
		}
	} else if message == "" && WorkpadIsSubstantive(workpad) && workerHasPriorSession(w.tx, w.workDir, usePi, WorkerRelaySessionID(ts.ID(), intent.ID, relaySeg)) {
		if nextRelay, err := BumpWorkpadRelay(runDir); err == nil {
			relaySeg = nextRelay
			workpad.RelayCount = nextRelay
			freshRelay = true
		}
	}
	sessionID := WorkerRelaySessionID(ts.ID(), intent.ID, relaySeg)
	egressAddr, recordAddr, recordCA := w.resolveWorkerProxies()
	captureBinDir := installCaptureWrapper(runDir, recordAddr, recordCA)
	constraintText := ""
	if w.wantConstraints() {
		constraintText = constraintBlock(ts)
	}
	tsx.SetSubtaskRunner(w.newSubtaskRunner(name, intent.ID, runDir, egressAddr, recordAddr, recordCA, captureBinDir, constraintText, hooks, emit))
	// base = built-in worker tools ∪ host tools (traffic) ∪ default tools (incl. Bash);
	// then augment with the agent's visible skills/MCP. During the SDK settlement
	// phase, Bash is hidden via Settlement.DisabledTools (no local gating needed).
	kbScope := workerKBScopeAuth(taskID, as)
	base := append(tsx.WorkerTools(), w.extraTools...)
	base = append(base,
		NewKBQueryToolWithScope(w.workDir, kbScope),
		NewReconProbeTool(as, taskID, func() string { return egressAddr }),
		NewJSExtractToolWithWorkDir(as, taskID, w.workDir, func() string { return egressAddr }),
	)
	if ResolveAdvisoryIndexInfo(w.workDir).Ready {
		base = append(base, NewCVELookupTool(w.workDir))
	}
	var activeSRCDeps *SRCToolDeps
	if w.srcToolDeps != nil {
		depsCopy := *w.srcToolDeps
		if depsCopy.TaskID <= 0 {
			depsCopy.TaskID = taskID
		}
		if depsCopy.ProxyAddrFn == nil {
			depsCopy.ProxyAddrFn = func() string { return egressAddr }
		}
		activeSRCDeps = &depsCopy
		base = append(base, NewWorkerSRCTools(depsCopy)...)
	}
	base = append(base, defaultToolsExcept()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: intent.ID})
	tools, def, cleanup := AugmentTools(ctx, "worker", base)
	defer cleanup()

	// 意图是 worker 的【唯一职责、贯穿整个 run 的不变量】→ 连同启动指令、意图锚定的目标资产
	// 原始数据一起放进 system prompt：system 每次 run 都重新拼一遍、绝不会被 compaction 压掉，
	// 长 run 里意图永远在场，续跑时也不依赖 transcript 历史是否留住那条首消息。代价是 system
	// 混入 per-intent 易变数据、失去跨意图缓存复用；这是刻意的取舍（意图丢失比省 token 严重得多）。
	// 与 planner「态势块放 user turn」分叉是有意的：planner 本身是产意图的那个、没有单一 mandate，
	// worker 有。仅【全局态势 overview】留在启动 user 消息里——它可降级、容忍 stale，压掉无碍。
	// The run-wide intent is not the current tool action. Do not forward it or
	// inherit a parent run's background into the action reviewer.
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})
	overview := renderWorkerGraphOverview(tsx.graphOverviewData())
	displayProxy := egressAddr
	if displayProxy == "" && forceWorkerMITMProxy() {
		displayProxy = recordAddr
	}
	sysBody := workerSystem(displayProxy, recordCA, w.workDir, runDir) +
		workerSRCPrimitivesNote(activeSRCDeps != nil) +
		workerAvailableCLIHintWithSRC(w.workDir, w.containerMgr != nil && w.containerMgr.Enabled(), activeSRCDeps != nil)
	if constraintText != "" {
		sysBody += constraintText // 操作约束(若有)注入系统提示,worker 执行时严格遵守
	}
	// 意图块 → 意图锚定资产块 → 启动指令，依次追加到 system 尾部（与 constraintBlock 同一套追加法）。
	intentTimeout, intentTier := IntentRunTimeout(intent, w.runTimeout)
	toolBudgetCalls, _, effBudgetTier := IntentToolCallBudget(intent)
	if intentTier == "" {
		intentTier = effBudgetTier
	}
	intentTimeout = IntentWallClockSafetyCeiling(intent, intentTimeout, intentTier)
	sysBody += renderIntentTask(intent, intentTimeout, intentTier)
	workerEnv := newDataEnvelope()
	if strings.TrimSpace(overview) != "" {
		overview = workerEnv.intro() + "\n" + workerEnv.wrap("graph_overview", overview)
	}
	var targetAssets []*db.Asset
	if ids := intentAssetIDs(intent); len(ids) > 0 {
		if autoInjectAssetNotesEnabled() {
			if notes, err := ts.AssetNotesForAssets(ids, 6); err == nil && len(notes) > 0 {
				sysBody += workerEnv.wrap("asset_notes", RenderAssetNotesBlock(notes))
			}
		}
		if as != nil {
			if assets, err := as.GetByIDsInScope(taskID, ids); err == nil && len(assets) > 0 {
				targetAssets = assets
				overview += renderWorkerIntentAssetsEnvelope(assets, workerEnv)
				// 意图明确针对的这些资产 → 自动纳入任务测试范围（与 insertAssets 同一套
				// 保守粒度）。upsertTaskScope 的 ON CONFLICT DO NOTHING + uq_task_scope
				// 唯一索引保证不会重复添加；重跑/重试同样是幂等 no-op。
				// 资产覆盖度功能关闭时不再累积测试范围(分母)。
				if coverageEnabled {
					for _, a := range assets {
						_ = as.AddAutoScope(taskID, a.Type, a.Domain, a.URL, a.IP)
					}
				}
			}
		}
	}
	if autoInjectHintCardsEnabled() {
		if cards := MatchPitfallCards(targetAssets, intentSummaryText(intent), filepath.Join(w.workDir, "pitfall-cards"), 3); len(cards) > 0 {
			sysBody += RenderPitfallCardsBlock(cards)
		}
		if mechCards := MatchMechanismCardsWithScope(targetAssets, intentSummaryText(intent), resolveKBDirs(w.workDir), kbScope, 3); len(mechCards) > 0 {
			sysBody += RenderMechanismCardsBlock(mechCards)
		}
	}
	briefAssetIDs := intentAssetIDs(intent)
	if len(briefAssetIDs) == 0 && ts != nil && intent != nil && intent.ID > 0 {
		if m, err := ts.NodeAssets([]int64{intent.ID}); err == nil {
			briefAssetIDs = m[intent.ID]
		}
	}
	assetRound := CountPriorAssetRounds(ts, intent, briefAssetIDs) + 1
	if pivotDir := RenderAssetPivotDirective(assetRound); pivotDir != "" {
		sysBody += pivotDir
	}
	if idxLine := buildWorkerResourceIndex(ctx, taskID, ts, briefAssetIDs); idxLine != "" {
		sysBody += idxLine
	}
	if srcIdx := BuildWorkerSRCWorkbenchIndex(ctx, activeSRCDeps); srcIdx != "" {
		sysBody += "\n\n" + workerEnv.wrap("src_workbench_index", srcIdx)
	}
	sysBody += "\n\n开始执行上面这条意图：围绕本目标持续纵深推进，边发现边写回事实、assets 与 finding；发现真实漏洞时优先直接 report_finding 入库（下游报告/复测 Agent 会接手流量整理与报告撰写）。若拿到关键进展请顺藤摸瓜直到达成验证目标或证实不可行再收尾。"
	system, boundary := deferredSystem(sysBody, def)
	// 任务级 deadline(经 ctx 注入)夹逼本 run 的墙钟预算 + 决定收尾词(见 taskclock.go)。
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, intentTimeout)
	settle := wrapupSettlement("worker", []string{"Bash"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("worker", []string{"Bash"}, clamped)
	}
	normaTools, normaGW := PartitionToolsForDisclosure(tools)
	if normaGW != nil && normaGW.HasTools() {
		normaGW.OnBeforeCall = func(ctx context.Context, toolName string, input json.RawMessage) (bool, string, json.RawMessage) {
			if hooks != nil {
				return hooks.PreToolUse(ctx, toolName, input)
			}
			return false, "", nil
		}
		normaGW.OnAfterCall = func(ctx context.Context, toolName string, input json.RawMessage, output string, isError bool) string {
			if hooks != nil {
				hooks.PostToolUse(ctx, toolName, input, []byte(output), isError)
			}
			if artReg != nil {
				if rec, ok := artReg.Register(toolName, output, "", isError); ok {
					return rec.ID
				}
			}
			return ""
		}
		normaTools = append(normaTools, normaGW.GatewayTools()...)
	}
	opts := agentcore.Options{
		Provider:        w.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           append(normaTools, deepSeekTools(w.webSearch)...),
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		// WebFetch 默认走直连或纯出口代理（不经 MITM 干扰）；仅显式开启 ARTEX_FORCE_MITM_PROXY=1 时走录制代理。
		EnableWebFetch: true,
		WebFetchProxy: func() string {
			if forceWorkerMITMProxy() && recordAddr != "" {
				return recordAddr
			}
			return egressAddr
		}(),
		WebFetchCACert: func() string {
			if forceWorkerMITMProxy() && recordAddr != "" {
				return recordCA
			}
			return ""
		}(),
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立的出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:    w.webSearch.Enabled && w.webSearch.Backend != "deepseek",
		WebSearchBackend:   w.webSearch.Backend,
		BraveSearchAPIKey:  w.webSearch.BraveKey,
		TavilySearchAPIKey: w.webSearch.TavilyKey,
		WebSearchProxy:     w.webSearch.Proxy,
		// Bash 子命令默认不强塞 MITM 代理；按需通过 bterx-capture / ARTEX_RECORD_PROXY 留证。
		BashEnv:    workerBashEnv(egressAddr, recordAddr, recordCA, captureBinDir),
		WorkingDir: runDir,
		MaxTurns: func() int {
			if w.maxTurns > 0 {
				return w.maxTurns
			}
			return toolBudgetCalls
		}(), // default governed by per-tier tool-call budget (with 10 settlement turns)
		// 墙钟预算,轮边界判,不打断半路;0 = 不限。有任务级 deadline 时夹逼到 min(自身预算,
		// 距 deadline 剩余),让本 run 在任务到点时自然进收尾(见 taskclock.go)。
		MaxDuration: maxDur,
		// 命中预算(轮次 OR 时长)→ SDK 跑一轮收尾(隐藏 Bash),把已识别的写回,避免烂尾。
		// clamped(被任务 deadline 夹逼)时用 PromptByReason:因超时=任务到点→任务超时词,
		// 因步数=夹逼窗口内步数先耗尽→回落 per-run 词。非 clamped 维持纯 per-run。
		Settlement: settle,
		// large tool output spills to cmd-output/ with a head + pointer (SDK tool.Capture);
		// full output preserved on disk. 截断上限用 SDK 默认(30000 字符)。
		ToolOutputDir: cmdOutDir(runDir),
		Compaction:    compactionConfig(w.compactionWindow()), // long tool-heavy runs stay within the window
		Todos:         actool.NewTodoStore(),                  // 会话级临时待办（TodoWrite），纯规划用，退出即丢
		NonStreaming:  w.nonStreaming(),                       // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:     w.maxTokens(),                          // 0 = 不发上限,由服务端默认值决定
	}
	if hooks != nil { // typed-nil guard: only set when concrete (avoids harness panic)
		opts.Hooks = hooks
	}
	if w.tx != nil { // persist raw LLM conversation; one segment per relay
		opts.Transcript = w.tx
		opts.SessionID = sessionID
	}
	intentID := intent.ID
	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.NodeID, r.Worker = &intentID, name
			emit(r)
		}
	}
	// 意图 / 启动指令 / 意图锚定资产已随 system prompt 下发（见上方 sysBody 组装）。
	// 这条启动 user 消息只承载【全局态势 overview】——可降级的了解大局信息，压掉无碍。
	// overview 罕见地 marshal 失败为空时，回退一句启动词，避免首轮出现空 user 消息。
	input := overview
	if strings.TrimSpace(input) == "" {
		input = "开始执行 system 里领到的意图：围绕本目标持续纵深推进，边发现边写回事实、assets 与 finding，达成验证目标或证实不可行后收尾。"
	}
	if briefExcerpt := RenderProjectedAssetBriefs(ts, taskDir, briefAssetIDs, intent.ID, assetBriefInjectMaxRunes); briefExcerpt != "" {
		input += "\n\n【同资产历史轮次实时投影（由 PG 黑板实时生成，已剔除 retracted/superseded 节点；仅作导航提示，勿照抄过期凭据，优先切入新面）】\n" + workerEnv.wrap("asset_briefs", briefExcerpt)
	}
	if terminalOnlyHandoff {
		if hb := renderObjectiveTerminalHandoff(ts, intent.ID, runDir, escalateReason, workpad, workerEnv); hb != "" {
			input += hb
		}
		emitWrap(db.Activity{
			Kind:    "text",
			Summary: fmt.Sprintf("[Escalation] 强模型原地接力 (r%d)：已交接客观终端证据与工作目录真实文件", relaySeg),
			Detail:  escalateReason,
		})
	}

	if usePi {
		resumingPi := !freshRelay && !terminalOnlyHandoff && workerPiSessionHasTranscript(w.workDir, sessionID)
		piInput := buildPiLaunchInput(input, intent, workpad, freshRelay, resumingPi, requestID, message)
		if freshRelay {
			emitWrap(db.Activity{
				Kind:    "text",
				Summary: fmt.Sprintf("[Workpad] 清爽换班接力 (r%d)：已加载局部战术黑板（%s）", relaySeg, WorkpadDigest(workpad)),
				Detail:  WorkpadDigest(workpad),
			})
		}
		reason, writes, finalText, err := w.executeWithPiSummary(ctx, name, taskID, ts, intent, tsx, tools, hooks, emitWrap, runDir, sessionID, egressAddr, recordAddr, recordCA, captureBinDir, sysBody, piInput, maxDur, settleWrapUpPrompt)
		if message == "" {
			RecordIntentAssetBriefs(taskDir, ts, intent, briefAssetIDs, assetRound, runDir, reason, err, finalText)
		}
		return reason, writes, err
	}

	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := sessionID
	enableNoa(&opts, w.noaEnabledFn, w.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)

	// Fresh-context relay vs legacy resume:
	// - On strong-model escalation (terminalOnlyHandoff), start a clean session
	//   with objective terminal outputs only (zero weak-model WORKPAD/chat).
	// - When a substantive WORKPAD.json exists from a prior lease/segment and
	//   this is an automated continuation (message == ""), start cleanly on the
	//   new relay segment with WORKPAD.json injected — zero chat-history rot.
	// - Otherwise fall back to resuming the active segment transcript.
	alreadyRecorded := false
	if terminalOnlyHandoff {
		// Clean fresh session; objective terminal handoff already appended to input.
	} else if freshRelay {
		input += RenderWorkpadBlock(workpad)
		emitWrap(db.Activity{
			Kind:    "text",
			Summary: fmt.Sprintf("[Workpad] 清爽换班接力 (r%d)：已加载局部战术黑板（%s）", relaySeg, WorkpadDigest(workpad)),
			Detail:  WorkpadDigest(workpad),
		})
	} else {
		if w.tx != nil {
			_ = s.Resume(opts.SessionID)
			alreadyRecorded = requestID != "" && hasWorkerChatMessage(s.Messages(), requestID)
			if len(s.Messages()) > 0 && message == "" {
				seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
				input = workerResumePrompt(intent)
			} else if len(s.Messages()) > 0 {
				seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
			}
		}
		if len(s.Messages()) == 0 && (WorkpadIsSubstantive(workpad) || len(workpad.PlannerSteers) > 0) {
			input += RenderWorkpadBlock(workpad)
		}
	}
	if message != "" {
		if alreadyRecorded {
			input = "继续执行上一次人工对话输入的新意图。不要重复已经完成的动作。"
		} else if len(s.Messages()) > 0 {
			input = workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message +
				"\n\n请立即按这条人工输入执行，完成后再根据上下文决定原任务是否需要继续。"
		} else {
			input += "\n\n" + workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message +
				"\n\n请优先执行这条人工输入。"
		}
	}

	// Budgets + settlement are owned by the SDK (MaxTurns/MaxDuration + Settlement):
	// on hit it runs a wrap-up turn and finishes with ReasonMaxTurns/ReasonTimeout.
	// MaxDuration now interrupts an in-flight tool at the wall-clock deadline and
	// enters the wrap-up phase on the live ctx, so a run whose tool overran the budget
	// still settles (no external hard-timeout backstop needed). ctx itself carries only
	// pause / planner kill / shutdown, which the engine distinguishes and re-queues/stops.
	finalText, reason, err := captureRunSession(ctx, s, input, emitWrap)
	if message == "" {
		RecordIntentAssetBriefs(taskDir, ts, intent, briefAssetIDs, assetRound, runDir, reason, err, finalText)
	}
	return reason, tsx.Writes(), err
}

// workerResumePrompt re-delivers a concise mission brief when a Worker resumes
// an intent from transcript after a pause, crash, or Watchdog recycle so the
// resumed session remembers its exact objective and avoids repeating a wedged step.
func workerResumePrompt(intent *db.Node) string {
	summary := ""
	if intent != nil && len(intent.Payload) > 0 {
		var p struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(intent.Payload, &p) == nil {
			summary = strings.TrimSpace(p.Summary)
		}
	}
	if summary == "" {
		return "【任务续跑 / 重发任务书】请直接基于历史记录中的已有进展和工作目录产物继续往深推进，避免重复已完成探测或已失败的同一条命令；达成目标或证实不可行则立即写回事实/发现并收尾。"
	}
	if r := []rune(summary); len(r) > 280 {
		summary = string(r[:280]) + "…"
	}
	return "【任务续跑 / 重发任务书】原始意图：" + summary +
		"\n请直接基于历史记录中的已有进展和工作目录产物继续往深推进，避免重复已完成探测或已失败的同一条命令；若已达成目标或证实不可行，请立即写回事实/发现并收尾。"
}

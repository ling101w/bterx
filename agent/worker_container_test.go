package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

type fakeContainerRunner struct {
	mu      sync.Mutex
	calls   [][]string
	running map[string]bool
	runs    atomic.Int32
}

func (f *fakeContainerRunner) Run(_ context.Context, bin string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := append([]string{bin}, args...)
	f.calls = append(f.calls, line)
	if len(args) >= 1 {
		switch args[0] {
		case "run":
			f.runs.Add(1)
			for i := 0; i+1 < len(args); i++ {
				if args[i] == "--name" {
					f.running[args[i+1]] = true
				}
			}
			return []byte("container-id-123\n"), nil
		case "inspect":
			name := args[len(args)-1]
			if f.running[name] {
				return []byte("true\n"), nil
			}
			return []byte("false\n"), nil
		case "rm":
			name := args[len(args)-1]
			delete(f.running, name)
			return []byte(name + "\n"), nil
		}
	}
	return nil, nil
}

func TestWorkerContainerConfigRejectsInsecureNetworks(t *testing.T) {
	for _, netMode := range []string{"host", "HOST", "container:other"} {
		cfg := WorkerContainerConfig{Enabled: true, Network: netMode}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected Validate() error for network=%q", netMode)
		}
	}
	okCfg := WorkerContainerConfig{Enabled: true, Network: "bridge"}
	if err := okCfg.Validate(); err != nil {
		t.Fatalf("unexpected error for bridge network: %v", err)
	}
}

func TestTaskContainerManagerSingleFlightHardeningAndCleanup(t *testing.T) {
	taskDir := t.TempDir()
	wordlistsDir := t.TempDir()
	runner := &fakeContainerRunner{running: map[string]bool{}}
	mgr := NewTaskContainerManager(WorkerContainerConfig{
		Enabled:      true,
		Image:        "bterx-worker:test",
		Memory:       "512m",
		CPUs:         "1",
		PidsLimit:    128,
		Network:      "bterx-isolated",
		DockerBin:    "docker",
		WordlistsDir: wordlistsDir,
	})
	mgr.runner = runner

	const workers = 6
	var wg sync.WaitGroup
	names := make([]string, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			names[idx], _, errs[idx] = mgr.EnsureTaskContainer(context.Background(), "task-42", taskDir)
		}(i)
	}
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		if names[i] == "" || names[i] != names[0] {
			t.Fatalf("expected single shared task container, got %v", names)
		}
	}
	if got := runner.runs.Load(); got != 1 {
		t.Fatalf("docker run invoked %d times, want 1", got)
	}

	// Verify hardened run flags including cgroup caps, cap-drop, no-new-privileges, and :ro wordlists mount.
	runner.mu.Lock()
	var runCall []string
	for _, c := range runner.calls {
		if len(c) > 1 && c[1] == "run" {
			runCall = c
			break
		}
	}
	runner.mu.Unlock()
	for _, want := range []string{"--cap-drop=ALL", "--security-opt=no-new-privileges", "--memory", "512m", "--memory-swap", "--pids-limit", "128", "--network", "bterx-isolated", wordlistsDir + ":/opt/wordlists:ro"} {
		if !slices.Contains(runCall, want) {
			t.Fatalf("missing hardened docker run flag %q in %v", want, runCall)
		}
	}

	// BuildExecArgs includes working dir, env, and pi command.
	bin, execArgs := mgr.BuildExecArgs(names[0], "/work/i9", []string{"BTERX_BRIDGE_TOKEN=tok"}, []string{"--mode", "rpc"})
	if bin != "docker" || !slices.Contains(execArgs, "/work/i9") || !slices.Contains(execArgs, "pi") {
		t.Fatalf("unexpected BuildExecArgs: bin=%q args=%v", bin, execArgs)
	}

	// Simulate exited container -> EnsureTaskContainer recreates cleanly.
	runner.mu.Lock()
	delete(runner.running, names[0])
	runner.mu.Unlock()
	recreated, _, err := mgr.EnsureTaskContainer(context.Background(), "task-42", taskDir)
	if err != nil || recreated == "" || recreated == names[0] {
		t.Fatalf("expected recreated container, got %q (err=%v)", recreated, err)
	}

	// ReleaseTask & CloseAll cleanly remove containers.
	if err := mgr.ReleaseTask(context.Background(), "task-42"); err != nil {
		t.Fatalf("ReleaseTask failed: %v", err)
	}
	mgr.CloseAll(context.Background())
}

func TestContainerPathMapAndUDSBridgeTranslation(t *testing.T) {
	hostTaskDir := t.TempDir()
	runDir := filepath.Join(hostTaskDir, "i7")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pm := newContainerPathMap(hostTaskDir, "/work")

	if got := pm.ToContainer(filepath.Join(runDir, "poc.py")); got != "/work/i7/poc.py" {
		t.Fatalf("ToContainer=%q, want /work/i7/poc.py", got)
	}
	if got := pm.ToHost("/work/i7/poc.py"); got != filepath.Join(runDir, "poc.py") {
		t.Fatalf("ToHost=%q, want %q", got, filepath.Join(runDir, "poc.py"))
	}
	// Traversal outside /work must NOT resolve to host path.
	if got := pm.ToHost("/work/../../etc/passwd"); got != "/work/../../etc/passwd" {
		t.Fatalf("traversal must stay untouched for guard rejection, got %q", got)
	}

	// Start real Unix domain socket bridge (short /tmp path avoiding macOS 104-byte sun_path cap)
	// and verify PreToolUse path rewriting + socket cleanup.
	sockDir, err := os.MkdirTemp("/tmp", "bterx-uds-t-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "i7.sock")
	var observedPath string
	hooks := &recordingHookRunner{
		onPre: func(_ context.Context, tool string, input []byte) (bool, string, []byte) {
			var m map[string]any
			_ = json.Unmarshal(input, &m)
			if p, ok := m["file_path"].(string); ok {
				observedPath = p
			}
			return false, "", nil
		},
	}
	bridge, err := startPiBridgeServerWithSocket(context.Background(), nil, runDir, nil, hooks, nil, sockPath, pm)
	if err != nil {
		t.Fatalf("startPiBridgeServerWithSocket: %v", err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
	payload := []byte(`{"tool_name":"read","input":{"file_path":"/work/i7/notes.txt"}}`)
	req, err := http.NewRequest(http.MethodPost, "http://uds/hook/pre-tool", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+bridge.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("UDS pre-tool request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	wantHostPath := filepath.Join(runDir, "notes.txt")
	if observedPath != wantHostPath {
		t.Fatalf("hook saw file_path=%q, want %q", observedPath, wantHostPath)
	}

	bridge.Close()
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket %s to be removed on Close(), stat err=%v", sockPath, err)
	}
	if !strings.HasPrefix(bridge.url, "unix://") {
		t.Fatalf("unexpected bridge url %q", bridge.url)
	}
}

type recordingHookRunner struct {
	onPre func(ctx context.Context, tool string, input []byte) (bool, string, []byte)
}

func (r *recordingHookRunner) PreToolUse(ctx context.Context, tool string, input []byte) (bool, string, []byte) {
	if r.onPre != nil {
		return r.onPre(ctx, tool, input)
	}
	return false, "", nil
}

func (r *recordingHookRunner) PostToolUse(context.Context, string, []byte, []byte, bool) {}

func (r *recordingHookRunner) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

var _ harness.HookRunner = (*recordingHookRunner)(nil)

// TestNodeUDSForwarderEndToEndStreaming runs the real docker/uds-forwarder.mjs
// Node.js process against a real host Unix domain socket piBridgeServer and
// verifies /tools, bidirectional /hook/pre-tool path rewriting, SSE streaming
// over /llm/* (with Authorization stripped), and invalid-route rejection.
func TestNodeUDSForwarderEndToEndStreaming(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available in PATH — skipping real uds-forwarder test")
	}
	forwarderScript, err := filepath.Abs(filepath.Join("..", "docker", "uds-forwarder.mjs"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(forwarderScript); err != nil {
		t.Fatalf("missing forwarder script %s: %v", forwarderScript, err)
	}

	hostTaskDir := t.TempDir()
	runDir := filepath.Join(hostTaskDir, "i99")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pm := newContainerPathMap(hostTaskDir, "/work")

	sockDir, err := os.MkdirTemp("/tmp", "bterx-e2e-uds-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "i99.sock")

	var (
		seenHostPath   string
		upstreamAuth   string
		upstreamPath   string
		sseChunkHeader string
	)
	hooks := &recordingHookRunner{
		onPre: func(_ context.Context, _ string, input []byte) (bool, string, []byte) {
			var m map[string]any
			_ = json.Unmarshal(input, &m)
			if p, ok := m["file_path"].(string); ok {
				seenHostPath = p
			}
			mod, _ := json.Marshal(map[string]any{"file_path": filepath.Join(runDir, "fixed.py")})
			return false, "", mod
		},
	}
	llmProxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAuth = r.Header.Get("Authorization")
		upstreamPath = r.URL.Path
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("data: chunk-1\n\n"))
		if fl != nil {
			fl.Flush()
		}
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
		if fl != nil {
			fl.Flush()
		}
	})

	bridge, err := startPiBridgeServerWithSocket(context.Background(), nil, runDir, nil, hooks, llmProxy, sockPath, pm)
	if err != nil {
		t.Fatalf("startPiBridgeServerWithSocket: %v", err)
	}
	defer bridge.Close()

	// Allocate a free local port for uds-forwarder.mjs.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fwdPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	fctx, fcancel := context.WithCancel(context.Background())
	defer fcancel()
	cmd := exec.CommandContext(fctx, nodeBin, forwarderScript)
	cmd.Env = append(os.Environ(),
		"BTERX_UDS_BRIDGE_DIR="+sockDir,
		"BTERX_UDS_PROXY_PORT="+strconv.Itoa(fwdPort),
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start uds-forwarder.mjs: %v", err)
	}
	t.Cleanup(func() {
		fcancel()
		_ = cmd.Wait()
	})

	baseURL := "http://127.0.0.1:" + strconv.Itoa(fwdPort)
	// Wait until forwarder accepts connections.
	ready := false
	for i := 0; i < 40; i++ {
		c, derr := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(fwdPort), 100*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatal("uds-forwarder.mjs did not start listening in time")
	}

	// 1. /i99/tools succeeds through Node -> UDS -> Go bridge.
	reqTools, _ := http.NewRequest(http.MethodGet, baseURL+"/i99/tools", nil)
	reqTools.Header.Set("Authorization", "Bearer "+bridge.token)
	respTools, err := http.DefaultClient.Do(reqTools)
	if err != nil {
		t.Fatalf("GET /i99/tools: %v", err)
	}
	toolsBody, _ := io.ReadAll(respTools.Body)
	_ = respTools.Body.Close()
	if respTools.StatusCode != http.StatusOK || !strings.Contains(string(toolsBody), `"tools"`) {
		t.Fatalf("GET /i99/tools unexpected: code=%d body=%s", respTools.StatusCode, string(toolsBody))
	}

	// 2. /i99/hook/pre-tool rewrites /work -> host on entry AND host -> /work on modified_input return.
	reqHook, _ := http.NewRequest(http.MethodPost, baseURL+"/i99/hook/pre-tool", bytes.NewReader([]byte(`{"tool_name":"read","input":{"file_path":"/work/i99/sub.py"}}`)))
	reqHook.Header.Set("Authorization", "Bearer "+bridge.token)
	reqHook.Header.Set("Content-Type", "application/json")
	respHook, err := http.DefaultClient.Do(reqHook)
	if err != nil {
		t.Fatalf("POST /i99/hook/pre-tool: %v", err)
	}
	hookBody, _ := io.ReadAll(respHook.Body)
	_ = respHook.Body.Close()
	if seenHostPath != filepath.Join(runDir, "sub.py") {
		t.Fatalf("host hook saw %q, want %q", seenHostPath, filepath.Join(runDir, "sub.py"))
	}
	if !strings.Contains(string(hookBody), `"/work/i99/fixed.py"`) {
		t.Fatalf("expected modified_input rewritten back to container path, got %s", string(hookBody))
	}

	// 3. /i99/llm/v1/chat/completions streams SSE chunks cleanly and strips Authorization header.
	reqLLM, _ := http.NewRequest(http.MethodPost, baseURL+"/i99/llm/v1/chat/completions", bytes.NewReader([]byte(`{"model":"m"}`)))
	reqLLM.Header.Set("Authorization", "Bearer "+bridge.token)
	reqLLM.Header.Set("Content-Type", "application/json")
	respLLM, err := http.DefaultClient.Do(reqLLM)
	if err != nil {
		t.Fatalf("POST /i99/llm/...: %v", err)
	}
	sseChunkHeader = respLLM.Header.Get("Content-Type")
	llmBody, _ := io.ReadAll(respLLM.Body)
	_ = respLLM.Body.Close()
	if respLLM.StatusCode != http.StatusOK || !strings.Contains(sseChunkHeader, "text/event-stream") || !strings.Contains(string(llmBody), "chunk-1") || !strings.Contains(string(llmBody), "[DONE]") {
		t.Fatalf("SSE proxy mismatch: code=%d ct=%q body=%q", respLLM.StatusCode, sseChunkHeader, string(llmBody))
	}
	if upstreamAuth != "" {
		t.Fatalf("bridge must strip Authorization before upstream llmProxy, got %q", upstreamAuth)
	}
	if upstreamPath != "/v1/chat/completions" {
		t.Fatalf("upstream llm path=%q, want /v1/chat/completions", upstreamPath)
	}

	// 4. Traversal route outside valid socket ID is rejected with 404.
	respBad, err := http.Get(baseURL + "/..%2fetc/tools")
	if err != nil {
		t.Fatalf("GET bad route: %v", err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusNotFound {
		t.Fatalf("traversal route status=%d, want 404", respBad.StatusCode)
	}
}

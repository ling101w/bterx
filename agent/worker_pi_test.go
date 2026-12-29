package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zhixu/db"
	"zhixu/intercept"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestBuildPiModelsJSONAndEnv(t *testing.T) {
	raw, lvl, err := buildPiModelsJSON(Config{
		Format:          llm.FormatOpenAI,
		BaseURL:         "http://127.0.0.1:8789/v1/",
		APIKey:          "sk-test-1",
		Model:           "deepseek-v4.1-flash",
		ReasoningEffort: "high",
	})
	if err != nil {
		t.Fatalf("buildPiModelsJSON deepseek: %v", err)
	}
	if lvl != "high" {
		t.Fatalf("expected thinking level high, got %q", lvl)
	}
	if !strings.Contains(string(raw), `"thinkingFormat": "openai"`) || !strings.Contains(string(raw), `"baseUrl": "http://127.0.0.1:8789/v1"`) {
		t.Fatalf("unexpected deepseek models.json: %s", string(raw))
	}

	rawZai, lvlZai, err := buildPiModelsJSON(Config{
		Format:          llm.FormatOpenAI,
		BaseURL:         "http://127.0.0.1:8789/v1",
		APIKey:          "sk-test-2",
		Model:           "glm-5.4",
		ReasoningEffort: "high",
		ThinkingType:    "enabled",
	})
	if err != nil {
		t.Fatalf("buildPiModelsJSON glm: %v", err)
	}
	if lvlZai != "high" || !strings.Contains(string(rawZai), `"thinkingFormat": "zai"`) {
		t.Fatalf("unexpected glm models.json (lvl=%q): %s", lvlZai, string(rawZai))
	}

	rawMax, lvlMax, err := buildPiModelsJSON(Config{
		Format:          llm.FormatOpenAI,
		BaseURL:         "http://127.0.0.1:8789/v1",
		APIKey:          "sk-test-3",
		Model:           "deepseek-v4.1-flash",
		ReasoningEffort: "max",
	})
	if err != nil {
		t.Fatalf("buildPiModelsJSON deepseek max: %v", err)
	}
	if lvlMax != "xhigh" {
		t.Fatalf("expected thinking level xhigh for max effort, got %q", lvlMax)
	}
	var maxDoc struct {
		Providers map[string]struct {
			Models []struct {
				ID               string            `json:"id"`
				Reasoning        bool              `json:"reasoning"`
				ThinkingLevelMap map[string]string `json:"thinkingLevelMap"`
			} `json:"models"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(rawMax, &maxDoc); err != nil {
		t.Fatalf("unmarshal max models.json: %v", err)
	}
	if got := maxDoc.Providers["bterx"].Models[0].ThinkingLevelMap["xhigh"]; got != "max" {
		t.Fatalf("expected thinkingLevelMap[xhigh]=max, got %q (raw=%s)", got, string(rawMax))
	}

	t.Setenv("ARTEX_FORCE_MITM_PROXY", "")
	origMITM := WorkerFullMITMCaptureEnabled
	t.Cleanup(func() { WorkerFullMITMCaptureEnabled = origMITM })
	WorkerFullMITMCaptureEnabled = nil

	// Default: full MITM recording ON while still isolating LLM API via NO_PROXY.
	fullEnv := strings.Join(buildPiEnv(
		[]string{"PATH=/usr/bin", "HTTP_PROXY=http://old:8080", "SSL_CERT_FILE=/stale/ca.pem"},
		"",
		"http://127.0.0.1:8788",
		"/data/ca.pem",
		"/tmp/run/.bin",
		"https://api.deepseek.com/v1",
		"/tmp/ag",
		"http://127.0.0.1:9999",
		"tok123",
	), "\n")
	if strings.Contains(fullEnv, "http://old:8080") || strings.Contains(fullEnv, "/stale/ca.pem") {
		t.Fatalf("pi env leaked stale proxy/CA:\n%s", fullEnv)
	}
	for _, want := range []string{
		"HTTPS_PROXY=http://127.0.0.1:8788",
		"SSL_CERT_FILE=/data/ca.pem",
		"NO_PROXY=127.0.0.1,localhost,::1,api.deepseek.com",
		"no_proxy=127.0.0.1,localhost,::1,api.deepseek.com",
		"ARTEX_RECORD_PROXY=http://127.0.0.1:8788",
		"ARTEX_RECORD_CA=/data/ca.pem",
		"PATH=/tmp/run/.bin:/usr/bin",
		"PI_CODING_AGENT_DIR=/tmp/ag",
		"BTERX_BRIDGE_URL=http://127.0.0.1:9999",
		"BTERX_BRIDGE_TOKEN=tok123",
	} {
		if !strings.Contains(fullEnv, want) {
			t.Fatalf("missing %q in default full-MITM pi env:\n%s", want, fullEnv)
		}
	}

	// Setting toggled OFF -> opt-in mode: plain egress proxy with LLM NO_PROXY bypass and no global MITM CA.
	WorkerFullMITMCaptureEnabled = func() bool { return false }
	egEnv := strings.Join(buildPiEnv(
		[]string{"PATH=/usr/bin"},
		"http://127.0.0.1:19999",
		"http://127.0.0.1:8788",
		"/data/ca.pem",
		"/tmp/run/.bin",
		"https://llm.internal.example/v1",
		"/tmp/ag",
		"http://127.0.0.1:9999",
		"tok123",
	), "\n")
	if !strings.Contains(egEnv, "HTTPS_PROXY=http://127.0.0.1:19999") || !strings.Contains(egEnv, "NO_PROXY=127.0.0.1,localhost,::1,llm.internal.example") {
		t.Fatalf("expected plain egress + LLM NO_PROXY bypass:\n%s", egEnv)
	}
	if strings.Contains(egEnv, "SSL_CERT_FILE=") {
		t.Fatalf("opt-in mode must not inject MITM CA into pi:\n%s", egEnv)
	}
}

func TestPiBridgeServerAuthAndDispatch(t *testing.T) {
	called := false
	custom := readTool("custom_ping", "Ping test tool", obj(map[string]any{"msg": str("text")}, "msg"), func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
		called = true
		var in struct {
			Msg string `json:"msg"`
		}
		_ = json.Unmarshal(raw, &in)
		return actool.Text("PONG:" + in.Msg), nil
	})
	// Bash should be filtered out because pi provides native bash.
	tools := []actool.CoreTool{actool.NewBash(), custom}
	srv, err := startPiBridgeServer(context.Background(), tools, t.TempDir())
	if err != nil {
		t.Fatalf("startPiBridgeServer: %v", err)
	}
	defer srv.Close()

	// Unauthorized must fail with 401
	resp, err := http.Get(srv.url + "/tools")
	if err != nil {
		t.Fatalf("GET /tools: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// Authorized /tools returns only custom_ping (not Bash)
	req, _ := http.NewRequest(http.MethodGet, srv.url+"/tools", nil)
	req.Header.Set("Authorization", "Bearer "+srv.token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("authorized GET /tools: %v", err)
	}
	defer resp.Body.Close()
	var listBody struct {
		Tools []piBridgeToolSpec `json:"tools"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listBody); err != nil {
		t.Fatalf("decode /tools: %v", err)
	}
	if len(listBody.Tools) != 1 || listBody.Tools[0].Name != "custom_ping" {
		t.Fatalf("expected only custom_ping, got %+v", listBody.Tools)
	}

	// Authorized /call dispatches to Go tool
	callReq, _ := http.NewRequest(http.MethodPost, srv.url+"/call", strings.NewReader(`{"name":"custom_ping","arguments":{"msg":"hello"}}`))
	callReq.Header.Set("Authorization", "Bearer "+srv.token)
	callReq.Header.Set("Content-Type", "application/json")
	callResp, err := http.DefaultClient.Do(callReq)
	if err != nil {
		t.Fatalf("POST /call: %v", err)
	}
	defer callResp.Body.Close()
	var callBody struct {
		IsError bool   `json:"is_error"`
		Text    string `json:"text"`
	}
	if err := json.NewDecoder(callResp.Body).Decode(&callBody); err != nil {
		t.Fatalf("decode /call: %v", err)
	}
	if !called || callBody.IsError || callBody.Text != "PONG:hello" {
		t.Fatalf("unexpected call result: called=%v body=%+v", called, callBody)
	}
}

func TestExecuteWithPiEndToEndMockRPC(t *testing.T) {
	tmp := t.TempDir()
	workDir := filepath.Join(tmp, "data")
	runDir := filepath.Join(workDir, "runs", "t1", "i7")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create a fake pi executable (python3 script) speaking the real pi RPC JSONL protocol
	// and invoking the live Go HTTP bridge /tools and /call endpoints.
	fakePi := filepath.Join(tmp, "fake-pi")
	script := `#!/usr/bin/env python3
import json, os, sys, urllib.request

bridge = os.environ["BTERX_BRIDGE_URL"]
tok = os.environ["BTERX_BRIDGE_TOKEN"]
headers = {"Authorization": "Bearer " + tok, "Content-Type": "application/json"}

# Verify /tools and /call against live Go bridge
req = urllib.request.Request(bridge + "/tools", headers=headers)
with urllib.request.urlopen(req, timeout=5) as r:
    tools = json.loads(r.read().decode())["tools"]
assert any(t["name"] == "mock_bridge_tool" for t in tools), tools

call_data = json.dumps({"name": "mock_bridge_tool", "arguments": {"val": "ok"}}).encode()
creq = urllib.request.Request(bridge + "/call", data=call_data, headers=headers, method="POST")
with urllib.request.urlopen(creq, timeout=5) as r:
    cres = json.loads(r.read().decode())
assert cres["text"] == "BRIDGED:ok", cres

for line in sys.stdin:
    cmd = json.loads(line)
    ctype = cmd.get("type")
    cid = cmd.get("id", "")
    print(json.dumps({"id": cid, "type": "response", "command": ctype, "success": True}), flush=True)
    if ctype == "prompt":
        print(json.dumps({"type": "agent_start"}), flush=True)
        print(json.dumps({"type": "turn_start"}), flush=True)
        print(json.dumps({"type": "tool_execution_start", "toolCallId": "tc1", "toolName": "mock_bridge_tool", "args": {"val": "ok"}}), flush=True)
        print(json.dumps({"type": "tool_execution_end", "toolCallId": "tc1", "toolName": "mock_bridge_tool", "result": {"content": [{"type": "text", "text": "BRIDGED:ok"}]}, "isError": False}), flush=True)
        print(json.dumps({
            "type": "message_end",
            "message": {
                "role": "assistant",
                "stopReason": "stop",
                "content": [
                    {"type": "thinking", "thinking": "checked bridge"},
                    {"type": "text", "text": "Completed mock intent via pi"}
                ],
                "usage": {"input": 1200, "output": 150, "cacheRead": 400, "cacheWrite": 0}
            }
        }), flush=True)
        print(json.dumps({"type": "agent_end", "messages": []}), flush=True)
        break
`
	if err := os.WriteFile(fakePi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_PI_BIN", fakePi)

	w := NewWorker(nil, "deepseek-v4.1-flash", workDir, nil, 0, 0)
	w.SetConfigResolver(func() (Config, string, bool) {
		return Config{
			Format:          llm.FormatOpenAI,
			BaseURL:         "http://127.0.0.1:8789/v1",
			APIKey:          "sk-ephemeral",
			Model:           "deepseek-v4.1-flash",
			ReasoningEffort: "high",
		}, "DeepSeek-V4.1-Flash", true
	})

	var (
		usageMu    sync.Mutex
		usageCalls int
		gotIn      int
		gotOut     int
		gotCache   int
		gotModel   string
	)
	w.SetUsageRecorder(func(taskID, expID int64, worker, model, profileName string, latencyMs, inTok, outTok, cacheRead, cacheWrite int, status string) {
		usageMu.Lock()
		defer usageMu.Unlock()
		usageCalls++
		gotIn += inTok
		gotOut += outTok
		gotCache += cacheRead
		gotModel = model
	})

	bridgeHit := false
	mockTool := readTool("mock_bridge_tool", "mock", obj(map[string]any{"val": str("v")}, "val"), func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
		bridgeHit = true
		var in struct {
			Val string `json:"val"`
		}
		_ = json.Unmarshal(raw, &in)
		return actool.Text("BRIDGED:" + in.Val), nil
	})

	var acts []db.Activity
	emitWrap := func(a db.Activity) { acts = append(acts, a) }
	tsx := NewToolSet(nil, "work#1")
	intent := &db.Node{ID: 7, Payload: json.RawMessage(`{"summary":"test pi worker"}`)}

	reason, _, err := w.executeWithPi(
		context.Background(), "work#1", 42, nil, intent, tsx,
		[]actool.CoreTool{mockTool}, nil, emitWrap,
		runDir, "exp1-worker-i7", "", "", "", "", "sys prompt", "start task", 15*time.Second, settleWrapUpPrompt,
	)
	if err != nil {
		t.Fatalf("executeWithPi failed: %v", err)
	}
	if reason != harness.ReasonCompleted {
		t.Fatalf("expected ReasonCompleted, got %q", reason)
	}
	if !bridgeHit {
		t.Fatalf("expected Go bridge tool to be invoked by pi subprocess")
	}
	// pi-ai reports exclusive input (1200) + cacheRead (400); worker_pi normalizes
	// InputTokens to canonical total input (1200 + 400 = 1600) so CacheRead ⊆ InputTokens.
	if usageCalls != 1 || gotIn != 1600 || gotOut != 150 || gotCache != 400 || gotModel != "deepseek-v4.1-flash" {
		t.Fatalf("unexpected usage recording: calls=%d in=%d out=%d cache=%d model=%q", usageCalls, gotIn, gotOut, gotCache, gotModel)
	}
	// Ephemeral models.json (containing API key) must be removed after exit.
	if _, statErr := os.Stat(filepath.Join(runDir, ".pi-agent", "models.json")); !os.IsNotExist(statErr) {
		t.Fatalf("expected ephemeral models.json to be cleaned up")
	}
	kinds := map[string]int{}
	for _, a := range acts {
		kinds[a.Kind]++
	}
	for _, want := range []string{"tool_use", "tool_result", "thinking", "text", "result"} {
		if kinds[want] == 0 {
			t.Fatalf("missing expected activity kind %q in %+v", want, kinds)
		}
	}
}

func TestPiBridgeCheckpointAndJSExtensionHooks(t *testing.T) {
	taskDir := t.TempDir()
	runDir := filepath.Join(taskDir, "i19")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	intent := &db.Node{ID: 19, Payload: json.RawMessage(`{"summary":"end-to-end target audit","asset_ids":[42]}`)}

	// Empty state returns empty checkpoint so pi falls back to built-in compaction.
	if got := buildPiCheckpoint(nil, intent, runDir); got != "" {
		t.Fatalf("expected empty checkpoint with no state, got %q", got)
	}

	srv, err := startPiBridgeServerWithCheckpoint(context.Background(), nil, runDir, func() string {
		return "# bterx Worker 确定性进度检查点\n- intent_id: #19\n- verifying_admin_access\n- .tool-results/"
	})
	if err != nil {
		t.Fatalf("startPiBridgeServerWithCheckpoint: %v", err)
	}
	defer srv.Close()

	// Unauthorized /checkpoint -> 401
	unauth, err := http.Get(srv.url + "/checkpoint")
	if err != nil {
		t.Fatalf("GET /checkpoint: %v", err)
	}
	unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /checkpoint, got %d", unauth.StatusCode)
	}

	// Authorized /checkpoint returns deterministic summary
	req, _ := http.NewRequest(http.MethodGet, srv.url+"/checkpoint", nil)
	req.Header.Set("Authorization", "Bearer "+srv.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("authorized GET /checkpoint: %v", err)
	}
	defer resp.Body.Close()
	var cpBody struct {
		Summary string `json:"summary"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&cpBody); err != nil {
		t.Fatalf("decode /checkpoint: %v", err)
	}
	if !strings.Contains(cpBody.Summary, "verifying_admin_access") {
		t.Fatalf("unexpected /checkpoint body: %+v", cpBody)
	}

	// Verify embedded bterxPiBridgeJS wires both anti-decay hooks.
	for _, want := range []string{`pi.on("tool_result"`, `pi.on("session_before_compact"`, `.tool-results`, `/checkpoint`} {
		if !strings.Contains(bterxPiBridgeJS, want) {
			t.Fatalf("bterxPiBridgeJS missing %q", want)
		}
	}
}

func TestPiCheckpointIsolatesIntentAndAssetScopePG(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("pi-checkpoint-isolation", "验证压缩检查点按意图与资产隔离", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	as := d.Assets()
	assetA, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://a.example.test", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	assetB, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://b.example.test", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}

	es := d.Exploration(task.ExplorationID)
	intentAID, err := es.AddIntent(map[string]any{"summary": "审计 a.example.test", "asset_ids": []int64{assetA}}, 5, []int64{assetA}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intentBID, err := es.AddIntent(map[string]any{"summary": "审计 b.example.test", "asset_ids": []int64{assetB}}, 5, []int64{assetB}, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// Yielded fact on assetA with concrete evidence (MUST appear with evidence).
	factA, err := es.AddNode(db.KindFact, map[string]any{
		"summary":    "a.example.test 暴露 /api/v1/export 接口",
		"evidence":   "curl -s https://a.example.test/api/v1/export -> 401 {\"err\":\"need token\"}",
		"confidence": "observed",
	}, 0, db.StateFactConfirmed, "worker-a", []int64{assetA})
	if err != nil {
		t.Fatal(err)
	}
	_ = es.Link(intentAID, db.RelYields, factA)

	// Unrelated noisy recon fact on assetB (MUST NOT pollute Worker A checkpoint).
	factBNoise, err := es.AddNode(db.KindFact, map[string]any{
		"summary":    "b.example.test 首页返回静态营销页 200 OK",
		"confidence": "observed",
	}, 0, db.StateFactConfirmed, "worker-b", []int64{assetB})
	if err != nil {
		t.Fatal(err)
	}
	_ = es.Link(intentBID, db.RelYields, factBNoise)

	// High-leverage cross-asset clue on assetB (JWT/WAF bypass — SHOULD appear under cross-asset clues).
	factBClue, err := es.AddNode(db.KindFact, map[string]any{
		"summary":    "b.example.test 拿到有效 Bearer JWT 跨站复用凭据",
		"confidence": "observed",
	}, 0, db.StateFactConfirmed, "worker-b", []int64{assetB})
	if err != nil {
		t.Fatal(err)
	}
	_ = es.Link(intentBID, db.RelYields, factBClue)

	intentA, err := es.GetNode(intentAID)
	if err != nil || intentA == nil {
		t.Fatalf("GetNode(intentA): %v", err)
	}
	cp := buildPiCheckpoint(es, intentA, t.TempDir())
	if !strings.Contains(cp, "a.example.test 暴露 /api/v1/export") || !strings.Contains(cp, "need token") {
		t.Fatalf("expected intentA fact and evidence in checkpoint:\n%s", cp)
	}
	if strings.Contains(cp, "静态营销页") {
		t.Fatalf("unrelated assetB noisy fact leaked into Worker A checkpoint:\n%s", cp)
	}
	if !strings.Contains(cp, "跨资产高杠杆线索") || !strings.Contains(cp, "Bearer JWT") {
		t.Fatalf("expected high-leverage cross-asset clue preserved in separate section:\n%s", cp)
	}
}

func TestPiFreshRelayAndResumeSessionDetection(t *testing.T) {
	workDir := t.TempDir()
	sid := WorkerRelaySessionID(1, 7, 0)
	if workerHasPriorSession(nil, workDir, true, sid) {
		t.Fatalf("expected false when pi session file does not exist")
	}

	sf := piSessionFilePath(workDir, sid)
	if err := os.MkdirAll(filepath.Dir(sf), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sf, []byte(`{"type":"session"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !workerHasPriorSession(nil, workDir, true, sid) {
		t.Fatalf("expected true when non-empty pi session file exists")
	}
	if workerHasPriorSession(nil, workDir, false, sid) {
		t.Fatalf("expected false for non-pi runtime when tx is nil")
	}

	intent := &db.Node{ID: 7, Payload: json.RawMessage(`{"summary":"verify cross-app chain"}`)}

	// Fresh session launch starts with full overview body (and optional human message).
	freshIn := buildPiLaunchInput("OVERVIEW_BODY", intent, false, "", "")
	if freshIn != "OVERVIEW_BODY" {
		t.Fatalf("unexpected fresh launch input: %s", freshIn)
	}
	freshChat := buildPiLaunchInput("OVERVIEW_BODY", intent, false, "req-0", "check header bypass")
	if !strings.Contains(freshChat, "OVERVIEW_BODY") || !strings.Contains(freshChat, "check header bypass") || !strings.Contains(freshChat, "req-0") {
		t.Fatalf("unexpected fresh chat launch input: %s", freshChat)
	}

	// Resuming an existing pi session uses concise resume prompt instead of re-sending full overview.
	resIn := buildPiLaunchInput("OVERVIEW_BODY", intent, true, "", "")
	if strings.Contains(resIn, "OVERVIEW_BODY") || !strings.Contains(resIn, "任务续跑") {
		t.Fatalf("unexpected resume input: %s", resIn)
	}

	// Human message on an existing pi session sends only the targeted chat instruction.
	chatIn := buildPiLaunchInput("OVERVIEW_BODY", intent, true, "req-1", "try endpoint B")
	if strings.Contains(chatIn, "OVERVIEW_BODY") || !strings.Contains(chatIn, "try endpoint B") || !strings.Contains(chatIn, "req-1") {
		t.Fatalf("unexpected chat resume input: %s", chatIn)
	}
}

type mockPiHookRunner struct {
	mu           sync.Mutex
	preCalls     []string
	postCalls    []string
	blockTool    string
	blockReason  string
	rewriteInput []byte
}

func (m *mockPiHookRunner) PreToolUse(_ context.Context, name string, input []byte) (bool, string, []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.preCalls = append(m.preCalls, name+":"+string(input))
	if name == m.blockTool {
		return true, m.blockReason, nil
	}
	if len(m.rewriteInput) > 0 {
		return false, "", m.rewriteInput
	}
	return false, "", nil
}

func (m *mockPiHookRunner) PostToolUse(_ context.Context, name string, input, result []byte, isErr bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.postCalls = append(m.postCalls, name+":"+string(result))
}

func (m *mockPiHookRunner) Stop(_ context.Context, _ []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

func TestPiNativeArgsAndResourceDiscovery(t *testing.T) {
	root := t.TempDir()
	workDir := filepath.Join(root, "data")
	skillsDir := filepath.Join(root, "skills")
	extDir := filepath.Join(workDir, "pi-extensions")
	if err := os.MkdirAll(skillsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		t.Fatal(err)
	}
	extFile := filepath.Join(extDir, "01-http-diff.mjs")
	if err := os.WriteFile(extFile, []byte("export default function() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_PI_SKILL_DIRS", "")
	t.Setenv("ARTEX_SKILL_DIR", "")
	t.Setenv("ARTEX_PI_EXTENSIONS", "")
	t.Setenv("ARTEX_PI_EXTENSIONS_DIR", "")

	gotSkills := resolvePiSkillDirs(workDir, "")
	if len(gotSkills) != 1 || gotSkills[0] != skillsDir {
		t.Fatalf("resolvePiSkillDirs = %v, want [%s]", gotSkills, skillsDir)
	}
	gotExts := resolvePiExtensionPaths(workDir)
	if len(gotExts) != 1 || gotExts[0] != extFile {
		t.Fatalf("resolvePiExtensionPaths = %v, want [%s]", gotExts, extFile)
	}

	// Default native mode: unlocks skills, extensions, prompt templates, and full toolset.
	nativeArgs := buildPiArgs("/tmp/s.jsonl", "gpt-5", "high", "/tmp/sys.md", "/tmp/bridge.mjs", []string{"record_fact"}, gotSkills, gotExts, false, false)
	joined := strings.Join(nativeArgs, " ")
	for _, forbidden := range []string{"--no-extensions", "--no-skills", "--no-prompt-templates", "--tools"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("native pi args must not contain %q: %s", forbidden, joined)
		}
	}
	for _, want := range []string{"--no-themes", "--offline", "--no-context-files", "--skill " + skillsDir, "-e /tmp/bridge.mjs", "-e " + extFile} {
		if !strings.Contains(joined, want) {
			t.Fatalf("native pi args missing %q: %s", want, joined)
		}
	}

	// Context files opt-in omits --no-context-files.
	ctxArgs := strings.Join(buildPiArgs("/tmp/s.jsonl", "gpt-5", "high", "/tmp/sys.md", "/tmp/bridge.mjs", nil, nil, nil, false, true), " ")
	if strings.Contains(ctxArgs, "--no-context-files") {
		t.Fatalf("enableContextFiles=true should omit --no-context-files: %s", ctxArgs)
	}

	// Strict isolation mode preserves legacy locked-down flags.
	strictArgs := strings.Join(buildPiArgs("/tmp/s.jsonl", "gpt-5", "high", "/tmp/sys.md", "/tmp/bridge.mjs", []string{"record_fact"}, gotSkills, gotExts, true, false), " ")
	for _, want := range []string{"--no-extensions", "--no-skills", "--no-prompt-templates", "--tools read,bash,edit,write,grep,find,ls,record_fact"} {
		if !strings.Contains(strictArgs, want) {
			t.Fatalf("strict pi args missing %q: %s", want, strictArgs)
		}
	}
	if strings.Contains(strictArgs, extFile) {
		t.Fatalf("strict pi args must not attach extra extensions: %s", strictArgs)
	}
}

func TestPiBridgePreAndPostToolHooks(t *testing.T) {
	hookRunner := &mockPiHookRunner{
		blockTool:   "Bash",
		blockReason: "out-of-scope target blocked by guard",
	}
	srv, err := startPiBridgeServerWithOptions(context.Background(), nil, t.TempDir(), nil, hookRunner)
	if err != nil {
		t.Fatalf("startPiBridgeServerWithOptions: %v", err)
	}
	defer srv.Close()

	// Unauthorized pre-tool -> 401
	unauth, err := http.Post(srv.url+"/hook/pre-tool", "application/json", strings.NewReader(`{"tool_name":"bash","input":{"command":"id"}}`))
	if err != nil {
		t.Fatalf("POST /hook/pre-tool: %v", err)
	}
	unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauth.StatusCode)
	}

	// Native lowercase "bash" is normalized to "Bash" and blocked by guard/intercept hook.
	req, _ := http.NewRequest(http.MethodPost, srv.url+"/hook/pre-tool", strings.NewReader(`{"tool_name":"bash","input":{"command":"curl https://forbidden.example"}}`))
	req.Header.Set("Authorization", "Bearer "+srv.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("authorized /hook/pre-tool: %v", err)
	}
	defer resp.Body.Close()
	var preResp struct {
		Block  bool   `json:"block"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&preResp); err != nil {
		t.Fatalf("decode pre-tool resp: %v", err)
	}
	if !preResp.Block || !strings.Contains(preResp.Reason, "out-of-scope") {
		t.Fatalf("expected blocked bash call, got %+v", preResp)
	}

	// Allowed tool with input rewrite returns modified_input.
	hookRunner.rewriteInput = []byte(`{"path":"safe.txt"}`)
	req2, _ := http.NewRequest(http.MethodPost, srv.url+"/hook/pre-tool", strings.NewReader(`{"tool_name":"read","input":{"path":"raw.txt"}}`))
	req2.Header.Set("Authorization", "Bearer "+srv.token)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("authorized /hook/pre-tool rewrite: %v", err)
	}
	defer resp2.Body.Close()
	var preResp2 struct {
		Block         bool           `json:"block"`
		ModifiedInput map[string]any `json:"modified_input"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&preResp2); err != nil {
		t.Fatalf("decode pre-tool rewrite resp: %v", err)
	}
	if preResp2.Block || preResp2.ModifiedInput["path"] != "safe.txt" {
		t.Fatalf("expected rewritten input, got %+v", preResp2)
	}

	// Post-tool audit normalizes "write" -> "Write".
	postReq, _ := http.NewRequest(http.MethodPost, srv.url+"/hook/post-tool", strings.NewReader(`{"tool_name":"write","input":{"path":"a.txt"},"result":"ok","is_error":false}`))
	postReq.Header.Set("Authorization", "Bearer "+srv.token)
	postReq.Header.Set("Content-Type", "application/json")
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil {
		t.Fatalf("POST /hook/post-tool: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /hook/post-tool, got %d", postResp.StatusCode)
	}
	hookRunner.mu.Lock()
	postCalls := append([]string{}, hookRunner.postCalls...)
	hookRunner.mu.Unlock()
	if len(postCalls) != 1 || postCalls[0] != "Write:ok" {
		t.Fatalf("expected normalized Write PostToolUse audit, got %v", postCalls)
	}

	// Verify embedded JS bridge wires tool_call guardrail and post-tool audit.
	for _, want := range []string{`pi.on("tool_call"`, `/hook/pre-tool`, `/hook/post-tool`} {
		if !strings.Contains(bterxPiBridgeJS, want) {
			t.Fatalf("bterxPiBridgeJS missing %q", want)
		}
	}
}

func TestPiWorkerEnabledDefaultTrueAndNormaFallback(t *testing.T) {
	for _, raw := range []string{"", "   ", "pi", "PI"} {
		t.Setenv("ARTEX_WORKER_RUNTIME", raw)
		if !piWorkerEnabled() {
			t.Fatalf("ARTEX_WORKER_RUNTIME=%q should default to pi enabled", raw)
		}
	}
	for _, raw := range []string{"norma", "NORMA", "builtin", "off", "false", "0"} {
		t.Setenv("ARTEX_WORKER_RUNTIME", raw)
		if piWorkerEnabled() {
			t.Fatalf("ARTEX_WORKER_RUNTIME=%q should disable pi and fall back to norma", raw)
		}
	}
}

func TestPiWorkerTransientRateLimitRecoveryClearsLastErrMsg(t *testing.T) {
	tmp := t.TempDir()
	workDir := filepath.Join(tmp, "data")
	runDir := filepath.Join(workDir, "runs", "t1", "i9")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulate pi hitting a transient 429 Code 4055 on turn 1, then recovering via
	// auto_retry_end + a clean assistant turn before agent_end.
	fakePi := filepath.Join(tmp, "fake-pi-recover")
	script := `#!/usr/bin/env python3
import json, sys

for line in sys.stdin:
    cmd = json.loads(line)
    ctype = cmd.get("type")
    cid = cmd.get("id", "")
    print(json.dumps({"id": cid, "type": "response", "command": ctype, "success": True}), flush=True)
    if ctype == "prompt":
        print(json.dumps({"type": "agent_start"}), flush=True)
        print(json.dumps({"type": "turn_start"}), flush=True)
        print(json.dumps({
            "type": "message_end",
            "message": {
                "role": "assistant",
                "stopReason": "error",
                "errorMessage": "429: {\"code\":4055,\"message\":\"Too many requests\"}",
                "content": []
            }
        }), flush=True)
        print(json.dumps({"type": "auto_retry_start", "attempt": 1}), flush=True)
        print(json.dumps({"type": "auto_retry_end", "success": True}), flush=True)
        print(json.dumps({"type": "turn_start"}), flush=True)
        print(json.dumps({
            "type": "message_end",
            "message": {
                "role": "assistant",
                "stopReason": "stop",
                "content": [{"type": "text", "text": "Recovered cleanly after 4055"}],
                "usage": {"input": 500, "output": 80, "cacheRead": 0, "cacheWrite": 0}
            }
        }), flush=True)
        print(json.dumps({"type": "agent_end", "messages": []}), flush=True)
        break
`
	if err := os.WriteFile(fakePi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_PI_BIN", fakePi)

	w := NewWorker(nil, "deepseek-v4.1-flash", workDir, nil, 0, 0)
	w.SetConfigResolver(func() (Config, string, bool) {
		return Config{
			Format:  llm.FormatOpenAI,
			BaseURL: "http://127.0.0.1:8789/v1",
			APIKey:  "sk-ephemeral",
			Model:   "deepseek-v4.1-flash",
		}, "DeepSeek-V4.1-Flash", true
	})

	var statuses []string
	w.SetUsageRecorder(func(_, _ int64, _, _, _ string, _, _, _, _, _ int, status string) {
		statuses = append(statuses, status)
	})

	tsx := NewToolSet(nil, "work#1")
	intent := &db.Node{ID: 9, Payload: json.RawMessage(`{"summary":"recover after 4055"}`)}
	reason, _, err := w.executeWithPi(
		context.Background(), "work#1", 42, nil, intent, tsx,
		nil, nil, func(db.Activity) {},
		runDir, "exp1-worker-i9", "", "", "", "", "sys", "go", 15*time.Second, settleWrapUpPrompt,
	)
	if err != nil {
		t.Fatalf("expected clean completion after auto_retry recovery, got err=%v (reason=%q)", err, reason)
	}
	if reason != harness.ReasonCompleted {
		t.Fatalf("expected ReasonCompleted, got %q", reason)
	}
	if len(statuses) != 2 || statuses[0] != "error" || statuses[1] != "ok" {
		t.Fatalf("expected usage statuses [error ok], got %v", statuses)
	}

	// Verify unrecovered auto_retry_end failure still propagates as ReasonModelError.
	fakePiFail := filepath.Join(tmp, "fake-pi-fail")
	failScript := `#!/usr/bin/env python3
import json, sys

for line in sys.stdin:
    cmd = json.loads(line)
    ctype = cmd.get("type")
    cid = cmd.get("id", "")
    print(json.dumps({"id": cid, "type": "response", "command": ctype, "success": True}), flush=True)
    if ctype == "prompt":
        print(json.dumps({"type": "agent_start"}), flush=True)
        print(json.dumps({"type": "auto_retry_end", "success": False, "finalError": "429: {\"code\":4055,\"message\":\"Too many requests\"}"}), flush=True)
        print(json.dumps({"type": "agent_end", "messages": []}), flush=True)
        break
`
	if err := os.WriteFile(fakePiFail, []byte(failScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_PI_BIN", fakePiFail)
	reason2, _, err2 := w.executeWithPi(
		context.Background(), "work#1", 42, nil, intent, tsx,
		nil, nil, func(db.Activity) {},
		runDir, "exp1-worker-i9-fail", "", "", "", "", "sys", "go", 15*time.Second, settleWrapUpPrompt,
	)
	if reason2 != harness.ReasonModelError || err2 == nil || !strings.Contains(err2.Error(), "4055") {
		t.Fatalf("expected ReasonModelError with 4055, got reason=%q err=%v", reason2, err2)
	}
}

func TestPiWorkerRoutesLLMThroughGoBridgeWithoutDiskAPIKey(t *testing.T) {
	tmp := t.TempDir()
	workDir := filepath.Join(tmp, "data")
	runDir := filepath.Join(workDir, "runs", "t1", "i11")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var (
		proxyMu     sync.Mutex
		proxyPath   string
		proxyAuth   string
		proxyAPIKey string
	)
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyMu.Lock()
		proxyPath = r.URL.Path
		proxyAuth = r.Header.Get("Authorization")
		proxyAPIKey = r.Header.Get("x-api-key")
		proxyMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	// Fake pi inspects models.json on disk (verifying real API key is NOT leaked)
	// and posts to the local /llm/chat/completions proxy using models.json baseUrl + apiKey.
	fakePi := filepath.Join(tmp, "fake-pi-proxy")
	script := `#!/usr/bin/env python3
import json, os, sys, urllib.request

agent_dir = os.environ["PI_CODING_AGENT_DIR"]
models = json.load(open(os.path.join(agent_dir, "models.json")))
prov = models["providers"]["bterx"]
assert "sk-real-secret-key" not in json.dumps(models), models
assert prov["baseUrl"].endswith("/llm"), prov["baseUrl"]
assert prov["apiKey"] == os.environ["BTERX_BRIDGE_TOKEN"], prov["apiKey"]

# Unauthorized call must be rejected with 401
try:
    urllib.request.urlopen(urllib.request.Request(prov["baseUrl"] + "/chat/completions", data=b"{}", method="POST"), timeout=5)
    raise AssertionError("expected 401")
except urllib.error.HTTPError as e:
    assert e.code == 401, e.code

# Authorized call reaches Go llmProxy with stripped /llm prefix and stripped bridge token
req = urllib.request.Request(
    prov["baseUrl"] + "/chat/completions",
    data=b'{"model":"deepseek-v4.1-flash"}',
    headers={"Authorization": "Bearer " + prov["apiKey"], "Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=5) as r:
    assert r.status == 200
    assert json.loads(r.read().decode())["ok"] is True

for line in sys.stdin:
    cmd = json.loads(line)
    ctype = cmd.get("type")
    cid = cmd.get("id", "")
    print(json.dumps({"id": cid, "type": "response", "command": ctype, "success": True}), flush=True)
    if ctype == "prompt":
        print(json.dumps({"type": "agent_start"}), flush=True)
        print(json.dumps({"type": "message_end", "message": {"role": "assistant", "stopReason": "stop", "content": [{"type": "text", "text": "proxy ok"}]}}), flush=True)
        print(json.dumps({"type": "agent_end", "messages": []}), flush=True)
        break
`
	if err := os.WriteFile(fakePi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_PI_BIN", fakePi)

	w := NewWorker(nil, "deepseek-v4.1-flash", workDir, nil, 0, 0)
	w.SetConfigResolver(func() (Config, string, bool) {
		return Config{
			Format:  llm.FormatOpenAI,
			BaseURL: "https://upstream.example/v1",
			APIKey:  "sk-real-secret-key",
			Model:   "deepseek-v4.1-flash",
		}, "DeepSeek-V4.1-Flash", true
	})
	w.SetLLMProxy(proxyHandler)

	tsx := NewToolSet(nil, "work#1")
	intent := &db.Node{ID: 11, Payload: json.RawMessage(`{"summary":"test pi llm proxy"}`)}
	reason, _, err := w.executeWithPi(
		context.Background(), "work#1", 42, nil, intent, tsx,
		nil, nil, func(db.Activity) {},
		runDir, "exp1-worker-i11", "", "", "", "", "sys", "go", 15*time.Second, settleWrapUpPrompt,
	)
	if err != nil || reason != harness.ReasonCompleted {
		t.Fatalf("executeWithPi with LLM proxy failed: reason=%q err=%v", reason, err)
	}
	proxyMu.Lock()
	defer proxyMu.Unlock()
	if proxyPath != "/chat/completions" {
		t.Fatalf("expected stripped path /chat/completions, got %q", proxyPath)
	}
	if proxyAuth != "" || proxyAPIKey != "" {
		t.Fatalf("bridge auth headers must be stripped before delegating to llmProxy, got auth=%q key=%q", proxyAuth, proxyAPIKey)
	}
}

func TestPiWallClockBudgetsLeadAndGrace(t *testing.T) {
	soft, grace := piWallClockBudgets(10 * time.Minute)
	if soft != 8*time.Minute || grace != 180*time.Second {
		t.Fatalf("10m budget: got (%v, %v), want (8m, 180s)", soft, grace)
	}
	softShort, graceShort := piWallClockBudgets(15 * time.Second)
	if softShort != 15*time.Second || graceShort != 180*time.Second {
		t.Fatalf("15s budget: got (%v, %v), want (15s, 180s)", softShort, graceShort)
	}
	softZero, graceZero := piWallClockBudgets(0)
	if softZero != 0 || graceZero != 0 {
		t.Fatalf("0 budget: got (%v, %v), want (0, 0)", softZero, graceZero)
	}
}

func TestPiBridgeSettlementBlocksExecAllowsWritebackAndFlags(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var recordCalled int
	var reconCalled int
	tools := []actool.CoreTool{
		readTool("record_fact", "record fact", obj(map[string]any{"summary": str("summary")}), func(context.Context, json.RawMessage) (actool.Result, error) {
			recordCalled++
			return actool.Text("fact recorded"), nil
		}),
		readTool("recon_probe", "recon probe", obj(map[string]any{"url": str("url")}), func(context.Context, json.RawMessage) (actool.Result, error) {
			reconCalled++
			return actool.Text("probed"), nil
		}),
	}
	srv, err := startPiBridgeServer(ctx, tools, t.TempDir())
	if err != nil {
		t.Fatalf("startPiBridgeServer: %v", err)
	}
	defer srv.Close()

	postJSON := func(path string, payload map[string]any) map[string]any {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, srv.url+path, strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+srv.token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		return out
	}

	// Before settling, bash pre-tool is allowed (hooks == nil).
	before := postJSON("/hook/pre-tool", map[string]any{"tool_name": "bash", "input": map[string]any{"command": "id"}})
	if before["block"] != false {
		t.Fatalf("expected bash allowed before settling, got %v", before)
	}

	// Enter settlement mode.
	srv.SetSettling("墙钟预算即将用尽")

	// Exec/probe/arbitrary-write tools must be hard-blocked.
	for _, tc := range []struct {
		tool  string
		input map[string]any
	}{
		{"bash", map[string]any{"command": "curl http://127.0.0.1"}},
		{"recon_probe", map[string]any{"url": "http://127.0.0.1"}},
		{"write", map[string]any{"file_path": "/work/i1/exploit.py", "content": "print(1)"}},
	} {
		got := postJSON("/hook/pre-tool", map[string]any{"tool_name": tc.tool, "input": tc.input})
		if got["block"] != true {
			t.Fatalf("expected %s blocked during settlement, got %v", tc.tool, got)
		}
	}

	// Bridge /call must also reject non-writeback bridge tools during settlement.
	callBlocked := postJSON("/call", map[string]any{"name": "recon_probe", "arguments": map[string]any{"url": "http://127.0.0.1"}})
	if callBlocked["is_error"] != true || reconCalled != 0 {
		t.Fatalf("expected /call recon_probe rejected during settlement, got %v calls=%d", callBlocked, reconCalled)
	}

	// Writeback, read-only graph lookup, and flags.txt persistence must stay allowed.
	for _, tc := range []struct {
		tool  string
		input map[string]any
	}{
		{"record_fact", map[string]any{"summary": "verified boundary"}},
		{"report_finding", map[string]any{"title": "finding"}},
		{"list_findings", map[string]any{}},
		{"write", map[string]any{"file_path": "/app/data/tasks/56/flags.txt", "content": "flag{demo}"}},
	} {
		got := postJSON("/hook/pre-tool", map[string]any{"tool_name": tc.tool, "input": tc.input})
		if got["block"] != false {
			t.Fatalf("expected %s allowed during settlement, got %v", tc.tool, got)
		}
	}
	callOK := postJSON("/call", map[string]any{"name": "record_fact", "arguments": map[string]any{"summary": "ok"}})
	if callOK["is_error"] != false || recordCalled != 1 {
		t.Fatalf("expected /call record_fact allowed during settlement, got %v calls=%d", callOK, recordCalled)
	}
}

func TestExecuteWithPiZeroWritebackFollowUpEnforcesWriteback(t *testing.T) {
	workDir := t.TempDir()
	runDir := filepath.Join(workDir, "tasks", "t1", "i19")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	fakePi := filepath.Join(workDir, "fake-pi-wb")
	script := `#!/usr/bin/env python3
import json, os, sys, urllib.request

bridge = os.environ["BTERX_BRIDGE_URL"]
token = os.environ["BTERX_BRIDGE_TOKEN"]

def post(path, obj):
    req = urllib.request.Request(
        bridge + path,
        data=json.dumps(obj).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode())

turn = 0
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    cmd = json.loads(line)
    t = cmd.get("type")
    if t in ("set_auto_compaction", "set_auto_retry"):
        print(json.dumps({"type": "response", "id": cmd.get("id"), "command": t, "success": True}), flush=True)
    elif t == "prompt":
        turn += 1
        print(json.dumps({"type": "response", "id": cmd.get("id"), "command": "prompt", "success": True}), flush=True)
        print(json.dumps({"type": "agent_start"}), flush=True)
        if turn == 1:
            for k in range(3):
                print(json.dumps({"type": "tool_execution_start", "toolCallId": f"c{k}", "toolName": "bash", "args": {"command": "echo hi"}}), flush=True)
                print(json.dumps({"type": "tool_execution_end", "toolCallId": f"c{k}", "toolName": "bash", "result": {"content": [{"type": "text", "text": "hi"}]}, "isError": False}), flush=True)
            print(json.dumps({"type": "message_end", "message": {"role": "assistant", "stopReason": "stop", "content": [{"type": "text", "text": "done without writeback"}]}}), flush=True)
            print(json.dumps({"type": "agent_end", "messages": []}), flush=True)
        elif turn == 2:
            assert cmd.get("id") == "writeback-followup", f"unexpected follow-up id: {cmd}"
            hook_res = post("/hook/pre-tool", {"tool_name": "bash", "input": {"command": "id"}})
            assert hook_res.get("block") is True, f"bash should be blocked in follow-up: {hook_res}"
            wb_res = post("/call", {"name": "record_fact", "arguments": {"summary": "persisted on followup"}})
            assert wb_res.get("is_error") is False, f"record_fact should succeed: {wb_res}"
            print(json.dumps({"type": "message_end", "message": {"role": "assistant", "stopReason": "stop", "content": [{"type": "text", "text": "已补充落库事实"}]}}), flush=True)
            print(json.dumps({"type": "agent_end", "messages": []}), flush=True)
            break
`
	if err := os.WriteFile(fakePi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_PI_BIN", fakePi)

	var recordedSummary string
	tools := []actool.CoreTool{
		readTool("record_fact", "record fact", obj(map[string]any{"summary": str("summary")}), func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var p struct {
				Summary string `json:"summary"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return actool.Result{}, err
			}
			recordedSummary = p.Summary
			return actool.Text("ok"), nil
		}),
	}

	w := NewWorker(nil, "deepseek-v4.1-flash", workDir, nil, 0, 0)
	w.SetConfigResolver(func() (Config, string, bool) {
		return Config{
			Format:  llm.FormatOpenAI,
			BaseURL: "https://upstream.example/v1",
			APIKey:  "sk-test",
			Model:   "deepseek-v4.1-flash",
		}, "DeepSeek-V4.1-Flash", true
	})

	tsx := NewToolSet(nil, "work#1")
	intent := &db.Node{ID: 19, Payload: json.RawMessage(`{"summary":"test zero writeback follow-up"}`)}
	var sawGuardActivity bool
	reason, _, summary, err := w.executeWithPiSummary(
		context.Background(), "work#1", 42, nil, intent, tsx,
		tools, nil, func(a db.Activity) {
			if strings.Contains(a.Summary, "[WritebackGuard]") {
				sawGuardActivity = true
			}
		},
		runDir, "exp1-worker-i19", "", "", "", "", "sys", "go", 15*time.Second, settleWrapUpPrompt,
	)
	if err != nil || reason != harness.ReasonCompleted {
		t.Fatalf("executeWithPiSummary failed: reason=%q err=%v", reason, err)
	}
	if !sawGuardActivity {
		t.Fatalf("expected [WritebackGuard] activity to be emitted")
	}
	if recordedSummary != "persisted on followup" {
		t.Fatalf("expected record_fact called on follow-up, got %q", recordedSummary)
	}
	if summary != "已补充落库事实" {
		t.Fatalf("expected finalText summary, got %q", summary)
	}
}

func TestExecuteWithPiWallClockSettleBlocksExecAndPersistsFact(t *testing.T) {
	origGrace, origLead, origMin := piSettleGraceDuration, piSettleLeadDuration, piSettleLeadMinBudget
	piSettleGraceDuration = 5 * time.Second
	piSettleLeadDuration = 100 * time.Millisecond
	piSettleLeadMinBudget = 200 * time.Millisecond
	t.Cleanup(func() {
		piSettleGraceDuration = origGrace
		piSettleLeadDuration = origLead
		piSettleLeadMinBudget = origMin
	})

	workDir := t.TempDir()
	runDir := filepath.Join(workDir, "tasks", "t1", "i20")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	fakePi := filepath.Join(workDir, "fake-pi-timeout-settle")
	script := `#!/usr/bin/env python3
import json, os, sys, urllib.request

bridge = os.environ["BTERX_BRIDGE_URL"]
token = os.environ["BTERX_BRIDGE_TOKEN"]

def post(path, obj):
    req = urllib.request.Request(
        bridge + path,
        data=json.dumps(obj).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode())

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    cmd = json.loads(line)
    t = cmd.get("type")
    if t in ("set_auto_compaction", "set_auto_retry"):
        print(json.dumps({"type": "response", "id": cmd.get("id"), "command": t, "success": True}), flush=True)
    elif t == "prompt":
        print(json.dumps({"type": "response", "id": cmd.get("id"), "command": "prompt", "success": True}), flush=True)
        print(json.dumps({"type": "agent_start"}), flush=True)
    elif t == "steer" and cmd.get("id") == "settle-steer":
        hook_res = post("/hook/pre-tool", {"tool_name": "bash", "input": {"command": "sleep 10"}})
        assert hook_res.get("block") is True, f"bash must be blocked during wall-clock settle: {hook_res}"
        wb_res = post("/call", {"name": "record_fact", "arguments": {"summary": "saved before hard kill"}})
        assert wb_res.get("is_error") is False, f"record_fact must succeed: {wb_res}"
        print(json.dumps({"type": "message_end", "message": {"role": "assistant", "stopReason": "stop", "content": [{"type": "text", "text": "收尾落库完成"}]}}), flush=True)
        print(json.dumps({"type": "agent_end", "messages": []}), flush=True)
        break
`
	if err := os.WriteFile(fakePi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_PI_BIN", fakePi)

	var saved string
	tools := []actool.CoreTool{
		readTool("record_fact", "record fact", obj(map[string]any{"summary": str("summary")}), func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var p struct {
				Summary string `json:"summary"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return actool.Result{}, err
			}
			saved = p.Summary
			return actool.Text("ok"), nil
		}),
	}

	w := NewWorker(nil, "deepseek-v4.1-flash", workDir, nil, 0, 0)
	w.SetConfigResolver(func() (Config, string, bool) {
		return Config{
			Format:  llm.FormatOpenAI,
			BaseURL: "https://upstream.example/v1",
			APIKey:  "sk-test",
			Model:   "deepseek-v4.1-flash",
		}, "DeepSeek-V4.1-Flash", true
	})

	tsx := NewToolSet(nil, "work#1")
	intent := &db.Node{ID: 20, Payload: json.RawMessage(`{"summary":"test wall clock settle"}`)}
	reason, _, summary, err := w.executeWithPiSummary(
		context.Background(), "work#1", 42, nil, intent, tsx,
		tools, nil, func(db.Activity) {},
		runDir, "exp1-worker-i20", "", "", "", "", "sys", "go", 250*time.Millisecond, settleWrapUpPrompt,
	)
	if err != nil || reason != harness.ReasonTimeout {
		t.Fatalf("expected ReasonTimeout with nil err, got reason=%q err=%v", reason, err)
	}
	if saved != "saved before hard kill" {
		t.Fatalf("expected record_fact persisted during settle grace, got %q", saved)
	}
	if summary != "收尾落库完成" {
		t.Fatalf("expected finalText preserved, got %q", summary)
	}
}

func TestExtractShadowedBashHints(t *testing.T) {
	bashWithCustom := readTool("Bash",
		"Execute bash commands.\n\n以下工具已安装在此 bash 环境中，可直接通过 Bash 调用：\n\n- sqlmap：SQL 注入自动化检测\n- nuclei：模板扫描\n\n需要【交互输入】的程序（如 ssh、msfconsole）请使用 tmux。",
		obj(map[string]any{"command": str("cmd")}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	)
	got := extractShadowedBashHints([]actool.CoreTool{bashWithCustom})
	if !strings.Contains(got, "- sqlmap：SQL 注入自动化检测") || !strings.Contains(got, "- nuclei：模板扫描") || !strings.Contains(got, "需要【交互输入】的程序") {
		t.Fatalf("extractShadowedBashHints missed expected custom shell hints: %q", got)
	}

	plainBash := readTool("Bash", "Execute bash commands.", obj(map[string]any{"command": str("cmd")}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	)
	if empty := extractShadowedBashHints([]actool.CoreTool{plainBash}); empty != "" {
		t.Fatalf("expected empty hints for plain Bash description, got %q", empty)
	}
}

type testPiHooks struct {
	pre func(ctx context.Context, toolName string, input []byte) (bool, string, []byte)
}

func (h *testPiHooks) PreToolUse(ctx context.Context, toolName string, input []byte) (bool, string, []byte) {
	if h != nil && h.pre != nil {
		return h.pre(ctx, toolName, input)
	}
	return false, "", nil
}

func (h *testPiHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}

func (h *testPiHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

func TestPiBridgeSetSettlingCancelsInFlightPreToolHook(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	entered := make(chan struct{})
	hooks := &testPiHooks{
		pre: func(callCtx context.Context, toolName string, _ []byte) (bool, string, []byte) {
			close(entered)
			<-callCtx.Done()
			return true, "canceled", nil
		},
	}
	srv, err := startPiBridgeServerWithOptions(ctx, nil, t.TempDir(), nil, hooks)
	if err != nil {
		t.Fatalf("startPiBridgeServerWithOptions: %v", err)
	}
	defer srv.Close()

	resCh := make(chan map[string]any, 1)
	go func() {
		raw := `{"tool_name":"bash","input":{"command":"python3 slow.py"}}`
		req, _ := http.NewRequest(http.MethodPost, srv.url+"/hook/pre-tool", strings.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+srv.token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			resCh <- map[string]any{"err": err.Error()}
			return
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resCh <- out
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("pre-tool hook was not entered")
	}

	srv.SetSettling("墙钟预算即将用尽")

	select {
	case out := <-resCh:
		if out["block"] != true {
			t.Fatalf("expected settlement block after SetSettling, got %v", out)
		}
		reason, _ := out["reason"].(string)
		if !strings.Contains(reason, "收尾落库阶段") {
			t.Fatalf("expected settlement reason after cancellation, got %q", reason)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked pre-tool hook was not canceled promptly by SetSettling")
	}
}

func TestPiBridgeParallelWriteThenBashProvidesPendingScriptToPreToolHook(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runDir := t.TempDir()
	var captured intercept.ReviewInput
	var captureErr error
	hooks := &testPiHooks{
		pre: func(callCtx context.Context, toolName string, input []byte) (bool, string, []byte) {
			if toolName == "Bash" {
				callCtx = intercept.WithReviewWorkingDirectory(callCtx, runDir)
				captured, captureErr = intercept.BuildReviewInput(callCtx, toolName, input)
			}
			return false, "", nil
		},
	}
	srv, err := startPiBridgeServerWithOptions(ctx, nil, runDir, nil, hooks)
	if err != nil {
		t.Fatalf("startPiBridgeServerWithOptions: %v", err)
	}
	defer srv.Close()

	postHook := func(path string, payload map[string]any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, srv.url+path, strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer "+srv.token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}

	// Simulate Pi's parallel tool preparation: write pre-tool runs BEFORE write
	// creates a_corpus.py on disk, and bash pre-tool runs immediately after.
	scriptBody := "print('hello from parallel write')\n"
	wResp := postHook("/hook/pre-tool", map[string]any{
		"tool_name": "write",
		"input":     map[string]any{"path": "a_corpus.py", "content": scriptBody},
	})
	if wResp["block"] != false {
		t.Fatalf("write pre-tool blocked: %v", wResp)
	}
	bResp := postHook("/hook/pre-tool", map[string]any{
		"tool_name": "bash",
		"input":     map[string]any{"command": "cd " + runDir + " && python3 a_corpus.py"},
	})
	if bResp["block"] != false {
		t.Fatalf("bash pre-tool blocked: %v", bResp)
	}
	if captureErr != nil {
		t.Fatalf("BuildReviewInput: %v", captureErr)
	}
	if captured.ScriptCaptureStatus != "complete" || len(captured.Scripts) != 1 {
		t.Fatalf("expected complete script snapshot from pending write, got status=%q scripts=%+v", captured.ScriptCaptureStatus, captured.Scripts)
	}
	if captured.Scripts[0].Content != scriptBody || !captured.Scripts[0].Complete {
		t.Fatalf("unexpected staged script content: %+v", captured.Scripts[0])
	}
}

func TestExecuteWithPiWallClockSettleAbortsLongInFlightBashAndPersistsFact(t *testing.T) {
	origGrace, origLead, origMin, origDrain := piSettleGraceDuration, piSettleLeadDuration, piSettleLeadMinBudget, piSettleInFlightDrain
	piSettleGraceDuration = 5 * time.Second
	piSettleLeadDuration = 200 * time.Millisecond
	piSettleLeadMinBudget = 400 * time.Millisecond
	piSettleInFlightDrain = 150 * time.Millisecond
	t.Cleanup(func() {
		piSettleGraceDuration = origGrace
		piSettleLeadDuration = origLead
		piSettleLeadMinBudget = origMin
		piSettleInFlightDrain = origDrain
	})

	workDir := t.TempDir()
	runDir := filepath.Join(workDir, "tasks", "t1", "i21")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	fakePi := filepath.Join(workDir, "fake-pi-inflight-abort")
	script := `#!/usr/bin/env python3
import json, os, sys, urllib.request

bridge = os.environ["BTERX_BRIDGE_URL"]
token = os.environ["BTERX_BRIDGE_TOKEN"]

def post(path, obj):
    req = urllib.request.Request(
        bridge + path,
        data=json.dumps(obj).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode())

saw_steer = False
saw_abort = False
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    cmd = json.loads(line)
    t = cmd.get("type")
    if t in ("set_auto_compaction", "set_auto_retry"):
        print(json.dumps({"type": "response", "id": cmd.get("id"), "command": t, "success": True}), flush=True)
    elif t == "prompt" and cmd.get("id") == "prompt-1":
        print(json.dumps({"type": "response", "id": cmd.get("id"), "command": "prompt", "success": True}), flush=True)
        print(json.dumps({"type": "agent_start"}), flush=True)
        # Start a long-running bash command that stays active across softBudget.
        print(json.dumps({"type": "tool_execution_start", "toolCallId": "slow-1", "toolName": "bash", "args": {"command": "sleep 600"}}), flush=True)
    elif t == "steer" and cmd.get("id") == "settle-steer":
        saw_steer = True
        # Pi cannot dequeue steer while slow bash is still running.
    elif t == "abort" and cmd.get("id") == "abort-inflight-for-settle":
        saw_abort = True
        print(json.dumps({"type": "tool_execution_end", "toolCallId": "slow-1", "toolName": "bash", "result": {"content": [{"type": "text", "text": "Command aborted"}]}, "isError": True}), flush=True)
        print(json.dumps({"type": "message_end", "message": {"role": "assistant", "stopReason": "aborted", "errorMessage": "Request was aborted", "content": []}}), flush=True)
        print(json.dumps({"type": "agent_end", "messages": []}), flush=True)
    elif t == "prompt" and cmd.get("id") == "settle-followup":
        assert saw_steer and saw_abort, f"expected steer+abort before settle-followup"
        print(json.dumps({"type": "response", "id": cmd.get("id"), "command": "prompt", "success": True}), flush=True)
        hook_res = post("/hook/pre-tool", {"tool_name": "bash", "input": {"command": "curl https://target"}})
        assert hook_res.get("block") is True, f"bash must stay blocked during settle-followup: {hook_res}"
        wb_res = post("/call", {"name": "record_fact", "arguments": {"summary": "saved after aborting slow bash"}})
        assert wb_res.get("is_error") is False, f"record_fact must succeed: {wb_res}"
        print(json.dumps({"type": "message_end", "message": {"role": "assistant", "stopReason": "stop", "content": [{"type": "text", "text": "中止慢命令后已完整落库"}]}}), flush=True)
        print(json.dumps({"type": "agent_end", "messages": []}), flush=True)
        break
`
	if err := os.WriteFile(fakePi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_PI_BIN", fakePi)

	var saved string
	tools := []actool.CoreTool{
		readTool("record_fact", "record fact", obj(map[string]any{"summary": str("summary")}), func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var p struct {
				Summary string `json:"summary"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return actool.Result{}, err
			}
			saved = p.Summary
			return actool.Text("ok"), nil
		}),
	}

	w := NewWorker(nil, "glm-5.4", workDir, nil, 0, 0)
	w.SetConfigResolver(func() (Config, string, bool) {
		return Config{
			Format:  llm.FormatOpenAI,
			BaseURL: "https://upstream.example/v1",
			APIKey:  "sk-test",
			Model:   "glm-5.4",
		}, "glm", true
	})

	tsx := NewToolSet(nil, "work#1")
	intent := &db.Node{ID: 21, Payload: json.RawMessage(`{"summary":"test abort long bash for settle"}`)}
	var sawSettleNote bool
	reason, _, summary, err := w.executeWithPiSummary(
		context.Background(), "work#1", 42, nil, intent, tsx,
		tools, nil, func(a db.Activity) {
			if strings.Contains(a.Summary, "[Settlement]") {
				sawSettleNote = true
			}
		},
		runDir, "exp1-worker-i21", "", "", "", "", "sys", "go", 1200*time.Millisecond, settleWrapUpPrompt,
	)
	if err != nil || reason != harness.ReasonTimeout {
		t.Fatalf("expected ReasonTimeout with nil err, got reason=%q err=%v", reason, err)
	}
	if !sawSettleNote {
		t.Fatalf("expected [Settlement] activity note after aborting long bash")
	}
	if saved != "saved after aborting slow bash" {
		t.Fatalf("expected record_fact persisted during settle-followup, got %q", saved)
	}
	if summary != "中止慢命令后已完整落库" {
		t.Fatalf("expected finalText preserved, got %q", summary)
	}
}

func TestInstallCaptureWrapperCreatesDirectHelperAndEnv(t *testing.T) {
	runDir := t.TempDir()
	binDir := installCaptureWrapper(runDir, "http://127.0.0.1:8788", "/ca/mitm.pem")
	if binDir == "" {
		t.Fatal("installCaptureWrapper returned empty binDir")
	}
	directScript, err := os.ReadFile(filepath.Join(binDir, "bterx-capture-direct"))
	if err != nil {
		t.Fatalf("expected bterx-capture-direct wrapper: %v", err)
	}
	if !strings.Contains(string(directScript), "http://direct:direct@127.0.0.1:8788") {
		t.Fatalf("unexpected bterx-capture-direct content: %s", string(directScript))
	}
	env := workerBashEnv("", "http://127.0.0.1:8788", "/ca/mitm.pem", binDir)
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "ARTEX_DIRECT_RECORD_PROXY=http://direct:direct@127.0.0.1:8788") {
		t.Fatalf("workerBashEnv missing ARTEX_DIRECT_RECORD_PROXY: %s", joined)
	}
}

func TestPiBridgePostToolMintsArtifactIDAndVerifiesProvenance(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runDir := t.TempDir()
	reg := NewArtifactRegistry(runDir)
	srv, err := startPiBridgeServer(ctx, nil, runDir)
	if err != nil {
		t.Fatalf("startPiBridgeServer: %v", err)
	}
	defer srv.Close()
	srv.SetArtifactRegistry(reg)

	payload := `{"tool_name":"bash","input":{"command":"curl -i https://example.test"},"result":"HTTP/1.1 200 OK\nsecret-proof","is_error":false}`
	req, _ := http.NewRequest(http.MethodPost, srv.url+"/hook/post-tool", strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+srv.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /hook/post-tool: %v", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	artID, _ := out["artifact_id"].(string)
	if !strings.HasPrefix(artID, "art-0001-") {
		t.Fatalf("expected host-minted artifact_id, got %v", out)
	}
	if _, err := reg.VerifyIDs([]string{artID}); err != nil {
		t.Fatalf("expected minted artifact_id to verify: %v", err)
	}
	if _, err := reg.VerifyIDs([]string{"art-0001-00000000"}); err == nil {
		t.Fatalf("expected forged artifact_id to fail verification")
	}
}

func TestExecuteWithPiApprovalWaitFreezesWallClockBudget(t *testing.T) {
	origGrace, origLead, origMin, origCap := piSettleGraceDuration, piSettleLeadDuration, piSettleLeadMinBudget, piMaxApprovalPauseCredit
	piSettleGraceDuration = 3 * time.Second
	piSettleLeadDuration = 100 * time.Millisecond
	piSettleLeadMinBudget = 200 * time.Millisecond
	piMaxApprovalPauseCredit = 5 * time.Second
	t.Cleanup(func() {
		piSettleGraceDuration = origGrace
		piSettleLeadDuration = origLead
		piSettleLeadMinBudget = origMin
		piMaxApprovalPauseCredit = origCap
	})

	workDir := t.TempDir()
	runDir := filepath.Join(workDir, "tasks", "t1", "i22")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	fakePi := filepath.Join(workDir, "fake-pi-approval-pause")
	script := `#!/usr/bin/env python3
import json, os, sys, urllib.request

bridge = os.environ["BTERX_BRIDGE_URL"]
token = os.environ["BTERX_BRIDGE_TOKEN"]

def post(path, obj):
    req = urllib.request.Request(
        bridge + path,
        data=json.dumps(obj).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode())

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    cmd = json.loads(line)
    t = cmd.get("type")
    if t in ("set_auto_compaction", "set_auto_retry"):
        print(json.dumps({"type": "response", "id": cmd.get("id"), "command": t, "success": True}), flush=True)
    elif t == "prompt":
        print(json.dumps({"type": "response", "id": cmd.get("id"), "command": "prompt", "success": True}), flush=True)
        print(json.dumps({"type": "agent_start"}), flush=True)
        # Call pre-tool which triggers a 900ms simulated human approval wait (> softBudget 650ms).
        hook_res = post("/hook/pre-tool", {"tool_name": "bash", "input": {"command": "echo approved"}})
        assert hook_res.get("block") is False, f"expected approval allow, got {hook_res}"
        print(json.dumps({"type": "message_end", "message": {"role": "assistant", "stopReason": "stop", "content": [{"type": "text", "text": "审批通过后正常完成"}]}}), flush=True)
        print(json.dumps({"type": "agent_end", "messages": []}), flush=True)
        break
`
	if err := os.WriteFile(fakePi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_PI_BIN", fakePi)

	hooks := &testPiHooks{
		pre: func(callCtx context.Context, toolName string, _ []byte) (bool, string, []byte) {
			// Simulate HandleAsk blocking 900ms for a human approval decision.
			intercept.ObserveApprovalWait(callCtx, func() {
				select {
				case <-time.After(900 * time.Millisecond):
				case <-callCtx.Done():
				}
			})
			return false, "", nil
		},
	}

	w := NewWorker(nil, "glm-5.4", workDir, nil, 0, 0)
	w.SetConfigResolver(func() (Config, string, bool) {
		return Config{
			Format:  llm.FormatOpenAI,
			BaseURL: "https://upstream.example/v1",
			APIKey:  "sk-test",
			Model:   "glm-5.4",
		}, "glm", true
	})

	tsx := NewToolSet(nil, "work#1")
	intent := &db.Node{ID: 22, Payload: json.RawMessage(`{"summary":"test approval pause wall clock"}`)}
	var sawBudgetPause atomic.Bool
	reason, _, summary, err := w.executeWithPiSummary(
		context.Background(), "work#1", 42, nil, intent, tsx,
		nil, hooks, func(a db.Activity) {
			if strings.Contains(a.Summary, "[BudgetPause]") {
				sawBudgetPause.Store(true)
			}
		},
		runDir, "exp1-worker-i22", "", "", "", "", "sys", "go", 900*time.Millisecond, settleWrapUpPrompt,
	)
	if err != nil || reason != harness.ReasonCompleted {
		t.Fatalf("expected ReasonCompleted (budget frozen during 900ms approval wait), got reason=%q err=%v", reason, err)
	}
	if !sawBudgetPause.Load() {
		t.Fatalf("expected [BudgetPause] activity after approval wait")
	}
	if summary != "审批通过后正常完成" {
		t.Fatalf("unexpected finalText: %q", summary)
	}
}

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultWorkerContainerImage      = "bterx-worker:latest"
	defaultWorkerContainerMemory     = "1g"
	defaultWorkerContainerCPUs       = "1"
	defaultWorkerContainerPidsLimit  = 256
	defaultWorkerContainerNetwork    = "bridge"
	defaultWorkerContainerWorkRoot   = "/work"
	defaultWorkerContainerBridgeRoot = "/run/bterx-bridge"
	defaultWorkerContainerBridgePort = 18789
	defaultWorkerContainerWordlists  = "/opt/wordlists"
	defaultWorkerContainerDockerBin  = "docker"
	workerContainerStartTimeout      = 25 * time.Second
	workerContainerStopTimeout       = 10 * time.Second
)

var containerNameSanitizer = regexp.MustCompile(`[^a-zA-Z0-9_.-]+`)

// WorkerContainerConfig controls optional per-task lightweight Docker container
// isolation for Pi RPC workers. Disabled by default so existing host setups are
// completely unaffected unless ARTEX_WORKER_CONTAINER=1 is explicitly enabled.
type WorkerContainerConfig struct {
	Enabled             bool
	Image               string
	Memory              string
	CPUs                string
	PidsLimit           int
	Network             string
	DockerBin           string
	WordlistsDir        string
	ContainerProxy      string
	BridgeForwarderPort int
}

// WorkerContainerConfigFromEnv builds container runtime settings from environment variables.
func WorkerContainerConfigFromEnv(workDir string) WorkerContainerConfig {
	cfg := WorkerContainerConfig{
		Enabled:             isTruthyEnv(os.Getenv("ARTEX_WORKER_CONTAINER")),
		Image:               strings.TrimSpace(os.Getenv("ARTEX_WORKER_CONTAINER_IMAGE")),
		Memory:              strings.TrimSpace(os.Getenv("ARTEX_WORKER_CONTAINER_MEMORY")),
		CPUs:                strings.TrimSpace(os.Getenv("ARTEX_WORKER_CONTAINER_CPUS")),
		Network:             strings.TrimSpace(os.Getenv("ARTEX_WORKER_CONTAINER_NETWORK")),
		DockerBin:           strings.TrimSpace(os.Getenv("ARTEX_DOCKER_BIN")),
		WordlistsDir:        strings.TrimSpace(os.Getenv("ARTEX_WORKER_CONTAINER_WORDLISTS_DIR")),
		ContainerProxy:      strings.TrimSpace(os.Getenv("ARTEX_WORKER_CONTAINER_PROXY")),
		BridgeForwarderPort: defaultWorkerContainerBridgePort,
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_WORKER_CONTAINER_PIDS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			cfg.PidsLimit = n
		}
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_WORKER_CONTAINER_BRIDGE_PORT")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1024 && n <= 65535 {
			cfg.BridgeForwarderPort = n
		}
	}
	if cfg.WordlistsDir == "" {
		cfg.WordlistsDir = resolveWordlistsDir(workDir)
	}
	return cfg.normalized()
}

func isTruthyEnv(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func (c WorkerContainerConfig) normalized() WorkerContainerConfig {
	if c.Image == "" {
		c.Image = defaultWorkerContainerImage
	}
	if c.Memory == "" {
		c.Memory = defaultWorkerContainerMemory
	}
	if c.CPUs == "" {
		c.CPUs = defaultWorkerContainerCPUs
	}
	if c.PidsLimit <= 0 {
		c.PidsLimit = defaultWorkerContainerPidsLimit
	}
	if c.Network == "" {
		c.Network = defaultWorkerContainerNetwork
	}
	if c.DockerBin == "" {
		c.DockerBin = defaultWorkerContainerDockerBin
	}
	if c.BridgeForwarderPort < 1024 || c.BridgeForwarderPort > 65535 {
		c.BridgeForwarderPort = defaultWorkerContainerBridgePort
	}
	return c
}

// Validate enforces hard security invariants for worker container isolation.
func (c WorkerContainerConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	c = c.normalized()
	netLow := strings.ToLower(strings.TrimSpace(c.Network))
	if netLow == "host" || strings.HasPrefix(netLow, "container:") {
		return fmt.Errorf("worker container: insecure network mode %q is forbidden (must use isolated bridge/custom network)", c.Network)
	}
	if strings.TrimSpace(c.Image) == "" {
		return errors.New("worker container: image is required")
	}
	return nil
}

// containerCmdRunner abstracts docker CLI invocations for clean unit testing.
type containerCmdRunner interface {
	Run(ctx context.Context, bin string, args ...string) ([]byte, error)
}

type osContainerCmdRunner struct{}

func (osContainerCmdRunner) Run(ctx context.Context, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.Bytes(), err
}

type taskContainerEntry struct {
	name          string
	hostTaskDir   string
	hostBridgeDir string
}

// TaskContainerManager maintains at most one lightweight resident container per
// active task. Individual intents run via `docker exec -i` inside that task
// container, sharing the read-only image layer and read-only wordlists mount
// while enforcing per-task cgroup memory/CPU/PID limits and zero host TCP ports.
type TaskContainerManager struct {
	cfg    WorkerContainerConfig
	runner containerCmdRunner

	mu         sync.Mutex
	containers map[string]*taskContainerEntry
	creating   map[string]chan struct{}
}

// NewTaskContainerManager creates a container lifecycle manager for Pi workers.
func NewTaskContainerManager(cfg WorkerContainerConfig) *TaskContainerManager {
	return &TaskContainerManager{
		cfg:        cfg.normalized(),
		runner:     osContainerCmdRunner{},
		containers: make(map[string]*taskContainerEntry),
		creating:   make(map[string]chan struct{}),
	}
}

// DockerBinaryAvailable reports whether the configured docker binary is in PATH.
func DockerBinaryAvailable(bin string) bool {
	if strings.TrimSpace(bin) == "" {
		bin = defaultWorkerContainerDockerBin
	}
	_, err := exec.LookPath(bin)
	return err == nil
}

// Enabled reports whether worker container isolation is turned on.
func (m *TaskContainerManager) Enabled() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg.Enabled
}

// Config returns a copy of the normalized container runtime configuration.
func (m *TaskContainerManager) Config() WorkerContainerConfig {
	if m == nil {
		return WorkerContainerConfig{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// UpdateConfig validates and hot-replaces the container runtime configuration.
// Applies immediately to newly started task containers without restarting ARTEX.
func (m *TaskContainerManager) UpdateConfig(cfg WorkerContainerConfig) error {
	if m == nil {
		return errors.New("worker container manager is nil")
	}
	norm := cfg.normalized()
	if err := norm.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	m.cfg = norm
	m.mu.Unlock()
	return nil
}

// EnsureTaskContainer lazily creates (or verifies and reuses) the resident
// container for taskKey, mounting hostTaskDir at /work:rw, a short UDS bridge
// dir at /run/bterx-bridge:rw (avoiding the 104/108-byte sockaddr_un limit),
// and optional wordlists at /opt/wordlists:ro.
func (m *TaskContainerManager) EnsureTaskContainer(ctx context.Context, taskKey, hostTaskDir string) (containerName, hostBridgeDir string, err error) {
	cfg := m.Config()
	if !cfg.Enabled {
		return "", "", errors.New("worker container manager is disabled")
	}
	if err := cfg.Validate(); err != nil {
		return "", "", err
	}
	taskKey = strings.TrimSpace(taskKey)
	if taskKey == "" {
		return "", "", errors.New("worker container: empty task key")
	}
	absTaskDir, err := filepath.Abs(hostTaskDir)
	if err != nil {
		return "", "", fmt.Errorf("worker container: resolve task dir: %w", err)
	}

	for {
		m.mu.Lock()
		if existing := m.containers[taskKey]; existing != nil && existing.hostTaskDir == absTaskDir {
			name := existing.name
			bdir := existing.hostBridgeDir
			m.mu.Unlock()
			if m.isRunning(ctx, name) {
				return name, bdir, nil
			}
			// Stale/exited container: drop entry and recreate cleanly.
			m.mu.Lock()
			if cur := m.containers[taskKey]; cur != nil && cur.name == name {
				delete(m.containers, taskKey)
			}
			m.mu.Unlock()
			continue
		}
		if waitCh := m.creating[taskKey]; waitCh != nil {
			m.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return "", "", ctx.Err()
			}
		}
		waitCh := make(chan struct{})
		m.creating[taskKey] = waitCh
		m.mu.Unlock()

		name, bdir, startErr := m.startContainer(ctx, taskKey, absTaskDir)

		m.mu.Lock()
		delete(m.creating, taskKey)
		if startErr == nil {
			m.containers[taskKey] = &taskContainerEntry{name: name, hostTaskDir: absTaskDir, hostBridgeDir: bdir}
		}
		close(waitCh)
		m.mu.Unlock()

		if startErr != nil {
			return "", "", startErr
		}
		return name, bdir, nil
	}
}

func (m *TaskContainerManager) isRunning(ctx context.Context, name string) bool {
	cfg := m.Config()
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := m.runner.Run(cctx, cfg.DockerBin, "inspect", "-f", "{{.State.Running}}", name)
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func (m *TaskContainerManager) startContainer(ctx context.Context, taskKey, absTaskDir string) (string, string, error) {
	cfg := m.Config()
	name := buildTaskContainerName(taskKey)
	var tag [4]byte
	if _, err := rand.Read(tag[:]); err != nil {
		return "", "", fmt.Errorf("worker container bridge dir id: %w", err)
	}
	hostBridgeDir := filepath.Join("/tmp", "bterx-uds", hex.EncodeToString(tag[:]))
	if err := os.MkdirAll(hostBridgeDir, 0o755); err != nil {
		return "", "", fmt.Errorf("worker container create bridge dir: %w", err)
	}
	args := m.buildRunArgsWithConfig(cfg, name, absTaskDir, hostBridgeDir)
	cctx, cancel := context.WithTimeout(ctx, workerContainerStartTimeout)
	defer cancel()
	out, err := m.runner.Run(cctx, cfg.DockerBin, args...)
	if err != nil {
		if rmErr := os.RemoveAll(hostBridgeDir); rmErr != nil {
			log.Printf("[worker-container] remove bridge dir after failed start: %v", rmErr)
		}
		return "", "", fmt.Errorf("worker container start %s failed: %w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return name, hostBridgeDir, nil
}

func buildTaskContainerName(taskKey string) string {
	clean := strings.Trim(containerNameSanitizer.ReplaceAllString(strings.ToLower(taskKey), "-"), "-.")
	if clean == "" {
		clean = "task"
	}
	if len(clean) > 24 {
		clean = clean[:24]
	}
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Sprintf("bterx-worker-%s-%d", clean, time.Now().UnixNano()%100000)
	}
	return fmt.Sprintf("bterx-worker-%s-%s", clean, hex.EncodeToString(suffix[:]))
}

func (m *TaskContainerManager) buildRunArgs(name, absTaskDir, hostBridgeDir string) []string {
	return m.buildRunArgsWithConfig(m.Config(), name, absTaskDir, hostBridgeDir)
}

func (m *TaskContainerManager) buildRunArgsWithConfig(cfg WorkerContainerConfig, name, absTaskDir, hostBridgeDir string) []string {
	args := []string{
		"run", "-d", "--rm", "--init",
		"--name", name,
		"--label", "bterx.role=worker",
		"--memory", cfg.Memory,
		"--memory-swap", cfg.Memory,
		"--cpus", cfg.CPUs,
		"--pids-limit", strconv.Itoa(cfg.PidsLimit),
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--network", cfg.Network,
	}
	// On Linux non-root hosts, align container UID:GID with the host artex process
	// so bind-mounted /work:rw and /run/bterx-bridge/*.sock avoid EACCES mismatches.
	if runtime.GOOS == "linux" && os.Getuid() > 0 {
		args = append(args, "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()))
	}
	args = append(args,
		"-v", absTaskDir+":"+defaultWorkerContainerWorkRoot+":rw",
		"-v", hostBridgeDir+":"+defaultWorkerContainerBridgeRoot+":rw",
		"-e", "BTERX_UDS_BRIDGE_DIR="+defaultWorkerContainerBridgeRoot,
		"-e", "BTERX_UDS_PROXY_PORT="+strconv.Itoa(cfg.BridgeForwarderPort),
	)
	if wd := strings.TrimSpace(cfg.WordlistsDir); wd != "" {
		if st, err := os.Stat(wd); err == nil && st.IsDir() {
			if absWD, err := filepath.Abs(wd); err == nil {
				args = append(args,
					"-v", absWD+":"+defaultWorkerContainerWordlists+":ro",
					"-e", "ARTEX_WORDLISTS_DIR="+defaultWorkerContainerWordlists,
				)
			}
		}
	}
	args = append(args, cfg.Image)
	return args
}

// BuildExecArgs constructs the `docker exec -i` command arguments to run one Pi
// intent inside an existing resident task container.
func (m *TaskContainerManager) BuildExecArgs(containerName, containerWorkDir string, env []string, piArgs []string) (string, []string) {
	cfg := m.Config()
	args := []string{"exec", "-i", "-w", containerWorkDir}
	for _, kv := range env {
		if strings.TrimSpace(kv) == "" {
			continue
		}
		args = append(args, "-e", kv)
	}
	args = append(args, containerName, "pi")
	args = append(args, piArgs...)
	return cfg.DockerBin, args
}

// ReleaseTask stops and removes the resident container for taskKey if present.
func (m *TaskContainerManager) ReleaseTask(ctx context.Context, taskKey string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	entry := m.containers[taskKey]
	dockerBin := m.cfg.DockerBin
	delete(m.containers, taskKey)
	m.mu.Unlock()
	if entry == nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, workerContainerStopTimeout)
	defer cancel()
	out, err := m.runner.Run(cctx, dockerBin, "rm", "-f", entry.name)
	if entry.hostBridgeDir != "" {
		if rmErr := os.RemoveAll(entry.hostBridgeDir); rmErr != nil {
			log.Printf("[worker-container] remove bridge dir %s: %v", entry.hostBridgeDir, rmErr)
		}
	}
	if err != nil {
		return fmt.Errorf("worker container rm %s: %w (%s)", entry.name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// CloseAll stops and removes all managed task containers (called on shutdown).
func (m *TaskContainerManager) CloseAll(ctx context.Context) {
	if m == nil {
		return
	}
	m.mu.Lock()
	dockerBin := m.cfg.DockerBin
	entries := make([]*taskContainerEntry, 0, len(m.containers))
	for k, e := range m.containers {
		entries = append(entries, e)
		delete(m.containers, k)
	}
	m.mu.Unlock()
	for _, e := range entries {
		cctx, cancel := context.WithTimeout(ctx, workerContainerStopTimeout)
		if out, err := m.runner.Run(cctx, dockerBin, "rm", "-f", e.name); err != nil {
			log.Printf("[worker-container] cleanup rm -f %s: %v (%s)", e.name, err, strings.TrimSpace(string(out)))
		}
		cancel()
		if e.hostBridgeDir != "" {
			if rmErr := os.RemoveAll(e.hostBridgeDir); rmErr != nil {
				log.Printf("[worker-container] cleanup bridge dir %s: %v", e.hostBridgeDir, rmErr)
			}
		}
	}
}

// containerPathMap translates paths bidirectionally between host task directory
// and the container's /work mount point so host-side guard/PreToolUse checks
// enforce identical confinement in container mode.
type containerPathMap struct {
	hostTaskDir   string // cleaned absolute host path
	containerRoot string // e.g. "/work"
}

func newContainerPathMap(hostTaskDir, containerRoot string) *containerPathMap {
	absHost, err := filepath.Abs(hostTaskDir)
	if err != nil {
		absHost = filepath.Clean(hostTaskDir)
	}
	root := filepath.Clean(containerRoot)
	if root == "" || root == "." {
		root = defaultWorkerContainerWorkRoot
	}
	return &containerPathMap{
		hostTaskDir:   filepath.Clean(absHost),
		containerRoot: root,
	}
}

// ToContainer converts a path inside hostTaskDir into its container mount path.
func (pm *containerPathMap) ToContainer(hostPath string) string {
	if pm == nil || strings.TrimSpace(hostPath) == "" {
		return hostPath
	}
	clean := filepath.Clean(hostPath)
	rel, err := filepath.Rel(pm.hostTaskDir, clean)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return hostPath
	}
	if rel == "." {
		return pm.containerRoot
	}
	return pm.containerRoot + "/" + filepath.ToSlash(rel)
}

// ToHost converts a path inside containerRoot into its corresponding host path.
// Paths outside containerRoot are returned unchanged so host guard can reject them.
func (pm *containerPathMap) ToHost(containerPath string) string {
	if pm == nil || strings.TrimSpace(containerPath) == "" {
		return containerPath
	}
	clean := filepath.Clean(containerPath)
	if clean == pm.containerRoot {
		return pm.hostTaskDir
	}
	prefix := pm.containerRoot + "/"
	if !strings.HasPrefix(clean, prefix) {
		return containerPath
	}
	rel := strings.TrimPrefix(clean, prefix)
	joined := filepath.Clean(filepath.Join(pm.hostTaskDir, filepath.FromSlash(rel)))
	// Reject traversal escaping hostTaskDir.
	if checkRel, err := filepath.Rel(pm.hostTaskDir, joined); err != nil || checkRel == ".." || strings.HasPrefix(checkRel, ".."+string(filepath.Separator)) {
		return containerPath
	}
	return joined
}

var pathJSONKeys = map[string]bool{
	"path":        true,
	"file_path":   true,
	"filepath":    true,
	"dir":         true,
	"cwd":         true,
	"target_path": true,
	"working_dir": true,
}

// RewriteToolInputToHost translates container path fields in a Pre/PostToolUse
// JSON payload to host paths before running host-side guard hooks.
func (pm *containerPathMap) RewriteToolInputToHost(raw json.RawMessage) json.RawMessage {
	if pm == nil || len(raw) == 0 {
		return raw
	}
	return rewriteJSONPathFields(raw, pm.ToHost)
}

// RewriteToolInputToContainer translates host path fields in a modified_input
// payload returned by PreToolUse back to container mount paths.
func (pm *containerPathMap) RewriteToolInputToContainer(raw json.RawMessage) json.RawMessage {
	if pm == nil || len(raw) == 0 {
		return raw
	}
	return rewriteJSONPathFields(raw, pm.ToContainer)
}

func rewriteJSONPathFields(raw json.RawMessage, fn func(string) string) json.RawMessage {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || len(obj) == 0 {
		return raw
	}
	changed := false
	for k, v := range obj {
		if !pathJSONKeys[strings.ToLower(k)] {
			continue
		}
		if s, ok := v.(string); ok {
			if next := fn(s); next != s {
				obj[k] = next
				changed = true
			}
		}
	}
	if !changed {
		return raw
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return b
}

// buildContainerPiEnv creates a minimal, clean environment for `docker exec`
// inside the worker container so host secrets/credentials never leak into it.
func buildContainerPiEnv(containerProxy, bridgeURL, bridgeToken, agentDir, wordlistsDir string) []string {
	env := []string{
		"PI_CODING_AGENT_DIR=" + agentDir,
		"PI_OFFLINE=1",
		"PI_TELEMETRY=0",
		"BTERX_BRIDGE_URL=" + bridgeURL,
		"BTERX_BRIDGE_TOKEN=" + bridgeToken,
		"NO_PROXY=127.0.0.1,localhost,::1",
		"no_proxy=127.0.0.1,localhost,::1",
	}
	if strings.TrimSpace(wordlistsDir) != "" {
		env = append(env, "ARTEX_WORDLISTS_DIR="+wordlistsDir)
	}
	if p := strings.TrimSpace(containerProxy); p != "" {
		env = append(env,
			"HTTP_PROXY="+p,
			"HTTPS_PROXY="+p,
			"http_proxy="+p,
			"https_proxy="+p,
		)
	}
	return env
}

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
	defaultWorkerContainerBridgePort    = 18789
	defaultWorkerContainerWordlists     = "/opt/wordlists"
	defaultWorkerContainerKnowledgeRoot = "/opt/knowledge"
	defaultWorkerContainerDockerBin     = "docker"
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
	KnowledgeDirs       []string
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
		KnowledgeDirs:       resolveKBDirs(workDir),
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
			// Stale/exited container: remove dead container & temp bridge dir before recreating.
			m.mu.Lock()
			dockerBin := m.cfg.DockerBin
			if cur := m.containers[taskKey]; cur != nil && cur.name == name {
				delete(m.containers, taskKey)
			}
			m.mu.Unlock()
			rmCtx, rmCancel := context.WithTimeout(ctx, workerContainerStopTimeout)
			_, _ = m.runner.Run(rmCtx, dockerBin, "rm", "-f", name)
			rmCancel()
			if bdir != "" {
				_ = os.RemoveAll(bdir)
			}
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
	if kbMounts := resolveContainerKnowledgeMounts(cfg.KnowledgeDirs); len(kbMounts) > 0 {
		for _, km := range kbMounts {
			args = append(args, "-v", km.hostDir+":"+km.containerDir+":ro")
		}
		kbEnv, idxEnv := containerKnowledgeEnv(kbMounts)
		if kbEnv != "" {
			args = append(args, "-e", "ARTEX_KB_DIR="+kbEnv)
		}
		if idxEnv != "" {
			args = append(args, "-e", "ARTEX_KNOWLEDGE_INDEX="+idxEnv)
		}
	}
	args = append(args, cfg.Image)
	return args
}

type containerMountPair struct {
	hostDir      string
	containerDir string
}

func resolveContainerKnowledgeMounts(dirs []string) []containerMountPair {
	seenHost := make(map[string]bool, len(dirs))
	usedNames := make(map[string]int, len(dirs))
	var mounts []containerMountPair
	for _, raw := range dirs {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = filepath.Clean(p)
		}
		if seenHost[abs] {
			continue
		}
		st, err := os.Stat(abs)
		if err != nil || !st.IsDir() {
			continue
		}
		seenHost[abs] = true
		base := strings.Trim(containerNameSanitizer.ReplaceAllString(strings.ToLower(filepath.Base(abs)), "-"), "-.")
		if base == "" {
			base = "kb"
		}
		usedNames[base]++
		mountName := base
		if usedNames[base] > 1 {
			mountName = fmt.Sprintf("%s-%d", base, usedNames[base])
		}
		mounts = append(mounts, containerMountPair{
			hostDir:      filepath.Clean(abs),
			containerDir: defaultWorkerContainerKnowledgeRoot + "/" + mountName,
		})
	}
	return mounts
}

func containerKnowledgeEnv(mounts []containerMountPair) (kbDirEnv, indexEnv string) {
	if len(mounts) == 0 {
		return "", ""
	}
	dirs := make([]string, 0, len(mounts))
	var indexes []string
	for _, m := range mounts {
		dirs = append(dirs, m.containerDir)
		idxHost := filepath.Join(m.hostDir, KnowledgeIndexFileName)
		if st, err := os.Stat(idxHost); err == nil && !st.IsDir() {
			indexes = append(indexes, m.containerDir+"/"+KnowledgeIndexFileName)
		}
	}
	return strings.Join(dirs, ":"), strings.Join(indexes, ":")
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

// ReapIntentInContainer kills any lingering in-container processes carrying
// ARTEX_INTENT_TAG=<intentTag> so cancelling/timing out a docker exec client
// never leaves orphan pi/tool process trees inside the resident task container.
func (m *TaskContainerManager) ReapIntentInContainer(ctx context.Context, containerName, intentTag string) {
	if m == nil || strings.TrimSpace(containerName) == "" || strings.TrimSpace(intentTag) == "" {
		return
	}
	tag := sanitizeTagComponent(intentTag, 96)
	if tag == "" {
		return
	}
	m.mu.Lock()
	dockerBin := m.cfg.DockerBin
	m.mu.Unlock()
	if strings.TrimSpace(dockerBin) == "" {
		dockerBin = "docker"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	script := `for p in /proc/[0-9]*; do pid=${p#/proc/}; [ "$pid" = "1" ] && continue; [ "$pid" = "$$" ] && continue; grep -qa "ARTEX_INTENT_TAG=` + tag + `" "$p/environ" 2>/dev/null && kill -9 "$pid" 2>/dev/null || true; done`
	_, _ = m.runner.Run(rctx, dockerBin, "exec", containerName, "sh", "-c", script)
}

// ReleaseTask stops and removes the resident container for taskKey if present,
// waiting for any concurrent in-flight creation to finish first.
func (m *TaskContainerManager) ReleaseTask(ctx context.Context, taskKey string) error {
	if m == nil {
		return nil
	}
	taskKey = strings.TrimSpace(taskKey)
	if taskKey == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		m.mu.Lock()
		if waitCh := m.creating[taskKey]; waitCh != nil {
			m.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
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
// (and optional host-shared read-only mounts such as /opt/knowledge and /opt/wordlists)
// and the container's mount points so host-side guard/PreToolUse checks enforce
// identical confinement in container mode.
type containerPathMap struct {
	hostTaskDir   string // cleaned absolute host path
	containerRoot string // e.g. "/work"
	roMounts      []containerMountPair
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

// AddReadOnlyMount registers a read-only host<->container directory binding
// (e.g., host knowledge pack -> /opt/knowledge/packs) for bidirectional mapping.
func (pm *containerPathMap) AddReadOnlyMount(hostDir, containerDir string) {
	if pm == nil || strings.TrimSpace(hostDir) == "" || strings.TrimSpace(containerDir) == "" {
		return
	}
	absHost, err := filepath.Abs(hostDir)
	if err != nil {
		absHost = filepath.Clean(hostDir)
	}
	pm.roMounts = append(pm.roMounts, containerMountPair{
		hostDir:      filepath.Clean(absHost),
		containerDir: filepath.Clean(containerDir),
	})
}

func mapPathPrefix(src, fromRoot, toRoot string) (string, bool) {
	clean := filepath.Clean(src)
	rel, err := filepath.Rel(fromRoot, clean)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	if rel == "." {
		return toRoot, true
	}
	return toRoot + "/" + filepath.ToSlash(rel), true
}

func mapContainerPrefixToHost(containerPath, containerRoot, hostRoot string) (string, bool) {
	clean := filepath.Clean(containerPath)
	if clean == containerRoot {
		return hostRoot, true
	}
	prefix := containerRoot + "/"
	if !strings.HasPrefix(clean, prefix) {
		return "", false
	}
	rel := strings.TrimPrefix(clean, prefix)
	joined := filepath.Clean(filepath.Join(hostRoot, filepath.FromSlash(rel)))
	if checkRel, err := filepath.Rel(hostRoot, joined); err != nil || checkRel == ".." || strings.HasPrefix(checkRel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return joined, true
}

// ToContainer converts a path inside hostTaskDir or any read-only mount into
// its container mount path.
func (pm *containerPathMap) ToContainer(hostPath string) string {
	if pm == nil || strings.TrimSpace(hostPath) == "" {
		return hostPath
	}
	if mapped, ok := mapPathPrefix(hostPath, pm.hostTaskDir, pm.containerRoot); ok {
		return mapped
	}
	for _, m := range pm.roMounts {
		if mapped, ok := mapPathPrefix(hostPath, m.hostDir, m.containerDir); ok {
			return mapped
		}
	}
	return hostPath
}

// ToHost converts a path inside containerRoot or any read-only mount into its
// corresponding host path. Paths outside mapped roots stay unchanged so host
// guard can reject them.
func (pm *containerPathMap) ToHost(containerPath string) string {
	if pm == nil || strings.TrimSpace(containerPath) == "" {
		return containerPath
	}
	if mapped, ok := mapContainerPrefixToHost(containerPath, pm.containerRoot, pm.hostTaskDir); ok {
		return mapped
	}
	for _, m := range pm.roMounts {
		if mapped, ok := mapContainerPrefixToHost(containerPath, m.containerDir, m.hostDir); ok {
			return mapped
		}
	}
	return containerPath
}

// RewriteTextPathsToContainer replaces mounted host directory prefixes in free
// text (e.g. kb_query output or system hints) with their container mount paths,
// longest host prefix first so nested directories rewrite accurately.
func (pm *containerPathMap) RewriteTextPathsToContainer(text string) string {
	if pm == nil || text == "" {
		return text
	}
	pairs := make([]containerMountPair, 0, 1+len(pm.roMounts))
	pairs = append(pairs, containerMountPair{hostDir: pm.hostTaskDir, containerDir: pm.containerRoot})
	pairs = append(pairs, pm.roMounts...)
	// Longest hostDir first prevents partial prefix collisions.
	for i := 0; i < len(pairs); i++ {
		for j := i + 1; j < len(pairs); j++ {
			if len(pairs[j].hostDir) > len(pairs[i].hostDir) {
				pairs[i], pairs[j] = pairs[j], pairs[i]
			}
		}
	}
	out := text
	for _, p := range pairs {
		if p.hostDir == "" || p.hostDir == p.containerDir {
			continue
		}
		out = strings.ReplaceAll(out, p.hostDir, p.containerDir)
	}
	return out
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
func buildContainerPiEnv(containerProxy, bridgeURL, bridgeToken, agentDir, wordlistsDir, knowledgeDirEnv, knowledgeIndexEnv string) []string {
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
	if strings.TrimSpace(knowledgeDirEnv) != "" {
		env = append(env, "ARTEX_KB_DIR="+knowledgeDirEnv)
	}
	if strings.TrimSpace(knowledgeIndexEnv) != "" {
		env = append(env, "ARTEX_KNOWLEDGE_INDEX="+knowledgeIndexEnv)
	}
	if p := strings.TrimSpace(containerProxy); p != "" {
		env = append(env,
			"HTTP_PROXY="+p,
			"HTTPS_PROXY="+p,
			"http_proxy="+p,
			"https_proxy="+p,
			"ALL_PROXY="+p,
			"all_proxy="+p,
		)
	}
	return env
}

//go:build linux

package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type systemdScopeProbeResult struct {
	available      bool
	systemdRunBin  string
	systemctlBin   string
	supportsMemory bool
	supportsTasks  bool
}

var (
	systemdScopeProbeOnce sync.Once
	systemdScopeProbeRes  systemdScopeProbeResult
)

func probeSystemdUserScope() systemdScopeProbeResult {
	systemdScopeProbeOnce.Do(func() {
		systemdScopeProbeRes = detectSystemdUserScope()
	})
	return systemdScopeProbeRes
}

func detectSystemdUserScope() systemdScopeProbeResult {
	runBin, err := exec.LookPath("systemd-run")
	if err != nil {
		return systemdScopeProbeResult{}
	}
	ctlBin, err := exec.LookPath("systemctl")
	if err != nil {
		return systemdScopeProbeResult{}
	}
	uid := os.Getuid()
	runtimeDir := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
	if runtimeDir == "" {
		runtimeDir = fmt.Sprintf("/run/user/%d", uid)
	}
	busPath := filepath.Join(runtimeDir, "bus")
	if _, err := os.Stat(busPath); err != nil {
		return systemdScopeProbeResult{}
	}

	// Inspect delegated cgroup v2 controllers for the current user slice.
	ctrlPath := fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice/user@%d.service/cgroup.controllers", uid, uid)
	supportsMem, supportsTasks := false, false
	if raw, err := os.ReadFile(ctrlPath); err == nil {
		for _, field := range strings.Fields(string(raw)) {
			switch field {
			case "memory":
				supportsMem = true
			case "pids":
				supportsTasks = true
			}
		}
	}

	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	unit := fmt.Sprintf("artex-pi-probe-%d-%s.scope", os.Getpid(), hex.EncodeToString(rnd[:]))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	probeCmd := exec.CommandContext(ctx, runBin, "--user", "--scope", "--quiet", "--collect", "--unit="+unit, "--", "/bin/true")
	probeCmd.Env = ensureUserBusEnv(os.Environ(), runtimeDir, busPath)
	if err := probeCmd.Run(); err != nil {
		return systemdScopeProbeResult{}
	}

	return systemdScopeProbeResult{
		available:      true,
		systemdRunBin:  runBin,
		systemctlBin:   ctlBin,
		supportsMemory: supportsMem,
		supportsTasks:  supportsTasks,
	}
}

func ensureUserBusEnv(env []string, runtimeDir, busPath string) []string {
	hasRuntime := false
	hasBus := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "XDG_RUNTIME_DIR=") {
			hasRuntime = true
		} else if strings.HasPrefix(kv, "DBUS_SESSION_BUS_ADDRESS=") {
			hasBus = true
		}
	}
	if hasRuntime && hasBus {
		return env
	}
	out := append([]string(nil), env...)
	if !hasRuntime && runtimeDir != "" {
		out = append(out, "XDG_RUNTIME_DIR="+runtimeDir)
	}
	if !hasBus && busPath != "" {
		out = append(out, "DBUS_SESSION_BUS_ADDRESS=unix:path="+busPath)
	}
	return out
}

func prepareHostPiCommand(piBin string, args []string, runDir string, env []string, taskID string, intentID int64) (*exec.Cmd, intentProcHandle) {
	tag := newIntentProcessTag(taskID, intentID)
	taggedEnv := appendIntentTagEnv(env, tag)

	handle := intentProcHandle{
		intentTag: tag,
		taskID:    taskID,
		intentID:  intentID,
	}

	cfg := resolvePiScopeConfig()
	if cfg.Mode != "off" {
		probe := probeSystemdUserScope()
		if probe.available {
			unitName := "artex-pi-" + tag + ".scope"
			scopeArgs := buildSystemdScopeArgs(unitName, runDir, cfg, probe.supportsMemory, probe.supportsTasks, piBin, args)
			cmd := exec.Command(probe.systemdRunBin, scopeArgs...)
			cmd.Dir = runDir
			uid := os.Getuid()
			runtimeDir := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
			if runtimeDir == "" {
				runtimeDir = fmt.Sprintf("/run/user/%d", uid)
			}
			cmd.Env = ensureUserBusEnv(taggedEnv, runtimeDir, filepath.Join(runtimeDir, "bus"))
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			handle.scopeUnit = unitName
			return cmd, handle
		}
		if cfg.Mode == "on" {
			log.Printf("[pi-worker] ARTEX_PI_CGROUP_SCOPE=on requested but systemd --user --scope is unavailable; falling back to Setpgid + %s reaper", intentTagEnvKey)
		}
	}

	cmd := exec.Command(piBin, args...)
	cmd.Dir = runDir
	cmd.Env = taggedEnv
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd, handle
}

func killSystemdUserScope(unit string) {
	if unit == "" {
		return
	}
	ctlBin := probeSystemdUserScope().systemctlBin
	if ctlBin == "" {
		var err error
		ctlBin, err = exec.LookPath("systemctl")
		if err != nil {
			return
		}
	}
	uid := os.Getuid()
	runtimeDir := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
	if runtimeDir == "" {
		runtimeDir = fmt.Sprintf("/run/user/%d", uid)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ctlBin, "--user", "kill", "--signal=SIGKILL", unit)
	cmd.Env = ensureUserBusEnv(os.Environ(), runtimeDir, filepath.Join(runtimeDir, "bus"))
	_ = cmd.Run()
}

// reapTaggedProcesses scans /proc for any surviving processes owned by the
// current UID whose environment contains ARTEX_INTENT_TAG=<tag> and sends
// SIGKILL. Performs a second pass after 50ms when the first pass kills at least
// one process so freshly forked children (e.g. Chromium zygote) cannot escape.
func reapTaggedProcesses(tag string, skipPIDs ...int) int {
	if tag == "" {
		return 0
	}
	skip := make(map[int]bool, len(skipPIDs)+1)
	skip[os.Getpid()] = true
	for _, p := range skipPIDs {
		if p > 0 {
			skip[p] = true
		}
	}
	myUID := uint32(os.Getuid())
	killed := make(map[int]bool)

	sweep := func() int {
		entries, err := os.ReadDir("/proc")
		if err != nil {
			return 0
		}
		hits := 0
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			pid, err := strconv.Atoi(ent.Name())
			if err != nil || pid <= 1 || skip[pid] {
				continue
			}
			procDir := filepath.Join("/proc", ent.Name())
			fi, err := os.Stat(procDir)
			if err != nil {
				continue
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != myUID {
				continue
			}
			rawEnv, err := os.ReadFile(filepath.Join(procDir, "environ"))
			if err != nil || len(rawEnv) == 0 {
				continue
			}
			if !environHasKeyValue(rawEnv, intentTagEnvKey, tag) {
				continue
			}
			if err := syscall.Kill(pid, syscall.SIGKILL); err == nil {
				if !killed[pid] {
					killed[pid] = true
					hits++
				}
			}
		}
		return hits
	}

	first := sweep()
	if first > 0 {
		time.Sleep(50 * time.Millisecond)
		sweep()
	}
	return len(killed)
}

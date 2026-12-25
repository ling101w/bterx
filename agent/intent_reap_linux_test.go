//go:build linux

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func waitPIDAlive(pid int, wantAlive bool, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		alive := err == nil
		if alive == wantAlive {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return (syscall.Kill(pid, 0) == nil) == wantAlive
}

func TestReapTaggedProcessesKillsDetachedSetsidChild(t *testing.T) {
	tmp := t.TempDir()
	orphanPIDFile := filepath.Join(tmp, "orphan.pid")
	controlPIDFile := filepath.Join(tmp, "control.pid")
	tag := newIntentProcessTag("reaptest", 999)

	// Spawn a control process WITHOUT the tag so we verify reapTaggedProcesses
	// never touches unrelated processes.
	ctrlCmd := exec.Command("/bin/sh", "-c", fmt.Sprintf("echo $$ > %q; exec sleep 30", controlPIDFile))
	if err := ctrlCmd.Start(); err != nil {
		t.Fatalf("start control: %v", err)
	}
	defer func() {
		if ctrlCmd.Process != nil {
			_ = ctrlCmd.Process.Kill()
			_ = ctrlCmd.Wait()
		}
	}()

	// Spawn a parent that launches a detached child in a new session (setsid)
	// mimicking Chromium / @playwright/cli escaping Setpgid.
	launcher := exec.Command("/bin/sh", "-c", fmt.Sprintf("setsid /bin/sh -c 'echo $$ > %q; exec sleep 30' >/dev/null 2>&1 < /dev/null &", orphanPIDFile))
	launcher.Env = appendIntentTagEnv(os.Environ(), tag)
	launcher.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := launcher.Run(); err != nil {
		t.Fatalf("run detached launcher: %v", err)
	}

	// Wait for detached child PID file.
	var orphanPID int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(orphanPIDFile); err == nil {
			if p, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && p > 1 {
				orphanPID = p
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if orphanPID <= 1 {
		t.Fatalf("detached child PID was not recorded")
	}
	defer func() { _ = syscall.Kill(orphanPID, syscall.SIGKILL) }()

	if !waitPIDAlive(orphanPID, true, time.Second) {
		t.Fatalf("expected detached child %d to be alive before reaping", orphanPID)
	}

	reaped := reapTaggedProcesses(tag)
	if reaped < 1 {
		t.Fatalf("expected at least 1 tagged detached process reaped, got %d", reaped)
	}
	if !waitPIDAlive(orphanPID, false, 2*time.Second) {
		t.Fatalf("detached orphan %d survived reapTaggedProcesses", orphanPID)
	}
	if !waitPIDAlive(ctrlCmd.Process.Pid, true, 200*time.Millisecond) {
		t.Fatalf("unrelated control process %d was killed unexpectedly", ctrlCmd.Process.Pid)
	}
}

func TestSystemdUserScopeReapsEnvClearedDetachedChildIfAvailable(t *testing.T) {
	probe := detectSystemdUserScope()
	if !probe.available {
		t.Skip("systemd --user --scope unavailable in this environment")
	}

	tmp := t.TempDir()
	orphanPIDFile := filepath.Join(tmp, "scoped_orphan.pid")
	script := fmt.Sprintf("setsid env -i /bin/sh -c 'echo $$ > %q; exec sleep 30' >/dev/null 2>&1 < /dev/null & sleep 30", orphanPIDFile)

	t.Setenv("ARTEX_PI_CGROUP_SCOPE", "on")
	cmd, handle := prepareHostPiCommand("/bin/sh", []string{"-c", script}, tmp, os.Environ(), "scopetest", 1001)
	if handle.scopeUnit == "" {
		t.Fatalf("expected scopeUnit to be populated when systemd user scope is available")
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start scoped cmd: %v", err)
	}
	defer func() {
		handle.Cleanup(cmd.Process.Pid)
		_ = cmd.Wait()
	}()

	var orphanPID int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(orphanPIDFile); err == nil {
			if p, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && p > 1 {
				orphanPID = p
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if orphanPID <= 1 {
		t.Fatalf("scoped detached child PID was not recorded")
	}

	// Teardown must reap even an `env -i` setsid child via cgroup v2 scope kill.
	handle.Cleanup(cmd.Process.Pid)
	_ = cmd.Wait()

	if !waitPIDAlive(orphanPID, false, 3*time.Second) {
		_ = syscall.Kill(orphanPID, syscall.SIGKILL)
		t.Fatalf("env-cleared detached child %d survived cgroup scope cleanup (%s)", orphanPID, handle.scopeUnit)
	}
}

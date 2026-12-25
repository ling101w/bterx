package agent

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strings"
	"syscall"
)

const (
	// intentTagEnvKey is injected into every host Pi worker process environment so
	// detached descendants (e.g. Chromium zygote/crashpad or @playwright/cli daemon
	// created via setsid / detached:true / nohup) remain traceable to their owning
	// intent and can be deterministically reaped on intent teardown.
	intentTagEnvKey = "ARTEX_INTENT_TAG"

	defaultPiScopeMemoryMax = "2G"
	defaultPiScopeTasksMax  = "512"
)

// piScopeConfig controls optional Linux user-level systemd cgroup v2 scope
// isolation for host Pi workers.
type piScopeConfig struct {
	Mode      string // "auto" (default), "on", "off"
	MemoryMax string // e.g. "2G"; empty disables MemoryMax property
	TasksMax  string // e.g. "512"; empty disables TasksMax property
}

func resolvePiScopeConfig() piScopeConfig {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_PI_CGROUP_SCOPE")))
	switch mode {
	case "0", "false", "off", "no", "disabled":
		mode = "off"
	case "1", "true", "on", "yes", "enabled":
		mode = "on"
	default:
		mode = "auto"
	}

	memMax := normalizeScopeLimit(os.Getenv("ARTEX_PI_MEMORY_MAX"), defaultPiScopeMemoryMax)
	tasksMax := normalizeScopeLimit(os.Getenv("ARTEX_PI_TASKS_MAX"), defaultPiScopeTasksMax)
	return piScopeConfig{
		Mode:      mode,
		MemoryMax: memMax,
		TasksMax:  tasksMax,
	}
}

func normalizeScopeLimit(raw, fallback string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return fallback
	}
	switch strings.ToLower(v) {
	case "0", "off", "none", "false", "unlimited", "infinity":
		return ""
	default:
		return v
	}
}

func sanitizeTagComponent(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
			if b.Len() >= maxLen {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "task"
	}
	return b.String()
}

// newIntentProcessTag creates a collision-resistant, systemd-unit-safe token
// uniquely identifying a single Pi worker execution.
func newIntentProcessTag(taskID string, intentID int64) string {
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Sprintf("t%s_i%d", sanitizeTagComponent(taskID, 24), intentID)
	}
	return fmt.Sprintf("t%s_i%d_%s", sanitizeTagComponent(taskID, 24), intentID, hex.EncodeToString(rnd[:]))
}

// appendIntentTagEnv strips any existing ARTEX_INTENT_TAG entry and appends
// the fresh execution tag.
func appendIntentTagEnv(env []string, tag string) []string {
	prefix := intentTagEnvKey + "="
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	if tag != "" {
		out = append(out, prefix+tag)
	}
	return out
}

// environHasKeyValue checks a NUL-separated /proc/<pid>/environ buffer for an
// exact key=value entry (preventing prefix collisions).
func environHasKeyValue(raw []byte, key, val string) bool {
	if len(raw) == 0 || key == "" || val == "" {
		return false
	}
	want := make([]byte, len(key)+1+len(val))
	copy(want, key)
	want[len(key)] = '='
	copy(want[len(key)+1:], val)

	for len(raw) > 0 {
		idx := bytes.IndexByte(raw, 0)
		var entry []byte
		if idx < 0 {
			entry = raw
			raw = nil
		} else {
			entry = raw[:idx]
			raw = raw[idx+1:]
		}
		if bytes.Equal(entry, want) {
			return true
		}
	}
	return false
}

// buildSystemdScopeArgs constructs the argument vector for `systemd-run --user --scope`.
func buildSystemdScopeArgs(unitName, workDir string, cfg piScopeConfig, supportsMemory, supportsTasks bool, targetBin string, targetArgs []string) []string {
	args := []string{
		"--user",
		"--scope",
		"--quiet",
		"--collect",
		"--unit=" + unitName,
	}
	if workDir != "" {
		args = append(args, "--working-directory="+workDir)
	}
	if supportsMemory && cfg.MemoryMax != "" {
		args = append(args, "-p", "MemoryMax="+cfg.MemoryMax)
	}
	if supportsTasks && cfg.TasksMax != "" {
		args = append(args, "-p", "TasksMax="+cfg.TasksMax)
	}
	args = append(args, "--", targetBin)
	args = append(args, targetArgs...)
	return args
}

// intentProcHandle tracks isolation metadata for one Pi worker run so teardown
// can kill the process group, terminate its systemd cgroup scope (when active),
// and sweep any detached descendants carrying ARTEX_INTENT_TAG.
type intentProcHandle struct {
	scopeUnit   string
	scopeKilled bool
	intentTag   string
	taskID      string
	intentID    int64
}

func (h *intentProcHandle) Cleanup(pgid int) {
	if pgid > 0 {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}
	if h == nil {
		return
	}
	if h.scopeUnit != "" && !h.scopeKilled {
		h.scopeKilled = true
		killSystemdUserScope(h.scopeUnit)
	}
	if h.intentTag != "" {
		if reaped := reapTaggedProcesses(h.intentTag); reaped > 0 {
			log.Printf("[pi-worker] task %s intent #%d 清理脱离进程组的孤儿进程 %d 个 (tag=%s)", h.taskID, h.intentID, reaped, h.intentTag)
		}
	}
}

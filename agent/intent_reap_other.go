//go:build !linux

package agent

import (
	"os/exec"
	"syscall"
)

func prepareHostPiCommand(piBin string, args []string, runDir string, env []string, taskID string, intentID int64) (*exec.Cmd, intentProcHandle) {
	tag := newIntentProcessTag(taskID, intentID)
	cmd := exec.Command(piBin, args...)
	cmd.Dir = runDir
	cmd.Env = appendIntentTagEnv(env, tag)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd, intentProcHandle{
		intentTag: tag,
		taskID:    taskID,
		intentID:  intentID,
	}
}

func killSystemdUserScope(string) {}

func reapTaggedProcesses(string, ...int) int { return 0 }

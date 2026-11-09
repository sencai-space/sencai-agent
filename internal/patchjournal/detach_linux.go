//go:build linux

package patchjournal

import (
	"os/exec"
	"syscall"
)

// detachChild starts exe in a new session, with no stdio, and returns its pid. It is not
// bound to any context: nothing may cancel it. A goroutine reaps it when it exits so no
// zombie accumulates in a long-running agent; if the agent exits first, the child goes on
// (it is in its own session and has no parent-death signal) and init reaps it.
func detachChild(exe string, args []string) (int, error) {
	cmd := exec.Command(exe, args...)
	cmd.Env = []string{"PATH=" + fixedPath, "LC_ALL=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	go func() { _ = cmd.Wait() }()
	return pid, nil
}

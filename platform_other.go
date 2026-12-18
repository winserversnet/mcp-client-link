//go:build !windows

package main

import (
	"context"
	"os"
	"os/exec"
	"syscall"
)

// Non-Windows builds exist for tests and development only.

func restrictKeyFile(path string) error { return os.Chmod(path, 0600) }

func powershellCmd(ctx context.Context, script string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "sh", "-c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

func killTree(pid int) { _ = syscall.Kill(-pid, syscall.SIGKILL) }

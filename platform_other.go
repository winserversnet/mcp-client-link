//go:build !windows

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

// finalPath is the real path of an open file: symlinks resolved.
func finalPath(f *os.File) (string, error) {
	p, err := filepath.EvalSymlinks(f.Name())
	if err != nil {
		return "", err
	}
	return filepath.Abs(p)
}

func ansiToUTF8(b []byte) string { return strings.ToValidUTF8(string(b), "?") }

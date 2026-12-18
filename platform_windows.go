package main

import (
	"context"
	"encoding/base64"
	"os/exec"
	"strconv"
	"unicode/utf16"
)

func restrictKeyFile(path string) error {
	return exec.Command("icacls", path, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F").Run()
}

// powershellCmd passes the script as -EncodedCommand (UTF-16LE base64), so no quoting of user text is involved.
func powershellCmd(ctx context.Context, script string) *exec.Cmd {
	full := "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; $OutputEncoding=[Text.Encoding]::UTF8\n" + script
	u := utf16.Encode([]rune(full))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(b))
}

// killTree stops the script and everything it started; CommandContext alone kills only powershell.exe.
func killTree(pid int) {
	_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid)).Run()
}

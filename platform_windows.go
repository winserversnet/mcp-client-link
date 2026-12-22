package main

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"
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

// finalPath asks Windows for the path of the open handle: junctions, symlinks, 8.3 names and ".." are already
// resolved, so the check sees the file that is actually read.
func finalPath(f *os.File) (string, error) {
	buf := make([]uint16, 1024)
	for {
		n, err := windows.GetFinalPathNameByHandle(windows.Handle(f.Fd()), &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			p := windows.UTF16ToString(buf[:n])
			switch {
			case strings.HasPrefix(p, `\\?\UNC\`):
				return "", errors.New("network paths are not allowed")
			case strings.HasPrefix(p, `\\?\`):
				return p[4:], nil
			}
			return p, nil
		}
		buf = make([]uint16, n+1)
	}
}

const cpACP = 0 // CP_ACP, not exported by x/sys v0.18

// ansiToUTF8 decodes text in the machine's ANSI code page (MetaTrader 4 logs).
func ansiToUTF8(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	n, err := windows.MultiByteToWideChar(cpACP, 0, &b[0], int32(len(b)), nil, 0)
	if err != nil || n <= 0 {
		return strings.ToValidUTF8(string(b), "?")
	}
	u := make([]uint16, n)
	if n, err = windows.MultiByteToWideChar(cpACP, 0, &b[0], int32(len(b)), &u[0], n); err != nil {
		return strings.ToValidUTF8(string(b), "?")
	}
	return string(utf16.Decode(u[:n]))
}

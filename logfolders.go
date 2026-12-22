package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// In read-only mode without read_paths only MetaTrader log folders are open: enough to see what a terminal or an expert
// advisor did, while its settings, saved accounts and expert advisor files stay closed.
var terminalLogDirs = []string{"logs", filepath.Join("MQL5", "Logs"), filepath.Join("MQL4", "Logs")}

const maxLogFolders = 100

// logFolders is looked up on every call, so a terminal installed later needs no restart of the service.
var logFolders = func() []string {
	if runtime.GOOS != "windows" {
		return nil
	}
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	drive += `\`
	return findLogFolders(filepath.Join(drive, "Users"),
		[]string{filepath.Join(drive, "Program Files"), filepath.Join(drive, "Program Files (x86)"), drive})
}

// findLogFolders: terminal data folders in every user profile, and terminals that keep data next to the program
// (portable mode), recognised by the terminal's exe.
func findLogFolders(users string, programRoots []string) []string {
	terminals, _ := filepath.Glob(filepath.Join(users, "*", "AppData", "Roaming", "MetaQuotes", "Terminal", "*"))
	for _, root := range programRoots {
		for _, exe := range []string{"terminal64.exe", "terminal.exe"} {
			found, _ := filepath.Glob(filepath.Join(root, "*", exe))
			for _, f := range found {
				terminals = append(terminals, filepath.Dir(f))
			}
		}
	}
	out, seen := []string{}, map[string]bool{}
	for _, t := range terminals {
		for _, d := range terminalLogDirs {
			p := filepath.Join(t, d)
			if seen[p] || len(out) >= maxLogFolders {
				continue
			}
			seen[p] = true
			// A junction or symlink anywhere in the path would open some other folder by default: leave it out.
			if real, err := resolveDir(p); err == nil && samePath(real, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

func samePath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

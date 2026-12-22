package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// policy comes from config.json, narrowed for one call by the grant's scope. The zero value is full access (the default).
//
// In read-only mode, or whenever read_paths is set, files can only be read inside read_paths; read-only without
// read_paths opens the MetaTrader log folders (logfolders.go), and an empty list "read_paths": [] opens nothing. The check uses the path Windows reports for the already opened handle,
// so junctions, symlinks, 8.3 names and ".." cannot lead outside the allowed folders.
type policy struct {
	readOnly    bool     // config.json: the machine is read-only whatever the grant says
	sessionRead bool     // grant scope "read": the customer opened a Read-only session
	readPaths   []string // nil: not configured
}

func policyFrom(c *Config) policy { return policy{readOnly: c.ReadOnly, readPaths: c.ReadPaths} }

// forScope returns the stricter of config.json and the grant. Only "shell" keeps full access.
func (p policy) forScope(scope string) policy {
	p.sessionRead = scope != "shell"
	return p
}

func (p policy) readsOnly() bool { return p.readOnly || p.sessionRead }

func (p policy) restrictsFiles() bool { return p.readsOnly() || len(p.readPaths) > 0 }

// roots are the folders files may be read from; nil means no limit.
func (p policy) roots() []string {
	switch {
	case !p.restrictsFiles():
		return nil
	case p.readPaths != nil:
		return p.readPaths
	}
	return append([]string{}, logFolders()...)
}

func (p policy) mode() string {
	if p.readOnly {
		return "read"
	}
	return "full"
}

// refuse says why a tool that changes the machine is off, or nil. link.handle asks before running, and run asks again.
func (p policy) refuse(name string) *toolError {
	switch {
	case !writeTools[name]:
		return nil
	case p.readOnly:
		return &toolError{"read_only", "this server is read-only: " + name + " is switched off in client-link config.json"}
	case p.sessionRead:
		return &toolError{"session_read_only", "the open AI session is Read-only: " + name + " needs a Full access session"}
	}
	return nil
}

func (p policy) run(ctx context.Context, name string, args json.RawMessage) (any, error) {
	if err := p.refuse(name); err != nil {
		return nil, err
	}
	switch name {
	case "run_powershell":
		return toolPowerShell(ctx, args)
	case "read_file":
		return toolReadFile(p, args)
	case "write_file":
		return toolWriteFile(args)
	case "list_dir":
		return toolListDir(p, args)
	case "read_log":
		return toolReadLog(p, args)
	case "server_info":
		return toolServerInfo(ctx)
	case "read_event_log":
		return toolEventLog(ctx, args)
	case "list_processes":
		return toolProcesses(ctx, args, p.readsOnly())
	}
	return nil, &toolError{"unknown_tool", name}
}

// runTool is full access; tests and callers without a config use it.
func runTool(ctx context.Context, name string, args json.RawMessage) (any, error) {
	return policy{}.run(ctx, name, args)
}

// checkOpened is called with the file or folder already open, so what is checked is what is read.
func (p policy) checkOpened(f *os.File) error {
	if !p.restrictsFiles() {
		return nil
	}
	final, err := finalPath(f)
	if err != nil {
		return &toolError{"not_allowed", "cannot resolve the real path: " + err.Error()}
	}
	roots := p.roots()
	for _, root := range roots {
		if r, err := resolveDir(root); err == nil && within(final, r) {
			return nil
		}
	}
	list := "none"
	if len(roots) > 0 {
		list = strings.Join(roots, "; ")
	}
	return &toolError{"not_allowed", "outside the folders open for reading. Open now: " + list}
}

func resolveDir(path string) (string, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	defer f.Close()
	return finalPath(f)
}

// within: path equals root or is below it. Windows paths compare case-insensitively.
func within(path, root string) bool {
	path, root = filepath.Clean(path), filepath.Clean(root)
	eq := func(a, b string) bool { return a == b }
	if runtime.GOOS == "windows" {
		eq = strings.EqualFold
	}
	if eq(path, root) {
		return true
	}
	if !strings.HasSuffix(root, string(filepath.Separator)) {
		root += string(filepath.Separator)
	}
	return len(path) > len(root) && eq(path[:len(root)], root)
}

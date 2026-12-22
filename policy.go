package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// policy comes from config.json. The zero value is full access (the default).
//
// In read-only mode, or whenever read_paths is set, read_file and list_dir only work inside read_paths; with read-only
// and no read_paths no file can be read at all. The check uses the path Windows reports for the already opened handle,
// so junctions, symlinks, 8.3 names and ".." cannot lead outside the allowed folders.
type policy struct {
	readOnly  bool
	readPaths []string
}

func policyFrom(c *Config) policy { return policy{readOnly: c.ReadOnly, readPaths: c.ReadPaths} }

func (p policy) restrictsFiles() bool { return p.readOnly || len(p.readPaths) > 0 }

func (p policy) mode() string {
	if p.readOnly {
		return "read"
	}
	return "full"
}

func (p policy) run(ctx context.Context, name string, args json.RawMessage) (any, error) {
	if p.readOnly && writeTools[name] {
		return nil, &toolError{"read_only", "this server is read-only: " + name + " is switched off in client-link config.json"}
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
	case "server_info":
		return toolServerInfo(ctx)
	case "read_event_log":
		return toolEventLog(ctx, args)
	case "list_processes":
		return toolProcesses(ctx, args, p.readOnly)
	}
	return nil, &toolError{"unknown_tool", name}
}

// runTool is full access; tests and callers without a config use it.
func runTool(ctx context.Context, name string, args json.RawMessage) (any, error) {
	return policy{}.run(ctx, name, args)
}

var errNotAllowed = errors.New("outside the folders this server allows (read_paths in client-link config.json)")

// checkOpened is called with the file or folder already open, so what is checked is what is read.
func (p policy) checkOpened(f *os.File) error {
	if !p.restrictsFiles() {
		return nil
	}
	final, err := finalPath(f)
	if err != nil {
		return &toolError{"not_allowed", "cannot resolve the real path: " + err.Error()}
	}
	for _, root := range p.readPaths {
		if r, err := resolveDir(root); err == nil && within(final, r) {
			return nil
		}
	}
	return &toolError{"not_allowed", errNotAllowed.Error()}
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

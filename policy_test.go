package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func call(p policy, tool string, args map[string]any) (any, error) {
	b, _ := json.Marshal(args)
	return p.run(context.Background(), tool, b)
}

func code(err error) string {
	if te, ok := err.(*toolError); ok {
		return te.code
	}
	if err == nil {
		return ""
	}
	return "other"
}

func TestReadPaths(t *testing.T) {
	base := t.TempDir()
	allowed := filepath.Join(base, "Jonny5")
	secret := filepath.Join(base, "MT5")
	for _, d := range []string{allowed, filepath.Join(allowed, "logs"), secret} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	okFile := filepath.Join(allowed, "logs", "a.log")
	badFile := filepath.Join(secret, "accounts.dat")
	os.WriteFile(okFile, []byte("tick"), 0644)
	os.WriteFile(badFile, []byte("password"), 0644)
	// A link inside the allowed folder that points outside must not work.
	if err := os.Symlink(secret, filepath.Join(allowed, "escape")); err != nil {
		t.Fatal(err)
	}
	// A sibling whose name starts with the allowed name is outside.
	sibling := allowed + "-old"
	os.MkdirAll(sibling, 0755)

	p := policy{readOnly: true, readPaths: []string{allowed}}
	if _, err := call(p, "read_file", map[string]any{"path": okFile}); err != nil {
		t.Errorf("allowed file: %v", err)
	}
	if _, err := call(p, "list_dir", map[string]any{"path": allowed}); err != nil {
		t.Errorf("allowed folder itself: %v", err)
	}
	for _, path := range []string{
		badFile,
		secret,
		base,
		sibling,
		filepath.Join(allowed, "escape", "accounts.dat"),
		filepath.Join(allowed, "escape"),
		filepath.Join(allowed, "..", "MT5", "accounts.dat"),
	} {
		tool := "read_file"
		if st, err := os.Stat(path); err == nil && st.IsDir() {
			tool = "list_dir"
		}
		if _, err := call(p, tool, map[string]any{"path": path}); code(err) != "not_allowed" {
			t.Errorf("%s %s: want not_allowed, got %v", tool, path, err)
		}
	}
	// Read-only with no folders: no file can be read.
	if _, err := call(policy{readOnly: true}, "read_file", map[string]any{"path": okFile}); code(err) != "not_allowed" {
		t.Errorf("read-only without read_paths: %v", err)
	}
	// Full mode is unrestricted (run_powershell can read anything anyway).
	if _, err := call(policy{}, "read_file", map[string]any{"path": badFile}); err != nil {
		t.Errorf("full mode: %v", err)
	}
	// Write tools stay off in read-only mode even inside allowed folders.
	if _, err := call(p, "write_file", map[string]any{"path": okFile, "data_b64": "eA=="}); code(err) != "read_only" {
		t.Errorf("write in read-only: %v", err)
	}
	if b, _ := os.ReadFile(okFile); string(b) != "tick" {
		t.Errorf("file changed: %q", b)
	}
}

func TestWithin(t *testing.T) {
	cases := []struct {
		path, root string
		want       bool
	}{
		{"/a/b", "/a/b", true},
		{"/a/b/c", "/a/b", true},
		{"/a/bc", "/a/b", false},
		{"/a", "/a/b", false},
		{"/a/b/c", "/a/b/", true},
	}
	for _, c := range cases {
		if got := within(c.path, c.root); got != c.want {
			t.Errorf("within(%q, %q) = %v", c.path, c.root, got)
		}
	}
}

func TestConfigReadPathsMustBeAbsolute(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"relay_url":"wss://r.example/link","node_id":1,"billing_system":"b","customer":"c","order_id":"o","read_only":true,"read_paths":["logs"]}`
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0600)
	if _, err := loadConfig(dir); err == nil || !strings.Contains(err.Error(), "read_paths") {
		t.Errorf("relative read_paths accepted: %v", err)
	}
}

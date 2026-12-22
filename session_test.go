package main

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func utf16le(s string, bom bool) []byte {
	var b []byte
	if bom {
		b = append(b, 0xFF, 0xFE)
	}
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// fakeTerminals makes one MT5 data folder in a profile and one portable MT4, and points logFolders at them.
func fakeTerminals(t *testing.T) (base, mt5, mt4 string) {
	base = t.TempDir()
	mt5 = filepath.Join(base, "Users", "Administrator", "AppData", "Roaming", "MetaQuotes", "Terminal", "D0E8")
	mt4 = filepath.Join(base, "Program Files", "Broker MT4")
	for _, d := range []string{filepath.Join(mt5, "logs"), filepath.Join(mt5, "MQL5", "Logs"), filepath.Join(mt5, "config"),
		filepath.Join(mt4, "MQL4", "Logs"), filepath.Join(base, "Program Files", "Other", "logs")} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(mt4, "terminal.exe"), nil, 0644)
	os.WriteFile(filepath.Join(mt5, "config", "accounts.dat"), []byte("secret"), 0644)
	old := logFolders
	logFolders = func() []string {
		return findLogFolders(filepath.Join(base, "Users"), []string{filepath.Join(base, "Program Files")})
	}
	t.Cleanup(func() { logFolders = old })
	return
}

func TestLogFolders(t *testing.T) {
	base, mt5, mt4 := fakeTerminals(t)
	// A terminal whose logs folder is a link elsewhere must not open that place.
	evil := filepath.Join(base, "Users", "bob", "AppData", "Roaming", "MetaQuotes", "Terminal", "AAAA")
	os.MkdirAll(evil, 0755)
	if err := os.Symlink(filepath.Join(mt5, "config"), filepath.Join(evil, "logs")); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(logFolders(), "|")
	want := strings.Join([]string{filepath.Join(mt5, "logs"), filepath.Join(mt5, "MQL5", "Logs"), filepath.Join(mt4, "MQL4", "Logs")}, "|")
	if got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
}

func TestScopeAndConfig(t *testing.T) {
	_, mt5, _ := fakeTerminals(t)
	log := filepath.Join(mt5, "logs", "20261222.log")
	accounts := filepath.Join(mt5, "config", "accounts.dat")
	os.WriteFile(log, utf16le("line one\r\nline two\r\n", true), 0644)
	other := t.TempDir()
	full := policy{}
	cases := []struct {
		name          string
		p             policy
		write         string // error code of write_file
		log, accounts string // error code of read_file
	}{
		{"full session", full.forScope("shell"), "", "", ""},
		{"read session", full.forScope("read"), "session_read_only", "", "not_allowed"},
		{"unknown scope is read", full.forScope("x"), "session_read_only", "", "not_allowed"},
		{"config read-only beats a full session", policy{readOnly: true}.forScope("shell"), "read_only", "", "not_allowed"},
		{"read_paths replace the defaults", policy{readPaths: []string{other}}.forScope("read"), "session_read_only", "not_allowed", "not_allowed"},
		{"empty read_paths open nothing", policy{readPaths: []string{}}.forScope("read"), "session_read_only", "not_allowed", "not_allowed"},
	}
	for _, c := range cases {
		target := filepath.Join(other, "w.txt")
		if _, err := call(c.p, "write_file", map[string]any{"path": target, "data_b64": "eA=="}); code(err) != c.write {
			t.Errorf("%s: write %v", c.name, err)
		}
		for tool := range map[string]bool{"read_file": true, "read_log": true} {
			if _, err := call(c.p, tool, map[string]any{"path": log}); code(err) != c.log {
				t.Errorf("%s: %s log: %v", c.name, tool, err)
			}
			if _, err := call(c.p, tool, map[string]any{"path": accounts}); code(err) != c.accounts {
				t.Errorf("%s: %s accounts: %v", c.name, tool, err)
			}
		}
		if _, err := call(c.p, "run_powershell", map[string]any{"script": "true"}); code(err) != c.write {
			t.Errorf("%s: powershell %v", c.name, err)
		}
	}
}

func TestHandleUsesGrantScope(t *testing.T) {
	access, device := genKey(t), genKey(t)
	fp := keyFP(pubOf(device))
	l := newLink(&Config{NodeID: 7, BillingSystem: "billing-winservers", Customer: "1000", OrderID: "2000"}, device, []ed25519.PublicKey{pubOf(access)})
	l.verifier.now = time.Now
	for scope, want := range map[string]string{"read": "session_read_only", "shell": "", "admin": "bad_grant"} {
		g, s := makeGrant(t, access, map[string]any{"link_key_fp": fp, "scope": scope})
		r := l.handle(context.Background(), &inMsg{ID: "1", Grant: g, Sig: s, Tool: "run_powershell", Args: json.RawMessage(`{"script":"true"}`)})
		got, _ := r["code"].(string)
		if got != want {
			t.Errorf("%s: %v", scope, r)
		}
	}
}

func readLog(t *testing.T, args map[string]any) map[string]any {
	t.Helper()
	r, err := call(policy{}, "read_log", args)
	if err != nil {
		t.Fatal(err)
	}
	return r.(map[string]any)
}

func TestReadLogText(t *testing.T) {
	dir := t.TempDir()
	text := "0 10:00 Expert loaded\r\n0 10:01 Order opened №1\r\n0 10:02 order closed\r\n"
	for name, b := range map[string][]byte{"utf-16le": utf16le(text, true), "utf-8": []byte(text)} {
		p := filepath.Join(dir, name+".log")
		os.WriteFile(p, b, 0644)
		m := readLog(t, map[string]any{"path": p})
		if m["encoding"] != name || m["lines"] != 3 || m["older_lines_not_shown"] != false ||
			m["text"] != "0 10:00 Expert loaded\n0 10:01 Order opened №1\n0 10:02 order closed" {
			t.Errorf("%s: %v", name, m)
		}
		if m := readLog(t, map[string]any{"path": p, "contains": "ORDER", "lines": 1}); m["text"] != "0 10:02 order closed" || m["older_lines_not_shown"] != true {
			t.Errorf("%s filter: %v", name, m)
		}
	}
	p := filepath.Join(dir, "nobom.log")
	os.WriteFile(p, utf16le("plain text\n", false), 0644)
	if m := readLog(t, map[string]any{"path": p}); m["encoding"] != "utf-16le" || m["text"] != "plain text" {
		t.Errorf("no BOM: %v", m)
	}
	os.WriteFile(p, []byte("caf\xe9\n"), 0644)
	if m := readLog(t, map[string]any{"path": p}); m["encoding"] != "ansi" {
		t.Errorf("ansi: %v", m)
	}
	os.WriteFile(p, nil, 0644)
	if m := readLog(t, map[string]any{"path": p}); m["lines"] != 0 || m["text"] != "" {
		t.Errorf("empty: %v", m)
	}
}

func TestReadLogBigFile(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 300000; i++ {
		fmt.Fprintf(&sb, "%06d tick EURUSD\r\n", i)
	}
	p := filepath.Join(t.TempDir(), "big.log")
	os.WriteFile(p, utf16le(sb.String(), true), 0644) // over 8 MB
	m := readLog(t, map[string]any{"path": p, "lines": 2})
	if m["text"] != "299998 tick EURUSD\n299999 tick EURUSD" || m["older_lines_not_shown"] != true {
		t.Errorf("%v", m)
	}
	f, _ := os.Open(p)
	defer f.Close()
	st, _ := f.Stat()
	text, _, fromStart, err := tailText(f, st.Size(), 1000)
	if err != nil || fromStart || !strings.HasPrefix(text, "2999") || len(strings.SplitN(text, "\r\n", 2)[0]) != 18 {
		t.Errorf("tail must start at a whole line: %q %v", text[:40], err)
	}
}

func TestReadLogList(t *testing.T) {
	_, mt5, _ := fakeTerminals(t)
	old, latest := filepath.Join(mt5, "logs", "20261221.log"), filepath.Join(mt5, "MQL5", "Logs", "20261222.log")
	os.WriteFile(old, []byte("a"), 0644)
	os.Chtimes(old, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	os.WriteFile(latest, []byte("b"), 0644)
	os.WriteFile(filepath.Join(mt5, "logs", "x.dat"), []byte("c"), 0644)
	r, err := call(policy{}.forScope("read"), "read_log", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r)
	var m struct {
		Folders []string
		Files   []struct{ Path string }
	}
	json.Unmarshal(b, &m)
	if len(m.Folders) != 3 || len(m.Files) != 2 || m.Files[0].Path != latest || m.Files[1].Path != old {
		t.Errorf("%s", b)
	}
}

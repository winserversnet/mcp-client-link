package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func TestReadOnlyRefusesWriteTools(t *testing.T) {
	access, device := genKey(t), genKey(t)
	g, s := makeGrant(t, access, map[string]any{"link_key_fp": keyFP(pubOf(device))})
	cfg := &Config{RelayURL: "wss://relay.example/link", NodeID: 7, BillingSystem: "billing-winservers", Customer: "1000", OrderID: "2000", ReadOnly: true}
	l := newLink(cfg, device, []ed25519.PublicKey{pubOf(access)})
	ran := []string{}
	l.runTool = func(_ policy, ctx context.Context, name string, args json.RawMessage) (any, error) {
		ran = append(ran, name)
		return map[string]any{}, nil
	}
	if l.pol.mode() != "read" {
		t.Fatalf("mode = %q", l.pol.mode())
	}
	for _, tool := range []string{"run_powershell", "write_file"} {
		r := l.handle(context.Background(), &inMsg{ID: "1", Grant: g, Sig: s, Tool: tool})
		if r["type"] != "error" || r["code"] != "read_only" {
			t.Errorf("%s on a read-only machine: %v", tool, r)
		}
	}
	for _, tool := range []string{"read_file", "list_dir", "server_info", "read_event_log", "list_processes"} {
		if r := l.handle(context.Background(), &inMsg{ID: "2", Grant: g, Sig: s, Tool: tool}); r["type"] != "result" {
			t.Errorf("%s on a read-only machine: %v", tool, r)
		}
	}
	if strings.Join(ran, ",") != "read_file,list_dir,server_info,read_event_log,list_processes" {
		t.Errorf("ran %v", ran)
	}
	// Without a valid grant even a read tool must not run, read-only or not.
	fg, fs := makeGrant(t, genKey(t), map[string]any{"link_key_fp": keyFP(pubOf(device))})
	if r := l.handle(context.Background(), &inMsg{ID: "3", Grant: fg, Sig: fs, Tool: "read_file"}); r["code"] != "bad_grant" {
		t.Errorf("foreign grant: %v", r)
	}
	full := newLink(&Config{RelayURL: cfg.RelayURL, NodeID: 7, BillingSystem: "billing-winservers", Customer: "1000", OrderID: "2000"}, device, nil)
	if full.pol.mode() != "full" {
		t.Errorf("default mode = %q", full.pol.mode())
	}
}

func TestEventLogScript(t *testing.T) {
	s, err := eventLogScript(json.RawMessage(`{"log":"System","hours":48,"level":"error","ids":[41,1074],"max_events":50}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"LogName='System'", "AddHours(-48)", "Level=1,2", "Id=41,1074", "-MaxEvents 50"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	if s, err = eventLogScript(nil); err != nil || !strings.Contains(s, "LogName='System'") || !strings.Contains(s, "AddHours(-24)") {
		t.Errorf("defaults: %v\n%s", err, s)
	}
	for _, bad := range []string{
		`{"log":"Security"}`,
		`{"log":"System'; Remove-Item C:\\x; '"}`,
		`{"hours":721}`, `{"hours":-1}`,
		`{"max_events":501}`,
		`{"level":"debug"}`,
		`{"ids":[70000]}`,
		`{"ids":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21]}`,
		`{"script":"Get-Process"}`,
		`{"hours":"1; Stop-Computer"}`,
	} {
		if _, err := eventLogScript(json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestProcessesScript(t *testing.T) {
	s, err := processesScript(json.RawMessage(`{"name":"terminal64"}`), false)
	if err != nil || !strings.Contains(s, "-like 'terminal64'") || !strings.Contains(s, "-like 'terminal64.exe'") {
		t.Errorf("name filter: %v\n%s", err, s)
	}
	if s, err = processesScript(nil, false); err != nil || strings.Contains(s, "Where-Object { $_.Name") {
		t.Errorf("no filter: %v", err)
	}
	for _, bad := range []string{`{"name":"a'; Stop-Computer; '"}`, `{"name":"$(calc)"}`, `{"name":"` + strings.Repeat("a", 65) + `"}`, `{"pid":1}`} {
		if _, err := processesScript(json.RawMessage(bad), false); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestReadToolsNeedWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("off-Windows behaviour only")
	}
	if _, err := toolEventLog(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Errorf("event log off Windows: %v", err)
	}
}

func TestReadOnlyHidesCommandLines(t *testing.T) {
	s, err := processesScript(nil, true)
	if err != nil || strings.Contains(s, "CommandLine") || !strings.Contains(s, "hidden on read-only servers") {
		t.Errorf("read-only process list must not read command lines: %v\n%s", err, s)
	}
	if s, _ = processesScript(nil, false); !strings.Contains(s, "CommandLine") {
		t.Error("full mode should include command lines")
	}
}

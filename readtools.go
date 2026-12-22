package main

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// writeTools change the machine. With "read_only": true in config.json this machine refuses them whatever the grant
// says (policy.run), so a read-only server stays read-only even if the relay or our control server is compromised.
var writeTools = map[string]bool{"run_powershell": true, "write_file": true}

// The scripts below are fixed; arguments are validated and only enter them as integers or allow-listed names, never as
// free text, so the read-only tools cannot be turned into run_powershell.

var eventLogs = map[string]bool{
	"System":      true,
	"Application": true,
	"Setup":       true,
	"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational": true,
	"Microsoft-Windows-WindowsUpdateClient/Operational":                  true,
	"Microsoft-Windows-TaskScheduler/Operational":                        true,
}

var eventLevels = map[string]int{"critical": 1, "error": 2, "warning": 3, "info": 4}

const (
	maxEventHours  = 720
	maxEvents      = 500
	maxEventIDs    = 20
	maxMessageText = 600
)

type eventArgs struct {
	Log       string `json:"log"`
	Hours     int    `json:"hours"`
	Level     string `json:"level"`
	IDs       []int  `json:"ids"`
	MaxEvents int    `json:"max_events"`
}

func eventLogScript(raw json.RawMessage) (string, error) {
	var a eventArgs
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	if a.Log == "" {
		a.Log = "System"
	}
	if !eventLogs[a.Log] {
		return "", badArgs("log: one of System, Application, Setup, " +
			"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational, " +
			"Microsoft-Windows-WindowsUpdateClient/Operational, Microsoft-Windows-TaskScheduler/Operational")
	}
	if a.Hours == 0 {
		a.Hours = 24
	}
	if a.Hours < 1 || a.Hours > maxEventHours {
		return "", badArgs("hours: 1..%d", maxEventHours)
	}
	if a.MaxEvents == 0 {
		a.MaxEvents = 100
	}
	if a.MaxEvents < 1 || a.MaxEvents > maxEvents {
		return "", badArgs("max_events: 1..%d", maxEvents)
	}
	if len(a.IDs) > maxEventIDs {
		return "", badArgs("ids: at most %d", maxEventIDs)
	}
	filter := []string{"LogName='" + a.Log + "'", "StartTime=(Get-Date).AddHours(-" + strconv.Itoa(a.Hours) + ")"}
	if a.Level != "" {
		top, ok := eventLevels[a.Level]
		if !ok {
			return "", badArgs("level: critical, error, warning or info (that level and more severe)")
		}
		levels := make([]string, 0, top)
		for l := 1; l <= top; l++ {
			levels = append(levels, strconv.Itoa(l))
		}
		filter = append(filter, "Level="+strings.Join(levels, ","))
	}
	if len(a.IDs) > 0 {
		ids := make([]string, len(a.IDs))
		for i, id := range a.IDs {
			if id < 0 || id > 65535 {
				return "", badArgs("ids: 0..65535")
			}
			ids[i] = strconv.Itoa(id)
		}
		filter = append(filter, "Id="+strings.Join(ids, ","))
	}
	return fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$ev = @(Get-WinEvent -FilterHashtable @{%s} -MaxEvents %d -ErrorAction SilentlyContinue)
$out = @($ev | Sort-Object TimeCreated | ForEach-Object {
  $m = [string]$_.Message; $m = ($m -replace '\s+', ' ').Trim(); if ($m.Length -gt %d) { $m = $m.Substring(0, %d) + '...' }
  [pscustomobject]@{ time_utc = $_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); id = $_.Id; level = [string]$_.LevelDisplayName; source = $_.ProviderName; message = $m } })
[pscustomobject]@{ log = '%s'; hours = %d; count = $out.Count; limit = %d; note = 'newest events up to limit, oldest first'; events = $out } | ConvertTo-Json -Depth 4 -Compress`,
		strings.Join(filter, "; "), a.MaxEvents, maxMessageText, maxMessageText, a.Log, a.Hours, a.MaxEvents), nil
}

var procNameRe = regexp.MustCompile(`^[A-Za-z0-9 ._*-]{1,64}$`)

// In read-only mode command lines are left out: they often carry passwords or API keys.
func processesScript(raw json.RawMessage, hideCmd bool) (string, error) {
	var a struct {
		Name string `json:"name"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	where := ""
	if a.Name != "" {
		if !procNameRe.MatchString(a.Name) {
			return "", badArgs("name: letters, digits, space, . _ - and * wildcards, up to 64 characters")
		}
		where = fmt.Sprintf(" | Where-Object { $_.Name -like '%s' -or $_.Name -like '%s.exe' }", a.Name, a.Name)
	}
	cmdline := "$cl = [string]$_.CommandLine; if ($cl.Length -gt 400) { $cl = $cl.Substring(0, 400) + '...' }"
	if hideCmd {
		cmdline = "$cl = 'hidden on read-only servers'"
	}
	return `$ErrorActionPreference = 'Stop'
$perf = @{}; Get-Process | ForEach-Object { $perf[$_.Id] = $_ }
$out = @(Get-CimInstance Win32_Process` + where + ` | Sort-Object Name | ForEach-Object {
  $p = $perf[[int]$_.ProcessId]; ` + cmdline + `
  [pscustomobject]@{ name = $_.Name; pid = $_.ProcessId; parent_pid = $_.ParentProcessId; session = $_.SessionId
    started_utc = $(if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null })
    cpu_s = $(if ($p -and $p.CPU) { [math]::Round($p.CPU, 1) } else { $null }); mem_mb = [math]::Round($_.WorkingSetSize / 1MB, 1)
    path = $_.ExecutablePath; command_line = $cl } })
[pscustomobject]@{ count = $out.Count; processes = $out } | ConvertTo-Json -Depth 4 -Compress`, nil
}

func runJSONScript(ctx context.Context, script string, timeout time.Duration) (any, error) {
	if runtime.GOOS != "windows" {
		return nil, &toolError{"unsupported", "this tool needs Windows"}
	}
	r, err := runScript(ctx, script, timeout)
	if err != nil {
		return nil, err
	}
	var out any
	if json.Unmarshal([]byte(r["stdout"].(string)), &out) != nil {
		return nil, &toolError{"run_failed", fmt.Sprintf("exit %v: %s", r["exit_code"], r["stderr"])}
	}
	return out, nil
}

func toolEventLog(ctx context.Context, raw json.RawMessage) (any, error) {
	script, err := eventLogScript(raw)
	if err != nil {
		return nil, err
	}
	return runJSONScript(ctx, script, 90*time.Second)
}

func toolProcesses(ctx context.Context, raw json.RawMessage, hideCmd bool) (any, error) {
	script, err := processesScript(raw, hideCmd)
	if err != nil {
		return nil, err
	}
	return runJSONScript(ctx, script, 60*time.Second)
}

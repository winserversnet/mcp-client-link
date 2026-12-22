package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"time"
	"unicode/utf8"
)

const (
	defaultPSTimeout = 120 * time.Second
	maxPSTimeout     = 600 * time.Second
	maxOutput        = 1 << 20 // per stream
	maxFileChunk     = 5 << 20
	maxDirEntries    = 5000
	maxScript        = 256 << 10
)

type toolError struct{ code, msg string }

func (e *toolError) Error() string { return e.code + ": " + e.msg }

func badArgs(format string, a ...any) error { return &toolError{"bad_args", fmt.Sprintf(format, a...)} }

// cappedBuffer keeps the first maxOutput bytes and counts the rest.
type cappedBuffer struct {
	buf       bytes.Buffer
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := maxOutput - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
			c.truncated = true
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string { return string(bytes.ToValidUTF8(c.buf.Bytes(), []byte("?"))) }

func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return badArgs("%v", err)
	}
	return nil
}

func toolPowerShell(ctx context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Script   string `json:"script"`
		TimeoutS int    `json:"timeout_s"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Script == "" || len(a.Script) > maxScript || !utf8.ValidString(a.Script) {
		return nil, badArgs("script: 1..%d bytes of UTF-8", maxScript)
	}
	timeout := defaultPSTimeout
	if a.TimeoutS > 0 {
		timeout = time.Duration(a.TimeoutS) * time.Second
	}
	if timeout > maxPSTimeout {
		timeout = maxPSTimeout
	}
	return runScript(ctx, a.Script, timeout)
}

func runScript(ctx context.Context, script string, timeout time.Duration) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := powershellCmd(context.Background(), script) // killed below as a tree, not by CommandContext
	var stdout, stderr cappedBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, &toolError{"start_failed", err.Error()}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timedOut := false
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		timedOut = true
		killTree(cmd.Process.Pid)
		_ = cmd.Process.Kill()
		err = <-done
	}
	exit := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		exit = ee.ExitCode()
	} else if err != nil && !timedOut {
		return nil, &toolError{"run_failed", err.Error()}
	}
	return map[string]any{
		"exit_code": exit, "timed_out": timedOut, "duration_ms": time.Since(start).Milliseconds(),
		"stdout": stdout.String(), "stderr": stderr.String(),
		"stdout_truncated": stdout.truncated, "stderr_truncated": stderr.truncated,
	}, nil
}

func cleanPath(p string) (string, error) {
	if p == "" || !filepath.IsAbs(p) {
		return "", badArgs("path must be absolute")
	}
	return filepath.Clean(p), nil
}

func toolReadFile(p policy, raw json.RawMessage) (any, error) {
	var a struct {
		Path   string `json:"path"`
		Offset int64  `json:"offset"`
		Length int64  `json:"length"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	path, err := cleanPath(a.Path)
	if err != nil {
		return nil, err
	}
	if a.Offset < 0 || a.Length < 0 {
		return nil, badArgs("offset and length must be >= 0")
	}
	if a.Length == 0 || a.Length > maxFileChunk {
		a.Length = maxFileChunk
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, &toolError{"io", err.Error()}
	}
	defer f.Close()
	if err := p.checkOpened(f); err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		return nil, &toolError{"io", err.Error()}
	}
	if st.IsDir() {
		return nil, badArgs("path is a directory")
	}
	buf := make([]byte, a.Length)
	n, err := f.ReadAt(buf, a.Offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, &toolError{"io", err.Error()}
	}
	return map[string]any{"size": st.Size(), "offset": a.Offset, "length": n,
		"eof": a.Offset+int64(n) >= st.Size(), "data_b64": base64.StdEncoding.EncodeToString(buf[:n])}, nil
}

func toolWriteFile(raw json.RawMessage) (any, error) {
	var a struct {
		Path    string `json:"path"`
		DataB64 string `json:"data_b64"`
		Offset  int64  `json:"offset"`
		Append  bool   `json:"append"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	path, err := cleanPath(a.Path)
	if err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(a.DataB64)
	if err != nil || len(data) > maxFileChunk {
		return nil, badArgs("data_b64: base64, up to %d bytes", maxFileChunk)
	}
	if a.Offset < 0 || (a.Append && a.Offset != 0) {
		return nil, badArgs("offset >= 0 and not with append")
	}
	flags := os.O_WRONLY | os.O_CREATE
	switch {
	case a.Append:
		flags |= os.O_APPEND
	case a.Offset == 0:
		flags |= os.O_TRUNC // offset 0 without append replaces the file
	}
	f, err := os.OpenFile(path, flags, 0644)
	if err != nil {
		return nil, &toolError{"io", err.Error()}
	}
	if a.Offset > 0 {
		_, err = f.WriteAt(data, a.Offset)
	} else {
		_, err = f.Write(data)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, &toolError{"io", err.Error()}
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, &toolError{"io", err.Error()}
	}
	return map[string]any{"written": len(data), "size": st.Size()}, nil
}

func toolListDir(p policy, raw json.RawMessage) (any, error) {
	var a struct {
		Path string `json:"path"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	path, err := cleanPath(a.Path)
	if err != nil {
		return nil, err
	}
	d, err := os.Open(path)
	if err != nil {
		return nil, &toolError{"io", err.Error()}
	}
	defer d.Close()
	if err := p.checkOpened(d); err != nil {
		return nil, err
	}
	entries, err := d.ReadDir(-1)
	if err != nil {
		return nil, &toolError{"io", err.Error()}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	out := make([]map[string]any, 0, len(entries))
	for i, e := range entries {
		if i >= maxDirEntries {
			break
		}
		item := map[string]any{"name": e.Name(), "dir": e.IsDir()}
		if info, err := e.Info(); err == nil {
			item["size"], item["modified"] = info.Size(), info.ModTime().UTC().Format(time.RFC3339)
		}
		out = append(out, item)
	}
	return map[string]any{"path": path, "entries": out, "total": len(entries), "truncated": len(entries) > maxDirEntries}, nil
}

const serverInfoScript = `$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { [pscustomobject]@{ drive = $_.DeviceID; size_gb = [math]::Round($_.Size/1GB,1); free_gb = [math]::Round($_.FreeSpace/1GB,1) } })
$users = @(quser 2>$null | Select-Object -Skip 1 | ForEach-Object { $_.Trim() })
$null = Get-CimInstance Win32_PerfFormattedData_PerfProc_Process; Start-Sleep -Milliseconds 1000
$cpu = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
$procs = @(Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | Where-Object { $_.Name -ne '_Total' -and $_.Name -ne 'Idle' })
$n = [math]::Max(1, $cs.NumberOfLogicalProcessors)
$topCpu = @($procs | Sort-Object PercentProcessorTime -Descending | Select-Object -First 5 | ForEach-Object { [pscustomobject]@{ name = $_.Name; pid = $_.IDProcess; cpu_pct = [math]::Round($_.PercentProcessorTime / $n, 1) } })
$topMem = @($procs | Sort-Object WorkingSetPrivate -Descending | Select-Object -First 5 | ForEach-Object { [pscustomobject]@{ name = $_.Name; pid = $_.IDProcess; mem_mb = [math]::Round($_.WorkingSetPrivate / 1MB, 1) } })
[pscustomobject]@{ hostname = $env:COMPUTERNAME; os = $os.Caption; build = $os.BuildNumber; uptime_h = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours,1); cpus = $cs.NumberOfLogicalProcessors; ram_gb = [math]::Round($cs.TotalPhysicalMemory/1GB,1); free_ram_gb = [math]::Round($os.FreePhysicalMemory/1MB,1); disks = $disks; sessions = $users; cpu_load_pct = [int]$cpu.PercentProcessorTime; mem_used_pct = [math]::Round(100 - 100 * $os.FreePhysicalMemory / $os.TotalVisibleMemorySize, 1); top_cpu = $topCpu; top_mem = $topMem; time_zone = (Get-TimeZone).Id; now_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } | ConvertTo-Json -Depth 4 -Compress`

func toolServerInfo(ctx context.Context) (any, error) {
	if runtime.GOOS != "windows" {
		h, _ := os.Hostname()
		return map[string]any{"hostname": h, "os": runtime.GOOS}, nil
	}
	r, err := runScript(ctx, serverInfoScript, 60*time.Second)
	if err != nil {
		return nil, err
	}
	var info map[string]any
	if json.Unmarshal([]byte(r["stdout"].(string)), &info) != nil {
		return nil, &toolError{"run_failed", r["stderr"].(string)}
	}
	return info, nil
}

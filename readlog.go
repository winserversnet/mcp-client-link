package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	defaultLogLines = 200
	maxLogLines     = 2000
	maxLogText      = 256 << 10
	maxLogLine      = 4000
	logScan         = 8 << 20 // only the end of a bigger file is searched
	maxLogFiles     = 100
)

// toolReadLog returns the end of a log as plain text; without a path it lists the logs that can be read.
func toolReadLog(p policy, raw json.RawMessage) (any, error) {
	var a struct {
		Path     string `json:"path"`
		Lines    int    `json:"lines"`
		Contains string `json:"contains"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Lines == 0 {
		a.Lines = defaultLogLines
	}
	if a.Lines < 1 || a.Lines > maxLogLines {
		return nil, badArgs("lines: 1..%d", maxLogLines)
	}
	if len(a.Contains) > 200 {
		return nil, badArgs("contains: up to 200 bytes")
	}
	if a.Path == "" {
		if a.Contains != "" {
			return nil, badArgs("contains needs a path")
		}
		return listLogs(p), nil
	}
	path, err := cleanPath(a.Path)
	if err != nil {
		return nil, err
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
	if !st.Mode().IsRegular() {
		return nil, badArgs("path is not a file")
	}
	text, enc, fromStart, err := tailText(f, st.Size(), logScan)
	if err != nil {
		return nil, &toolError{"io", err.Error()}
	}
	lines, older := pickLines(text, a.Contains, a.Lines)
	return map[string]any{"path": path, "size": st.Size(), "modified": st.ModTime().UTC().Format(time.RFC3339),
		"encoding": enc, "lines": len(lines), "older_lines_not_shown": older || !fromStart, "text": strings.Join(lines, "\n")}, nil
}

func listLogs(p policy) any {
	folders := p.roots()
	if folders == nil {
		folders = logFolders()
	}
	type logFile struct {
		Path     string `json:"path"`
		Size     int64  `json:"size"`
		Modified string `json:"modified"`
		mod      time.Time
	}
	files := []logFile{}
	for _, dir := range folders {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			ext := strings.ToLower(filepath.Ext(e.Name()))
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() || (ext != ".log" && ext != ".txt") {
				continue
			}
			files = append(files, logFile{filepath.Join(dir, e.Name()), info.Size(), info.ModTime().UTC().Format(time.RFC3339), info.ModTime()})
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })
	total := len(files)
	if total > maxLogFiles {
		files = files[:maxLogFiles]
	}
	return map[string]any{"folders": append([]string{}, folders...), "files": files, "total": total,
		"note": "newest first; call again with one of these paths"}
}

// tailText decodes the last max bytes of the file, starting at a whole line. fromStart: nothing was left out.
func tailText(f *os.File, size, max int64) (text, enc string, fromStart bool, err error) {
	head := make([]byte, 3)
	n, err := f.ReadAt(head, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", "", false, err
	}
	head = head[:n]
	start := int64(0)
	if size > max {
		start = (size - max) &^ 1 // UTF-16 units stay aligned
	}
	b := make([]byte, size-start)
	n, err = f.ReadAt(b, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", "", false, err
	}
	b = b[:n]
	switch {
	case bytes.HasPrefix(head, []byte{0xFF, 0xFE}):
		enc = "utf-16le"
	case bytes.HasPrefix(head, []byte{0xFE, 0xFF}):
		enc = "utf-16be"
	default:
		enc = guessUTF16(b)
	}
	if enc != "" {
		var order binary.ByteOrder = binary.LittleEndian
		if enc == "utf-16be" {
			order = binary.BigEndian
		}
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = order.Uint16(b[2*i:])
		}
		text = string(utf16.Decode(u))
		if start > 0 {
			text = afterFirstLine(text)
		}
	} else {
		if start > 0 {
			if i := bytes.IndexByte(b, '\n'); i >= 0 {
				b = b[i+1:]
			}
		}
		if utf8.Valid(b) {
			text, enc = string(b), "utf-8"
		} else {
			text, enc = ansiToUTF8(b), "ansi"
		}
	}
	return strings.TrimPrefix(text, "\uFEFF"), enc, start == 0, nil
}

func afterFirstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// guessUTF16 is for UTF-16 without a byte order mark: mostly Latin text has a zero in every second byte.
func guessUTF16(b []byte) string {
	if len(b) > 4096 {
		b = b[:4096]
	}
	even, odd := 0, 0
	for i := 0; i+1 < len(b); i += 2 {
		if b[i] == 0 {
			even++
		}
		if b[i+1] == 0 {
			odd++
		}
	}
	pairs := len(b) / 2
	switch {
	case pairs > 0 && odd*10 > pairs*3 && odd > even:
		return "utf-16le"
	case pairs > 0 && even*10 > pairs*3 && even > odd:
		return "utf-16be"
	}
	return ""
}

// pickLines returns the last n lines containing the text (case ignored), and whether earlier ones were left out.
func pickLines(text, contains string, n int) (lines []string, older bool) {
	contains = strings.ToLower(contains)
	all := strings.Split(strings.TrimRight(text, "\r\n"), "\n")
	if len(all) == 1 && all[0] == "" {
		return []string{}, false
	}
	size := 0
	for i := len(all) - 1; i >= 0; i-- {
		l := strings.TrimRight(all[i], "\r")
		if contains != "" && !strings.Contains(strings.ToLower(l), contains) {
			continue
		}
		if len(l) > maxLogLine {
			l = strings.ToValidUTF8(l[:maxLogLine], "") + "..."
		}
		if len(lines) == n || size+len(l) > maxLogText {
			older = true
			break
		}
		size += len(l) + 1
		lines = append(lines, l)
	}
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
	if lines == nil {
		lines = []string{}
	}
	return lines, older
}

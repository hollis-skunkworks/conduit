package gateway

import (
	"bufio"
	"path/filepath"
	"slices"
	"strings"
)

// File operations a harness write tool performs.
const (
	WriteCreate = "create"
	WriteChange = "write"
	WriteDelete = "delete"
)

// writeTools are each harness's own file-writing tools (the post-tool hook matcher's names).
var writeTools = map[string][]string{
	ClaudeCode:  {"Write", "Edit", "MultiEdit", "NotebookEdit"},
	Codex:       {"apply_patch"}, // Codex also matches it as Write and Edit, but sends apply_patch
	// agy 1.x sends write_file and edit_file (args Path, verified live 2026-12-01) and delete_file; the older
	// names are kept for builds that still use them.
	Antigravity: {"write_file", "edit_file", "delete_file", "write_to_file", "replace_file_content", "multi_replace_file_content"},
}

// WriteTools returns the file-writing tool names of a harness.
func WriteTools(harness string) []string { return writeTools[harness] }

// FileWrite is one file a finished write tool call created, changed or deleted.
type FileWrite struct {
	Path string // absolute, cleaned
	Op   string // create, write, delete
}

// IsWrite reports whether the call is one of the harness's own file-writing tools.
func (c *Call) IsWrite() bool { return slices.Contains(writeTools[c.Harness], c.ToolName) }

// Writes lists what a finished write tool call did to files, from its post-tool
// event: the paths and whether each was created, changed or deleted. A failed call,
// a pre-tool event or another tool gives nil. Only paths are read: file contents in
// the event are never kept. A file counts as created only when the harness says so
// (Claude Code's Write result type, Codex's "Add File"); otherwise it is a change.
func (c *Call) Writes() []FileWrite {
	if !c.IsPost() || !c.IsWrite() || c.Outcome != nil && c.Outcome.Failed {
		return nil
	}
	base := c.Dir
	if base == "" {
		base = c.Cwd
	}
	absPath := func(p string) string {
		p = strings.TrimSpace(p)
		if p == "" {
			return ""
		}
		if !filepath.IsAbs(p) {
			if base == "" {
				return ""
			}
			p = filepath.Join(base, p)
		}
		return filepath.Clean(p)
	}
	var out []FileWrite
	add := func(p, op string) {
		if p = absPath(p); p != "" {
			out = append(out, FileWrite{Path: p, Op: op})
		}
	}
	str := func(k string) string { s, _ := c.native[k].(string); return s }
	switch c.Harness {
	case ClaudeCode:
		switch c.ToolName {
		case "Write":
			op := WriteChange
			if r, ok := c.response.(map[string]any); ok && r["type"] == "create" {
				op = WriteCreate
			}
			add(str("file_path"), op)
		case "NotebookEdit":
			add(str("notebook_path"), WriteChange)
		default:
			add(str("file_path"), WriteChange)
		}
	case Codex:
		if r, ok := c.response.(string); ok && strings.Contains(r, "apply_patch verification failed") {
			return nil
		}
		patch := str("command")
		if patch == "" {
			if in, ok := c.native["input"].(string); ok {
				patch = in
			}
		}
		for _, w := range patchFiles(patch) {
			add(w.Path, w.Op)
		}
	case Antigravity:
		var p string
		for _, k := range []string{"Path", "TargetFile", "target_file", "path"} {
			if p, _ = agyString(c.native[k]); p != "" {
				break
			}
		}
		op := WriteChange
		if c.ToolName == "delete_file" {
			op = WriteDelete
		}
		add(p, op)
	}
	return out
}

// patchFiles reads the file headers of a Codex apply_patch patch; the hunks
// (file contents) are skipped.
func patchFiles(patch string) []FileWrite {
	var out []FileWrite
	sc := bufio.NewScanner(strings.NewReader(patch))
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	last := -1
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "*** Add File: "):
			out = append(out, FileWrite{Path: strings.TrimPrefix(line, "*** Add File: "), Op: WriteCreate})
			last = -1
		case strings.HasPrefix(line, "*** Update File: "):
			out = append(out, FileWrite{Path: strings.TrimPrefix(line, "*** Update File: "), Op: WriteChange})
			last = len(out) - 1
		case strings.HasPrefix(line, "*** Delete File: "):
			out = append(out, FileWrite{Path: strings.TrimPrefix(line, "*** Delete File: "), Op: WriteDelete})
			last = -1
		case strings.HasPrefix(line, "*** Move to: ") && last >= 0:
			// the updated file moves: the old path goes away, the new one is a new file
			out[last].Op = WriteDelete
			out = append(out, FileWrite{Path: strings.TrimPrefix(line, "*** Move to: "), Op: WriteCreate})
			last = -1
		}
	}
	return out
}

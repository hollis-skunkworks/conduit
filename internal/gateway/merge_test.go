package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMergeFileKeepsTheOwnersHooks(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "settings.json")
	orig := `{"model":"opus","hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"python3 pulse.py claude","timeout":5}]}],
"PostToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"report-nudge.sh"}]}]}}`
	_ = os.WriteFile(f, []byte(orig), 0o644) //nolint:gosec // the mode a settings file may have; merge must keep it
	o := InstallOptions{Binary: "/u/.local/bin/conduit", Env: []string{"CONDUIT_SEAT=manual/x"}}
	changed, saved, err := MergeFile(f, ClaudeCode, o, false, filepath.Join(dir, "bak"))
	if err != nil || !changed || saved == "" {
		t.Fatalf("merge %v %v %q", changed, err, saved)
	}
	if b, _ := os.ReadFile(saved); string(b) != orig { //nolint:gosec // test file
		t.Errorf("backup differs")
	}
	if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode())
	}
	b, _ := os.ReadFile(f) //nolint:gosec // test file
	s := string(b)
	for _, want := range []string{"pulse.py", "report-nudge.sh", `"model": "opus"`, "conduit hook claude", "--writes", "onFailure"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in %s", want, s)
		}
	}
	if changed, _, _ := MergeFile(f, ClaudeCode, o, false, ""); changed {
		t.Errorf("a second merge changed the file")
	}
	if changed, _, err := MergeFile(f, ClaudeCode, o, true, ""); !changed || err != nil {
		t.Fatalf("unmerge %v %v", changed, err)
	}
	var a, z any
	b, _ = os.ReadFile(f) //nolint:gosec // test file
	_ = json.Unmarshal(b, &a)
	_ = json.Unmarshal([]byte(orig), &z)
	ab, _ := json.Marshal(a)
	zb, _ := json.Marshal(z)
	if string(ab) != string(zb) {
		t.Errorf("unmerge did not restore:\n%s\n%s", ab, zb)
	}
}

func TestMergeAntigravity(t *testing.T) {
	f := filepath.Join(t.TempDir(), "hooks.json")
	if _, _, err := MergeFile(f, Antigravity, InstallOptions{Binary: "/c"}, false, ""); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f) //nolint:gosec // test file
	var m map[string]map[string][]any
	_ = json.Unmarshal(b, &m)
	if len(m[AgyHookName]["PreToolUse"]) != 1 || len(m[AgyHookName]["PostToolUse"]) < 2 {
		t.Errorf("%s", b)
	}
}

func TestCodexBoundary(t *testing.T) {
	t.Setenv("CODEX_HOME", t.TempDir())
	if got := CodexBoundary([]byte(`{"sandbox_mode":"danger-full-access"}`)); got != "" {
		t.Errorf("full access in the input: %q", got)
	}
	old := procArgs
	defer func() { procArgs = old }()
	chain := map[int]struct {
		ppid int
		cmd  string
	}{}
	procArgs = func(pid int) (int, string, bool) {
		c, ok := chain[pid]
		return c.ppid, c.cmd, ok
	}
	me := os.Getppid()
	chain[me] = struct {
		ppid int
		cmd  string
	}{77, "/bin/sh -c conduit hook codex --boundary auto"}
	chain[77] = struct {
		ppid int
		cmd  string
	}{1, "/opt/homebrew/bin/codex --dangerously-bypass-approvals-and-sandbox -C /s"}
	if got := CodexBoundary([]byte(`{}`)); got != "" {
		t.Errorf("full access: %q", got)
	}
	chain[77] = struct {
		ppid int
		cmd  string
	}{1, "/opt/homebrew/bin/codex"}
	if got := CodexBoundary([]byte(`{}`)); got != BoundaryHarness {
		t.Errorf("sandboxed: %q", got)
	}
}

func TestCodexExit(t *testing.T) {
	f := filepath.Join(t.TempDir(), "rollout.jsonl")
	lines := `{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"CommandExecution","id":"exec-a","status":"completed","aggregated_output":"hi\n","exit_code":0}}}
{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"CommandExecution","id":"exec-b","status":"failed","aggregated_output":"","exit_code":1}}}
`
	_ = os.WriteFile(f, []byte(lines), 0o600)
	if n, ok := CodexExit(f, "exec-a"); !ok || n != 0 {
		t.Errorf("exec-a: %d %v", n, ok)
	}
	if n, ok := CodexExit(f, "exec-b"); !ok || n != 1 {
		t.Errorf("exec-b: %d %v", n, ok)
	}
	if _, ok := CodexExit(f, "exec-c"); ok {
		t.Error("exec-c found")
	}
	if _, ok := CodexExit("relative.jsonl", "exec-a"); ok {
		t.Error("relative path read")
	}
}

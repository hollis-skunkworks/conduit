package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

// claudeShell builds a Claude Code Bash pre- or post-tool event.
func claudeShell(t *testing.T, event, cmd, dir, use string, resp map[string]any) *gateway.Call {
	t.Helper()
	m := map[string]any{"session_id": "s-prov", "cwd": dir, "hook_event_name": event, "tool_name": "Bash", "tool_use_id": use,
		"tool_input": map[string]any{"command": cmd}}
	if resp != nil {
		m["tool_response"] = resp
	}
	b, _ := json.Marshal(m)
	c, err := gateway.ParseCall("claude", b)
	if err != nil {
		t.Fatal(err)
	}
	c.Seat = "worker-prov"
	return c
}

// shell runs one hooked command: PreToolUse, the effect (do), then PostToolUse if post.
func shell(t *testing.T, s *Service, cmd, dir, use string, do func(), resp map[string]any) {
	t.Helper()
	if _, err := s.Gate(context.Background(), claudeShell(t, "PreToolUse", cmd, dir, use, nil)); err != nil {
		t.Fatal(err)
	}
	if do != nil {
		do()
	}
	if resp != nil {
		if _, err := s.Gate(context.Background(), claudeShell(t, "PostToolUse", cmd, dir, use, resp)); err != nil {
			t.Fatal(err)
		}
	}
}

func ctxPaths(t *testing.T, s *Service, cmd, dir string) map[string]ctxPath {
	t.Helper()
	time.Sleep(5 * time.Millisecond)
	res, err := s.Gate(context.Background(), claudeShell(t, "PreToolUse", cmd, dir, "del", nil))
	if err != nil {
		t.Fatal(err)
	}
	rc := s.requestContext(&store.Run{ID: "r-del", Parent: "gate:" + res.EventID, Cwd: dir, Command: cmd, CreatedAt: time.Now()})
	b, _ := json.Marshal(rc)
	var got RequestContext
	_ = json.Unmarshal(b, &got)
	out := map[string]ctxPath{}
	for _, seg := range got.Segments {
		for _, p := range seg.Paths {
			out[filepath.Base(p.Path)] = p
		}
	}
	return out
}

func TestShellProvenanceIsConservative(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c"}))
	dir := t.TempDir()
	touch := func(names ...string) func() {
		return func() {
			for _, n := range names {
				_ = os.MkdirAll(filepath.Dir(filepath.Join(dir, n)), 0o700)
				_ = os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600)
			}
		}
	}
	ok := map[string]any{"stdout": "", "stderr": "", "interrupted": false}
	_ = os.WriteFile(filepath.Join(dir, "old.txt"), []byte("x"), 0o600)

	shell(t, s, "echo hi > made.txt", dir, "u1", touch("made.txt"), ok)    // redirect: created
	shell(t, s, "echo hi >> old.txt", dir, "u2", nil, ok)                  // existed before: never claimed
	shell(t, s, "touch failed.txt", dir, "u3", touch("failed.txt"), nil)   // no post event (failed): nothing
	shell(t, s, "cp old.txt copy.txt", dir, "u4", touch("copy.txt"), ok)   // cp destination
	shell(t, s, "mkdir -p deep/er", dir, "u5", touch("deep/er/.keep"), ok) // mkdir -p and its parent
	shell(t, s, "touch interrupted.txt", dir, "u6", touch("interrupted.txt"), map[string]any{"interrupted": true})
	shell(t, s, "rm -rf /", dir, "u7", nil, ok)                      // denied: nothing
	shell(t, s, "tee -a teed.txt", dir, "u8", touch("teed.txt"), ok) // tee target
	shell(t, s, "mv old.txt moved.txt", dir, "u9", func() { _ = os.Rename(filepath.Join(dir, "old.txt"), filepath.Join(dir, "moved.txt")) }, ok)

	got := ctxPaths(t, s, "rm made.txt old2.txt failed.txt copy.txt teed.txt moved.txt interrupted.txt deep/er/.keep", dir)
	for _, name := range []string{"made.txt", "copy.txt", "teed.txt", "moved.txt", ".keep"} {
		if cb := got[name].CreatedBy; cb == nil || cb.Agent != "worker-prov" {
			t.Errorf("%s: want created by worker-prov, got %+v", name, got[name])
		}
	}
	for _, name := range []string{"failed.txt", "interrupted.txt", "old2.txt"} {
		if got[name].CreatedBy != nil {
			t.Errorf("%s: must not be claimed: %+v", name, got[name])
		}
	}
	// the file that existed before the append is never claimed
	if recs, _ := s.store.CreatedPaths([]string{filepath.Join(dir, "old.txt")}, time.Now().Add(time.Second)); len(recs) != 0 {
		t.Errorf("old.txt existed before the command and was recorded: %+v", recs[0])
	}
}

func TestShellProvenanceLatestCreatorWins(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c"}))
	dir := t.TempDir()
	p := filepath.Join(dir, "shared.txt")
	ok := map[string]any{"stdout": ""}
	shell(t, s, "touch shared.txt", dir, "a1", func() { _ = os.WriteFile(p, nil, 0o600) }, ok)
	// another agent deletes and recreates it
	_ = os.Remove(p)
	other := claudeShell(t, "PreToolUse", "touch shared.txt", dir, "b1", nil)
	other.Seat = "worker-other"
	if _, err := s.Gate(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(p, nil, 0o600)
	post := claudeShell(t, "PostToolUse", "touch shared.txt", dir, "b1", ok)
	post.Seat = "worker-other"
	if _, err := s.Gate(context.Background(), post); err != nil {
		t.Fatal(err)
	}
	if cb := ctxPaths(t, s, "rm shared.txt", dir)["shared.txt"].CreatedBy; cb != nil {
		t.Errorf("the latest creator is worker-other; worker-prov must not own it: %+v", cb)
	}
}

func TestMktempOutputIsProvenance(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c"}))
	dir := t.TempDir()
	tmp := filepath.Join(dir, "tmp.Ab12")
	shell(t, s, "mktemp -d", dir, "m1", func() { _ = os.Mkdir(tmp, 0o700) }, map[string]any{"stdout": tmp + "\n"})
	shell(t, s, "mktemp -u", dir, "m2", nil, map[string]any{"stdout": filepath.Join(dir, "never") + "\n"})
	if cb := ctxPaths(t, s, "rm -r tmp.Ab12/x", dir)["x"].CreatedBy; cb == nil || cb.Agent != "worker-prov" {
		t.Errorf("a file inside the mktemp directory: %+v", cb)
	}
}

func TestCodexOutcomeNeedsAnExitStatus(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c"}))
	dir := t.TempDir()
	for i, tc := range []struct {
		name, resp string
		want       bool
	}{
		{"a.txt", "Exit code: 0\nWall time: 0 seconds\nOutput:\n", true},
		{"b.txt", "some output only", false},
		{"c.txt", "Exit code: 1\nOutput:\nboom", false},
	} {
		use := "c" + string(rune('0'+i))
		pre := codexCall(t, "PreToolUse", "touch "+tc.name, dir, use, nil)
		pre.Seat = "worker-cx"
		if _, err := s.Gate(context.Background(), pre); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, tc.name), nil, 0o600)
		post := codexCall(t, "PostToolUse", "touch "+tc.name, dir, use, map[string]any{"tool_response": tc.resp})
		post.Seat = "worker-cx"
		if _, err := s.Gate(context.Background(), post); err != nil {
			t.Fatal(err)
		}
		recs, _ := s.store.CreatedPaths([]string{filepath.Join(dir, tc.name)}, time.Now().Add(time.Second))
		if (len(recs) > 0) != tc.want {
			t.Errorf("%s (%q): recorded %d", tc.name, tc.resp, len(recs))
		}
	}
}

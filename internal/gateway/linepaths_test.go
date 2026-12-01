package gateway

import (
	"testing"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
)

func TestLinePathsFollowCd(t *testing.T) {
	p := cmdparse.Parse("cd /tmp/x && rm a.tmp && printf hi > b.txt")
	sp := LinePaths(p.Segments, "/w")
	if len(sp) != 3 {
		t.Fatalf("%+v", sp)
	}
	if sp[1].Touches[0].Path != "/tmp/x/a.tmp" || !sp[1].Complete {
		t.Errorf("rm after cd: %+v", sp[1])
	}
	if sp[2].Touches[0].Path != "/tmp/x/b.txt" || !sp[2].Complete {
		t.Errorf("redirect after cd: %+v", sp[2])
	}
	p = cmdparse.Parse(`cd "$D" && rm a.tmp /tmp/abs.tmp`)
	sp = LinePaths(p.Segments, "/w")
	if sp[1].Complete || sp[1].Touches[0].Path != DynamicPath || sp[1].Touches[1].Path != "/tmp/abs.tmp" {
		t.Errorf("after a dynamic cd: %+v", sp[1])
	}
	p = cmdparse.Parse("python3 cleanup.py")
	if sp2 := LinePaths(p.Segments, "/w"); sp2[0].Complete {
		t.Errorf("an unmodeled writer cannot be complete: %+v", sp2[0])
	}
	p = cmdparse.Parse("ls -la; rm *.tmp")
	sp = LinePaths(p.Segments, "/w")
	if !sp[0].Complete || sp[1].Complete {
		t.Errorf("read-only complete, glob incomplete: %+v", sp)
	}
}

func TestPatchFilesKeepsHeadersOnly(t *testing.T) {
	patch := "*** Begin Patch\n*** Add File: new.go\n+package x\n+// secret-looking content\n*** Update File: old.go\n*** Move to: moved.go\n@@\n-a\n+b\n*** Delete File: gone.txt\n*** End Patch\n"
	got := patchFiles(patch)
	want := []FileWrite{{"new.go", WriteCreate}, {"old.go", WriteDelete}, {"moved.go", WriteCreate}, {"gone.txt", WriteDelete}}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %+v want %+v", i, got[i], want[i])
		}
	}
}

func TestClaudeWriteProvenance(t *testing.T) {
	raw := `{"hook_event_name":"PostToolUse","session_id":"s1","cwd":"/w","tool_name":"Write","tool_use_id":"u1",
	 "tool_input":{"file_path":"notes/a.md","content":"hello"},"tool_response":{"type":"create","filePath":"/w/notes/a.md","content":"hello"}}`
	c, err := ParseCall("claude", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	w := c.Writes()
	if len(w) != 1 || w[0].Path != "/w/notes/a.md" || w[0].Op != WriteCreate {
		t.Fatalf("%+v", w)
	}
	raw = `{"hook_event_name":"PostToolUse","session_id":"s1","cwd":"/w","tool_name":"Edit","tool_use_id":"u2","tool_input":{"file_path":"/w/b.go","old_string":"a","new_string":"b"},"tool_response":{}}`
	c, _ = ParseCall("claude", []byte(raw))
	if w := c.Writes(); len(w) != 1 || w[0].Op != WriteChange {
		t.Fatalf("edit %+v", w)
	}
	raw = `{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/w","tool_name":"Write","tool_input":{"file_path":"x"}}`
	c, _ = ParseCall("claude", []byte(raw))
	if w := c.Writes(); w != nil {
		t.Fatalf("pre event %+v", w)
	}
}

func TestAntigravityWriteProvenance(t *testing.T) {
	raw := `{"hook_event_name":"PostToolUse","conversationId":"c1","cwd":"/w","toolCall":{"name":"write_to_file","id":"t1","args":{"TargetFile":"\"/w/new.txt\"","CodeContent":"\"x\""}}}`
	c, err := ParseCall("agy", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if w := c.Writes(); len(w) != 1 || w[0].Path != "/w/new.txt" {
		t.Fatalf("%+v", w)
	}
}

func TestAntigravityWriteFileLive(t *testing.T) {
	// the payload shape agy 1.x sent in a live session (contents elided)
	raw := `{"hookEventName":"PostToolUse","conversationId":"c2","cwd":"/w","error":"","toolCall":{"name":"write_file","id":"t2","args":{"Content":"hello","Path":"/tmp/x/x.md"}}}`
	c, err := ParseCall("agy", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if w := c.Writes(); len(w) != 1 || w[0].Path != "/tmp/x/x.md" || w[0].Op != WriteChange {
		t.Fatalf("%+v", w)
	}
	raw = `{"hookEventName":"PostToolUse","conversationId":"c2","cwd":"/w","error":"","toolCall":{"name":"delete_file","id":"t3","args":{"Path":"/tmp/x/x.md"}}}`
	c, _ = ParseCall("agy", []byte(raw))
	if w := c.Writes(); len(w) != 1 || w[0].Op != WriteDelete {
		t.Fatalf("delete %+v", w)
	}
}

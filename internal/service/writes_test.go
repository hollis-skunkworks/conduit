package service

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

func TestHarnessWriteIsProvenance(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c"}))
	dir := t.TempDir()
	notes := filepath.Join(dir, "notes.tmp")
	post := func(tool, path, typ string) *gateway.Call {
		b, _ := json.Marshal(map[string]any{"hook_event_name": "PostToolUse", "session_id": "s-w", "cwd": dir, "tool_name": tool, "tool_use_id": "u-" + tool,
			"tool_input": map[string]any{"file_path": path, "content": "never stored"}, "tool_response": map[string]any{"type": typ}})
		c, err := gateway.ParseCall("claude", b)
		if err != nil {
			t.Fatal(err)
		}
		c.Seat = "worker-test"
		return c
	}
	if n, err := s.RecordWrites(post("Write", "notes.tmp", "create")); err != nil || n != 1 {
		t.Fatalf("record: %d %v", n, err)
	}
	if n, _ := s.RecordWrites(post("Edit", filepath.Join(dir, "other.go"), "")); n != 1 {
		t.Fatalf("edit not recorded")
	}
	ws, _ := s.store.SeatWrites("worker-test", time.Now().Add(-time.Hour))
	for _, w := range ws {
		if strings.Contains(w.Path, "never stored") || w.Path == "" {
			t.Fatalf("write row %+v", w)
		}
	}
	time.Sleep(10 * time.Millisecond)
	call := hookCall(t, "rm notes.tmp other.go", dir)
	call.Seat = "worker-test"
	res, err := s.Gate(context.Background(), call)
	if err != nil {
		t.Fatal(err)
	}
	rc := s.requestContext(&store.Run{ID: "r1", Parent: "gate:" + res.EventID, Cwd: dir, Command: "rm notes.tmp other.go", CreatedAt: time.Now()})
	b, _ := json.Marshal(rc)
	var got RequestContext
	_ = json.Unmarshal(b, &got)
	if len(got.Segments) != 1 || len(got.Segments[0].Paths) != 2 || !got.Segments[0].PathsComplete {
		t.Fatalf("segments %s", b)
	}
	p0, p1 := got.Segments[0].Paths[0], got.Segments[0].Paths[1]
	if p0.Path != notes || p0.CreatedBy == nil || !strings.HasPrefix(p0.CreatedBy.RunID, "write:") || p0.CreatedBy.Agent != "worker-test" {
		t.Errorf("a file the agent's Write created: %+v", p0)
	}
	if p1.CreatedBy != nil {
		t.Errorf("an edited (not created) file has no creator: %+v", p1)
	}
	if !strings.Contains(string(b), `"matched_rules":[]`) {
		t.Errorf("matched_rules missing: %s", b)
	}
}

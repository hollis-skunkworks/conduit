package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/service"
)

// An internal error while deciding a call falls back to ask instead of blocking it (CW-20261211-0002).
func TestHookInternalErrorFallsBackToAsk(t *testing.T) {
	t.Setenv("CONDUIT_DATA_DIR", t.TempDir())
	in := filepath.Join(t.TempDir(), "event.json")
	ev := `{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"Bash","tool_input":{"command":"for t in a b; do echo $t; done"}}`
	if err := os.WriteFile(in, []byte(ev), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(in) //nolint:gosec // test file in a temp dir
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out, errb bytes.Buffer
	orig := gateCall
	gateCall = func(*cmd, *gateway.Call) (*service.GateResult, error) { panic("slice bounds out of range [1:0]") }
	t.Cleanup(func() { gateCall = orig })
	code := Main(context.Background(), service.New(nil), []string{"hook", "claude"}, f, &out, &errb, func() string { return "" })
	if code != ExitOK {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	got := out.String()
	if !strings.Contains(got, `"permissionDecision":"ask"`) || !strings.Contains(got, "pnc_") {
		t.Fatalf("reply %q", got)
	}
}

package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/cmdrun"
	"github.com/hollis-labs/tools/conduit/internal/gatecrasher"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/store"
	"github.com/hollis-labs/tools/conduit/internal/third_party/approvalapi"
)

func hookCall(t *testing.T, cmd, dir string) *gateway.Call {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"session_id": "s1", "cwd": dir, "hook_event_name": "PreToolUse", "tool_name": "Bash",
		"tool_input": map[string]any{"command": cmd}})
	c, err := gateway.ParseCall("claude", b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func sandboxAvailable() bool {
	if runtime.GOOS == "linux" {
		_, err := exec.LookPath("bwrap")
		return err == nil && exec.Command("bwrap", "--ro-bind", "/", "/", "true").Run() == nil
	}
	_, err := exec.LookPath("srt")
	return err == nil
}

func TestGateRecordsEveryShellCallAndRepliesByTier(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/usr/local/bin/conduit", Env: []string{"CONDUIT_DATA_DIR=/d"}}))
	dir := t.TempDir()
	cases := []struct {
		cmd      string
		action   gateway.Action
		decision string
	}{
		{"ls -la", gateway.Allow, ""},
		{"go test ./...", gateway.Sandbox, "allow"},
		{"rm build.log", gateway.Approve, "deny"}, // no Gatecrasher configured: critical is refused, with how to ask
		{"rm -rf /", gateway.Deny, "deny"},
	}
	for _, c := range cases {
		res, err := s.Gate(context.Background(), hookCall(t, c.cmd, dir))
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision.Action != c.action || string(res.Reply.Decision) != c.decision {
			t.Errorf("%q: %s/%q, want %s/%q", c.cmd, res.Decision.Action, res.Reply.Decision, c.action, c.decision)
		}
		ev, err := s.store.GateEvent(res.EventID)
		if err != nil || ev.Action != string(c.action) || ev.Harness != gateway.ClaudeCode {
			t.Errorf("%q: event %+v %v", c.cmd, ev, err)
		}
	}
	res, _ := s.Gate(context.Background(), hookCall(t, "go test ./...", dir))
	r := res.Reply.Rewrite
	if !strings.HasPrefix(r, "CONDUIT_DATA_DIR=/d /usr/local/bin/conduit run --gateway") || !strings.Contains(r, "--parent gate:"+res.EventID) || !strings.Contains(r, "--sandbox workspace") {
		t.Errorf("rewrite %s", r)
	}
	// A plain `conduit run -c X` from the agent is decided as X.
	res, _ = s.Gate(context.Background(), hookCall(t, "conduit run --sandbox none -c 'rm build.log'", dir))
	if res.Decision.Action != gateway.Approve || res.Command != "rm build.log" {
		t.Errorf("unwrap: %+v", res)
	}
}

func TestNonShellToolsAreNotRecorded(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{}))
	c, _ := gateway.ParseCall("claude", []byte(`{"tool_name":"Read","tool_input":{"file_path":"/x"}}`))
	res, err := s.Gate(context.Background(), c)
	if err != nil || res.EventID != "" || res.Reply.Decision != "" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestGatewayRunConfinesElevatedAndHoldsCritical(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{}))
	dir := t.TempDir()
	// critical: pending, never runs without the owner
	marker := filepath.Join(dir, "gone")
	_ = os.WriteFile(marker, []byte("x"), 0o600)
	run, err := s.Run(context.Background(), RunRequest{Command: "rm " + marker, Dir: dir, Gateway: true})
	if !errors.Is(err, ErrNotAsked) || run.State != store.StatePending || run.PolicyMode != PolicyModeGateway {
		t.Fatalf("%v %+v", err, run)
	}
	if _, serr := os.Stat(marker); serr != nil {
		t.Fatal("a critical command ran")
	}
	// elevated: approved only with its sandbox, which a request cannot weaken
	if !sandboxAvailable() {
		t.Skip("no sandbox backend here")
	}
	run, err = s.Run(context.Background(), RunRequest{Command: "echo hi > out.txt && cat out.txt", Dir: dir, Gateway: true, Sandbox: "none"})
	if err != nil || run.State != store.StateDone || run.Sandbox != cmdrun.SandboxWorkspace {
		t.Fatalf("%v %+v", err, run)
	}
	// the sandbox is real: a write to a host directory outside the workspace fails and does not land
	home, _ := os.UserHomeDir()
	hostDir, err := os.MkdirTemp(home, ".conduit-gw-test-")
	if err != nil {
		t.Skip("no writable home directory")
	}
	defer func() { _ = os.RemoveAll(hostDir) }()
	outside := filepath.Join(hostDir, "escaped")
	run, _ = s.Run(context.Background(), RunRequest{Command: "touch " + outside, Dir: dir, Gateway: true})
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("a sandboxed write escaped the workspace")
	}
	if run == nil || len(run.Attempts) == 0 || run.Attempts[0].Class == "ok" {
		t.Errorf("the refused write did not fail: %+v", run)
	}
}

func TestCriticalRunWaitsForAVerifiedOwnerDecision(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var submitted approvalapi.SubmitRequest
	decider := approvalapi.Actor{Sub: "usr_owner", Kind: approvalapi.KindHuman}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/gate/v1/approvals", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&submitted)
		_ = json.NewEncoder(w).Encode(approvalapi.SubmitResponse{ApprovalID: "apr_9", Status: approvalapi.StatusPending})
	})
	mux.HandleFunc("GET /api/gate/v1/approvals/apr_9/await", func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		c := approvalapi.DecisionClaims{Iss: approvalapi.Issuer, Aud: "conduit", Jti: "d", Iat: now.Unix(), Exp: now.Add(time.Minute).Unix(), ApprovalID: "apr_9",
			RequestID: submitted.IdempotencyKey, RequestDigest: submitted.RequestDigest, Outcome: approvalapi.OutcomeApproved, Tier: submitted.Tier, Decider: decider, DecidedAt: now}
		tok, _ := approvalapi.SignDecision(priv, "k", c)
		_ = json.NewEncoder(w).Encode(approvalapi.Approval{ApprovalID: "apr_9", Status: approvalapi.StatusApproved, Decision: tok})
	})
	mux.HandleFunc("GET /api/gate/v1/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(approvalapi.JWKS{Keys: []approvalapi.JWK{approvalapi.PublicJWK("k", pub)}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	key := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(key, []byte("k"), 0o600)
	gc := gatecrasher.Client{URL: srv.URL, KeyFile: key, Source: "conduit", OwnerSub: "usr_owner"}
	s := newSvc(t, WithGateway(GatewayConfig{Gate: gc}))
	dir := t.TempDir()
	marker := filepath.Join(dir, "gone")
	_ = os.WriteFile(marker, []byte("x"), 0o600)
	run, err := s.Run(context.Background(), RunRequest{Command: "rm " + marker, Dir: dir, Gateway: true})
	if !errors.Is(err, ErrNotAsked) {
		t.Fatal(err)
	}
	if !sandboxAvailable() {
		t.Skip("no sandbox backend here")
	}
	run, err = s.AwaitApproval(context.Background(), run.ID, 10*time.Second, ExecOpts{})
	if err != nil || run.State != store.StateDone || run.Approval != "gatecrasher:apr_9" || run.ApprovedBy != "usr_owner" {
		t.Fatalf("%v %+v", err, run)
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Error("the approved command did not run")
	}
	if submitted.Kind != gatecrasher.Kind || !strings.Contains(submitted.Purpose, "rm ") {
		t.Errorf("submitted %+v", submitted)
	}

	// an agent's decision on a critical run never moves it
	decider = approvalapi.Actor{Sub: "agt_x", Kind: approvalapi.KindAgent}
	_ = os.WriteFile(marker, []byte("x"), 0o600)
	run, _ = s.Run(context.Background(), RunRequest{Command: "rm " + marker, Dir: dir, Gateway: true})
	run, err = s.AwaitApproval(context.Background(), run.ID, 3*time.Second, ExecOpts{})
	if err == nil || run.State != store.StatePending {
		t.Fatalf("agent approval accepted: %v %+v", err, run)
	}
}

func TestObservationsAggregateGateEventsAndRuns(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{}))
	dir := t.TempDir()
	for _, c := range []string{"git status", "git status --short", "rm -rf /"} {
		if _, err := s.Gate(context.Background(), hookCall(t, c, dir)); err != nil {
			t.Fatal(err)
		}
	}
	aggs, err := s.Observations(time.Now().Add(-time.Hour), time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	a := aggs["tool:cli/git/status"]
	if a == nil || a.Calls != 2 || a.Flags["--short"] != 1 || a.Verdicts["allow"] != 2 || a.Harnesses["claude-code"] != 2 {
		t.Fatalf("%+v", a)
	}
	if aggs["tool:cli/rm"] == nil || aggs["tool:cli/rm"].Verdicts["deny"] != 1 {
		t.Fatalf("%+v", aggs["tool:cli/rm"])
	}
	b, _ := json.Marshal(a.Observation(time.Now().Add(-time.Hour), time.Now(), false))
	if strings.Contains(string(b), "short\"") && !strings.Contains(string(b), "--short") {
		t.Error("flag names only")
	}
}

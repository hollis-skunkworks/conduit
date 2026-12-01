package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/gatecrasher"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/store"
	"github.com/hollis-labs/tools/conduit/internal/third_party/approvalapi"
)

// fakeGate is a Gatecrasher that decides every request with outcome, signed by decider.
func fakeGate(t *testing.T, outcome approvalapi.Outcome, decider approvalapi.Actor) (gatecrasher.Client, *int) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	reqs := map[string]approvalapi.SubmitRequest{}
	submits := 0
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/gate/v1/approvals", func(w http.ResponseWriter, r *http.Request) {
		var rq approvalapi.SubmitRequest
		_ = json.NewDecoder(r.Body).Decode(&rq)
		submits++
		id := "apr_" + strings.TrimPrefix(rq.IdempotencyKey, "conduit-run-")
		reqs[id] = rq
		_ = json.NewEncoder(w).Encode(approvalapi.SubmitResponse{ApprovalID: id, Status: approvalapi.StatusPending})
	})
	mux.HandleFunc("GET /api/gate/v1/approvals/{id}/await", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		rq := reqs[id]
		now := time.Now()
		c := approvalapi.DecisionClaims{Iss: approvalapi.Issuer, Aud: "conduit", Jti: "d", Iat: now.Unix(), Exp: now.Add(time.Minute).Unix(), ApprovalID: id,
			RequestID: rq.IdempotencyKey, RequestDigest: rq.RequestDigest, Outcome: outcome, Tier: rq.Tier, Decider: decider, DecidedAt: now}
		tok, _ := approvalapi.SignDecision(priv, "k", c)
		_ = json.NewEncoder(w).Encode(approvalapi.Approval{ApprovalID: id, Status: approvalapi.Status(outcome), Decision: tok})
	})
	mux.HandleFunc("GET /api/gate/v1/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(approvalapi.JWKS{Keys: []approvalapi.JWK{approvalapi.PublicJWK("k", pub)}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	key := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(key, []byte("k"), 0o600)
	return gatecrasher.Client{URL: srv.URL, KeyFile: key, Source: "conduit", OwnerSub: "usr_owner"}, &submits
}

func codexCall(t *testing.T, event, cmd, dir, toolUse string, extra map[string]any) *gateway.Call {
	t.Helper()
	m := map[string]any{"session_id": "cx1", "cwd": dir, "hook_event_name": event, "tool_name": "Bash", "tool_use_id": toolUse,
		"tool_input": map[string]any{"command": cmd}}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	c, err := gateway.ParseCall("codex", b)
	if err != nil {
		t.Fatal(err)
	}
	c.Boundary = gateway.BoundaryHarness
	return c
}

func TestHarnessBoundaryLeavesElevatedCommandsToTheHarnessSandbox(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c"}))
	dir := t.TempDir()
	res, err := s.Gate(context.Background(), codexCall(t, "PreToolUse", "go test ./...", dir, "t1", nil))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Action != gateway.Sandbox || res.Reply.Rewrite != "" || res.Reply.Decision != "" {
		t.Fatalf("harness boundary must not rewrite: %+v", res.Reply)
	}
	ev, _ := s.store.GateEvent(res.EventID)
	if ev.Sandbox != "harness:codex" || ev.ToolUse != "t1" {
		t.Errorf("event %+v", ev)
	}
	// deny is unchanged
	res, _ = s.Gate(context.Background(), codexCall(t, "PreToolUse", "rm -rf /", dir, "t2", nil))
	if res.Reply.Decision != "deny" {
		t.Errorf("deny: %+v", res.Reply)
	}
	// the post-tool outcome lands on the event; output is never kept
	if _, err := s.Gate(context.Background(), codexCall(t, "PostToolUse", "go test ./...", dir, "t1",
		map[string]any{"tool_response": map[string]any{"exit_code": 1, "output": "secret-ish output"}})); err != nil {
		t.Fatal(err)
	}
	ev, _ = s.store.GateEvent(ev.ID)
	if !strings.Contains(ev.Outcome, `"exit_code":1`) || strings.Contains(ev.Outcome, "secret") {
		t.Errorf("outcome %q", ev.Outcome)
	}
}

func TestHarnessBoundaryCriticalWaitsForTheOwnerThenDelegates(t *testing.T) {
	gc, submits := fakeGate(t, approvalapi.OutcomeApproved, approvalapi.Actor{Sub: "usr_owner", Kind: approvalapi.KindHuman})
	s := newSvc(t, WithGateway(GatewayConfig{Gate: gc, Wait: 10 * time.Second}))
	dir := t.TempDir()
	res, err := s.Gate(context.Background(), codexCall(t, "PreToolUse", "rm build.log", dir, "t3", nil))
	if err != nil {
		t.Fatal(err)
	}
	if res.Reply.Decision != "allow" || res.Reply.Rewrite != "" || !strings.Contains(res.Reply.Context, "approved") {
		t.Fatalf("reply %+v", res.Reply)
	}
	ev, _ := s.store.GateEvent(res.EventID)
	run, _ := s.store.GetRun(ev.RunID)
	if run == nil || run.State != store.StateDelegated || !strings.HasPrefix(run.Approval, "gatecrasher:") || run.ApprovedBy != "usr_owner" {
		t.Fatalf("run %+v", run)
	}
	if _, err := s.Gate(context.Background(), codexCall(t, "PostToolUse", "rm build.log", dir, "t3", map[string]any{"tool_response": map[string]any{"exit_code": 0}})); err != nil {
		t.Fatal(err)
	}
	run, _ = s.store.GetRun(run.ID)
	if run.State != store.StateDone {
		t.Errorf("delegated run not settled: %s", run.State)
	}
	if *submits != 1 {
		t.Errorf("submits %d", *submits)
	}
}

func TestHarnessBoundaryRefusesAnAgentDecision(t *testing.T) {
	gc, _ := fakeGate(t, approvalapi.OutcomeApproved, approvalapi.Actor{Sub: "agt_x", Kind: approvalapi.KindAgent})
	s := newSvc(t, WithGateway(GatewayConfig{Gate: gc, Wait: 3 * time.Second}))
	res, err := s.Gate(context.Background(), codexCall(t, "PreToolUse", "rm build.log", t.TempDir(), "t4", nil))
	if err != nil {
		t.Fatal(err)
	}
	if res.Reply.Decision != "deny" {
		t.Fatalf("an agent's approval let a critical command run: %+v", res.Reply)
	}
}

func TestHarnessBoundaryDeniedByOwner(t *testing.T) {
	gc, _ := fakeGate(t, approvalapi.OutcomeDenied, approvalapi.Actor{Sub: "usr_owner", Kind: approvalapi.KindHuman})
	s := newSvc(t, WithGateway(GatewayConfig{Gate: gc, Wait: 5 * time.Second}))
	res, _ := s.Gate(context.Background(), codexCall(t, "PreToolUse", "rm build.log", t.TempDir(), "t5", nil))
	if res.Reply.Decision != "deny" || !strings.Contains(res.Reply.Reason, "denied") {
		t.Fatalf("%+v", res.Reply)
	}
}

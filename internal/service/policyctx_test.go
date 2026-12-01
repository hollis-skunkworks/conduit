package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hollis-labs/tools/conduit/internal/gatecrasher"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/third_party/approvalapi"
)

func TestCompoundLineIsSplitWithoutAnApproval(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c"}))
	res, err := s.Gate(context.Background(), hookCall(t, "git status; git log -3 && rm notes.tmp", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Action != gateway.Split || res.Reply.Decision != "deny" {
		t.Fatalf("%s %+v", res.Decision.Action, res.Reply)
	}
	if !strings.Contains(res.Reply.Reason, "`rm notes.tmp`") || !strings.Contains(res.Reply.Reason, "`git status`") {
		t.Errorf("reason %q", res.Reply.Reason)
	}
	ev, _ := s.store.GateEvent(res.EventID)
	if ev.Action != "split" || !strings.Contains(ev.Segments, `"stmt":2`) {
		t.Errorf("event %+v", ev)
	}
	// a pipeline is one statement: it is held as a whole, not split
	res, _ = s.Gate(context.Background(), hookCall(t, "rm -v notes.tmp | tee log.txt", t.TempDir()))
	if res.Decision.Action != gateway.Approve {
		t.Errorf("pipeline: %s", res.Decision.Action)
	}
}

func TestApprovalBudgetPerSession(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", MaxApprovals: 2}))
	dir := t.TempDir()
	var last *GateResult
	for _, c := range []string{"rm a.tmp", "rm b.tmp", "rm a.tmp", "rm c.tmp"} {
		r, err := s.Gate(context.Background(), hookCall(t, c, dir))
		if err != nil {
			t.Fatal(err)
		}
		last = r
		if c == "rm a.tmp" && r.Decision.Action != gateway.Approve {
			t.Errorf("%s: a repeat is a resume, not a new ask: %s", c, r.Decision.Action)
		}
	}
	if last.Decision.Action != gateway.Deny || !strings.Contains(last.Reply.Reason, "limit") {
		t.Fatalf("third distinct ask: %s %q", last.Decision.Action, last.Reply.Reason)
	}
}

func TestApprovalCarriesProvenanceContext(t *testing.T) {
	var got approvalapi.SubmitRequest
	gc, _ := fakeGate(t, approvalapi.OutcomeApproved, approvalapi.Actor{Sub: "usr_owner", Kind: approvalapi.KindHuman})
	// wrap the fake to capture the submit body
	inner := gc.URL
	capture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/approvals") {
			_ = json.NewDecoder(r.Body).Decode(&got)
			b, _ := json.Marshal(got)
			resp, err := http.Post(inner+r.URL.Path, "application/json", strings.NewReader(string(b))) //nolint:gosec // test proxy to a local fake
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			w.WriteHeader(resp.StatusCode)
			var v any
			_ = json.NewDecoder(resp.Body).Decode(&v)
			_ = json.NewEncoder(w).Encode(v)
			return
		}
		req, _ := http.NewRequest(r.Method, inner+r.URL.String(), r.Body) //nolint:gosec // test proxy to a local fake
		req.Header = r.Header
		resp, err := http.DefaultClient.Do(req) //nolint:gosec // test proxy to a local fake
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		w.WriteHeader(resp.StatusCode)
		var v any
		_ = json.NewDecoder(resp.Body).Decode(&v)
		_ = json.NewEncoder(w).Encode(v)
	}))
	defer capture.Close()
	gc.URL = capture.URL
	s := newSvc(t, WithGateway(GatewayConfig{Gate: gc}))
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "other.tmp"), []byte("x"), 0o600)
	call := func(cmd, use string) *gateway.Call {
		c := codexCall(t, "PreToolUse", cmd, dir, use, nil)
		c.Seat, c.Role = "worker-engineer", "worker"
		return c
	}
	// the session creates notes.tmp, then deletes it
	if _, err := s.Gate(context.Background(), call("touch notes.tmp", "u1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Gate(context.Background(), codexCall(t, "PostToolUse", "touch notes.tmp", dir, "u1", map[string]any{"tool_response": "ok"})); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Gate(context.Background(), call("rm notes.tmp other.tmp", "u2")); err != nil {
		t.Fatal(err)
	}
	ctxv, _ := got.Requested.Constraints["context"].(map[string]any)
	if ctxv == nil || ctxv["schema"] != ContextSchema || ctxv["seat"] != "worker-engineer" || ctxv["role"] != "worker" || ctxv["boundary"] != "harness" {
		t.Fatalf("context %v", ctxv)
	}
	b, _ := json.Marshal(ctxv)
	segs := ctxv["segments"].([]any)
	paths := segs[0].(map[string]any)["paths"].([]any)
	if len(paths) != 2 {
		t.Fatalf("paths %s", b)
	}
	byName := map[string]map[string]any{}
	for _, p := range paths {
		m := p.(map[string]any)
		byName[filepath.Base(m["path"].(string))] = m
	}
	if pv := byName["notes.tmp"]["provenance"].(map[string]any); pv["created_in_session"] != true || pv["created_by_seat"] != true {
		t.Errorf("notes.tmp provenance %v", pv)
	}
	if pv := byName["other.tmp"]["provenance"].(map[string]any); pv["created_in_session"] != false {
		t.Errorf("other.tmp was not created by the session: %v", pv)
	}
	if ws := ctxv["workspace"].(map[string]any); ws["kind"] != "scratch" {
		t.Errorf("workspace %v", ws)
	}
	if !strings.Contains(string(b), `"op":"delete"`) {
		t.Errorf("%s", b)
	}
	_ = gatecrasher.Kind
}

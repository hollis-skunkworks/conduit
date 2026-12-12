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
	"time"

	"github.com/hollis-labs/tools/conduit/internal/gatecrasher"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/registry"
	"github.com/hollis-labs/tools/conduit/internal/third_party/approvalapi"
)

func manualCall(t *testing.T, event, cmd, dir, use string, resp map[string]any) *gateway.Call {
	t.Helper()
	c := claudeShell(t, event, cmd, dir, use, resp)
	c.Seat, c.AgentLabel = "manual/test-laptop", "human-driven:claude-code"
	return c
}

func TestForwardToAgentOS(t *testing.T) {
	// the Conduit on the hub: it keeps the records and serves its Registry snapshot
	snapFile := filepath.Join(t.TempDir(), "registry-cli.json")
	if err := registry.Save(snapFile, &registry.Snapshot{Schema: registry.SnapshotSchema, FetchedAt: time.Now().UTC(), Entries: map[string]registry.Entry{}}); err != nil {
		t.Fatal(err)
	}
	server := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", SnapshotFile: snapFile}))
	var posts int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ingest-key" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/gateway/ingest":
			posts++
			var b ForwardBatch
			if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
				w.WriteHeader(400)
				return
			}
			res, err := server.Ingest(b)
			if err != nil {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(err.Error()))
				return
			}
			_ = json.NewEncoder(w).Encode(res)
		case "/api/gateway/registry-snapshot":
			b, _ := server.RegistrySnapshotBytes()
			_, _ = w.Write(b)
		}
	}))
	defer ts.Close()
	key := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(key, []byte("ingest-key\n"), 0o600)
	localSnap := filepath.Join(t.TempDir(), "local-registry.json")
	laptop := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", SnapshotFile: localSnap,
		Forward: &Forwarder{URL: ts.URL, KeyFile: key, Node: "test-laptop"}}))

	dir := t.TempDir()
	if _, err := laptop.Gate(context.Background(), manualCall(t, "PreToolUse", "ls", dir, "a1", nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.Gate(context.Background(), manualCall(t, "PreToolUse", "echo hi > made.txt", dir, "a2", nil)); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "made.txt"), []byte("hi"), 0o600)
	if _, err := laptop.Gate(context.Background(), manualCall(t, "PostToolUse", "echo hi > made.txt", dir, "a2", map[string]any{"stdout": ""})); err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.Gate(context.Background(), manualCall(t, "PreToolUse", "rm -rf /", dir, "a3", nil)); err != nil {
		t.Fatal(err)
	}
	// the created path counts for the laptop's own provenance, as human-driven:claude-code
	if cb := laptop.createdBy("human-driven:claude-code", filepath.Join(dir, "made.txt"), time.Now().Add(time.Second)); cb == nil {
		t.Fatal("laptop provenance missing")
	}
	res, err := laptop.Sync(context.Background())
	if err != nil || res.PushError != "" || res.Left != 0 || res.Sent < 4 {
		t.Fatalf("sync %+v %v", res, err)
	}
	if res.Snapshot == "" {
		t.Errorf("snapshot not pulled: %+v", res)
	}
	if _, err = registry.Load(localSnap); err != nil {
		t.Errorf("pulled snapshot: %v", err)
	}
	// a second sync sends nothing new
	if res2, _ := laptop.Sync(context.Background()); res2.Sent != 0 {
		t.Errorf("second sync resent %d", res2.Sent)
	}
	rep, err := server.GateReport(time.Now().Add(-time.Hour), time.Now().Add(time.Minute), nil)
	if err != nil || len(rep.Seats) != 1 {
		t.Fatalf("report %+v %v", rep, err)
	}
	r := rep.Seats[0]
	if !r.Manual || r.Seat != "manual/test-laptop" || r.Nodes[0] != "test-laptop" || r.Agents["human-driven:claude-code"] != 3 ||
		r.Actions["allow"] != 1 || r.Actions["sandbox"] != 1 || r.Actions["deny"] != 1 {
		t.Errorf("seat report %+v", r)
	}
	// forwarded records never feed the hub's own provenance
	if cb := server.createdBy("human-driven:claude-code", filepath.Join(dir, "made.txt"), time.Now().Add(time.Second)); cb != nil {
		t.Errorf("a forwarded path must not count on the hub: %+v", cb)
	}
	if evs, _ := server.store.SeatEvents("manual/test-laptop", time.Now().Add(-time.Hour)); len(evs) != 0 {
		t.Errorf("forwarded events in local history: %d", len(evs))
	}
}

func TestIngestOnlyManualSeats(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c"}))
	now := time.Now()
	res, err := s.Ingest(ForwardBatch{Node: "x",
		Events: []ForwardEvent{
			{ID: "e1", Seat: "worker-engineer", At: now}, // a planted seat
			{ID: "e2", Seat: "", At: now},                // a hook run by hand without CONDUIT_SEAT
			{ID: "e3", Seat: "manual/", At: now},         // no machine
			{ID: "e4", Seat: "manual/x", At: now},
		},
		Writes:       []ForwardWrite{{ID: "w1", Seat: "worker-engineer", At: now}, {ID: "w2", Seat: "manual/x", At: now, Path: "/p"}},
		Created:      []ForwardCreated{{ID: "c1", Seat: "", At: now}},
		HookFailures: []ForwardHookFailure{{ID: "h1", Seat: "worker-engineer", At: now}, {ID: "", Seat: "manual/x", At: now}},
	})
	// one stray record no longer fails the batch: the manual records are kept, the rest refused one by one
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if res.Events != 1 || res.Writes != 1 || res.Created != 0 || res.HookFailures != 0 {
		t.Errorf("kept %+v", res)
	}
	refused := map[string]string{}
	for _, r := range res.Refused {
		refused[r.Kind+":"+r.ID] = r.Reason
	}
	for _, k := range []string{"gate:e1", "gate:e2", "gate:e3", "write:w1", "created:c1", "hookfail:h1", "hookfail:"} {
		if !strings.Contains(refused[k], "manual") && !strings.Contains(refused[k], "no id") {
			t.Errorf("%s not refused: %+v", k, res.Refused)
		}
	}
	if len(res.Refused) != 7 {
		t.Errorf("refused %d, want 7: %+v", len(res.Refused), res.Refused)
	}
	// a refused record is not stored; the manual one is
	for _, id := range []string{"e1", "e2", "e3"} {
		if _, err := s.store.GateEvent(id); err == nil {
			t.Errorf("refused event %s stored", id)
		}
	}
	if e, err := s.store.GateEvent("e4"); err != nil || e.Node != "x" {
		t.Errorf("manual event: %+v %v", e, err)
	}
	if _, err := s.Ingest(ForwardBatch{Node: "Bad Node"}); err == nil {
		t.Fatal("bad node accepted")
	}
}

// A hook run by hand on a forwarding machine (no CONDUIT_SEAT) records a seatless event. The
// hub refuses it, and it used to fail every batch it was in, so nothing reached the hub.
// The machine now holds it back (keeping it locally) and sends the rest, even to a hub
// that still refuses a whole batch for one such record.
func TestForwardHoldsSeatlessRecords(t *testing.T) {
	server := newSvc(t, WithGateway(GatewayConfig{Binary: "/c"}))
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/gateway/ingest" {
			w.WriteHeader(404)
			return
		}
		var b ForwardBatch
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			w.WriteHeader(400)
			return
		}
		for _, e := range b.Events { // the strict hub: one stray record fails the batch
			if !strings.HasPrefix(e.Seat, ManualSeatPrefix) {
				w.WriteHeader(400)
				return
			}
		}
		res, err := server.Ingest(b)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(res)
	}))
	defer ts.Close()
	key := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(key, []byte("k"), 0o600)
	laptop := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", SnapshotFile: filepath.Join(t.TempDir(), "s.json"),
		Forward: &Forwarder{URL: ts.URL, KeyFile: key, Node: "test-laptop"}}))
	dir := t.TempDir()
	stray := claudeShell(t, "PreToolUse", "ls -la", dir, "s1", nil)
	stray.Seat, stray.Role = "", "" // run by hand: no CONDUIT_SEAT
	for _, c := range []*gateway.Call{manualCall(t, "PreToolUse", "ls", dir, "m1", nil), stray, manualCall(t, "PreToolUse", "pwd", dir, "m2", nil)} {
		if _, err := laptop.Gate(context.Background(), c); err != nil {
			t.Fatal(err)
		}
	}
	res, err := laptop.Sync(context.Background())
	if err != nil || res.PushError != "" || res.Left != 0 {
		t.Fatalf("sync %+v %v", res, err)
	}
	if len(res.Held) != 1 || res.Held[0].Kind != "gate" || res.Held[0].Seat != "" {
		t.Fatalf("held %+v", res.Held)
	}
	// the held record stays on the laptop
	if e, gerr := laptop.store.GateEvent(res.Held[0].ID); gerr != nil || e.Command != "ls -la" {
		t.Errorf("held event not kept locally: %+v %v", e, gerr)
	}
	rep, err := server.GateReport(time.Now().Add(-time.Hour), time.Now().Add(time.Minute), nil)
	if err != nil || len(rep.Seats) != 1 || rep.Seats[0].Seat != "manual/test-laptop" || rep.Seats[0].Actions["allow"] != 2 {
		t.Fatalf("hub report %+v %v", rep, err)
	}
	// nothing is sent again
	if res2, _ := laptop.Sync(context.Background()); res2.Sent != 0 || len(res2.Held) != 0 {
		t.Errorf("second sync %+v", res2)
	}
}

// The hub's per-record refusals reach the sync result.
func TestForwardReportsRefused(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(IngestResult{Refused: []IngestRefusal{{Kind: "gate", ID: "x1", Reason: "not from a manual seat"}}})
	}))
	defer ts.Close()
	key := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(key, []byte("k"), 0o600)
	laptop := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", SnapshotFile: filepath.Join(t.TempDir(), "s.json"),
		Forward: &Forwarder{URL: ts.URL, KeyFile: key, Node: "test-laptop"}}))
	if _, err := laptop.Gate(context.Background(), manualCall(t, "PreToolUse", "ls", t.TempDir(), "r1", nil)); err != nil {
		t.Fatal(err)
	}
	res, _ := laptop.Sync(context.Background())
	if res.PushError != "" || res.Left != 0 || len(res.Refused) != 1 || res.Refused[0].ID != "x1" {
		t.Fatalf("sync %+v", res)
	}
}

func TestForwardUnreachableKeepsRecords(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(key, []byte("k"), 0o600)
	laptop := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", SnapshotFile: filepath.Join(t.TempDir(), "s.json"),
		Forward: &Forwarder{URL: "http://127.0.0.1:1", KeyFile: key, Node: "test-laptop", Timeout: time.Second}}))
	if _, err := laptop.Gate(context.Background(), manualCall(t, "PreToolUse", "ls", t.TempDir(), "b1", nil)); err != nil {
		t.Fatal(err)
	}
	res, err := laptop.Sync(context.Background())
	if err != nil || res.PushError == "" || !res.Unreachable || res.Left != 1 {
		t.Fatalf("offline sync %+v %v", res, err)
	}
}

func TestQuickApprovals(t *testing.T) {
	dir := t.TempDir()
	// pending: refused at once with the approval id
	gc, _ := fakeGate(t, approvalapi.Outcome(""), approvalapi.Actor{})
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", Gate: gc, QuickApprovals: true}))
	start := time.Now()
	res, err := s.Gate(context.Background(), manualCall(t, "PreToolUse", "rm notes.tmp", dir, "q1", nil))
	if err != nil {
		t.Fatal(err)
	}
	if res.Reply.Decision != "deny" || !strings.Contains(res.Reply.Reason, "APPROVAL PENDING") || !strings.Contains(res.Reply.Reason, "run exactly the same command again") || !strings.Contains(res.Reply.Reason, "apr_") {
		t.Errorf("pending: %+v", res.Reply)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("the call waited %s", time.Since(start))
	}
	// approved: rewritten to run the approved run
	gc2, _ := fakeGate(t, approvalapi.OutcomeApproved, approvalapi.Actor{Sub: "usr_owner", Kind: approvalapi.KindHuman})
	s2 := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", Gate: gc2, QuickApprovals: true}))
	res, _ = s2.Gate(context.Background(), manualCall(t, "PreToolUse", "rm notes.tmp", dir, "q2", nil))
	if res.Reply.Decision != "allow" || !strings.Contains(res.Reply.Rewrite, " await -wait 30s ") {
		t.Errorf("approved: %+v", res.Reply)
	}
	// Gatecrasher unreachable: refused with the offline rule, quickly
	key := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(key, []byte("k"), 0o600)
	s3 := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", QuickApprovals: true, GateTimeout: 3 * time.Second,
		Gate: gatecrasher.Client{URL: "http://127.0.0.1:1", KeyFile: key, Source: "conduit", OwnerSub: "usr_owner"}}))
	start = time.Now()
	res, _ = s3.Gate(context.Background(), manualCall(t, "PreToolUse", "rm notes.tmp", dir, "q3", nil))
	if res.Reply.Decision != "deny" || !strings.Contains(res.Reply.Reason, "cannot be reached") {
		t.Errorf("offline: %+v", res.Reply)
	}
	if time.Since(start) > 8*time.Second {
		t.Errorf("offline took %s", time.Since(start))
	}
}

func TestApprovedRerunIsRedeemedAcrossSessions(t *testing.T) {
	gc, submits := fakeGate(t, approvalapi.OutcomeApproved, approvalapi.Actor{Sub: "usr_owner", Kind: approvalapi.KindHuman})
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", Gate: gc, QuickApprovals: true}))
	dir := t.TempDir()
	first := manualCall(t, "PreToolUse", "rm notes.tmp", dir, "r1", nil)
	r1, _ := s.Gate(context.Background(), first)
	// the agent comes back in another session with the identical command
	again := manualCall(t, "PreToolUse", "rm notes.tmp", dir, "r2", nil)
	again.SessionID = "another-session"
	r2, _ := s.Gate(context.Background(), again)
	if r2.Reply.Decision != "allow" || !strings.Contains(r2.Reply.Rewrite, " await ") {
		t.Fatalf("re-run: %+v", r2.Reply)
	}
	if !strings.Contains(r1.Reply.Rewrite, " await ") || *submits != 1 {
		t.Errorf("one approval for both: submits %d, first %+v", *submits, r1.Reply)
	}
	// another agent never redeems it
	other := manualCall(t, "PreToolUse", "rm notes.tmp", dir, "r3", nil)
	other.AgentLabel = "human-driven:antigravity"
	_, _ = s.Gate(context.Background(), other)
	if *submits != 2 {
		t.Errorf("another agent must file its own approval: submits %d", *submits)
	}
}

func TestDeniedRerunNeitherRunsNorAsksAgain(t *testing.T) {
	gc, submits := fakeGate(t, approvalapi.OutcomeDenied, approvalapi.Actor{Sub: "usr_owner", Kind: approvalapi.KindHuman})
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", Gate: gc, QuickApprovals: true}))
	dir := t.TempDir()
	r1, _ := s.Gate(context.Background(), manualCall(t, "PreToolUse", "rm notes.tmp", dir, "d1", nil))
	r2, _ := s.Gate(context.Background(), manualCall(t, "PreToolUse", "rm notes.tmp", dir, "d2", nil))
	for _, r := range []*GateResult{r1, r2} {
		if r.Reply.Decision != "deny" || !strings.Contains(r.Reply.Reason, "DENIED") {
			t.Errorf("%+v", r.Reply)
		}
	}
	if *submits != 1 {
		t.Errorf("a re-run asked again: submits %d", *submits)
	}
}

func TestHookFailuresAreForwardedAndReported(t *testing.T) {
	server := newSvc(t, WithGateway(GatewayConfig{Binary: "/c"}))
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b ForwardBatch
		_ = json.NewDecoder(r.Body).Decode(&b)
		if _, err := server.Ingest(b); err != nil {
			w.WriteHeader(400)
			return
		}
		_, _ = w.Write([]byte("{}"))
	}))
	defer ts.Close()
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	_ = os.WriteFile(key, []byte("k"), 0o600)
	log := filepath.Join(dir, "hook-failures.jsonl")
	laptop := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", HookFailuresFile: log, Forward: &Forwarder{URL: ts.URL, KeyFile: key, Node: "test-laptop"}}))
	f1 := NewHookFailure(HookFailClosed, "claude-code", "manual/test-laptop", "human-driven:claude-code", "hook input is not a JSON object: rm -rf secret-arg")
	f2 := NewHookFailure(HookRecordError, "codex", "manual/test-laptop", "human-driven:codex", "could not record the write: disk full")
	var lines []byte
	for _, f := range []HookFailure{f1, f2} {
		b, _ := json.Marshal(f)
		lines = append(append(lines, b...), '\n')
	}
	_ = os.WriteFile(log, lines, 0o600)
	res, err := laptop.Sync(context.Background())
	if err != nil || res.PushError != "" || res.Sent != 2 {
		t.Fatalf("sync %+v %v", res, err)
	}
	if res2, _ := laptop.Sync(context.Background()); res2.Sent != 0 {
		t.Errorf("re-imported: %d", res2.Sent)
	}
	rep, _ := server.GateReport(time.Now().Add(-time.Hour), time.Now().Add(time.Minute), nil)
	if len(rep.Seats) != 1 || rep.Seats[0].FailClosed != 1 || rep.Seats[0].HookErrors != 1 {
		t.Fatalf("report %+v", rep.Seats)
	}
	// the pull-source view: kind and class, never the reason
	rows, err := server.store.ReportRows("report_hook_failures")
	if err != nil || len(rows) != 2 {
		t.Fatalf("view: %v %d", err, len(rows))
	}
	for _, r := range rows {
		b, _ := json.Marshal(r)
		if strings.Contains(string(b), "secret-arg") || strings.Contains(string(b), "disk full") || r["node"] != "test-laptop" || r["updated_at"] == "" {
			t.Errorf("row %s", b)
		}
	}
}

func TestReportViewsFollowUpdates(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c"}))
	dir := t.TempDir()
	if _, err := s.Gate(context.Background(), claudeShell(t, "PreToolUse", "ls -la /secret/dir", dir, "v1", nil)); err != nil {
		t.Fatal(err)
	}
	rows, _ := s.store.ReportRows("report_gate_events")
	if len(rows) != 1 {
		t.Fatalf("rows %d", len(rows))
	}
	before := rows[0]["updated_at"]
	b, _ := json.Marshal(rows[0])
	if strings.Contains(string(b), "/secret/dir") || strings.Contains(string(b), dir) {
		t.Errorf("command or directory in the view: %s", b)
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := s.Gate(context.Background(), claudeShell(t, "PostToolUse", "ls -la /secret/dir", dir, "v1", map[string]any{"stdout": ""})); err != nil {
		t.Fatal(err)
	}
	rows, _ = s.store.ReportRows("report_gate_events")
	if rows[0]["updated_at"] == before || rows[0]["outcome_failed"] == nil {
		t.Errorf("the outcome did not move updated_at: %v -> %v", before, rows[0])
	}
	if _, err := s.store.ReportRows("report_gateway_approvals"); err != nil {
		t.Error(err)
	}
}

func TestPendingMessagePrintsAWorkingAwaitCommand(t *testing.T) {
	gc, _ := fakeGate(t, approvalapi.Outcome(""), approvalapi.Actor{})
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/opt/conduit", Gate: gc, QuickApprovals: true,
		Env: []string{"SUBSTRATE_CONFIG=/cfg/conduit.yaml", "CONDUIT_DATA_DIR=/data/gw"}}))
	res, _ := s.Gate(context.Background(), manualCall(t, "PreToolUse", "rm notes.tmp", t.TempDir(), "a1", nil))
	want := "SUBSTRATE_CONFIG=/cfg/conduit.yaml CONDUIT_DATA_DIR=/data/gw /opt/conduit await -wait 9m "
	if !strings.Contains(res.Reply.Reason, want) {
		t.Fatalf("pending message %q lacks %q", res.Reply.Reason, want)
	}
	// that exact command passes the hook unconfined (it only runs an approved run)
	i := strings.Index(res.Reply.Reason, want)
	cmd := res.Reply.Reason[i:]
	cmd = cmd[:strings.Index(cmd, "`")]
	r, _ := s.Gate(context.Background(), manualCall(t, "PreToolUse", cmd, t.TempDir(), "a2", nil))
	if r.Decision.Action != gateway.Allow || r.Reply.Rewrite != "" {
		t.Errorf("printed await command %q: %+v", cmd, r.Decision)
	}
}

func TestConduitSelfCommandsPassThrough(t *testing.T) {
	home, _ := os.UserHomeDir()
	bin := filepath.Join(home, ".config/conduit/bin/conduit")
	s := newSvc(t, WithGateway(GatewayConfig{Binary: bin}))
	for _, cmd := range []string{
		bin + " await 1a2-abc",
		"$HOME/.config/conduit/bin/conduit await -wait 9m 1a2-abc",
		"~/.config/conduit/bin/conduit show 1a2-abc",
		"SUBSTRATE_CONFIG=$HOME/.config/conduit/conduit.yaml CONDUIT_DATA_DIR=$HOME/.local/share/conduit-gateway ${HOME}/.config/conduit/bin/conduit recall 1a2-abc",
	} {
		if r, _ := s.Gate(context.Background(), manualCall(t, "PreToolUse", cmd, t.TempDir(), "p", nil)); r.Decision.Action != gateway.Allow || r.Reply.Rewrite != "" {
			t.Errorf("%q: %s", cmd, r.Decision.Action)
		}
	}
	for _, cmd := range []string{
		"$OTHER/conduit await 1a2-abc",
		"/tmp/conduit await 1a2-abc",
		bin + " run -c 'rm -rf x'",
		bin + " await $RUN",
		"FOO=1 " + bin + " await 1a2-abc",
	} {
		if r, _ := s.Gate(context.Background(), manualCall(t, "PreToolUse", cmd, t.TempDir(), "q", nil)); r.Decision.Action == gateway.Allow && r.Reply.Rewrite == "" {
			t.Errorf("%q passed through", cmd)
		}
	}
	if h := NewHookFailure(HookFailClosed, "claude", "", "", "x"); h.Harness != "claude-code" {
		t.Errorf("harness %q", h.Harness)
	}
}

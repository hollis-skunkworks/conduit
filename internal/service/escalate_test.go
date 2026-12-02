package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/cmdrun"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/store"
	"github.com/hollis-labs/tools/conduit/internal/third_party/approvalapi"
)

func TestDevProfile(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", DevProfile: true}))
	if _, d := s.GateCheck("go test ./..."); d.Action != gateway.Sandbox || d.Sandbox != cmdrun.SandboxDev {
		t.Errorf("build: %s %s", d.Action, d.Sandbox)
	}
	for _, c := range []string{"security find-identity -v -p codesigning", "codesign -s 'Developer ID' App.app", "xcrun notarytool submit a.zip"} {
		if _, d := s.GateCheck(c); d.Action != gateway.Approve || d.Sandbox != cmdrun.SandboxDevKeychain {
			t.Errorf("%s: %s %s", c, d.Action, d.Sandbox)
		}
	}
	if _, d := s.GateCheck("rm -rf /"); d.Action != gateway.Deny {
		t.Errorf("the floor: %s", d.Action)
	}
	worker := newSvc(t, WithGateway(GatewayConfig{Binary: "/c"}))
	if _, d := worker.GateCheck("security find-identity -v -p codesigning"); d.Sandbox == cmdrun.SandboxDevKeychain {
		t.Errorf("worker seats are unchanged: %+v", d)
	}
}

func TestEscalationTarget(t *testing.T) {
	cases := []struct {
		from    string
		refused map[string]int
		want    string
	}{
		{cmdrun.SandboxDev, map[string]int{cmdrun.ViolationKeychain: 1}, cmdrun.SandboxDevKeychain},
		{cmdrun.SandboxWorkspace, map[string]int{cmdrun.ViolationNetwork: 2}, cmdrun.SandboxDev},
		{cmdrun.SandboxDev, map[string]int{cmdrun.ViolationNetwork: 2}, ""},
		{cmdrun.SandboxDev, map[string]int{cmdrun.ViolationFSWrite: 1}, ""},
	}
	for _, c := range cases {
		if got, _ := escalationTarget(c.from, c.refused); got != c.want {
			t.Errorf("%s %v: %q want %q", c.from, c.refused, got, c.want)
		}
	}
}

func TestEscalateSandboxFilesAnApproval(t *testing.T) {
	gc, submits := fakeGate(t, approvalapi.Outcome(""), approvalapi.Actor{})
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", Gate: gc, DevProfile: true, Escalate: true}))
	dir := t.TempDir()
	res, err := s.Gate(context.Background(), manualCall(t, "PreToolUse", "make check", dir, "e1", nil))
	if err != nil {
		t.Fatal(err)
	}
	run, err := s.Submit(context.Background(), RunRequest{Command: "make check", Dir: dir, Session: "s-prov", Parent: "gate:" + res.EventID, Gateway: true, Sandbox: cmdrun.SandboxDev})
	if err != nil {
		t.Fatal(err)
	}
	// what the sandbox refused, as an attempt records it
	_ = s.store.InsertAttempt(&store.Attempt{RunID: run.ID, N: 1, Started: time.Now(), Ended: time.Now(), ExitCode: 2, Class: "exit", Violations: `{"fs_write":3}`})
	_ = s.store.UpdateRun(run.ID, store.StateFailed, "", time.Now())
	run, _ = s.store.GetRun(run.ID)
	esc, err := s.EscalateSandbox(context.Background(), run)
	if err != nil || esc == nil {
		t.Fatalf("escalate: %v %v", esc, err)
	}
	if esc.Profile != "" || esc.Run.State != store.StatePending || !strings.Contains(esc.Message, "await -wait 9m "+esc.Run.ID) || !strings.Contains(esc.Message, "apr_") {
		t.Errorf("escalation %+v", esc)
	}
	// a repeat resumes the same approval
	esc2, _ := s.EscalateSandbox(context.Background(), run)
	if esc2.Run.ID != esc.Run.ID {
		t.Errorf("a repeat filed another: %s %s", esc2.Run.ID, esc.Run.ID)
	}
	if *submits < 1 {
		t.Error("nothing submitted")
	}
	// the hook lets `conduit await <run>` through unconfined: it runs the approved run in its own sandbox
	r, _ := s.Gate(context.Background(), manualCall(t, "PreToolUse", "/c await "+esc.Run.ID, dir, "e2", nil))
	if r.Decision.Action != gateway.Allow || r.Reply.Rewrite != "" {
		t.Errorf("await: %+v", r.Decision)
	}
}

func TestDevSSH(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", DevProfile: true, DevSSHHosts: []string{"fleet-hub"}}))
	for cmd, want := range map[string]string{
		"ssh fleet-hub true": cmdrun.SandboxNone,
		"ssh -o BatchMode=yes chrispian@fleet-hub 'ls /tmp'": cmdrun.SandboxNone,
		"ssh other-host true":                                cmdrun.SandboxDev,
		"ssh fleet-hub true && touch x":                      cmdrun.SandboxDev,
	} {
		if _, d := s.GateCheck(cmd); d.Sandbox != want {
			t.Errorf("%q: %s %s", cmd, d.Action, d.Sandbox)
		}
	}
	if _, d := s.GateCheck("ssh fleet-hub 'rm -rf /'"); d.Action != gateway.Deny {
		t.Errorf("the floor reaches through ssh: %s", d.Action)
	}
}

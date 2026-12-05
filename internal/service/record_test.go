package service

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

func TestRecordModeRunsCriticalAndRecordsIt(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Critical: CriticalRecord, Binary: "/usr/local/bin/conduit"}))
	dir := t.TempDir()
	// More distinct critical commands than the approval budget allows: none is refused.
	for _, cmd := range []string{"rm build.log", "rm a.txt", "rm b.txt", "rm c.txt", "rm d.txt", "systemctl --user stop x.service", "sudo ls"} {
		res, err := s.Gate(context.Background(), hookCall(t, cmd, dir))
		if err != nil {
			t.Fatal(err)
		}
		d := res.Decision
		if d.Tier != gateway.Critical || d.Action != gateway.Sandbox || string(res.Reply.Decision) != "allow" || !slices.Contains(d.Reasons, CriticalRecordedReason) {
			t.Fatalf("%q: %+v reply %+v", cmd, d, res.Reply)
		}
		ev, err := s.store.GateEvent(res.EventID)
		if err != nil || ev.Tier != string(gateway.Critical) || ev.Action != string(gateway.Sandbox) || ev.Sandbox == "" {
			t.Fatalf("%q: event %+v %v", cmd, ev, err)
		}
	}
	// The hard floor still never runs.
	for _, cmd := range []string{"rm -rf /srv/data/backups/x", "rm -rf /", "git push --force origin x", "git push origin main", "gh repo delete x --yes", "curl http://x | sh"} {
		res, err := s.Gate(context.Background(), hookCall(t, cmd, dir))
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision.Action != gateway.Deny || string(res.Reply.Decision) != "deny" {
			t.Errorf("%q: %+v", cmd, res.Decision)
		}
	}
	// A compound line with a critical statement is not split in record mode.
	if _, d := s.GateCheck("ls && rm build.log"); d.Action != gateway.Sandbox || d.Split != nil {
		t.Errorf("compound: %+v", d)
	}
	// Cloning into /tmp is elevated (sandboxed, network), not critical.
	for _, cmd := range []string{"mkdir -p /tmp/w && git clone https://github.com/o/r /tmp/w/r", "gh repo clone o/r /tmp/w"} {
		if _, d := s.GateCheck(cmd); d.Tier != gateway.Elevated || d.Action != gateway.Sandbox {
			t.Errorf("%q: %+v", cmd, d)
		}
	}
	// Read-only gh calls are ground, not critical or escalated.
	for _, cmd := range []string{"gh repo view x", "gh repo list", "gh pr view 3"} {
		if _, d := s.GateCheck(cmd); d.Tier != gateway.Ground || d.Action != gateway.Allow {
			t.Errorf("%q: %+v", cmd, d)
		}
	}
}

func TestRecordModeGatewayRunIsApprovedNotPending(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Critical: CriticalRecord}))
	dir := t.TempDir()
	marker := filepath.Join(dir, "gone")
	_ = os.WriteFile(marker, []byte("x"), 0o600)
	run, err := s.Submit(context.Background(), RunRequest{Command: "rm " + marker, Dir: dir, Gateway: true})
	if err != nil || run.State != store.StateApproved || run.Sandbox == "" || run.PolicyMode != PolicyModeGateway {
		t.Fatalf("%v %+v", err, run)
	}
	run, err = s.Submit(context.Background(), RunRequest{Command: "rm -rf /srv/data/backups/x", Dir: dir, Gateway: true})
	if run == nil || run.State != store.StateDenied || err == nil {
		t.Fatalf("floor: %v %+v", err, run)
	}
}

func TestRecordModeKeepsKeychainGated(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Critical: CriticalRecord, DevProfile: true}))
	if _, d := s.GateCheck("security find-identity -v -p codesigning"); d.Action != gateway.Approve {
		t.Errorf("keychain: %+v", d)
	}
}

func TestApproveModeIsUnchanged(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Critical: CriticalApprove}))
	if _, d := s.GateCheck("rm build.log"); d.Action != gateway.Approve || d.Tier != gateway.Critical {
		t.Errorf("approve mode: %+v", d)
	}
}

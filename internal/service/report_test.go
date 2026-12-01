package service

import (
	"context"
	"testing"
	"time"
)

func TestGateReportPerSeat(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", MaxApprovals: 1}))
	dir := t.TempDir()
	for _, c := range []string{"git status", "touch a.tmp", "rm a.tmp", "rm b.tmp", "mkfs.ext4 /dev/sdz"} {
		call := hookCall(t, c, dir)
		call.Seat, call.Role = "worker-test", "worker"
		if _, err := s.Gate(context.Background(), call); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	fails := []HookFailure{{At: now, Harness: "claude-code", Seat: "worker-test", Reason: "x"}, {At: now.Add(-48 * time.Hour), Seat: "worker-test"}}
	rep, err := s.GateReport(now.Add(-time.Hour), now.Add(time.Minute), fails)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Seats) != 1 {
		t.Fatalf("seats %+v", rep.Seats)
	}
	r := rep.Seats[0]
	if r.Seat != "worker-test" || r.Role != "worker" || r.Calls != 5 || r.Sessions != 1 {
		t.Errorf("seat %+v", r)
	}
	if r.Actions["allow"] != 1 || r.Actions["sandbox"] != 1 || r.Actions["approve"] != 1 || r.Actions["deny"] != 2 {
		t.Errorf("actions %v", r.Actions)
	}
	if len(r.Approvals) != 1 || r.Approvals[0].Command != "rm a.tmp" {
		t.Errorf("approvals %+v", r.Approvals)
	}
	if r.BudgetHits != 1 || len(r.Denied) != 1 {
		t.Errorf("budget %d denied %v", r.BudgetHits, r.Denied)
	}
	if r.FailClosed != 1 || len(rep.FailClosed) != 1 {
		t.Errorf("fail-closed %d %v", r.FailClosed, rep.FailClosed)
	}
}

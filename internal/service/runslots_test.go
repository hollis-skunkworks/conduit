package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/store"
)

func seedRun(t *testing.T, s *Service, id, state, principal string, created time.Time) {
	t.Helper()
	r := &store.Run{ID: id, Principal: principal, Command: "echo " + id, State: state, CreatedAt: created}
	if state == store.StateApproved {
		r.ApprovedAt = created
	}
	if err := s.store.InsertRun(r); err != nil {
		t.Fatal(err)
	}
}

// Stale pending and approved runs no longer hold slots: Run expires them before counting,
// with no reaper running (CW-20261211-0002).
func TestRunExpiresStaleRunsBeforeCountingSlots(t *testing.T) {
	s := newSvc(t, WithMaxActive(2), WithApprovalTTL(15*time.Minute))
	old := time.Now().Add(-time.Hour)
	seedRun(t, s, "p-old", store.StatePending, s.principal, old)
	seedRun(t, s, "a-old", store.StateApproved, s.principal, old)
	if _, err := s.Run(context.Background(), RunRequest{Command: "echo hi"}); err != nil {
		t.Fatalf("run refused although both slots were held by dead runs: %v", err)
	}
	for _, id := range []string{"p-old", "a-old"} {
		if r, _ := s.store.GetRun(id); r.State != store.StateExpired {
			t.Errorf("%s: state %s, want expired", id, r.State)
		}
	}
}

func TestPurgeAndActiveRunsAtTheLimit(t *testing.T) {
	s := newSvc(t, WithMaxActive(3), WithApprovalTTL(24*time.Hour))
	now := time.Now()
	seedRun(t, s, "p1", store.StatePending, s.principal, now.Add(-time.Hour))
	seedRun(t, s, "a1", store.StateApproved, s.principal, now.Add(-time.Hour))
	seedRun(t, s, "p2", store.StatePending, s.principal, now.Add(-time.Minute))
	active, err := s.ActiveRuns("")
	if err != nil || len(active) != 3 {
		t.Fatalf("active %d, %v", len(active), err)
	}
	rep, err := s.Purge(context.Background(), PurgeSelect{Stale: true, OlderThan: 10 * time.Minute}, now)
	if err != nil || len(rep.Purged) != 2 {
		t.Fatalf("stale purge %+v, %v", rep, err)
	}
	if r, _ := s.store.GetRun("p2"); r.State != store.StatePending {
		t.Errorf("recent run purged: %s", r.State)
	}
	rep, _ = s.Purge(context.Background(), PurgeSelect{AllPending: true}, now)
	if len(rep.Purged) != 1 {
		t.Fatalf("all-pending %+v", rep)
	}
	if r, _ := s.store.GetRun("a1"); r.State != store.StateCancelled || !strings.HasPrefix(r.Approval, "purged:") {
		t.Errorf("a1 %s approval %q", r.State, r.Approval)
	}
	if _, err := s.Purge(context.Background(), PurgeSelect{}, now); !errors.Is(err, ErrNothingSelected) {
		t.Errorf("empty purge: %v", err)
	}
}

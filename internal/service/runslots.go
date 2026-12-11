package service

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/store"
)

// expireWindow expires approved runs not executed within the approval window and
// pending runs older than it. Reap runs it on a timer under `conduit serve`; Run calls it
// before counting a principal's active runs, so a hook-only installation (no daemon)
// never fills its slots with dead runs (CW-20261211-0002).
func (s *Service) expireWindow(now time.Time) (int, error) {
	n := 0
	cutoff := now.Add(-s.approvalTTL)
	approved, err := s.store.ApprovedBefore(cutoff)
	if err != nil {
		return n, err
	}
	for _, r := range approved {
		if moved, terr := s.store.Transition(r.ID, store.StateApproved, store.StateExpired); terr == nil && moved {
			_ = s.store.UpdateRun(r.ID, store.StateExpired, "", now)
			n++
		}
	}
	pending, err := s.store.ListRuns(store.Filter{State: store.StatePending, Limit: 1000})
	if err != nil {
		return n, err
	}
	for _, r := range pending {
		if r.CreatedAt.Before(cutoff) {
			if moved, terr := s.store.Transition(r.ID, store.StatePending, store.StateExpired); terr == nil && moved {
				_ = s.store.UpdateRun(r.ID, store.StateExpired, "", now)
				n++
			}
		}
	}
	return n, nil
}

// activeStates are the states that hold one of a principal's run slots.
var activeStates = []string{store.StatePending, store.StateApproved, store.StateRunning}

// ActiveRuns lists the runs that hold run slots (pending, approved, running), oldest
// first; principal "" lists every principal's. It records nothing, so it works when a
// principal is at its limit.
func (s *Service) ActiveRuns(principal string) ([]*store.Run, error) {
	var out []*store.Run
	for _, st := range activeStates {
		runs, err := s.store.ListRuns(store.Filter{Principal: principal, State: st, Limit: 1000})
		if err != nil {
			return nil, err
		}
		out = append(out, runs...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// PurgeSelect chooses which active runs a purge clears.
type PurgeSelect struct {
	IDs        []string      // these runs (id or unique prefix)
	Stale      bool          // pending or approved runs older than OlderThan
	OlderThan  time.Duration // default 10m
	AllPending bool          // every pending run
	Principal  string        // limit Stale/AllPending to one principal ("" = all)
}

// PurgeReport says what a purge did.
type PurgeReport struct {
	Purged  []string          // run ids moved to the canceled state
	Skipped map[string]string // run id -> why it was left alone
}

// ErrNothingSelected is a purge with no ids and no selector.
var ErrNothingSelected = errors.New("purge: give run ids, --stale or --all-pending")

// Purge moves pending and approved runs to the canceled state, freeing their slots. The run
// record keeps who purged it and when (approval "purged:<by>"). A running run is left
// alone: `conduit cancel <id>` stops it. Like ActiveRuns it works at the limit.
func (s *Service) Purge(ctx context.Context, sel PurgeSelect, now time.Time) (PurgeReport, error) {
	rep := PurgeReport{Skipped: map[string]string{}}
	var targets []*store.Run
	for _, id := range sel.IDs {
		r, err := s.Get(id)
		if err != nil {
			rep.Skipped[id] = err.Error()
			continue
		}
		targets = append(targets, r)
	}
	if sel.Stale || sel.AllPending {
		older := sel.OlderThan
		if older <= 0 {
			older = 10 * time.Minute
		}
		active, err := s.ActiveRuns(sel.Principal)
		if err != nil {
			return rep, err
		}
		for _, r := range active {
			switch {
			case sel.AllPending && r.State == store.StatePending:
				targets = append(targets, r)
			case sel.Stale && (r.State == store.StatePending || r.State == store.StateApproved) && now.Sub(r.CreatedAt) >= older:
				targets = append(targets, r)
			}
		}
	}
	if len(sel.IDs) == 0 && !sel.Stale && !sel.AllPending {
		return rep, ErrNothingSelected
	}
	by := s.principalOf(ctx)
	seen := map[string]bool{}
	for _, r := range targets {
		if seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		if r.Legacy {
			rep.Skipped[r.ID] = "legacy run"
			continue
		}
		if r.State != store.StatePending && r.State != store.StateApproved {
			rep.Skipped[r.ID] = fmt.Sprintf("state %s (a running run is stopped with conduit cancel)", r.State)
			continue
		}
		moved, err := s.store.Transition(r.ID, r.State, store.StateCancelled)
		if err != nil || !moved {
			rep.Skipped[r.ID] = "changed state meanwhile"
			continue
		}
		_ = s.store.UpdateRun(r.ID, store.StateCancelled, "purged:"+by, now)
		rep.Purged = append(rep.Purged, r.ID)
	}
	return rep, nil
}

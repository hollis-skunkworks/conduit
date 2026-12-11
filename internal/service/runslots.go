package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/gatecrasher"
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

// Run-slot reports (CW-20261211-0002): every gateway, hook-only ones included, tells
// Gatecrasher which runs hold its slots, over the producer key it already holds, and applies
// the purges the owner asked for there. A forwarding machine reports from `conduit sync`
// (its timer), `conduit serve` from its minute loop. Nothing listens on the gateway: an order
// waits in Gatecrasher until the next report picks it up.

// maxReportedRuns bounds one report.
const maxReportedRuns = 500

var purgeBy = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@/-]{0,99}$`)

// RunSlotsResult says what one report did.
type RunSlotsResult struct {
	Node   string `json:"node"`
	Active int    `json:"active"`
	Orders int    `json:"orders"`
	Purged int    `json:"purged"`
	Error  string `json:"error,omitempty"`
}

// runSlotNode names this machine in reports: gatecrasher.node, else forward.node, else the
// host name.
func (s *Service) runSlotNode() string {
	g := s.gateway()
	for _, n := range []string{g.Node, nodeOf(g.Forward)} {
		if nodeName.MatchString(n) {
			return n
		}
	}
	h, _ := os.Hostname()
	h = strings.ToLower(strings.SplitN(h, ".", 2)[0])
	if nodeName.MatchString(h) {
		return h
	}
	return "conduit"
}

func nodeOf(f *Forwarder) string {
	if f == nil {
		return ""
	}
	return f.Node
}

// ReportRunSlots reports this machine's active runs to Gatecrasher, applies the purge orders
// it answers with, and reports again with their results and the runs that are left.
func (s *Service) ReportRunSlots(ctx context.Context, now time.Time) (RunSlotsResult, error) {
	res := RunSlotsResult{Node: s.runSlotNode()}
	g := s.gateway()
	if s.store == nil || !g.Gate.Configured() {
		return res, errors.New("gatecrasher is not configured (conduit.gateway.gatecrasher)")
	}
	if _, err := s.expireWindow(now); err != nil {
		return res, err
	}
	var results []gatecrasher.PurgeResult
	for round := range 2 {
		rep, err := s.runSlotReport(res.Node, now, results)
		if err != nil {
			return res, err
		}
		res.Active = len(rep.Runs)
		gt := g.GateTimeout
		if gt <= 0 {
			gt = 20 * time.Second
		}
		tctx, cancel := context.WithTimeout(ctx, gt)
		ans, err := g.Gate.ReportRunSlots(tctx, rep)
		cancel()
		if err != nil {
			return res, err
		}
		if round == 1 || len(ans.Purges) == 0 {
			break
		}
		results = results[:0]
		for _, o := range ans.Purges {
			r := s.applyPurgeOrder(ctx, o, now)
			res.Orders++
			res.Purged += len(r.Purged)
			results = append(results, r)
		}
	}
	return res, nil
}

func (s *Service) runSlotReport(node string, now time.Time, results []gatecrasher.PurgeResult) (gatecrasher.RunSlotReport, error) {
	rep := gatecrasher.RunSlotReport{Node: node, At: now.UTC(), MaxActive: s.maxActive, ApprovalTTLSeconds: int64(s.approvalTTL / time.Second),
		Runs: []gatecrasher.RunSlot{}, Results: results}
	runs, err := s.ActiveRuns("")
	if err != nil {
		return rep, err
	}
	for _, r := range runs {
		if len(rep.Runs) == maxReportedRuns {
			break
		}
		rep.Runs = append(rep.Runs, gatecrasher.RunSlot{ID: r.ID, Principal: s.text(r.Principal, 200), State: r.State,
			CreatedAt: r.CreatedAt.UTC(), Command: s.text(strings.ReplaceAll(r.Command, "\n", " "), 300)})
	}
	return rep, nil
}

// applyPurgeOrder runs one order through Purge, recorded as purged by the owner who asked.
func (s *Service) applyPurgeOrder(ctx context.Context, o gatecrasher.PurgeOrder, now time.Time) gatecrasher.PurgeResult {
	out := gatecrasher.PurgeResult{ID: o.ID, Purged: []string{}}
	by := "gatecrasher"
	if purgeBy.MatchString(o.By) {
		by = o.By
	}
	sel := PurgeSelect{IDs: o.RunIDs, Stale: o.Stale, OlderThan: time.Duration(o.OlderThanSeconds) * time.Second, AllPending: o.AllPending, Principal: o.Principal}
	for _, id := range sel.IDs {
		if len(id) < 8 { // whole ids only: a short prefix could match another run
			out.Error = "run ids must be whole"
			return out
		}
	}
	rep, err := s.Purge(As(ctx, by), sel, now)
	if err != nil {
		out.Error = s.text(err.Error(), 200)
		return out
	}
	out.Purged = append(out.Purged, rep.Purged...)
	if len(rep.Skipped) > 0 {
		out.Skipped = rep.Skipped
	}
	return out
}

// RunRunSlotLoop reports run slots every minute until ctx ends, for `conduit serve`. A
// forwarding machine reports from `conduit sync` instead, so this does nothing there.
func (s *Service) RunRunSlotLoop(ctx context.Context, logf func(string, ...any)) {
	if s.forwarding() || !s.gateway().Gate.Configured() || s.store == nil {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	failing := false
	for {
		res, err := s.ReportRunSlots(ctx, time.Now())
		switch {
		case err != nil && !failing && logf != nil:
			logf("conduit: run-slot report failed: %v", err)
		case err == nil && res.Purged > 0 && logf != nil:
			logf("conduit: purged %d run(s) on %d Gatecrasher order(s)", res.Purged, res.Orders)
		}
		failing = err != nil
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

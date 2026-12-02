package service

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/gateway"
)

// BudgetReason marks a gate event the per-session approval budget refused.
const BudgetReason = "approval budget: the session reached its approval limit"

// HookFailure is one hook failure as `conduit hook` notes it in the data directory
// (hook-failures.jsonl): a fail-closed answer (the call was blocked because the gateway
// could not decide) or a record error (an outcome or write was not recorded). Imported
// into the hook_failures table, forwarded like the gate records, and reported per seat.
type HookFailure struct {
	ID         string    `json:"id,omitempty"`
	At         time.Time `json:"at"`
	Harness    string    `json:"harness"`
	Seat       string    `json:"seat,omitempty"`
	AgentLabel string    `json:"agent,omitempty"`
	Kind       string    `json:"kind,omitempty"` // fail_closed (default) | record_error
	Class      string    `json:"class,omitempty"`
	Reason     string    `json:"reason"`
}

// ReportApproval is one critical command a seat sent to the owner.
type ReportApproval struct {
	At      time.Time `json:"at"`
	Harness string    `json:"harness"`
	Command string    `json:"command"` // redacted, shortened
	Run     string    `json:"run,omitempty"`
	State   string    `json:"state,omitempty"` // the run's state: pending, done, rejected, delegated, ...
}

// SeatReport is one seat's gateway traffic in a report window.
type SeatReport struct {
	Seat string `json:"seat"`
	// Manual marks the owner's own sessions (seat manual/<machine>), forwarded from the
	// machine named in Nodes; Agents counts calls per agent label (human-driven:<harness>).
	Manual     bool             `json:"manual,omitempty"`
	Nodes      []string         `json:"nodes,omitempty"`
	Agents     map[string]int   `json:"agents,omitempty"`
	Role       string           `json:"role,omitempty"`
	Calls      int              `json:"calls"`
	Sessions   int              `json:"sessions"`
	Harnesses  map[string]int   `json:"harnesses"`
	Actions    map[string]int   `json:"actions"` // allow, sandbox, approve, deny, split
	Approvals  []ReportApproval `json:"approvals"`
	BudgetHits int              `json:"budget_hits"`
	Denied     []string         `json:"denied"` // policy denies: the rule reasons
	Failed     int              `json:"failed"` // calls whose outcome reported a failure
	Violations map[string]int   `json:"violations"`
	FailClosed int              `json:"fail_closed"`
	// HookErrors counts outcomes or writes a hook could not record (the call itself went on).
	HookErrors int `json:"hook_errors"`
}

// GateReport summarizes the gateway per seat over [From, To).
type GateReport struct {
	From       time.Time     `json:"from"`
	To         time.Time     `json:"to"`
	Seats      []*SeatReport `json:"seats"`
	FailClosed []HookFailure `json:"fail_closed"`
}

// GateReport reduces the gate events in [from, to) per seat (events without a
// seat are grouped as "(unplanted)"), adding the fail-closed hook answers.
func (s *Service) GateReport(from, to time.Time, failures []HookFailure) (*GateReport, error) {
	if s.store == nil {
		return nil, ErrNoBlobs
	}
	events, err := s.store.GateEvents(from, 0)
	if err != nil {
		return nil, err
	}
	seats := map[string]*SeatReport{}
	seat := func(name string) *SeatReport {
		if name == "" {
			name = "(unplanted)"
		}
		r := seats[name]
		if r == nil {
			r = &SeatReport{Seat: name, Harnesses: map[string]int{}, Actions: map[string]int{}, Violations: map[string]int{},
				Approvals: []ReportApproval{}, Denied: []string{}, Manual: strings.HasPrefix(name, ManualSeatPrefix), Agents: map[string]int{}}
			seats[name] = r
		}
		return r
	}
	sessions := map[string]map[string]bool{}
	for _, e := range events {
		if !e.At.Before(to) {
			break
		}
		r := seat(e.Seat)
		if r.Role == "" {
			r.Role = e.Role
		}
		r.Calls++
		r.Harnesses[e.Harness]++
		if e.AgentLabel != "" {
			r.Agents[e.AgentLabel]++
		}
		if e.Node != "" && !slices.Contains(r.Nodes, e.Node) {
			r.Nodes = append(r.Nodes, e.Node)
		}
		r.Actions[e.Action]++
		if sessions[r.Seat] == nil {
			sessions[r.Seat] = map[string]bool{}
		}
		sessions[r.Seat][e.Harness+":"+e.Session] = true
		var reasons []string
		_ = json.Unmarshal([]byte(e.Reasons), &reasons)
		switch e.Action {
		case string(gateway.Approve):
			a := ReportApproval{At: e.At, Harness: e.Harness, Command: shorten(e.Command, 120), Run: e.RunID}
			if e.RunID != "" {
				if run, gerr := s.store.GetRun(e.RunID); gerr == nil && e.Node == "" {
					a.State = run.State
				} else if e.Node != "" {
					a.State = e.RunState // forwarded: the state the machine last reported
				}
			}
			r.Approvals = append(r.Approvals, a)
		case string(gateway.Deny):
			budget := false
			for _, x := range reasons {
				if x == BudgetReason {
					budget = true
				}
			}
			if budget {
				r.BudgetHits++
			} else {
				r.Denied = append(r.Denied, shorten(strings.Join(reasons, "; "), 160))
			}
		}
		if e.Outcome != "" {
			var o gateway.Outcome
			if json.Unmarshal([]byte(e.Outcome), &o) == nil {
				if o.Failed {
					r.Failed++
				}
				for k, n := range o.Violations {
					r.Violations[k] += n
				}
			}
		}
	}
	// The data directory's log is imported first (idempotent), so the table holds this
	// machine's failures and the ones other machines forwarded.
	s.ImportHookFailures(failures)
	var kept []HookFailure
	rows, err := s.store.HookFailures(from, to)
	if err != nil {
		return nil, err
	}
	for _, h := range rows {
		if h.Kind == HookRecordError {
			seat(h.Seat).HookErrors++
			continue
		}
		kept = append(kept, HookFailure{ID: h.ID, At: h.At, Harness: h.Harness, Seat: h.Seat, AgentLabel: h.AgentLabel, Kind: h.Kind, Class: h.Class, Reason: h.Reason})
		seat(h.Seat).FailClosed++
	}
	if kept == nil {
		kept = []HookFailure{}
	}
	rep := &GateReport{From: from, To: to, FailClosed: kept, Seats: []*SeatReport{}}
	for name, r := range seats {
		r.Sessions = len(sessions[name])
		rep.Seats = append(rep.Seats, r)
	}
	sort.Slice(rep.Seats, func(i, j int) bool { return rep.Seats[i].Seat < rep.Seats[j].Seat })
	return rep, nil
}

func shorten(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

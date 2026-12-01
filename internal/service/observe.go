package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/registry"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

// Observations reduces the gate events in [from, to) and the runs they became
// to per-tool aggregates. A run's outcome (exit class, sandbox violations) is
// counted for every tool in its command.
func (s *Service) Observations(from, to time.Time) (map[string]*registry.Aggregate, error) {
	if s.store == nil {
		return nil, ErrNoBlobs
	}
	events, err := s.store.GateEvents(from, 0)
	if err != nil {
		return nil, err
	}
	out := map[string]*registry.Aggregate{}
	for _, e := range events {
		if !e.At.Before(to) {
			break
		}
		var run *store.Run
		if e.RunID != "" {
			run, _ = s.store.GetRun(e.RunID)
		}
		var tools []string
		_ = json.Unmarshal([]byte(e.Tools), &tools)
		// Flag names come from the stored (redacted) command; values are never kept.
		p := cmdparse.Parse(e.Command)
		for _, tool := range tools {
			a := out[tool]
			if a == nil {
				a = registry.NewAggregate(tool)
				out[tool] = a
			}
			a.Calls++
			if e.Session != "" {
				a.Sessions[e.Session] = true
			}
			if a.FirstSeen.IsZero() || e.At.Before(a.FirstSeen) {
				a.FirstSeen = e.At
			}
			if e.At.After(a.LastSeen) {
				a.LastSeen = e.At
			}
			if e.Tool != "" {
				a.Names[e.Tool] = true
			}
			if e.Harness != "" {
				a.Harnesses[e.Harness]++
			}
			if e.Agent != "" {
				a.Agents[e.Agent]++
			}
			for i := range p.Segments {
				if p.Segments[i].Tool != tool {
					continue
				}
				for _, f := range p.Segments[i].Flags {
					if name, _, _ := strings.Cut(f, "="); len(name) <= 64 {
						a.Flags[name]++
					}
				}
				if p.Segments[i].Has("sudo") {
					a.Signals["privileged"]++
				}
			}
			a.Verdicts[e.Action]++
			a.Tiers[e.Tier]++
			if e.Sandbox != "" {
				a.Sandboxes[e.Sandbox]++
			}
			if e.Action == "deny" {
				a.Errors++
			}
			if run != nil && len(run.Attempts) == 0 && strings.HasPrefix(run.Approval, "gatecrasher:") {
				a.Approved++
			}
			if run == nil || len(run.Attempts) == 0 {
				// The harness ran it (harness boundary, or a ground call): its post-tool outcome.
				var o gateway.Outcome
				if e.Outcome != "" && json.Unmarshal([]byte(e.Outcome), &o) == nil {
					switch {
					case o.Unknown:
						a.Exits["unknown"]++
					case o.Failed:
						a.Exits["failed"]++
						a.Errors++
					default:
						a.Exits["ok"]++
					}
					for k, n := range o.Violations {
						a.Violations[k] += int64(n)
						if sig := registry.SignalOf(k); sig != "" {
							a.Signals[sig] += int64(n)
						}
					}
				}
				continue
			}
			last := run.Attempts[len(run.Attempts)-1]
			if strings.HasPrefix(run.Approval, "gatecrasher:") || run.Approval == "person" {
				a.Approved++
			}
			a.Exits[last.Class]++
			if last.Class != "ok" {
				a.Errors++
			}
			var vio map[string]int64
			_ = json.Unmarshal([]byte(last.Violations), &vio)
			for k, n := range vio {
				a.Violations[k] += n
				if sig := registry.SignalOf(k); sig != "" {
					a.Signals[sig] += n
				}
			}
		}
	}
	return out, nil
}

// PublishResult says what a publication did.
type PublishResult struct {
	Sent    int      `json:"sent"`
	Unknown []string `json:"unknown,omitempty"` // tools the Registry has no record of yet
	Failed  []string `json:"failed,omitempty"`
}

// PublishObservations sends one tool_observation/1 per tool seen in the window.
func (s *Service) PublishObservations(ctx context.Context, c registry.Client, from, to time.Time, withGateway bool) (PublishResult, error) {
	var res PublishResult
	aggs, err := s.Observations(from, to)
	if err != nil {
		return res, err
	}
	for tool, a := range aggs {
		err := c.Observe(ctx, a.Observation(from, to, withGateway))
		switch {
		case err == nil:
			res.Sent++
		case errors.Is(err, registry.ErrUnknownTool):
			res.Unknown = append(res.Unknown, tool)
		default:
			res.Failed = append(res.Failed, tool+": "+s.text(err.Error(), 200))
		}
	}
	return res, nil
}

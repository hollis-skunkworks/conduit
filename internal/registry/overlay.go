package registry

import (
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
)

// Registry states of a segment, as recorded with each gateway decision.
const (
	StateReviewed     = "reviewed"      // a reviewed classification for the current definition was applied
	StateProposed     = "proposed"      // only a proposal exists: recorded, not applied
	StateUnreviewed   = "unreviewed"    // a record with no applicable classification
	StateHashMismatch = "hash_mismatch" // reviewed for another definition: not applied
	StateUnknown      = "unknown"       // no record: a draft is wanted
	StateArchived     = "archived"
	StateStale        = "stale" // the snapshot is too old to apply
	StateNone         = "none"  // no snapshot configured
	StateNoIdentity   = "no_identity"
)

// SegmentView is what the overlay says about one segment.
type SegmentView struct {
	Tool  string `json:"tool,omitempty"`
	State string `json:"registry"`
	// Tier is the reviewed approval_tier (with matching rules applied), "" when none applies.
	Tier string `json:"registry_tier,omitempty"`
	// ExecOnly is true when the reviewed classification is critical only because it
	// executes code (no destructive effect, spend or secret writes).
	ExecOnly bool `json:"exec_only,omitempty"`
}

// MapEffect maps a classification/2 effect onto Conduit's effect classes.
// Spend has no Conduit class and is rated destructive so it is never auto-run.
func MapEffect(e string) (cmdparse.Effect, bool) {
	switch e {
	case "read":
		return cmdparse.EffectRead, true
	case "write":
		return cmdparse.EffectWrite, true
	case "network":
		return cmdparse.EffectNetwork, true
	case "exec":
		return cmdparse.EffectExec, true
	case "destructive", "spend":
		return cmdparse.EffectDestructive, true
	}
	return "", false
}

var tierRank = map[string]int{"": 0, "ground": 1, "elevated": 2, "critical": 3}

func maxTier(a, b string) string {
	if tierRank[b] > tierRank[a] {
		return b
	}
	return a
}

// Overlay applies the snapshot to a parsed command, in place, and returns a view
// per segment (same order). Only a reviewed classification for the current
// definition changes an effect:
//
//   - it replaces the table's rating of the binary and subcommand;
//   - a raise the table made from flags, redirects or scripts (git push --force,
//     sed -i, > file) is kept when it is higher;
//   - a matching flag rule can only raise it.
//
// The policy's built-in deny floor is decided on the parsed structure, not on
// effects, so nothing here can loosen it.
func Overlay(p *cmdparse.Parsed, s *Snapshot, now time.Time) []SegmentView {
	out := make([]SegmentView, len(p.Segments))
	stale := s != nil && s.Stale(now)
	for i := range p.Segments {
		seg := &p.Segments[i]
		v := SegmentView{Tool: seg.Tool}
		switch {
		case seg.Tool == "":
			v.State = StateNoIdentity
		case s == nil:
			v.State = StateNone
		case stale:
			v.State = StateStale
		default:
			v.State, v.Tier, v.ExecOnly = apply(seg, s.Entries)
		}
		out[i] = v
	}
	p.Recompute()
	return out
}

func apply(seg *cmdparse.Segment, entries map[string]Entry) (state, tier string, execOnly bool) {
	e, ok := entries[seg.Tool]
	switch {
	case !ok:
		return StateUnknown, "", false
	case e.Lifecycle == "archived" || e.Lifecycle == "deleted":
		return StateArchived, "", false
	case e.State == StateReviewed && !e.HashOK:
		return StateHashMismatch, "", false
	case e.Effective == nil:
		if e.Proposed != nil {
			return StateProposed, "", false
		}
		return StateUnreviewed, "", false
	}
	c := e.Effective
	reg, known := MapEffect(c.Effect)
	if !known {
		return StateUnreviewed, "", false
	}
	base, tableKnows := cmdparse.TableEffect(seg.Bin, seg.Sub)
	raised := seg.Effect != cmdparse.EffectUnknown && (!tableKnows || seg.Effect.Rank() > base.Rank())
	eff := reg
	if raised {
		eff = cmdparse.MaxEffect(eff, seg.Effect)
	}
	tier = c.ApprovalTier
	sig := strings.TrimPrefix(seg.Tool, cmdparse.ToolPrefix)
	for _, r := range c.Rules {
		if !ruleMatches(r, sig, seg) {
			continue
		}
		if re, ok := MapEffect(r.Set.Effect); ok {
			eff = cmdparse.MaxEffect(eff, re)
		}
		tier = maxTier(tier, r.Set.ApprovalTier)
	}
	if eff.Rank() > reg.Rank() && eff == seg.Effect {
		seg.EffectSource = "table"
	} else {
		seg.EffectSource = "registry"
	}
	seg.Effect = eff
	execOnly = tier == "critical" && eff == cmdparse.EffectExec &&
		c.SecretAccess != "writes" && (c.Spend == "" || c.Spend == "none") && (c.Destructive == nil || !*c.Destructive)
	return StateReviewed, tier, execOnly
}

// ruleMatches evaluates a rule's subcommand and flag conditions. A rule with an
// argument pattern is not evaluated here (Conduit does not match argument values
// against Registry patterns yet) and so never applies.
func ruleMatches(r Rule, sig string, seg *cmdparse.Segment) bool {
	if r.When.Argument != "" || r.When.Pattern != "" {
		return false
	}
	if r.When.Subcommand != "" && r.When.Subcommand != sig {
		return false
	}
	if len(r.When.FlagsAny) == 0 {
		return r.When.Subcommand != ""
	}
	for _, want := range r.When.FlagsAny {
		for _, f := range seg.Flags {
			if f == want || strings.HasPrefix(f, want+"=") {
				return true
			}
			// combined short flags: -rf holds -f
			if len(want) == 2 && want[0] == '-' && want[1] != '-' && len(f) > 2 && f[0] == '-' && f[1] != '-' && strings.ContainsRune(f[1:], rune(want[1])) {
				return true
			}
		}
	}
	return false
}

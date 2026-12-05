package registry

import (
	"errors"
	"regexp"
	"strings"
	"sync"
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
	// Tier is the reviewed approval_tier, for the record. It does not set the runtime
	// tier: that comes from effects (owner decision, CW-20261201-0037).
	Tier string `json:"registry_tier,omitempty"`
	// Rules are the ids of the Registry flag rules this invocation matched.
	Rules []string `json:"rules,omitempty"`
	// SecretWrite is true when the reviewed, unconditional classification writes secrets.
	SecretWrite bool `json:"secret_write,omitempty"`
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
			v.State, v.Tier, v.Rules, v.SecretWrite = apply(seg, s.Entries)
		}
		out[i] = v
	}
	p.Recompute()
	return out
}

func apply(seg *cmdparse.Segment, entries map[string]Entry) (state, tier string, rules []string, secretWrite bool) {
	e, ok := entries[seg.Tool]
	switch {
	case !ok:
		return StateUnknown, "", nil, false
	case e.Lifecycle == "archived" || e.Lifecycle == "deleted":
		return StateArchived, "", nil, false
	case e.State == StateReviewed && !e.HashOK:
		return StateHashMismatch, "", nil, false
	case e.Effective == nil:
		if e.Proposed != nil {
			return StateProposed, "", nil, false
		}
		return StateUnreviewed, "", nil, false
	}
	c := e.Effective
	if ge, ok := cmdparse.GHVerbEffect(seg); ok && seg.Effect == ge {
		// A known verb (a read, or gh repo clone) of a command group the Registry rates as
		// a whole (its worst case is gh repo delete): the built-in, per-verb rating stands,
		// and the group's secret-writing mark does not apply.
		seg.EffectSource = "table"
		return StateReviewed, "", nil, false
	}
	reg, known := MapEffect(c.Effect)
	if !known {
		return StateUnreviewed, "", nil, false
	}
	// An input-dependent classification states the worst case over all flags and
	// arguments. For a binary Conduit rates itself, its per-invocation, flag-aware
	// rating decides; the Registry's effect fills in for what Conduit does not know,
	// and matched Registry flag rules raise it (owner decision, CW-20261201-0037).
	_, tableKnows := cmdparse.TableEffect(seg.Bin, seg.Sub)
	inputDependent := c.InputDependent || len(c.Rules) > 0
	eff := reg
	seg.EffectSource = "registry"
	if inputDependent && tableKnows && seg.Effect != cmdparse.EffectUnknown {
		eff, seg.EffectSource = seg.Effect, "table"
	} else if seg.Effect != cmdparse.EffectUnknown {
		// a reviewed, unconditional effect replaces the table's rating of the binary;
		// a raise from this invocation's flags, redirects or scripts stays when higher
		base, _ := cmdparse.TableEffect(seg.Bin, seg.Sub)
		if seg.Effect.Rank() > base.Rank() {
			eff = cmdparse.MaxEffect(eff, seg.Effect)
		}
	}
	sig := strings.TrimPrefix(seg.Tool, cmdparse.ToolPrefix)
	for _, r := range c.Rules {
		if !ruleMatches(r, sig, seg) {
			continue
		}
		if re, ok := MapEffect(r.Set.Effect); ok && re.Rank() > eff.Rank() {
			eff, seg.EffectSource = re, "registry-rule"
		}
		rules = append(rules, r.ID)
	}
	seg.Effect = eff
	return StateReviewed, c.ApprovalTier, rules, c.SecretAccess == "writes" && !inputDependent
}

// ruleMatches evaluates a rule's conditions: subcommand, flags_any, and the argv
// pattern (when.argument "argv" + when.pattern: a Go regex any positional argument
// may match, shared-services classifier 0.4.0). Other argument conditions are not
// evaluated and never match, so they cannot loosen anything.
func ruleMatches(r Rule, sig string, seg *cmdparse.Segment) bool {
	if r.When.Argument != "" || r.When.Pattern != "" {
		if r.When.Argument != "argv" || r.When.Pattern == "" {
			return false
		}
		if r.When.Subcommand != "" && r.When.Subcommand != sig {
			return false
		}
		re, err := compilePattern(r.When.Pattern)
		if err != nil {
			return false
		}
		matched := false
		for _, a := range seg.Positional() {
			if re.MatchString(a) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
		if len(r.When.FlagsAny) == 0 {
			return true
		}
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

var errPatternTooLong = errors.New("registry rule pattern too long")

var (
	patMu    sync.Mutex
	patCache = map[string]*regexp.Regexp{}
)

// compilePattern compiles a Registry rule pattern once (bounded: patterns over 512
// bytes are refused).
func compilePattern(p string) (*regexp.Regexp, error) {
	patMu.Lock()
	defer patMu.Unlock()
	if re, ok := patCache[p]; ok {
		return re, nil
	}
	if len(p) > 512 {
		return nil, errPatternTooLong
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, err
	}
	patCache[p] = re
	return re, nil
}

// Package gateway turns Conduit's parse, policy and Registry view of a command
// into a tier and an action, and speaks each coding harness's hook protocol.
//
//	ground    allow and record
//	elevated  run through `conduit run` in a sandbox, recorded
//	critical  hold for the owner's approval (Gatecrasher), or deny
//	deny      the policy's hard floor or a deny rule: never runs
//
// It decides only; the service records and executes.
package gateway

import (
	"slices"
	"strings"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
	"github.com/hollis-labs/tools/conduit/internal/cmdrun"
	"github.com/hollis-labs/tools/conduit/internal/policy"
	"github.com/hollis-labs/tools/conduit/internal/registry"
)

// Tier is the Registry approval tier vocabulary.
type Tier string

// Tiers.
const (
	Ground   Tier = "ground"
	Elevated Tier = "elevated"
	Critical Tier = "critical"
)

var tierRank = map[Tier]int{"": 0, Ground: 1, Elevated: 2, Critical: 3}

func maxTier(a, b Tier) Tier {
	if tierRank[b] > tierRank[a] {
		return b
	}
	return a
}

// Action is what happens to the call.
type Action string

// Actions.
const (
	Allow   Action = "allow"   // run as the agent wrote it, recorded
	Sandbox Action = "sandbox" // run through conduit run in the named sandbox profile
	Approve Action = "approve" // held for the owner's approval
	Deny    Action = "deny"    // never runs
	// Split: a compound line whose critical statement must be run on its own; refused
	// without an approval request.
	Split Action = "split"
)

// Decision is the gateway's answer for one command.
type Decision struct {
	Action  Action                 `json:"action"`
	Tier    Tier                   `json:"tier"`
	Sandbox string                 `json:"sandbox,omitempty"` // the profile a sandbox or approve action runs under
	Effect  cmdparse.Effect        `json:"effect"`
	Verdict policy.Verdict         `json:"verdict"` // the policy's own verdict
	Reasons []string               `json:"reasons"`
	Tools   []string               `json:"tools,omitempty"`
	Views   []registry.SegmentView `json:"registry,omitempty"`
	// Unknown lists tools the Registry has no record of: a draft is wanted.
	Unknown []string `json:"unknown,omitempty"`
	// Segments is the per-segment evaluation, in command order.
	Segments []SegmentDecision `json:"segments,omitempty"`
	// Split is set when a compound line mixes a critical statement with others: the
	// statements, and which of them need approval. The line is refused without asking
	// anyone, so the agent can run the rest without waiting (CW-20261201-0037).
	Split []Statement `json:"split,omitempty"`
	// RunAlone are segments an owner rule runs outside the sandbox (sandbox: none) that this
	// line confines anyway, because other segments in it must stay confined. Run on their
	// own they run unconfined; inside the sandbox they usually fail (~/.ssh, the Keychain).
	RunAlone []string `json:"run_alone,omitempty"`
}

// SegmentDecision is one simple command's evaluation.
type SegmentDecision struct {
	Text   string          `json:"text"`
	Tool   string          `json:"tool,omitempty"`
	Effect cmdparse.Effect `json:"effect"`
	Tier   Tier            `json:"tier"`
	Why    string          `json:"why,omitempty"`
	Stmt   int             `json:"stmt"` // which top-level statement it belongs to
}

// Statement is a top-level command of a line (split on ;, && and ||; a pipeline
// stays one statement).
type Statement struct {
	Text     string `json:"text"`
	Tier     Tier   `json:"tier"`
	Critical bool   `json:"critical"`
}

// baselineRules are the policy's generic rule ids; a reason with any other rule
// id came from the operator's policy file.
var baselineRules = map[string]bool{
	"": true, "baseline-read": true, "opaque": true, "unknown-binary": true, "dynamic-arg": true, "sudo": true,
	"env-sensitive": true, "embedded-substitution": true, "path-command": true, "flag-exec": true, "parse-error": true,
}

// Decide routes a parsed command. views is the Registry overlay (same order as
// the segments; nil when there is no Registry view).
func Decide(p *cmdparse.Parsed, d policy.Decision, views []registry.SegmentView) Decision {
	out := Decision{Effect: p.Effect, Verdict: d.Verdict, Views: views}
	for _, r := range d.Reasons {
		if r.Why != "" {
			out.Reasons = append(out.Reasons, string(r.Verdict)+" "+orDash(r.Rule)+": "+r.Why)
		}
	}
	for i, v := range views {
		if v.Tool != "" && !slices.Contains(out.Tools, v.Tool) {
			out.Tools = append(out.Tools, v.Tool)
		}
		if v.State == registry.StateUnknown && !slices.Contains(out.Unknown, v.Tool) {
			out.Unknown = append(out.Unknown, v.Tool)
		}
		_ = i
	}
	if views == nil {
		for i := range p.Segments {
			if t := p.Segments[i].Tool; t != "" && !slices.Contains(out.Tools, t) {
				out.Tools = append(out.Tools, t)
			}
		}
	}
	if d.Verdict == policy.Deny {
		out.Action, out.Tier = Deny, Critical
		return out
	}
	if p.Err != "" || len(p.Segments) == 0 && p.Opaque {
		// Nothing to attest: confine it like an unknown program.
		out.Action, out.Tier, out.Sandbox = Sandbox, Elevated, cmdrun.SandboxWorkspace
		out.Reasons = append(out.Reasons, "elevated: the command did not parse; it runs confined")
		return out
	}

	operatorAsk := map[string]bool{}
	operatorAllow := map[string]bool{}
	for _, r := range d.Reasons {
		if baselineRules[r.Rule] || strings.HasPrefix(r.Rule, "effect-") || strings.HasPrefix(r.Rule, "deny-") {
			continue
		}
		switch r.Verdict {
		case policy.Ask:
			operatorAsk[r.Segment] = true
		case policy.Allow:
			operatorAllow[r.Segment] = true
		case policy.Deny: // decided above: a deny never reaches here
		}
	}

	tier := Ground
	stmt := 0
	needWrite, needNet := false, false
	for i := range p.Segments {
		s := &p.Segments[i]
		var v registry.SegmentView
		if i < len(views) {
			v = views[i]
		}
		t, why := segmentTier(s, v)
		switch {
		case operatorAsk[s.Raw]:
			t, why = Critical, "the policy asks for approval"
		case operatorAllow[s.Raw] && t != Critical:
			t, why = Ground, "allowed by the policy"
		}
		if why != "" && t != Ground {
			out.Reasons = append(out.Reasons, string(t)+": "+oneLine(s.Raw)+": "+why)
		}
		if s.Depth == 0 && i > 0 && (s.Op == ";" || s.Op == "&&" || s.Op == "||" || s.Op == "&") {
			stmt++
		}
		out.Segments = append(out.Segments, SegmentDecision{Text: strings.TrimRight(oneLine(s.Raw), " ;&|"), Tool: s.Tool, Effect: s.Effect, Tier: t, Why: why, Stmt: stmt})
		tier = maxTier(tier, t)
		if base, ok := cmdparse.TableEffect(s.Bin, s.Sub); ok && base == cmdparse.EffectNetwork {
			needNet = true // git push --force is destructive, and still a network call
		}
		switch s.Effect {
		case cmdparse.EffectNetwork:
			needNet, needWrite = true, true
		case cmdparse.EffectWrite, cmdparse.EffectExec, cmdparse.EffectUnknown, cmdparse.EffectDestructive:
			needWrite = true
		case cmdparse.EffectNone, cmdparse.EffectRead:
		}
		if s.Opaque || len(s.Redirects) > 0 {
			needWrite = needWrite || s.Opaque || writesRedirect(s)
		}
	}
	profile := cmdrun.SandboxRO
	switch {
	case needNet:
		profile = cmdrun.SandboxWorkspaceNet
	case needWrite:
		profile = cmdrun.SandboxWorkspace
	}
	if d.Sandbox != "" && d.Sandbox != cmdrun.SandboxNone {
		profile = cmdrun.Stricter(profile, d.Sandbox)
	}
	out.Tier = tier
	// How per-segment sandbox needs combine: a line runs unconfined only when every segment
	// is unconfined on its own terms, that is a known local read (ground by its own
	// effect) or a command an owner rule allows with sandbox: none. One segment that needs
	// confinement (a write, a build, an unknown program, an unattested construct) confines
	// the whole line; the owner-rule segments are then named (RunAlone, see MarkRunAlone)
	// so the agent can run them alone instead of watching them fail inside the sandbox.
	switch tier {
	case Ground:
		out.Action = Allow
		if d.Sandbox != "" && d.Sandbox != cmdrun.SandboxNone {
			// an operator rule obliges a sandbox even for this read
			out.Action, out.Sandbox = Sandbox, profile
		}
	case Elevated:
		out.Action, out.Sandbox = Sandbox, profile
		if d.Sandbox == cmdrun.SandboxNone {
			// every top-level program has an operator rule running it unconfined (ssh-owner):
			// a sandbox would only break it (ssh cannot reach ~/.ssh); still recorded
			out.Action, out.Sandbox = Allow, ""
		}
	case Critical:
		out.Action, out.Sandbox = Approve, profile
		if d.Sandbox == cmdrun.SandboxNone {
			// the operator's rules run every top-level program here unconfined (ssh-owner):
			// once approved it runs that way, so one approval is enough
			out.Sandbox = cmdrun.SandboxNone
		}
		out.Split = splitStatements(out.Segments)
	}
	return out
}

// MarkRunAlone names the owner-rule (sandbox: none) segments of a line that still runs
// confined. Call it on the final decision (after dev-profile and record-mode changes).
func MarkRunAlone(d *Decision, unconfined []string) {
	d.RunAlone = nil
	if d.Sandbox == "" || d.Sandbox == cmdrun.SandboxNone || (d.Action != Sandbox && d.Action != Approve) {
		return
	}
	for _, raw := range unconfined {
		if t := strings.TrimRight(oneLine(raw), " ;&|"); !slices.Contains(d.RunAlone, t) {
			d.RunAlone = append(d.RunAlone, t)
		}
	}
}

// splitStatements returns the top-level statements of a line when it has more than
// one and at least one of them is not critical; nil otherwise.
func splitStatements(segs []SegmentDecision) []Statement {
	var st []Statement
	for _, s := range segs {
		for len(st) <= s.Stmt {
			st = append(st, Statement{Tier: Ground})
		}
		cur := &st[s.Stmt]
		if cur.Text == "" {
			cur.Text = s.Text
		} else if !strings.Contains(cur.Text, s.Text) {
			cur.Text += " | " + s.Text
		}
		cur.Tier = maxTier(cur.Tier, s.Tier)
		cur.Critical = cur.Tier == Critical
	}
	if len(st) < 2 {
		return nil
	}
	for _, x := range st {
		if !x.Critical {
			return st
		}
	}
	return nil
}

// segmentTier rates one segment.
func segmentTier(s *cmdparse.Segment, v registry.SegmentView) (Tier, string) {
	t, why := Ground, ""
	switch s.Effect {
	case cmdparse.EffectNone, cmdparse.EffectRead:
	case cmdparse.EffectWrite, cmdparse.EffectNetwork, cmdparse.EffectExec:
		t, why = Elevated, string(s.Effect)+" effect"
	case cmdparse.EffectDestructive:
		t, why = Critical, "destructive effect"
	case cmdparse.EffectUnknown:
		t, why = Elevated, "not in the effect tables or the Registry"
	}
	if s.Opaque {
		t, why = maxTier(t, Elevated), "cannot be attested ("+strings.Join(s.Risks, ", ")+")"
	}
	for _, risk := range []string{"env-sensitive", "embedded-substitution", "path-command", "flag-exec", "dynamic-arg"} {
		if s.Has(risk) && t == Ground {
			t, why = Elevated, "risk: "+risk
		}
	}
	if s.Has("sudo") {
		t, why = Critical, "elevated privileges (sudo)"
	}
	if v.SecretWrite {
		t, why = Critical, "Registry: writes secrets"
	}
	return t, why
}

func writesRedirect(s *cmdparse.Segment) bool {
	for _, r := range s.Redirects {
		if strings.HasPrefix(r.Op, ">") || r.Op == "&>" || r.Op == "&>>" || r.Op == "<>" {
			if r.Target != "/dev/null" {
				return true
			}
		}
	}
	return false
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 120 {
		s = s[:117] + "..."
	}
	return s
}

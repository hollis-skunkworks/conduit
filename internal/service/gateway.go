package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hollis-labs/libs/core/panics"
	hooks "github.com/hollis-labs/libs/harness/core/interception/hooks"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
	"github.com/hollis-labs/tools/conduit/internal/cmdrun"
	"github.com/hollis-labs/tools/conduit/internal/gatecrasher"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/policy"
	"github.com/hollis-labs/tools/conduit/internal/registry"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

// HookWaitCap bounds how long a harness-boundary hook holds a call for the owner's
// decision: below the planted hook timeout (600s), so the hook always answers itself.
const HookWaitCap = 8 * time.Minute

// PolicyModeGateway marks a run submitted through the gateway: its policy is
// the gateway policy and its tier decides whether it may run confined without
// a person.
const PolicyModeGateway = "gateway"

// Critical-tier handling.
const (
	CriticalApprove = "approve" // hold the run for the owner's approval through Gatecrasher
	CriticalAsk     = "ask"     // Claude Code only: the harness asks its user (interactive sessions)
	CriticalDeny    = "deny"    // refuse, and say how to ask for approval
)

// GatewayConfig configures the CLI gateway.
type GatewayConfig struct {
	Policy *policy.Policy // the gateway policy (default: the baseline)
	// Snapshot returns the current Registry view, nil when there is none.
	Snapshot func() *registry.Snapshot
	Gate     gatecrasher.Client
	Critical string        // approve (default when Gatecrasher is configured), ask or deny
	Binary   string        // the conduit binary rewrites invoke
	Wait     time.Duration // how long a critical run waits for the owner inside the agent's call (default 9m)
	// Advisor attaches messages or narrow rewrites to a decision (nil: none).
	Advisor gateway.Advisor
	// Deliver sends feedback by another channel (nil: everything goes in the hook reply).
	Deliver gateway.Deliverer
	// Env is set in front of a rewritten command so `conduit run` finds the same
	// configuration and data as the hook (SUBSTRATE_CONFIG, CONDUIT_DATA_DIR).
	Env []string
	// Registry is the Registry client; SnapshotFile where its snapshot is kept.
	Registry       registry.Client
	SnapshotFile   string
	Observe        bool
	ObserveGateway bool
	ObserveWindow  time.Duration
}

// WithGateway enables the gateway.
func WithGateway(g GatewayConfig) Option {
	return func(s *Service) {
		if g.Policy == nil {
			g.Policy = policy.Baseline()
		}
		if g.Wait <= 0 {
			g.Wait = 9 * time.Minute
		}
		if g.Critical == "" {
			g.Critical = CriticalDeny
			if g.Gate.Configured() {
				g.Critical = CriticalApprove
			}
		}
		s.gw = &g
	}
}

func (s *Service) gateway() *GatewayConfig {
	if s.gw == nil {
		g := GatewayConfig{Policy: policy.Baseline(), Critical: CriticalDeny, Wait: 9 * time.Minute}
		return &g
	}
	return s.gw
}

var snapMu sync.Mutex

// GateCheck decides a command for the gateway without recording anything:
// parse, Registry overlay, gateway policy, tier.
func (s *Service) GateCheck(cmd string) (*cmdparse.Parsed, gateway.Decision) {
	g := s.gateway()
	p := cmdparse.Parse(cmd)
	var snap *registry.Snapshot
	if g.Snapshot != nil {
		snapMu.Lock()
		snap = g.Snapshot()
		snapMu.Unlock()
	}
	var out gateway.Decision
	err := panics.Call("gateway.Decide", func() error {
		views := registry.Overlay(p, snap, time.Now())
		d := g.Policy.Decide(p)
		out = gateway.Decide(p, d, views)
		return nil
	})
	if err != nil {
		ref, _ := panics.Ref(err)
		return p, gateway.Decision{Action: gateway.Deny, Tier: gateway.Critical, Effect: p.Effect, Verdict: policy.Deny,
			Reasons: []string{"deny internal-error: gateway evaluation failed (ref " + ref + ")"}}
	}
	return p, out
}

// GateResult is the gateway's answer to one hooked call.
type GateResult struct {
	EventID  string
	Command  string // what was decided (a `conduit run -c X` is decided as X)
	Decision gateway.Decision
	Reply    gateway.Reply
	Feedback []gateway.Feedback // what went into the hook reply
}

// Gate decides a harness's pre-tool call, records it, and builds the reply.
// A call that is not a shell command gets no opinion and is not recorded.
func (s *Service) Gate(ctx context.Context, c *gateway.Call) (*GateResult, error) {
	if c.IsPost() {
		return s.gatePost(c)
	}
	if !c.IsShell() {
		return &GateResult{}, nil
	}
	g := s.gateway()
	cmd := c.Command
	if inner, ok := gateway.Unwrap(cmdparse.Parse(cmd)); ok {
		cmd = inner
	}
	_, dec := s.GateCheck(cmd)
	res := &GateResult{EventID: newID(), Command: cmd, Decision: dec}

	var advice []gateway.Advice
	if g.Advisor != nil {
		advice = g.Advisor.Advise(c, cmd, dec)
	}
	// An advised rewrite (opt-in, per rule) replaces the command only when it is
	// itself decided no worse than the original, and it is always recorded and shown.
	var fb []gateway.Feedback
	for _, a := range advice {
		if a.Message != "" {
			sev := a.Severity
			if sev == "" {
				sev = gateway.Info
			}
			fb = append(fb, gateway.Feedback{Rule: a.Rule, Severity: sev, Message: a.Message})
		}
		if a.Rewrite == "" || dec.Action == gateway.Deny {
			continue
		}
		if _, rd := s.GateCheck(a.Rewrite); rd.Action != gateway.Deny && tierRank(rd.Tier) <= tierRank(dec.Tier) {
			fb = append(fb, gateway.Feedback{Rule: a.Rule, Severity: gateway.Warn, Message: fmt.Sprintf("conduit rewrote this command (rule %s): %s", a.Rule, a.Rewrite)})
			dec.Reasons = append(dec.Reasons, "rewrite "+a.Rule+": "+s.redactor.Text(a.Rewrite))
			cmd, dec = a.Rewrite, rd
			res.Command, res.Decision = cmd, dec
		}
	}

	if err := s.recordGate(c, res); err != nil {
		return nil, fmt.Errorf("record the gateway decision: %w", err)
	}
	var reply gateway.Reply
	harnessBoundary := c.Boundary == gateway.BoundaryHarness
	spec := gateway.RunSpec{Env: g.Env, Binary: g.Binary, Harness: c.Harness, Session: c.SessionID, Parent: "gate:" + res.EventID, Dir: c.Dir, Sandbox: dec.Sandbox, Command: cmd}
	why := strings.Join(dec.Reasons, "; ")
	switch dec.Action {
	case gateway.Allow:
		if cmd != c.Command {
			reply.Decision, reply.Rewrite = hooks.DecisionAllow, cmd
		}
	case gateway.Sandbox:
		if harnessBoundary {
			// The harness's own sandbox confines it; nothing is rewritten.
			fb = append(fb, gateway.Feedback{Rule: "gateway", Severity: gateway.Info, Message: fmt.Sprintf("conduit: %s tier; runs inside %s's sandbox, the boundary for this seat, and is recorded (gate event %s). If the sandbox refuses a write or the network, say so rather than working around it.", dec.Tier, c.Harness, res.EventID)})
			break
		}
		reply.Decision, reply.Rewrite = hooks.DecisionAllow, gateway.Rewrite(spec)
		fb = append(fb, gateway.Feedback{Rule: "gateway", Severity: gateway.Info, Message: fmt.Sprintf("conduit: %s tier, runs confined in the %s sandbox and is recorded (run linked to gate event %s). If it fails because the sandbox refused a write or the network, say so rather than working around it.", dec.Tier, dec.Sandbox, res.EventID)})
	case gateway.Approve:
		switch {
		case harnessBoundary && g.Critical == CriticalApprove && g.Gate.Configured():
			// The hook runs outside the harness sandbox: hold the call here until the owner
			// decides, then let the harness run it in its own sandbox.
			r, why2 := s.harnessApproval(ctx, c, cmd, res.EventID)
			reply = r
			if why2 != "" {
				fb = append(fb, gateway.Feedback{Rule: "gateway", Severity: gateway.Warn, Message: why2})
			}
		case g.Critical == CriticalApprove && g.Gate.Configured():
			spec.Wait = g.Wait.String()
			reply.Decision, reply.Rewrite = hooks.DecisionAllow, gateway.Rewrite(spec)
			fb = append(fb, gateway.Feedback{Rule: "gateway", Severity: gateway.Warn, Message: "conduit: critical tier (" + why + "). The command waits for the owner's approval in Gatecrasher, then runs; if the wait ends first, `conduit await <run>` resumes it."})
		case g.Critical == CriticalAsk && c.Harness == gateway.ClaudeCode:
			reply.Decision, reply.Reason = hooks.DecisionAsk, "conduit: critical tier: "+why
		default:
			reply.Decision = hooks.DecisionDeny
			reply.Reason = "conduit: critical tier, needs the owner's approval: " + why +
				". It was not run. To request approval run it through conduit (`conduit run --gateway -c '<command>'` or the exec_run MCP tool), or ask the owner."
		}
	case gateway.Deny:
		reply.Decision = hooks.DecisionDeny
		reply.Reason = "conduit: denied by policy: " + why + ". This never runs, in any form; do not retry variants of it. If the outcome is needed, ask the owner."
	}
	// Delivery: another channel may take feedback; the rest rides on the hook reply.
	if g.Deliver != nil && len(fb) > 0 {
		fb = g.Deliver.Deliver(c, res.EventID, fb)
	}
	for _, f := range fb {
		reply.Context = joinLines(reply.Context, f.Message)
	}
	res.Feedback = fb
	res.Reply = reply
	return res, nil
}

// harnessApproval files (or resumes) the gateway run for a critical command of a
// harness-boundary seat, waits for the owner's verified decision and answers the
// hook: allow (the harness runs it in its sandbox) or deny with why.
func (s *Service) harnessApproval(ctx context.Context, c *gateway.Call, cmd, eventID string) (gateway.Reply, string) {
	g := s.gateway()
	deny := func(why string) (gateway.Reply, string) {
		return gateway.Reply{Decision: hooks.DecisionDeny, Reason: why}, ""
	}
	run, err := s.store.FindGatewayRun(s.principalOf(ctx), c.SessionID, c.Dir, cmd, time.Now().Add(-s.approvalTTL))
	if errors.Is(err, store.ErrNotFound) {
		run, err = s.Submit(ctx, RunRequest{Command: cmd, Dir: c.Dir, Session: c.SessionID, Parent: "gate:" + eventID, Gateway: true})
	} else if err == nil {
		_ = s.store.LinkGateEvent(eventID, run.ID)
	}
	if err != nil {
		return deny("conduit: critical tier, and the approval request could not be filed: " + s.text(err.Error(), 300) + ". It was not run.")
	}
	// The hook must answer before the harness gives up on it (Codex fails open on a hook
	// timeout; the planted timeout is 600s), so the wait inside a hook is capped.
	wait := min(g.Wait, HookWaitCap)
	run, err = s.awaitDecision(ctx, run.ID, wait, nil)
	apr, _ := s.store.GateApproval(run.ID)
	switch {
	case err == nil && run.State == store.StateApproved:
		if moved, terr := s.store.Transition(run.ID, store.StateApproved, store.StateDelegated); terr != nil || !moved {
			return deny("conduit: the approval could not be recorded; it was not run")
		}
		return gateway.Reply{Decision: hooks.DecisionAllow}, fmt.Sprintf("conduit: the owner approved this critical command (Gatecrasher %s, run %s); it runs in %s's sandbox.", apr, run.ID, c.Harness)
	case errors.Is(err, ErrDenied):
		return deny("conduit: the owner denied this command (Gatecrasher " + apr + "). It was not run; do not retry variants of it.")
	case errors.Is(err, ErrStillPending):
		return deny("conduit: critical tier, waiting for the owner's approval in Gatecrasher (" + apr + ", run " + run.ID + "). It was not run yet. Run exactly the same command again to keep waiting; it runs once the owner approves.")
	case errors.Is(err, ErrExpired):
		return deny("conduit: the approval window closed without a decision (Gatecrasher " + apr + "). It was not run.")
	}
	return deny("conduit: critical tier, and the approval could not be completed: " + s.text(fmt.Sprint(err), 300) + ". It was not run.")
}

// gatePost records a post-tool outcome on the call's gate event and settles a
// delegated run. A call the gateway never saw is ignored.
func (s *Service) gatePost(c *gateway.Call) (*GateResult, error) {
	if s.store == nil || c.Outcome == nil {
		return &GateResult{}, nil
	}
	o := *c.Outcome
	o.Error = s.text(o.Error, 80)
	b, _ := json.Marshal(o)
	e, err := s.store.SetGateOutcome(c.Harness, c.SessionID, c.ToolUseID, string(b))
	if errors.Is(err, store.ErrNotFound) {
		return &GateResult{}, nil
	}
	if err != nil {
		return nil, err
	}
	if e.RunID != "" {
		if run, gerr := s.store.GetRun(e.RunID); gerr == nil && run.State == store.StateDelegated {
			to := store.StateDone
			if o.Failed || len(o.Violations) > 0 {
				to = store.StateFailed
			}
			if moved, _ := s.store.Transition(run.ID, store.StateDelegated, to); moved {
				_ = s.store.UpdateRun(run.ID, to, "", time.Now())
			}
		}
	}
	return &GateResult{EventID: e.ID}, nil
}

func (s *Service) recordGate(c *gateway.Call, r *GateResult) error {
	if s.store == nil {
		return ErrNoBlobs
	}
	j := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	d := r.Decision
	sbx := d.Sandbox
	if c.Boundary == gateway.BoundaryHarness && sbx != "" {
		sbx = "harness:" + c.Harness // confined by the harness's own sandbox
	}
	tools, unknown := d.Tools, d.Unknown
	if tools == nil {
		tools = []string{}
	}
	if unknown == nil {
		unknown = []string{}
	}
	return s.store.InsertGateEvent(&store.GateEvent{
		ID: r.EventID, At: time.Now(), Harness: c.Harness, Session: c.SessionID, Agent: c.Agent, Tool: c.ToolName, Cwd: c.Dir,
		Command: s.text(r.Command, 4000), Tools: j(tools), Registry: j(d.Views), Unknown: j(unknown),
		Effect: string(d.Effect), Tier: string(d.Tier), Action: string(d.Action), Sandbox: sbx, Reasons: j(redactAll(s, d.Reasons)),
		ToolUse: c.ToolUseID,
	})
}

func redactAll(s *Service, xs []string) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		out = append(out, s.text(x, 500))
	}
	return out
}

func joinLines(a, b string) string {
	if a == "" {
		return b
	}
	return a + "\n" + b
}

func tierRank(t gateway.Tier) int {
	return map[gateway.Tier]int{gateway.Ground: 1, gateway.Elevated: 2, gateway.Critical: 3}[t]
}

// gatewayDecision maps a gateway decision onto the run record's policy decision
// and sandbox. Ground and elevated runs are approved by the gateway (elevated
// only confined); critical waits for a person; deny never runs.
func (s *Service) gatewayDecision(cmd, requested string) (*cmdparse.Parsed, policy.Decision, string) {
	p, gd := s.GateCheck(cmd)
	dec := policy.Decision{Effect: gd.Effect}
	for _, r := range gd.Reasons {
		dec.Reasons = append(dec.Reasons, policy.Reason{Verdict: policy.Verdict(strings.SplitN(r, " ", 2)[0]), Rule: "gateway-" + string(gd.Tier), Why: r})
	}
	sbx := requested
	switch gd.Action {
	case gateway.Deny:
		dec.Verdict = policy.Deny
	case gateway.Allow:
		dec.Verdict = policy.Allow
	case gateway.Sandbox:
		dec.Verdict = policy.Allow
		sbx = cmdrun.Stricter(gd.Sandbox, requested)
	case gateway.Approve:
		dec.Verdict = policy.Ask
		sbx = cmdrun.Stricter(gd.Sandbox, requested)
	}
	dec.Reasons = append(dec.Reasons, policy.Reason{Verdict: dec.Verdict, Rule: "gateway", Why: fmt.Sprintf("tier %s, action %s", gd.Tier, gd.Action)})
	return p, dec, sbx
}

// recheck re-decides a stored run before it is approved or executed: a deny
// added since it was submitted still stops it.
func (s *Service) recheck(run *store.Run) policy.Verdict {
	if run.PolicyMode == PolicyModeGateway {
		_, d := s.GateCheck(run.Command)
		if d.Action == gateway.Deny {
			return policy.Deny
		}
		return policy.Allow
	}
	_, dec := s.Check(run.Command)
	return dec.Verdict
}

// Errors of the approval wait.
var (
	ErrNoGatecrasher = errors.New("no approval route: Gatecrasher is not configured for conduit")
	ErrStillPending  = errors.New("still waiting for the owner's approval")
)

// AwaitApproval asks the owner, through Gatecrasher, to approve a pending
// gateway run, waits up to wait for the decision, and executes the run once a
// verified decision approves it. On a timeout the run stays pending (and the
// approval open): AwaitApproval can be called again with the same run.
func (s *Service) AwaitApproval(ctx context.Context, idFrag string, wait time.Duration, opts ExecOpts) (*store.Run, error) {
	run, err := s.awaitDecision(ctx, idFrag, wait, opts.Notify)
	if err != nil || run.State != store.StateApproved {
		return run, err
	}
	return s.Execute(ctx, run.ID, opts)
}

// awaitDecision asks the owner through Gatecrasher (idempotently: the same run
// resubmits the same request) and waits for a verified decision. An approved run
// is returned in state approved, not executed.
func (s *Service) awaitDecision(ctx context.Context, idFrag string, wait time.Duration, notify func(string)) (*store.Run, error) {
	g := s.gateway()
	run, err := s.Get(idFrag)
	if err != nil {
		return nil, err
	}
	if run.State != store.StatePending {
		if run.State == store.StateApproved {
			return run, nil
		}
		return run, fmt.Errorf("%w (state %s)", ErrNotPending, run.State)
	}
	if run.PolicyMode != PolicyModeGateway {
		return run, errors.New("only a gateway run is approved through Gatecrasher; use conduit approve")
	}
	if !g.Gate.Configured() {
		return run, ErrNoGatecrasher
	}
	_, gd := s.GateCheck(run.Command)
	req, err := g.Gate.Build(gatecrasher.Request{RunID: run.ID, Command: s.text(run.Command, 2000), Cwd: run.Cwd, Effect: run.Effect,
		Tools: gd.Tools, Reasons: redactAll(s, gd.Reasons), Principal: run.Principal, Session: run.Session, TTL: s.approvalTTL}, run.CreatedAt)
	if err != nil {
		return run, err
	}
	sub, err := g.Gate.Submit(ctx, req)
	if err != nil {
		return run, err
	}
	if err := s.store.SetGateApproval(run.ID, sub.ApprovalID); err != nil {
		return run, err
	}
	if notify != nil {
		notify(fmt.Sprintf("conduit: run %s needs the owner's approval: Gatecrasher %s (waiting up to %s)", run.ID, sub.ApprovalID, wait.Round(time.Second)))
	}
	deadline := time.Now().Add(wait)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			full, _ := s.store.GetRun(run.ID)
			return full, fmt.Errorf("%w: run %s, Gatecrasher %s (resume: conduit await %s)", ErrStillPending, run.ID, sub.ApprovalID, run.ID)
		}
		a, err := g.Gate.Await(ctx, sub.ApprovalID, min(left, 55*time.Second))
		if err != nil {
			if ctx.Err() != nil {
				return run, ctx.Err()
			}
			time.Sleep(2 * time.Second)
			continue
		}
		if !a.Status.Terminal() {
			continue
		}
		claims, verr := g.Gate.Verify(ctx, a, req, time.Now())
		switch {
		case errors.Is(verr, gatecrasher.ErrDenied):
			s.settle(run.ID, store.StatePending, store.StateDenied)
			full, _ := s.store.GetRun(run.ID)
			return full, ErrDenied
		case errors.Is(verr, gatecrasher.ErrClosed):
			s.settle(run.ID, store.StatePending, store.StateExpired)
			full, _ := s.store.GetRun(run.ID)
			return full, ErrExpired
		case verr != nil:
			return run, fmt.Errorf("the Gatecrasher decision did not verify, the run stays pending: %w", verr)
		}
		if s.recheck(run) == policy.Deny {
			s.settle(run.ID, store.StatePending, store.StateDenied)
			full, _ := s.store.GetRun(run.ID)
			return full, ErrDenied
		}
		moved, err := s.store.Approve(run.ID, "gatecrasher:"+claims.ApprovalID, claims.Decider.Sub)
		if err != nil {
			return run, err
		}
		if !moved {
			return run, ErrNotPending
		}
		return s.store.GetRun(run.ID)
	}
}

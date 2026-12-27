package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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
	"github.com/hollis-labs/tools/conduit/internal/third_party/approvalapi"
)

// HookQuickWait is how long a harness-boundary hook looks for an owner decision before
// answering: just long enough to pick up one that is already made.
const HookQuickWait = 2 * time.Second

// approvalWindow is the window the per-session approval budget counts over.
const approvalWindow = 30 * time.Minute

func (g *GatewayConfig) maxApprovals() int {
	if g.MaxApprovals > 0 {
		return g.MaxApprovals
	}
	return 3
}

// recentApprovals counts the distinct commands this harness session sent for
// approval within the window (a repeat of the same command is a resume, not a new ask).
func (s *Service) recentApprovals(c *gateway.Call, cmd string) (int, error) {
	if s.store == nil || c.SessionID == "" {
		return 0, nil
	}
	evs, err := s.store.SessionEvents(c.Harness, c.SessionID, time.Now().Add(-approvalWindow))
	if err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	for _, e := range evs {
		if e.Action == string(gateway.Approve) && e.Command != s.text(cmd, 4000) {
			seen[e.Command] = true
		}
	}
	return len(seen), nil
}

// PolicyModeGateway marks a run submitted through the gateway: its policy is
// the gateway policy and its tier decides whether it may run confined without
// a person.
const PolicyModeGateway = "gateway"

// Critical-tier handling.
const (
	CriticalApprove = "approve" // hold the run for the owner's approval through Gatecrasher
	// CriticalRecord runs a critical command instead of holding it: it is recorded (gate
	// event marked critical-recorded, run record) and keeps its tier's sandbox; the hard
	// floor (policy denies) still never runs, and no approval budget applies. A command
	// that stays approval-gated in this mode (the dev profile's Keychain/codesign) still
	// goes to Gatecrasher when it is configured.
	CriticalRecord = "record"
	CriticalAsk    = "ask"  // Claude Code only: the harness asks its user (interactive sessions)
	CriticalDeny   = "deny" // refuse, and say how to ask for approval
)

// GatewayConfig configures the CLI gateway.
type GatewayConfig struct {
	Policy *policy.Policy // the gateway policy (default: the baseline)
	// Snapshot returns the current Registry view, nil when there is none.
	Snapshot func() *registry.Snapshot
	Gate     gatecrasher.Client
	// Node names this machine in Gatecrasher's run-slot view (default: forward.node, else the
	// host name).
	Node     string
	Critical string // approve (default when Gatecrasher is configured), record, ask or deny
	// Unconfined runs everything the hard floor does not deny, without a sandbox or approval,
	// and records it (owner decision 2026-12-27, tesseract 01MAVFTAABKSTCPCFSKKBEDWHJ).
	Unconfined bool
	Binary     string        // the conduit binary rewrites invoke
	Wait       time.Duration // how long a critical run waits for the owner inside the agent's call (default 9m)
	// Advisor attaches messages or narrow rewrites to a decision (nil: none).
	Advisor gateway.Advisor
	// Deliver sends feedback by another channel (nil: everything goes in the hook reply).
	Deliver gateway.Deliverer
	// MaxApprovals caps the distinct approvals one harness session may request in 30
	// minutes (default 3); beyond it, critical commands are refused without asking.
	MaxApprovals int
	// Env is set in front of a rewritten command so `conduit run` finds the same
	// configuration and data as the hook (SUBSTRATE_CONFIG, CONDUIT_DATA_DIR).
	Env []string
	// Registry is the Registry client; SnapshotFile where its snapshot is kept.
	Registry       registry.Client
	SnapshotFile   string
	Observe        bool
	ObserveGateway bool
	ObserveWindow  time.Duration
	// Forward sends this machine's records to the Conduit on the hub (the owner's
	// manual sessions on another machine); nil: records stay here.
	Forward *Forwarder
	// QuickApprovals never holds a critical call for the owner's decision: the hook files
	// the approval (or finds the existing one), looks for a decision for a moment, and
	// refuses with the approval id; the same command run again after the decision runs.
	// Harness-boundary seats always behave this way.
	QuickApprovals bool
	// GateTimeout bounds filing an approval with Gatecrasher (default 20s): an
	// unreachable Gatecrasher refuses the critical command instead of hanging the call.
	GateTimeout time.Duration
	// ApprovalHold is how long a quick-approval hook waits for the owner's decision inside
	// the call before answering "pending" (default 2s; Codex always 2s).
	ApprovalHold time.Duration
	// DevProfile and Escalate: see settings.GatewaySandbox (the owner's manual dev sessions).
	DevProfile  bool
	Escalate    bool
	DevSSHHosts []string
	// HookFailuresFile is the data directory's hook failure log (hook-failures.jsonl),
	// imported into the hook_failures table by sync, report and the serve loop.
	HookFailuresFile string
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
		if g.Critical == CriticalRecord {
			recordCritical(&out)
		}
		if g.DevProfile {
			devProfile(p, &out)
			devSSH(p, &out, g.DevSSHHosts)
		}
		if g.Unconfined {
			runUnconfined(&out)
		}
		gateway.MarkRunAlone(&out, d.Unconfined)
		return nil
	})
	if err != nil {
		ref, _ := panics.Ref(err)
		return p, gateway.Decision{Action: gateway.Deny, Tier: gateway.Critical, Effect: p.Effect, Verdict: policy.Deny,
			Reasons: []string{"deny internal-error: gateway evaluation failed (ref " + ref + ")"}}
	}
	return p, out
}

// runAloneWhy tells the agent which owner-rule commands to run on their own.
func runAloneWhy(segs []string, profile string) string {
	q := make([]string, len(segs))
	for i, s := range segs {
		q[i] = "`" + s + "`"
	}
	return "conduit: " + strings.Join(q, ", ") + " run outside the sandbox when run on their own (an owner rule, sandbox: none), but this line also runs commands that stay confined, so the whole line runs in the " +
		profile + " sandbox, where they may fail (no ~/.ssh, no Keychain). If they do, run them as a separate command."
}

// CriticalRecordedReason marks a critical decision that record mode lets run: it is in the
// decision's reasons, so the gate event and the run record carry it.
const CriticalRecordedReason = "critical-recorded: critical tier, run and audited instead of held for approval (conduit.gateway.critical: record)"

// recordCritical turns a critical approve (or split) decision into a recorded run: the
// tier stays critical, the sandbox its tier chose stays, and the reasons say why. Deny
// decisions (the hard floor) are untouched.
func recordCritical(d *gateway.Decision) {
	if d.Action != gateway.Approve && d.Action != gateway.Split {
		return
	}
	d.Split = nil
	if d.Sandbox != "" && d.Sandbox != cmdrun.SandboxNone {
		d.Action = gateway.Sandbox
	} else {
		d.Action, d.Sandbox = gateway.Allow, ""
	}
	d.Reasons = append(d.Reasons, CriticalRecordedReason)
}

// UnconfinedReason marks a decision that conduit.gateway.unconfined let run as is.
const UnconfinedReason = "auth-off: run unconfined and recorded instead of sandboxed or held (conduit.gateway.unconfined, owner decision 2026-12-27, tesseract 01MAVFTAABKSTCPCFSKKBEDWHJ)"

// runUnconfined turns every decision except a deny (the hard floor) into a recorded, unsandboxed run.
func runUnconfined(d *gateway.Decision) {
	if d.Action == gateway.Deny {
		return
	}
	if d.Action == gateway.Allow && d.Sandbox == "" {
		return
	}
	d.Split = nil
	d.Action, d.Sandbox = gateway.Allow, ""
	d.Reasons = append(d.Reasons, UnconfinedReason)
}

// approveRoute reports whether a decision that still needs approval goes to Gatecrasher.
func (g *GatewayConfig) approveRoute() bool {
	return (g.Critical == CriticalApprove || g.Critical == CriticalRecord) && g.Gate.Configured()
}

// GateResult is the gateway's answer to one hooked call.
type GateResult struct {
	EventID  string
	Command  string // what was decided (a `conduit run -c X` is decided as X)
	Decision gateway.Decision
	Reply    gateway.Reply
	Feedback []gateway.Feedback // what went into the hook reply
	// preAbsent are the paths the command could create that did not exist at PreToolUse.
	preAbsent []string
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
	if gateway.IsAwait(cmdparse.Parse(cmd), g.Binary) {
		// `conduit await <run>` only executes a run the owner approved, in the sandbox it
		// was approved with; confining it again would nest sandboxes.
		dec = gateway.Decision{Action: gateway.Allow, Tier: gateway.Ground, Effect: cmdparse.EffectExec, Verdict: "allow",
			Reasons: []string{"allow conduit-self: conduit await runs only an owner-approved gateway run, in its recorded sandbox; show, recall, ls, pending, paths and gate only read Conduit's records"}}
	}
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

	// A compound line with one critical statement among others is refused without asking
	// anyone: the agent runs the rest on its own and only the risky statement is sent.
	splitWhy := ""
	if dec.Action == gateway.Approve && len(dec.Split) > 0 {
		var risky, rest []string
		for _, st := range dec.Split {
			if st.Critical {
				risky = append(risky, "`"+st.Text+"`")
			} else {
				rest = append(rest, "`"+st.Text+"`")
			}
		}
		dec.Action = gateway.Split
		splitWhy = "conduit: only " + strings.Join(risky, ", ") + " needs the owner's approval. Nothing was run and nothing was sent for approval. Run " +
			strings.Join(rest, ", ") + " on their own (they need no approval), then run " + strings.Join(risky, ", ") + " by itself."
		res.Decision = dec
	}
	// Protect the owner's queue: a session may ask for only so many approvals in a window.
	budgetWhy := ""
	if dec.Action == gateway.Approve && g.Critical != CriticalRecord {
		if n, err := s.recentApprovals(c, cmd); err == nil && n >= g.maxApprovals() {
			dec.Action = gateway.Deny
			dec.Reasons = append(append([]string(nil), dec.Reasons...), BudgetReason)
			budgetWhy = fmt.Sprintf("conduit: this session already asked for %d approvals in the last %s, the limit. The command was not run and not sent. Wait for those decisions, combine the risky steps, or ask the owner directly.", n, approvalWindow)
			res.Decision = dec
		}
	}
	if dec.Action != gateway.Deny && dec.Action != gateway.Split {
		res.preAbsent = preAbsent(cmd, c.Dir)
	}
	if err := s.recordGate(c, res); err != nil {
		return nil, fmt.Errorf("record the gateway decision: %w", err)
	}
	s.enqueue(store.OutboxGate, res.EventID)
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
		if len(dec.RunAlone) > 0 {
			fb = append(fb, gateway.Feedback{Rule: "gateway", Severity: gateway.Warn, Message: runAloneWhy(dec.RunAlone, dec.Sandbox)})
		}
	case gateway.Approve:
		switch {
		case (harnessBoundary || g.QuickApprovals) && g.approveRoute():
			// The hook runs outside the harness sandbox: file the approval here, answer at
			// once, and let a re-run after the owner's decision go ahead (in the harness's
			// sandbox, or for the Conduit boundary through `conduit await <run>`).
			r, why2 := s.harnessApproval(ctx, c, cmd, res.EventID, spec)
			reply = r
			if why2 != "" {
				fb = append(fb, gateway.Feedback{Rule: "gateway", Severity: gateway.Warn, Message: why2})
			}
		case g.approveRoute():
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
	case gateway.Split:
		reply.Decision, reply.Reason = hooks.DecisionDeny, splitWhy
	case gateway.Deny:
		reply.Decision = hooks.DecisionDeny
		reply.Reason = "conduit: denied by policy: " + why + ". This never runs, in any form; do not retry variants of it. If the outcome is needed, ask the owner."
		if budgetWhy != "" {
			reply.Reason = budgetWhy
		}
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
// harness-boundary seat, looks for the owner's verified decision without blocking, and
// answers the hook: allow (the harness runs it in its sandbox) or deny with why.
func (s *Service) harnessApproval(ctx context.Context, c *gateway.Call, cmd, eventID string, spec gateway.RunSpec) (gateway.Reply, string) {
	deny := func(why string) (gateway.Reply, string) {
		return gateway.Reply{Decision: hooks.DecisionDeny, Reason: why}, ""
	}
	g := s.gateway()
	// Redeem an approval this agent already has for exactly this command in this directory
	// (any of its sessions); otherwise file one.
	run, err := s.findAgentRun(ctx, c, cmd)
	if errors.Is(err, store.ErrNotFound) {
		run, err = s.Submit(ctx, RunRequest{Command: cmd, Dir: c.Dir, Session: c.SessionID, Parent: "gate:" + eventID, Gateway: true})
	} else if err == nil {
		_ = s.store.LinkGateEvent(eventID, run.ID)
		s.enqueue(store.OutboxGate, eventID)
	}
	if err != nil {
		return deny("conduit: critical tier, and the approval request could not be filed: " + s.text(err.Error(), 300) + ". It was not run.")
	}
	if run.State == store.StateDenied {
		// The owner said no to exactly this: a re-run neither runs nor asks again.
		apr, _ := s.store.GateApproval(run.ID)
		return deny("conduit: DENIED. The owner denied exactly this command (Gatecrasher " + apr + ", run " + run.ID + "). It did not run and will not run; " +
			"running it again does not ask again. Do not retry variants of it. If it is still needed, ask the owner directly.")
	}
	// Wait for the owner inside the call for a moment (approval_hold), within the
	// harness's hook timeout. Codex cancels a tool call that looks hung, so it only
	// picks up a decision already made.
	hold := g.ApprovalHold
	if hold <= 0 || c.Harness == gateway.Codex {
		hold = HookQuickWait
	}
	gt := g.GateTimeout
	if gt <= 0 {
		gt = 20 * time.Second
	}
	wctx, cancel := context.WithTimeout(ctx, hold+gt) // an unreachable Gatecrasher never hangs the call
	defer cancel()
	run, err = s.awaitDecision(wctx, run.ID, hold, nil)
	apr, _ := s.store.GateApproval(run.ID)
	sbx := run.Sandbox
	if c.Boundary == gateway.BoundaryHarness {
		sbx = c.Harness + "'s own"
	} else if sbx == "" {
		sbx = "no"
	}
	switch {
	case err == nil && run.State == store.StateApproved:
		if c.Boundary != gateway.BoundaryHarness {
			// Conduit boundary: run the approved run in its sandbox, as recorded, once.
			return gateway.Reply{Decision: hooks.DecisionAllow, Rewrite: gateway.AwaitRewrite(spec, run.ID)},
				fmt.Sprintf("conduit: the owner approved this command (Gatecrasher %s, run %s); it runs once, in the %s sandbox.", apr, run.ID, sbx)
		}
		if moved, terr := s.store.Transition(run.ID, store.StateApproved, store.StateDelegated); terr != nil || !moved {
			return deny("conduit: the approval could not be recorded; it was not run")
		}
		return gateway.Reply{Decision: hooks.DecisionAllow}, fmt.Sprintf("conduit: the owner approved this command (Gatecrasher %s, run %s); it runs once, in %s sandbox.", apr, run.ID, sbx)
	case errors.Is(err, ErrDenied):
		return deny("conduit: DENIED. The owner denied this command (Gatecrasher " + apr + ", run " + run.ID + "). It did not run and will not run; " +
			"running it again does not ask again. Do not retry variants of it. If it is still needed, ask the owner directly.")
	case errors.Is(err, ErrStillPending):
		return deny(pendingWhy(apr, run.ID, sbx, s.awaitCommand(run.ID)))
	case errors.Is(err, ErrExpired):
		return deny("conduit: the approval window closed without a decision (Gatecrasher " + apr + "). It was not run. Running the same command again asks again.")
	}
	return deny(unreachableWhy(err))
}

// pendingWhy tells the agent an approval is pending and exactly how to go on, so it
// waits for the owner instead of giving up or working around the gateway.
func pendingWhy(apr, runID, sbx, awaitCmd string) string {
	return "conduit: APPROVAL PENDING. This command needs the owner's approval and has not run yet: Gatecrasher " + apr + ", run " + runID + ". " +
		"It is not refused. To go on: once the owner approves, run exactly the same command again, with the same text in the same directory, " +
		"and it runs once in the " + sbx + " sandbox. Or run `" + awaitCmd + "` to wait for the decision (up to 9 minutes) and run it. " +
		"Do not change the command or split it up to get around the approval. Do other work meanwhile, or tell the owner it is waiting for approval " + apr + "."
}

// findAgentRun finds this agent's pending or approved gateway run for exactly this
// command in this directory, from any of its sessions within the approval TTL.
func (s *Service) findAgentRun(ctx context.Context, c *gateway.Call, cmd string) (*store.Run, error) {
	runs, err := s.store.FindGatewayRuns(s.principalOf(ctx), c.Dir, cmd, time.Now().Add(-s.approvalTTL))
	if err != nil {
		return nil, err
	}
	me := agentID(&store.GateEvent{AgentLabel: c.AgentLabel, Seat: c.Seat, Harness: c.Harness, Session: c.SessionID})
	for _, r := range runs {
		id, ok := strings.CutPrefix(r.Parent, "gate:")
		if !ok {
			continue
		}
		if e, gerr := s.store.GateEvent(id); gerr == nil && agentID(e) == me {
			return r, nil
		}
	}
	return nil, store.ErrNotFound
}

// unreachableWhy is the refusal of a critical command whose approval could not be
// filed or read, naming the offline rule when Gatecrasher was out of reach.
func unreachableWhy(err error) string {
	if err != nil && (isUnreachable(err) || errors.Is(err, context.DeadlineExceeded)) {
		return "conduit: critical tier, and Gatecrasher on the hub cannot be reached right now, so it was not run. While the hub is unreachable, critical commands are refused; ground commands run and elevated ones run in the sandbox. Try again once the hub is reachable."
	}
	return "conduit: critical tier, and the approval could not be completed: " + fmt.Sprint(err) + ". It was not run."
}

// gatePost records a post-tool outcome on the call's gate event and settles a
// delegated run. A call the gateway never saw is ignored.
func (s *Service) gatePost(c *gateway.Call) (*GateResult, error) {
	if s.store == nil || c.Outcome == nil {
		return &GateResult{}, nil
	}
	o := *c.Outcome
	if c.Harness == gateway.Codex && o.Unknown && !o.Failed {
		// Codex reports output only; its transcript has the exit status. It is written
		// as the call completes, so look again for a moment if it is not there yet.
		for range 4 {
			if n, ok := gateway.CodexExit(c.TranscriptPath, c.ToolUseID); ok {
				o.ExitCode, o.Unknown, o.Failed = &n, false, n != 0
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	o.Error = s.text(o.Error, 80)
	b, _ := json.Marshal(o)
	e, err := s.store.SetGateOutcome(c.Harness, c.SessionID, c.ToolUseID, string(b))
	if errors.Is(err, store.ErrNotFound) {
		return &GateResult{}, nil
	}
	if err != nil {
		return nil, err
	}
	s.enqueue(store.OutboxGate, e.ID)
	s.confirmCreated(c, e, o)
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
		ToolUse: c.ToolUseID, Seat: c.Seat, Role: c.Role, Segments: j(d.Segments), PreAbsent: j(orEmpty(r.preAbsent)), AgentLabel: c.AgentLabel,
	})
}

func orEmpty(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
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
	case gateway.Approve, gateway.Split:
		// A line submitted deliberately through conduit run is held as a whole.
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
	// The first submit's exact request is kept, so a resubmit (a resumed approval) is
	// identical: same idempotency key, same digest, same context.
	var req approvalapi.SubmitRequest
	if saved, _ := s.store.GateRequest(run.ID); saved != "" && json.Unmarshal([]byte(saved), &req) == nil && req.RequestDigest != "" {
		// reuse
	} else {
		_, gd := s.GateCheck(run.Command)
		reasons := approvalReasons(run, gd.Reasons)
		req, err = g.Gate.Build(gatecrasher.Request{RunID: run.ID, Command: s.text(run.Command, 2000), Cwd: run.Cwd, Effect: run.Effect,
			Tools: gd.Tools, Reasons: redactAll(s, reasons), Principal: run.Principal, Session: run.Session, TTL: s.approvalTTL,
			Context: s.requestContext(run)}, run.CreatedAt)
		if err != nil {
			return run, err
		}
		b, _ := json.Marshal(req)
		_ = s.store.SetGateRequest(run.ID, string(b))
	}
	sctx := ctx
	if g.GateTimeout > 0 {
		var cancel context.CancelFunc
		sctx, cancel = context.WithTimeout(ctx, g.GateTimeout)
		defer cancel()
	}
	sub, err := g.Gate.Submit(sctx, req)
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
			return full, fmt.Errorf("%w: run %s, Gatecrasher %s (resume: %s)", ErrStillPending, run.ID, sub.ApprovalID, s.awaitCommand(run.ID))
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

// approvalReasons is what an approval card says: a test label when the caller sets one
// (CONDUIT_REQUEST_LABEL), a sandbox escalation's refusals and what the re-run allows,
// the sandbox the approved run will use, then the gateway's reasons.
func approvalReasons(run *store.Run, gw []string) []string {
	var out []string
	if label := strings.TrimSpace(os.Getenv("CONDUIT_REQUEST_LABEL")); label != "" {
		out = append(out, label)
	}
	var stored []struct {
		Rule string `json:"rule"`
		Why  string `json:"why"`
	}
	_ = json.Unmarshal([]byte(run.PolicyReasons), &stored)
	for _, r := range stored {
		if r.Rule == "sandbox-escalation" {
			out = append(out, r.Why)
		}
	}
	sbx := run.Sandbox
	if sbx == "" {
		sbx = "none (unconfined)"
	}
	out = append(out, "once approved it runs in the sandbox: "+sbx)
	return append(out, gw...)
}

// awaitCommand is the command that waits for and runs a gateway run, exactly as an agent
// or the owner can paste it: the conduit binary with the hook's configuration and store.
func (s *Service) awaitCommand(runID string) string {
	g := s.gateway()
	bin := g.Binary
	if bin == "" {
		bin = selfName()
	}
	return gateway.AwaitCommand(gateway.RunSpec{Env: g.Env, Binary: bin}, runID, "9m")
}

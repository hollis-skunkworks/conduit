package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
	"github.com/hollis-labs/tools/conduit/internal/cmdrun"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

// The owner's manual dev sessions (CW-20261202-0029, owner-approved 2026-12-02): ordinary
// workspace builds run in the dev profile without asking; the Keychain and codesigning
// are always approval-gated; and a command the sandbox refused can be re-run with a wider
// profile once the owner approves exactly that.

// keychainTool reports whether a segment needs the login Keychain: signing, notarizing,
// or reading identities and secrets.
func keychainTool(s *cmdparse.Segment) bool {
	switch s.Bin {
	case "codesign", "productsign", "productbuild", "pkgbuild", "notarytool", "stapler":
		return true
	case "security":
		pos := s.Positional()
		return len(pos) > 0 && pos[0] != "verify-cert" && pos[0] != "cms" // find-identity, find-generic-password, unlock-keychain, import, ...
	case "xcrun":
		pos := s.Positional()
		return len(pos) > 0 && (pos[0] == "notarytool" || pos[0] == "stapler" || pos[0] == "altool" || pos[0] == "codesign")
	}
	return false
}

// devProfile adjusts a gateway decision for a dev-profile machine: confined commands use
// the dev profile, and a Keychain command (never denied ones) needs the owner's approval
// and then runs with the Keychain readable.
func devProfile(p *cmdparse.Parsed, d *gateway.Decision) {
	if d.Action == gateway.Deny {
		return
	}
	for i := range p.Segments {
		if keychainTool(&p.Segments[i]) {
			d.Action, d.Tier, d.Sandbox = gateway.Approve, gateway.Critical, cmdrun.SandboxDevKeychain
			d.Split = nil
			d.Reasons = append(d.Reasons, "critical keychain: `"+p.Segments[i].Bin+"` uses the login Keychain (codesigning identities, secrets); the owner approves each use, and the approved run can read the Keychain (dev-keychain: workspace writes, registries, localhost bind)")
			return
		}
	}
	if d.Sandbox == cmdrun.SandboxWorkspace || d.Sandbox == cmdrun.SandboxWorkspaceNet {
		d.Sandbox = cmdrun.SandboxDev
	}
}

// Escalation is what EscalateSandbox filed.
type Escalation struct {
	Run        *store.Run
	ApprovalID string
	Profile    string // "" = unconfined
	Refused    map[string]int
	Allows     string // what the re-run would allow, in words
	Message    string // what the agent is told
}

// escalationTarget picks the narrowest profile wider than from that the refusals call for.
func escalationTarget(from string, refused map[string]int) (string, string) {
	switch {
	case refused[cmdrun.ViolationKeychain] > 0:
		return cmdrun.SandboxDevKeychain, "everything the dev profile allows, plus reading the login Keychain (codesigning identities)"
	case refused[cmdrun.ViolationFSWrite]+refused[cmdrun.ViolationFSDenied]+refused[cmdrun.ViolationOther]+refused[cmdrun.ViolationFSRead] > 0:
		return "", "no sandbox: the command runs as you, with your files, network and Keychain"
	case refused[cmdrun.ViolationNetwork] > 0 && (from == cmdrun.SandboxWorkspace || from == cmdrun.SandboxRO):
		return cmdrun.SandboxDev, "the dev profile: package and toolchain registries and localhost bind, writes only in the workspace"
	case refused[cmdrun.ViolationNetwork] > 0:
		return "", "no sandbox: the command runs as you, with any network host"
	}
	return "", ""
}

// EscalationEnabled reports whether sandbox refusals become approval requests.
func (s *Service) EscalationEnabled() bool {
	return s.gw != nil && s.gw.Escalate && s.gw.Gate.Configured()
}

// EscalateSandbox offers the owner an approval to re-run a gateway run that the sandbox
// refused, with the narrowest wider profile the refusals call for. It files (or finds) a
// pending gateway run for exactly that command, directory and profile, submits it to
// Gatecrasher listing the refusals and what the re-run would allow, and returns what to
// tell the agent. Nothing runs until the owner approves; a deny never escalates.
func (s *Service) EscalateSandbox(ctx context.Context, run *store.Run) (*Escalation, error) {
	if !s.EscalationEnabled() || run == nil || run.PolicyMode != PolicyModeGateway || run.Sandbox == "" || len(run.Attempts) == 0 {
		return nil, nil
	}
	var refused map[string]int
	_ = json.Unmarshal([]byte(run.Attempts[len(run.Attempts)-1].Violations), &refused)
	if len(refused) == 0 {
		return nil, nil
	}
	if _, d := s.GateCheck(run.Command); d.Action == gateway.Deny {
		return nil, nil // the hard floor and deny rules are never escalated past
	}
	target, allows := escalationTarget(run.Sandbox, refused)
	if allows == "" || target == run.Sandbox {
		return nil, nil
	}
	var parent *store.GateEvent
	if id, ok := strings.CutPrefix(run.Parent, "gate:"); ok {
		parent, _ = s.store.GateEvent(id)
	}
	// One pending escalation per command: a repeat resumes it.
	esc, err := s.store.FindGatewayRun(run.Principal, run.Session, run.Cwd, run.Command, time.Now().Add(-s.approvalTTL))
	if err == nil && esc.Sandbox != target {
		err = store.ErrNotFound
	}
	if errors.Is(err, store.ErrNotFound) {
		if parent != nil {
			if n, _ := s.sessionApprovals(parent.Harness, parent.Session, run.Command); n >= s.gateway().maxApprovals() {
				return &Escalation{Refused: refused, Profile: target, Allows: allows, Message: fmt.Sprintf(
					"conduit: the sandbox refused this command (%s). It was not sent for approval: this session already asked for %d approvals in the last %s. Ask the owner directly.",
					refusedText(refused), n, approvalWindow)}, nil
			}
		}
		esc, err = s.fileEscalation(ctx, run, parent, target, refused, allows)
	}
	if err != nil {
		return nil, err
	}
	esc, err = s.awaitDecision(ctx, esc.ID, HookQuickWait, nil)
	apr, _ := s.store.GateApproval(esc.ID)
	out := &Escalation{Run: esc, ApprovalID: apr, Profile: target, Refused: refused, Allows: allows}
	prof := target
	if prof == "" {
		prof = "no sandbox"
	}
	switch {
	case err == nil && esc.State == store.StateApproved:
		out.Message = fmt.Sprintf("conduit: the owner already approved re-running this with %s (Gatecrasher %s). Run `%s await %s` to run it.", prof, apr, selfName(), esc.ID)
	case errors.Is(err, ErrStillPending):
		out.Message = fmt.Sprintf("conduit: the sandbox refused this command (%s). An approval to re-run it with %s (%s) is pending with the owner: Gatecrasher %s, run %s. "+
			"To wait for the decision and run it, use `%s await %s` (waits up to 9 minutes; run it again to keep waiting). Do not work around the sandbox.",
			refusedText(refused), prof, allows, apr, esc.ID, selfName(), esc.ID)
	case errors.Is(err, ErrDenied):
		out.Message = "conduit: the owner denied re-running this command with a wider sandbox (Gatecrasher " + apr + "). Do not work around the sandbox."
	default:
		out.Message = unreachableWhy(err)
	}
	return out, nil
}

func (s *Service) fileEscalation(ctx context.Context, run *store.Run, parent *store.GateEvent, target string, refused map[string]int, allows string) (*store.Run, error) {
	prof := target
	if prof == "" {
		prof = "none"
	}
	why := fmt.Sprintf("sandbox escalation: the %s sandbox refused %s; the re-run would allow %s", run.Sandbox, refusedText(refused), allows)
	evID := newID()
	if parent != nil {
		j := func(v any) string { b, _ := json.Marshal(v); return string(b) }
		_ = s.store.InsertGateEvent(&store.GateEvent{ID: evID, At: time.Now(), Harness: parent.Harness, Session: parent.Session, Agent: parent.Agent,
			Tool: parent.Tool, Cwd: run.Cwd, Command: s.text(run.Command, 4000), Tools: parent.Tools, Registry: parent.Registry, Unknown: parent.Unknown,
			Effect: run.Effect, Tier: string(gateway.Critical), Action: string(gateway.Approve), Sandbox: prof, Reasons: j([]string{why}),
			Seat: parent.Seat, Role: parent.Role, Segments: parent.Segments, AgentLabel: parent.AgentLabel})
		s.enqueue(store.OutboxGate, evID)
	}
	return s.submitEscalation(ctx, run, "gate:"+evID, target, why)
}

// submitEscalation stores a pending gateway run for the same command with a wider
// profile; only the owner's approval moves it.
func (s *Service) submitEscalation(ctx context.Context, run *store.Run, parent, target, why string) (*store.Run, error) {
	p, gd := s.GateCheck(run.Command)
	if gd.Action == gateway.Deny {
		return nil, ErrDenied
	}
	pj, _ := json.Marshal(p)
	reasons := []map[string]string{{"verdict": "ask", "rule": "sandbox-escalation", "why": why}}
	rj, _ := json.Marshal(reasons)
	esc := &store.Run{ID: newID(), Session: run.Session, Parent: parent, Principal: s.principalOf(ctx), Host: s.host, Cwd: run.Cwd,
		Command: run.Command, Parsed: string(pj), Effect: run.Effect, PolicyVerdict: "ask", PolicyReasons: string(rj),
		PolicyMode: PolicyModeGateway, Sandbox: target, Request: run.Request, State: store.StatePending, CreatedAt: time.Now()}
	if err := s.store.InsertRun(esc); err != nil {
		return nil, err
	}
	if id, ok := strings.CutPrefix(parent, "gate:"); ok {
		_ = s.store.LinkGateEvent(id, esc.ID)
	}
	return s.store.GetRun(esc.ID)
}

// sessionApprovals counts the distinct commands a harness session sent for approval in the window.
func (s *Service) sessionApprovals(harness, session, cmd string) (int, error) {
	c := &gateway.Call{Harness: harness}
	c.SessionID = session
	return s.recentApprovals(c, cmd)
}

func refusedText(m map[string]int) string {
	names := map[string]string{cmdrun.ViolationNetwork: "network", cmdrun.ViolationFSWrite: "file writes", cmdrun.ViolationFSRead: "file reads",
		cmdrun.ViolationFSDenied: "file access", cmdrun.ViolationKeychain: "the Keychain", cmdrun.ViolationOther: "system services"}
	var parts []string
	for k, n := range m {
		name := names[k]
		if name == "" {
			name = k
		}
		parts = append(parts, fmt.Sprintf("%s ×%d", name, n))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

func selfName() string {
	if len(os.Args) > 0 && filepath.IsAbs(os.Args[0]) {
		return os.Args[0]
	}
	return "conduit"
}

// sshValueFlags are the ssh options that take a value.
var sshValueFlags = map[string]bool{"-b": true, "-c": true, "-D": true, "-E": true, "-e": true, "-F": true, "-I": true, "-i": true, "-J": true,
	"-L": true, "-l": true, "-m": true, "-O": true, "-o": true, "-p": true, "-Q": true, "-R": true, "-S": true, "-W": true, "-w": true}

// sshHost is the destination host of an ssh segment ("" when it cannot be told).
func sshHost(s *cmdparse.Segment) string {
	for i := 1; i < len(s.Argv); i++ {
		a := s.Argv[i]
		if i < len(s.DynArg) && s.DynArg[i] {
			return ""
		}
		switch {
		case sshValueFlags[a]:
			i++
		case strings.HasPrefix(a, "-"):
		default:
			if _, h, ok := strings.Cut(a, "@"); ok {
				return h
			}
			return a
		}
	}
	return ""
}

// devSSH lets a line that is ssh to a fleet host (plus reads) run outside the sandbox:
// ssh needs ~/.ssh and direct connections, which the srt profiles refuse. The remote
// command is still judged (its segments count for the tier and the deny floor); only a
// line the gateway would merely sandbox is affected, and ssh anywhere else stays confined.
func devSSH(p *cmdparse.Parsed, d *gateway.Decision, hosts []string) {
	if d.Action != gateway.Sandbox || len(hosts) == 0 {
		return
	}
	found := ""
	for i := range p.Segments {
		s := &p.Segments[i]
		switch {
		case s.Bin == "ssh":
			h := sshHost(s)
			if h == "" || !slices.Contains(hosts, h) {
				return
			}
			found = h
		case s.Via == "ssh":
		case s.Effect == cmdparse.EffectRead || s.Effect == cmdparse.EffectNone:
		default:
			return
		}
	}
	if found != "" {
		d.Sandbox = cmdrun.SandboxNone
		d.Reasons = append(d.Reasons, "dev-ssh: ssh to fleet host "+found+" runs outside the sandbox (it needs ~/.ssh); the remote command was judged as well")
	}
}

package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/hollis-labs/libs/core/panics"
	hooks "github.com/hollis-labs/libs/harness/core/interception/hooks"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/service"
)

// MaxHookInput bounds what a hook reads from the harness.
const MaxHookInput = 4 << 20

// hook is `conduit hook <harness>`: one PreToolUse call on stdin, the harness's
// native reply on stdout. A failure to read or decode the call blocks it (exit 2 with
// the reason on stderr, a deny in every supported harness); an internal error while
// deciding falls back to ask, so a Conduit bug never silently blocks a command.
func (c *cmd) hook(args []string) int {
	if len(args) > 0 && args[0] == "install" {
		return c.hookInstall(args[1:])
	}
	if len(args) > 0 && (args[0] == "merge" || args[0] == "unmerge") {
		return c.hookMerge(args[0], args[1:])
	}
	if len(args) == 2 && args[1] == "--writes" {
		return c.hookWrites(args[0])
	}
	boundary := ""
	if len(args) == 3 && (args[1] == "--boundary" || args[1] == "-boundary") {
		boundary, args = args[2], args[:1]
	}
	if len(args) != 1 || (boundary != "" && boundary != gateway.BoundaryHarness && boundary != gateway.BoundaryAuto) ||
		(boundary == gateway.BoundaryAuto && gateway.CanonicalHarness(args[0]) != gateway.Codex) {
		return c.fail("usage: conduit hook claude|codex|gemini|antigravity [--boundary harness|auto (codex) | --writes]  (reads the hook event on stdin)\n       conduit hook install <harness> [-boundary harness|auto] [-conduit PATH] [-env NAME=VALUE]...\n       conduit hook merge|unmerge <harness> -file PATH [-backup-dir DIR] [install flags]")
	}
	block := func(reason string) int {
		msg, code := gateway.FailClosed(reason)
		noteHookFailure(service.HookFailClosed, args[0], reason)
		fmt.Fprintln(c.err, msg)
		return code
	}
	raw, err := io.ReadAll(io.LimitReader(c.in, MaxHookInput+1))
	if err != nil {
		return block("could not read the hook input")
	}
	if len(raw) > MaxHookInput {
		return block("hook input too large")
	}
	call, err := gateway.ParseCall(args[0], raw)
	if err != nil {
		if gateway.IsPostEvent(raw) {
			return ExitOK // a post-tool event cannot block anything; never fail the call over it
		}
		return block(err.Error())
	}
	if boundary == gateway.BoundaryAuto {
		boundary = gateway.CodexBoundary(raw)
	}
	call.Boundary = boundary
	call.Seat, call.Role, call.AgentLabel = os.Getenv("CONDUIT_SEAT"), os.Getenv("CONDUIT_ROLE"), os.Getenv("CONDUIT_AGENT")
	var res *service.GateResult
	perr := panics.Call("cli hook gate", func() error {
		var gerr error
		res, gerr = gateCall(c, call)
		return gerr
	})
	if ref, ok := panics.Ref(perr); ok {
		// A bug in Conduit must not block the agent's command outright: record it and hand the
		// decision to the person at the harness (ask). A post-tool event has nothing to decide.
		noteHookFailure(service.HookFailClosed, args[0], "internal error (ref "+ref+"); fell back to ask")
		if call.IsPost() {
			return ExitOK
		}
		out, eerr := call.Encode(gateway.Reply{Decision: hooks.DecisionAsk,
			Reason: "conduit could not evaluate this command (internal error, ref " + ref + "; details: conduit panics show " + ref + "). Approve it here if it is what you meant to run."})
		if eerr != nil {
			return block(eerr.Error())
		}
		_, _ = c.out.Write(append(out, '\n'))
		return ExitOK
	}
	err = perr
	if err != nil {
		if call.IsPost() {
			fmt.Fprintf(c.err, "conduit gateway: could not record the outcome: %v\n", err)
			noteHookFailure(service.HookRecordError, args[0], "could not record the outcome: "+err.Error())
			return ExitOK
		}
		return block(err.Error())
	}
	if call.IsPost() {
		if call.Harness == gateway.Antigravity {
			_, _ = c.out.Write([]byte("{}\n"))
		}
		return ExitOK
	}
	out, err := call.Encode(res.Reply)
	if err != nil {
		return block(err.Error())
	}
	if len(out) > 0 {
		_, _ = c.out.Write(out)
		_, _ = c.out.Write([]byte("\n"))
	}
	return ExitOK
}

// gateCall is the hook's decision call; tests replace it to simulate an internal error.
var gateCall = func(c *cmd, call *gateway.Call) (*service.GateResult, error) { return c.svc.Gate(c.ctx, call) }

// hookInstall prints the settings a harness needs to send its shell calls here.
func (c *cmd) hookInstall(args []string) int {
	fs := flag.NewFlagSet("hook install", flag.ContinueOnError)
	fs.SetOutput(c.err)
	bin := fs.String("conduit", "", "absolute path of the conduit binary (default: this one)")
	timeout := fs.Int("timeout", 600, "hook timeout in seconds (a critical command waits for approval inside the call)")
	boundary := fs.String("boundary", "", "harness: the harness's own sandbox is the boundary (Codex); Conduit decides, records and routes approvals; auto (Codex): harness when Codex runs sandboxed, else Conduit's sandbox")
	var env multiFlag
	fs.Var(&env, "env", "NAME=VALUE set for the hook (SUBSTRATE_CONFIG, CONDUIT_DATA_DIR); repeatable")
	if len(args) == 0 {
		return c.fail("usage: conduit hook install claude|codex|gemini|antigravity [-conduit PATH] [-env NAME=VALUE]...")
	}
	harness := gateway.CanonicalHarness(args[0])
	if harness == "" {
		return c.fail("unsupported harness %q", args[0])
	}
	if err := fs.Parse(args[1:]); err != nil {
		return ExitError
	}
	if *bin == "" {
		*bin = selfPath()
	}
	snippet, err := gateway.InstallSnippet(harness, gateway.InstallOptions{Binary: *bin, Env: env, Timeout: time.Duration(*timeout) * time.Second, Boundary: *boundary})
	if err != nil {
		return c.fail("%v", err)
	}
	fmt.Fprintln(c.out, snippet)
	return ExitOK
}

func selfPath() string {
	if len(os.Args) > 0 && strings.HasPrefix(os.Args[0], "/") {
		return os.Args[0]
	}
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "conduit"
}

// gate is `conduit gate [-json] "cmd"`: the gateway's decision, recording nothing.
func (c *cmd) gate(args []string) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	fs.SetOutput(c.err)
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	command, err := commandString(fs.Args(), "")
	if err != nil {
		return c.fail("%v", err)
	}
	if inner, ok := gateway.Unwrap(cmdparse.Parse(command)); ok {
		command = inner
	}
	_, d := c.svc.GateCheck(command)
	if *asJSON {
		b, _ := json.MarshalIndent(d, "", "  ")
		fmt.Fprintln(c.out, string(b))
	} else {
		fmt.Fprintf(c.out, "%s  (tier %s, effect %s", strings.ToUpper(string(d.Action)), d.Tier, d.Effect)
		if d.Sandbox != "" {
			fmt.Fprintf(c.out, ", sandbox %s", d.Sandbox)
		}
		fmt.Fprintln(c.out, ")")
		for _, v := range d.Views {
			if v.Tool != "" {
				fmt.Fprintf(c.out, "  %s: registry %s%s\n", v.Tool, v.State, map[bool]string{true: " (tier " + v.Tier + ")", false: ""}[v.Tier != ""])
			}
		}
		for _, r := range d.Reasons {
			fmt.Fprintf(c.out, "  - %s\n", oneLineSafe(r, 200))
		}
		for _, r := range d.RunAlone {
			fmt.Fprintf(c.out, "  run alone (owner rule, sandbox none): %s\n", oneLineSafe(r, 200))
		}
	}
	switch d.Action {
	case gateway.Deny:
		return ExitDenied
	case gateway.Approve, gateway.Split:
		return ExitAsk
	case gateway.Allow, gateway.Sandbox:
	}
	return ExitOK
}

// await is `conduit await [-wait 9m] <run>`: keep waiting for the owner's
// Gatecrasher decision on a pending gateway run, then run it.
func (c *cmd) await(args []string) int {
	fs := flag.NewFlagSet("await", flag.ContinueOnError)
	fs.SetOutput(c.err)
	wait := fs.Duration("wait", 9*time.Minute, "how long to wait for the decision")
	quiet := fs.Bool("q", false, "do not echo the command's output live")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		return c.fail("usage: conduit await [-wait 9m] <run>")
	}
	opts := service.ExecOpts{Notify: func(s string) { fmt.Fprintln(c.err, s) }}
	if !*quiet {
		opts.Stdout, opts.Stderr = c.out, c.err
	}
	run, err := c.svc.AwaitApproval(c.ctx, fs.Arg(0), *wait, opts)
	return c.finishRun(run, err)
}

// effects is `conduit effects export`: the built-in tables as a JSON prior,
// keyed by Registry identity, with the mapping onto classification/2.
func (c *cmd) effects(args []string) int {
	if len(args) != 1 || args[0] != "export" {
		return c.fail("usage: conduit effects export")
	}
	out := map[string]any{
		"schema":  "conduit.effect-table/1",
		"mapping": gateway.EffectMapping(),
		"rules":   gateway.FlagRules(),
		"tools":   cmdparse.Table(),
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Fprintln(c.out, string(b))
	return ExitOK
}

// registryCmd is `conduit registry refresh|status|observe`.
func (c *cmd) registryCmd(args []string) int {
	if len(args) == 0 {
		return c.fail("usage: conduit registry refresh | status | observe [-dry-run]")
	}
	switch args[0] {
	case "refresh":
		st, err := c.svc.RefreshRegistry(c.ctx)
		if err != nil {
			return c.fail("registry refresh: %v", err)
		}
		fmt.Fprintf(c.out, "registry snapshot: %d CLI tools (%d reviewed), boundary %d, written %s\n", st.Tools, st.Reviewed, st.Boundary, st.File)
	case "status":
		st := c.svc.RegistryStatus()
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Fprintln(c.out, string(b))
	case "observe":
		fs := flag.NewFlagSet("registry observe", flag.ContinueOnError)
		fs.SetOutput(c.err)
		dry := fs.Bool("dry-run", false, "print the observations instead of sending them")
		if err := fs.Parse(args[1:]); err != nil {
			return ExitError
		}
		if *dry {
			obs, err := c.svc.ObservationValues(time.Now())
			if err != nil {
				return c.fail("%v", err)
			}
			b, _ := json.MarshalIndent(obs, "", "  ")
			fmt.Fprintln(c.out, string(b))
			return ExitOK
		}
		res, err := c.svc.PublishConfigured(c.ctx, time.Now())
		if err != nil {
			return c.fail("registry observe: %v", err)
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(c.out, string(b))
	default:
		return c.fail("unknown registry command %q", args[0])
	}
	return ExitOK
}

// maxWriteHookInput bounds a write tool's post-tool event, which carries the file content.
const maxWriteHookInput = 32 << 20

// hookWrites records what a harness's own write tool did to files (its post-tool
// event: paths and create/change/delete, never contents) for provenance. It never
// blocks or changes the call: every outcome exits 0.
func (c *cmd) hookWrites(harness string) int {
	raw, err := io.ReadAll(io.LimitReader(c.in, maxWriteHookInput+1))
	if err == nil && len(raw) <= maxWriteHookInput {
		if call, perr := gateway.ParseCall(harness, raw); perr == nil {
			call.Seat, call.Role, call.AgentLabel = os.Getenv("CONDUIT_SEAT"), os.Getenv("CONDUIT_ROLE"), os.Getenv("CONDUIT_AGENT")
			if _, rerr := c.svc.RecordWrites(call); rerr != nil {
				fmt.Fprintf(c.err, "conduit gateway: could not record the write: %v\n", rerr)
				noteHookFailure(service.HookRecordError, harness, "could not record the write: "+rerr.Error())
			}
		}
	}
	if gateway.CanonicalHarness(harness) == gateway.Antigravity {
		_, _ = c.out.Write([]byte("{}\n"))
	}
	return ExitOK
}

// hookMerge is `conduit hook merge|unmerge <harness> -file PATH`: add Conduit's hooks to a
// harness settings file (or take them out again), keeping everything else in it. An
// existing file is copied to -backup-dir first. Merging twice changes nothing.
func (c *cmd) hookMerge(verb string, args []string) int {
	fs := flag.NewFlagSet("hook "+verb, flag.ContinueOnError)
	fs.SetOutput(c.err)
	file := fs.String("file", "", "the settings file to change (created when missing, for merge)")
	backup := fs.String("backup-dir", "", "copy the file here before changing it")
	bin := fs.String("conduit", "", "absolute path of the conduit binary (default: this one)")
	timeout := fs.Int("timeout", 600, "hook timeout in seconds")
	boundary := fs.String("boundary", "", "harness | auto (Codex)")
	var env multiFlag
	fs.Var(&env, "env", "NAME=VALUE set for the hook; repeatable")
	if len(args) == 0 {
		return c.fail("usage: conduit hook %s <harness> -file PATH [-backup-dir DIR] [-conduit PATH] [-env NAME=VALUE]...", verb)
	}
	harness := gateway.CanonicalHarness(args[0])
	if harness == "" {
		return c.fail("unsupported harness %q", args[0])
	}
	if err := fs.Parse(args[1:]); err != nil {
		return ExitError
	}
	if *file == "" {
		return c.fail("hook %s: -file is required", verb)
	}
	if *bin == "" {
		*bin = selfPath()
	}
	opts := gateway.InstallOptions{Binary: *bin, Env: env, Timeout: time.Duration(*timeout) * time.Second, Boundary: *boundary}
	changed, saved, err := gateway.MergeFile(*file, harness, opts, verb == "unmerge", *backup)
	if err != nil {
		return c.fail("hook %s: %v", verb, err)
	}
	switch {
	case !changed:
		fmt.Fprintf(c.out, "%s: unchanged\n", *file)
	case saved != "":
		fmt.Fprintf(c.out, "%s: %sd (backup %s)\n", *file, verb, saved)
	default:
		fmt.Fprintf(c.out, "%s: %sd\n", *file, verb)
	}
	return ExitOK
}

// sync is `conduit sync`: forward this machine's queued gateway records to the Conduit
// that keeps them, then pull its Registry snapshot. It never blocks a hook: run it from
// a timer (launchd, systemd) or by hand.
func (c *cmd) sync(args []string) int {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(c.err)
	asJSON := fs.Bool("json", false, "JSON output")
	quiet := fs.Bool("q", false, "print nothing when all went well")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	res, err := c.svc.Sync(c.ctx)
	if err != nil {
		return c.fail("sync: %v", err)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(c.out, string(b))
	} else if !*quiet || res.PushError != "" || res.FetchError != "" {
		fmt.Fprintf(c.out, "sent %d, queued %d, run states %d", res.Sent, res.Left, res.RunStates)
		if res.Snapshot != "" {
			fmt.Fprintf(c.out, ", registry snapshot of %s", res.Snapshot)
		}
		fmt.Fprintln(c.out)
		if res.PushError != "" {
			fmt.Fprintf(c.out, "push: %s\n", res.PushError)
		}
		if res.FetchError != "" {
			fmt.Fprintf(c.out, "registry snapshot: %s\n", res.FetchError)
		}
	}
	// Records not sent or not kept are always printed, -q too: they stay in this
	// machine's database only.
	if !*asJSON {
		for _, h := range res.Held {
			fmt.Fprintf(c.out, "held %s %s: seat %q is not a manual seat, kept here only\n", h.Kind, h.ID, h.Seat)
		}
		for _, r := range res.Refused {
			fmt.Fprintf(c.out, "refused by the hub %s %s: %s, kept here only\n", r.Kind, r.ID, r.Reason)
		}
	}
	if rs := res.RunSlots; rs != nil && !*asJSON {
		switch {
		case rs.Error != "":
			fmt.Fprintf(c.out, "run slots: %s\n", rs.Error)
		case rs.Orders > 0 || !*quiet:
			fmt.Fprintf(c.out, "run slots: %d active on %s reported to Gatecrasher, %d purge order(s), %d run(s) purged\n", rs.Active, rs.Node, rs.Orders, rs.Purged)
		}
	}
	if res.PushError != "" {
		return ExitError
	}
	return ExitOK
}

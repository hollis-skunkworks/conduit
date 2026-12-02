package cli

import (
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/service"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

func (c *cmd) run(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(c.err)
	var (
		dir     = fs.String("C", "", "working directory")
		timeout = fs.Duration("timeout", 0, "kill the command's process group after this long")
		session = fs.String("session", "", "session label")
		parent  = fs.String("parent", "", "parent reference (turn, tool call, message)")
		retries = fs.Int("retries", 0, "extra attempts for transient failures of read-only commands")
		quiet   = fs.Bool("q", false, "do not echo the command's output live")
		dashC   = fs.String("c", "", "command string")
		sbx     = fs.String("sandbox", "", "confine the command: ro, workspace, workspace-net, protect (policy may require more)")
		gw      = fs.Bool("gateway", false, "decide through the CLI gateway: tier routing, sandbox by tier, owner approval through Gatecrasher")
		via     = fs.String("via", "", "the harness that sent the command (recorded)")
		shape   = fs.Int("shape", 0, "print at most N lines of each stream (head and tail) after the run instead of streaming it; the full output stays recallable")
		wait    = fs.Duration("wait", 0, "with -gateway: how long a critical command waits for the owner's approval")
		pass    multiFlag
	)
	fs.Var(&pass, "env", "variable name exempt from credential scrubbing (repeatable)")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	command, err := commandString(fs.Args(), *dashC)
	if err != nil {
		return c.fail("%v", err)
	}

	rq := service.RunRequest{
		Command: command, Dir: *dir, Session: *session, Parent: *parent, Timeout: *timeout,
		PassEnv: pass, Retries: *retries, Sandbox: *sbx, Gateway: *gw,
	}
	_ = via // recorded on the gate event the run's parent names
	if !*quiet && *shape <= 0 {
		rq.Stdout, rq.Stderr = c.out, c.err
	}

	run, err := c.svc.Run(c.ctx, rq)

	if *gw && errors.Is(err, service.ErrNotAsked) && run != nil && *wait > 0 {
		// A critical gateway run: ask the owner through Gatecrasher and wait.
		run, err = c.svc.AwaitApproval(c.ctx, run.ID, *wait, service.ExecOpts{Stdout: rq.Stdout, Stderr: rq.Stderr,
			Notify: func(s string) { fmt.Fprintln(c.err, s) }})
	}
	if *shape > 0 && !*quiet && run != nil {
		c.printShaped(run, *shape)
	}
	return c.finishRun(run, err)
}

// printShaped prints each stream's head and tail, with a pointer to the full
// (redacted, stored) output. The output shaping half of the assist layer
// (CW-20261201-0030); per-command filters would slot in here.
func (c *cmd) printShaped(run *store.Run, n int) {
	for _, stream := range []string{"stdout", "stderr"} {
		b, err := c.svc.Recall(c.ctx, run.ID, stream, 0)
		if err != nil || len(b) == 0 {
			continue
		}
		w := c.out
		if stream == "stderr" {
			w = c.err
		}
		lines := strings.SplitAfter(string(b), "\n")
		if len(lines) <= n {
			fmt.Fprint(w, string(b))
			continue
		}
		head, tail := n/2, n-n/2
		fmt.Fprint(w, strings.Join(lines[:head], ""))
		fmt.Fprintf(w, "\n[... %d lines omitted; full %s: conduit recall %s%s ...]\n", len(lines)-n, stream, map[bool]string{true: "-stderr ", false: ""}[stream == "stderr"], shortID(run.ID))
		fmt.Fprint(w, strings.Join(lines[len(lines)-tail:], ""))
	}
}

// finishRun prints the footer and maps the run to an exit code: the command's
// own code, or conduit's for a run that did not execute.
func (c *cmd) finishRun(run *store.Run, err error) int {
	if run == nil {
		return c.fail("%v", err)
	}
	c.footer(run, err)
	if err == nil {
		// A sandbox refusal is offered to the owner as an approval to re-run with a wider
		// profile, instead of leaving the agent to give up or work around it.
		if esc, eerr := c.svc.EscalateSandbox(c.ctx, run); eerr != nil {
			fmt.Fprintf(c.err, "conduit: the sandbox refused this command, and asking for a wider sandbox failed: %v\n", eerr)
		} else if esc != nil && esc.Message != "" {
			fmt.Fprintln(c.err, esc.Message)
		}
	}
	if err != nil {
		if errors.Is(err, service.ErrStillPending) || errors.Is(err, service.ErrNoGatecrasher) {
			fmt.Fprintf(c.err, "conduit: %v\n", err)
		}
		return exitFor(err)
	}
	if n := len(run.Attempts); n > 0 {
		a := run.Attempts[n-1]
		switch {
		case a.Class == "timeout":
			return 124 // as coreutils timeout(1)
		case a.StartErr != "":
			return 127
		}
		return a.ExitCode // a signal death is already 128+signal
	}
	return ExitOK
}

func renderPreview(p service.Preview) string {
	var b strings.Builder
	fmt.Fprintf(&b, "command  %s\neffect   %s\nverdict  %s\n", block(p.Command, "         "), p.Decision.Effect, strings.ToUpper(string(p.Decision.Verdict)))
	for _, r := range p.Decision.Reasons {
		if r.Verdict == "allow" && r.Segment == "" {
			continue
		}
		fmt.Fprintf(&b, "  - [%s] %s: %s\n", r.Verdict, visible(r.Rule), oneLineSafe(r.Why, 200))
		if r.Segment != "" && r.Segment != p.Command {
			fmt.Fprintf(&b, "      in: %s\n", oneLineSafe(r.Segment, 200))
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func (c *cmd) footer(run *store.Run, err error) {
	switch run.State {
	case store.StateDenied:
		why := "approval required and not given"
		if err != nil && strings.Contains(err.Error(), "policy") {
			why = "denied by policy"
		}
		fmt.Fprintf(c.err, "conduit: %s — %s (run %s)\n", oneLineSafe(run.Command, 200), why, run.ID)
		var preview []string
		for _, l := range strings.Split(renderPreview(service.Preview{Command: run.Command, Decision: decisionOf(run)}), "\n")[1:] {
			preview = append(preview, "  "+l)
		}
		fmt.Fprintln(c.err, strings.Join(preview, "\n"))
		return
	}
	n := len(run.Attempts)
	if n == 0 && run.State == store.StateExpired {
		when := "before it was decided"
		if !run.ApprovedAt.IsZero() {
			when = "after it was approved (" + run.ApprovedAt.UTC().Format("15:04:05Z") + "), before it ran"
		}
		fmt.Fprintf(c.err, "conduit: run %s expired: the approval window (%s) passed %s. It did not run. Run the original command again to ask again.\n",
			run.ID, c.svc.ApprovalTTL(), when)
		return
	}
	if n == 0 {
		fmt.Fprintf(c.err, "conduit: run %s %s\n", run.ID, run.State)
		return
	}
	a := run.Attempts[n-1]
	dur := a.Ended.Sub(a.Started).Round(time.Millisecond)
	extra := ""
	if n > 1 {
		extra += fmt.Sprintf(", %d attempts", n)
	}
	if a.Truncated {
		extra += ", output truncated"
	}
	if a.Redactions > 0 {
		extra += fmt.Sprintf(", %d redacted", a.Redactions)
	}
	if a.Class != "ok" {
		extra += ", " + a.Class
	}
	fmt.Fprintf(c.err, "conduit: run %s %s exit %d in %s%s  [full output: conduit recall %s]\n",
		run.ID, run.State, a.ExitCode, dur, extra, shortID(run.ID))
}

func shortID(id string) string {
	if i := strings.LastIndexByte(id, '-'); i >= 0 {
		return id[i+1:]
	}
	return id
}

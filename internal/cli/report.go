package cli

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/appdirs"
	"github.com/hollis-labs/tools/conduit/internal/service"
)

// hookFailuresFile is where `conduit hook` notes each fail-closed answer, in the data directory.
const hookFailuresFile = "hook-failures.jsonl"

const maxHookFailuresRead = 4 << 20

// noteHookFailure appends a fail-closed answer to the data directory's log, best effort.
// Only the harness, the seat and the reason are kept; never the command.
func noteHookFailure(harness, reason string) {
	dirs, err := appdirs.Resolve(os.Getenv)
	if err != nil || dirs.Data == "" {
		return
	}
	if len(reason) > 300 {
		reason = reason[:300]
	}
	b, err := json.Marshal(service.HookFailure{At: time.Now().UTC(), Harness: harness, Seat: os.Getenv("CONDUIT_SEAT"), Reason: reason})
	if err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(dirs.Data, hookFailuresFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // fixed name in the private data directory
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.Write(append(b, '\n'))
}

func readHookFailures() []service.HookFailure {
	dirs, err := appdirs.Resolve(os.Getenv)
	if err != nil {
		return nil
	}
	f, err := os.Open(filepath.Join(dirs.Data, hookFailuresFile)) //nolint:gosec // fixed name in the private data directory
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var out []service.HookFailure
	sc := bufio.NewScanner(&limitReader{f: f, n: maxHookFailuresRead})
	for sc.Scan() {
		var h service.HookFailure
		if json.Unmarshal(sc.Bytes(), &h) == nil {
			out = append(out, h)
		}
	}
	return out
}

type limitReader struct {
	f *os.File
	n int64
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, fmt.Errorf("hook failure log larger than %d bytes", maxHookFailuresRead)
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.f.Read(p)
	l.n -= int64(n)
	return n, err
}

// gateReport prints the gateway's traffic per seat: verdict mix, approvals sent to
// the owner, budget hits, policy denies, failures and fail-closed hook answers.
func (c *cmd) gateReport(args []string) int {
	fs := flag.NewFlagSet("gate-report", flag.ContinueOnError)
	fs.SetOutput(c.err)
	since := fs.Duration("since", 24*time.Hour, "report window, ending now")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	to := time.Now()
	rep, err := c.svc.GateReport(to.Add(-*since), to, readHookFailures())
	if err != nil {
		return c.fail("%v", err)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Fprintln(c.out, string(b))
		return ExitOK
	}
	fmt.Fprintf(c.out, "# Conduit gateway report %s to %s (UTC)\n\n", rep.From.UTC().Format("2006-01-02 15:04"), rep.To.UTC().Format("2006-01-02 15:04"))
	if len(rep.Seats) == 0 {
		fmt.Fprintln(c.out, "No gateway calls in this window.")
	} else {
		fmt.Fprintln(c.out, "| seat | harnesses | sessions | calls | allow | sandbox | approve | deny | split | budget hits | failed | fail-closed |")
		fmt.Fprintln(c.out, "|---|---|---|---|---|---|---|---|---|---|---|---|")
		for _, r := range rep.Seats {
			seat := r.Seat
			if r.Manual {
				seat += " (owner's manual sessions)"
			}
			fmt.Fprintf(c.out, "| %s | %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n", seat, counts(r.Harnesses), r.Sessions, r.Calls,
				r.Actions["allow"], r.Actions["sandbox"], r.Actions["approve"], r.Actions["deny"], r.Actions["split"], r.BudgetHits, r.Failed, r.FailClosed)
		}
		fmt.Fprintln(c.out)
		for _, r := range rep.Seats {
			if len(r.Approvals)+len(r.Denied) == 0 && len(r.Violations) == 0 && !r.Manual {
				continue
			}
			fmt.Fprintf(c.out, "## %s\n", r.Seat)
			if r.Manual {
				fmt.Fprintf(c.out, "- the owner's manual sessions, forwarded from %s; agents: %s\n", strings.Join(r.Nodes, ", "), counts(r.Agents))
			}
			for _, a := range r.Approvals {
				fmt.Fprintf(c.out, "- approval (%s, %s): `%s` %s\n", a.Harness, a.At.UTC().Format("01-02 15:04"), oneLineSafe(a.Command, 120), a.State)
			}
			for _, d := range r.Denied {
				fmt.Fprintf(c.out, "- policy deny: %s\n", oneLineSafe(d, 160))
			}
			if len(r.Violations) > 0 {
				fmt.Fprintf(c.out, "- sandbox refusals: %s\n", counts(r.Violations))
			}
			fmt.Fprintln(c.out)
		}
	}
	if len(rep.FailClosed) > 0 {
		fmt.Fprintln(c.out, "## Fail-closed hook answers")
		for _, f := range rep.FailClosed {
			fmt.Fprintf(c.out, "- %s %s %s: %s\n", f.At.UTC().Format("01-02 15:04"), f.Harness, f.Seat, oneLineSafe(f.Reason, 200))
		}
	}
	return ExitOK
}

func counts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

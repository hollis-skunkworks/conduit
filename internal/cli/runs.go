package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/service"
)

// runsCmd is `conduit runs active|purge`: see and clear the runs holding a principal's
// run slots (pending, approved, running). Neither records a run, so both work when the
// principal is at its active-run limit.
func (c *cmd) runsCmd(args []string) int {
	if len(args) == 0 {
		return c.fail("usage: conduit runs active [-principal P] [-json]\n       conduit runs purge <run>... | -stale [-older-than 10m] | -all-pending [-principal P]")
	}
	switch args[0] {
	case "active":
		return c.runsActive(args[1:])
	case "purge":
		return c.runsPurge(args[1:])
	}
	return c.fail("runs: unknown subcommand %q (active, purge)", args[0])
}

func (c *cmd) runsActive(args []string) int {
	fs := flag.NewFlagSet("runs active", flag.ContinueOnError)
	fs.SetOutput(c.err)
	principal := fs.String("principal", "", "only this principal's runs (default: all)")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	runs, err := c.svc.ActiveRuns(*principal)
	if err != nil {
		return c.fail("%v", err)
	}
	if *asJSON {
		type row struct {
			ID        string    `json:"id"`
			State     string    `json:"state"`
			Principal string    `json:"principal"`
			CreatedAt time.Time `json:"created_at"`
			Command   string    `json:"command"`
		}
		out := make([]row, 0, len(runs))
		for _, r := range runs {
			out = append(out, row{r.ID, r.State, r.Principal, r.CreatedAt, oneLineSafe(r.Command, 200)})
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Fprintln(c.out, string(b))
		return ExitOK
	}
	if len(runs) == 0 {
		fmt.Fprintln(c.out, "no active runs")
		return ExitOK
	}
	tw := tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATE\tAGE\tPRINCIPAL\tCOMMAND")
	for _, r := range runs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", shortID(r.ID), r.State, time.Since(r.CreatedAt).Round(time.Second), r.Principal, oneLineSafe(r.Command, 70))
	}
	fmt.Fprintf(tw, "\n%d active\n", len(runs))
	return flushOK(tw)
}

func (c *cmd) runsPurge(args []string) int {
	fs := flag.NewFlagSet("runs purge", flag.ContinueOnError)
	fs.SetOutput(c.err)
	stale := fs.Bool("stale", false, "pending and approved runs older than -older-than")
	older := fs.Duration("older-than", 10*time.Minute, "with -stale: minimum age")
	allPending := fs.Bool("all-pending", false, "every pending run")
	principal := fs.String("principal", "", "with -stale/-all-pending: only this principal's runs")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	rep, err := c.svc.Purge(c.ctx, service.PurgeSelect{IDs: fs.Args(), Stale: *stale, OlderThan: *older, AllPending: *allPending, Principal: *principal}, time.Now())
	if errors.Is(err, service.ErrNothingSelected) {
		return c.fail("%v", err)
	}
	if err != nil {
		return c.fail("%v", err)
	}
	ids := make([]string, 0, len(rep.Skipped))
	for id := range rep.Skipped {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		fmt.Fprintf(c.err, "skipped %s: %s\n", shortID(id), rep.Skipped[id])
	}
	fmt.Fprintf(c.out, "purged %d run(s)\n", len(rep.Purged))
	return ExitOK
}

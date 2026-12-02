package gateway

import (
	"flag"
	"io"
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
)

// RunSpec is what a rewritten call runs: `conduit run --gateway ...`.
type RunSpec struct {
	Env     []string // NAME=VALUE set for conduit (its config and data directory)
	Binary  string   // absolute path of the conduit binary
	Harness string
	Session string
	Parent  string // gate:<event id>
	Dir     string
	Sandbox string
	Wait    string // how long to wait for an approval (approve action), e.g. "9m"
	Command string
}

// Rewrite renders the replacement shell command. Every value is quoted for
// bash, so the original command reaches conduit as one argument, unchanged.
func Rewrite(r RunSpec) string {
	q := func(s string) string {
		out, err := syntax.Quote(s, syntax.LangBash)
		if err != nil {
			// Quote refuses only NUL bytes, which no shell command can carry.
			return "''"
		}
		return out
	}
	var parts []string
	for _, kv := range r.Env {
		name, val, ok := strings.Cut(kv, "=")
		if ok && envName.MatchString(name) {
			parts = append(parts, name+"="+q(val))
		}
	}
	parts = append(parts, q(r.Binary), "run", "--gateway")
	if r.Harness != "" {
		parts = append(parts, "--via", q(r.Harness))
	}
	if r.Session != "" {
		parts = append(parts, "--session", q(r.Session))
	}
	if r.Parent != "" {
		parts = append(parts, "--parent", q(r.Parent))
	}
	if r.Dir != "" {
		parts = append(parts, "-C", q(r.Dir))
	}
	if r.Sandbox != "" {
		parts = append(parts, "--sandbox", q(r.Sandbox))
	}
	if r.Wait != "" {
		parts = append(parts, "--wait", q(r.Wait))
	}
	parts = append(parts, "-c", q(r.Command))
	return strings.Join(parts, " ")
}

// AwaitRewrite renders `conduit await <run>`: the command that executes a gateway run the
// owner already approved, confined as the run records.
func AwaitRewrite(r RunSpec, runID string) string { return AwaitCommand(r, runID, "30s") }

// AwaitCommand renders `conduit await -wait <wait> <run>` with the environment that finds
// the gateway's configuration and store (SUBSTRATE_CONFIG, CONDUIT_DATA_DIR), so the
// command works as printed from any shell, not only from inside a hook.
func AwaitCommand(r RunSpec, runID, wait string) string {
	q := func(s string) string {
		out, err := syntax.Quote(s, syntax.LangBash)
		if err != nil {
			return "''"
		}
		return out
	}
	var parts []string
	for _, kv := range r.Env {
		name, val, ok := strings.Cut(kv, "=")
		if ok && envName.MatchString(name) {
			parts = append(parts, name+"="+q(val))
		}
	}
	parts = append(parts, q(r.Binary), "await", "-wait", q(wait), q(runID))
	return strings.Join(parts, " ")
}

// Unwrap recognizes a command that is itself one plain `conduit run ... -c CMD`
// invocation (an agent following the docs, or a rewrite seen again) and returns
// CMD, so the gateway decides on what will actually run and re-emits its own
// rewrite. Anything else (other flags, an argv form, a pipeline) is returned as
// is and decided as written.
func Unwrap(p *cmdparse.Parsed) (string, bool) {
	if p.Err != "" || len(p.Segments) != 1 {
		return "", false
	}
	s := p.Segments[0]
	if s.Opaque || len(s.Argv) < 2 || path.Base(s.Argv[0]) != "conduit" || s.Argv[1] != "run" || len(s.Wrappers) > 0 || len(s.Redirects) > 0 {
		return "", false
	}
	// The only prefix accepted is conduit's own configuration, which a rewrite
	// carries. It is discarded: the hook re-emits the rewrite with its own.
	for _, e := range s.Env {
		if e != "SUBSTRATE_CONFIG" && e != "CONDUIT_DATA_DIR" {
			return "", false
		}
	}
	for _, r := range s.Risks {
		switch r {
		case "env-sensitive", "path-command", "unknown-binary":
		default:
			return "", false
		}
	}
	for _, d := range s.DynArg {
		if d {
			return "", false
		}
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	for _, name := range []string{"C", "via", "session", "parent", "sandbox", "wait", "timeout", "env"} {
		fs.String(name, "", "")
	}
	fs.Bool("gateway", false, "")
	fs.Bool("q", false, "")
	cmd := fs.String("c", "", "")
	if fs.Parse(s.Argv[2:]) != nil || fs.NArg() > 0 || *cmd == "" {
		return "", false
	}
	return *cmd, true
}

var envName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

func shellJoin(words []string) string {
	q := make([]string, 0, len(words))
	for _, w := range words {
		s, err := syntax.Quote(w, syntax.LangBash)
		if err != nil {
			s = "''"
		}
		q = append(q, s)
	}
	return strings.Join(q, " ")
}

// IsAwait recognizes a plain `<binary> await [-wait D] [-q] <run>`, where binary is the
// absolute path of this conduit (never a program that is merely named conduit).
func IsAwait(p *cmdparse.Parsed, binary string) bool {
	if p.Err != "" || len(p.Segments) != 1 || binary == "" || !path.IsAbs(binary) {
		return false
	}
	s := p.Segments[0]
	if s.Opaque || len(s.Argv) < 3 || s.Argv[0] != binary || s.Argv[1] != "await" || len(s.Wrappers) > 0 || len(s.Redirects) > 0 || len(s.Env) > 0 && !onlyConduitEnv(s.Env) {
		return false
	}
	for i := 2; i < len(s.Argv); i++ {
		if d := s.DynArg; i < len(d) && d[i] {
			return false
		}
	}
	return true
}

func onlyConduitEnv(names []string) bool {
	for _, n := range names {
		if n != "SUBSTRATE_CONFIG" && n != "CONDUIT_DATA_DIR" {
			return false
		}
	}
	return true
}

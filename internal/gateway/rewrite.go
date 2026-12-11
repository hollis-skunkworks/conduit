package gateway

import (
	"flag"
	"io"
	"os"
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

// conduitPassThrough are the conduit subcommands the hook lets through unconfined: await
// only executes a run the owner approved, in the sandbox it was approved with (confining
// it again would nest sandboxes); the others only read Conduit's own records.
var conduitPassThrough = map[string]bool{"await": true, "show": true, "recall": true, "ls": true, "pending": true, "paths": true, "gate": true, "runs": true}

// IsAwait recognizes a plain `<binary> await|show|recall|ls|pending|paths|gate|runs ...` of this
// conduit (binary is its absolute path; never a program that is merely named conduit),
// also when the binary is written with $HOME, ${HOME} or ~ and when SUBSTRATE_CONFIG or
// CONDUIT_DATA_DIR are assigned in front. The arguments after the subcommand must be static.
func IsAwait(p *cmdparse.Parsed, binary string) bool {
	if p.Err != "" || len(p.Segments) != 1 || binary == "" || !path.IsAbs(binary) {
		return false
	}
	s := p.Segments[0]
	// A program written with $HOME is parsed as a dynamic (opaque) command; that is the one
	// dynamic word allowed, and only when it resolves to this binary.
	dynamicBin := len(s.DynArg) > 0 && s.DynArg[0]
	if s.Opaque && !dynamicBin || len(s.Argv) < 2 || len(s.Wrappers) > 0 || len(s.Redirects) > 0 || len(s.Env) > 0 && !onlyConduitEnv(s.Env) {
		return false
	}
	if expandHome(s.Argv[0]) != binary || !conduitPassThrough[s.Argv[1]] {
		return false
	}
	for i := 1; i < len(s.Argv); i++ {
		if d := s.DynArg; i < len(d) && d[i] {
			return false
		}
	}
	return true
}

// expandHome resolves a leading $HOME, ${HOME} or ~ against the user's home directory;
// any other variable leaves the word unresolved (it then matches no binary).
func expandHome(w string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return w
	}
	for _, pre := range []string{"${HOME}", "$HOME", "~"} {
		if rest, ok := strings.CutPrefix(w, pre); ok && (rest == "" || strings.HasPrefix(rest, "/")) {
			return path.Clean(home + rest)
		}
	}
	return w
}

func onlyConduitEnv(names []string) bool {
	for _, n := range names {
		if n != "SUBSTRATE_CONFIG" && n != "CONDUIT_DATA_DIR" {
			return false
		}
	}
	return true
}

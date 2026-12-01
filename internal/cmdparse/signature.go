package cmdparse

import (
	"regexp"
	"slices"
	"strings"
)

// Registry CLI identity. A segment's tool is the Registry record that
// classifies it: tool:cli/<signature>, where the signature is the program's
// base name plus, for subcommand CLIs, the first plain word (tool:cli/git/push).
// Flags are never part of an identity; they are classification rules.
//
// This is a port of contracts.CLISignature in hollis-labs/shared-services
// (registry/contracts/harness.go, commit bceccfe). Conduit cannot import that
// module (its path does not resolve), so the tables are copied and
// TestSignatureParity pins them. Change both together.

// ToolPrefix starts every CLI tool identity.
const ToolPrefix = "tool:cli/"

var sigSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// subcommandCLIs are the programs whose identity includes the subcommand.
var subcommandCLIs = map[string]bool{
	"git": true, "gh": true, "docker": true, "go": true, "npm": true, "pnpm": true, "yarn": true, "cargo": true,
	"kubectl": true, "systemctl": true, "journalctl": false, "apt": true, "apt-get": true, "brew": true, "pip": true,
	"pip3": true, "uv": true, "make": false, "registry": true, "cerberus": true, "warden": true, "torque": true,
	"tether": true, "tesseract": true, "fleet-install": true, "messaging": true, "gcloud": true, "aws": true,
	"az": true, "terraform": true, "helm": true, "bun": true, "npx": false, "composer": true, "php": false,
	"artisan": true, "rails": true, "dotnet": true, "flyctl": true, "fly": true, "wrangler": true, "vercel": true,
	"stack-explorer": true, "codex": true, "claude": true, "ollama": true, "lefthook": true, "goose": true,
	"sqlite3": false, "psql": false, "tailscale": true, "ufw": true, "snap": true, "rustup": true, "deno": true,
	"node": false, "python": false, "python3": false, "bash": false, "sh": false,
}

// sigValueFlags are global flags that take a separate value before the subcommand.
var sigValueFlags = map[string]map[string]bool{
	"git":       {"-C": true, "-c": true, "--git-dir": true, "--work-tree": true, "--namespace": true, "--exec-path": false},
	"docker":    {"-H": true, "--host": true, "--context": true, "-c": true, "--config": true, "-l": true, "--log-level": true},
	"gh":        {"-R": true, "--repo": true},
	"systemctl": {"-M": true, "-H": true, "--host": true, "--machine": true, "-p": true, "--property": true, "-t": true, "--type": true, "-n": true, "--lines": true, "-o": true, "--output": true},
	"npm":       {"--prefix": true, "-w": true, "--workspace": true},
	"pnpm":      {"-C": true, "--dir": true, "--filter": true, "-F": true},
	"yarn":      {"--cwd": true},
	"go":        {"-C": true},
	"cargo":     {"--manifest-path": true, "-Z": true},
	"kubectl":   {"-n": true, "--namespace": true, "--context": true, "-f": false},
	"make":      {"-C": true, "-f": true},
}

// Signature turns a program and its arguments into a Registry CLI signature,
// or "" when none can be formed (a path-like or quoted program).
func Signature(program string, args []string) string {
	if i := strings.LastIndex(program, "/"); i >= 0 {
		program = program[i+1:]
	}
	if !sigSegment.MatchString(program) {
		return ""
	}
	if !subcommandCLIs[program] {
		return program
	}
	skip := false
	for _, a := range args {
		if skip {
			skip = false
			continue
		}
		if strings.HasPrefix(a, "-") {
			skip = sigValueFlags[program][a]
			continue
		}
		if sigSegment.MatchString(a) && strings.ToLower(a) == a && len(a) <= 40 && !strings.ContainsAny(a, "./") {
			return program + "/" + a
		}
		break
	}
	return program
}

// ToolID is the Registry identity of a segment, "" when it has none (opaque,
// no static command word).
func ToolID(s *Segment) string {
	if s.Opaque || len(s.Argv) == 0 || (len(s.DynArg) > 0 && s.DynArg[0]) {
		return ""
	}
	sig := Signature(s.Argv[0], s.Argv[1:])
	if sig == "" {
		return ""
	}
	return ToolPrefix + sig
}

// TableEffect is the built-in table's rating of a binary and subcommand before
// any flag, redirect or script refinement. ok is false when the table does not
// know the binary.
func TableEffect(bin, sub string) (Effect, bool) {
	e, known := binEffect[bin]
	if m, ok := subEffect[bin]; ok {
		if se, ok := m[sub]; ok {
			return se, true
		}
		if se, ok := m["*"]; ok {
			return se, true
		}
	}
	if strings.HasPrefix(bin, "mkfs") {
		return EffectDestructive, true
	}
	return e, known
}

// Recompute sets the command's effect from its segments again, after an
// overlay changed them.
func (p *Parsed) Recompute() {
	if p.Err != "" {
		return
	}
	p.Effect = EffectNone
	for i := range p.Segments {
		p.Effect = MaxEffect(p.Effect, p.Segments[i].Effect)
	}
}

// TableEntry is one row of the built-in effect tables, for export as a prior.
type TableEntry struct {
	Tool   string `json:"tool"`
	Bin    string `json:"bin"`
	Sub    string `json:"sub,omitempty"`
	Effect Effect `json:"effect"`
}

// Table exports the built-in effect tables keyed by Registry identity.
func Table() []TableEntry {
	seen := map[string]bool{}
	var out []TableEntry
	add := func(t TableEntry) {
		if !seen[t.Tool] {
			seen[t.Tool] = true
			out = append(out, t)
		}
	}
	for bin, m := range subEffect {
		for sub, e := range m {
			id := ToolPrefix + bin
			if sub != "*" && subcommandCLIs[bin] {
				id += "/" + sub
			}
			if sub == "*" || !subcommandCLIs[bin] {
				sub = ""
			}
			add(TableEntry{Tool: id, Bin: bin, Sub: sub, Effect: e})
		}
	}
	for bin, e := range binEffect {
		if _, has := subEffect[bin]; has && subcommandCLIs[bin] {
			continue
		}
		add(TableEntry{Tool: ToolPrefix + bin, Bin: bin, Effect: e})
	}
	slices.SortFunc(out, func(a, b TableEntry) int { return strings.Compare(a.Tool, b.Tool) })
	return out
}

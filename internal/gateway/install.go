package gateway

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// InstallOptions shape the hook command a harness runs.
type InstallOptions struct {
	Binary   string
	Env      []string // NAME=VALUE
	Timeout  time.Duration
	Boundary string // "" (Conduit sandboxes) or "harness" (the harness's own sandbox is the boundary)
}

// HookCommand is the shell command a harness runs for its hook.
func HookCommand(harness string, o InstallOptions) (string, error) {
	var parts []string
	for _, kv := range o.Env {
		name, val, ok := strings.Cut(kv, "=")
		if !ok || !envName.MatchString(name) {
			return "", fmt.Errorf("bad -env %q (NAME=VALUE)", kv)
		}
		q, err := syntax.Quote(val, syntax.LangBash)
		if err != nil {
			return "", err
		}
		parts = append(parts, name+"="+q)
	}
	b, err := syntax.Quote(o.Binary, syntax.LangBash)
	if err != nil {
		return "", err
	}
	arg := map[string]string{ClaudeCode: "claude", Codex: "codex", GeminiCLI: "gemini", Antigravity: "antigravity"}[harness]
	parts = append(parts, b, "hook", arg)
	if o.Boundary == BoundaryHarness || o.Boundary == BoundaryAuto && harness == Codex {
		parts = append(parts, "--boundary", o.Boundary)
	}
	return strings.Join(parts, " "), nil
}

// HookConfig is the harness's own hook configuration for the gateway, as a JSON
// value to merge into the file the harness reads:
//
//	claude-code  settings.json (managed-settings.json for a fleet): hooks.PreToolUse, onFailure block
//	codex        hooks.json in CODEX_HOME (or /etc/codex): hooks.PreToolUse
//	gemini-cli   settings.json (system settings for a fleet): hooks.BeforeTool
//	antigravity  hooks.json (~/.gemini/config/ or a workspace .agents/): a named hook
func HookConfig(harness string, o InstallOptions) (map[string]any, error) {
	cmd, err := HookCommand(harness, o)
	if err != nil {
		return nil, err
	}
	secs := int(o.Timeout / time.Second)
	if secs <= 0 {
		secs = 600
	}
	// Write provenance: the harness's own file-writing tools, post-tool, never blocking.
	wo := o
	wo.Boundary = ""
	wcmd, err := HookCommand(harness, wo)
	if err != nil {
		return nil, err
	}
	wcmd += " --writes"
	post := func(matcher, command string) map[string]any {
		return map[string]any{"matcher": matcher, "hooks": []any{map[string]any{"type": "command", "command": command, "timeout": 30}}}
	}
	switch harness {
	case ClaudeCode:
		// PostToolUse on Bash records each call's outcome, which confirms the files a
		// command created (shell provenance); it never blocks.
		return map[string]any{"hooks": map[string]any{
			"PreToolUse": []any{map[string]any{
				"matcher": "Bash",
				"hooks":   []any{map[string]any{"type": "command", "command": cmd, "timeout": secs, "onFailure": "block"}},
			}},
			"PostToolUse": []any{post("Bash", cmd), post(strings.Join(writeTools[ClaudeCode], "|"), wcmd)},
		}}, nil
	case Codex:
		m := "^(" + strings.Join(shellTools[Codex], "|") + ")$"
		return map[string]any{"hooks": map[string]any{
			"PreToolUse":  []any{map[string]any{"matcher": m, "hooks": []any{map[string]any{"type": "command", "command": cmd, "timeout": secs}}}},
			"PostToolUse": []any{post(m, cmd), post("^apply_patch$", wcmd)},
		}}, nil
	case GeminiCLI:
		return map[string]any{"hooks": map[string]any{"BeforeTool": []any{map[string]any{
			"matcher": "run_shell_command",
			"hooks":   []any{map[string]any{"name": "conduit-gateway", "type": "command", "command": cmd, "timeout": secs * 1000}},
		}}}}, nil
	case Antigravity:
		return map[string]any{"conduit-gateway": map[string]any{
			"PreToolUse":  []any{map[string]any{"matcher": "run_command", "hooks": []any{map[string]any{"type": "command", "command": cmd, "timeout": secs}}}},
			"PostToolUse": append([]any{post("run_command", cmd)}, agyWritePosts(post, wcmd)...),
		}}, nil
	}
	return nil, fmt.Errorf("unsupported harness %q", harness)
}

func agyWritePosts(post func(string, string) map[string]any, wcmd string) []any {
	var out []any
	for _, t := range writeTools[Antigravity] {
		out = append(out, post(t, wcmd))
	}
	return out
}

// InstallSnippet renders HookConfig as indented JSON.
func InstallSnippet(harness string, o InstallOptions) (string, error) {
	m, err := HookConfig(harness, o)
	if err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	return string(b), err
}

// MappingRow is one row of the Conduit-to-Registry effect mapping.
type MappingRow struct {
	Conduit        string         `json:"conduit"`
	Classification map[string]any `json:"classification"`
	Tier           string         `json:"gateway_tier"`
}

// EffectMapping is how Conduit's effect classes map onto classification/2 and
// which gateway tier each gets.
func EffectMapping() []MappingRow {
	return []MappingRow{
		{"none", map[string]any{"read_only": true, "effect": "read"}, "ground"},
		{"read", map[string]any{"read_only": true, "effect": "read"}, "ground"},
		{"write", map[string]any{"read_only": false, "destructive": false, "effect": "write"}, "elevated"},
		{"network", map[string]any{"read_only": false, "effect": "network", "open_world": true, "egress": "external"}, "elevated"},
		{"exec", map[string]any{"read_only": false, "effect": "exec", "executes_code": true}, "elevated (sandboxed)"},
		{"destructive", map[string]any{"read_only": false, "destructive": true, "effect": "destructive"}, "critical"},
		{"unknown", map[string]any{"abstained": []string{"effect"}}, "elevated (sandboxed) + draft"},
	}
}

// FlagRules are the built-in flag raises, written as classification/2 rules.
func FlagRules() []map[string]any {
	r := func(sub string, flags []string, effect, why string) map[string]any {
		return map[string]any{"when": map[string]any{"subcommand": sub, "flags_any": flags}, "set": map[string]any{"effect": effect}, "reason": why}
	}
	return []map[string]any{
		r("git/push", []string{"--force", "-f", "--force-with-lease", "--delete", "-d", "--mirror", "--prune"}, "destructive", "rewrites or deletes remote refs"),
		r("git/reset", []string{"--hard", "--merge", "--keep"}, "destructive", "discards work"),
		r("git/clean", []string{"-f", "--force", "-x", "-d"}, "destructive", "deletes untracked files"),
		r("git/checkout", []string{"--force", "-f"}, "destructive", "discards changes"),
		r("git/restore", []string{"--force", "-f"}, "destructive", "discards changes"),
		r("git/branch", []string{"-D"}, "destructive", "deletes an unmerged branch"),
		r("find", []string{"-delete"}, "destructive", "deletes files"),
		r("find", []string{"-exec", "-execdir", "-ok", "-okdir"}, "exec", "runs programs"),
		r("sed", []string{"-i", "--in-place"}, "write", "edits files in place"),
		r("sort", []string{"-o"}, "write", "writes a file"),
	}
}

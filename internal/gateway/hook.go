package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	hooks "github.com/hollis-labs/libs/harness/core/interception/hooks"

	"github.com/hollis-labs/tools/conduit/internal/cmdrun"
)

// Harness names, as the Registry spells them (contracts.CanonicalHarness).
const (
	ClaudeCode  = "claude-code"
	Codex       = "codex"
	GeminiCLI   = "gemini-cli"
	Antigravity = "antigravity"
)

// Harnesses lists the supported adapters with their accepted aliases.
var harnessAliases = map[string]string{
	"claude": ClaudeCode, "claude-code": ClaudeCode,
	"codex":  Codex,
	"gemini": GeminiCLI, "gemini-cli": GeminiCLI,
	"antigravity": Antigravity, "agy": Antigravity,
}

// CanonicalHarness resolves an alias; "" for an unsupported harness.
func CanonicalHarness(name string) string { return harnessAliases[strings.ToLower(name)] }

// shellTools are each harness's native shell tools (the hook matcher's names).
var shellTools = map[string][]string{
	ClaudeCode:  {"Bash"},
	Codex:       {"Bash", "exec_command", "shell", "local_shell"},
	GeminiCLI:   {"run_shell_command"},
	Antigravity: {"run_command"},
}

// ShellTools returns the shell tool names of a harness.
func ShellTools(harness string) []string { return shellTools[harness] }

// Call is a harness's pre-tool event, normalised onto the libs hooks contract
// (hooks.PreToolUseInput) plus what the gateway needs from the native payload.
type Call struct {
	hooks.PreToolUseInput
	Harness string
	Agent   string // subagent id, when the harness says
	Command string // the shell command, "" when the tool is not a shell tool
	Dir     string // the directory the command runs in, if the tool names one
	// native keeps the raw tool input so a rewrite can return every field.
	native map[string]any
	// encoded is true when Antigravity sent argument values JSON-encoded.
	encoded bool
	// Boundary says what confines the commands of this seat: "" (Conduit: elevated
	// commands are rewritten into a Conduit sandbox) or "harness" (the harness's own
	// sandbox is the boundary; Conduit decides, records and routes approvals, and
	// leaves the command as written). Set by the planter (`conduit hook <h> --boundary harness`).
	Boundary string
	// Outcome is a PostToolUse event's summary (exit code, error flag); never output.
	Outcome *Outcome
	// Seat and Role are what the planter says this hook serves (CONDUIT_SEAT, CONDUIT_ROLE).
	Seat, Role string
	// AgentLabel names the agent the hook serves when the installer says (CONDUIT_AGENT,
	// e.g. human-driven:claude-code for the owner's manual sessions).
	AgentLabel string
	// response is a post-tool event's tool response, read only for write provenance (Writes).
	response any
}

// BoundaryHarness makes the harness's own sandbox the boundary.
const BoundaryHarness = "harness"

// Outcome is what a post-tool event says about a finished call: never its output.
type Outcome struct {
	ExitCode *int   `json:"exit_code,omitempty"`
	Failed   bool   `json:"failed"`
	Error    string `json:"error,omitempty"` // a short, redacted error class from the harness
	// Unknown is true when the harness reported only output (Codex): no exit status.
	Unknown bool `json:"unknown,omitempty"`
	// Violations counts sandbox refusals seen in the harness's output (counts only).
	Violations map[string]int `json:"violations,omitempty"`
}

// IsPostEvent reports whether a raw hook payload is a post-tool event.
func IsPostEvent(raw []byte) bool {
	var m struct {
		A string `json:"hook_event_name"`
		B string `json:"hookEventName"`
	}
	_ = json.Unmarshal(raw, &m)
	switch m.A + m.B {
	case "PostToolUse", "AfterTool":
		return true
	}
	return false
}

// IsPost reports whether the event is a post-tool event.
func (c *Call) IsPost() bool { return c.Event == hooks.EventPostToolUse }

// IsShell reports whether the call is one of the harness's shell tools with a command.
func (c *Call) IsShell() bool {
	return slices.Contains(shellTools[c.Harness], c.ToolName) && strings.TrimSpace(c.Command) != ""
}

// ParseCall decodes a harness's PreToolUse (BeforeTool) payload.
func ParseCall(harness string, raw []byte) (*Call, error) {
	h := CanonicalHarness(harness)
	if h == "" {
		return nil, fmt.Errorf("unsupported harness %q (claude, codex, gemini, antigravity)", harness)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("hook input is not a JSON object: %w", err)
	}
	c := &Call{Harness: h}
	c.Event = hooks.EventPreToolUse
	str := func(k string) string { s, _ := m[k].(string); return s }
	switch ev := str("hook_event_name") + str("hookEventName"); ev {
	case "PostToolUse", "AfterTool":
		c.Event = hooks.EventPostToolUse
	}
	switch h {
	case Antigravity:
		c.SessionID, c.Cwd, c.TranscriptPath = str("conversationId"), str("cwd"), str("transcriptPath")
		tc, _ := m["toolCall"].(map[string]any)
		if tc == nil {
			return nil, errors.New("antigravity hook input has no toolCall")
		}
		c.ToolName, _ = tc["name"].(string)
		c.ToolUseID, _ = tc["id"].(string)
		args, _ := tc["args"].(map[string]any)
		c.native = args
		c.Command, c.encoded = agyString(args["CommandLine"])
		c.Dir, _ = agyString(args["Cwd"])
		if c.IsPost() {
			e := str("error")
			c.Outcome = &Outcome{Failed: e != "", Error: firstWords(e)}
		}
	default:
		c.SessionID, c.Cwd, c.TranscriptPath, c.PermissionMode = str("session_id"), str("cwd"), str("transcript_path"), str("permission_mode")
		c.ToolName, c.ToolUseID, c.Agent = str("tool_name"), str("tool_use_id"), str("agent_id")
		in, _ := m["tool_input"].(map[string]any)
		c.native = in
		switch v := in["command"].(type) {
		case string:
			c.Command = v
		case []any: // a Codex argv
			var words []string
			for _, w := range v {
				s, _ := w.(string)
				words = append(words, s)
			}
			c.Command = shellJoin(words)
		}
		if d, ok := in["dir_path"].(string); ok && d != "" { // gemini-cli
			c.Dir = d
		}
		if d, ok := in["workdir"].(string); ok && d != "" { // codex exec_command
			c.Dir = d
		}
		if c.IsPost() {
			c.Outcome = outcomeOf(m)
			c.response = m["tool_response"]
		}
	}
	c.ToolInput = c.native
	if c.Dir == "" {
		c.Dir = c.Cwd
	}
	return c, nil
}

// agyString reads an Antigravity argument value. Values may arrive as plain
// strings or as JSON-encoded strings ("\"npm test\""); encoded reports the latter
// so a rewrite answers in the same form.
func agyString(v any) (string, bool) {
	s, _ := v.(string)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var inner string
		if json.Unmarshal([]byte(s), &inner) == nil {
			return inner, true
		}
	}
	return s, false
}

// Reply is what the gateway tells the harness.
type Reply struct {
	Decision hooks.Decision // "" = no opinion (the harness's own permissions apply)
	Reason   string
	Rewrite  string // a replacement shell command, with Decision allow
	// Context is advice for the agent that does not change the decision (Claude
	// Code and Codex additionalContext; folded into the reason elsewhere).
	Context string
}

// Encode renders a reply in the harness's native output. The exit code is
// always 0: a deny is expressed in JSON, which every supported harness reads.
func (c *Call) Encode(r Reply) ([]byte, error) {
	switch c.Harness {
	case ClaudeCode, Codex:
		if r.Decision == "" && r.Context == "" {
			return nil, nil
		}
		if r.Decision == "" {
			return json.Marshal(map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PreToolUse", "additionalContext": r.Context}})
		}
		dec := string(r.Decision)
		if c.Harness == Codex && r.Decision == hooks.DecisionAsk {
			return nil, errors.New("codex has no ask decision")
		}
		if c.Harness == Codex && r.Decision == hooks.DecisionAllow && r.Rewrite == "" {
			// Codex accepts allow only with updatedInput; a bare allow counts as a failed
			// hook (and Codex fails open). Leave the decision to Codex, keep the context.
			if r.Context == "" {
				return nil, nil
			}
			return json.Marshal(map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PreToolUse", "additionalContext": r.Context}})
		}
		o := map[string]any{"hookEventName": "PreToolUse", "permissionDecision": dec}
		if r.Context != "" {
			o["additionalContext"] = r.Context
		}
		if r.Reason != "" {
			o["permissionDecisionReason"] = r.Reason
		}
		if r.Rewrite != "" {
			if r.Decision != hooks.DecisionAllow {
				return nil, errors.New("a rewrite is only sent with allow")
			}
			in := clone(c.native)
			in["command"] = r.Rewrite
			if c.Harness == Codex {
				delete(in, "workdir") // conduit run carries the directory itself
			}
			o["updatedInput"] = in
		}
		return json.Marshal(map[string]any{"hookSpecificOutput": o})
	case GeminiCLI:
		r.Reason = joinNote(r.Reason, r.Context)
		if r.Decision == "" {
			return []byte("{}"), nil
		}
		if r.Decision == hooks.DecisionAsk {
			return nil, errors.New("gemini-cli hooks have no ask decision")
		}
		o := map[string]any{"decision": string(r.Decision)}
		if r.Reason != "" {
			o["reason"] = r.Reason
		}
		if r.Rewrite != "" {
			in := clone(c.native)
			in["command"] = r.Rewrite
			delete(in, "dir_path")
			o["hookSpecificOutput"] = map[string]any{"tool_input": in}
		}
		return json.Marshal(o)
	case Antigravity:
		r.Reason = joinNote(r.Reason, r.Context)
		d := string(r.Decision)
		if d == "" {
			d = string(hooks.DecisionAllow)
		}
		o := map[string]any{"decision": d}
		if r.Reason != "" {
			o["reason"] = r.Reason
		}
		if r.Rewrite != "" {
			v := r.Rewrite
			if c.encoded {
				b, _ := json.Marshal(r.Rewrite)
				v = string(b)
			}
			o["overwrite"] = map[string]any{"CommandLine": v}
		}
		return json.Marshal(o)
	}
	return nil, fmt.Errorf("unsupported harness %q", c.Harness)
}

// FailClosed renders a deny for when the gateway itself failed: every harness
// blocks on exit code 2 with the reason on stderr, which covers a reply that
// could not be built at all.
func FailClosed(reason string) (stderr string, code int) {
	return "conduit gateway: " + reason + " (the command was not run)", 2
}

func joinNote(reason, note string) string {
	switch {
	case note == "":
		return reason
	case reason == "":
		return note
	}
	return reason + "\n" + note
}

func clone(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// outcomeOf reads an exit code or error from a post-tool payload without keeping
// any output: Claude Code tool_response {stdout, stderr, interrupted}, Codex
// tool_response (exit_code / exitCode when present), Gemini {error}.
func outcomeOf(m map[string]any) *Outcome {
	o := &Outcome{}
	resp := m["tool_response"]
	if s, ok := resp.(string); ok { // some harnesses send the response as a JSON string
		var v any
		if json.Unmarshal([]byte(s), &v) == nil {
			resp = v
		} else {
			// Codex: the command's output text only. No exit status; count sandbox refusals in
			// it (the harness's sandbox is the boundary) and keep nothing of the text.
			o.Unknown = true
			if n, ok := textExitCode(s); ok {
				o.Unknown, o.ExitCode, o.Failed = false, &n, n != 0
			}
			o.Violations = cmdrun.Violations(&cmdrun.Result{Sandbox: "harness", ExitCode: 1, Stderr: []byte(s)})
			return o
		}
	}
	if r, ok := resp.(map[string]any); ok {
		for _, k := range []string{"exit_code", "exitCode", "exit_status"} {
			if n, ok := r[k].(json.Number); ok {
				if i, err := n.Int64(); err == nil {
					v := int(i)
					o.ExitCode = &v
					o.Failed = v != 0
				}
			}
		}
		if e, ok := r["error"].(string); ok && e != "" {
			o.Failed, o.Error = true, firstWords(e)
		}
		if b, ok := r["interrupted"].(bool); ok && b {
			o.Failed, o.Error = true, "interrupted"
		}
	}
	if e, ok := m["error"].(string); ok && e != "" {
		o.Failed, o.Error = true, firstWords(e)
		// Claude Code PostToolUseFailure: "Exit code N ..."
		var n int
		if _, err := fmt.Sscanf(e, "Exit code %d", &n); err == nil {
			o.ExitCode = &n
		}
	}
	return o
}

// textExitCode reads the exit status a harness prints ahead of a command's output
// (Codex: "Exit code: 0" or "Process exited with code 0"), from the first lines only.
func textExitCode(s string) (int, bool) {
	if len(s) > 512 {
		s = s[:512]
	}
	for i, line := range strings.Split(s, "\n") {
		if i >= 6 {
			break
		}
		line = strings.TrimSpace(line)
		for _, pre := range []string{"Exit code:", "Process exited with code"} {
			if rest, ok := strings.CutPrefix(line, pre); ok {
				var n int
				if _, err := fmt.Sscanf(strings.TrimSpace(rest), "%d", &n); err == nil {
					return n, true
				}
			}
		}
	}
	return 0, false
}

// Output is a finished shell call's standard output as the harness reported it, ""
// when it did not (only read to find what a lone `mktemp` created; never stored).
func (c *Call) Output() string {
	switch r := c.response.(type) {
	case map[string]any: // Claude Code {stdout, stderr}
		s, _ := r["stdout"].(string)
		return s
	case string: // Codex: a status header, then "Output:" and the text
		if _, out, ok := strings.Cut(r, "Output:\n"); ok {
			return out
		}
	}
	return ""
}

// firstWords keeps an error's first few words (e.g. "Exit code 1"), enough to
// classify it, never the output that may follow.
func firstWords(e string) string {
	f := strings.Fields(e)
	if len(f) > 4 {
		f = f[:4]
	}
	return strings.Join(f, " ")
}

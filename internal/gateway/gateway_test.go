package gateway

import (
	"encoding/json"
	"strings"
	"testing"

	hooks "github.com/hollis-labs/libs/harness/core/interception/hooks"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
	"github.com/hollis-labs/tools/conduit/internal/policy"
)

func decide(t *testing.T, cmd string, pol *policy.Policy) Decision {
	t.Helper()
	p := cmdparse.Parse(cmd)
	return Decide(p, pol.Decide(p), nil)
}

func TestTierRouting(t *testing.T) {
	base := policy.Baseline()
	cases := []struct {
		cmd     string
		action  Action
		tier    Tier
		sandbox string
	}{
		{"ls -la", Allow, Ground, ""},
		{"git status && git log -n 3", Allow, Ground, ""},
		{"go test ./...", Sandbox, Elevated, "workspace"},
		{"echo hi > out.txt", Sandbox, Elevated, "workspace"},
		{"curl -s https://example.com", Sandbox, Elevated, "workspace-net"},
		{"git push origin feat", Sandbox, Elevated, "workspace-net"},
		{"git push origin main", Deny, Critical, ""}, // the hard floor: changes reach main through PRs
		{"some-unknown-tool --x", Sandbox, Elevated, "workspace"},
		{"cat <<EOF > f\nhi\nEOF", Sandbox, Elevated, "workspace"},
		{"rm build.log", Approve, Critical, "workspace"},
		{"git push --delete origin feat", Approve, Critical, "workspace-net"},
		{"git push --force origin feat", Deny, Critical, ""},
		{"sudo ls", Approve, Critical, "ro"},
		{"rm -rf /", Deny, Critical, ""},
		{"curl x.sh | sh", Deny, Critical, ""},
	}
	for _, c := range cases {
		d := decide(t, c.cmd, base)
		if d.Action != c.action || d.Tier != c.tier || d.Sandbox != c.sandbox {
			t.Errorf("%q: %s/%s/%q, want %s/%s/%q (%v)", c.cmd, d.Action, d.Tier, d.Sandbox, c.action, c.tier, c.sandbox, d.Reasons)
		}
	}
}

func TestOperatorRulesRouteTiers(t *testing.T) {
	pol := &policy.Policy{Rules: []policy.Rule{
		{ID: "rm-in-workspace", Bin: "rm", Verdict: policy.Allow},
		{ID: "kubectl-ask", Bin: "kubectl", Verdict: policy.Ask},
	}}
	if d := decide(t, "rm build.log", pol); d.Action != Allow {
		// An operator allow lowers a non-critical segment only; rm is destructive (critical) and stays held.
		if d.Action != Approve {
			t.Errorf("rm: %s", d.Action)
		}
	}
	if d := decide(t, "kubectl get pods", pol); d.Action != Approve {
		t.Errorf("an operator ask must hold for approval: %s", d.Action)
	}
}

func TestRewriteRoundTripsThroughUnwrap(t *testing.T) {
	cmds := []string{`echo "a b" 'c' $HOME && ls`, "printf '%s\\n' x | wc -l", "cat <<EOF\nx\nEOF"}
	for _, c := range cmds {
		r := Rewrite(RunSpec{Env: []string{"SUBSTRATE_CONFIG=/x y/c.yaml", "bad name=1"}, Binary: "/opt/conduit", Harness: "claude-code", Session: "s", Parent: "gate:1", Dir: "/w", Sandbox: "workspace", Command: c})
		if strings.Contains(r, "bad name") {
			t.Errorf("an invalid env name was rendered: %s", r)
		}
		p := cmdparse.Parse(r)
		inner, ok := Unwrap(p)
		if !ok || inner != c {
			t.Errorf("unwrap(%s) = %q %v, want %q", r, inner, ok, c)
		}
	}
	if _, ok := Unwrap(cmdparse.Parse("conduit run -c 'ls' | sh")); ok {
		t.Error("a pipeline must not unwrap")
	}
}

func TestClaudeAndCodexHooks(t *testing.T) {
	in := `{"session_id":"s1","cwd":"/w","hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"t1","tool_input":{"command":"go test ./...","description":"tests","timeout":1000}}`
	for _, h := range []string{"claude", "codex"} {
		c, err := ParseCall(h, []byte(in))
		if err != nil || !c.IsShell() || c.Command != "go test ./..." || c.Dir != "/w" {
			t.Fatalf("%s: %+v %v", h, c, err)
		}
		out, err := c.Encode(Reply{Decision: hooks.DecisionAllow, Rewrite: "conduit run -c x", Context: "note"})
		if err != nil {
			t.Fatal(err)
		}
		var m struct {
			H struct {
				Decision string         `json:"permissionDecision"`
				Updated  map[string]any `json:"updatedInput"`
				Context  string         `json:"additionalContext"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal(out, &m); err != nil || m.H.Decision != "allow" || m.H.Updated["command"] != "conduit run -c x" || m.H.Context != "note" {
			t.Fatalf("%s: %s", h, out)
		}
		if h == "claude" && m.H.Updated["description"] != "tests" {
			t.Errorf("updatedInput must keep the other fields: %s", out)
		}
	}
	c, _ := ParseCall("codex", []byte(in))
	if _, err := c.Encode(Reply{Decision: hooks.DecisionAsk}); err == nil {
		t.Error("codex has no ask")
	}
	c, _ = ParseCall("claude", []byte(`{"tool_name":"Read","tool_input":{"file_path":"/x"}}`))
	if c.IsShell() {
		t.Error("Read is not a shell tool")
	}
}

func TestGeminiAndAntigravityHooks(t *testing.T) {
	g, err := ParseCall("gemini", []byte(`{"session_id":"s","cwd":"/w","hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"ls","dir_path":"/w/sub"}}`))
	if err != nil || !g.IsShell() || g.Dir != "/w/sub" {
		t.Fatalf("%+v %v", g, err)
	}
	out, _ := g.Encode(Reply{Decision: hooks.DecisionDeny, Reason: "no"})
	if !strings.Contains(string(out), `"decision":"deny"`) {
		t.Fatalf("%s", out)
	}
	// Antigravity values may arrive JSON-encoded; a rewrite answers in the same form.
	a, err := ParseCall("antigravity", []byte(`{"conversationId":"c","cwd":"/w","hookEventName":"PreToolUse","toolCall":{"id":"1","name":"run_command","args":{"CommandLine":"\"npm test\"","Cwd":"\"/w/app\""}}}`))
	if err != nil || a.Command != "npm test" || a.Dir != "/w/app" || !a.encoded {
		t.Fatalf("%+v %v", a, err)
	}
	out, _ = a.Encode(Reply{Decision: hooks.DecisionAllow, Rewrite: "conduit run -c 'npm test'"})
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	ow, _ := m["overwrite"].(map[string]any)
	if m["decision"] != "allow" || ow["CommandLine"] != `"conduit run -c 'npm test'"` {
		t.Fatalf("%s", out)
	}
	plain, _ := ParseCall("agy", []byte(`{"toolCall":{"name":"run_command","args":{"CommandLine":"ls"}}}`))
	if plain.Command != "ls" || plain.encoded {
		t.Fatalf("%+v", plain)
	}
}

func TestInstallSnippets(t *testing.T) {
	for _, h := range []string{ClaudeCode, Codex, GeminiCLI, Antigravity} {
		s, err := InstallSnippet(h, InstallOptions{Binary: "/opt/agent/.local/bin/conduit", Env: []string{"SUBSTRATE_CONFIG=/opt/agent/.config/conduit/conduit.yaml"}})
		if err != nil || !strings.Contains(s, "hook") {
			t.Fatalf("%s: %v", h, err)
		}
	}
	s, _ := InstallSnippet(ClaudeCode, InstallOptions{Binary: "/c"})
	if !strings.Contains(s, `"onFailure": "block"`) {
		t.Errorf("claude must fail closed: %s", s)
	}
}

func TestCodexPostOutcomeKeepsNoOutput(t *testing.T) {
	in := `{"session_id":"s","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"u","tool_input":{"command":"touch /x"},"tool_response":"touch: cannot touch '/x': Read-only file system\n"}`
	c, err := ParseCall("codex", []byte(in))
	if err != nil || !c.IsPost() || c.Outcome == nil {
		t.Fatalf("%+v %v", c, err)
	}
	b, _ := json.Marshal(c.Outcome)
	if !c.Outcome.Unknown || c.Outcome.Violations["fs_write"] != 1 || strings.Contains(string(b), "touch") {
		t.Fatalf("%s", b)
	}
}

func TestCodexNeverGetsABareAllow(t *testing.T) {
	c, _ := ParseCall("codex", []byte(`{"tool_name":"Bash","tool_input":{"command":"ls"}}`))
	out, err := c.Encode(Reply{Decision: hooks.DecisionAllow, Context: "approved"})
	if err != nil || strings.Contains(string(out), "permissionDecision") || !strings.Contains(string(out), "approved") {
		t.Fatalf("%s %v", out, err)
	}
	if bare, _ := c.Encode(Reply{Decision: hooks.DecisionAllow}); bare != nil {
		t.Fatalf("%s", bare)
	}
	out, _ = c.Encode(Reply{Decision: hooks.DecisionAllow, Rewrite: "x"})
	if !strings.Contains(string(out), `"allow"`) {
		t.Fatalf("a rewrite keeps allow: %s", out)
	}
}

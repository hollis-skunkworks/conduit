package service

import (
	"strings"
	"testing"

	"github.com/hollis-labs/tools/conduit/internal/cmdrun"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/policy"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

// ownerDevPolicy is a dev machine's gateway policy: the owner's git network commands and
// gh run outside the sandbox (they need ~/.ssh and the Keychain), as on the owner's laptop.
func ownerDevPolicy() *policy.Policy {
	none := cmdrun.SandboxNone
	return &policy.Policy{Rules: []policy.Rule{
		{ID: "no-telnet", Bin: "telnet", Verdict: policy.Deny},
		{ID: "git-push-owner", Bin: "git", Sub: "push", Verdict: policy.Allow, Sandbox: none},
		{ID: "git-fetch-owner", Bin: "git", Sub: "fetch", Verdict: policy.Allow, Sandbox: none},
		{ID: "git-pull-owner", Bin: "git", Sub: "pull", Verdict: policy.Allow, Sandbox: none},
		{ID: "git-ls-remote-owner", Bin: "git", Sub: "ls-remote", Verdict: policy.Allow, Sandbox: none},
		{ID: "gh-owner", Bin: "gh", Verdict: policy.Allow, Sandbox: none},
		{ID: "ssh-owner", Bin: "ssh", Verdict: policy.Allow, Sandbox: none},
	}}
}

// The commands of the dev-session runs that stalled in the dev sandbox (2026-12-12): a
// loop over two linked worktrees doing reads and a fetch, a loop with a gh read, and Go
// test runs. Reads plus owner-rule network commands run unconfined; builds and tests stay
// confined in the dev profile.
func TestDevSessionCompoundCommands(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", Policy: ownerDevPolicy(), DevProfile: true, Critical: CriticalRecord}))
	cases := []struct {
		name, cmd string
		action    gateway.Action
		sandbox   string
		runAlone  bool
	}{
		{"status and fetch over two worktrees",
			`for d in ~/dev/workspaces/surface-connections-mvp ~/dev/workspaces/substrate-connections-mvp; do echo "=== $d"; cd $d && git status -sb | head -30 && git log --oneline -8 && git remote -v | head -2 && git fetch -q origin && git log --oneline origin/main..HEAD 2>/dev/null | head; git rev-list --left-right --count origin/main...HEAD; done`,
			gateway.Allow, "", false},
		{"fetch, ls-remote, a commit-subject loop and gh",
			`for d in ~/dev/workspaces/surface-connections-mvp ~/dev/workspaces/substrate-connections-mvp; do echo "=== $d"; cd $d && git fetch -q origin && git rev-list --left-right --count origin/main...HEAD && git log --oneline HEAD..origin/main | head -15; git ls-remote --heads origin | grep -i 'connection\|settle' ; done; cd ~/dev/workspaces/surface-connections-mvp && for c in 30022d6 47ae69c b80cdc9; do git log origin/main --oneline --grep="$(git log -1 --format=%s $c)" | head -1; done; gh pr list -R hollis-labs/surface --state all --limit 10 --json number,title,state,headRefName | head -c 1500`,
			gateway.Allow, "", false},
		{"fetch in a linked worktree", `git -C ~/dev/workspaces/substrate-connections-mvp fetch origin`, gateway.Allow, "", false},
		{"go vet and test",
			`cd ~/dev/workspaces/substrate-connections-mvp && export GOFLAGS=-mod=mod GOPROXY=off; (go vet ./... && go test ./... 2>&1 | grep -v '^ok' | grep -v 'no test files') 2>&1 | tail -40; echo EXIT=$?`,
			gateway.Sandbox, cmdrun.SandboxDev, false},
		{"e2e and socket tests",
			`cd ~/dev/workspaces/substrate-connections-mvp && go test ./e2e/ 2>&1 | grep -E -- '--- FAIL|Error|error|dial|denied|not permitted' | head -15; go test ./modules/httphost/ 2>&1 | grep -- '--- FAIL'`,
			gateway.Sandbox, cmdrun.SandboxDev, false},
		{"go and npm checks",
			`cd ~/dev/workspaces/surface-connections-mvp && export GOPROXY=off; go vet ./... 2>&1 | tail -5; go test ./core/... ./app/... ./module/... 2>&1 | grep -v '^ok\|no test files' | tail -20; npm run -s typecheck 2>&1 | tail -10; echo TC=$?; npm run -s lint 2>&1 | tail -10`,
			gateway.Sandbox, cmdrun.SandboxDev, false},
		// One owner-rule segment never unconfines the rest: a build in the same line keeps
		// the whole line confined, and the agent is told to run the fetch on its own.
		{"fetch with a build", `git fetch origin && go build ./...`, gateway.Sandbox, cmdrun.SandboxDev, true},
		{"fetch with a write", `for d in a b; do cd $d && git fetch -q origin && touch .stamp; done`, gateway.Sandbox, cmdrun.SandboxDev, true},
		{"gh with an unknown program", `gh pr list | ./summarize`, gateway.Sandbox, cmdrun.SandboxDev, true},
		// a fetch whose arguments are only known at run time gets no owner rule at all
		{"loop with a dynamic list", `for d in $(ls); do git -C $d fetch; done`, gateway.Sandbox, cmdrun.SandboxDev, false},
	}
	for _, c := range cases {
		_, d := s.GateCheck(c.cmd)
		if d.Action != c.action || d.Sandbox != c.sandbox || (len(d.RunAlone) > 0) != c.runAlone {
			t.Errorf("%s: %s/%s sandbox %q run-alone %v, want %s %q run-alone %v\n%v", c.name, d.Action, d.Tier, d.Sandbox, d.RunAlone,
				c.action, c.sandbox, c.runAlone, strings.Join(d.Reasons, "\n"))
		}
	}
}

// The hard floor sees each iteration of an attested loop, and a critical command in a
// loop is still critical (recorded, confined) under critical: record.
func TestLoopsKeepTheFloor(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", Policy: ownerDevPolicy(), DevProfile: true, Critical: CriticalRecord}))
	for _, c := range []string{
		`for d in build /; do rm -rf $d; done`,
		`for b in feat main; do git push origin $b; done`,
		`for d in ~/.local/share/fleet/releases; do rm -r $d/v1; done`,
		`for h in a; do telnet $h; done`,
	} {
		if _, d := s.GateCheck(c); d.Action != gateway.Deny {
			t.Errorf("%s: %s, want deny (%v)", c, d.Action, d.Reasons)
		}
	}
	_, d := s.GateCheck(`for d in a b; do rm -rf $d/build; git fetch; done`)
	if d.Tier != gateway.Critical || d.Sandbox != cmdrun.SandboxDev {
		t.Errorf("rm in a loop: %s/%s %q", d.Action, d.Tier, d.Sandbox)
	}
	_, d = s.GateCheck(`for f in a b; do codesign -s x $f; done`)
	if d.Sandbox != cmdrun.SandboxDevKeychain || d.Action != gateway.Approve {
		t.Errorf("codesign in a loop must need approval: %s %q", d.Action, d.Sandbox)
	}
}

// A gateway run's command does not inherit Conduit's own configuration.
func TestGatewayRunDropsConduitEnv(t *testing.T) {
	s := newSvc(t, WithEnv([]string{"PATH=/usr/bin:/bin", "SUBSTRATE_CONFIG=/x/conduit.yaml", "CONDUIT_DATA_DIR=/x/data", "HOME=/h"}))
	got := strings.Join(s.childEnv(&store.Run{PolicyMode: PolicyModeGateway}), " ")
	if strings.Contains(got, "SUBSTRATE_CONFIG") || strings.Contains(got, "CONDUIT_DATA_DIR") || !strings.Contains(got, "PATH=") {
		t.Fatalf("gateway run env: %s", got)
	}
	if got := strings.Join(s.childEnv(&store.Run{}), " "); !strings.Contains(got, "SUBSTRATE_CONFIG") {
		t.Fatalf("a plain conduit run keeps its environment: %s", got)
	}
}

package service

import (
	"testing"

	"github.com/hollis-labs/tools/conduit/internal/cmdrun"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/policy"
)

// An approved critical command whose top-level programs all match a sandbox: none rule runs
// unconfined, so it needs one approval, not a failed sandboxed run and a second approval
// (CW-20261211-0002).
func TestApprovedRunKeepsRuleSandboxNone(t *testing.T) {
	pol := &policy.Policy{Rules: []policy.Rule{{ID: "ssh-owner", Bin: "ssh", Verdict: policy.Allow, Sandbox: cmdrun.SandboxNone}}}
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", Policy: pol, DevProfile: true}))
	for _, tc := range []struct {
		cmd, want string
	}{
		{`ssh host 'sudo true'`, cmdrun.SandboxNone},
		{`ssh host 'for x in a; do sudo systemctl restart y; done'`, cmdrun.SandboxNone},
		// a local top-level command the rule does not cover keeps its sandbox
		{`ssh host 'sudo true' && rm -rf build`, cmdrun.SandboxDev},
	} {
		_, d := s.GateCheck(tc.cmd)
		if d.Action != gateway.Approve || d.Sandbox != tc.want {
			t.Errorf("%s: action %s sandbox %q, want approve %q (%v)", tc.cmd, d.Action, d.Sandbox, tc.want, d.Reasons)
		}
	}
}

// An elevated line under a sandbox: none rule (ssh with a remote loop, no sudo) runs unconfined.
func TestElevatedRunKeepsRuleSandboxNone(t *testing.T) {
	pol := &policy.Policy{Rules: []policy.Rule{{ID: "ssh-owner", Bin: "ssh", Verdict: policy.Allow, Sandbox: cmdrun.SandboxNone}}}
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", Policy: pol, DevProfile: true}))
	_, d := s.GateCheck(`ssh build-host 'for o in a b c; do gh api orgs/$o/x --jq ".n"; done'`)
	if d.Action != gateway.Allow || d.Sandbox != "" {
		t.Fatalf("action %s sandbox %q (%v)", d.Action, d.Sandbox, d.Reasons)
	}
}

// With no sandbox rule, an approved critical run is confined as before.
func TestApprovedRunWithoutRuleStaysSandboxed(t *testing.T) {
	s := newSvc(t, WithGateway(GatewayConfig{Binary: "/c", DevProfile: true}))
	_, d := s.GateCheck(`ssh host 'sudo true'`)
	if d.Action != gateway.Approve || d.Sandbox == "" || d.Sandbox == cmdrun.SandboxNone {
		t.Fatalf("action %s sandbox %q", d.Action, d.Sandbox)
	}
}

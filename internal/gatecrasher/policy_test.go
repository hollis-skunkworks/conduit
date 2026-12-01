package gatecrasher

import (
	"testing"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/third_party/approvalapi"
)

// policyRoundTrip has a live policy rule decide a critical request for a client
// that accepts the given rules.
func policyRoundTrip(t *testing.T, accept []string, decider string, pd *approvalapi.PolicyDecision) error {
	t.Helper()
	f, _, c := newFake(t)
	c.Policies = accept
	f.claim = func(r approvalapi.SubmitRequest) approvalapi.DecisionClaims {
		cl := claims(r, approvalapi.OutcomeApproved, approvalapi.Actor{Sub: decider, Kind: approvalapi.KindPolicy})
		cl.Policy = pd
		return cl
	}
	req, err := c.Build(Request{RunID: "r1", Command: "rm /tmp/x/build.log", Cwd: "/tmp/x", Effect: "destructive", Tools: []string{"tool:cli/rm"}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sub, err := c.Submit(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Await(t.Context(), sub.ApprovalID, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Verify(t.Context(), a, req, time.Now())
	return err
}

func TestPolicyDecisionsNeedOptIn(t *testing.T) {
	graduated := &approvalapi.PolicyDecision{Rule: "own-tmp-delete", Version: 1, Graduation: "apr_grad", Reason: "own tmp"}
	// shipped default: no accepted rules, so a policy decision never stands in for the owner
	if err := policyRoundTrip(t, nil, "policy:own-tmp-delete@1", graduated); err == nil {
		t.Fatal("a policy decision was accepted with no rules opted in")
	}
	if err := policyRoundTrip(t, []string{"other-rule"}, "policy:own-tmp-delete@1", graduated); err == nil {
		t.Fatal("a rule not on the list was accepted")
	}
	if err := policyRoundTrip(t, []string{"own-tmp-delete"}, "policy:own-tmp-delete@1", graduated); err != nil {
		t.Fatalf("an opted-in, graduated rule: %v", err)
	}
	// the decider must name the rule it explains, and the owner's graduation must be there
	if err := policyRoundTrip(t, []string{"own-tmp-delete"}, "policy:other-rule@1", graduated); err == nil {
		t.Fatal("a decider naming another rule was accepted")
	}
	ungraduated := &approvalapi.PolicyDecision{Rule: "own-tmp-delete", Version: 1}
	if err := policyRoundTrip(t, []string{"own-tmp-delete"}, "policy:own-tmp-delete@1", ungraduated); err == nil {
		t.Fatal("a decision without the owner's graduation was accepted")
	}
	if err := policyRoundTrip(t, []string{"own-tmp-delete"}, "policy:own-tmp-delete@1", nil); err == nil {
		t.Fatal("a policy decision without its explanation was accepted")
	}
}

package gatecrasher

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/third_party/approvalapi"
)

type fake struct {
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	req   approvalapi.SubmitRequest
	claim func(approvalapi.SubmitRequest) approvalapi.DecisionClaims
}

func newFake(t *testing.T) (*fake, *httptest.Server, Client) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f := &fake{pub: pub, priv: priv}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/gate/v1/approvals", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&f.req)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(approvalapi.SubmitResponse{ApprovalID: "apr_1", Status: approvalapi.StatusPending})
	})
	mux.HandleFunc("GET /api/gate/v1/approvals/apr_1/await", func(w http.ResponseWriter, r *http.Request) {
		c := f.claim(f.req)
		tok, _ := approvalapi.SignDecision(f.priv, "k1", c)
		_ = json.NewEncoder(w).Encode(approvalapi.Approval{ApprovalID: "apr_1", Status: approvalapi.Status(c.Outcome), Decision: tok})
	})
	mux.HandleFunc("GET /api/gate/v1/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(approvalapi.JWKS{Keys: []approvalapi.JWK{approvalapi.PublicJWK("k1", f.pub)}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	key := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(key, []byte("producer-key"), 0o600)
	return f, srv, Client{URL: srv.URL, KeyFile: key, Source: "conduit", OwnerSub: "usr_owner"}
}

func claims(req approvalapi.SubmitRequest, outcome approvalapi.Outcome, decider approvalapi.Actor) approvalapi.DecisionClaims {
	now := time.Now()
	return approvalapi.DecisionClaims{Iss: approvalapi.Issuer, Aud: "conduit", Jti: "d1", Iat: now.Unix(), Exp: now.Add(5 * time.Minute).Unix(),
		ApprovalID: "apr_1", RequestID: req.IdempotencyKey, RequestDigest: req.RequestDigest, Outcome: outcome, Tier: req.Tier, Decider: decider, DecidedAt: now}
}

func roundTrip(t *testing.T, decide func(approvalapi.SubmitRequest) approvalapi.DecisionClaims) error {
	t.Helper()
	f, _, c := newFake(t)
	f.claim = decide
	req, err := c.Build(Request{RunID: "r1", Command: "rm build.log", Cwd: "/w", Effect: "destructive", Tools: []string{"tool:cli/rm"}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sub, err := c.Submit(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if f.req.RequestDigest != req.RequestDigest || f.req.Kind != Kind || f.req.Tier != approvalapi.TierCritical {
		t.Fatalf("submitted %+v", f.req)
	}
	a, err := c.Await(t.Context(), sub.ApprovalID, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Verify(t.Context(), a, req, time.Now())
	return err
}

func TestOwnerApprovalVerifies(t *testing.T) {
	err := roundTrip(t, func(r approvalapi.SubmitRequest) approvalapi.DecisionClaims {
		return claims(r, approvalapi.OutcomeApproved, approvalapi.Actor{Sub: "usr_owner", Kind: approvalapi.KindHuman})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDenialIsReported(t *testing.T) {
	err := roundTrip(t, func(r approvalapi.SubmitRequest) approvalapi.DecisionClaims {
		return claims(r, approvalapi.OutcomeDenied, approvalapi.Actor{Sub: "usr_owner", Kind: approvalapi.KindHuman})
	})
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("%v", err)
	}
}

func TestAnAgentOrAnotherHumanCannotApproveCritical(t *testing.T) {
	for _, who := range []approvalapi.Actor{{Sub: "agt_x", Kind: approvalapi.KindAgent}, {Sub: "usr_other", Kind: approvalapi.KindHuman}} {
		err := roundTrip(t, func(r approvalapi.SubmitRequest) approvalapi.DecisionClaims {
			return claims(r, approvalapi.OutcomeApproved, who)
		})
		if err == nil {
			t.Errorf("%+v approved a critical run", who)
		}
	}
}

func TestADecisionForAnotherRequestIsRefused(t *testing.T) {
	err := roundTrip(t, func(r approvalapi.SubmitRequest) approvalapi.DecisionClaims {
		c := claims(r, approvalapi.OutcomeApproved, approvalapi.Actor{Sub: "usr_owner", Kind: approvalapi.KindHuman})
		c.RequestDigest = "sha256:00"
		return c
	})
	if err == nil {
		t.Fatal("mismatched digest verified")
	}
}

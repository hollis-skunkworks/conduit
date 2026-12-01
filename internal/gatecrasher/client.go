// Package gatecrasher submits Conduit's critical runs to Gatecrasher, the
// portfolio's approval service, and verifies the owner's signed decision.
//
// A decision moves a run only when its Ed25519 signature verifies against
// Gatecrasher's JWKS, it is addressed to this producer, it is for exactly the
// request submitted (request id, digest and tier) and, being critical, it was
// decided by the configured owner as a human. That is the same evidence
// Conduit's own approval asks for (a signed-in person), proven cryptographically.
package gatecrasher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/third_party/approvalapi"
)

// Kind is the approval kind Conduit submits: an approve/deny grant to run one command.
const Kind = "command_run"

// Audience and scope of the grant a command_run asks for.
const (
	Audience = "conduit"
	Scope    = "conduit.run"
)

// Client is a Gatecrasher producer.
type Client struct {
	URL      string // https://gatecrasher.example (or http on loopback)
	KeyFile  string // the producer's identity key (gatecrasher.approval.submit, gatecrasher.approval.read)
	Source   string // the producer name Gatecrasher maps the key to; also the decisions' audience
	OwnerSub string // the owner's registry id: critical decisions must carry it as decider
	// Policies are the live policy rules whose decisions Conduit accepts in the owner's place
	// (decider kind policy, sub "policy:<rule>@<version>"), each still verified against the
	// signature and carrying the owner's graduation. Empty: only the owner decides.
	Policies []string
	HTTP     *http.Client
}

// Configured reports whether the client can be used.
func (c Client) Configured() bool { return c.URL != "" && c.KeyFile != "" && c.OwnerSub != "" }

// Errors.
var (
	ErrNotConfigured = errors.New("gatecrasher is not configured for conduit")
	ErrDenied        = errors.New("the owner denied the run")
	ErrClosed        = errors.New("the approval closed without a decision (expired or withdrawn)")
)

// Request is one critical run to approve.
type Request struct {
	RunID     string
	Command   string // already redacted
	Cwd       string
	Effect    string
	Tools     []string
	Reasons   []string
	Principal string // who submitted the run
	Session   string
	TTL       time.Duration
	// Context is the policy-engine context (conduit.context/1-draft), carried in
	// requested.constraints.context and so covered by the request digest.
	Context map[string]any
}

// Build makes the submit body and its digest.
func (c Client) Build(r Request, now time.Time) (approvalapi.SubmitRequest, error) {
	ttl := r.TTL
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	sum := sha256.Sum256([]byte(r.Command))
	tools := r.Tools
	if tools == nil {
		tools = []string{}
	}
	toolsAny := make([]any, len(tools))
	for i, t := range tools {
		toolsAny[i] = t
	}
	req := approvalapi.SubmitRequest{
		IdempotencyKey: "conduit-run-" + r.RunID,
		Source:         c.source(),
		Kind:           Kind,
		Tier:           approvalapi.TierCritical,
		Principal:      approvalapi.Principal{Sub: orDefault(r.Principal, "conduit"), Kind: approvalapi.KindAgent},
		Requested: approvalapi.Requested{Audience: Audience, Scopes: []string{Scope}, TTLSeconds: int64(ttl / time.Second),
			Constraints: map[string]any{"run_id": r.RunID, "command_sha256": hex.EncodeToString(sum[:]), "cwd": r.Cwd, "effect": r.Effect, "tools": toolsAny}},
		Purpose:   purpose(r),
		Evidence:  approvalapi.Evidence{SessionID: r.Session, PolicyRule: "conduit-gateway-critical"},
		ExpiresAt: now.Add(ttl).UTC().Truncate(time.Second),
	}
	if r.Context != nil {
		req.Requested.Constraints["context"] = r.Context
	}
	d, err := req.Digest()
	if err != nil {
		return req, err
	}
	req.RequestDigest = d
	return req, nil
}

// purpose is what the owner reads on the card: the command (redacted) and why.
func purpose(r Request) string {
	var b strings.Builder
	b.WriteString("Run in ")
	b.WriteString(r.Cwd)
	b.WriteString(":\n")
	cmd := r.Command
	if len(cmd) > 600 {
		cmd = cmd[:600] + " …"
	}
	b.WriteString(cmd)
	for i, why := range r.Reasons {
		if i == 4 {
			break
		}
		b.WriteString("\n- ")
		b.WriteString(why)
	}
	s := b.String()
	if len(s) > 1000 {
		s = s[:1000]
	}
	return s
}

func (c Client) source() string { return orDefault(c.Source, "conduit") }

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func (c Client) base() (string, error) {
	u, err := url.Parse(strings.TrimRight(c.URL, "/"))
	if err != nil || u.User != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", errors.New("invalid Gatecrasher URL")
	}
	h := u.Hostname()
	if u.Scheme == "http" && h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return "", errors.New("the Gatecrasher URL must be https unless it is on loopback")
	}
	return u.String(), nil
}

func (c Client) do(ctx context.Context, method, path string, body any, out any) error {
	if !c.Configured() {
		return ErrNotConfigured
	}
	base, err := c.base()
	if err != nil {
		return err
	}
	key, err := os.ReadFile(c.KeyFile)
	if err != nil {
		return fmt.Errorf("gatecrasher key: %w", err)
	}
	tok := strings.TrimSpace(string(key))
	var rd io.Reader
	if body != nil {
		b, merr := json.Marshal(body)
		if merr != nil {
			return merr
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 75 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := hc.Do(req) //nolint:gosec // the URL is operator configuration, validated above; redirects are refused
	if err != nil {
		return fmt.Errorf("gatecrasher unavailable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e approvalapi.Error
		_ = json.Unmarshal(raw, &e)
		return fmt.Errorf("gatecrasher %s %s: %d %s %s", method, path, resp.StatusCode, e.Code, e.Message)
	}
	if out != nil {
		if err = json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("gatecrasher answer: %w", err)
		}
	}
	return nil
}

// Submit files the request; resubmitting the same run returns the same approval.
func (c Client) Submit(ctx context.Context, req approvalapi.SubmitRequest) (approvalapi.SubmitResponse, error) {
	var out approvalapi.SubmitResponse
	err := c.do(ctx, http.MethodPost, approvalapi.PathApprovals, req, &out)
	if err == nil && out.ApprovalID == "" {
		err = errors.New("gatecrasher returned no approval id")
	}
	return out, err
}

// Await long-polls an approval for up to timeout (Gatecrasher caps it at 60s).
func (c Client) Await(ctx context.Context, id string, timeout time.Duration) (approvalapi.Approval, error) {
	var out approvalapi.Approval
	if timeout > approvalapi.MaxAwait {
		timeout = approvalapi.MaxAwait
	}
	err := c.do(ctx, http.MethodGet, approvalapi.PathApprovals+"/"+url.PathEscape(id)+"/await?timeout="+url.QueryEscape(timeout.String()), nil, &out)
	return out, err
}

// Withdraw closes a pending approval that is no longer wanted.
func (c Client) Withdraw(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, approvalapi.PathApprovals+"/"+url.PathEscape(id)+"/withdraw", map[string]any{}, nil)
}

// Keys fetches the decision-signing keys.
func (c Client) Keys(ctx context.Context) (approvalapi.JWKS, error) {
	var out approvalapi.JWKS
	err := c.do(ctx, http.MethodGet, approvalapi.PathJWKS, nil, &out)
	return out, err
}

// Verify checks a terminal approval's signed decision against the request and
// returns the claims. An approved outcome is returned with a nil error; a denied
// one with ErrDenied; a closed approval without a decision with ErrClosed.
func (c Client) Verify(ctx context.Context, a approvalapi.Approval, req approvalapi.SubmitRequest, now time.Time) (approvalapi.DecisionClaims, error) {
	var zero approvalapi.DecisionClaims
	if a.Status == approvalapi.StatusExpired || a.Status == approvalapi.StatusWithdrawn {
		return zero, ErrClosed
	}
	if a.Decision == "" {
		return zero, fmt.Errorf("approval %s is %s with no decision", a.ApprovalID, a.Status)
	}
	keys, err := c.Keys(ctx)
	if err != nil {
		return zero, err
	}
	return VerifyWithPolicies(keys, a, req, c.source(), c.OwnerSub, c.Policies, now)
}

// VerifyWith is Verify with the keys in hand.
func VerifyWith(keys approvalapi.JWKS, a approvalapi.Approval, req approvalapi.SubmitRequest, audience, owner string, now time.Time) (approvalapi.DecisionClaims, error) {
	return VerifyWithPolicies(keys, a, req, audience, owner, nil, now)
}

// VerifyWithPolicies is VerifyWith that also accepts decisions of the listed live policy rules.
func VerifyWithPolicies(keys approvalapi.JWKS, a approvalapi.Approval, req approvalapi.SubmitRequest, audience, owner string, policies []string, now time.Time) (approvalapi.DecisionClaims, error) {
	claims, err := approvalapi.VerifyDecision(a.Decision, keys, audience, now)
	if err != nil {
		return claims, err
	}
	if claims.ApprovalID != a.ApprovalID {
		return claims, fmt.Errorf("%w: approval_id", approvalapi.ErrMismatch)
	}
	if err := claims.Check(approvalapi.Expect{RequestID: req.IdempotencyKey, RequestDigest: req.RequestDigest,
		Tier: req.Tier, Requested: req.Requested, Owner: owner, Policy: policies}); err != nil {
		return claims, err
	}
	if claims.Narrowed != nil {
		return claims, errors.New("a narrowed decision cannot approve a command run")
	}
	switch claims.Outcome {
	case approvalapi.OutcomeApproved:
		return claims, nil
	case approvalapi.OutcomeDenied:
		return claims, ErrDenied
	}
	return claims, fmt.Errorf("unknown outcome %q", claims.Outcome)
}

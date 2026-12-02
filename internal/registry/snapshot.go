// Package registry reads Registry classifications of CLI tools (tool:cli/*) and
// overlays them on Conduit's parse, and reports what Conduit saw back as
// tool_observation/1 aggregates.
//
// It follows the mcp-gateway's snapshot rule (shared-services
// mcp-gateway/internal/registry): the whole snapshot is fetched page by page or
// not at all, a boundary change mid-fetch discards it, and a classification is
// applied only when it was reviewed for the definition the record carries now
// (review.definition_hash equals the hash of the record's definition). A
// proposal is never applied: it is a suggestion for review.
package registry

import (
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
	"path/filepath"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/third_party/approvalapi"
)

// SnapshotSchema names the on-disk form of a fetched snapshot.
const SnapshotSchema = "conduit.registry-cli/1"

// MaxAge is how old a snapshot may be before it is treated as stale: its
// classifications are then not applied and the built-in tables decide.
// conduit.gateway.registry.max_age sets it (a machine that is often offline keeps a longer one).
var MaxAge = 10 * time.Minute

// Rule is a classification/2 argument or flag rule.
type Rule struct {
	ID     string   `json:"id,omitempty"`
	When   RuleWhen `json:"when"`
	Set    Class    `json:"set"`
	Reason string   `json:"reason,omitempty"`
}

// RuleWhen is a rule's condition.
type RuleWhen struct {
	Subcommand string   `json:"subcommand,omitempty"`
	FlagsAny   []string `json:"flags_any,omitempty"`
	Argument   string   `json:"argument,omitempty"`
	Pattern    string   `json:"pattern,omitempty"`
}

// Class is the part of a classification/2 value Conduit acts on.
type Class struct {
	ReadOnly       *bool  `json:"read_only,omitempty"`
	Destructive    *bool  `json:"destructive,omitempty"`
	Effect         string `json:"effect,omitempty"`
	ExecutesCode   *bool  `json:"executes_code,omitempty"`
	Egress         string `json:"egress,omitempty"`
	SecretAccess   string `json:"secret_access,omitempty"`
	Spend          string `json:"spend,omitempty"`
	ApprovalTier   string `json:"approval_tier,omitempty"`
	InputDependent bool   `json:"input_dependent,omitempty"`
	Rules          []Rule `json:"rules,omitempty"`
}

// Entry is one tool:cli record, reduced.
type Entry struct {
	ID        string `json:"id"`
	Lifecycle string `json:"lifecycle"`
	State     string `json:"state,omitempty"` // review state: reviewed, proposed, pending, ...
	// HashOK is true when the review was made for the definition the record has now.
	HashOK    bool   `json:"hash_ok"`
	Effective *Class `json:"effective,omitempty"`
	Proposed  *Class `json:"proposed,omitempty"`
}

// Snapshot is the reduced, fetched Registry view.
type Snapshot struct {
	Schema    string           `json:"schema"`
	URL       string           `json:"url"`
	FetchedAt time.Time        `json:"fetched_at"`
	Boundary  int64            `json:"boundary"`
	AsOf      string           `json:"as_of"`
	Entries   map[string]Entry `json:"entries"`
}

// Stale reports whether the snapshot is too old to apply at now.
func (s *Snapshot) Stale(now time.Time) bool {
	return s == nil || now.Sub(s.FetchedAt) > MaxAge || s.FetchedAt.After(now.Add(time.Minute))
}

type record struct {
	ID        string          `json:"id"`
	Kind      string          `json:"kind"`
	Lifecycle string          `json:"lifecycle"`
	Payload   json.RawMessage `json:"payload"`
	Review    *struct {
		DefinitionHash string `json:"definition_hash"`
		State          string `json:"state"`
		Effective      *Class `json:"effective"`
		Proposed       *Class `json:"proposed"`
	} `json:"review"`
}

type page struct {
	Records  []record `json:"records"`
	Cursor   string   `json:"cursor"`
	HasMore  bool     `json:"has_more"`
	Boundary int64    `json:"boundary"`
	AsOf     string   `json:"as_of"`
}

// Client fetches snapshots.
type Client struct {
	URL       string
	TokenFile string
	HTTP      *http.Client
}

func (c Client) token() (string, error) {
	b, err := os.ReadFile(c.TokenFile) //nolint:gosec // the operator names the token file
	if err != nil {
		return "", fmt.Errorf("registry token: %w", err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" || strings.ContainsAny(t, " \r\n\t") {
		return "", errors.New("registry token file is empty or malformed")
	}
	return t, nil
}

func (c Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (c Client) base() (string, error) {
	u, err := url.Parse(strings.TrimRight(c.URL, "/"))
	if err != nil || u.User != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("invalid Registry endpoint")
	}
	if u.Scheme == "http" && !loopback(u.Hostname()) {
		return "", errors.New("the Registry endpoint must be https unless it is on loopback")
	}
	return u.String(), nil
}

func loopback(h string) bool { return h == "127.0.0.1" || h == "localhost" || h == "::1" }

// Fetch reads every tool record, page by page, and keeps the tool:cli ones. Any
// failure, including a boundary change mid-fetch, returns an error and no snapshot.
func (c Client) Fetch(ctx context.Context) (*Snapshot, error) {
	base, err := c.base()
	if err != nil {
		return nil, err
	}
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	snap := &Snapshot{Schema: SnapshotSchema, URL: base, Entries: map[string]Entry{}}
	seen := map[string]bool{}
	cursor := ""
	for n := 0; n < 200; n++ {
		args, _ := json.Marshal(map[string]any{"query": map[string]any{"kind": "tool", "limit": 200, "cursor": cursor}})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/snapshot?"+url.Values{"args": {string(args)}}.Encode(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := c.http().Do(req) //nolint:gosec // the endpoint is operator configuration, validated above; redirects are refused
		if err != nil {
			return nil, errors.New("registry unavailable")
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 32<<20+1))
		_ = resp.Body.Close()
		if rerr != nil || resp.StatusCode != http.StatusOK || len(raw) > 32<<20 {
			return nil, fmt.Errorf("registry snapshot unavailable (status %d)", resp.StatusCode)
		}
		var p page
		if err := json.Unmarshal(raw, &p); err != nil || p.Records == nil || p.Boundary < 0 {
			return nil, errors.New("invalid Registry snapshot")
		}
		if _, err := time.Parse(time.RFC3339Nano, p.AsOf); err != nil {
			return nil, errors.New("invalid Registry snapshot time")
		}
		if n == 0 {
			snap.Boundary, snap.AsOf = p.Boundary, p.AsOf
		} else if p.Boundary != snap.Boundary {
			return nil, errors.New("registry snapshot boundary changed")
		}
		for _, r := range p.Records {
			if r.ID == "" {
				return nil, errors.New("invalid Registry record")
			}
			if !strings.HasPrefix(r.ID, "tool:cli/") || r.Kind != "tool" {
				continue
			}
			if _, dup := snap.Entries[r.ID]; dup {
				return nil, errors.New("duplicate Registry snapshot identity")
			}
			snap.Entries[r.ID] = reduce(r)
		}
		if !p.HasMore {
			snap.FetchedAt = time.Now().UTC()
			return snap, nil
		}
		if p.Cursor == "" || seen[p.Cursor] {
			return nil, errors.New("invalid Registry snapshot cursor")
		}
		seen[p.Cursor] = true
		cursor = p.Cursor
	}
	return nil, errors.New("registry snapshot exceeds bounded refresh")
}

func reduce(r record) Entry {
	e := Entry{ID: r.ID, Lifecycle: r.Lifecycle}
	if r.Review == nil {
		return e
	}
	e.State = r.Review.State
	e.Proposed = r.Review.Proposed
	if h, err := CLIDefinitionHash(r.Payload); err == nil && h == r.Review.DefinitionHash {
		e.HashOK = true
		e.Effective = r.Review.Effective
	}
	return e
}

// CLIDefinitionHash is the Registry's definition hash of a CLI tool record
// payload: SHA-256 of the RFC 8785 form of payload.definition.cli
// (registry/contracts hash.go, "CLI hashes its grammar").
func CLIDefinitionHash(payload json.RawMessage) (string, error) {
	var p struct {
		Definition struct {
			CLI json.RawMessage `json:"cli"`
		} `json:"definition"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || len(p.Definition.CLI) == 0 {
		return "", errors.New("no CLI definition")
	}
	canon, err := approvalapi.Canonicalize(p.Definition.CLI)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// Save writes the snapshot atomically, readable by the owner only.
func Save(path string, s *Snapshot) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".registry-cli-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err = tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Load reads a saved snapshot. A missing file is (nil, nil): no Registry view.
func Load(path string) (*Snapshot, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the path is the data directory's snapshot file
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil || s.Schema != SnapshotSchema || s.Entries == nil {
		return nil, errors.New("registry snapshot file is malformed")
	}
	return &s, nil
}

package approvalapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// digestInput is the object the request digest covers.
type digestInput struct {
	Principal Principal       `json:"principal"`
	Requested Requested       `json:"requested"`
	Tier      Tier            `json:"tier"`
	Items     []digestItem    `json:"items,omitempty"`
	Context   *RequestContext `json:"context,omitempty"`
}

// digestItem is what the digest covers of a review item: its id, the producer's digest
// and the fields a decider may edit (always an object).
type digestItem struct {
	ID     string         `json:"id"`
	Digest string         `json:"digest"`
	Fields map[string]any `json:"fields"`
}

// RequestDigest is "sha256:" and the lowercase hex SHA-256 of the RFC 8785 canonical
// JSON of {"principal":…, "requested":…, "tier":…}, encoded as the types in this
// package encode them: act is omitted when empty, constraints is always an object
// (nil becomes {}), and scopes is always an array (nil becomes []).
func RequestDigest(p Principal, r Requested, t Tier) (string, error) {
	return RequestDigestItems(p, r, t, nil)
}

// RequestDigestItems is RequestDigest of a review request: the object also has "items",
// the list of {"id", "digest", "fields"} of each item in request order (fields {} when
// absent). Without items it is RequestDigest, so no earlier digest changes.
func RequestDigestItems(p Principal, r Requested, t Tier, items []Item) (string, error) {
	return requestDigest(p, r, t, items, nil)
}

func requestDigest(p Principal, r Requested, t Tier, items []Item, c *RequestContext) (string, error) {
	in := digestInput{Principal: p, Requested: r, Tier: t, Context: c}
	for _, it := range items {
		f := it.Fields
		if f == nil {
			f = map[string]any{}
		}
		in.Items = append(in.Items, digestItem{ID: it.ID, Digest: it.Digest, Fields: f})
	}
	if r.Constraints == nil {
		r.Constraints = map[string]any{}
	}
	if r.Scopes == nil {
		r.Scopes = []string{}
	}
	in.Requested = r
	raw, err := json.Marshal(in)
	if err != nil {
		return "", fmt.Errorf("request digest: %w", err)
	}
	canon, err := Canonicalize(raw)
	if err != nil {
		return "", fmt.Errorf("request digest: %w", err)
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// RequestDigestContext is RequestDigestItems with the request context: the object also has
// "context" when one is given. Without it the digest is RequestDigestItems'.
func RequestDigestContext(p Principal, r Requested, t Tier, items []Item, c *RequestContext) (string, error) {
	return requestDigest(p, r, t, items, c)
}

// Digest computes the request digest of a submit from its own fields.
func (s SubmitRequest) Digest() (string, error) {
	return requestDigest(s.Principal, s.Requested, s.Tier, s.Items, s.Context)
}

package approvalapi

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
)

// KindReview asks for a decision on each of a list of items: a batch. It grants nothing
// (requested may be empty); each item is approved, approved with edits to its fields, or
// denied, and the signed decision carries every item's outcome (Response.Items).
const KindReview = "review"

// CardReview is the card of a review request: one row per item.
const CardReview CardType = "review"

// Limits on review items.
const (
	MaxItems       = 100
	MaxItemID      = 200
	MaxItemDigest  = 128
	MaxItemTitle   = 200
	MaxItemSummary = 2000
	MaxItemFacts   = 40
	MaxFactLabel   = 64
	MaxFactValue   = 500
	MaxItemFlags   = 16
	MaxItemFields  = 32
	MaxItemNote    = 2000
	maxFieldString = 500
	maxFieldList   = 32
)

var (
	itemIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:/@-]{1,200}$`)
	flagPattern   = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	fieldKey      = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

// Item is one thing a review request asks about. ID, Digest and Fields are covered by the
// request digest; Title, Summary, Facts and Flags are for display only (like Purpose).
type Item struct {
	// ID is the producer's id of the item, unique in the request.
	ID string `json:"id"`
	// Digest is the producer's digest of the item's substance, so a decision on the item
	// can be tied to exactly what was shown.
	Digest  string `json:"digest"`
	Title   string `json:"title"`
	Summary string `json:"summary,omitempty"`
	Facts   []Fact `json:"facts,omitempty"`
	// Flags are short labels a surface shows as badges (why the item needs review).
	Flags []string `json:"flags,omitempty"`
	// Fields are the proposed values a decider may edit: JSON strings, numbers, booleans
	// or arrays of strings.
	Fields map[string]any `json:"fields,omitempty"`
}

// Fact is one label and value a surface shows with an item.
type Fact struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// ItemDecision is the outcome of one item. In a DecideRequest Digest is ignored; in a
// signed decision Gatecrasher sets it from the stored request.
type ItemDecision struct {
	ID      string  `json:"id"`
	Digest  string  `json:"digest,omitempty"`
	Outcome Outcome `json:"outcome"`
	// Edits replace proposed field values; only on an approved item, only keys of the
	// item's Fields.
	Edits map[string]any `json:"edits,omitempty"`
	Note  string         `json:"note,omitempty"`
}

// CardItem is an item as its card shows it, with its outcome once decided.
type CardItem struct {
	Item
	Outcome *ItemDecision `json:"outcome,omitempty"`
}

// ValidateItems checks the items of a review request.
func ValidateItems(items []Item) error {
	if len(items) == 0 || len(items) > MaxItems {
		return fmt.Errorf("a review needs 1 to %d items", MaxItems)
	}
	seen := map[string]bool{}
	for _, it := range items {
		switch {
		case !itemIDPattern.MatchString(it.ID):
			return errors.New("every item needs an id ([A-Za-z0-9._:/@-], at most 200 bytes)")
		case seen[it.ID]:
			return fmt.Errorf("item id %q is repeated", it.ID)
		case it.Digest == "" || len(it.Digest) > MaxItemDigest:
			return fmt.Errorf("item %q needs a digest (at most 128 bytes)", it.ID)
		case strings.TrimSpace(it.Title) == "" || len(it.Title) > MaxItemTitle:
			return fmt.Errorf("item %q needs a title (at most 200 bytes)", it.ID)
		case len(it.Summary) > MaxItemSummary:
			return fmt.Errorf("item %q: summary is too long", it.ID)
		case len(it.Facts) > MaxItemFacts:
			return fmt.Errorf("item %q: too many facts", it.ID)
		case len(it.Flags) > MaxItemFlags:
			return fmt.Errorf("item %q: too many flags", it.ID)
		case len(it.Fields) > MaxItemFields:
			return fmt.Errorf("item %q: too many fields", it.ID)
		}
		seen[it.ID] = true
		for _, f := range it.Facts {
			if strings.TrimSpace(f.Label) == "" || len(f.Label) > MaxFactLabel || len(f.Value) > MaxFactValue {
				return fmt.Errorf("item %q: every fact needs a label (at most 64 bytes) and a value of at most 500 bytes", it.ID)
			}
		}
		for _, f := range it.Flags {
			if !flagPattern.MatchString(f) {
				return fmt.Errorf("item %q: flags are [a-z0-9_.-], at most 64 bytes", it.ID)
			}
		}
		for k, v := range it.Fields {
			if !fieldKey.MatchString(k) {
				return fmt.Errorf("item %q: field names are [a-z0-9_], at most 64 bytes", it.ID)
			}
			if !FieldValue(v) {
				return fmt.Errorf("item %q: field %q must be a string, number, boolean or list of strings", it.ID, k)
			}
		}
	}
	return nil
}

// FieldValue reports whether v is a value a field (or an edit) may hold, as decoded from
// JSON: a string, a number, a boolean, or an array of strings.
func FieldValue(v any) bool {
	switch t := v.(type) {
	case string:
		return len(t) <= maxFieldString
	case float64, bool, int, int64:
		return true
	case []string:
		return len(t) <= maxFieldList
	case []any:
		if len(t) > maxFieldList {
			return false
		}
		for _, e := range t {
			s, ok := e.(string)
			if !ok || len(s) > maxFieldString {
				return false
			}
		}
		return true
	}
	return false
}

// ResolveItems checks a decider's per-item decisions against the request's items and
// returns them complete, in the request's order, with each item's digest set: every item
// exactly once, edits only on approved items and only on the item's fields (an edit equal
// to the proposed value is dropped). Without decisions every item takes outcome. The
// overall outcome must be approved exactly when some item is.
func ResolveItems(items []Item, outcome Outcome, in []ItemDecision) ([]ItemDecision, error) {
	out := make([]ItemDecision, 0, len(items))
	if len(in) == 0 {
		for _, it := range items {
			out = append(out, ItemDecision{ID: it.ID, Digest: it.Digest, Outcome: outcome})
		}
		return out, nil
	}
	byID := map[string]ItemDecision{}
	for _, d := range in {
		if _, dup := byID[d.ID]; dup {
			return nil, fmt.Errorf("item %q is decided twice", d.ID)
		}
		byID[d.ID] = d
	}
	if len(byID) != len(items) {
		return nil, errors.New("items must decide every item of the request exactly once")
	}
	anyApproved := false
	for _, it := range items {
		d, ok := byID[it.ID]
		if !ok {
			return nil, fmt.Errorf("item %q is not decided", it.ID)
		}
		if d.Outcome != OutcomeApproved && d.Outcome != OutcomeDenied {
			return nil, fmt.Errorf("item %q: outcome must be approved or denied", it.ID)
		}
		if len(d.Note) > MaxItemNote {
			return nil, fmt.Errorf("item %q: note is too long", it.ID)
		}
		var edits map[string]any
		for k, v := range d.Edits {
			if d.Outcome != OutcomeApproved {
				return nil, fmt.Errorf("item %q: only an approved item takes edits", it.ID)
			}
			proposed, ok := it.Fields[k]
			if !ok {
				return nil, fmt.Errorf("item %q: %q is not one of its fields", it.ID, k)
			}
			if !FieldValue(v) {
				return nil, fmt.Errorf("item %q: edit %q must be a string, number, boolean or list of strings", it.ID, k)
			}
			if sameValue(proposed, v) {
				continue
			}
			if edits == nil {
				edits = map[string]any{}
			}
			edits[k] = v
		}
		anyApproved = anyApproved || d.Outcome == OutcomeApproved
		out = append(out, ItemDecision{ID: it.ID, Digest: it.Digest, Outcome: d.Outcome, Edits: edits, Note: d.Note})
	}
	if anyApproved != (outcome == OutcomeApproved) {
		return nil, errors.New("outcome must be approved when an item is approved, and denied when none is")
	}
	return out, nil
}

// sameValue compares two field values as JSON would.
func sameValue(a, b any) bool {
	norm := func(v any) any {
		switch t := v.(type) {
		case []string:
			l := make([]any, len(t))
			for i, s := range t {
				l[i] = s
			}
			return l
		case int:
			return float64(t)
		case int64:
			return float64(t)
		}
		return v
	}
	return reflect.DeepEqual(norm(a), norm(b))
}

// checkItems ties a decision's per-item outcomes to the items requested: each item exactly
// once, with its digest; edits only on approved items.
func checkItems(got []ItemDecision, want []Item) error {
	if len(got) != len(want) {
		return fmt.Errorf("%w: items", ErrMismatch)
	}
	byID := map[string]ItemDecision{}
	for _, d := range got {
		byID[d.ID] = d
	}
	for _, it := range want {
		d, ok := byID[it.ID]
		if !ok || d.Digest != it.Digest {
			return fmt.Errorf("%w: item %q", ErrMismatch, it.ID)
		}
		if d.Outcome != OutcomeApproved && d.Outcome != OutcomeDenied {
			return fmt.Errorf("%w: item %q outcome", ErrMismatch, it.ID)
		}
		if d.Outcome != OutcomeApproved && len(d.Edits) > 0 {
			return fmt.Errorf("%w: item %q edits on a denied item", ErrMismatch, it.ID)
		}
	}
	return nil
}

package registry

import (
	"testing"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
)

// The Registry rates gh repo as a whole (its worst case is gh repo delete): destructive,
// critical, writes secrets. A read-only verb keeps its built-in read rating.
func TestGHReadVerbKeepsTheTableRating(t *testing.T) {
	s := snap(Entry{ID: "tool:cli/gh/repo", Lifecycle: "active", State: "reviewed", HashOK: true,
		Effective: &Class{Effect: "destructive", ApprovalTier: "critical", SecretAccess: "writes"}})
	for _, c := range []string{"gh repo view x", "gh repo list"} {
		p := cmdparse.Parse(c)
		v := Overlay(p, s, time.Now())
		if p.Segments[0].Effect != cmdparse.EffectRead || v[0].SecretWrite || v[0].State != StateReviewed {
			t.Errorf("%q: %+v %+v", c, p.Segments[0], v[0])
		}
	}
	p := cmdparse.Parse("gh repo clone hollis-labs/exo /tmp/w")
	v := Overlay(p, s, time.Now())
	if p.Segments[0].Effect != cmdparse.EffectNetwork || v[0].SecretWrite {
		t.Errorf("gh repo clone: %+v %+v", p.Segments[0], v[0])
	}
	p = cmdparse.Parse("gh repo delete x")
	v = Overlay(p, s, time.Now())
	if p.Segments[0].Effect != cmdparse.EffectDestructive || !v[0].SecretWrite {
		t.Errorf("gh repo delete lost its Registry rating: %+v %+v", p.Segments[0], v[0])
	}
}

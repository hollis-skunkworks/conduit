package cmdparse

import "testing"

func TestGHReadVerbsAreReads(t *testing.T) {
	cases := map[string]Effect{
		"gh repo view x":           EffectRead,
		"gh repo list hollis-labs": EffectRead,
		"gh -R o/r pr view 12":     EffectRead,
		"gh pr list --state open":  EffectRead,
		"gh run view 123 --log":    EffectRead,
		"gh pr checks 5":           EffectRead,
		"gh release list":          EffectRead,
		"gh repo delete x":         EffectNetwork,
		"gh pr merge 5":            EffectNetwork,
		"gh release create v1":     EffectNetwork,
		"gh auth status":           EffectNetwork,
		"gh api repos/o/r":         EffectNetwork,
	}
	for cmd, want := range cases {
		p := Parse(cmd)
		if len(p.Segments) != 1 || p.Segments[0].Effect != want {
			t.Errorf("%q: %+v, want %s", cmd, p.Segments, want)
		}
	}
}

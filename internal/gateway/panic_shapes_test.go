package gateway

import (
	"testing"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
)

// Shapes that panicked the cli hook with "slice bounds out of range [1:0]" (CW-20261211-0002).
func TestLinePathsHookPanicShapes(t *testing.T) {
	for name, line := range map[string]string{
		"ssh for loop":   `ssh host 'for t in a b; do printf "%s=%s " $t "$(command -v $t >/dev/null && echo y || echo -)"; done'`,
		"for loop":       `for t in a b; do printf "%s=%s " $t "$(command -v $t >/dev/null && echo y || echo -)"; done`,
		"cd and":         `cd /tmp && ls -la`,
		"cd semicolon":   `cd /tmp; rm -f x`,
		"ssh gh jq loop": `ssh build-host 'for o in a b c; do gh api orgs/$o/actions/runners --jq ".runners[] | \"\(.name)\""; done'`,
		"assign only":    `FOO=bar`,
		"assign then cd": `X=1; cd "$X" && rm y`,
		"redirect only":  `> out.txt`,
	} {
		t.Run(name, func(t *testing.T) {
			p := cmdparse.Parse(line)
			_ = LinePaths(p.Segments, "/work")
			for i := range p.Segments {
				_ = TouchedPaths(&p.Segments[i], "/work")
			}
		})
	}
}

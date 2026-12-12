package cmdparse

import (
	"strings"
	"testing"
)

func argvs(p *Parsed) []string {
	var out []string
	for _, s := range p.Segments {
		out = append(out, strings.Join(s.Argv, " "))
	}
	return out
}

// A for loop over literal words is walked once per word with the variable bound: no
// opaque segment, and every segment carries the value it will run with.
func TestLoopOverLiteralWordsIsAttested(t *testing.T) {
	p := Parse(`for d in ~/dev/workspaces/a ~/dev/workspaces/b; do echo "=== $d"; cd $d && git status -sb | head -30; done`)
	if p.Opaque || p.Err != "" {
		t.Fatalf("opaque: %+v", p.Segments)
	}
	got := strings.Join(argvs(p), " | ")
	want := "echo === ~/dev/workspaces/a | cd ~/dev/workspaces/a | git status -sb | head -30 | echo === ~/dev/workspaces/b | cd ~/dev/workspaces/b | git status -sb | head -30"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	for _, s := range p.Segments {
		if s.Has("dynamic-arg") || s.Via != "for" || s.Depth != 0 {
			t.Errorf("%q: risks %v via %q depth %d", s.Raw, s.Risks, s.Via, s.Depth)
		}
	}
	if p.Effect != EffectRead {
		t.Errorf("effect %s, want read", p.Effect)
	}
}

func TestLoopVariableInSubstitutionAndBraces(t *testing.T) {
	p := Parse(`for c in 30022d6 47ae69c; do git log origin/main --oneline --grep="$(git log -1 --format=%s ${c})" | head -1; done`)
	if p.Opaque {
		t.Fatalf("opaque: %+v", p.Segments)
	}
	var inner []string
	for _, s := range p.Segments {
		if s.Via == "$(" {
			inner = append(inner, strings.Join(s.Argv, " "))
		}
		// --grep="$(...)" is dynamic but cannot become another option
		if s.Bin == "git" && s.Has("dynamic-arg") {
			t.Errorf("%q has dynamic-arg", s.Raw)
		}
	}
	if strings.Join(inner, ",") != "git log -1 --format=%s 30022d6,git log -1 --format=%s 47ae69c" {
		t.Fatalf("substitutions: %v", inner)
	}
}

// Anything the walk could not name the value of stays unattested.
func TestLoopsThatStayOpaque(t *testing.T) {
	for _, c := range []string{
		`for d in $(ls); do rm -rf $d; done`,                                   // the word list runs a command
		`for d in *; do echo $d; done`,                                         // a glob
		`for d in "a b" c; do echo $d; done`,                                   // a value the shell would split
		`for d in a{1,2}; do echo $d; done`,                                    // brace expansion
		`for d in $HOME; do echo $d; done`,                                     // a variable
		`for d in a b; do d=/; rm -rf $d; done`,                                // the body reassigns the variable
		`for d in a b; do read d; echo $d; done`,                               // read rebinds it
		`for d in a b; do eval "d=/"; rm -rf $d; done`,                         // eval rebinds it
		`for d in a; do for d in b; do :; done; echo $d; done`,                 // an inner loop reuses the name
		`for d; do echo $d; done`,                                              // "$@"
		`for ((i=0;i<3;i++)); do echo $i; done`,                                // C-style
		`for d in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do echo $d; done`, // over the cap
	} {
		if p := Parse(c); !p.Opaque {
			t.Errorf("%s: attested: %v", c, argvs(p))
		}
	}
}

func TestLoopVariableUnboundAfterLoop(t *testing.T) {
	p := Parse(`for d in a; do echo $d; done; rm -rf $d`)
	last := p.Segments[len(p.Segments)-1]
	if last.Bin != "rm" || !last.DynArg[len(last.DynArg)-1] {
		t.Fatalf("after the loop $d is not the loop's value: %+v", last)
	}
}

func TestExportIsAttested(t *testing.T) {
	p := Parse(`export GOPROXY=off; go vet ./...`)
	if p.Opaque || p.Segments[0].Bin != "export" || p.Segments[0].Effect != EffectNone || p.Segments[0].Has("env-sensitive") {
		t.Fatalf("%+v", p.Segments)
	}
	p = Parse(`export GOFLAGS=-mod=mod GOPROXY=off`)
	if p.Opaque || !p.Segments[0].Has("env-sensitive") {
		t.Fatalf("GOFLAGS changes how go runs: %+v", p.Segments)
	}
	for _, c := range []string{`export X=$(id)`, `export -f f`, `declare X=1`, `export A[0]=1`} {
		if p := Parse(c); !p.Opaque {
			t.Errorf("%s: attested %+v", c, p.Segments)
		}
	}
}

func TestOptionSafeDynamicWords(t *testing.T) {
	for c, risky := range map[string]bool{
		`echo "=== $x"`:          false,
		`echo EXIT=$?`:           false,
		`git log --grep="$(id)"`: false,
		`git log $x`:             true,
		`git log "$x"`:           true,
		`git log -n$x`:           true, // a short option cluster can grow
		`find . -name "$x"`:      true, // "$x" could be -delete
	} {
		p := Parse(c)
		var s *Segment
		for i := range p.Segments {
			if p.Segments[i].Depth == 0 && p.Segments[i].Via == "" {
				s = &p.Segments[i]
			}
		}
		if s == nil || s.Has("dynamic-arg") != risky {
			t.Errorf("%s: dynamic-arg %v, want %v", c, s != nil && s.Has("dynamic-arg"), risky)
		}
	}
}

func TestReadOnlyGitSubcommands(t *testing.T) {
	for c, want := range map[string]Effect{
		"git ls-remote --heads origin":    EffectNetwork,
		"git merge-base HEAD origin/main": EffectRead,
		"git for-each-ref refs/heads":     EffectRead,
		"git worktree list":               EffectRead,
		"git worktree add ../x":           EffectWrite,
		"git stash list":                  EffectRead,
		"git stash drop":                  EffectDestructive,
		"git rev-list --count HEAD":       EffectRead,
		"git remote -v":                   EffectRead,
	} {
		if p := Parse(c); p.Segments[0].Effect != want {
			t.Errorf("%s: %s, want %s", c, p.Segments[0].Effect, want)
		}
	}
}

// Nested loops cannot multiply the walk: past the iteration budget a loop is opaque.
func TestNestedLoopsAreBounded(t *testing.T) {
	w := "a b c d e f g h i j k l m n o p"
	p := Parse("for x in " + w + "; do for y in " + w + "; do for z in " + w + "; do echo $x$y$z; done; done; done")
	if !p.Opaque || len(p.Segments) > 200 {
		t.Fatalf("opaque %v, %d segments", p.Opaque, len(p.Segments))
	}
	if p := Parse("for x in a b; do for y in c d; do echo $x$y; done; done"); p.Opaque || len(p.Segments) != 4 {
		t.Fatalf("small nested loops: opaque %v %v", p.Opaque, argvs(p))
	}
}

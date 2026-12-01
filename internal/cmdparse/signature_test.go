package cmdparse

import "testing"

// TestSignatureParity pins the port of the Registry's contracts.CLISignature
// (shared-services registry/contracts/harness.go at bceccfe): the same inputs
// give the same identities.
func TestSignatureParity(t *testing.T) {
	cases := []struct {
		cmd, want string
	}{
		{"git status", "tool:cli/git/status"},
		{"git -C /repo push --force origin main", "tool:cli/git/push"},
		{"/usr/bin/git log -n 3", "tool:cli/git/log"},
		{"docker --context prod ps", "tool:cli/docker/ps"},
		{"systemctl --user -n 5 status x", "tool:cli/systemctl/status"},
		{"gh -R o/r pr list", "tool:cli/gh/pr"},
		{"ls -la", "tool:cli/ls"},
		{"make -C dir test", "tool:cli/make"},
		{"go", "tool:cli/go"},
		{"git ./weird", "tool:cli/git"},
		{"timeout 5 rg TODO .", "tool:cli/rg"},
	}
	for _, c := range cases {
		p := Parse(c.cmd)
		if len(p.Segments) == 0 {
			t.Fatalf("%q: no segments", c.cmd)
		}
		if got := p.Segments[0].Tool; got != c.want {
			t.Errorf("%q: tool %q, want %q", c.cmd, got, c.want)
		}
	}
	if Signature("./build.sh", nil) != "build.sh" || Signature("'x y'", nil) != "" {
		t.Error("program names")
	}
}

func TestDynamicCommandWordHasNoIdentity(t *testing.T) {
	p := Parse(`$X status`)
	if p.Segments[0].Tool != "" {
		t.Fatalf("dynamic command word got %q", p.Segments[0].Tool)
	}
}

func TestTableExportIsUniqueAndKeyed(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Table() {
		if seen[e.Tool] {
			t.Fatalf("duplicate %s", e.Tool)
		}
		seen[e.Tool] = true
	}
	for _, want := range []string{"tool:cli/git/push", "tool:cli/rm", "tool:cli/make", "tool:cli/journalctl"} {
		if !seen[want] {
			t.Errorf("missing %s", want)
		}
	}
}

func TestBareGitIsRead(t *testing.T) {
	for _, c := range []string{"git --version", "git", "git --help"} {
		if e := Parse(c).Effect; e != EffectRead {
			t.Errorf("%q: %s", c, e)
		}
	}
	if e := Parse("git -c core.pager=x log").Segments[0].Effect; e == EffectRead {
		t.Error("git -c can run programs; it must not be read")
	}
}

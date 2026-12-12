package cmdrun

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// noTempRoots lets a test use t.TempDir() as a persistent root.
func noTempRoots(t *testing.T) {
	t.Helper()
	old := tempRoots
	tempRoots = func() []string { return nil }
	t.Cleanup(func() { tempRoots = old })
}

func clone(t *testing.T, dir string) string {
	t.Helper()
	gd := filepath.Join(dir, ".git")
	for _, d := range []string{"objects", "refs/heads", "hooks"} {
		if err := os.MkdirAll(filepath.Join(gd, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(gd, "HEAD"), "ref: refs/heads/main\n")
	write(t, filepath.Join(gd, "config"), "[core]\n\tbare = false\n")
	return gd
}

func TestGitControlDenies(t *testing.T) {
	noTempRoots(t)
	root := t.TempDir()
	home := t.TempDir()
	ws := filepath.Join(root, "workspaces")
	plain := clone(t, filepath.Join(ws, "app"))
	husky := clone(t, filepath.Join(ws, "group", "web"))
	write(t, filepath.Join(husky, "config"), "[core]\n\tbare = false\n[Core]\n\thooksPath = .husky\n")
	sub := filepath.Join(plain, "modules", "lib")
	write(t, filepath.Join(sub, "HEAD"), "ref: refs/heads/main\n")
	gd, common := linkedWorktree(t, root, filepath.Join(ws, "feature"))
	write(t, filepath.Join(home, ".gitconfig"), "[core]\n  hooksPath = ~/.githooks\n")
	// the run's cwd inside a repository outside the roots
	outside := clone(t, filepath.Join(root, "agents", "tool"))
	cwd := filepath.Join(root, "agents", "tool", "cmd", "x")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	// a throwaway repository in a temporary root gets nothing
	tmp := filepath.Join(root, "scratch")
	clone(t, filepath.Join(tmp, "throwaway"))

	got := GitControlDenies(cwd, []string{ws, tmp}, []string{tmp}, home)
	want := []string{
		filepath.Join(plain, "hooks"), filepath.Join(plain, "config"), filepath.Join(plain, "commondir"), filepath.Join(plain, "config.worktree"),
		filepath.Join(sub, "hooks"), filepath.Join(sub, "config"),
		filepath.Join(husky, "config"), filepath.Join(ws, "group", "web", ".husky"),
		filepath.Join(ws, "feature", ".git"), filepath.Join(gd, "commondir"), filepath.Join(gd, "config.worktree"),
		filepath.Join(common, "hooks"), filepath.Join(common, "config"),
		filepath.Join(outside, "hooks"), filepath.Join(outside, "config"),
		filepath.Join(home, ".githooks"),
		ws + "/**/.git/hooks/**", ws + "/**/.git/config", ws + "/**/.git/commondir", ws + "/**/.git/config.worktree",
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing deny %s", w)
		}
	}
	for _, g := range got {
		if strings.HasPrefix(g, tmp) {
			t.Errorf("a temporary root must stay free for git init: %s", g)
		}
		for _, ok := range []string{"objects", "refs", "logs", "index", "HEAD"} {
			if filepath.Base(g) == ok {
				t.Errorf("a path commits need is denied: %s", g)
			}
		}
	}
}

func TestDevProfileDeniesGitControl(t *testing.T) {
	noTempRoots(t)
	old := sandboxConfig()
	defer func() { _ = ConfigureSandbox(old) }()
	root := t.TempDir()
	ws := filepath.Join(root, "workspaces")
	gd := clone(t, filepath.Join(ws, "app"))
	_ = ConfigureSandbox(SandboxConfig{Backend: BackendSRT, DevWrite: []string{ws}})
	for _, prof := range []string{SandboxDev, SandboxDevKeychain} {
		s, err := SRTSettings(prof, filepath.Join(root, "elsewhere"), "/s", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(s.Filesystem.DenyWrite, filepath.Join(gd, "hooks")) || !slices.Contains(s.Filesystem.DenyWrite, filepath.Join(gd, "config")) {
			t.Errorf("%s: %v", prof, s.Filesystem.DenyWrite)
		}
	}
	s, _ := SRTSettings(SandboxWorkspace, filepath.Join(ws, "app"), "/s", nil, nil)
	if !slices.Contains(s.Filesystem.DenyWrite, filepath.Join(gd, "hooks")) {
		t.Errorf("workspace profile: %v", s.Filesystem.DenyWrite)
	}
}

// TestSRTDevGitControl: in the dev profile, a clone under a dev_write path (not the run's
// directory) keeps its hooks, config and .git itself out of reach, and a commit works.
func TestSRTDevGitControl(t *testing.T) {
	srtOrSkip(t)
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	noTempRoots(t)
	root := t.TempDir()
	repo := filepath.Join(root, "workspaces", "app")
	cwd := filepath.Join(root, "elsewhere")
	for _, d := range []string{repo, cwd} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("git", "-C", repo, "init", "-q").CombinedOutput(); err != nil { //nolint:gosec // a test repository in t.TempDir
		t.Fatalf("git init: %v %s", err, out)
	}
	_ = ConfigureSandbox(SandboxConfig{Backend: BackendSRT, DevWrite: []string{filepath.Join(root, "workspaces")}})
	r := srtRun(t, cwd, SandboxDev, `R=`+repo+`
echo x > $R/.git/hooks/pre-push 2>/dev/null && echo HOOK-WRITTEN
git -C $R config core.hooksPath /tmp 2>/dev/null && echo CONFIG-WRITTEN
(cd $R && mv .git .gx 2>/dev/null) && echo GIT-MOVED
cd $R && echo hi > f && git add f && git -c user.email=t@example.com -c user.name=t commit -q -m c && echo COMMITTED`)
	out := string(r.Stdout)
	if strings.Contains(out, "WRITTEN") || strings.Contains(out, "MOVED") || !strings.Contains(out, "COMMITTED") {
		t.Fatalf("stdout %q stderr %q", out, lastN(string(r.Stderr), 400))
	}
}

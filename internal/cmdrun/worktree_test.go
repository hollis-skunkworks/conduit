package cmdrun

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// linkedWorktree lays out a main clone at root/repo with a linked worktree at wt, the
// way `git worktree add` does.
func linkedWorktree(t *testing.T, root, wt string) (gitdir, common string) {
	t.Helper()
	common = filepath.Join(root, "repo", ".git")
	for _, d := range []string{"objects", "refs/heads", "logs", "hooks"} {
		if err := os.MkdirAll(filepath.Join(common, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(common, "config"), "[core]\n")
	gitdir = filepath.Join(common, "worktrees", filepath.Base(wt))
	write(t, filepath.Join(gitdir, "HEAD"), "ref: refs/heads/x\n")
	write(t, filepath.Join(gitdir, "commondir"), "../..\n")
	write(t, filepath.Join(gitdir, "gitdir"), filepath.Join(wt, ".git")+"\n")
	write(t, filepath.Join(wt, ".git"), "gitdir: "+gitdir+"\n")
	return gitdir, common
}

func TestLinkedWorktreeWrites(t *testing.T) {
	root := t.TempDir()
	ws := filepath.Join(root, "workspaces")
	gd, common := linkedWorktree(t, root, filepath.Join(ws, "feature"))
	// a nested worktree two levels down, and a plain clone that is not a worktree
	gd2, _ := linkedWorktree(t, filepath.Join(root, "other"), filepath.Join(ws, "group", "fix"))
	if err := os.MkdirAll(filepath.Join(ws, "plain", ".git", "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	// a .git file planted in a writable directory, claiming the first repository
	write(t, filepath.Join(ws, "planted", ".git"), "gitdir: "+gd+"\n")

	got := LinkedWorktreeWrites([]string{ws}, nil)
	for _, want := range []string{gd, gd2, filepath.Join(common, "objects"), filepath.Join(common, "refs"), filepath.Join(common, "logs")} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	for _, p := range got {
		if strings.HasSuffix(p, "hooks") || strings.HasSuffix(p, "config") || p == common || strings.Contains(p, "planted") || strings.Contains(p, "plain") {
			t.Errorf("must not be writable: %s", p)
		}
	}
	if n := len(got); n != 8 {
		t.Errorf("%d paths: %v", n, got)
	}
	if got := LinkedWorktreeWrites([]string{filepath.Join(ws, "feature")}, nil); !slices.Contains(got, gd) {
		t.Errorf("the workspace itself as a worktree: %v", got)
	}
	if got := LinkedWorktreeWrites([]string{ws}, []string{ws}); len(got) != 0 {
		t.Errorf("a skipped root is not scanned: %v", got)
	}
}

func TestDevProfileGrants(t *testing.T) {
	old := sandboxConfig()
	defer func() { _ = ConfigureSandbox(old) }()
	root := t.TempDir()
	ws := filepath.Join(root, "workspaces")
	gd, _ := linkedWorktree(t, root, filepath.Join(ws, "feature"))
	_ = ConfigureSandbox(SandboxConfig{Backend: BackendSRT, DevWrite: []string{ws}})
	s, err := SRTSettings(SandboxDev, "/w", "/s", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.Filesystem.AllowWrite, gd) {
		t.Errorf("the linked worktree's gitdir is not writable: %v", s.Filesystem.AllowWrite)
	}
	if !slices.Equal(s.Network.AllowUnixSockets, []string{"/s"}) {
		t.Errorf("unix sockets: %v", s.Network.AllowUnixSockets)
	}
	for _, p := range s.Filesystem.AllowRead {
		if strings.Contains(p, ".ssh") && filepath.Base(p) != "known_hosts" && filepath.Base(p) != "config" {
			t.Errorf("reads in ~/.ssh beyond known_hosts and config: %s", p)
		}
		if strings.Contains(p, "/.config/gh") || strings.Contains(p, "Keychains") {
			t.Errorf("secret path readable: %s", p)
		}
	}
	for _, p := range secretReadPaths {
		if !slices.Contains(s.Filesystem.DenyRead, p) {
			t.Errorf("%s is no longer denied", p)
		}
	}
	w, _ := SRTSettings(SandboxWorkspaceNet, "/w", "/s", nil, nil)
	if len(w.Network.AllowUnixSockets) != 0 || slices.Contains(w.Filesystem.AllowWrite, gd) {
		t.Errorf("only the dev profiles get sockets and worktree writes: %+v", w)
	}
}

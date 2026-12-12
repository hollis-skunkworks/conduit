package cmdrun

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// The files in a git repository that decide what git runs: hooks, the repository
// config (core.hooksPath, core.fsmonitor, core.sshCommand, filters, ...), commondir and
// config.worktree (which redirect git to another repository's config and hooks), and a
// linked worktree's .git file (which names its gitdir). Code confined in a writable
// profile must not change them: an owner-rule git command (push, fetch) later runs them
// outside any sandbox.
var gitControlFiles = []string{"hooks", "config", "commondir", "config.worktree"}

// GitControlDenies returns the write denies that keep the git control files of the
// repositories under roots out of reach of a confined command, while their objects,
// refs, index and logs stay writable (commits, branches, stashes work).
//
//   - Every repository found at, or up to two levels under, a root, and the one that
//     contains the workspace: literal paths of its control files, its submodule gitdirs'
//     control files, and its core.hooksPath. srt also refuses to rename or remove the
//     ancestors of a literal deny, so `mv .git .x` cannot step around them.
//   - Every linked worktree found the same way: its .git file and its gitdir's
//     commondir and config.worktree.
//   - Each root, as a safety net for repositories created or not found: the same names
//     as patterns (<root>/**/.git/hooks/**, .../config, ...).
//   - The global core.hooksPath (~/.gitconfig, ~/.config/git/config), when it is set.
//
// skip lists roots that are temporary (the run's scratch, the system temp directories):
// tests create throwaway repositories there with git init, which writes .git/config.
func GitControlDenies(workspace string, roots, skip []string, home string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		p = filepath.Clean(p)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	var keep []string
	for _, r := range append([]string{workspace}, roots...) {
		if r == "" || !filepath.IsAbs(r) || isTempRoot(filepath.Clean(r), skip) || strings.ContainsAny(r, "*?[]{}") {
			continue
		}
		keep = append(keep, filepath.Clean(r))
	}
	scan := scanGit(keep, skip)
	if top := repoContaining(workspace, home); top != "" {
		scan.clones = append(scan.clones, top)
	}
	for _, c := range scan.clones {
		gd := filepath.Join(c, ".git")
		for _, f := range gitControlFiles {
			add(filepath.Join(gd, f))
		}
		for _, m := range submoduleGitDirs(gd) {
			for _, f := range gitControlFiles {
				add(filepath.Join(m, f))
			}
		}
		if hp := hooksPath(filepath.Join(gd, "config"), c, home); hp != "" {
			add(hp)
		}
	}
	for _, wt := range scan.worktrees {
		add(filepath.Join(wt.dir, ".git"))
		add(filepath.Join(wt.gitdir, "commondir"))
		add(filepath.Join(wt.gitdir, "config.worktree"))
		add(filepath.Join(wt.common, "hooks"))
		add(filepath.Join(wt.common, "config"))
		if hp := hooksPath(filepath.Join(wt.common, "config"), wt.dir, home); hp != "" {
			add(hp)
		}
	}
	for _, r := range keep {
		for _, f := range gitControlFiles {
			if f == "hooks" {
				out = append(out, r+"/**/.git/hooks/**")
				continue
			}
			out = append(out, r+"/**/.git/"+f)
		}
	}
	if home != "" {
		for _, g := range []string{filepath.Join(home, ".gitconfig"), filepath.Join(home, ".config", "git", "config")} {
			if hp := hooksPath(g, home, home); hp != "" {
				add(hp)
			}
		}
	}
	return out
}

// tempRoots are the system temporary directories; a variable so tests, whose
// directories live there, can move it.
var tempRoots = func() []string { return []string{"/tmp", "/private/tmp", os.TempDir(), os.Getenv("TMPDIR")} }

func isTempRoot(p string, skip []string) bool {
	for _, s := range append(tempRoots(), skip...) {
		if s == "" {
			continue
		}
		s = filepath.Clean(s)
		if p == s || strings.HasPrefix(p, s+"/") {
			return true
		}
	}
	return p == "/"
}

// repoContaining is the top of the non-bare repository that contains dir (git's own
// discovery: the nearest ancestor with a .git directory), stopping at home and /.
func repoContaining(dir, home string) string {
	if dir == "" || !filepath.IsAbs(dir) {
		return ""
	}
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		if fi, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			if fi.IsDir() {
				return d
			}
			return "" // a linked worktree: found by the scan through its .git file
		}
		if d == "/" || d == home || filepath.Dir(d) == d {
			return ""
		}
	}
}

// submoduleGitDirs lists the submodule repositories under gd/modules (nested ones
// too), bounded.
func submoduleGitDirs(gd string) []string {
	var out []string
	budget := 256
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		ents, err := os.ReadDir(dir)
		if err != nil || depth > 4 {
			return
		}
		for _, e := range ents {
			if budget--; budget <= 0 || !e.IsDir() {
				continue
			}
			p := filepath.Join(dir, e.Name())
			if _, err := os.Stat(filepath.Join(p, "HEAD")); err == nil {
				out = append(out, p)
				walk(filepath.Join(p, "modules"), depth+1)
				continue
			}
			walk(p, depth+1) // a submodule name with a slash
		}
	}
	walk(filepath.Join(gd, "modules"), 0)
	return out
}

// hooksPath reads core.hooksPath from a git config file and resolves it the way git
// does (~ is the home directory, a relative path is relative to the worktree top).
func hooksPath(file, top, home string) string {
	f, err := os.Open(file) //nolint:gosec // a git config file under the operator's writable dev paths or home
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	section, val := "", ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.TrimSpace(strings.Trim(line, "[]")))
			continue
		}
		if section != "core" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "hookspath") {
			val = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	switch {
	case val == "":
		return ""
	case val == "~" || strings.HasPrefix(val, "~/"):
		if home == "" {
			return ""
		}
		return filepath.Join(home, strings.TrimPrefix(val, "~"))
	case filepath.IsAbs(val):
		return filepath.Clean(val)
	}
	return filepath.Join(top, val)
}

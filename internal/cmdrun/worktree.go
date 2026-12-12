package cmdrun

import (
	"os"
	"path/filepath"
	"strings"
)

// worktreeScanBudget caps the directories LinkedWorktreeWrites looks at per run.
const worktreeScanBudget = 4000

// LinkedWorktreeWrites returns what the linked git worktrees at, or up to two levels
// under, roots need writable in their repository: the worktree's own gitdir
// (<repo>/.git/worktrees/<name>: index, HEAD, FETCH_HEAD, its logs) and the repository's
// shared objects, refs and ref logs. The repository's config and hooks are never
// returned: they decide what later git commands run, outside any sandbox.
//
// A worktree counts only when the repository registered it: the gitdir's own "gitdir"
// file must point back at the worktree's .git. A .git file planted in a writable
// directory cannot claim another repository's objects and refs.
func LinkedWorktreeWrites(roots, skip []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, wt := range scanGit(roots, skip).worktrees {
		add(wt.gitdir)
		for _, sub := range []string{"objects", "refs", "logs"} {
			if fi, err := os.Stat(filepath.Join(wt.common, sub)); err == nil && fi.IsDir() {
				add(filepath.Join(wt.common, sub))
			}
		}
	}
	return out
}

type wtInfo struct{ dir, gitdir, common string }

type gitScanResult struct {
	worktrees []wtInfo
	clones    []string // directories holding a .git directory
}

// scanGit finds the repositories and registered linked worktrees at, or up to two
// levels under, roots (within worktreeScanBudget).
func scanGit(roots, skip []string) gitScanResult {
	budget := worktreeScanBudget
	var res gitScanResult
	seen := map[string]bool{}
	skipped := func(p string) bool {
		for _, s := range skip {
			if p == s {
				return true
			}
		}
		for _, t := range tempRoots() {
			if t != "" && p == filepath.Clean(t) {
				return true
			}
		}
		return p == "/"
	}
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if budget <= 0 || seen[dir] {
			return
		}
		seen[dir] = true
		budget--
		if fi, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			switch {
			case fi.IsDir():
				res.clones = append(res.clones, dir)
			case fi.Mode().IsRegular():
				if gd, common, ok := linkedGitDir(dir); ok {
					res.worktrees = append(res.worktrees, wtInfo{dir: dir, gitdir: gd, common: common})
				}
			}
			return // a repository or worktree: its inside holds no other one to look for
		}
		if depth == 0 {
			return
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range ents {
			if budget <= 0 {
				return
			}
			if !e.IsDir() || e.Name() == "node_modules" {
				continue
			}
			walk(filepath.Join(dir, e.Name()), depth-1)
		}
	}
	for _, r := range roots {
		if r == "" || !filepath.IsAbs(r) {
			continue
		}
		r = filepath.Clean(r)
		if skipped(r) {
			continue
		}
		walk(r, 2)
	}
	return res
}

// linkedGitDir reads dir/.git ("gitdir: <path>") and returns the worktree's gitdir and
// the repository's common directory, when both have the layout git gives a linked
// worktree and the repository points back at dir.
func linkedGitDir(dir string) (gitdir, common string, ok bool) {
	b, err := os.ReadFile(filepath.Join(dir, ".git")) //nolint:gosec // a .git file under the operator's writable dev paths
	if err != nil || len(b) > 4096 {
		return "", "", false
	}
	rest, found := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir:")
	if !found {
		return "", "", false
	}
	gd := strings.TrimSpace(rest)
	if !filepath.IsAbs(gd) {
		gd = filepath.Join(dir, gd)
	}
	gd = filepath.Clean(gd)
	if filepath.Base(filepath.Dir(gd)) != "worktrees" {
		return "", "", false
	}
	common = filepath.Dir(filepath.Dir(gd))
	if fi, serr := os.Stat(filepath.Join(common, "objects")); serr != nil || !fi.IsDir() {
		return "", "", false
	}
	back, err := os.ReadFile(filepath.Join(gd, "gitdir")) //nolint:gosec // the repository's own record of the worktree
	if err != nil {
		return "", "", false
	}
	if !samePath(strings.TrimSpace(string(back)), filepath.Join(dir, ".git")) {
		return "", "", false
	}
	return gd, common, true
}

func samePath(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	return err1 == nil && err2 == nil && ra == rb
}

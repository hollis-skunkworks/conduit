package gateway

import (
	"path/filepath"
	"strings"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
)

// Path operations a segment performs on a path.
const (
	OpDelete = "delete"
	OpWrite  = "write"
	OpCreate = "create"
	OpMove   = "move"
	OpChmod  = "chmod"
)

// DynamicPath stands for a path only known at run time ($VAR, globs).
const DynamicPath = "<dynamic>"

// PathTouch is a path a segment writes, creates, moves or deletes, as far as the
// command line says statically.
type PathTouch struct {
	Path string `json:"path"`
	Op   string `json:"op"`
}

// RefTouch is a git ref a segment creates, deletes or pushes.
type RefTouch struct {
	Kind   string `json:"kind"` // branch
	Name   string `json:"name"` // "" for HEAD / the current branch
	Op     string `json:"op"`   // create, delete, push, force-push
	Remote string `json:"remote,omitempty"`
}

func abs(cwd, p string) string {
	if strings.ContainsAny(p, "$*?[`") {
		return DynamicPath
	}
	if strings.HasPrefix(p, "~") || filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Clean(filepath.Join(cwd, p))
}

// TouchedPaths lists what a segment writes, statically: file operations' operands
// and output redirects. Reads are not listed.
func TouchedPaths(s *cmdparse.Segment, cwd string) []PathTouch {
	var out []PathTouch
	add := func(p, op string) { out = append(out, PathTouch{Path: abs(cwd, p), Op: op}) }
	pos := s.Positional()
	for i, d := range s.DynArg {
		if d && i > 0 {
			out = append(out, PathTouch{Path: DynamicPath, Op: OpWrite})
			break
		}
	}
	switch s.Bin {
	case "rm", "rmdir", "shred", "unlink":
		for _, p := range pos {
			add(p, OpDelete)
		}
	case "mv":
		for _, p := range pos {
			add(p, OpMove)
		}
	case "install":
		if hasFlag(s, "-d", "--directory") { // install -d makes every operand a directory
			for _, p := range pos {
				add(p, OpCreate)
			}
		} else if len(pos) > 0 {
			add(pos[len(pos)-1], OpCreate)
		}
	case "cp", "ln":
		if len(pos) > 0 {
			add(pos[len(pos)-1], OpCreate)
		}
	case "touch", "mkdir":
		for _, p := range pos {
			add(p, OpCreate)
		}
	case "tee", "truncate":
		for _, p := range pos {
			add(p, OpWrite)
		}
	case "sed":
		if hasFlag(s, "-i", "--in-place") {
			for _, p := range pos[min(1, len(pos)):] {
				add(p, OpWrite)
			}
		}
	case "chmod", "chown", "chgrp":
		for _, p := range pos[min(1, len(pos)):] {
			add(p, OpChmod)
		}
	case "git":
		switch s.Sub {
		case "clone":
			if len(pos) >= 2 {
				add(pos[1], OpCreate)
			} else if len(pos) == 1 {
				add(strings.TrimSuffix(filepath.Base(pos[0]), ".git"), OpCreate)
			}
		case "worktree":
			if p := worktreeAddPath(s); p != "" {
				add(p, OpCreate)
			}
		}
	}
	for _, r := range s.Redirects {
		if strings.HasPrefix(r.Op, ">") || r.Op == "&>" || r.Op == "&>>" {
			switch {
			case r.Dynamic:
				out = append(out, PathTouch{Path: DynamicPath, Op: OpWrite})
			case r.Op == ">&" && isFD(r.Target): // 2>&1: a descriptor, not a file
			case r.Target != "/dev/null" && !strings.HasPrefix(r.Target, "/dev/std"):
				add(r.Target, OpWrite)
			}
		}
	}
	return out
}

// TouchedRefs lists the git branches a segment creates, deletes or pushes.
func TouchedRefs(s *cmdparse.Segment) []RefTouch {
	if s.Bin != "git" {
		return nil
	}
	pos := s.Positional()
	val := func(flags ...string) string { // the word after a flag
		for i, a := range s.Argv {
			for _, f := range flags {
				if a == f && i+1 < len(s.Argv) {
					return s.Argv[i+1]
				}
			}
		}
		return ""
	}
	switch s.Sub {
	case "switch":
		if n := val("-c", "-C", "--create", "--force-create"); n != "" {
			return []RefTouch{{Kind: "branch", Name: n, Op: "create"}}
		}
	case "checkout":
		if n := val("-b", "-B"); n != "" {
			return []RefTouch{{Kind: "branch", Name: n, Op: "create"}}
		}
	case "branch":
		if n := val("-D", "-d", "--delete"); n != "" {
			return []RefTouch{{Kind: "branch", Name: n, Op: "delete"}}
		}
		if len(pos) > 0 && !hasFlag(s, "-a", "-r", "--list", "-l", "-v", "-vv") {
			return []RefTouch{{Kind: "branch", Name: pos[0], Op: "create"}}
		}
	case "worktree":
		if n := val("-b", "-B"); n != "" {
			return []RefTouch{{Kind: "branch", Name: n, Op: "create"}}
		}
	case "push":
		op := "push"
		if hasFlag(s, "--force", "-f", "--force-with-lease", "--force-if-includes", "--mirror") {
			op = "force-push"
		}
		if hasFlag(s, "--delete", "-d") {
			op = "delete"
		}
		r := RefTouch{Kind: "branch", Op: op}
		if len(pos) > 0 {
			r.Remote = pos[0]
		}
		if len(pos) > 1 {
			name := pos[1]
			if i := strings.LastIndex(name, ":"); i >= 0 {
				name = name[i+1:]
			}
			if name != "HEAD" {
				r.Name = strings.TrimPrefix(strings.TrimPrefix(name, "+"), "refs/heads/")
			}
		}
		return []RefTouch{r}
	}
	return nil
}

func hasFlag(s *cmdparse.Segment, flags ...string) bool {
	for _, f := range s.Flags {
		for _, w := range flags {
			if f == w || strings.HasPrefix(f, w+"=") {
				return true
			}
		}
	}
	return false
}

// worktreeAddPath is the directory `git worktree add [-b <branch>] <path> [<commit>]`
// creates: the first operand after "add" that is not a flag or a flag's value.
func worktreeAddPath(s *cmdparse.Segment) string {
	valued := map[string]bool{"-b": true, "-B": true, "--reason": true, "--orphan": true}
	after := false
	for i := 0; i < len(s.Argv); i++ {
		a := s.Argv[i]
		if !after {
			after = a == "add" && i > 0 && s.Argv[i-1] == "worktree"
			continue
		}
		switch {
		case valued[a]:
			i++ // skip its value
		case strings.HasPrefix(a, "-"):
		default:
			return a
		}
	}
	return ""
}

func isFD(t string) bool {
	if t == "-" {
		return true
	}
	for _, r := range t {
		if r < '0' || r > '9' {
			return false
		}
	}
	return t != ""
}

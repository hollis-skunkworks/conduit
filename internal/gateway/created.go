package gateway

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
)

// Shell provenance (CW-20261202-0029): which files a shell command created. Conduit
// lists the paths a command line may create, checks at PreToolUse which of them do
// not exist yet, and after the command succeeded (PostToolUse, or the end of a
// `conduit run`) records the ones that exist now as created by the agent. A path
// that existed before the command is never claimed, and a command that failed, was
// denied or never ran records nothing.

// maxCandidates bounds the paths checked for one command line.
const maxCandidates = 64

// maxAncestors bounds how many missing parent directories are checked per path
// (`mkdir -p /tmp/a/b/c` creates /tmp/a and /tmp/a/b too).
const maxAncestors = 8

// CreateCandidates lists the absolute paths a command line may create, statically:
// output redirect targets (>, >>, &>), tee, touch, mkdir, the destinations of cp,
// mv, install and ln, and git clone / git worktree add. A path only known at run
// time is left out: it can never be proven.
func CreateCandidates(segs []cmdparse.Segment, cwd string) []string {
	lp := LinePaths(segs, cwd)
	home, _ := os.UserHomeDir()
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" || p == DynamicPath {
			return
		}
		if strings.HasPrefix(p, "~") {
			if home == "" || (p != "~" && !strings.HasPrefix(p, "~/")) {
				return // ~user: not resolved
			}
			p = filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
		if !filepath.IsAbs(p) || strings.HasPrefix(p, "/dev/") || strings.HasPrefix(p, "/proc/") {
			return
		}
		p = filepath.Clean(p)
		if !seen[p] && len(out) < maxCandidates {
			seen[p] = true
			out = append(out, p)
		}
	}
	for i := range segs {
		if i >= len(lp) {
			break
		}
		lastMove := -1
		for j, t := range lp[i].Touches {
			if t.Op == OpMove {
				lastMove = j
			}
		}
		for j, t := range lp[i].Touches {
			switch t.Op {
			case OpCreate, OpWrite:
				add(t.Path)
			case OpMove:
				if j == lastMove { // mv's destination; its sources go away
					add(t.Path)
				}
			}
		}
	}
	return out
}

// PreAbsent returns the candidates (and their missing parent directories) that do
// not exist now. Anything that cannot be checked for certain is left out.
func PreAbsent(cands []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range cands {
		for range maxAncestors {
			if p == "/" || p == "." || seen[p] {
				break
			}
			_, err := os.Lstat(p)
			if !errors.Is(err, fs.ErrNotExist) {
				break // it exists (or cannot be checked): neither it nor its parents are claimed
			}
			seen[p] = true
			out = append(out, p)
			p = filepath.Dir(p)
		}
	}
	return out
}

// Confirm returns the paths of a PreAbsent list that exist now.
func Confirm(absent []string) []string {
	var out []string
	for _, p := range absent {
		if _, err := os.Lstat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// MktempPaths reads the path(s) a lone `mktemp` printed, when the whole command line
// is that one command and its output was captured. Only absolute paths that exist and
// were modified within window of when are returned; `mktemp -u` (which creates
// nothing) gives none.
func MktempPaths(segs []cmdparse.Segment, stdout string, when time.Time, window time.Duration) []string {
	if len(segs) != 1 || segs[0].Bin != "mktemp" || segs[0].Depth != 0 || len(segs[0].Redirects) > 0 || stdout == "" {
		return nil
	}
	for _, f := range segs[0].Flags {
		if f == "--dry-run" || !strings.HasPrefix(f, "--") && strings.Contains(f, "u") { // -u, -du, ...
			return nil
		}
	}
	var out []string
	sc := bufio.NewScanner(strings.NewReader(stdout))
	for n := 0; sc.Scan() && n < 4; n++ {
		p := strings.TrimSpace(sc.Text())
		if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
			continue
		}
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if m := fi.ModTime(); m.Before(when.Add(-window)) || m.After(time.Now().Add(window)) {
			continue
		}
		out = append(out, p)
	}
	return out
}

package gateway

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
)

// SegmentPaths is what one segment of a command line touches, with whether the
// list is complete.
type SegmentPaths struct {
	Touches []PathTouch
	// Complete is true when Conduit models every path the segment writes or deletes:
	// its tool's file operands are known (or it only reads), no path is only known at
	// run time, and the directory relative paths resolve against is known.
	Complete bool
}

// pathModeled lists the tools whose written paths TouchedPaths knows from the command line.
var pathModeled = map[string]bool{
	"rm": true, "rmdir": true, "shred": true, "unlink": true, "mv": true, "cp": true, "install": true, "ln": true,
	"touch": true, "mkdir": true, "tee": true, "truncate": true, "sed": true, "chmod": true, "chown": true, "chgrp": true,
	"cd": true, "pushd": true, "popd": true,
	// output-only tools: their writes are their redirects
	"echo": true, "printf": true, "cat": true,
}

// LinePaths is TouchedPaths for each segment of a command line, following cd: after
// `cd <dir>` relative paths resolve against that directory; after a cd Conduit cannot
// follow (a dynamic or missing target, cd -, popd), relative paths are only known at
// run time.
func LinePaths(segs []cmdparse.Segment, cwd string) []SegmentPaths {
	out := make([]SegmentPaths, len(segs))
	dir, known := cwd, true
	home, _ := os.UserHomeDir()
	for i := range segs {
		s := &segs[i]
		var t []PathTouch
		if known {
			t = TouchedPaths(s, dir)
		} else {
			for _, p := range TouchedPaths(s, "/") { // absolute operands stay right; relative ones are unknown
				if p.Path != DynamicPath && !strings.HasPrefix(p.Path, "~") && !isAbsOperand(s, p.Path) {
					p.Path = DynamicPath
				}
				t = append(t, p)
			}
		}
		complete := known || len(t) == 0
		switch {
		case pathModeled[s.Bin]:
		case s.Bin == "git" && (s.Sub == "clone" || s.Sub == "worktree" || s.Effect == cmdparse.EffectRead):
		case s.Effect == cmdparse.EffectRead || s.Effect == cmdparse.EffectNone:
		default:
			complete = false
		}
		for _, p := range t {
			if p.Path == DynamicPath {
				complete = false
			}
		}
		out[i] = SegmentPaths{Touches: t, Complete: complete}
		switch s.Bin {
		case "cd", "pushd":
			pos := s.Positional()
			switch {
			case len(pos) == 0 && s.Bin == "cd" && home != "":
				dir, known = home, true
			case len(pos) == 1 && pos[0] != "-" && !strings.ContainsAny(pos[0], "$*?[`") && !dynArg(s):
				target := pos[0]
				if strings.HasPrefix(target, "~") && home != "" {
					target = filepath.Join(home, strings.TrimPrefix(target, "~"))
				}
				if filepath.IsAbs(target) {
					dir = filepath.Clean(target)
				} else if known {
					dir = filepath.Clean(filepath.Join(dir, target))
				}
			default:
				known = false
			}
		case "popd":
			known = false
		}
	}
	return out
}

func dynArg(s *cmdparse.Segment) bool {
	for i, d := range s.DynArg {
		if d && i > 0 {
			return true
		}
	}
	return false
}

// isAbsOperand reports whether a touched path came from an absolute operand of s.
func isAbsOperand(s *cmdparse.Segment, p string) bool {
	for _, a := range s.Argv {
		if filepath.IsAbs(a) && filepath.Clean(a) == p {
			return true
		}
	}
	for _, r := range s.Redirects {
		if filepath.IsAbs(r.Target) && filepath.Clean(r.Target) == p {
			return true
		}
	}
	return false
}

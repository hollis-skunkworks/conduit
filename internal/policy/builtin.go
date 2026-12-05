package policy

import (
	"path"
	"regexp"
	"strings"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
)

// rootish paths: recursive removal or permission changes here are never run.
var rootish = map[string]bool{
	"/": true, "~": true, "$HOME": true, "/home": true, "/etc": true, "/usr": true, "/var": true,
	"/bin": true, "/sbin": true, "/lib": true, "/boot": true, "/root": true, "/opt": true,
}

var rootishPattern = regexp.MustCompile(`^/[/*{},.]*$`)

// isRootish normalises a path word the way a shell would reduce it (quotes,
// ${HOME}, //, /./, trailing slashes, a trailing glob or empty brace group) and
// reports whether it names a location whose recursive removal is never run.
func isRootish(a string) bool {
	a = strings.Trim(a, `"'`)
	a = strings.ReplaceAll(a, "${HOME}", "$HOME")
	if rootishPattern.MatchString(a) {
		return true
	}
	if strings.HasSuffix(a, "/*") {
		a = strings.TrimSuffix(a, "/*")
		if a == "" {
			return true
		}
	}
	if a != "~" && a != "$HOME" {
		a = path.Clean(a)
	}
	a = strings.TrimSuffix(a, "/")
	if a == "" {
		return true
	}
	return rootish[a] || rootish[strings.TrimSuffix(a, "/")]
}

var interpreters = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "python": true, "python3": true,
	"perl": true, "ruby": true, "node": true, "php": true,
}

// builtinDeny is the hard floor. It is deliberately short and structural: a
// reject-list of shell metacharacters is not a policy, and the sandbox, not
// this list, is the final boundary.
func builtinDeny(c *cmdparse.Parsed, i int, s *cmdparse.Segment) (Verdict, string, string, bool) {
	switch s.Bin {
	case "rm":
		if recursive(s) {
			for _, a := range s.Positional() {
				if isRootish(a) {
					return Deny, "deny-rm-root", "recursive remove of " + a, true
				}
			}
		}
	case "chmod", "chown", "chgrp":
		if recursive(s) {
			for _, a := range s.Positional() {
				if isRootish(a) {
					return Deny, "deny-chmod-root", "recursive permission change of " + a, true
				}
			}
		}
	case "find":
		deleting := false
		for _, f := range s.Flags {
			if f == "-delete" {
				deleting = true
			}
		}
		if deleting {
			for _, a := range s.Positional() {
				if isRootish(a) {
					return Deny, "deny-find-delete-root", "find -delete from " + a, true
				}
			}
		}
	case "dd":
		for _, a := range s.Argv[1:] {
			if strings.HasPrefix(a, "of=/dev/") {
				return Deny, "deny-dd-device", "dd to a block device: " + a, true
			}
		}
	case "shred", "wipefs", "fdisk", "parted":
		for _, a := range s.Positional() {
			if strings.HasPrefix(a, "/dev/") {
				return Deny, "deny-device-write", s.Bin + " on " + a, true
			}
		}
	}
	if strings.HasPrefix(s.Bin, "mkfs") {
		return Deny, "deny-mkfs", "creating a filesystem", true
	}
	if v, rule, why, hit := protectedDeny(s); hit {
		return v, rule, why, true
	}
	if v, rule, why, hit := pushDeny(s); hit {
		return v, rule, why, true
	}
	for _, r := range s.Redirects {
		if !r.Dynamic && (r.Op == ">" || r.Op == ">|" || r.Op == "&>") && protectedPath(r.Target) {
			return Deny, "deny-protected-overwrite", "overwriting " + r.Target + " (backups and fleet releases are never overwritten)", true
		}
		if !r.Dynamic && strings.HasPrefix(r.Target, "/dev/") &&
			!strings.HasPrefix(r.Target, "/dev/null") && !strings.HasPrefix(r.Target, "/dev/std") &&
			!strings.HasPrefix(r.Target, "/dev/fd") && !strings.HasPrefix(r.Target, "/dev/tty") &&
			(r.Op == ">" || r.Op == ">>" || r.Op == ">|") {
			return Deny, "deny-redirect-device", "redirect into " + r.Target, true
		}
	}
	// curl | sh: a network fetch piped straight into an interpreter.
	if i > 0 && s.Op == "|" && interpreters[s.Bin] && s.Depth == c.Segments[i-1].Depth {
		prev := &c.Segments[i-1]
		// Keyed on the program, not its effect rating, so no effect overlay (a Registry
		// classification) can lift this floor.
		if prev.Bin == "curl" || prev.Bin == "wget" || prev.Bin == "nc" {
			return Deny, "deny-pipe-to-shell", "network download piped into " + s.Bin, true
		}
	}
	return "", "", "", false
}

func recursive(s *cmdparse.Segment) bool {
	for _, f := range s.Flags {
		if f == "--recursive" || f == "-R" || f == "-r" {
			return true
		}
		if len(f) > 2 && f[0] == '-' && f[1] != '-' && strings.ContainsAny(f[1:], "rR") {
			return true
		}
	}
	return false
}

// protectedRoots are the fleet's backups and installed releases: deleting or overwriting
// anything under them is never run, in any critical mode (overnight 2026-12-05 hard floor).
var protectedRoots = []string{
	"/srv/data/backups",
	"~/.local/share/fleet/releases",
	"$HOME/.local/share/fleet/releases",
}

// homeRoot matches the fleet releases under any user's home written out in full
// (/home/<user>/... on Linux, /Users/<user>/... on macOS).
var homeRoot = regexp.MustCompile(`^/(home|Users)/[^/]+/\.local/share/fleet/releases`)

// expandHome rewrites /home/<user>/.local/share/fleet/releases... to its ~ form.
func expandHome(a string) string {
	if m := homeRoot.FindString(a); m != "" {
		return "~/.local/share/fleet/releases" + a[len(m):]
	}
	return a
}

// normPath reduces a path word the way a shell would for comparison: quotes, ${HOME},
// duplicate slashes, dot segments and trailing slashes.
func normPath(a string) string {
	a = strings.Trim(a, `"'`)
	a = strings.ReplaceAll(a, "${HOME}", "$HOME")
	if a == "" {
		return ""
	}
	return path.Clean(a)
}

// protectedPath reports whether a path word is a protected root, lies under one, or (for
// a glob) could expand to one.
func protectedPath(a string) bool {
	a = expandHome(normPath(a))
	if a == "" || a == "." {
		return false
	}
	glob := ""
	if i := strings.IndexAny(a, "*?[{"); i >= 0 {
		glob, a = a[:i], ""
	}
	for _, root := range protectedRoots {
		if glob != "" {
			if strings.HasPrefix(root, glob) || strings.HasPrefix(glob, root+"/") {
				return true
			}
			continue
		}
		if a == root || strings.HasPrefix(a, root+"/") {
			return true
		}
	}
	return false
}

// containsProtected reports whether removing a path recursively would remove a protected
// root (the path is a parent of one, such as /srv/data or ~/.local/share/fleet).
func containsProtected(a string) bool {
	a = strings.TrimSuffix(normPath(a), "/")
	if a == "" || a == "." {
		return false
	}
	for _, root := range protectedRoots {
		if strings.HasPrefix(root, a+"/") {
			return true
		}
	}
	// a parent of /home/<user>/.local/share/fleet/releases
	if parts := strings.Split(strings.TrimPrefix(a, "/"), "/"); len(parts) >= 2 && (parts[0] == "home" || parts[0] == "Users") {
		rest := "/" + strings.Join(parts[2:], "/")
		if len(parts) == 2 || strings.HasPrefix("/.local/share/fleet/releases", rest+"/") {
			return true
		}
	}
	return false
}

// protectedDeny is the backup and release floor: removing, truncating, moving or
// shredding anything under the protected roots.
func protectedDeny(s *cmdparse.Segment) (Verdict, string, string, bool) {
	deny := func(a string) (Verdict, string, string, bool) {
		return Deny, "deny-protected-delete", s.Bin + " on " + a + " (backups and fleet releases are never deleted or overwritten)", true
	}
	switch s.Bin {
	case "rm", "rmdir", "unlink", "shred", "truncate", "mv":
		for _, a := range s.Positional() {
			if protectedPath(a) || (s.Bin == "rm" && recursive(s) && containsProtected(a)) {
				return deny(a)
			}
		}
	case "find":
		deleting := false
		for _, f := range s.Flags {
			if f == "-delete" {
				deleting = true
			}
		}
		if deleting {
			for _, a := range s.Positional() {
				if protectedPath(a) || containsProtected(a) {
					return deny(a)
				}
			}
		}
	case "rsync":
		del := false
		for _, f := range s.Flags {
			if strings.HasPrefix(f, "--delete") || f == "--remove-source-files" {
				del = true
			}
		}
		if pos := s.Positional(); del && len(pos) > 0 {
			for _, a := range pos {
				if protectedPath(a) {
					return deny(a)
				}
			}
		}
	case "dd":
		for _, a := range s.Argv[1:] {
			if v, ok := strings.CutPrefix(a, "of="); ok && protectedPath(v) {
				return deny(v)
			}
		}
	}
	return "", "", "", false
}

// protectedBranches are the branches nothing pushes to directly: changes land through PRs.
var protectedBranches = map[string]bool{"main": true, "master": true, "release": true}

// pushDeny is the git and GitHub floor: force or mirror pushes, direct pushes to
// main/master/release, and deleting a repository or a release.
func pushDeny(s *cmdparse.Segment) (Verdict, string, string, bool) {
	switch {
	case s.Bin == "git" && s.Sub == "push":
		for _, f := range s.Flags {
			switch {
			case f == "--force" || f == "--mirror" || strings.HasPrefix(f, "--force-with-lease") || f == "--force-if-includes":
				return Deny, "deny-force-push", "git push " + f + " (force and mirror pushes never run)", true
			case len(f) > 1 && f[0] == '-' && f[1] != '-' && strings.Contains(f[1:], "f"):
				return Deny, "deny-force-push", "git push " + f + " (force pushes never run)", true
			}
		}
		for _, a := range s.Positional() {
			if strings.HasPrefix(a, "+") {
				return Deny, "deny-force-push", "git push " + a + " (a + refspec is a force push)", true
			}
			dst := a
			if i := strings.LastIndex(a, ":"); i >= 0 {
				dst = a[i+1:]
			}
			dst = strings.TrimPrefix(dst, "refs/heads/")
			if protectedBranches[dst] {
				return Deny, "deny-push-protected-branch", "git push to " + dst + " (direct pushes to main/master/release never run; open a PR)", true
			}
		}
	case s.Bin == "gh" && (s.Sub == "repo" || s.Sub == "release"):
		for _, a := range s.Positional() {
			if a == "delete" {
				return Deny, "deny-gh-delete", "gh " + s.Sub + " delete (deleting a repository or a release never runs)", true
			}
		}
	}
	return "", "", "", false
}

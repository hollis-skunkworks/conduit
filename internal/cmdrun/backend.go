package cmdrun

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"
)

// Sandbox backends. Linux uses go-sandbox (bubblewrap) and nothing else. macOS
// uses Anthropic's sandbox-runtime (srt) by default; go-sandbox's seatbelt
// profile is the alternative an operator can choose.
const (
	BackendGoSandbox = "go-sandbox" // bwrap on Linux, seatbelt on macOS
	BackendSRT       = "srt"        // @anthropic-ai/sandbox-runtime, macOS (and Linux, opt-in)
)

// SandboxConfig selects and tunes the sandbox backend.
type SandboxConfig struct {
	Backend string // "" = the platform default
	SRTPath string // the srt executable; "" = srt on PATH
	// NetworkAllow is the domain allowlist srt applies to the network profiles
	// (workspace-net, protect). bwrap profiles with network have no domain filter.
	NetworkAllow []string
	// AllowTrustd lets sandboxed programs reach macOS's trustd (srt
	// enableWeakerNetworkIsolation). Programs that verify TLS only through the
	// Security framework (Go binaries) need it; srt documents it as an exfiltration
	// path, so it is off unless the operator turns it on.
	AllowTrustd bool
	// ReadPaths are extra read-only paths every confined profile can see: toolchains
	// (nil: DefaultReadPaths that exist). bwrap hides the home directory otherwise.
	ReadPaths []string
	// CacheDir is a writable cache every confined command shares (GOCACHE, GOMODCACHE,
	// npm cache, XDG cache); "" = none.
	CacheDir string
	// DevWrite are extra writable paths for the dev profiles (~ and $TMPDIR expand).
	DevWrite []string
}

// DevDenyWrite are the harness settings and hook files a dev-profile command may never
// write, even under a writable parent: they decide what the hooks are.
var DevDenyWrite = []string{"~/.claude/settings.json", "~/.claude/settings.local.json", "~/.claude/hooks", "~/.codex/config.toml",
	"~/.codex/hooks.json", "~/.codex/hooks", "~/.gemini/config", "~/.gemini/settings.json", "~/.gemini/antigravity-cli/settings.json",
	"~/.config/conduit", "~/Library/LaunchAgents", "~/.ssh"}

func expandPath(p, home string) string {
	switch {
	case p == "$TMPDIR" || strings.HasPrefix(p, "$TMPDIR/"):
		t := os.Getenv("TMPDIR")
		if t == "" {
			return ""
		}
		return filepath.Join(t, strings.TrimPrefix(p, "$TMPDIR"))
	case p == "~" || strings.HasPrefix(p, "~/"):
		return filepath.Join(home, strings.TrimPrefix(p, "~"))
	}
	return p
}

// DefaultReadPaths are the toolchain locations made readable inside a sandbox when
// they exist.
var DefaultReadPaths = []string{"~/.local/go", "~/.local/node", "~/go/bin", "~/go/pkg/mod", "~/.cargo", "~/.rustup", "/usr/local/go"}

// readPaths returns the existing, absolute extra read paths.
func readPaths() []string {
	cfg := sandboxConfig()
	paths := cfg.ReadPaths
	if paths == nil {
		paths = DefaultReadPaths
	}
	home, _ := os.UserHomeDir()
	var out []string
	for _, p := range paths {
		if strings.HasPrefix(p, "~/") {
			p = filepath.Join(home, p[2:])
		}
		if _, err := os.Stat(p); err == nil && filepath.IsAbs(p) {
			out = append(out, p)
		}
	}
	return out
}

// cacheEnv points the toolchains at the writable sandbox cache. The Go module cache
// is filled from the host's (read-only) download cache before the network, so builds
// work offline in a no-network profile.
func cacheEnv(env []string, profile string) ([]string, string) {
	dir := sandboxConfig().CacheDir
	if dir == "" {
		return env, ""
	}
	for _, d := range []string{"go-build", "gomod", "npm", "xdg"} {
		_ = os.MkdirAll(filepath.Join(dir, d), 0o700)
	}
	home, _ := os.UserHomeDir()
	set := map[string]string{
		"GOCACHE":          filepath.Join(dir, "go-build"),
		"GOMODCACHE":       filepath.Join(dir, "gomod"),
		"GOFLAGS":          "-modcacherw",
		"GOTOOLCHAIN":      "local",
		"npm_config_cache": filepath.Join(dir, "npm"),
		"XDG_CACHE_HOME":   filepath.Join(dir, "xdg"),
	}
	if profile == SandboxDev || profile == SandboxDevKeychain {
		delete(set, "GOTOOLCHAIN") // the dev profile reaches the Go proxy, so a go.mod toolchain line can download
	}
	if !hasEnv(env, "GOPROXY") {
		set["GOPROXY"] = "file://" + filepath.Join(home, "go/pkg/mod/cache/download") + ",https://proxy.golang.org,direct"
	}
	out := env[:0:0]
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if _, over := set[name]; !over {
			out = append(out, kv)
		}
	}
	for k, v := range set {
		out = append(out, k+"="+v)
	}
	return out, dir
}

var (
	sbxMu  sync.RWMutex
	sbxCfg SandboxConfig
)

// DefaultNetworkAllow is used by srt when no allowlist is configured: package
// registries and source hosts a build commonly needs.
var DefaultNetworkAllow = []string{
	"github.com", "*.github.com", "*.githubusercontent.com", "proxy.golang.org", "sum.golang.org", "storage.googleapis.com",
	"registry.npmjs.org", "*.npmjs.org", "pypi.org", "files.pythonhosted.org", "crates.io", "*.crates.io", "static.rust-lang.org",
}

// DevNetworkExtra are the toolchain hosts the dev profile adds to the allowlist: Go
// toolchain and module downloads, Node and Yarn.
var DevNetworkExtra = []string{"golang.org", "*.golang.org", "go.dev", "dl.google.com", "nodejs.org", "registry.yarnpkg.com", "*.yarnpkg.com", "*.pythonhosted.org"}

// ConfigureSandbox sets the backend for this process. An unknown backend is an error.
func ConfigureSandbox(c SandboxConfig) error {
	switch c.Backend {
	case "", BackendGoSandbox, BackendSRT:
	default:
		return fmt.Errorf("unknown sandbox backend %q (go-sandbox or srt)", c.Backend)
	}
	sbxMu.Lock()
	sbxCfg = c
	sbxMu.Unlock()
	return nil
}

// SandboxBackend is the backend in effect.
func SandboxBackend() string {
	sbxMu.RLock()
	defer sbxMu.RUnlock()
	if sbxCfg.Backend != "" {
		return sbxCfg.Backend
	}
	if runtime.GOOS == "darwin" {
		return BackendSRT
	}
	return BackendGoSandbox
}

func sandboxConfig() SandboxConfig {
	sbxMu.RLock()
	defer sbxMu.RUnlock()
	return sbxCfg
}

// SRTConfig is the sandbox-runtime settings file (see its README: reads are
// allowed unless denied, writes are denied unless allowed, the network is denied
// unless a domain is allowed).
type SRTConfig struct {
	EnableWeakerNetworkIsolation bool `json:"enableWeakerNetworkIsolation,omitempty"`
	Network                      struct {
		AllowedDomains    []string `json:"allowedDomains"`
		DeniedDomains     []string `json:"deniedDomains"`
		AllowLocalBinding bool     `json:"allowLocalBinding,omitempty"`
		// AllowUnixSockets are the paths under which a sandboxed command may bind and
		// connect Unix sockets (macOS; srt ignores it on Linux).
		AllowUnixSockets []string `json:"allowUnixSockets,omitempty"`
	} `json:"network"`
	Filesystem struct {
		DenyRead   []string `json:"denyRead"`
		AllowRead  []string `json:"allowRead"`
		AllowWrite []string `json:"allowWrite"`
		DenyWrite  []string `json:"denyWrite"`
	} `json:"filesystem"`
}

// gitSkip are the roots whose repositories are throwaway (the run's scratch and the
// shared cache): no git control denies there.
func gitSkip(scratch string) []string {
	skip := []string{scratch}
	if c := sandboxConfig().CacheDir; c != "" {
		skip = append(skip, c)
	}
	return skip
}

// DevSSHRead are the ssh files a dev-profile command may read: the known host keys and
// the client config. The private keys and agent sockets stay out of reach.
var DevSSHRead = []string{"~/.ssh/known_hosts", "~/.ssh/config"}

// secretReadPaths are never readable inside an srt sandbox. bwrap profiles hide
// the whole home directory instead (only the workspace is mounted).
var secretReadPaths = []string{"~/.ssh", "~/.aws", "~/.gnupg", "~/.netrc", "~/.config/gh", "~/.docker/config.json",
	"~/.kube", "~/.azure", "~/.config/gcloud", "~/Library/Keychains", "~/.password-store"}

// SRTSettings maps a Conduit profile onto srt settings. scratch is a private
// writable temporary directory for the command.
func SRTSettings(name, workspace, scratch string, protect, netAllow []string) (SRTConfig, error) {
	var s SRTConfig
	s.Network.AllowedDomains, s.Network.DeniedDomains = []string{}, []string{}
	s.Filesystem.AllowRead, s.Filesystem.DenyWrite = []string{}, []string{}
	s.Filesystem.DenyRead = append(append([]string{}, secretReadPaths...), protect...)
	if netAllow == nil {
		netAllow = DefaultNetworkAllow
	}
	switch name {
	case SandboxRO:
		s.Filesystem.AllowWrite = []string{scratch}
		if c := sandboxConfig().CacheDir; c != "" {
			s.Filesystem.AllowWrite = append(s.Filesystem.AllowWrite, c)
		}
	case SandboxWorkspace:
		s.Filesystem.AllowWrite = []string{workspace, scratch}
		if c := sandboxConfig().CacheDir; c != "" {
			s.Filesystem.AllowWrite = append(s.Filesystem.AllowWrite, c)
		}
		home, _ := os.UserHomeDir()
		s.Filesystem.DenyWrite = append(s.Filesystem.DenyWrite, GitControlDenies(workspace, nil, gitSkip(scratch), home)...)
	case SandboxWorkspaceNet:
		s.Filesystem.AllowWrite = []string{workspace, scratch}
		if c := sandboxConfig().CacheDir; c != "" {
			s.Filesystem.AllowWrite = append(s.Filesystem.AllowWrite, c)
		}
		s.Network.AllowedDomains = append([]string{}, netAllow...)
		home, _ := os.UserHomeDir()
		s.Filesystem.DenyWrite = append(s.Filesystem.DenyWrite, GitControlDenies(workspace, nil, gitSkip(scratch), home)...)
	case SandboxDev, SandboxDevKeychain:
		s.Filesystem.AllowWrite = []string{workspace, scratch}
		if c := sandboxConfig().CacheDir; c != "" {
			s.Filesystem.AllowWrite = append(s.Filesystem.AllowWrite, c)
		}
		s.Network.AllowedDomains = append(append([]string{}, netAllow...), DevNetworkExtra...)
		s.Network.AllowLocalBinding = true
		// Go keeps its checksum-database cache under GOPATH (not GOMODCACHE): verifying a
		// downloaded module writes there.
		if home, err := os.UserHomeDir(); err == nil && os.Getenv("GOPATH") == "" {
			s.Filesystem.AllowWrite = append(s.Filesystem.AllowWrite, filepath.Join(home, "go", "pkg", "sumdb"))
		}
		home, _ := os.UserHomeDir()
		for _, p := range sandboxConfig().DevWrite {
			if p = expandPath(p, home); p != "" && filepath.IsAbs(p) {
				s.Filesystem.AllowWrite = append(s.Filesystem.AllowWrite, filepath.Clean(p))
			}
		}
		for _, p := range DevDenyWrite {
			s.Filesystem.DenyWrite = append(s.Filesystem.DenyWrite, expandPath(p, home))
		}
		// git over ssh reads the host keys and the client config, never the private keys
		// (those stay denied with the rest of ~/.ssh; ssh inside srt has no direct route
		// out anyway, so pushes and fetches run under an owner rule, sandbox: none).
		for _, p := range DevSSHRead {
			if p = expandPath(p, home); p != "" {
				if _, err := os.Stat(p); err == nil {
					s.Filesystem.AllowRead = append(s.Filesystem.AllowRead, p)
				}
			}
		}
		// Unix sockets only inside the run's own scratch directory (its TMPDIR): tests
		// that serve on a socket work, and nothing outside the run can be reached.
		s.Network.AllowUnixSockets = []string{scratch}
		// A linked git worktree under a writable dev path keeps its index, HEAD and
		// FETCH_HEAD in the main clone's .git/worktrees/<name>, and its objects and refs
		// in the main clone's .git: without them git commit and fetch fail there.
		roots := append([]string{workspace}, s.Filesystem.AllowWrite...)
		s.Filesystem.AllowWrite = append(s.Filesystem.AllowWrite, LinkedWorktreeWrites(roots, []string{scratch})...)
		s.Filesystem.DenyWrite = append(s.Filesystem.DenyWrite, GitControlDenies(workspace, roots, gitSkip(scratch), home)...)
		if name == SandboxDevKeychain {
			var keep []string
			for _, p := range s.Filesystem.DenyRead {
				if p != "~/Library/Keychains" {
					keep = append(keep, p)
				}
			}
			s.Filesystem.DenyRead = keep
		}
	case SandboxProtect:
		// The whole host, conduit's own state read-only. srt cannot allow every
		// domain, so the network is the allowlist; writes are the home directory,
		// the workspace and temporary directories.
		home, _ := os.UserHomeDir()
		s.Filesystem.AllowWrite = []string{home, workspace, scratch, "/tmp", "/private/tmp", "/var/folders"}
		s.Filesystem.DenyRead = append([]string{}, secretReadPaths...)
		s.Filesystem.DenyWrite = append(s.Filesystem.DenyWrite, protect...)
		s.Network.AllowedDomains = append([]string{}, netAllow...)
	default:
		return s, fmt.Errorf("unknown sandbox profile %q", name)
	}
	// The shared cache lives under Conduit's data directory, which is read-denied (protect);
	// srt's allowRead re-opens it, so toolchains can read back what they cached.
	if c := sandboxConfig().CacheDir; c != "" && name != SandboxProtect {
		s.Filesystem.AllowRead = append(s.Filesystem.AllowRead, c)
	}
	return s, nil
}

// applySRT runs cmd (bash -c COMMAND) under srt with the profile's settings.
func applySRT(cmd *exec.Cmd, name, workspace string, protect []string, tag *string) (func(), error) {
	cfg := sandboxConfig()
	srt := cfg.SRTPath
	if srt == "" {
		p, err := exec.LookPath("srt")
		if err != nil {
			return nil, errors.New("the srt sandbox is required on this platform and srt is not on PATH (npm install -g @anthropic-ai/sandbox-runtime)")
		}
		srt = p
	}
	if len(cmd.Args) != 3 || cmd.Args[1] != "-c" {
		return nil, errors.New("srt: unexpected command shape")
	}
	scratch, tmpdir, err := newScratch()
	if err != nil {
		return nil, err
	}
	cleanup := func() { _ = os.RemoveAll(scratch) }
	set, err := SRTSettings(name, workspace, scratch, protect, cfg.NetworkAllow)
	if err != nil {
		cleanup()
		return nil, err
	}
	set.EnableWeakerNetworkIsolation = cfg.AllowTrustd && (name == SandboxWorkspaceNet || name == SandboxProtect || name == SandboxDev || name == SandboxDevKeychain)
	b, _ := json.Marshal(set)
	file := filepath.Join(scratch, ".srt-settings.json")
	if err = os.WriteFile(file, b, 0o600); err != nil {
		cleanup()
		return nil, err
	}
	inner, err := syntax.Quote(cmd.Args[2], syntax.LangBash)
	if err != nil {
		cleanup()
		return nil, err
	}
	// A per-run nonce leads the command srt wraps, so the log tag srt attaches to this
	// run's sandbox denials (CMD64_<base64 of the first 100 bytes>_END) is unique to it.
	wrapped := ": conduit-" + filepath.Base(scratch) + "; /bin/bash -c " + inner
	if tag != nil {
		*tag = SRTLogTag(wrapped)
	}
	cmd.Path = srt
	cmd.Args = []string{srt, "--settings", file, "-c", wrapped}
	// srt points TMPDIR inside the sandbox at CLAUDE_CODE_TMPDIR (default /tmp/claude, which
	// every srt-confined process shares): make it this run's private scratch directory.
	cmd.Env = append(cmd.Env, "TMPDIR="+tmpdir, "CLAUDE_CODE_TMPDIR="+tmpdir, "CLAUDE_TMPDIR="+tmpdir)
	// TLS inside srt: trustd is unreachable, so point file-based TLS clients at the
	// system roots (a caller's own trust settings win).
	if ca := caBundle(); ca != "" {
		for _, v := range caTrustVars {
			if !hasEnv(cmd.Env, v) {
				cmd.Env = append(cmd.Env, v+"="+ca)
			}
		}
	}
	// Node's fetch ignores HTTP(S)_PROXY unless told to use them; without the proxy
	// it cannot resolve names inside srt at all.
	if !hasEnv(cmd.Env, "NODE_USE_ENV_PROXY") {
		cmd.Env = append(cmd.Env, "NODE_USE_ENV_PROXY=1")
	}
	return cleanup, nil
}

// newScratch makes the run's private scratch directory and returns its path and the
// spelling handed to the command as TMPDIR. On macOS it is /private/tmp/c<6 hex>, given
// to the command as /tmp/c<6 hex>: a Unix socket path must fit in 104 bytes, and tests
// put their sockets several levels under TMPDIR (srt's own default is /tmp/claude).
func newScratch() (dir, tmpdir string, err error) {
	if runtime.GOOS == "darwin" {
		if r, lerr := filepath.EvalSymlinks("/tmp"); lerr == nil && r == "/private/tmp" {
			for range 16 {
				var b [3]byte
				if _, rerr := rand.Read(b[:]); rerr != nil {
					break
				}
				name := "c" + hex.EncodeToString(b[:])
				if merr := os.Mkdir(filepath.Join("/private/tmp", name), 0o700); merr == nil {
					return filepath.Join("/private/tmp", name), "/tmp/" + name, nil
				} else if !errors.Is(merr, fs.ErrExist) {
					break
				}
			}
		}
	}
	dir, err = os.MkdirTemp("", "conduit-srt-")
	return dir, dir, err
}

// SRTLogTag is the tag srt attaches to the sandbox denials of a command
// (sandbox-utils encodeSandboxedCommand: base64 of the first 100 bytes).
func SRTLogTag(command string) string {
	if len(command) > 100 {
		command = command[:100]
	}
	return "CMD64_" + base64.StdEncoding.EncodeToString([]byte(command)) + "_END"
}

// Violation classes, reported per attempt and aggregated into Registry observations.
const (
	ViolationFSWrite = "fs_write"
	ViolationFSRead  = "fs_read"
	ViolationNetwork = "network"
	// ViolationFSDenied is a refused file operation whose kind the error text does not
	// say ("Operation not permitted", "Permission denied"): read or write.
	ViolationFSDenied = "fs_denied"
	// ViolationKeychain is a refused read of the login Keychain (srt log target under
	// ~/Library/Keychains, or a Keychain error in the output): codesigning needs it.
	ViolationKeychain = "keychain"
	// ViolationOther is a refused operation that is not a file or the network (srt
	// log: mach-lookup, process-exec, ...).
	ViolationOther = "other"
)

// ClassifyDenyOperation maps a macOS sandbox operation (from a "deny(1) <op> <target>"
// log line) onto a violation class.
func ClassifyDenyOperation(op string) string {
	switch {
	case strings.HasPrefix(op, "file-read"):
		return ViolationFSRead
	case strings.HasPrefix(op, "file-write"), strings.HasPrefix(op, "file-link"):
		return ViolationFSWrite
	case strings.HasPrefix(op, "network"):
		return ViolationNetwork
	}
	return ViolationOther
}

var (
	reVioWrite    = regexp.MustCompile(`(?i)read-only file system`)
	reVioDenied   = regexp.MustCompile(`(?i)operation not permitted|permission denied`)
	reVioKeychain = regexp.MustCompile(`(?i)\b0 valid identities found|errSecInternalComponent|User interaction is not allowed|could not be found in the keychain|unable to (open|read) (the )?keychain`)
	reVioNet      = regexp.MustCompile(`(?i)could not resolve host|temporary failure in name resolution|network is unreachable|name or service not known|nodename nor servname|dial tcp: lookup|getaddrinfo (eai_again|enotfound)|connection blocked|blocked by (the )?(sandbox|network allowlist)|proxy.*\b403\b|\b403\b.*proxy|connect tunnel failed, response 403`)
)

// Violations estimates what a sandbox refused from a failed run's stderr tail: a
// lower bound, by class. Only a read-only file system names the operation (a
// write); "operation not permitted" and "permission denied" could be either, and
// are counted as fs_denied rather than guessed. On macOS with srt the kernel log
// replaces this estimate with exact operations (logViolations).
func Violations(r *Result) map[string]int {
	if r == nil || r.Sandbox == "" || r.Sandbox == SandboxNone {
		return nil
	}
	out := map[string]int{}
	// The Keychain is the one refusal a command can survive with exit 0 (`security
	// find-identity` lists 0 identities; a build signs ad hoc instead), so its signs are
	// looked for in the output of every confined run.
	if r.Sandbox != SandboxDevKeychain {
		both := append(append([]byte{}, tailOf(r.Stdout)...), tailOf(r.Stderr)...)
		if n := len(reVioKeychain.FindAllIndex(both, -1)); n > 0 {
			out[ViolationKeychain] = n
		}
	}
	if r.ExitCode == 0 {
		if len(out) == 0 {
			return nil
		}
		return out
	}
	tail := tailOf(r.Stderr)
	if n := len(reVioWrite.FindAllIndex(tail, -1)); n > 0 {
		out[ViolationFSWrite] = n
	}
	if n := len(reVioDenied.FindAllIndex(tail, -1)); n > 0 {
		out[ViolationFSDenied] = n
	}
	if n := len(reVioNet.FindAllIndex(tail, -1)); n > 0 {
		out[ViolationNetwork] = n
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func tailOf(b []byte) []byte {
	if len(b) > 8192 {
		return b[len(b)-8192:]
	}
	return b
}

// caTrustVars are the per-tool CA-file variables (the set srt itself uses for its
// TLS-termination CA).
var caTrustVars = []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO",
	"PIP_CERT", "CARGO_HTTP_CAINFO", "AWS_CA_BUNDLE", "DENO_CERT"}

func hasEnv(env []string, name string) bool {
	for _, kv := range env {
		if strings.HasPrefix(kv, name+"=") {
			return true
		}
	}
	return false
}

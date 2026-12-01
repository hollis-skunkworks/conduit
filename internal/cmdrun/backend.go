package cmdrun

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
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
	Network struct {
		AllowedDomains []string `json:"allowedDomains"`
		DeniedDomains  []string `json:"deniedDomains"`
	} `json:"network"`
	Filesystem struct {
		DenyRead   []string `json:"denyRead"`
		AllowRead  []string `json:"allowRead"`
		AllowWrite []string `json:"allowWrite"`
		DenyWrite  []string `json:"denyWrite"`
	} `json:"filesystem"`
}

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
	case SandboxWorkspace:
		s.Filesystem.AllowWrite = []string{workspace, scratch}
	case SandboxWorkspaceNet:
		s.Filesystem.AllowWrite = []string{workspace, scratch}
		s.Network.AllowedDomains = append([]string{}, netAllow...)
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
	return s, nil
}

// applySRT runs cmd (bash -c COMMAND) under srt with the profile's settings.
func applySRT(cmd *exec.Cmd, name, workspace string, protect []string) (func(), error) {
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
	scratch, err := os.MkdirTemp("", "conduit-srt-")
	if err != nil {
		return nil, err
	}
	cleanup := func() { _ = os.RemoveAll(scratch) }
	set, err := SRTSettings(name, workspace, scratch, protect, cfg.NetworkAllow)
	if err != nil {
		cleanup()
		return nil, err
	}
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
	cmd.Path = srt
	cmd.Args = []string{srt, "--settings", file, "-c", "/bin/bash -c " + inner}
	cmd.Env = append(cmd.Env, "TMPDIR="+scratch)
	return cleanup, nil
}

// Violation classes, reported per attempt and aggregated into Registry observations.
const (
	ViolationFSWrite = "fs_write"
	ViolationFSRead  = "fs_read"
	ViolationNetwork = "network"
)

var (
	reVioWrite = regexp.MustCompile(`(?i)read-only file system|operation not permitted`)
	reVioRead  = regexp.MustCompile(`(?i)permission denied`)
	reVioNet   = regexp.MustCompile(`(?i)could not resolve host|temporary failure in name resolution|network is unreachable|name or service not known|nodename nor servname|dial tcp: lookup|getaddrinfo (eai_again|enotfound)|connection blocked|blocked by (the )?(sandbox|network allowlist)|proxy.*\b403\b|\b403\b.*proxy|connect tunnel failed, response 403`)
)

// Violations estimates what a sandbox refused from a failed run's stderr tail.
// Neither bwrap nor the srt command line reports violations directly, so these
// are the error messages a refused operation produces: a lower bound, by class.
func Violations(r *Result) map[string]int {
	if r == nil || r.Sandbox == "" || r.ExitCode == 0 {
		return nil
	}
	tail := r.Stderr
	if len(tail) > 8192 {
		tail = tail[len(tail)-8192:]
	}
	out := map[string]int{}
	if n := len(reVioWrite.FindAllIndex(tail, -1)); n > 0 {
		out[ViolationFSWrite] = n
	}
	if n := len(reVioRead.FindAllIndex(tail, -1)); n > 0 {
		out[ViolationFSRead] = n
	}
	if n := len(reVioNet.FindAllIndex(tail, -1)); n > 0 {
		out[ViolationNetwork] = n
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

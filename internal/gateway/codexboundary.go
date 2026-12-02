package gateway

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// BoundaryAuto (Codex only) picks the boundary per call: the harness's own sandbox when
// Codex runs sandboxed, Conduit's when Codex runs with full access (the owner's
// agent-boot and executor launches pass --dangerously-bypass-approvals-and-sandbox or
// --sandbox danger-full-access). Codex's sandbox forbids nesting another one, and a
// command inside it cannot write Conduit's records, so each case needs its own boundary.
const BoundaryAuto = "auto"

// codexFullAccess matches a Codex command line that turns its sandbox off.
var codexFullAccess = regexp.MustCompile(`(^|\s)(--dangerously-bypass-approvals-and-sandbox|--yolo)(\s|$)|danger-full-access`)

var safeName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// tomlSandbox finds a top-level sandbox_mode in a Codex config.toml.
var tomlSandbox = regexp.MustCompile(`(?m)^\s*sandbox_mode\s*=\s*"([^"]+)"`)

// procArgs returns a process's parent pid and command line (ps works on Linux and macOS).
var procArgs = func(pid int) (int, string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-o", "ppid=", "-o", "command=", "-p", strconv.Itoa(pid)).Output() //nolint:gosec // fixed binary, numeric pid
	if err != nil {
		return 0, "", false
	}
	line := strings.TrimSpace(string(out))
	f := strings.Fields(line)
	if len(f) < 2 {
		return 0, "", false
	}
	ppid, err := strconv.Atoi(f[0])
	if err != nil {
		return 0, "", false
	}
	return ppid, strings.TrimSpace(strings.TrimPrefix(line, f[0])), true
}

// CodexBoundary decides BoundaryAuto for one Codex hook call: "" (Conduit's sandbox)
// when Codex runs without its sandbox, else BoundaryHarness. It reads the hook input's
// permission mode when Codex sends one, then the command line of the codex process
// above the hook, then a top-level sandbox_mode in CODEX_HOME/config.toml. When none of
// these says, Codex's own default (a sandbox) is assumed.
func CodexBoundary(raw []byte) string {
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for _, k := range []string{"sandbox_mode", "sandbox_policy", "permission_mode"} {
		if v, ok := m[k].(string); ok && v != "" {
			if v == "danger-full-access" || v == "bypassPermissions" {
				return ""
			}
			if k != "permission_mode" {
				return BoundaryHarness
			}
		}
	}
	home := os.Getenv("CODEX_HOME")
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = filepath.Join(h, ".codex")
		}
	}
	fullAccess := func(file string) bool {
		b, err := os.ReadFile(file) //nolint:gosec // Codex's own config files under CODEX_HOME
		if err != nil {
			return false
		}
		top := string(b)
		if i := strings.Index(top, "\n["); i >= 0 {
			top = top[:i]
		}
		mm := tomlSandbox.FindStringSubmatch(top)
		return mm != nil && mm[1] == "danger-full-access"
	}
	pid := os.Getppid()
	for range 8 {
		if pid <= 1 {
			break
		}
		ppid, cmdline, ok := procArgs(pid)
		if !ok {
			break
		}
		f := strings.Fields(cmdline)
		isCodex := false
		for _, w := range f[:min(2, len(f))] { // the binary, or a node launcher's script
			isCodex = isCodex || strings.HasPrefix(filepath.Base(w), "codex")
		}
		if isCodex {
			if codexFullAccess.MatchString(cmdline) {
				return ""
			}
			for i, a := range f {
				if (a == "--profile" || a == "-p") && i+1 < len(f) && safeName.MatchString(f[i+1]) && fullAccess(filepath.Join(home, f[i+1]+".config.toml")) {
					return ""
				}
			}
			break
		}
		pid = ppid
	}
	if fullAccess(filepath.Join(home, "config.toml")) {
		return ""
	}
	return BoundaryHarness
}

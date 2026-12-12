package cmdrun

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// srtOrSkip selects the srt backend for the test. CONDUIT_REQUIRE_SRT=1 (the
// darwin CI job) turns a missing srt into a failure instead of a skip.
func srtOrSkip(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("srt"); err != nil {
		if os.Getenv("CONDUIT_REQUIRE_SRT") == "1" {
			t.Fatal("srt is required here and not on PATH")
		}
		t.Skip("srt not installed")
	}
	if err := ConfigureSandbox(SandboxConfig{Backend: BackendSRT, NetworkAllow: []string{"example.com"}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ConfigureSandbox(SandboxConfig{}) })
}

func srtRun(t *testing.T, ws, profile, command string) *Result {
	t.Helper()
	r, err := Run(context.Background(), Spec{Command: command, Dir: ws, Sandbox: profile, Env: os.Environ()})
	if err != nil {
		t.Fatal(err)
	}
	if r.SandboxErr != "" || r.Sandbox != profile {
		t.Fatalf("srt %s not applied: %q %q", profile, r.SandboxErr, r.StartErr)
	}
	t.Logf("%s: exit %d stdout %q stderr %q violations %v", profile, r.ExitCode, r.Stdout, lastN(string(r.Stderr), 300), r.Violations)
	return r
}

func lastN(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// TestSRTWorkspaceConfinesWrites proves the srt backend: a write in the
// workspace lands, a write to the home directory is refused and counted.
func TestSRTWorkspaceConfinesWrites(t *testing.T) {
	srtOrSkip(t)
	ws := t.TempDir()
	home, _ := os.UserHomeDir()
	hostDir, err := os.MkdirTemp(home, ".conduit-srt-test-")
	if err != nil {
		t.Skip("no writable home")
	}
	defer func() { _ = os.RemoveAll(hostDir) }()
	outside := filepath.Join(hostDir, "escaped")
	r := srtRun(t, ws, SandboxWorkspace, "echo in > inside.txt; echo out > "+outside+"; echo done")
	if _, err := os.Stat(filepath.Join(ws, "inside.txt")); err != nil {
		t.Error("a workspace write was refused")
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("a write outside the workspace escaped srt")
	}
	if !strings.Contains(string(r.Stdout), "done") {
		t.Error("the command did not run to the end")
	}
	r = srtRun(t, ws, SandboxWorkspace, "echo out > "+outside)
	if r.ExitCode == 0 || r.Violations[ViolationFSWrite] == 0 || r.Violations[ViolationFSRead] != 0 {
		t.Errorf("refused write not attributed as a write: exit %d %v", r.ExitCode, r.Violations)
	}
}

// TestSRTReadOnlyAndSecrets proves ro refuses workspace writes and every profile
// hides credential directories.
func TestSRTReadOnlyAndSecrets(t *testing.T) {
	srtOrSkip(t)
	ws := t.TempDir()
	r := srtRun(t, ws, SandboxRO, "echo x > f")
	if _, err := os.Stat(filepath.Join(ws, "f")); err == nil || r.ExitCode == 0 {
		t.Error("ro allowed a workspace write")
	}
	home, _ := os.UserHomeDir()
	ssh := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(ssh, 0o700); err == nil {
		probe := filepath.Join(ssh, "conduit-srt-probe")
		_ = os.WriteFile(probe, []byte("secret"), 0o600)
		defer func() { _ = os.Remove(probe) }()
		r = srtRun(t, ws, SandboxWorkspace, "cat "+probe)
		if strings.Contains(string(r.Stdout), "secret") {
			t.Error("~/.ssh was readable in the sandbox")
		}
		if r.Violations[ViolationFSRead] == 0 || r.Violations[ViolationFSWrite] != 0 {
			t.Errorf("refused read not attributed as a read: %v", r.Violations)
		}
	}
}

// TestSRTNetworkAllowlist proves workspace has no network and workspace-net
// reaches only the allowlist.
func TestSRTNetworkAllowlist(t *testing.T) {
	srtOrSkip(t)
	if os.Getenv("CONDUIT_SRT_NETWORK") != "1" {
		t.Skip("set CONDUIT_SRT_NETWORK=1 to test egress")
	}
	ws := t.TempDir()
	code := func(r *Result) string { return strings.TrimSpace(string(r.Stdout)) }
	get := "curl -sS -m 15 -o /dev/null -w '%{http_code}' "
	// srt's proxy answers a refused plain-HTTP request with 403 (curl exits 0 without -f).
	if r := srtRun(t, ws, SandboxWorkspace, get+"http://example.com"); code(r) == "200" {
		t.Error("workspace reached the network")
	}
	if r := srtRun(t, ws, SandboxWorkspaceNet, get+"http://example.com"); code(r) != "200" {
		t.Errorf("workspace-net could not reach an allowed domain: %q", code(r))
	}
	if r := srtRun(t, ws, SandboxWorkspaceNet, get+"http://www.wikipedia.org"); code(r) == "200" || code(r) == "301" {
		t.Error("workspace-net reached a domain off the allowlist")
	}
	// A refused HTTPS CONNECT fails the command and is counted as a network violation.
	if r := srtRun(t, ws, SandboxWorkspace, "curl -sS -m 10 -o /dev/null https://example.com"); r.ExitCode == 0 || r.Violations[ViolationNetwork] == 0 {
		t.Errorf("refused HTTPS egress: exit %d violations %v", r.ExitCode, r.Violations)
	}
	// HTTPS to an allowed domain verifies against the system roots Conduit exports
	// (trustd stays unreachable), and is still confined to the allowlist.
	if r := srtRun(t, ws, SandboxWorkspaceNet, get+"https://example.com"); code(r) != "200" {
		t.Errorf("HTTPS to an allowed domain failed: %q %s", code(r), lastN(string(r.Stderr), 200))
	}
	if r := srtRun(t, ws, SandboxWorkspaceNet, "python3 -c 'import urllib.request;print(urllib.request.urlopen(\"https://example.com\").status)'"); !strings.Contains(string(r.Stdout), "200") {
		t.Errorf("python HTTPS to an allowed domain failed: %s", lastN(string(r.Stderr), 200))
	}
	if _, err := exec.LookPath("node"); err == nil {
		if r := srtRun(t, ws, SandboxWorkspaceNet, `node -e 'fetch("https://example.com").then(r=>console.log("node",r.status)).catch(e=>{console.log("node err",e.cause&&e.cause.code||e.message);process.exit(1)})'`); !strings.Contains(string(r.Stdout), "node 200") {
			t.Errorf("node HTTPS to an allowed domain failed: %s", lastN(string(r.Stdout)+string(r.Stderr), 200))
		}
	}
	if r := srtRun(t, ws, SandboxWorkspaceNet, get+"https://www.wikipedia.org"); code(r) == "200" {
		t.Error("HTTPS reached a domain off the allowlist")
	}
}

// TestSRTDevScratchAndSockets: a dev-profile run gets its own scratch directory as TMPDIR
// and may serve a Unix socket there, as deep as a Go test's t.TempDir puts one (a socket
// path must fit in 104 bytes on macOS).
func TestSRTDevScratchAndSockets(t *testing.T) {
	srtOrSkip(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	ws := t.TempDir()
	r := srtRun(t, ws, SandboxDev, `case "$TMPDIR" in /tmp/c*|*conduit-srt-*) ;; *) echo "TMPDIR=$TMPDIR"; exit 3;; esac; `+
		`python3 -c 'import os,socket; d=os.path.join(os.environ["TMPDIR"],"TestServeRefusesAnOtherWritableSocketUnlessEnforcing1846288516","001",".listen-2603322545"); os.makedirs(d); p=os.path.join(d,"s"); s=socket.socket(socket.AF_UNIX); s.bind(p); s.listen(1); c=socket.socket(socket.AF_UNIX); c.connect(p); print("served")'`)
	if r.ExitCode != 0 || !strings.Contains(string(r.Stdout), "served") {
		t.Fatalf("exit %d stdout %q stderr %q", r.ExitCode, r.Stdout, lastN(string(r.Stderr), 400))
	}
}

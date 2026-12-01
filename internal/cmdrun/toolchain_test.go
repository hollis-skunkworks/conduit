//go:build linux

package cmdrun

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSandboxSeesToolchainsAndCache: a confined command can run the Go toolchain
// (made readable) and writes its build cache to the shared sandbox cache, while
// credentials in the home directory stay hidden.
func TestSandboxSeesToolchainsAndCache(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not installed")
	}
	if err := exec.Command("bwrap", "--ro-bind", "/", "/", "true").Run(); err != nil {
		t.Skip("bwrap cannot run here")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go toolchain")
	}
	out, err := exec.Command(goBin, "env", "GOROOT").Output() //nolint:gosec // the test's own go toolchain
	if err != nil {
		t.Skip("go env failed")
	}
	goroot := strings.TrimSpace(string(out))
	cache := t.TempDir()
	if cerr := ConfigureSandbox(SandboxConfig{Backend: BackendGoSandbox, ReadPaths: []string{goroot}, CacheDir: cache}); cerr != nil {
		t.Fatal(cerr)
	}
	defer func() { _ = ConfigureSandbox(SandboxConfig{}) }()
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module x\n\ngo 1.21\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\nfunc main() { println(\"ok\") }\n"), 0o600)
	env := append(os.Environ(), "PATH="+filepath.Join(goroot, "bin")+":/usr/bin:/bin")
	r, err := Run(context.Background(), Spec{Command: "go build -o app . && ./app; ls \"$HOME/.ssh\" >/dev/null 2>&1 && echo ssh-visible || echo ssh-hidden", Dir: ws, Sandbox: SandboxWorkspace, Env: env})
	if err != nil {
		t.Fatal(err)
	}
	if r.SandboxErr != "" || r.ExitCode != 0 {
		t.Fatalf("exit %d sandbox %q stderr %s", r.ExitCode, r.SandboxErr, r.Stderr)
	}
	if !strings.Contains(string(r.Stderr), "ok") || !strings.Contains(string(r.Stdout), "ssh-hidden") {
		t.Fatalf("stdout %q stderr %q", r.Stdout, r.Stderr)
	}
	if entries, _ := os.ReadDir(filepath.Join(cache, "go-build")); len(entries) == 0 {
		t.Error("the build cache was not written to the shared sandbox cache")
	}
}

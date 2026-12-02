package cmdrun

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSRTSettingsMapProfiles(t *testing.T) {
	ws, scratch := "/w", "/tmp/s"
	ro, _ := SRTSettings(SandboxRO, ws, scratch, []string{"/state"}, nil)
	if slices.Contains(ro.Filesystem.AllowWrite, ws) || len(ro.Network.AllowedDomains) != 0 || !slices.Contains(ro.Filesystem.DenyRead, "/state") {
		t.Errorf("ro %+v", ro)
	}
	w, _ := SRTSettings(SandboxWorkspace, ws, scratch, nil, nil)
	if !slices.Contains(w.Filesystem.AllowWrite, ws) || len(w.Network.AllowedDomains) != 0 || !slices.Contains(w.Filesystem.DenyRead, "~/.ssh") {
		t.Errorf("workspace %+v", w)
	}
	n, _ := SRTSettings(SandboxWorkspaceNet, ws, scratch, nil, []string{"example.com"})
	if !slices.Equal(n.Network.AllowedDomains, []string{"example.com"}) {
		t.Errorf("workspace-net %+v", n)
	}
	p, _ := SRTSettings(SandboxProtect, ws, scratch, []string{"/state"}, nil)
	if !slices.Contains(p.Filesystem.DenyWrite, "/state") || len(p.Network.AllowedDomains) == 0 {
		t.Errorf("protect %+v", p)
	}
	if _, err := SRTSettings("bogus", ws, scratch, nil, nil); err == nil {
		t.Error("unknown profile accepted")
	}
}

func TestViolations(t *testing.T) {
	r := &Result{Sandbox: "workspace", ExitCode: 1, Stderr: []byte("touch: cannot touch '/etc/x': Read-only file system\ncurl: (6) Could not resolve host: example.com\n")}
	v := Violations(r)
	if v[ViolationFSWrite] != 1 || v[ViolationNetwork] != 1 {
		t.Fatalf("%v", v)
	}
	// "operation not permitted" does not say read or write: counted as denied, not guessed
	v = Violations(&Result{Sandbox: "workspace", ExitCode: 1, Stderr: []byte("cat: /x: Operation not permitted\n")})
	if v[ViolationFSDenied] != 1 || v[ViolationFSWrite] != 0 || v[ViolationFSRead] != 0 {
		t.Fatalf("%v", v)
	}
	for op, want := range map[string]string{"file-read-data": ViolationFSRead, "file-write-create": ViolationFSWrite, "file-write-unlink": ViolationFSWrite,
		"network-outbound": ViolationNetwork, "mach-lookup": ViolationOther} {
		if got := ClassifyDenyOperation(op); got != want {
			t.Errorf("%s: %s, want %s", op, got, want)
		}
	}
	if SRTLogTag("abc") != "CMD64_YWJj_END" {
		t.Error("tag")
	}
	if Violations(&Result{ExitCode: 1, Stderr: r.Stderr}) != nil {
		t.Error("no sandbox, no violations")
	}
}

func TestConfigureSandboxRejectsUnknownBackend(t *testing.T) {
	if ConfigureSandbox(SandboxConfig{Backend: "chroot"}) == nil {
		t.Fatal("accepted")
	}
	defer func() { _ = ConfigureSandbox(SandboxConfig{}) }()
	if err := ConfigureSandbox(SandboxConfig{Backend: BackendSRT}); err != nil || SandboxBackend() != BackendSRT {
		t.Fatal(err)
	}
}

// A real `log show --style compact` excerpt from the GitHub macOS runner (srt 0.0.83).
const sampleSandboxLog = `Timestamp               Ty Process[PID:TID]
2026-12-01 16:14:10.708 E  kernel[0:28ca] [com.apple.sandbox.reporting:violation] Sandbox: bash(2381) deny(1) sysctl-read kern.iossupportversion
CMD64_Y2F0_END__wtako0wpm_SBX
2026-12-01 16:14:10.715 E  kernel[0:28cc] [com.apple.sandbox.reporting:violation] Sandbox: cat(2382) deny(1) file-read-data /private/var/tmp/agent/.ssh/known_hosts
CMD64_Y2F0_END__wtako0wpm_SBX
2026-12-01 16:14:10.716 E  kernel[0:28ca] [com.apple.sandbox.reporting:violation] Sandbox: bash(2381) deny(1) file-write-create /private/var/tmp/agent/conduit-diag-y
CMD64_Y2F0_END__wtako0wpm_SBX
2026-12-01 16:14:10.719 E  kernel[0:28ce] [com.apple.sandbox.reporting:violation] Sandbox: ls(2383) deny(1) file-read-data /private/var/tmp/agent/.ssh
CMD64_Y2F0_END__wtako0wpm_SBX
2026-12-01 16:14:10.723 E  kernel[0:28d0] [com.apple.sandbox.reporting:violation] 3 duplicate reports for Sandbox: ls(2383) deny(1) file-read-data /private/var/tmp/agent/.ssh
CMD64_Y2F0_END__wtako0wpm_SBX
2026-12-01 16:14:10.724 E  kernel[0:28d1] [com.apple.sandbox.reporting:violation] Sandbox: git(9) deny(1) mach-lookup com.apple.TrustEvaluationAgent
CMD64_OTHER_END__wtako0wpm_SBX
`

func TestParseSandboxLog(t *testing.T) {
	v := ParseSandboxLog(sampleSandboxLog, "CMD64_Y2F0_END")
	if v[ViolationFSRead] != 5 || v[ViolationFSWrite] != 1 || v[ViolationOther] != 0 || len(v) != 2 {
		t.Fatalf("%v", v)
	}
}

func TestDevWriteAndDenyWrite(t *testing.T) {
	old := sandboxConfig()
	defer func() { _ = ConfigureSandbox(old) }()
	_ = ConfigureSandbox(SandboxConfig{Backend: BackendSRT, DevWrite: []string{"/work/dev/workspaces", "~/.gemini/antigravity-cli/brain"}})
	s, err := SRTSettings(SandboxDev, "/w", "/s", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	if !slices.Contains(s.Filesystem.AllowWrite, "/work/dev/workspaces") || !slices.Contains(s.Filesystem.AllowWrite, filepath.Join(home, ".gemini/antigravity-cli/brain")) {
		t.Errorf("allow %v", s.Filesystem.AllowWrite)
	}
	if !slices.Contains(s.Filesystem.DenyWrite, filepath.Join(home, ".claude/settings.json")) || !slices.Contains(s.Filesystem.DenyWrite, filepath.Join(home, ".gemini/config")) {
		t.Errorf("deny %v", s.Filesystem.DenyWrite)
	}
	w, _ := SRTSettings(SandboxWorkspace, "/w", "/s", nil, nil)
	if slices.Contains(w.Filesystem.AllowWrite, "/work/dev/workspaces") {
		t.Error("workspace profile must not get dev writes")
	}
}

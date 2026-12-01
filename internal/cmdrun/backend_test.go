package cmdrun

import (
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

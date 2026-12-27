package main

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/appdirs"
	"github.com/hollis-labs/tools/conduit/internal/cmdrun"
	"github.com/hollis-labs/tools/conduit/internal/gatecrasher"
	"github.com/hollis-labs/tools/conduit/internal/policy"
	"github.com/hollis-labs/tools/conduit/internal/registry"
	"github.com/hollis-labs/tools/conduit/internal/service"
	"github.com/hollis-labs/tools/conduit/internal/settings"
)

// gatewayOption builds the CLI gateway from conduit.gateway and selects the sandbox backend.
func gatewayOption(g settings.Gateway, dirs appdirs.Dirs, getenv func(string) string) (service.Option, error) {
	cache := g.Sandbox.CacheDir
	switch cache {
	case "":
		cache = filepath.Join(dirs.Data, "sandbox-cache")
	case "none":
		cache = ""
	}
	if err := cmdrun.ConfigureSandbox(cmdrun.SandboxConfig{Backend: g.Sandbox.Backend, SRTPath: g.Sandbox.SRTPath, NetworkAllow: g.Sandbox.NetworkAllow,
		AllowTrustd: g.Sandbox.AllowTrustd, ReadPaths: g.Sandbox.ReadPaths, CacheDir: cache, DevWrite: g.Sandbox.DevWrite}); err != nil {
		return nil, err
	}
	polPath := g.PolicyFile
	if polPath == "" {
		polPath = filepath.Join(dirs.Config, "gateway-policy.yaml")
	}
	pol, err := policy.Load(polPath)
	if err != nil {
		return nil, err // a malformed gateway policy never degrades to the baseline silently
	}
	snapFile := g.Registry.SnapshotFile
	if snapFile == "" {
		snapFile = filepath.Join(dirs.Data, "registry-cli.json")
	}
	var env []string
	for _, name := range []string{"SUBSTRATE_CONFIG", "CONDUIT_DATA_DIR"} {
		if v := getenv(name); v != "" {
			env = append(env, name+"="+v)
		}
	}
	if g.Registry.MaxAge != "" {
		registry.MaxAge = settings.Duration(g.Registry.MaxAge, registry.MaxAge)
	}
	var fwd *service.Forwarder
	if g.Forward.URL != "" {
		fwd = &service.Forwarder{URL: g.Forward.URL, KeyFile: g.Forward.KeyFile, Node: g.Forward.Node, Timeout: settings.Duration(g.Forward.Timeout, 10*time.Second)}
	}
	gw := service.WithGateway(service.GatewayConfig{
		Policy:   pol,
		Snapshot: service.SnapshotLoader(snapFile),
		Gate: gatecrasher.Client{URL: g.Gatecrasher.URL, KeyFile: g.Gatecrasher.KeyFile, Source: g.Gatecrasher.Source, OwnerSub: g.Gatecrasher.OwnerSub,
			Policies: g.Gatecrasher.AcceptPolicies},
		Node:     g.Gatecrasher.Node,
		Critical: g.Critical, Unconfined: g.Unconfined, Wait: g.Wait(), Binary: selfBinary(), Env: env, MaxApprovals: g.MaxApprovals,
		Registry: registry.Client{URL: g.Registry.URL, TokenFile: g.Registry.TokenFile}, SnapshotFile: snapFile,
		Observe: g.Registry.Observe, ObserveGateway: g.Registry.ObserveGatewayFields, ObserveWindow: g.Registry.Window(),
		Forward: fwd, QuickApprovals: g.QuickApprovals, ApprovalHold: settings.Duration(g.ApprovalHold, 0), DevProfile: g.Sandbox.DevProfile, Escalate: g.Sandbox.Escalate, DevSSHHosts: g.Sandbox.DevSSHHosts,
		HookFailuresFile: filepath.Join(dirs.Data, "hook-failures.jsonl"), GateTimeout: settings.Duration(g.Gatecrasher.Timeout, 20*time.Second),
	})
	return func(s *service.Service) {
		gw(s)
		if g.MaxActive > 0 {
			service.WithMaxActive(g.MaxActive)(s)
		}
		if g.ApprovalTTL != "" {
			service.WithApprovalTTL(settings.Duration(g.ApprovalTTL, 15*time.Minute))(s)
		}
	}, nil
}

// selfBinary is the path a rewrite should invoke: the path this process was
// started by when absolute (a stable symlink such as ~/.local/bin/conduit), else
// the resolved executable.
func selfBinary() string {
	if len(os.Args) > 0 && strings.HasPrefix(os.Args[0], "/") {
		return os.Args[0]
	}
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "conduit"
}

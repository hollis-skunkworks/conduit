package settings

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// Gateway is the conduit.gateway block: the CLI gateway behind the harness hooks.
//
//	conduit:
//	  gateway:
//	    policy_file: ""          # the gateway's policy (default: <config dir>/gateway-policy.yaml; missing = baseline)
//	    critical: ""             # approve (Gatecrasher), ask (Claude Code only) or deny; default approve when Gatecrasher is set, else deny
//	    approval_wait: 9m        # how long a critical command waits for the owner inside the agent's call
//	    registry:
//	      url: ""                # https://registry.example (snapshot and observations)
//	      token_file: ""         # a Registry key: registry.read, plus tool_observe for observations
//	      snapshot_file: ""      # default: <data dir>/registry-cli.json
//	      observe: false         # publish tool_observation/1 aggregates from `conduit serve`
//	      observe_gateway_fields: false  # include the "gateway" block (needs Registry support)
//	      observe_window: 168h
//	    gatecrasher:
//	      url: ""
//	      key_file: ""           # a Gatecrasher key with gatecrasher.approval.submit and .read
//	      source: conduit        # the producer name Gatecrasher maps the key to
//	      owner_sub: ""          # the owner's registry id; critical decisions must carry it
//	      accept_policies: []    # live policy rules whose decisions stand in for the owner's (empty: none)
//	    sandbox:
//	      backend: ""            # go-sandbox | srt; default go-sandbox on Linux, srt on macOS
//	      srt_path: ""
//	      network_allow: []      # srt domain allowlist for workspace-net and protect
//	      allow_trustd: false    # srt: let Go binaries verify TLS through trustd (an exfiltration path; off by default)
type Gateway struct {
	PolicyFile   string          `json:"policy_file"`
	Critical     string          `json:"critical"`
	ApprovalWait string          `json:"approval_wait"`
	Registry     GatewayRegistry `json:"registry"`
	// MaxApprovals caps the distinct approvals one harness session may request in 30
	// minutes (default 3).
	MaxApprovals int            `json:"max_approvals"`
	Gatecrasher  GatewayGate    `json:"gatecrasher"`
	Sandbox      GatewaySandbox `json:"sandbox"`
}

// GatewayRegistry configures the Registry client.
type GatewayRegistry struct {
	URL                  string `json:"url"`
	TokenFile            string `json:"token_file"`
	SnapshotFile         string `json:"snapshot_file"`
	Observe              bool   `json:"observe"`
	ObserveGatewayFields bool   `json:"observe_gateway_fields"`
	ObserveWindow        string `json:"observe_window"`
}

// GatewayGate configures the Gatecrasher producer.
type GatewayGate struct {
	URL      string `json:"url"`
	KeyFile  string `json:"key_file"`
	Source   string `json:"source"`
	OwnerSub string `json:"owner_sub"`
	// AcceptPolicies lists the policy rules (ids, e.g. own-tmp-delete) whose live decisions
	// Conduit accepts in the owner's place. Ships empty; a rule is added only after the owner
	// graduated it in Gatecrasher.
	AcceptPolicies []string `json:"accept_policies"`
}

// GatewaySandbox selects the sandbox backend.
type GatewaySandbox struct {
	Backend      string   `json:"backend"`
	SRTPath      string   `json:"srt_path"`
	NetworkAllow []string `json:"network_allow"`
	AllowTrustd  bool     `json:"allow_trustd"`
	// ReadPaths are toolchain paths readable inside a sandbox (default: the usual
	// Go, Node and Rust locations that exist); CacheDir a writable shared cache
	// (default <data dir>/sandbox-cache; "none" disables).
	ReadPaths []string `json:"read_paths"`
	CacheDir  string   `json:"cache_dir"`
}

// Wait is the approval wait (default 9m).
func (g Gateway) Wait() time.Duration {
	d, err := time.ParseDuration(g.ApprovalWait)
	if err != nil || d <= 0 {
		return 9 * time.Minute
	}
	return d
}

// Window is the observation window (default 7 days).
func (g GatewayRegistry) Window() time.Duration {
	d, err := time.ParseDuration(g.ObserveWindow)
	if err != nil || d <= 0 {
		return 7 * 24 * time.Hour
	}
	return d
}

func parseGateway(raw any) (Gateway, error) {
	var g Gateway
	if raw == nil {
		return g, nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return g, fmt.Errorf("conduit.gateway: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return g, fmt.Errorf("conduit.gateway: %w", err)
	}
	switch g.Critical {
	case "", "approve", "ask", "deny":
	default:
		return g, fmt.Errorf("conduit.gateway.critical must be approve, ask or deny, got %q", g.Critical)
	}
	if g.ApprovalWait != "" {
		if _, err := time.ParseDuration(g.ApprovalWait); err != nil {
			return g, fmt.Errorf("conduit.gateway.approval_wait: %w", err)
		}
	}
	switch g.Sandbox.Backend {
	case "", "go-sandbox", "srt":
	default:
		return g, fmt.Errorf("conduit.gateway.sandbox.backend must be go-sandbox or srt, got %q", g.Sandbox.Backend)
	}
	return g, nil
}

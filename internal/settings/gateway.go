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
//	    critical: ""             # approve (Gatecrasher), record (run and audit), ask (Claude Code only) or deny; default approve when Gatecrasher is set, else deny
//	    approval_wait: 9m        # how long a critical command waits for the owner inside the agent's call
//	    registry:
//	      url: ""                # https://registry.example (snapshot and observations)
//	      token_file: ""         # a Registry key: registry.read, plus tool_observe for observations
//	      snapshot_file: ""      # default: <data dir>/registry-cli.json
//	      observe: false         # publish tool_observation/1 aggregates from `conduit serve`
//	      observe_gateway_fields: false  # include the "gateway" block (needs Registry support)
//	      observe_window: 168h
//	      max_age: 10m           # how old a snapshot may be and still apply
//	    gatecrasher:
//	      url: ""
//	      key_file: ""           # a Gatecrasher key with gatecrasher.approval.submit and .read
//	      source: conduit        # the producer name Gatecrasher maps the key to
//	      owner_sub: ""          # the owner's registry id; critical decisions must carry it
//	      accept_policies: []    # live policy rules whose decisions stand in for the owner's (empty: none)
//	      timeout: 20s           # each exchange a hook makes; an unreachable Gatecrasher refuses the command
//	    quick_approvals: false   # never hold a critical call long: file the approval, refuse with its id, run on a re-run once decided
//	    approval_hold: 2s        # with quick_approvals: how long the hook waits for the decision inside the call (Codex: always 2s)
//	    max_active: 50           # runs one principal may hold pending, approved or running at once
//	    approval_ttl: 15m        # a pending run expires after this; an approved run not executed within it expires too
//	    forward:                 # another machine's hooks (the owner's manual sessions) send their records to the hub
//	      url: ""                # https://conduit.example (the Conduit that keeps the records)
//	      key_file: ""           # a Conduit API key with conduit.ingest (0600)
//	      node: ""               # this machine's name, e.g. home-laptop
//	      timeout: 10s
//	    sandbox:
//	      backend: ""            # go-sandbox | srt; default go-sandbox on Linux, srt on macOS
//	      srt_path: ""
//	      network_allow: []      # srt domain allowlist for workspace-net and protect
//	      allow_trustd: false    # srt: let Go binaries verify TLS through trustd (an exfiltration path; off by default)
//	      dev_profile: false     # the owner's manual dev sessions: elevated runs in "dev"; Keychain/codesign need approval
//	      dev_write: []          # extra writable paths for dev (~, $TMPDIR expand); harness settings and hook files stay read-only
//	      dev_ssh_hosts: []      # ssh to these hosts runs outside the sandbox (fleet hosts); other ssh stays confined
//	      escalate: false        # a sandbox refusal files an approval to re-run with the narrowest wider profile
type Gateway struct {
	PolicyFile string `json:"policy_file"`
	Critical   string `json:"critical"`
	// Unconfined (auth-off window, owner decision 2026-12-27, tesseract 01MAVFTAABKSTCPCFSKKBEDWHJ): every command the hard floor does not deny runs
	// without a sandbox or an approval, and is still recorded.
	Unconfined   bool            `json:"unconfined"`
	ApprovalWait string          `json:"approval_wait"`
	Registry     GatewayRegistry `json:"registry"`
	// MaxApprovals caps the distinct approvals one harness session may request in 30
	// minutes (default 3).
	MaxApprovals int            `json:"max_approvals"`
	Gatecrasher  GatewayGate    `json:"gatecrasher"`
	Sandbox      GatewaySandbox `json:"sandbox"`
	// QuickApprovals never holds a critical call for the owner's decision (see service.GatewayConfig).
	QuickApprovals bool `json:"quick_approvals"`
	// ApprovalHold is how long a quick-approval hook waits for the decision inside the call (default 2s).
	ApprovalHold string         `json:"approval_hold"`
	Forward      GatewayForward `json:"forward"`
	// MaxActive caps the runs one principal holds pending, approved or running (default 50).
	MaxActive int `json:"max_active"`
	// ApprovalTTL is how long a pending run waits, and an approved run may wait to be executed (default 15m).
	ApprovalTTL string `json:"approval_ttl"`
}

// GatewayForward sends this machine's gateway records to another Conduit.
type GatewayForward struct {
	URL     string `json:"url"`
	KeyFile string `json:"key_file"`
	Node    string `json:"node"`
	Timeout string `json:"timeout"`
}

// GatewayRegistry configures the Registry client.
type GatewayRegistry struct {
	URL                  string `json:"url"`
	TokenFile            string `json:"token_file"`
	SnapshotFile         string `json:"snapshot_file"`
	Observe              bool   `json:"observe"`
	ObserveGatewayFields bool   `json:"observe_gateway_fields"`
	ObserveWindow        string `json:"observe_window"`
	MaxAge               string `json:"max_age"`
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
	Timeout        string   `json:"timeout"`
	// Node names this machine in Gatecrasher's run-slot view (default: forward.node, else the
	// host name).
	Node string `json:"node"`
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
	// DevProfile confines elevated commands in the dev profile (registries, localhost
	// bind, toolchain downloads) instead of workspace/workspace-net, and sends Keychain and
	// codesigning commands for approval. For the owner's manual dev sessions only.
	DevProfile bool `json:"dev_profile"`
	// DevWrite are extra paths the dev profiles may write (~ and $TMPDIR expand): the owner's
	// workspaces, temporary directories, harness scratch dirs, toolchain caches.
	DevWrite []string `json:"dev_write"`
	// DevSSHHosts are the fleet hosts an ssh command may reach from a dev session: such a
	// line runs outside the sandbox (ssh needs ~/.ssh); ssh anywhere else stays confined.
	DevSSHHosts []string `json:"dev_ssh_hosts"`
	// Escalate offers an approval to re-run a command the sandbox refused, with the
	// narrowest wider profile that would let it work.
	Escalate bool `json:"escalate"`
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
	case "", "approve", "record", "ask", "deny":
	default:
		return g, fmt.Errorf("conduit.gateway.critical must be approve, record, ask or deny, got %q", g.Critical)
	}
	if g.ApprovalWait != "" {
		if _, err := time.ParseDuration(g.ApprovalWait); err != nil {
			return g, fmt.Errorf("conduit.gateway.approval_wait: %w", err)
		}
	}
	for name, v := range map[string]string{"registry.max_age": g.Registry.MaxAge, "approval_hold": g.ApprovalHold, "gatecrasher.timeout": g.Gatecrasher.Timeout, "forward.timeout": g.Forward.Timeout, "approval_ttl": g.ApprovalTTL} {
		if v != "" {
			if d, err := time.ParseDuration(v); err != nil || d <= 0 {
				return g, fmt.Errorf("conduit.gateway.%s: a positive duration, got %q", name, v)
			}
		}
	}
	if g.MaxActive < 0 {
		return g, fmt.Errorf("conduit.gateway.max_active: must be positive, got %d", g.MaxActive)
	}
	if (g.Forward.URL == "") != (g.Forward.Node == "") {
		return g, fmt.Errorf("conduit.gateway.forward needs both url and node")
	}
	switch g.Sandbox.Backend {
	case "", "go-sandbox", "srt":
	default:
		return g, fmt.Errorf("conduit.gateway.sandbox.backend must be go-sandbox or srt, got %q", g.Sandbox.Backend)
	}
	return g, nil
}

// Duration parses an optional duration, def when empty or invalid.
func Duration(v string, def time.Duration) time.Duration {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

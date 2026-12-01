package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"time"
)

// ObservationSource is the source name Conduit's observations carry.
const ObservationSource = "conduit-gateway"

// Aggregate is what Conduit saw of one tool over a window. Counts and names
// only: no argument values, no output, nothing from the command text but flag
// names.
type Aggregate struct {
	Tool      string
	Calls     int64
	Errors    int64
	Sessions  map[string]bool
	FirstSeen time.Time
	LastSeen  time.Time
	Names     map[string]bool  // the harness tool names (Bash, run_command, ...)
	Harnesses map[string]int64 // claude-code, codex, ...
	Agents    map[string]int64
	Flags     map[string]int64
	Signals   map[string]int64 // tool_observation/1 behavior signals
	// The gateway's own counts; sent only when the Registry accepts them.
	Verdicts   map[string]int64 // allow, sandbox, approve, deny
	Tiers      map[string]int64
	Sandboxes  map[string]int64
	Violations map[string]int64 // fs_write, fs_read, network
	Exits      map[string]int64 // conduit exit classes (local; summarized as errors)
	Approved   int64            // runs a person approved (Gatecrasher or conduit approve)
}

// NewAggregate starts an aggregate for a tool.
func NewAggregate(tool string) *Aggregate {
	return &Aggregate{Tool: tool, Sessions: map[string]bool{}, Names: map[string]bool{}, Harnesses: map[string]int64{},
		Agents: map[string]int64{}, Flags: map[string]int64{}, Signals: map[string]int64{}, Verdicts: map[string]int64{},
		Tiers: map[string]int64{}, Sandboxes: map[string]int64{}, Violations: map[string]int64{}, Exits: map[string]int64{}}
}

// SignalOf maps a sandbox violation class onto the observation vocabulary: an
// attempted write is a file write, an attempted connection is network use.
func SignalOf(violation string) string {
	switch violation {
	case "fs_write":
		return "writes_file"
	case "network":
		return "network"
	}
	return ""
}

func top(m map[string]int64, n int) map[string]int64 {
	if len(m) <= n {
		return m
	}
	type kv struct {
		k string
		v int64
	}
	var all []kv
	for k, v := range m {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].v > all[j].v || all[i].v == all[j].v && all[i].k < all[j].k })
	out := map[string]int64{}
	for _, e := range all[:n] {
		out[e.k] = e.v
	}
	return out
}

func clip(m map[string]int64) map[string]int64 {
	out := map[string]int64{}
	for k, v := range top(m, 64) {
		if len(k) > 0 && len(k) <= 128 {
			out[k] = v
		}
	}
	return out
}

// Observation renders a tool_observation/1 value. withGateway adds the
// "gateway" block (verdicts, tiers, sandboxes, violations, exit classes), which
// needs a Registry that accepts it.
func (a *Aggregate) Observation(from, to time.Time, withGateway bool) map[string]any {
	names := make([]string, 0, len(a.Names))
	for n := range a.Names {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) > 16 {
		names = names[:16]
	}
	rfc := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	o := map[string]any{
		"schema": "tool_observation/1", "tool_id": a.Tool, "source": ObservationSource,
		"window": map[string]any{"from": rfc(from), "to": rfc(to)},
		"calls":  a.Calls, "errors": a.Errors, "sessions": len(a.Sessions),
		"first_seen": rfc(a.FirstSeen), "last_seen": rfc(a.LastSeen),
		"names": names, "harnesses": clip(a.Harnesses), "agents": clip(a.Agents),
		"flags": clip(a.Flags), "signals": clip(a.Signals),
	}
	if withGateway {
		o["gateway"] = a.gatewayBlock()
	}
	return o
}

// violationKinds maps Conduit's violation classes onto the Registry's kinds.
var violationKinds = map[string]string{"fs_write": "write", "fs_read": "read", "network": "network", "fs_denied": "read_or_write", "other": "other"}

// verdictNames maps gateway actions onto the Registry's verdict vocabulary.
var verdictNames = map[string]string{"allow": "allow", "sandbox": "sandbox", "approve": "ask", "deny": "deny", "split": "split"}

// gatewayBlock renders tool_observation/1's "gateway" counts (shared-services #79).
func (a *Aggregate) gatewayBlock() map[string]any {
	verdicts, kinds := map[string]int64{}, map[string]int64{}
	var runs, sandboxed, denied, vmin int64
	for k, n := range a.Verdicts {
		runs += n
		if v := verdictNames[k]; v != "" {
			verdicts[v] += n
		}
		switch k {
		case "sandbox":
			sandboxed += n
		case "deny":
			denied += n
		}
	}
	for k, n := range a.Violations {
		vmin += n
		if v := violationKinds[k]; v != "" {
			kinds[v] += n
		}
	}
	return map[string]any{"runs": runs, "verdicts": clip(verdicts), "tiers": clip(a.Tiers), "sandboxed": sandboxed, "denied": denied,
		"approved": a.Approved, "violations_min": vmin, "violations": clip(kinds), "profiles": clip(a.Sandboxes)}
}

// ErrUnknownTool is returned when the Registry has no record for the tool yet.
var ErrUnknownTool = errors.New("registry has no record of this tool")

// Observe posts one observation (tool_observe).
func (c Client) Observe(ctx context.Context, obs map[string]any) error {
	base, err := c.base()
	if err != nil {
		return err
	}
	tok, err := c.token()
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{"observation": obs, "id": obs["tool_id"]})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/tools/observations", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http().Do(req) //nolint:gosec // the endpoint is operator configuration, validated in base
	if err != nil {
		return errors.New("registry unavailable")
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 == 2 {
		return nil // an unknown tool:cli is registered as a draft by the Registry (shared-services #79)
	}
	if bytes.Contains(raw, []byte("existing tool required")) {
		return ErrUnknownTool
	}
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	return fmt.Errorf("tool_observe: %d %s %s", resp.StatusCode, e.Error.Code, e.Error.Message)
}

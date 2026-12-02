package service

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

// Hook failure kinds.
const (
	HookFailClosed  = "fail_closed"  // the call was blocked because the hook could not decide
	HookRecordError = "record_error" // an outcome or write was not recorded; the call went on
)

// maxHookLog bounds how much of the hook failure log is read.
const maxHookLog = 4 << 20

func hookKind(k string) string {
	if k == HookRecordError {
		return k
	}
	return HookFailClosed
}

// hookClass keeps a class from the known set.
func hookClass(c string) string {
	switch c {
	case "input", "database", "registry", "internal", "record_outcome", "record_write", "gatecrasher":
		return c
	}
	return "other"
}

// ClassifyHookFailure names the class of a hook failure from its reason, for reports
// that must not carry the reason text.
func ClassifyHookFailure(kind, reason string) string {
	r := strings.ToLower(reason)
	switch {
	case kind == HookRecordError && strings.Contains(r, "write"):
		return "record_write"
	case kind == HookRecordError:
		return "record_outcome"
	case strings.Contains(r, "json") || strings.Contains(r, "hook input") || strings.Contains(r, "unsupported harness") ||
		strings.Contains(r, "too large") || strings.Contains(r, "could not read"):
		return "input"
	case strings.Contains(r, "database") || strings.Contains(r, "sqlite") || strings.Contains(r, "record the gateway decision"):
		return "database"
	case strings.Contains(r, "registry"):
		return "registry"
	case strings.Contains(r, "gatecrasher"):
		return "gatecrasher"
	case strings.Contains(r, "internal") || strings.Contains(r, "panic"):
		return "internal"
	}
	return "other"
}

// ImportHookFailures stores hook failures from the data directory's log (once each,
// keyed by id, or by a digest of the entry for lines written before ids) and queues the
// new ones for forwarding.
func (s *Service) ImportHookFailures(hs []HookFailure) {
	if s.store == nil {
		return
	}
	for _, h := range hs {
		id := h.ID
		if id == "" {
			b, _ := json.Marshal(h)
			sum := sha256.Sum256(b)
			id = "hf_" + hex.EncodeToString(sum[:8])
		}
		kind := hookKind(h.Kind)
		class := h.Class
		if class == "" {
			class = ClassifyHookFailure(kind, h.Reason)
		}
		agent := h.AgentLabel
		if h.Seat == "" && agent == "" {
			agent = h.Harness
		}
		harness := h.Harness
		if c := gateway.CanonicalHarness(harness); c != "" {
			harness = c // "claude" as typed on the hook's command line is claude-code
		}
		isNew, err := s.store.InsertHookFailure(&store.HookFailure{ID: id, At: h.At, Harness: s.text(harness, 40), Seat: h.Seat,
			AgentLabel: s.text(agent, 200), Kind: kind, Class: hookClass(class), Reason: s.text(h.Reason, 200)})
		if err == nil && isNew {
			s.enqueue(store.OutboxHook, id)
		}
	}
}

// ImportHookFailureLog imports the configured hook failure log (hook-failures.jsonl).
func (s *Service) ImportHookFailureLog() {
	if s.gw == nil || s.gw.HookFailuresFile == "" {
		return
	}
	s.ImportHookFailures(ReadHookFailures(s.gw.HookFailuresFile))
}

// ReadHookFailures reads a hook failure log, skipping lines it cannot parse.
func ReadHookFailures(path string) []HookFailure {
	f, err := os.Open(path) //nolint:gosec // the fixed log in Conduit's private data directory
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var out []HookFailure
	sc := bufio.NewScanner(io.LimitReader(f, maxHookLog))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var h HookFailure
		if json.Unmarshal(sc.Bytes(), &h) == nil && !h.At.IsZero() {
			out = append(out, h)
		}
	}
	return out
}

// NewHookFailure builds a log entry for `conduit hook` to append.
func NewHookFailure(kind, harness, seat, agent, reason string) HookFailure {
	if len(reason) > 300 {
		reason = reason[:300]
	}
	if c := gateway.CanonicalHarness(harness); c != "" {
		harness = c
	}
	return HookFailure{ID: "hf_" + newID(), At: time.Now().UTC(), Harness: harness, Seat: seat, AgentLabel: agent, Kind: hookKind(kind),
		Class: ClassifyHookFailure(hookKind(kind), reason), Reason: reason}
}

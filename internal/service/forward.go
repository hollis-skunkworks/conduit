package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/registry"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

// Forwarding (CW-20261202-0029): a machine whose hooks serve the owner's manual
// sessions decides and records locally, always, and forwards its gate events, harness
// writes and created paths to the Conduit on the hub, so `conduit gate-report` there
// sees them. What could not be sent stays in the outbox and goes with the next sync.

// ScopeIngest lets a key forward another machine's gateway records and read the
// Registry snapshot (POST /api/gateway/ingest, GET /api/gateway/registry-snapshot).
const ScopeIngest = "conduit.ingest"

// ManualSeatPrefix starts the seat of every forwarded record: forwarding is for the
// owner's manual sessions, which never pose as a planted seat.
const ManualSeatPrefix = "manual/"

// manualSeat reports whether seat is a manual seat (manual/<machine>), the only seats a
// forwarding machine may send and the hub's ingest keeps.
func manualSeat(seat string) bool {
	return strings.HasPrefix(seat, ManualSeatPrefix) && len(seat) > len(ManualSeatPrefix)
}

// Forwarder sends this machine's records to another Conduit.
type Forwarder struct {
	URL     string // https://conduit.example (http only on loopback)
	KeyFile string // a Conduit API key with conduit.ingest (0600)
	Node    string // this machine's name, e.g. home-laptop
	Timeout time.Duration
	HTTP    *http.Client
}

// Configured reports whether forwarding is set up.
func (f *Forwarder) Configured() bool { return f != nil && f.URL != "" && f.Node != "" }

var nodeName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

func (f *Forwarder) client() *http.Client {
	if f.HTTP != nil {
		return f.HTTP
	}
	t := f.Timeout
	if t <= 0 {
		t = 10 * time.Second
	}
	return &http.Client{Timeout: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (f *Forwarder) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	u, err := url.Parse(strings.TrimRight(f.URL, "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("forward url %q is not a URL", f.URL)
	}
	if h := u.Hostname(); u.Scheme != "https" && h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return nil, errors.New("forward url must be https (http only on loopback)")
	}
	key, err := os.ReadFile(f.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("forward key: %w", err)
	}
	var rd io.Reader
	if body != nil {
		b, merr := json.Marshal(body)
		if merr != nil {
			return nil, merr
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String()+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(key)))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(b[:min(len(b), 300)])))
	}
	return b, nil
}

// ForwardEvent is a gate event on the wire.
type ForwardEvent struct {
	ID         string    `json:"id"`
	At         time.Time `json:"at"`
	Harness    string    `json:"harness"`
	Session    string    `json:"session"`
	Agent      string    `json:"agent,omitempty"`
	AgentLabel string    `json:"agent_label,omitempty"`
	Tool       string    `json:"tool"`
	Cwd        string    `json:"cwd"`
	Command    string    `json:"command"`
	Tools      string    `json:"tools"`
	Registry   string    `json:"registry"`
	Unknown    string    `json:"unknown"`
	Effect     string    `json:"effect"`
	Tier       string    `json:"tier"`
	Action     string    `json:"action"`
	Sandbox    string    `json:"sandbox"`
	Reasons    string    `json:"reasons"`
	RunID      string    `json:"run_id,omitempty"`
	RunState   string    `json:"run_state,omitempty"`
	ApprovalID string    `json:"approval_id,omitempty"`
	ToolUse    string    `json:"tool_use_id,omitempty"`
	Outcome    string    `json:"outcome,omitempty"`
	Seat       string    `json:"seat"`
	Role       string    `json:"role,omitempty"`
	Segments   string    `json:"segments"`
}

// ForwardWrite is a harness write on the wire.
type ForwardWrite struct {
	ID         string    `json:"id"`
	At         time.Time `json:"at"`
	Harness    string    `json:"harness"`
	Session    string    `json:"session"`
	Seat       string    `json:"seat"`
	Role       string    `json:"role,omitempty"`
	AgentLabel string    `json:"agent_label,omitempty"`
	Tool       string    `json:"tool"`
	ToolUse    string    `json:"tool_use_id,omitempty"`
	Path       string    `json:"path"`
	Op         string    `json:"op"`
}

// ForwardCreated is a created-path record on the wire.
type ForwardCreated struct {
	ID      string    `json:"id"`
	At      time.Time `json:"at"`
	Path    string    `json:"path"`
	Agent   string    `json:"agent"`
	Harness string    `json:"harness"`
	Session string    `json:"session"`
	Seat    string    `json:"seat"`
	RunID   string    `json:"run_id"`
	Source  string    `json:"source"`
}

// ForwardHookFailure is a hook failure on the wire.
type ForwardHookFailure struct {
	ID         string    `json:"id"`
	At         time.Time `json:"at"`
	Harness    string    `json:"harness"`
	Seat       string    `json:"seat"`
	AgentLabel string    `json:"agent_label,omitempty"`
	Kind       string    `json:"kind"`
	Class      string    `json:"class"`
	Reason     string    `json:"reason,omitempty"`
}

// ForwardBatch is one POST /api/gateway/ingest.
type ForwardBatch struct {
	Node         string               `json:"node"`
	Events       []ForwardEvent       `json:"events"`
	Writes       []ForwardWrite       `json:"writes"`
	Created      []ForwardCreated     `json:"created"`
	HookFailures []ForwardHookFailure `json:"hook_failures,omitempty"`
}

// maxBatchBytes keeps a batch under the API's 1 MiB request limit.
const maxBatchBytes = 600 << 10

// maxBatchItems bounds one ingest request.
const maxBatchItems = 500

func (s *Service) forwarding() bool {
	return s.gw != nil && s.gw.Forward.Configured() && s.store != nil
}

// enqueue queues a record for forwarding when this machine forwards.
func (s *Service) enqueue(kind, id string) {
	if s.forwarding() && id != "" {
		_ = s.store.Enqueue(kind, id)
	}
}

// SyncResult says what one sync did.
type SyncResult struct {
	Sent      int    `json:"sent"`
	Left      int    `json:"left"`
	RunStates int    `json:"run_states"`
	Snapshot  string `json:"snapshot,omitempty"` // fetched_at of the Registry snapshot pulled
	// Held lists the queued records this machine did not send because they are not from a
	// manual seat (e.g. a hook run by hand without CONDUIT_SEAT): the hub would refuse them.
	// They stay in this machine's database; only their outbox entries go.
	Held []RecordRef `json:"held,omitempty"`
	// Refused lists the records the hub refused one by one; the rest of their batch was kept.
	// They too stay in this machine's database.
	Refused     []IngestRefusal `json:"refused,omitempty"`
	PushError   string          `json:"push_error,omitempty"`
	FetchError  string          `json:"snapshot_error,omitempty"`
	Unreachable bool            `json:"unreachable,omitempty"`
	// RunSlots is the run-slot report to Gatecrasher (when it is configured).
	RunSlots *RunSlotsResult `json:"run_slots,omitempty"`
}

// Sync forwards what is queued (and run states that changed) to the configured
// Conduit, then pulls its Registry snapshot. Each step is bounded by the forwarder's
// timeout; a failure leaves the records queued for the next sync.
func (s *Service) Sync(ctx context.Context) (SyncResult, error) {
	var res SyncResult
	if !s.forwarding() {
		return res, errors.New("forwarding is not configured (conduit.gateway.forward)")
	}
	f := s.gw.Forward
	s.ImportHookFailureLog()
	s.queueRunStates(&res)
	for range 50 { // at most 50 batches per sync
		sent := time.Now()
		items, err := s.store.Outbox(maxBatchItems)
		if err != nil {
			return res, err
		}
		if len(items) == 0 {
			break
		}
		batch, used, held := s.buildBatch(f.Node, items)
		res.Held = append(res.Held, held...)
		if len(used) == 0 {
			break
		}
		if len(batch.Events)+len(batch.Writes)+len(batch.Created)+len(batch.HookFailures) > 0 {
			body, err := f.do(ctx, http.MethodPost, "/api/gateway/ingest", batch)
			if err != nil {
				res.PushError, res.Unreachable = s.text(err.Error(), 300), isUnreachable(err)
				break
			}
			var ir IngestResult
			if json.Unmarshal(body, &ir) == nil {
				res.Refused = append(res.Refused, ir.Refused...)
			}
			for _, it := range used {
				if it.Kind == store.OutboxGate {
					for _, e := range batch.Events {
						if e.ID == it.ID && e.RunState != "" {
							_ = s.store.SetForwardedRunState(e.ID, e.RunState)
						}
					}
				}
			}
		}
		if err := s.store.Dequeue(used, sent); err != nil {
			return res, err
		}
		res.Sent += len(used)
	}
	// Approvals the owner decided since: settle their runs here, so a re-run finds them
	// decided and the report shows the outcome.
	if !res.Unreachable && s.gw.Gate.Configured() {
		if runs, err := s.store.FindPendingGatewayRuns(time.Now().Add(-s.approvalTTL)); err == nil {
			for _, r := range runs {
				if apr, _ := s.store.GateApproval(r.ID); apr != "" {
					actx, cancel := context.WithTimeout(ctx, 5*time.Second)
					_, _ = s.awaitDecision(actx, r.ID, time.Second, nil)
					cancel()
				}
			}
		}
		s.queueRunStates(&res)
	}
	res.Left, _ = s.store.OutboxLen()
	if !res.Unreachable {
		if at, err := s.pullSnapshot(ctx); err != nil {
			res.FetchError = s.text(err.Error(), 300)
		} else {
			res.Snapshot = at
		}
	}
	// The runs holding this machine's slots, for Gatecrasher's view, and the purges asked there.
	if s.gw.Gate.Configured() {
		rs, err := s.ReportRunSlots(ctx, time.Now())
		if err != nil {
			rs.Error = s.text(err.Error(), 300)
		}
		res.RunSlots = &rs
	}
	return res, nil
}

// queueRunStates queues the local events whose run moved since it was last forwarded.
func (s *Service) queueRunStates(res *SyncResult) {
	evs, err := s.store.LinkedEvents(time.Now().Add(-7 * 24 * time.Hour))
	if err != nil {
		return
	}
	for _, e := range evs {
		if !manualSeat(e.Seat) {
			continue // never forwarded (see buildBatch), so its run state is not either
		}
		run, err := s.store.GetRun(e.RunID)
		if err != nil || run.State == e.RunState {
			continue
		}
		_ = s.store.Enqueue(store.OutboxGate, e.ID)
		res.RunStates++
	}
}

// RecordRef names one forwarded record.
type RecordRef struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Seat string `json:"seat"`
}

// buildBatch loads queued records into one batch under the size limit. used lists the
// items it covers (a record that no longer exists is covered and dropped). held lists the
// covered records it left out because they are not from a manual seat: the hub refuses
// them, and one of them used to fail the whole batch. They stay in this machine's database.
func (s *Service) buildBatch(node string, items []store.OutboxItem) (ForwardBatch, []store.OutboxItem, []RecordRef) {
	b := ForwardBatch{Node: node, Events: []ForwardEvent{}, Writes: []ForwardWrite{}, Created: []ForwardCreated{}}
	var used []store.OutboxItem
	var held []RecordRef
	size := 0
	for _, it := range items {
		var v any
		var seat string
		switch it.Kind {
		case store.OutboxGate:
			e, err := s.store.GateEvent(it.ID)
			if err != nil {
				used = append(used, it)
				continue
			}
			fe := ForwardEvent{ID: e.ID, At: e.At, Harness: e.Harness, Session: e.Session, Agent: e.Agent, AgentLabel: e.AgentLabel, Tool: e.Tool,
				Cwd: e.Cwd, Command: e.Command, Tools: e.Tools, Registry: e.Registry, Unknown: e.Unknown, Effect: e.Effect, Tier: e.Tier,
				Action: e.Action, Sandbox: e.Sandbox, Reasons: e.Reasons, RunID: e.RunID, ToolUse: e.ToolUse, Outcome: e.Outcome,
				Seat: e.Seat, Role: e.Role, Segments: e.Segments}
			seat = e.Seat
			if e.RunID != "" {
				if run, err := s.store.GetRun(e.RunID); err == nil {
					fe.RunState = run.State
				}
				fe.ApprovalID, _ = s.store.GateApproval(e.RunID)
			}
			v = fe
		case store.OutboxWrite:
			w, err := s.store.HarnessWrite(it.ID)
			if err != nil {
				used = append(used, it)
				continue
			}
			v = ForwardWrite{ID: w.ID, At: w.At, Harness: w.Harness, Session: w.Session, Seat: w.Seat, Role: w.Role, AgentLabel: w.AgentLabel,
				Tool: w.Tool, ToolUse: w.ToolUse, Path: w.Path, Op: w.Op}
			seat = w.Seat
		case store.OutboxHook:
			h, err := s.store.HookFailureByID(it.ID)
			if err != nil {
				used = append(used, it)
				continue
			}
			v = ForwardHookFailure{ID: h.ID, At: h.At, Harness: h.Harness, Seat: h.Seat, AgentLabel: h.AgentLabel, Kind: h.Kind, Class: h.Class, Reason: h.Reason}
			seat = h.Seat
		case store.OutboxCreated:
			c, err := s.store.CreatedPathByID(it.ID)
			if err != nil {
				used = append(used, it)
				continue
			}
			v = ForwardCreated{ID: c.ID, At: c.At, Path: c.Path, Agent: c.Agent, Harness: c.Harness, Session: c.Session, Seat: c.Seat,
				RunID: c.RunID, Source: c.Source}
			seat = c.Seat
		default:
			used = append(used, it)
			continue
		}
		if !manualSeat(seat) {
			held = append(held, RecordRef{Kind: it.Kind, ID: it.ID, Seat: seat})
			used = append(used, it)
			continue
		}
		j, _ := json.Marshal(v)
		if size+len(j) > maxBatchBytes && len(used) > 0 {
			break
		}
		size += len(j)
		switch x := v.(type) {
		case ForwardEvent:
			b.Events = append(b.Events, x)
		case ForwardWrite:
			b.Writes = append(b.Writes, x)
		case ForwardCreated:
			b.Created = append(b.Created, x)
		case ForwardHookFailure:
			b.HookFailures = append(b.HookFailures, x)
		}
		used = append(used, it)
	}
	return b, used, held
}

// pullSnapshot fetches the Registry snapshot the other Conduit holds and keeps it as
// this machine's, after checking it loads. It returns the snapshot's fetch time.
func (s *Service) pullSnapshot(ctx context.Context) (string, error) {
	g := s.gw
	if g.SnapshotFile == "" {
		return "", errors.New("no snapshot file configured")
	}
	b, err := g.Forward.do(ctx, http.MethodGet, "/api/gateway/registry-snapshot", nil)
	if err != nil {
		return "", err
	}
	if err = os.MkdirAll(filepath.Dir(g.SnapshotFile), 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(g.SnapshotFile), ".registry-cli-*.json")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err = tmp.Write(b); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err = tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err = tmp.Close(); err != nil {
		return "", err
	}
	snap, err := registry.Load(tmp.Name())
	if err != nil {
		return "", fmt.Errorf("the snapshot does not load: %w", err)
	}
	if err := os.Rename(tmp.Name(), g.SnapshotFile); err != nil {
		return "", err
	}
	return snap.FetchedAt.UTC().Format(time.RFC3339), nil
}

func isUnreachable(err error) bool {
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) {
		return true
	}
	msg := err.Error()
	for _, s := range []string{"connection refused", "no such host", "network is unreachable", "no route to host", "i/o timeout", "deadline exceeded"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// RegistrySnapshotBytes returns this Conduit's Registry snapshot file, for a
// forwarding machine to keep as its own.
func (s *Service) RegistrySnapshotBytes() ([]byte, error) {
	if s.gw == nil || s.gw.SnapshotFile == "" {
		return nil, store.ErrNotFound
	}
	b, err := os.ReadFile(s.gw.SnapshotFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, store.ErrNotFound
	}
	return b, err
}

// IngestResult counts what an ingest stored.
type IngestResult struct {
	Events       int `json:"events"`
	Writes       int `json:"writes"`
	Created      int `json:"created"`
	HookFailures int `json:"hook_failures"`
	// Refused lists the records not kept, each with why; the rest of the batch was.
	Refused []IngestRefusal `json:"refused,omitempty"`
}

// IngestRefusal is one forwarded record the ingest did not keep.
type IngestRefusal struct {
	Kind   string `json:"kind"` // gate, write, created or hookfail
	ID     string `json:"id"`
	Seat   string `json:"seat"`
	Reason string `json:"reason"`
}

// Ingest stores a batch another machine forwarded. Only records of a manual seat
// (manual/...) are kept; any other record is refused on its own and listed in the
// result, so one stray record (a hook run without CONDUIT_SEAT) cannot hold back the
// machine's whole outbox. The batch's node is stamped on each record kept, so forwarded
// records show in reports and never feed this machine's provenance.
func (s *Service) Ingest(b ForwardBatch) (IngestResult, error) {
	var res IngestResult
	if s.store == nil {
		return res, ErrNoBlobs
	}
	if !nodeName.MatchString(b.Node) {
		return res, fmt.Errorf("%w: node must match %s", ErrBadRequest, nodeName)
	}
	if n := len(b.Events) + len(b.Writes) + len(b.Created) + len(b.HookFailures); n > maxBatchItems {
		return res, fmt.Errorf("%w: at most %d records per batch, got %d", ErrBadRequest, maxBatchItems, n)
	}
	keep := func(kind, id, seat string) bool {
		reason := ""
		switch {
		case id == "":
			reason = "no id"
		case !manualSeat(seat):
			reason = "not from a manual seat (" + ManualSeatPrefix + "...)"
		default:
			return true
		}
		res.Refused = append(res.Refused, IngestRefusal{Kind: kind, ID: s.text(id, 100), Seat: s.text(seat, 100), Reason: reason})
		return false
	}
	for _, e := range b.Events {
		if !keep(store.OutboxGate, e.ID, e.Seat) {
			continue
		}
		err := s.store.UpsertForwarded(&store.GateEvent{ID: e.ID, At: e.At, Harness: s.text(e.Harness, 40), Session: s.text(e.Session, 200),
			Agent: s.text(e.Agent, 200), AgentLabel: s.text(e.AgentLabel, 200), Tool: s.text(e.Tool, 100), Cwd: s.text(e.Cwd, 4000),
			Command: s.text(e.Command, 4000), Tools: e.Tools, Registry: e.Registry, Unknown: e.Unknown, Effect: e.Effect, Tier: e.Tier,
			Action: e.Action, Sandbox: e.Sandbox, Reasons: e.Reasons, RunID: e.RunID, ToolUse: e.ToolUse, Outcome: e.Outcome,
			Seat: e.Seat, Role: e.Role, Segments: e.Segments, Node: b.Node, RunState: e.RunState, ApprovalID: e.ApprovalID})
		if err != nil {
			return res, err
		}
		res.Events++
	}
	for _, w := range b.Writes {
		if !keep(store.OutboxWrite, w.ID, w.Seat) {
			continue
		}
		if err := s.store.InsertHarnessWrite(&store.HarnessWrite{ID: w.ID, At: w.At, Harness: w.Harness, Session: w.Session, Seat: w.Seat,
			Role: w.Role, AgentLabel: w.AgentLabel, Tool: w.Tool, ToolUse: w.ToolUse, Path: s.text(w.Path, 4000), Op: w.Op, Node: b.Node}); err != nil {
			return res, err
		}
		res.Writes++
	}
	for _, c := range b.Created {
		if !keep(store.OutboxCreated, c.ID, c.Seat) {
			continue
		}
		if err := s.store.InsertCreatedPath(&store.CreatedPath{ID: c.ID, At: c.At, Path: s.text(c.Path, 4000), Agent: c.Agent, Harness: c.Harness,
			Session: c.Session, Seat: c.Seat, RunID: c.RunID, Source: c.Source, Node: b.Node}); err != nil {
			return res, err
		}
		res.Created++
	}
	for _, h := range b.HookFailures {
		if !keep(store.OutboxHook, h.ID, h.Seat) {
			continue
		}
		if _, err := s.store.InsertHookFailure(&store.HookFailure{ID: h.ID, At: h.At, Harness: s.text(h.Harness, 40), Seat: h.Seat,
			AgentLabel: s.text(h.AgentLabel, 200), Kind: hookKind(h.Kind), Class: hookClass(h.Class), Reason: s.text(h.Reason, 200), Node: b.Node}); err != nil {
			return res, err
		}
		res.HookFailures++
	}
	return res, nil
}

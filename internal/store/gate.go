package store

import (
	"database/sql"
	"errors"
	"time"
)

// GateEvent is one shell call a harness hook sent through the gateway.
type GateEvent struct {
	ID       string
	At       time.Time
	Harness  string
	Session  string
	Agent    string
	Tool     string // the harness's tool name (Bash, run_command, ...)
	Cwd      string
	Command  string // redacted
	Tools    string // JSON list of tool:cli identities
	Registry string // JSON per-segment Registry view
	Unknown  string // JSON list of identities the Registry does not know
	Effect   string
	Tier     string
	Action   string
	Sandbox  string
	Reasons  string // JSON list
	RunID    string
	ToolUse  string // the harness's tool-call id
	Outcome  string // JSON: the post-tool outcome (exit code, failed), "" until it arrives
	Seat     string // the seat the hook was planted for (CONDUIT_SEAT)
	Role     string // its role (CONDUIT_ROLE)
	Segments string // JSON per-segment evaluation
	// PreAbsent lists (JSON) the paths the command could create that did not exist at
	// PreToolUse; confirmed against the file system once the command succeeded.
	PreAbsent string
	// AgentLabel is the agent the hook was planted for (CONDUIT_AGENT), when it says.
	AgentLabel string
	// Node is the machine a forwarded event came from; "" for this machine's own.
	Node string
	// RunState is the state of the event's run: as forwarded (rows with a Node), or the
	// state this machine last forwarded (its own rows).
	RunState string
	// ApprovalID is the Gatecrasher approval of a forwarded event's run ("" for local rows,
	// whose run carries it).
	ApprovalID string
}

// InsertGateEvent records a gateway decision.
func (s *Store) InsertGateEvent(e *GateEvent) error {
	_, err := s.exec(`INSERT INTO gate_events(id,at,harness,session,agent,tool,cwd,command,tools,registry,unknown,effect,tier,action,sandbox,reasons,run_id,tool_use_id,seat,role,segments,pre_absent,agent_label)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, ts(e.At), e.Harness, e.Session, e.Agent, e.Tool, e.Cwd, e.Command, orJSON(e.Tools), orJSON(e.Registry), orJSON(e.Unknown),
		e.Effect, e.Tier, e.Action, e.Sandbox, orJSON(e.Reasons), e.RunID, e.ToolUse, e.Seat, e.Role, orJSON(e.Segments), orJSON(e.PreAbsent), e.AgentLabel)
	return err
}

// LinkGateEvent records the run a gate event became. Only an unlinked event is linked.
func (s *Store) LinkGateEvent(id, runID string) error {
	_, err := s.exec(`UPDATE gate_events SET run_id=? WHERE id=? AND run_id=''`, runID, id)
	return err
}

const gateCols = `id,at,harness,session,agent,tool,cwd,command,tools,registry,unknown,effect,tier,action,sandbox,reasons,run_id,tool_use_id,outcome,seat,role,segments,pre_absent,agent_label,node,run_state`

func scanGate(sc interface{ Scan(...any) error }) (*GateEvent, error) {
	var e GateEvent
	var at string
	if err := sc.Scan(&e.ID, &at, &e.Harness, &e.Session, &e.Agent, &e.Tool, &e.Cwd, &e.Command, &e.Tools, &e.Registry, &e.Unknown,
		&e.Effect, &e.Tier, &e.Action, &e.Sandbox, &e.Reasons, &e.RunID, &e.ToolUse, &e.Outcome, &e.Seat, &e.Role, &e.Segments, &e.PreAbsent, &e.AgentLabel, &e.Node, &e.RunState); err != nil {
		return nil, err
	}
	e.At = parseTS(at)
	return &e, nil
}

// GateEvents lists gate events at or after since, oldest first, at most limit.
func (s *Store) GateEvents(since time.Time, limit int) ([]*GateEvent, error) {
	if limit <= 0 || limit > 100000 {
		limit = 100000
	}
	rows, err := s.query(`SELECT `+gateCols+` FROM gate_events WHERE at>=? ORDER BY at LIMIT ?`, ts(since), limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*GateEvent
	for rows.Next() {
		e, err := scanGate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GateEvent loads one event.
func (s *Store) GateEvent(id string) (*GateEvent, error) {
	e, err := scanGate(s.queryRow(`SELECT `+gateCols+` FROM gate_events WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return e, err
}

// SetGateApproval remembers the Gatecrasher approval a pending run waits on.
func (s *Store) SetGateApproval(runID, approvalID string) error {
	_, err := s.exec(`UPDATE runs SET gate_approval=? WHERE id=? AND legacy=0`, approvalID, runID)
	return err
}

// GateApproval returns the Gatecrasher approval id of a run, "" when none.
func (s *Store) GateApproval(runID string) (string, error) {
	var id string
	err := s.queryRow(`SELECT gate_approval FROM runs WHERE id=?`, runID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// SetGateOutcome records a post-tool outcome on the newest event of this harness
// session with this tool-call id that has none yet. It returns the event, or
// ErrNotFound when no event matches (a call the gateway did not see).
func (s *Store) SetGateOutcome(harness, session, toolUse, outcome string) (*GateEvent, error) {
	if toolUse == "" {
		return nil, ErrNotFound
	}
	e, err := scanGate(s.queryRow(`SELECT `+gateCols+` FROM gate_events WHERE harness=? AND session=? AND tool_use_id=? AND outcome='' AND node='' ORDER BY at DESC LIMIT 1`,
		harness, session, toolUse))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if _, err := s.exec(`UPDATE gate_events SET outcome=? WHERE id=?`, outcome, e.ID); err != nil {
		return nil, err
	}
	e.Outcome = outcome
	return e, nil
}

// FindGatewayRun returns the newest gateway run of a session for exactly this
// command and directory that is still pending or approved and was created after
// since, so a repeated call resumes the same approval instead of filing another.
func (s *Store) FindGatewayRun(principal, session, cwd, command string, since time.Time) (*Run, error) {
	r, err := scanRun(s.queryRow(`SELECT `+runCols+` FROM runs WHERE principal=? AND session=? AND cwd=? AND command=? AND policy_mode='gateway'
		AND state IN (?,?) AND created_at>=? AND legacy=0 ORDER BY created_at DESC LIMIT 1`,
		principal, session, cwd, command, StatePending, StateApproved, ts(since)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// SessionEvents lists a harness session's gate events at or after since, oldest first.
func (s *Store) SessionEvents(harness, session string, since time.Time) ([]*GateEvent, error) {
	rows, err := s.query(`SELECT `+gateCols+` FROM gate_events WHERE harness=? AND session=? AND at>=? AND node='' ORDER BY at`, harness, session, ts(since))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*GateEvent
	for rows.Next() {
		e, err := scanGate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SeatEvents lists a seat's gate events at or after since, oldest first.
func (s *Store) SeatEvents(seat string, since time.Time) ([]*GateEvent, error) {
	if seat == "" {
		return nil, nil
	}
	rows, err := s.query(`SELECT `+gateCols+` FROM gate_events WHERE seat=? AND at>=? AND node='' ORDER BY at`, seat, ts(since))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*GateEvent
	for rows.Next() {
		e, err := scanGate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetGateRequest stores the Gatecrasher request a run was first submitted with.
func (s *Store) SetGateRequest(runID, req string) error {
	_, err := s.exec(`UPDATE runs SET gate_request=? WHERE id=? AND gate_request='' AND legacy=0`, req, runID)
	return err
}

// GateRequest returns the stored Gatecrasher request of a run, "" when none.
func (s *Store) GateRequest(runID string) (string, error) {
	var r string
	err := s.queryRow(`SELECT gate_request FROM runs WHERE id=?`, runID).Scan(&r)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return r, err
}

// UpsertForwarded stores a gate event another machine forwarded, replacing an earlier
// copy of it (a later copy carries its outcome and run state).
func (s *Store) UpsertForwarded(e *GateEvent) error {
	if e.Node == "" {
		return errors.New("a forwarded gate event needs its node")
	}
	_, err := s.exec(`INSERT INTO gate_events(id,at,harness,session,agent,tool,cwd,command,tools,registry,unknown,effect,tier,action,sandbox,reasons,run_id,tool_use_id,seat,role,segments,pre_absent,agent_label,outcome,node,run_state,approval_id)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET outcome=excluded.outcome, run_id=excluded.run_id, run_state=excluded.run_state, approval_id=excluded.approval_id
		WHERE gate_events.node=excluded.node`,
		e.ID, ts(e.At), e.Harness, e.Session, e.Agent, e.Tool, e.Cwd, e.Command, orJSON(e.Tools), orJSON(e.Registry), orJSON(e.Unknown),
		e.Effect, e.Tier, e.Action, e.Sandbox, orJSON(e.Reasons), e.RunID, e.ToolUse, e.Seat, e.Role, orJSON(e.Segments), orJSON(e.PreAbsent),
		e.AgentLabel, e.Outcome, e.Node, e.RunState, e.ApprovalID)
	return err
}

// LinkedEvents lists this machine's gate events since a time that became a run, oldest first.
func (s *Store) LinkedEvents(since time.Time) ([]*GateEvent, error) {
	rows, err := s.query(`SELECT `+gateCols+` FROM gate_events WHERE at>=? AND run_id<>'' AND node='' ORDER BY at`, ts(since))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*GateEvent
	for rows.Next() {
		e, err := scanGate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetForwardedRunState remembers the run state last forwarded for a local event.
func (s *Store) SetForwardedRunState(id, state string) error {
	_, err := s.exec(`UPDATE gate_events SET run_state=? WHERE id=? AND node=''`, state, id)
	return err
}

// FindGatewayRuns lists the gateway runs for exactly this command and directory that
// are pending, approved or denied and were created after since, newest first (any session).
func (s *Store) FindGatewayRuns(principal, cwd, command string, since time.Time) ([]*Run, error) {
	rows, err := s.query(`SELECT `+runCols+` FROM runs WHERE principal=? AND cwd=? AND command=? AND policy_mode='gateway'
		AND state IN (?,?,?) AND created_at>=? AND legacy=0 ORDER BY created_at DESC LIMIT 20`,
		principal, cwd, command, StatePending, StateApproved, StateDenied, ts(since))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FindPendingGatewayRuns lists pending gateway runs created after since, oldest first.
func (s *Store) FindPendingGatewayRuns(since time.Time) ([]*Run, error) {
	rows, err := s.query(`SELECT `+runCols+` FROM runs WHERE policy_mode='gateway' AND state=? AND created_at>=? AND legacy=0 ORDER BY created_at LIMIT 50`,
		StatePending, ts(since))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

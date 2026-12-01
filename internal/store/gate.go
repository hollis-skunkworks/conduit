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
}

// InsertGateEvent records a gateway decision.
func (s *Store) InsertGateEvent(e *GateEvent) error {
	_, err := s.exec(`INSERT INTO gate_events(id,at,harness,session,agent,tool,cwd,command,tools,registry,unknown,effect,tier,action,sandbox,reasons,run_id)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, ts(e.At), e.Harness, e.Session, e.Agent, e.Tool, e.Cwd, e.Command, orJSON(e.Tools), orJSON(e.Registry), orJSON(e.Unknown),
		e.Effect, e.Tier, e.Action, e.Sandbox, orJSON(e.Reasons), e.RunID)
	return err
}

// LinkGateEvent records the run a gate event became. Only an unlinked event is linked.
func (s *Store) LinkGateEvent(id, runID string) error {
	_, err := s.exec(`UPDATE gate_events SET run_id=? WHERE id=? AND run_id=''`, runID, id)
	return err
}

const gateCols = `id,at,harness,session,agent,tool,cwd,command,tools,registry,unknown,effect,tier,action,sandbox,reasons,run_id`

func scanGate(sc interface{ Scan(...any) error }) (*GateEvent, error) {
	var e GateEvent
	var at string
	if err := sc.Scan(&e.ID, &at, &e.Harness, &e.Session, &e.Agent, &e.Tool, &e.Cwd, &e.Command, &e.Tools, &e.Registry, &e.Unknown,
		&e.Effect, &e.Tier, &e.Action, &e.Sandbox, &e.Reasons, &e.RunID); err != nil {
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

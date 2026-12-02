package store

import "time"

// HookFailure is a hook that blocked a call because it could not decide (fail_closed),
// or failed to record an outcome or a write (record_error). Never the command.
type HookFailure struct {
	ID         string
	At         time.Time
	Harness    string
	Seat       string
	AgentLabel string
	Kind       string
	Class      string
	Reason     string
	Node       string
}

// InsertHookFailure stores a failure once (by id); it reports whether it was new.
func (s *Store) InsertHookFailure(h *HookFailure) (bool, error) {
	res, err := s.exec(`INSERT OR IGNORE INTO hook_failures(id,at,harness,seat,agent_label,kind,class,reason,node) VALUES(?,?,?,?,?,?,?,?,?)`,
		h.ID, ts(h.At), h.Harness, h.Seat, h.AgentLabel, h.Kind, h.Class, h.Reason, h.Node)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

const hookCols = `id,at,harness,seat,agent_label,kind,class,reason,node`

func (s *Store) hookFailures(where string, args ...any) ([]*HookFailure, error) {
	rows, err := s.query(`SELECT `+hookCols+` FROM hook_failures WHERE `+where+` ORDER BY at`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*HookFailure
	for rows.Next() {
		var h HookFailure
		var at string
		if err := rows.Scan(&h.ID, &at, &h.Harness, &h.Seat, &h.AgentLabel, &h.Kind, &h.Class, &h.Reason, &h.Node); err != nil {
			return nil, err
		}
		h.At = parseTS(at)
		out = append(out, &h)
	}
	return out, rows.Err()
}

// HookFailures lists failures in [from, to), oldest first.
func (s *Store) HookFailures(from, to time.Time) ([]*HookFailure, error) {
	return s.hookFailures(`at>=? AND at<?`, ts(from), ts(to))
}

// HookFailureByID loads one failure.
func (s *Store) HookFailureByID(id string) (*HookFailure, error) {
	hs, err := s.hookFailures(`id=?`, id)
	if err != nil {
		return nil, err
	}
	if len(hs) == 0 {
		return nil, ErrNotFound
	}
	return hs[0], nil
}

// ReportRows reads a report_* view, for tests and diagnostics.
func (s *Store) ReportRows(view string) ([]map[string]any, error) {
	switch view {
	case "report_gate_events", "report_gateway_approvals", "report_hook_failures":
	default:
		return nil, ErrNotFound
	}
	rows, err := s.query(`SELECT * FROM ` + view + ` ORDER BY updated_at`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	cols, _ := rows.Columns()
	var out []map[string]any
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		m := map[string]any{}
		for i, c := range cols {
			m[c] = vals[i]
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

package store

import "time"

// HarnessWrite is one file a harness's own write tool created, changed or deleted.
type HarnessWrite struct {
	ID      string
	At      time.Time
	Harness string
	Session string
	Seat    string
	Role    string
	Tool    string
	ToolUse string
	Path    string
	Op      string // create, write, delete
}

// InsertHarnessWrite records a harness write.
func (s *Store) InsertHarnessWrite(w *HarnessWrite) error {
	_, err := s.exec(`INSERT INTO harness_writes(id,at,harness,session,seat,role,tool,tool_use_id,path,op) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		w.ID, ts(w.At), w.Harness, w.Session, w.Seat, w.Role, w.Tool, w.ToolUse, w.Path, w.Op)
	return err
}

const writeCols = `id,at,harness,session,seat,role,tool,tool_use_id,path,op`

func (s *Store) writes(where string, args ...any) ([]*HarnessWrite, error) {
	rows, err := s.query(`SELECT `+writeCols+` FROM harness_writes WHERE `+where+` ORDER BY at`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*HarnessWrite
	for rows.Next() {
		var w HarnessWrite
		var at string
		if err := rows.Scan(&w.ID, &at, &w.Harness, &w.Session, &w.Seat, &w.Role, &w.Tool, &w.ToolUse, &w.Path, &w.Op); err != nil {
			return nil, err
		}
		w.At = parseTS(at)
		out = append(out, &w)
	}
	return out, rows.Err()
}

// SeatWrites lists a seat's harness writes since a time, oldest first.
func (s *Store) SeatWrites(seat string, since time.Time) ([]*HarnessWrite, error) {
	if seat == "" {
		return nil, nil
	}
	return s.writes(`seat=? AND at>=?`, seat, ts(since))
}

// SessionWrites lists one harness session's writes since a time, oldest first.
func (s *Store) SessionWrites(harness, session string, since time.Time) ([]*HarnessWrite, error) {
	return s.writes(`harness=? AND session=? AND at>=?`, harness, session, ts(since))
}

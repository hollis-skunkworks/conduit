package store

import "time"

// CreatedPath is one file or directory a shell command was seen to create: absent
// before the command, present after it succeeded.
type CreatedPath struct {
	ID      string
	At      time.Time
	Path    string
	Agent   string
	Harness string
	Session string
	Seat    string
	RunID   string
	Source  string
	Node    string // the machine a forwarded record came from; "" for this machine's own
}

// InsertCreatedPath records a created path once per (path, agent, run).
func (s *Store) InsertCreatedPath(c *CreatedPath) error {
	_, err := s.exec(`INSERT OR IGNORE INTO created_paths(id,at,path,agent,harness,session,seat,run_id,source,node) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		c.ID, ts(c.At), c.Path, c.Agent, c.Harness, c.Session, c.Seat, c.RunID, c.Source, c.Node)
	return err
}

// CreatedPaths lists the creation records of exactly these paths before a time, oldest first.
func (s *Store) CreatedPaths(paths []string, before time.Time) ([]*CreatedPath, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	q := `SELECT ` + createdCols + ` FROM created_paths WHERE node='' AND at<? AND path IN (?` + repeat(",?", len(paths)-1) + `) ORDER BY at`
	args := []any{ts(before)}
	for _, p := range paths {
		args = append(args, p)
	}
	return s.created(q, args...)
}

const createdCols = `id,at,path,agent,harness,session,seat,run_id,source,node`

func (s *Store) created(q string, args ...any) ([]*CreatedPath, error) {
	rows, err := s.query(q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*CreatedPath
	for rows.Next() {
		var c CreatedPath
		var at string
		if err := rows.Scan(&c.ID, &at, &c.Path, &c.Agent, &c.Harness, &c.Session, &c.Seat, &c.RunID, &c.Source, &c.Node); err != nil {
			return nil, err
		}
		c.At = parseTS(at)
		out = append(out, &c)
	}
	return out, rows.Err()
}

// CreatedPathByID loads one record.
func (s *Store) CreatedPathByID(id string) (*CreatedPath, error) {
	cs, err := s.created(`SELECT `+createdCols+` FROM created_paths WHERE id=?`, id)
	if err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, ErrNotFound
	}
	return cs[0], nil
}

// HarnessCreates lists harness-write creations of exactly these paths before a time, oldest first.
func (s *Store) HarnessCreates(paths []string, before time.Time) ([]*HarnessWrite, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	args := []any{ts(before)}
	for _, p := range paths {
		args = append(args, p)
	}
	return s.writes(`node='' AND at<? AND op='create' AND path IN (?`+repeat(",?", len(paths)-1)+`)`, args...)
}

func repeat(s string, n int) string {
	out := ""
	for range n {
		out += s
	}
	return out
}

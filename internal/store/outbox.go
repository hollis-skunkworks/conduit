package store

import "time"

// Outbox kinds: what a forwarding machine has not sent yet.
const (
	OutboxGate    = "gate"
	OutboxWrite   = "write"
	OutboxCreated = "created"
	OutboxHook    = "hookfail"
)

// OutboxItem is one queued record.
type OutboxItem struct {
	Kind string
	ID   string
}

// Enqueue queues a record for forwarding (again: a changed gate event is sent again).
func (s *Store) Enqueue(kind, id string) error {
	_, err := s.exec(`INSERT INTO outbox(kind,id,queued_at) VALUES(?,?,?) ON CONFLICT(kind,id) DO UPDATE SET queued_at=excluded.queued_at`, kind, id, ts(time.Now()))
	return err
}

// Outbox lists queued records, oldest first, at most limit.
func (s *Store) Outbox(limit int) ([]OutboxItem, error) {
	rows, err := s.query(`SELECT kind,id FROM outbox ORDER BY queued_at LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []OutboxItem
	for rows.Next() {
		var it OutboxItem
		if err := rows.Scan(&it.Kind, &it.ID); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// Dequeue removes records that were sent, unless they were queued again since `sent`.
func (s *Store) Dequeue(items []OutboxItem, sent time.Time) error {
	for _, it := range items {
		if _, err := s.exec(`DELETE FROM outbox WHERE kind=? AND id=? AND queued_at<=?`, it.Kind, it.ID, ts(sent)); err != nil {
			return err
		}
	}
	return nil
}

// OutboxLen counts queued records.
func (s *Store) OutboxLen() (int, error) {
	var n int
	err := s.queryRow(`SELECT count(*) FROM outbox`).Scan(&n)
	return n, err
}

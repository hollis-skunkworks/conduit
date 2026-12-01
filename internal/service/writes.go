package service

import (
	"time"

	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

// RecordWrites records the files a harness's own write tool created, changed or
// deleted (its post-tool event), so request contexts can say who created a path.
// Paths only, never contents. It returns how many were recorded.
func (s *Service) RecordWrites(c *gateway.Call) (int, error) {
	if s.store == nil {
		return 0, ErrNoBlobs
	}
	n := 0
	for _, w := range c.Writes() {
		err := s.store.InsertHarnessWrite(&store.HarnessWrite{ID: "hw_" + newID(), At: time.Now(), Harness: c.Harness, Session: c.SessionID,
			Seat: c.Seat, Role: c.Role, Tool: c.ToolName, ToolUse: c.ToolUseID, Path: s.text(w.Path, 4000), Op: w.Op})
		if err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// writeCreatedBy finds the agent's earliest harness write that created path (or a
// directory above it) before a time.
func writeCreatedBy(ws []*store.HarnessWrite, before time.Time, agent, path string) *CreatedBy {
	if path == "" {
		return nil
	}
	for _, w := range ws {
		if !w.At.Before(before) || w.Op != gateway.WriteCreate {
			continue
		}
		who := w.Seat
		if who == "" {
			who = w.Harness + ":" + w.Session
		}
		if who != agent {
			continue
		}
		if w.Path == path || under(path, w.Path) {
			return &CreatedBy{Agent: who, RunID: "write:" + w.ID, At: w.At.UTC().Format(time.RFC3339)}
		}
	}
	return nil
}

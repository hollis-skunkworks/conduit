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

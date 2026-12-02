package service

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

// mktempWindow is how close to the command a file `mktemp` printed must have been
// modified to count as the one it created.
const mktempWindow = 5 * time.Second

// preAbsent lists, at PreToolUse, the paths a command line could create that do
// not exist yet (CW-20261202-0029).
func preAbsent(cmd, dir string) []string {
	if dir == "" || !filepath.IsAbs(dir) {
		return nil
	}
	return gateway.PreAbsent(gateway.CreateCandidates(cmdparse.Parse(cmd).Segments, dir))
}

// outcomeSucceeded reports whether a post-tool outcome proves the command succeeded:
// a failure, an interruption or an unknown exit status (a harness that reports output
// only) all count as no.
func outcomeSucceeded(o gateway.Outcome) bool {
	if o.Failed || len(o.Violations) > 0 {
		return false
	}
	if o.Unknown {
		return false
	}
	return o.ExitCode == nil || *o.ExitCode == 0
}

// confirmCreated records the paths a hooked shell command created, once its
// post-tool event says it succeeded: the event's PreToolUse-absent paths that exist
// now, and what a lone `mktemp` printed. A denied or refused call records nothing.
func (s *Service) confirmCreated(c *gateway.Call, e *store.GateEvent, o gateway.Outcome) {
	switch gateway.Action(e.Action) {
	case gateway.Allow, gateway.Sandbox, gateway.Approve:
	default:
		return
	}
	if !outcomeSucceeded(o) {
		return
	}
	var absent []string
	_ = json.Unmarshal([]byte(e.PreAbsent), &absent)
	paths := gateway.Confirm(absent)
	src := "shell"
	if mk := gateway.MktempPaths(cmdparse.Parse(e.Command).Segments, c.Output(), e.At, mktempWindow); len(mk) > 0 {
		paths, src = append(paths, mk...), "mktemp"
	}
	run := e.RunID
	if run == "" {
		run = "gate:" + e.ID
	}
	s.recordCreated(e, run, src, paths)
}

// recordCreated stores created paths for the agent of a gate event.
func (s *Service) recordCreated(e *store.GateEvent, runID, source string, paths []string) {
	if s.store == nil || e == nil {
		return
	}
	for _, p := range paths {
		id := "cp_" + newID()
		if s.store.InsertCreatedPath(&store.CreatedPath{ID: id, At: time.Now(), Path: s.text(p, 4000), Agent: agentID(e),
			Harness: e.Harness, Session: e.Session, Seat: e.Seat, RunID: runID, Source: source}) == nil {
			s.enqueue(store.OutboxCreated, id)
		}
	}
}

// runProvenance is the creation check around one `conduit run` execution.
type runProvenance struct {
	ev     *store.GateEvent
	absent []string
	at     time.Time
}

// startRunProvenance checks, before a run executes, which paths it could create do
// not exist yet. Only runs that came from a gate event have an agent to credit.
func (s *Service) startRunProvenance(run *store.Run) *runProvenance {
	id, ok := strings.CutPrefix(run.Parent, "gate:")
	if !ok || s.store == nil {
		return nil
	}
	e, err := s.store.GateEvent(id)
	if err != nil {
		return nil
	}
	return &runProvenance{ev: e, absent: preAbsent(run.Command, run.Cwd), at: time.Now()}
}

// finish records what the run created once it finished successfully.
func (rp *runProvenance) finish(s *Service, run *store.Run, ok bool, stdout []byte) {
	if rp == nil || !ok {
		return
	}
	paths := gateway.Confirm(rp.absent)
	src := "shell"
	if mk := gateway.MktempPaths(cmdparse.Parse(run.Command).Segments, string(stdout), rp.at, mktempWindow); len(mk) > 0 {
		paths, src = append(paths, mk...), "mktemp"
	}
	s.recordCreated(rp.ev, run.ID, src, paths)
}

// createdBy says whether agent created path, from Conduit's creation records (shell
// commands and the harness's own write tools) before a time. The most specific record
// decides: the path itself, else the nearest directory above it that has one, and of
// those the latest creation. It counts only if that creation was the agent's.
func (s *Service) createdBy(agent, path string, before time.Time) *CreatedBy {
	if s.store == nil || agent == "" || path == "" || !filepath.IsAbs(path) {
		return nil
	}
	chain := []string{path}
	for p := path; ; {
		d := filepath.Dir(p)
		if d == p {
			break
		}
		chain = append(chain, d)
		p = d
	}
	recs, _ := s.store.CreatedPaths(chain, before)
	writes, _ := s.store.HarnessCreates(chain, before)
	for _, p := range chain {
		var best *CreatedBy
		var bestAt time.Time
		consider := func(who, run string, at time.Time) {
			if best == nil || !at.Before(bestAt) {
				best, bestAt = &CreatedBy{Agent: who, RunID: run, At: at.UTC().Format(time.RFC3339)}, at
			}
		}
		for _, r := range recs {
			if r.Path == p {
				consider(r.Agent, r.RunID, r.At)
			}
		}
		for _, w := range writes {
			if w.Path == p {
				who := w.AgentLabel
				if who == "" {
					who = w.Seat
				}
				if who == "" {
					who = w.Harness + ":" + w.Session
				}
				consider(who, "write:"+w.ID, w.At)
			}
		}
		if best != nil {
			if best.Agent == agent {
				return best
			}
			return nil
		}
	}
	return nil
}

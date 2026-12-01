package service

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
	"github.com/hollis-labs/tools/conduit/internal/gateway"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

// ContextVersion names the request context Conduit sends Gatecrasher's policy engine,
// in the shape the policy-engine builder proposed and Conduit agreed (CW-20261201-0037).
const ContextVersion = "request-context/v1"

// provenanceWindow is how far back Conduit's history is searched for who created what.
const provenanceWindow = 7 * 24 * time.Hour

// CreatedBy is set only when Conduit's own records prove the agent created the
// path or resource; absent means unknown.
type CreatedBy struct {
	Agent string `json:"agent"`
	RunID string `json:"run_id"`
	At    string `json:"at"`
}

type ctxPath struct {
	Path      string     `json:"path"` // absolute and resolved; "" when only known at run time
	Op        string     `json:"op"`   // read, write, delete, exec
	Area      string     `json:"area"` // tmp, scratch, worktree, workspace, other
	CreatedBy *CreatedBy `json:"created_by,omitempty"`
}

type ctxResource struct {
	Kind      string     `json:"kind"` // branch, worktree, ...
	ID        string     `json:"id"`
	Op        string     `json:"op"`
	CreatedBy *CreatedBy `json:"created_by,omitempty"`
}

type ctxSegment struct {
	ToolID    string        `json:"tool_id"`
	Effects   []string      `json:"effects"`
	Flags     []string      `json:"flags"`
	Paths     []ctxPath     `json:"paths"`
	Resources []ctxResource `json:"resources"`
	// PathsComplete is false when the segment may write or delete paths Conduit cannot
	// list (a run-time path, a tool whose file operands it does not model, an unfollowed cd).
	PathsComplete bool `json:"paths_complete"`
	// MatchedRules are the Registry rule ids matched on the segment ([] for none).
	MatchedRules []string `json:"matched_rules"`
}

// RequestContext is request-context/v1.
type RequestContext struct {
	Version   string `json:"version"`
	RunID     string `json:"run_id"`
	SessionID string `json:"session_id"`
	Agent     struct {
		ID      string `json:"id"`
		Seat    string `json:"seat"`
		Harness string `json:"harness"`
		Role    string `json:"role"`
	} `json:"agent"`
	Cwd       string `json:"cwd"`
	Workspace struct {
		Root             string `json:"root"`
		Repo             string `json:"repo"`
		Branch           string `json:"branch"`
		Worktree         string `json:"worktree"`
		WorktreeOwnerRun string `json:"worktree_owner_run"`
	} `json:"workspace"`
	Segments []ctxSegment `json:"segments"`
	Evidence []any        `json:"evidence"`
}

// agentID names an agent for provenance: its seat when planted, else its harness session.
func agentID(e *store.GateEvent) string {
	if e.Seat != "" {
		return e.Seat
	}
	return e.Harness + ":" + e.Session
}

func git(dir string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...).Output() //nolint:gosec // fixed binary, read-only queries
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func under(p, root string) bool {
	if root == "" || p == gateway.DynamicPath {
		return false
	}
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

// area classifies a path against the agent's own roots.
func area(p, cwd, root, worktree, seat string) string {
	tmp := filepath.Clean(os.TempDir())
	switch {
	case p == "":
		return "other"
	case under(p, tmp) || under(p, "/tmp") || under(p, "/private/tmp"):
		return "tmp"
	case seat != "" && under(p, filepath.Join("/srv/data/agent-system/work", seat)):
		return "scratch"
	case worktree != "" && (p == worktree || under(p, worktree)):
		return "worktree"
	case p == cwd || under(p, cwd) || under(p, root):
		return "workspace"
	}
	return "other"
}

func isFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// created returns the earliest earlier event in evs, of the same agent, that
// created or wrote what match accepts.
func created(evs []*store.GateEvent, before time.Time, agent string, match func(e *store.GateEvent, seg *cmdparse.Segment, touched []gateway.PathTouch) bool) *CreatedBy {
	for _, e := range evs {
		if !e.At.Before(before) || agentID(e) != agent || e.Action == string(gateway.Deny) || e.Action == string(gateway.Split) || e.Action == string(gateway.Approve) && e.RunID == "" {
			continue
		}
		var o gateway.Outcome
		if e.Outcome != "" && json.Unmarshal([]byte(e.Outcome), &o) == nil && o.Failed {
			continue
		}
		p := cmdparse.Parse(e.Command)
		lp := gateway.LinePaths(p.Segments, e.Cwd)
		for i := range p.Segments {
			if match(e, &p.Segments[i], lp[i].Touches) {
				run := e.RunID
				if run == "" {
					run = "gate:" + e.ID
				}
				return &CreatedBy{Agent: agentID(e), RunID: run, At: e.At.UTC().Format(time.RFC3339)}
			}
		}
	}
	return nil
}

func pathCreatedBy(evs []*store.GateEvent, before time.Time, agent, path string) *CreatedBy {
	if path == "" {
		return nil
	}
	return created(evs, before, agent, func(_ *store.GateEvent, _ *cmdparse.Segment, touched []gateway.PathTouch) bool {
		for _, t := range touched {
			if (t.Op == gateway.OpCreate || t.Op == gateway.OpWrite) && t.Path != gateway.DynamicPath && (t.Path == path || under(path, t.Path)) {
				return true
			}
		}
		return false
	})
}

func refCreatedBy(evs []*store.GateEvent, before time.Time, agent, name, root string) *CreatedBy {
	if name == "" {
		return nil
	}
	return created(evs, before, agent, func(e *store.GateEvent, seg *cmdparse.Segment, _ []gateway.PathTouch) bool {
		for _, r := range gateway.TouchedRefs(seg) {
			if r.Op == "create" && r.Name == name && (root == "" || e.Cwd == root || under(e.Cwd, root)) {
				return true
			}
		}
		return false
	})
}

var pathOps = map[string]string{gateway.OpDelete: "delete", gateway.OpWrite: "write", gateway.OpCreate: "write", gateway.OpMove: "write", gateway.OpChmod: "write"}

// requestContext builds request-context/v1 for a gateway run from Conduit's own
// records: the run, the gate event that led to it, and the agent's earlier gate
// events (its seat's, or its session's when it has no seat).
func (s *Service) requestContext(run *store.Run) map[string]any {
	rc := RequestContext{Version: ContextVersion, RunID: run.ID, SessionID: run.Session, Cwd: filepath.Clean(run.Cwd), Evidence: []any{}}
	at := run.CreatedAt
	var ev *store.GateEvent
	if id, ok := strings.CutPrefix(run.Parent, "gate:"); ok && s.store != nil {
		if e, err := s.store.GateEvent(id); err == nil {
			ev = e
			rc.SessionID = e.Session
			rc.Agent.ID, rc.Agent.Seat, rc.Agent.Harness, rc.Agent.Role = agentID(e), e.Seat, e.Harness, e.Role
			at = e.At
		}
	}
	root := git(run.Cwd, "rev-parse", "--show-toplevel")
	rc.Workspace.Repo = root
	rc.Workspace.Root = root
	if root == "" {
		rc.Workspace.Root = rc.Cwd
	}
	if root != "" {
		rc.Workspace.Branch = git(run.Cwd, "rev-parse", "--abbrev-ref", "HEAD")
		if isFile(filepath.Join(root, ".git")) { // a linked worktree
			rc.Workspace.Worktree = root
		}
	}
	var hist []*store.GateEvent
	var writes []*store.HarnessWrite
	if ev != nil && s.store != nil {
		if ev.Seat != "" {
			hist, _ = s.store.SeatEvents(ev.Seat, at.Add(-provenanceWindow))
			writes, _ = s.store.SeatWrites(ev.Seat, at.Add(-provenanceWindow))
		} else {
			hist, _ = s.store.SessionEvents(ev.Harness, ev.Session, at.Add(-provenanceWindow))
			writes, _ = s.store.SessionWrites(ev.Harness, ev.Session, at.Add(-provenanceWindow))
		}
	}
	createdBy := func(path string) *CreatedBy {
		if cb := pathCreatedBy(hist, at, rc.Agent.ID, path); cb != nil {
			return cb
		}
		return writeCreatedBy(writes, at, rc.Agent.ID, path)
	}
	if rc.Workspace.Worktree != "" {
		if cb := createdBy(rc.Workspace.Worktree); cb != nil {
			rc.Workspace.WorktreeOwnerRun = cb.RunID
		}
	}
	p, d := s.GateCheck(run.Command)
	lp := gateway.LinePaths(p.Segments, run.Cwd)
	for i := range p.Segments {
		seg := &p.Segments[i]
		cs := ctxSegment{ToolID: seg.Tool, Effects: []string{string(seg.Effect)}, Flags: []string{}, Paths: []ctxPath{}, Resources: []ctxResource{},
			PathsComplete: lp[i].Complete, MatchedRules: []string{}}
		if i < len(d.Views) && d.Views[i].Rules != nil {
			cs.MatchedRules = d.Views[i].Rules
		}
		for _, f := range seg.Flags {
			name, _, _ := strings.Cut(f, "=")
			cs.Flags = append(cs.Flags, name)
		}
		for _, t := range lp[i].Touches {
			path := t.Path
			if path == gateway.DynamicPath {
				path = "" // only known at run time: never satisfies an ownership rule
			} else if strings.HasPrefix(path, "~") {
				if h, err := os.UserHomeDir(); err == nil {
					path = filepath.Join(h, strings.TrimPrefix(path, "~"))
				}
			}
			cs.Paths = append(cs.Paths, ctxPath{Path: path, Op: pathOps[t.Op], Area: area(path, rc.Cwd, root, rc.Workspace.Worktree, rc.Agent.Seat),
				CreatedBy: createdBy(path)})
		}
		for _, r := range gateway.TouchedRefs(seg) {
			name := r.Name
			if name == "" && rc.Workspace.Branch != "" && rc.Workspace.Branch != "HEAD" {
				name = rc.Workspace.Branch
			}
			cs.Resources = append(cs.Resources, ctxResource{Kind: "branch", ID: name, Op: r.Op, CreatedBy: refCreatedBy(hist, at, rc.Agent.ID, name, root)})
		}
		if seg.Bin == "git" && seg.Sub == "worktree" {
			for _, t := range gateway.TouchedPaths(seg, run.Cwd) {
				if t.Op == gateway.OpCreate {
					cs.Resources = append(cs.Resources, ctxResource{Kind: "worktree", ID: t.Path, Op: "create"})
				}
			}
		}
		rc.Segments = append(rc.Segments, cs)
	}
	b, _ := json.Marshal(rc)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

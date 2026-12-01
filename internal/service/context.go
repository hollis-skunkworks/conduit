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

// ContextSchema names the request context Conduit sends Gatecrasher's policy engine.
// It is a draft until the policy-engine builder agrees it (CW-20261201-0036).
const ContextSchema = "conduit.context/1-draft"

// provenanceWindow is how far back Conduit's history is searched for who created what.
const provenanceWindow = 7 * 24 * time.Hour

// Provenance says whether Conduit's own records show this session or seat created a
// path or ref. It is evidence from the gate-event history, not the agent's claim.
type Provenance struct {
	CreatedInSession bool   `json:"created_in_session"`
	CreatedBySeat    bool   `json:"created_by_seat"`
	Event            string `json:"event,omitempty"`
	At               string `json:"at,omitempty"`
}

type ctxPath struct {
	gateway.PathTouch
	InsideCwd     bool       `json:"inside_cwd"`
	InsideGitRoot bool       `json:"inside_git_root"`
	TrackedByGit  bool       `json:"tracked_by_git"`
	Provenance    Provenance `json:"provenance"`
}

type ctxRef struct {
	gateway.RefTouch
	Provenance Provenance `json:"provenance"`
}

type ctxRemote struct {
	Name    string `json:"name"`
	URLKind string `json:"url_kind"` // local-path, ssh, https, unknown
	Host    string `json:"host,omitempty"`
}

type ctxSegment struct {
	gateway.SegmentDecision
	Registry string     `json:"registry,omitempty"`
	Rules    []string   `json:"rules,omitempty"`
	Paths    []ctxPath  `json:"paths,omitempty"`
	Refs     []ctxRef   `json:"refs,omitempty"`
	Remote   *ctxRemote `json:"remote,omitempty"`
}

// RequestContext is what a command_run approval request carries for the policy engine.
type RequestContext struct {
	Schema    string `json:"schema"`
	RunID     string `json:"run_id"`
	GateEvent string `json:"gate_event,omitempty"`
	Harness   string `json:"harness,omitempty"`
	Session   string `json:"session,omitempty"`
	Agent     string `json:"agent,omitempty"`
	Seat      string `json:"seat,omitempty"`
	Role      string `json:"role,omitempty"`
	Boundary  string `json:"boundary"`
	Cwd       string `json:"cwd"`
	Workspace struct {
		Kind      string `json:"kind"` // scratch, worktree, seat-work, repo, home, other
		GitRoot   string `json:"git_root,omitempty"`
		GitBranch string `json:"git_branch,omitempty"`
	} `json:"workspace"`
	Segments []ctxSegment `json:"segments"`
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

// workspaceKind classifies a working directory.
func workspaceKind(cwd, gitRoot string) string {
	tmp := filepath.Clean(os.TempDir())
	switch {
	case under(cwd, tmp) || under(cwd, "/tmp") || under(cwd, "/private/tmp"):
		return "scratch"
	case gitRoot != "" && isFile(filepath.Join(gitRoot, ".git")):
		return "worktree"
	case strings.HasPrefix(cwd, "/srv/data/agent-system/work/"):
		return "seat-work"
	case gitRoot != "":
		return "repo"
	}
	if h, err := os.UserHomeDir(); err == nil && under(cwd, h) {
		return "home"
	}
	return "other"
}

func isFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// history is the gate events provenance is read from.
type history struct {
	session []*store.GateEvent
	seat    []*store.GateEvent
}

// created reports whether an earlier event created or wrote path p (or a directory
// containing it), or created branch b.
func created(evs []*store.GateEvent, before time.Time, match func(e *store.GateEvent, seg *cmdparse.Segment) bool) (*store.GateEvent, bool) {
	for _, e := range evs {
		if !e.At.Before(before) || e.Action == string(gateway.Deny) || e.Action == string(gateway.Split) {
			continue
		}
		var o gateway.Outcome
		if e.Outcome != "" && json.Unmarshal([]byte(e.Outcome), &o) == nil && o.Failed {
			continue
		}
		p := cmdparse.Parse(e.Command)
		for i := range p.Segments {
			if match(e, &p.Segments[i]) {
				return e, true
			}
		}
	}
	return nil, false
}

func pathProvenance(h history, before time.Time, path string) Provenance {
	var pv Provenance
	if path == gateway.DynamicPath {
		return pv
	}
	match := func(e *store.GateEvent, seg *cmdparse.Segment) bool {
		for _, t := range gateway.TouchedPaths(seg, e.Cwd) {
			if (t.Op == gateway.OpCreate || t.Op == gateway.OpWrite) && (t.Path == path || under(path, t.Path)) {
				return true
			}
		}
		return false
	}
	if e, ok := created(h.session, before, match); ok {
		pv.CreatedInSession, pv.Event, pv.At = true, e.ID, e.At.UTC().Format(time.RFC3339)
	}
	if e, ok := created(h.seat, before, match); ok {
		pv.CreatedBySeat = true
		if pv.Event == "" {
			pv.Event, pv.At = e.ID, e.At.UTC().Format(time.RFC3339)
		}
	}
	return pv
}

func refProvenance(h history, before time.Time, name, gitRoot string) Provenance {
	var pv Provenance
	if name == "" {
		return pv
	}
	match := func(e *store.GateEvent, seg *cmdparse.Segment) bool {
		for _, r := range gateway.TouchedRefs(seg) {
			if r.Op == "create" && r.Name == name && (gitRoot == "" || under(e.Cwd, gitRoot) || e.Cwd == gitRoot) {
				return true
			}
		}
		return false
	}
	if e, ok := created(h.session, before, match); ok {
		pv.CreatedInSession, pv.Event, pv.At = true, e.ID, e.At.UTC().Format(time.RFC3339)
	}
	if e, ok := created(h.seat, before, match); ok {
		pv.CreatedBySeat = true
		if pv.Event == "" {
			pv.Event, pv.At = e.ID, e.At.UTC().Format(time.RFC3339)
		}
	}
	return pv
}

func remoteOf(gitRoot, name string) *ctxRemote {
	if name == "" {
		name = "origin"
	}
	r := &ctxRemote{Name: name, URLKind: "unknown"}
	u := git(gitRoot, "remote", "get-url", name)
	switch {
	case u == "":
	case strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://"):
		r.URLKind = "https"
		r.Host = strings.SplitN(strings.SplitN(u, "://", 2)[1], "/", 2)[0]
	case strings.Contains(u, "@") || strings.HasPrefix(u, "ssh://"):
		r.URLKind = "ssh"
		h := strings.TrimPrefix(u, "ssh://")
		if i := strings.Index(h, "@"); i >= 0 {
			h = h[i+1:]
		}
		r.Host = strings.SplitN(strings.SplitN(h, ":", 2)[0], "/", 2)[0]
	default:
		r.URLKind = "local-path"
	}
	return r
}

// requestContext builds the policy-engine context of a gateway run from Conduit's
// own records: the run, the gate event that led to it, and the session's and seat's
// earlier gate events.
func (s *Service) requestContext(run *store.Run) map[string]any {
	rc := RequestContext{Schema: ContextSchema, RunID: run.ID, Boundary: "conduit", Cwd: run.Cwd, Session: run.Session}
	at := run.CreatedAt
	var ev *store.GateEvent
	if id, ok := strings.CutPrefix(run.Parent, "gate:"); ok && s.store != nil {
		if e, err := s.store.GateEvent(id); err == nil {
			ev = e
			rc.GateEvent, rc.Harness, rc.Session, rc.Agent, rc.Seat, rc.Role = e.ID, e.Harness, e.Session, e.Agent, e.Seat, e.Role
			if strings.HasPrefix(e.Sandbox, "harness:") {
				rc.Boundary = "harness"
			}
			at = e.At
		}
	}
	gitRoot := git(run.Cwd, "rev-parse", "--show-toplevel")
	rc.Workspace.Kind = workspaceKind(run.Cwd, gitRoot)
	rc.Workspace.GitRoot = gitRoot
	if gitRoot != "" {
		rc.Workspace.GitBranch = git(run.Cwd, "rev-parse", "--abbrev-ref", "HEAD")
	}
	var h history
	if ev != nil && s.store != nil {
		h.session, _ = s.store.SessionEvents(ev.Harness, ev.Session, at.Add(-provenanceWindow))
		h.seat, _ = s.store.SeatEvents(ev.Seat, at.Add(-provenanceWindow))
	}
	p, gd := s.GateCheck(run.Command)
	for i := range p.Segments {
		seg := &p.Segments[i]
		cs := ctxSegment{}
		if i < len(gd.Segments) {
			cs.SegmentDecision = gd.Segments[i]
		}
		if i < len(gd.Views) {
			cs.Registry, cs.Rules = gd.Views[i].State, gd.Views[i].Rules
		}
		for _, t := range gateway.TouchedPaths(seg, run.Cwd) {
			cp := ctxPath{PathTouch: t, InsideCwd: under(t.Path, run.Cwd) || t.Path == run.Cwd, InsideGitRoot: under(t.Path, gitRoot)}
			if cp.InsideGitRoot && t.Path != gateway.DynamicPath {
				cp.TrackedByGit = git(gitRoot, "ls-files", "--error-unmatch", "--", t.Path) != ""
			}
			cp.Provenance = pathProvenance(h, at, t.Path)
			cs.Paths = append(cs.Paths, cp)
		}
		for _, r := range gateway.TouchedRefs(seg) {
			if r.Name == "" && rc.Workspace.GitBranch != "" && rc.Workspace.GitBranch != "HEAD" {
				r.Name = rc.Workspace.GitBranch
			}
			cs.Refs = append(cs.Refs, ctxRef{RefTouch: r, Provenance: refProvenance(h, at, r.Name, gitRoot)})
			if r.Op == "push" || r.Op == "force-push" || r.Op == "delete" {
				cs.Remote = remoteOf(gitRoot, r.Remote)
			}
		}
		rc.Segments = append(rc.Segments, cs)
	}
	b, _ := json.Marshal(rc)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

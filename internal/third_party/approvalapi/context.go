package approvalapi

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// ContextVersion is the version every request context carries.
const ContextVersion = "request-context/v1"

// RequestContext is what a producer knows about the request beyond the grant: the run, the
// agent, the command segments with the paths and resources they touch and who created them, and
// pointers to evidence. The policy engine (docs/policy.md) reads it. When present it is part of
// the request digest. It holds no argument values and no secrets.
type RequestContext struct {
	Version   string        `json:"version"`
	RunID     string        `json:"run_id,omitempty"`
	SessionID string        `json:"session_id,omitempty"`
	Agent     ContextAgent  `json:"agent"`
	Cwd       string        `json:"cwd,omitempty"`
	Workspace *Workspace    `json:"workspace,omitempty"`
	Segments  []Segment     `json:"segments,omitempty"`
	Evidence  []EvidenceRef `json:"evidence,omitempty"`
}

// ContextAgent is the agent behind the request.
type ContextAgent struct {
	ID      string `json:"id"`
	Seat    string `json:"seat,omitempty"`
	Harness string `json:"harness,omitempty"`
	Role    string `json:"role,omitempty"`
}

// Workspace is the repository and worktree the request runs in.
type Workspace struct {
	Root             string `json:"root,omitempty"`
	Repo             string `json:"repo,omitempty"`
	Branch           string `json:"branch,omitempty"`
	Worktree         string `json:"worktree,omitempty"`
	WorktreeOwnerRun string `json:"worktree_owner_run,omitempty"`
}

// Segment is one command of a compound command line.
type Segment struct {
	ToolID    string     `json:"tool_id"`
	Effects   []string   `json:"effects,omitempty"`
	Flags     []string   `json:"flags,omitempty"`
	Paths     []PathRef  `json:"paths,omitempty"`
	Resources []Resource `json:"resources,omitempty"`
	// PathsComplete is false when some paths are only known at run time ($VAR, globs); those
	// are sent with path "" and area other. Absent means complete.
	PathsComplete *bool `json:"paths_complete,omitempty"`
	// MatchedRules are the Registry rule ids the producer matched on the call (flag rules and
	// argument-pattern rules, which need argument values Gatecrasher never sees). Absent means
	// the producer did not say (encoded as null); [] says it matched none.
	MatchedRules []string `json:"matched_rules"`
}

// Incomplete reports whether the segment names paths only known at run time.
func (s Segment) Incomplete() bool { return s.PathsComplete != nil && !*s.PathsComplete }

// Path areas: where a path is relative to the requesting agent's own roots.
const (
	AreaTmp       = "tmp"
	AreaScratch   = "scratch"
	AreaWorktree  = "worktree"
	AreaWorkspace = "workspace"
	AreaOther     = "other"
)

// PathRef is one path a segment touches.
type PathRef struct {
	Path      string     `json:"path"`
	Op        string     `json:"op"` // read, write, delete, exec
	Area      string     `json:"area"`
	CreatedBy *CreatedBy `json:"created_by,omitempty"`
}

// Resource is one non-file thing a segment touches: a database, a branch, a worktree.
type Resource struct {
	Kind      string     `json:"kind"`
	ID        string     `json:"id"`
	Op        string     `json:"op"`
	CreatedBy *CreatedBy `json:"created_by,omitempty"`
}

// CreatedBy is the producer's proof, from its own run history, that an agent created a path or
// a resource. Absent means unknown, and unknown never satisfies an ownership condition.
type CreatedBy struct {
	Agent string `json:"agent"`
	RunID string `json:"run_id,omitempty"`
	At    string `json:"at,omitempty"`
}

// EvidenceRef points at evidence Gatecrasher checks itself (for example a backup file).
type EvidenceRef struct {
	Kind string `json:"kind"`
	For  string `json:"for"`
	Ref  string `json:"ref"`
}

// Limits on a request context.
const (
	maxSegments  = 32
	maxRefs      = 256
	maxCtxString = 1024
)

var validOps = map[string]bool{"read": true, "write": true, "delete": true, "exec": true}
var validAreas = map[string]bool{AreaTmp: true, AreaScratch: true, AreaWorktree: true, AreaWorkspace: true, AreaOther: true}

// Validate checks a request context: its version, absolute clean paths, known ops and areas,
// and bounded sizes.
func (c *RequestContext) Validate() error {
	if c.Version != ContextVersion {
		return fmt.Errorf("context.version must be %q", ContextVersion)
	}
	if strings.TrimSpace(c.Agent.ID) == "" {
		return errors.New("context.agent.id is required")
	}
	if c.Cwd != "" && !cleanAbs(c.Cwd) {
		return errors.New("context.cwd must be an absolute, clean path")
	}
	if len(c.Segments) > maxSegments || len(c.Evidence) > maxRefs {
		return errors.New("context is too large")
	}
	n := 0
	for i, s := range c.Segments {
		if s.ToolID == "" || len(s.ToolID) > maxCtxString {
			return fmt.Errorf("context.segments[%d].tool_id is required", i)
		}
		n += len(s.Paths) + len(s.Resources)
		for _, p := range s.Paths {
			if p.Path == "" && p.Area == AreaOther && validOps[p.Op] {
				continue // only known at run time
			}
			if !cleanAbs(p.Path) || !validOps[p.Op] || !validAreas[p.Area] {
				return fmt.Errorf("context.segments[%d]: every path needs an absolute clean path, an op (read, write, delete, exec) and an area", i)
			}
		}
		for _, r := range s.Resources {
			if r.Kind == "" || r.ID == "" || r.Op == "" || len(r.ID) > maxCtxString {
				return fmt.Errorf("context.segments[%d]: every resource needs kind, id and op", i)
			}
		}
	}
	if n > maxRefs {
		return errors.New("context names too many paths and resources")
	}
	for i, e := range c.Evidence {
		if e.Kind == "" || e.For == "" || !cleanAbs(e.Ref) {
			return fmt.Errorf("context.evidence[%d] needs kind, for and an absolute clean ref", i)
		}
	}
	return nil
}

func cleanAbs(p string) bool {
	return len(p) <= maxCtxString && filepath.IsAbs(p) && filepath.Clean(p) == p
}

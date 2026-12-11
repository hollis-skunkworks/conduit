package gatecrasher

import (
	"context"
	"net/http"
	"time"
)

// PathRunSlotsReport is where a gateway reports the runs that hold its run slots and picks up
// the owner's purge orders (gatecrasher api/openapi/gate-v1.yaml, runslots). It takes the
// producer key Conduit already holds (gatecrasher.approval.submit).
const PathRunSlotsReport = "/api/gate/v1/runslots/report"

// RunSlot is one run holding a slot: pending, approved or running.
type RunSlot struct {
	ID        string    `json:"id"`
	Principal string    `json:"principal"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
	Command   string    `json:"command"` // redacted and shortened
}

// PurgeResult is what the gateway did with one purge order.
type PurgeResult struct {
	ID      string            `json:"id"`
	Purged  []string          `json:"purged"`
	Skipped map[string]string `json:"skipped,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// RunSlotReport is one report: this node's active runs and the results of the orders it applied.
type RunSlotReport struct {
	Node               string        `json:"node"`
	At                 time.Time     `json:"at"`
	MaxActive          int           `json:"max_active"`
	ApprovalTTLSeconds int64         `json:"approval_ttl_seconds"`
	Runs               []RunSlot     `json:"runs"`
	Results            []PurgeResult `json:"results,omitempty"`
}

// PurgeOrder is a purge the owner asked for in Gatecrasher, for this node.
type PurgeOrder struct {
	ID               string   `json:"id"`
	RunIDs           []string `json:"run_ids,omitempty"`
	Stale            bool     `json:"stale,omitempty"`
	OlderThanSeconds int64    `json:"older_than_seconds,omitempty"`
	AllPending       bool     `json:"all_pending,omitempty"`
	Principal        string   `json:"principal,omitempty"`
	By               string   `json:"by"`
}

// RunSlotAnswer carries the purge orders waiting for this node.
type RunSlotAnswer struct {
	Purges []PurgeOrder `json:"purges"`
}

// ReportRunSlots sends a report and returns the purge orders waiting for the node.
func (c Client) ReportRunSlots(ctx context.Context, r RunSlotReport) (RunSlotAnswer, error) {
	var out RunSlotAnswer
	if r.Runs == nil {
		r.Runs = []RunSlot{}
	}
	err := c.do(ctx, http.MethodPost, PathRunSlotsReport, r, &out)
	return out, err
}

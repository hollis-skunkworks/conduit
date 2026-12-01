package gateway

// Severity orders feedback for delivery: a delivery layer may send info only in
// the hook reply and steer an agent through messaging for a warning or block.
type Severity string

// Severities.
const (
	Info  Severity = "info"  // context: what happened, where the raw output is
	Warn  Severity = "warn"  // the agent should change course (prefer another tool, a rewrite was applied)
	Block Severity = "block" // the command did not run; why and what to do instead
)

// Feedback is one message for the agent, independent of how it is delivered.
type Feedback struct {
	Rule     string   `json:"rule,omitempty"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// Advice is what an assist rule attaches to a decision (CW-20261201-0030): a
// message for the agent (why, what to use instead) and, only when the rule opts
// in, a narrow rewrite of the command. The service applies a rewrite only if the
// rewritten command is itself decided no worse than the original, records it,
// and tells the agent; a deny is never rewritten.
//
// This is the single place where rules meet the PreToolUse decision. Rule data
// (aliases for old commands, redirects to a preferred tool, error hints, output
// filters) is meant to live outside the code, next to the Registry
// classifications, and be read by an Advisor implementation.
type Advice struct {
	Rule     string   // the rule's id, recorded with the gate event
	Severity Severity // default info
	Message  string   // shown to the agent; does not change the decision
	Rewrite  string   // opt-in replacement command; "" = leave the command unchanged
}

// Advisor produces advice for a hooked call and the gateway's decision on it.
type Advisor interface {
	Advise(c *Call, command string, d Decision) []Advice
}

// Deliverer sends feedback to the agent by a channel other than the hook reply
// (a message or a steer through the messaging service, for example). It returns
// what it did not deliver; that goes into the hook reply. With no Deliverer
// everything goes into the hook reply.
type Deliverer interface {
	Deliver(c *Call, eventID string, fb []Feedback) (undelivered []Feedback)
}

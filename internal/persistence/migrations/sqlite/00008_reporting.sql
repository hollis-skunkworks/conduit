-- Reporting (CW-20261202-0029): hook failures become rows (forwarded like the gate records), every gateway record gets
-- an updated_at a pull source can follow, and stable report_* views expose aggregate-safe columns only (no command
-- text, no directories, no argument values) for the shared pipeline's sqlite pull sources.

-- +goose Up

CREATE TABLE hook_failures (
    id TEXT PRIMARY KEY,
    at TEXT NOT NULL,
    harness TEXT NOT NULL DEFAULT '',
    seat TEXT NOT NULL DEFAULT '',
    agent_label TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,            -- fail_closed (the call was blocked) | record_error (an outcome or write was not recorded)
    class TEXT NOT NULL,           -- input | database | registry | internal | record_outcome | record_write | other
    reason TEXT NOT NULL DEFAULT '', -- redacted and shortened; never exposed by the views
    node TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX hook_failures_at ON hook_failures(at);
ALTER TABLE gate_events ADD COLUMN approval_id TEXT NOT NULL DEFAULT '';
ALTER TABLE gate_events ADD COLUMN updated_at TEXT NOT NULL DEFAULT '';
ALTER TABLE runs ADD COLUMN updated_at TEXT NOT NULL DEFAULT '';
UPDATE gate_events SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', at);
UPDATE runs SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', COALESCE(NULLIF(ended_at, ''), created_at));
CREATE INDEX gate_events_updated ON gate_events(updated_at);
CREATE INDEX runs_updated ON runs(updated_at);

-- +goose StatementBegin
CREATE TRIGGER gate_events_ins AFTER INSERT ON gate_events BEGIN
  UPDATE gate_events SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = NEW.id;
END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER gate_events_upd AFTER UPDATE OF outcome, run_id, run_state, approval_id ON gate_events BEGIN
  UPDATE gate_events SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = NEW.id;
END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER runs_ins AFTER INSERT ON runs BEGIN
  UPDATE runs SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = NEW.id;
END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER runs_upd AFTER UPDATE OF state, approval, approved_by, gate_approval, ended_at ON runs BEGIN
  UPDATE runs SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = NEW.id;
END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER hook_failures_ins AFTER INSERT ON hook_failures BEGIN
  UPDATE hook_failures SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = NEW.id;
END;
-- +goose StatementEnd

-- One row per gateway decision. updated_at moves when the outcome, the run or its approval changes: pull with the
-- cursor (updated_at, id) and upsert by id.
CREATE VIEW report_gate_events AS
SELECT e.id,
       strftime('%Y-%m-%dT%H:%M:%fZ', e.at) AS at,
       MAX(e.updated_at, COALESCE(r.updated_at, '')) AS updated_at,
       e.node, e.seat, e.role, e.harness,
       COALESCE(NULLIF(e.agent_label, ''), NULLIF(e.seat, ''), e.harness || ':' || e.session) AS agent,
       e.tool AS harness_tool, e.action, e.tier, e.effect, e.sandbox, e.tools, e.unknown,
       e.run_id,
       CASE WHEN e.node = '' THEN COALESCE(r.state, '') ELSE e.run_state END AS run_state,
       COALESCE(NULLIF(e.approval_id, ''), r.gate_approval, '') AS approval_id,
       CASE WHEN json_valid(e.outcome) THEN json_extract(e.outcome, '$.failed') END AS outcome_failed,
       CASE WHEN json_valid(e.outcome) THEN json_extract(e.outcome, '$.exit_code') END AS outcome_exit_code,
       CASE WHEN json_valid(e.outcome) THEN json_extract(e.outcome, '$.unknown') END AS outcome_unknown,
       CASE WHEN json_valid(e.outcome) THEN json_extract(e.outcome, '$.violations') END AS violations
FROM gate_events e LEFT JOIN runs r ON r.id = e.run_id AND e.node = '';

-- One row per approval the gateway sent to Gatecrasher (critical commands, Keychain uses, sandbox escalations).
CREATE VIEW report_gateway_approvals AS
SELECT approval_id, run_id, id AS gate_event_id, at, updated_at, node, seat, agent, harness, tier, effect, sandbox, run_state
FROM report_gate_events WHERE action = 'approve' AND approval_id <> '';

-- One row per hook failure: what kind and class, never the reason text.
CREATE VIEW report_hook_failures AS
SELECT id, strftime('%Y-%m-%dT%H:%M:%fZ', at) AS at, updated_at, node, seat,
       COALESCE(NULLIF(agent_label, ''), NULLIF(seat, ''), harness) AS agent, harness, kind, class
FROM hook_failures;

-- +goose Down

DROP VIEW report_hook_failures;
DROP VIEW report_gateway_approvals;
DROP VIEW report_gate_events;
DROP TRIGGER hook_failures_ins;
DROP TRIGGER runs_upd;
DROP TRIGGER runs_ins;
DROP TRIGGER gate_events_upd;
DROP TRIGGER gate_events_ins;
DROP INDEX runs_updated;
DROP INDEX gate_events_updated;
ALTER TABLE runs DROP COLUMN updated_at;
ALTER TABLE gate_events DROP COLUMN updated_at;
ALTER TABLE gate_events DROP COLUMN approval_id;
DROP INDEX hook_failures_at;
DROP TABLE hook_failures;

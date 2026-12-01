-- Gate events record the seat and role the hook was planted for, and the per-segment evaluation, so approval
-- requests can carry the context Gatecrasher's policy engine needs (CW-20261201-0036/0037).

-- +goose Up

ALTER TABLE gate_events ADD COLUMN seat TEXT NOT NULL DEFAULT '';
ALTER TABLE gate_events ADD COLUMN role TEXT NOT NULL DEFAULT '';
ALTER TABLE gate_events ADD COLUMN segments TEXT NOT NULL DEFAULT '[]';
CREATE INDEX gate_events_session ON gate_events(harness, session, at);
-- The exact Gatecrasher request a run was first submitted with, so a resubmit (a resumed approval) is identical.
ALTER TABLE runs ADD COLUMN gate_request TEXT NOT NULL DEFAULT '';

-- +goose Down

ALTER TABLE runs DROP COLUMN gate_request;
DROP INDEX gate_events_session;
ALTER TABLE gate_events DROP COLUMN segments;
ALTER TABLE gate_events DROP COLUMN role;
ALTER TABLE gate_events DROP COLUMN seat;

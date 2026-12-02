-- The owner's manual sessions on other machines (CW-20261202-0029): a hook may say which agent it serves
-- (CONDUIT_AGENT, e.g. human-driven:claude-code), and a machine forwards its gate events, harness writes and created
-- paths to the hub, which keeps them with the sending node. Records with a node never feed local provenance: their
-- paths are on another machine. run_state is the state of the event's run (forwarded rows), or the state last
-- forwarded (local rows). The outbox holds what a forwarding machine has not sent yet.

-- +goose Up

ALTER TABLE gate_events ADD COLUMN agent_label TEXT NOT NULL DEFAULT '';
ALTER TABLE gate_events ADD COLUMN node TEXT NOT NULL DEFAULT '';
ALTER TABLE gate_events ADD COLUMN run_state TEXT NOT NULL DEFAULT '';
ALTER TABLE harness_writes ADD COLUMN agent_label TEXT NOT NULL DEFAULT '';
ALTER TABLE harness_writes ADD COLUMN node TEXT NOT NULL DEFAULT '';
ALTER TABLE created_paths ADD COLUMN node TEXT NOT NULL DEFAULT '';
CREATE TABLE outbox (
    kind TEXT NOT NULL,        -- gate | write | created
    id TEXT NOT NULL,
    queued_at TEXT NOT NULL,
    PRIMARY KEY (kind, id)
);

-- +goose Down

DROP TABLE outbox;
ALTER TABLE created_paths DROP COLUMN node;
ALTER TABLE harness_writes DROP COLUMN node;
ALTER TABLE harness_writes DROP COLUMN agent_label;
ALTER TABLE gate_events DROP COLUMN run_state;
ALTER TABLE gate_events DROP COLUMN node;
ALTER TABLE gate_events DROP COLUMN agent_label;

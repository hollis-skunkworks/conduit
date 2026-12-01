-- The CLI gateway (harness hooks): every hooked shell call is a gate event, whatever happened to it; sandbox
-- violations are counted per attempt; a critical run remembers its Gatecrasher approval.

-- +goose Up

CREATE TABLE gate_events (
    id TEXT PRIMARY KEY,
    at TEXT NOT NULL,
    harness TEXT NOT NULL DEFAULT '',
    session TEXT NOT NULL DEFAULT '',
    agent TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL DEFAULT '',
    cwd TEXT NOT NULL DEFAULT '',
    command TEXT NOT NULL,              -- redacted
    tools TEXT NOT NULL DEFAULT '[]',   -- JSON list of tool:cli identities
    registry TEXT NOT NULL DEFAULT '[]',-- JSON per-segment Registry view
    unknown TEXT NOT NULL DEFAULT '[]', -- JSON list of identities the Registry does not know
    effect TEXT NOT NULL,
    tier TEXT NOT NULL,
    action TEXT NOT NULL,               -- allow | sandbox | approve | deny
    sandbox TEXT NOT NULL DEFAULT '',
    reasons TEXT NOT NULL DEFAULT '[]',
    run_id TEXT NOT NULL DEFAULT ''     -- the run a sandbox or approve action became, once it exists
);
CREATE INDEX gate_events_at ON gate_events(at);

ALTER TABLE attempts ADD COLUMN violations TEXT NOT NULL DEFAULT '{}';
ALTER TABLE runs ADD COLUMN gate_approval TEXT NOT NULL DEFAULT '';

-- +goose Down

DROP TABLE gate_events;
ALTER TABLE attempts DROP COLUMN violations;
ALTER TABLE runs DROP COLUMN gate_approval;

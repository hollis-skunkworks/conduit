-- Gate events learn the harness's tool-call id and the call's outcome (from a post-tool hook), so a command the
-- harness ran itself (harness boundary) is still recorded end to end.

-- +goose Up

ALTER TABLE gate_events ADD COLUMN tool_use_id TEXT NOT NULL DEFAULT '';
ALTER TABLE gate_events ADD COLUMN outcome TEXT NOT NULL DEFAULT '';
CREATE INDEX gate_events_tool_use ON gate_events(tool_use_id);

-- +goose Down

DROP INDEX gate_events_tool_use;
ALTER TABLE gate_events DROP COLUMN outcome;
ALTER TABLE gate_events DROP COLUMN tool_use_id;

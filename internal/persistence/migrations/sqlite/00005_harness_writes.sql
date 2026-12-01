-- Files a harness's own write tools created or changed (Claude Code Write/Edit, Codex apply_patch, Antigravity
-- write_to_file), recorded from their post-tool events so request contexts can say which agent created a path
-- (CW-20261201-0036). Paths only: never file contents.

-- +goose Up

CREATE TABLE harness_writes (
    id TEXT PRIMARY KEY,
    at TEXT NOT NULL,
    harness TEXT NOT NULL DEFAULT '',
    session TEXT NOT NULL DEFAULT '',
    seat TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL DEFAULT '',
    tool_use_id TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL,
    op TEXT NOT NULL            -- create | write | delete
);
CREATE INDEX harness_writes_seat ON harness_writes(seat, at);
CREATE INDEX harness_writes_session ON harness_writes(harness, session, at);

-- +goose Down

DROP INDEX harness_writes_session;
DROP INDEX harness_writes_seat;
DROP TABLE harness_writes;

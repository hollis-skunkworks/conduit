-- Shell provenance (CW-20261202-0029): the files a shell command created, so request contexts can say which agent
-- created a path. A gate event keeps the paths its command could create that did not exist at PreToolUse
-- (pre_absent); after the command succeeded, the ones that exist are recorded here. Paths only, never contents.

-- +goose Up

ALTER TABLE gate_events ADD COLUMN pre_absent TEXT NOT NULL DEFAULT '[]';
CREATE TABLE created_paths (
    id TEXT PRIMARY KEY,
    at TEXT NOT NULL,
    path TEXT NOT NULL,
    agent TEXT NOT NULL,           -- the agent id request contexts use (seat, or harness:session)
    harness TEXT NOT NULL DEFAULT '',
    session TEXT NOT NULL DEFAULT '',
    seat TEXT NOT NULL DEFAULT '',
    run_id TEXT NOT NULL,          -- run_..., or gate:<event> for a command the harness ran itself
    source TEXT NOT NULL           -- shell:<bin>, mktemp, ...
);
CREATE UNIQUE INDEX created_paths_once ON created_paths(path, agent, run_id);
CREATE INDEX created_paths_path ON created_paths(path, at);

-- +goose Down

DROP INDEX created_paths_path;
DROP INDEX created_paths_once;
DROP TABLE created_paths;
ALTER TABLE gate_events DROP COLUMN pre_absent;

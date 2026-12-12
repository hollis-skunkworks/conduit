# Changelog

All notable changes to conduit are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Releases use `conduit/vX.Y.Z` tags in the tools monorepo. Add a `## vX.Y.Z`
section before running the repository release script. No releases are tagged yet.

## Unreleased

### Fixed

- A confined command can no longer plant a git hook or rewrite git config in a repository outside the run's own
  directory. The srt profiles that write (`workspace`, `workspace-net`, `dev`, `dev-keychain`) deny writes to `.git/hooks`,
  `.git/config`, `commondir`, `config.worktree`, a linked worktree's `.git` file, configured `core.hooksPath` directories
  and the global one, for the repositories under the workspace and `dev_write` paths (literal paths, so `.git` cannot be
  renamed around them, plus patterns for new ones). Commits, branches and stashes still work. Before, srt protected only
  the run's directory, and a later unconfined `git push` would have run a hook planted from the sandbox.

- Routine dev work in the owner's sessions no longer stalls in the dev sandbox (2026-12-12 friction):
  - `for NAME in WORDS` loops over static words are attested and walked once per word with the variable bound, so a loop
    of reads and owner-rule commands (`git status`/`log`/`rev-list` plus `git fetch` over two worktrees) is ground and
    runs unconfined, and the hard floor sees every iteration. `export NAME=static` is attested too.
  - A dynamic word that starts with static non-option text (`"=== $d"`) or a long option with its value (`--grep="$(…)"`)
    is no longer a `dynamic-arg` risk.
  - `git ls-remote` is rated network; `merge-base`, `for-each-ref`, `show-ref`, `name-rev`, `cherry`, `range-diff`,
    `diff-tree`, `worktree list`, `stash list|show` and other git reads, plus `comm`, `paste`, `join`, `tac`, `rev`,
    `cksum`, `sha1sum`, `hexdump`, `pgrep`, `sw_vers`, … are rated read.
  - When a line stays confined although some of its segments have a `sandbox: none` owner rule, the reply names them
    (`run_alone`) so the agent runs them on their own.
  - The dev profile reads `~/.ssh/known_hosts` and `~/.ssh/config` (never keys), binds Unix sockets in the run's own
    scratch directory, gives the command that directory as `TMPDIR` (srt otherwise used the shared `/tmp/claude`; on
    macOS it is `/tmp/c<6 hex>`, short enough for socket paths), and writes a linked worktree's gitdir and the main
    clone's objects, refs and logs (never its config or hooks).
  - Gateway runs no longer pass `SUBSTRATE_CONFIG`/`CONDUIT_DATA_DIR` to the command, which made Substrate-based test
    binaries try to read Conduit's `conduit.yaml`.

- One record that is not from a `manual/` seat no longer blocks a forwarding machine's whole outbox. A hook run by
  hand without `CONDUIT_SEAT` recorded a seatless event; the hub's ingest refused every batch it was in with HTTP 400,
  so no record reached the hub. Ingest now refuses such records one by one (listed under `refused` in its answer) and
  keeps the rest, and `conduit sync` holds them back and prints them (`held ...`, also with `-q`). They stay in the
  machine's own database.
- The cli hook no longer panics on compound commands (`for`/`while`/`if` loops, alone or inside `ssh '...'`):
  segments with no argv were sliced with `Argv[1:]` ("slice bounds out of range [1:0]"), which blocked the command.
  `Segment.Args()` is nil-safe and every caller uses it. An internal error while deciding a call is now recorded and
  answered with **ask**, so a Conduit bug never blocks a command outright (CW-20261211-0002).
- An approved critical command keeps its rule's `sandbox: none` (e.g. `{bin: ssh, sandbox: none}` with a remote
  `sudo`): it runs unconfined after one approval, instead of failing in the dev sandbox and needing a second approval.
  This applies only when every top-level command of the line matches a `sandbox: none` rule. An elevated line under
  such rules (e.g. `ssh host 'for ...'` with no sudo) runs unconfined and recorded instead of in the dev sandbox.
- Dead runs no longer fill a principal's run slots: pending runs past `approval_ttl`, and approved runs not executed
  within it, are expired before the active-run count is checked, with or without the `serve` reaper.

### Added

- `conduit runs active [-principal P] [-json]` lists the runs holding run slots (pending, approved, running);
  `conduit runs purge <run>... | -stale [-older-than 10m] | -all-pending` cancels pending and approved runs and records
  `purged:<who>` on each. Both work when the principal is at its limit, and pass through the hook like `conduit pending`.
- `conduit.gateway.max_active` (default 50) and `conduit.gateway.approval_ttl` (default 15m).
- Run slots in Gatecrasher: `conduit sync` (forwarding machines) and `conduit serve` (every minute) report the runs
  holding slots to Gatecrasher (`POST /api/gate/v1/runslots/report`, the existing producer key) and apply the purge
  orders the owner gave in Gatecrasher's Active runs view, recorded as `purged:gatecrasher:<user>`. New optional
  `conduit.gateway.gatecrasher.node` (default: `forward.node`, else the host name). See docs/gateway.md, "Run slots".

### Changed

- `conduit.gateway.critical: record`: critical commands run, recorded and audited (gate event marked `critical-recorded`,
  run record, the tier's sandbox) instead of waiting for the owner; no approval budget in this mode. `approve` stays the default.
- The built-in deny floor adds: deleting or overwriting under `/srv/data/backups` and `~/.local/share/fleet/releases`,
  force and mirror pushes, direct pushes to `main`/`master`/`release`, `gh repo delete` and `gh release delete`.
- Read-only `gh` verbs (`gh repo view`, `gh pr list`, ...) are read, and a Registry classification of the whole command
  group no longer makes them critical.

- Path provenance (`created_by`) counts only confirmed creations (CW-20261202-0029): a shell command's path that was
  absent at PreToolUse and present after the command succeeded, or a harness write tool's create. A command line alone
  no longer proves a creation; the latest, most specific creation decides. `2>&1` is no longer read as a file named `1`,
  and `git worktree add -b <branch> <path>` names the path, not the branch.

- Gateway runtime tiers come from Registry effects and flag rules, not the review's approval tier (owner decision,
  CW-20261201-0037). Input-dependent classifications defer to Conduit's per-invocation rating.

### Added

- Hook failures (fail-closed answers and record errors) become `hook_failures` rows, forwarded by `conduit sync` and
  shown per seat in `gate-report`. Reporting views `report_gate_events`, `report_gateway_approvals` and
  `report_hook_failures` (aggregate-safe, `updated_at` cursor kept by triggers) for pipeline pull sources.

- Dev profile for manual sessions: `dev_write` (workspaces, temp, harness scratch, caches; harness settings and hook files
  stay read-only) and `dev_ssh_hosts` (ssh to fleet hosts runs outside the sandbox; the remote command is still judged).

- The approval round trip (CW-20261202-0029): a quick-approval hook waits `approval_hold` for the decision, answers
  APPROVAL PENDING with how to go on, and an identical re-run by the same agent (any session) redeems the approved run
  once. `conduit sync` settles decided approvals.

- Manual dev sessions (CW-20261202-0029): `sandbox.dev_profile` confines elevated commands in `dev` (registries, Go
  toolchain downloads, localhost bind) and makes Keychain/codesigning commands critical, approved into `dev-keychain`.
  `sandbox.escalate` turns a sandbox refusal into a Gatecrasher approval to re-run with the narrowest wider profile;
  the agent is told to `conduit await <run>`, which the hook passes through. `CONDUIT_REQUEST_LABEL` labels cards.

- The owner's manual sessions on another machine (CW-20261202-0029): `conduit.gateway.forward` sends gate events,
  harness writes and created paths to the hub (`POST /api/gateway/ingest`, scope `conduit.ingest`, `manual/` seats
  only) through `conduit sync`, which also pulls the Registry snapshot. Records keep their node and never feed
  the hub's own provenance. `CONDUIT_AGENT` labels the agent (`human-driven:<harness>`); `gate-report` marks manual seats.
  `quick_approvals` files a critical command's approval and refuses at once (an approved re-run goes through
  `conduit await`); an unreachable Gatecrasher refuses within `gatecrasher.timeout`. `registry.max_age`,
  `conduit hook merge|unmerge` (keeps everything else in the file, with a backup) and `--boundary auto` for Codex.

- Shell provenance: files created by redirects, `tee`, `touch`, `mkdir`, `cp`/`mv`/`install`/`ln` destinations,
  `git clone`/`worktree add` and a lone `mktemp` are recorded per agent and run (`created_paths`), so Gatecrasher's
  `own-*` rules can match. `conduit hook install claude` adds `PostToolUse` on `Bash` and the write-provenance hooks.

- Compound lines are judged per segment: a critical statement among others is refused without an approval request,
  with a reply naming what to run separately. A per-session approval budget (`max_approvals`, default 3 per 30 minutes).
- Approval requests carry `constraints.context` (`conduit.context/1-draft`): seat, role, workspace, paths and refs
  touched, and provenance from Conduit's history. The first submit is stored and resubmitted unchanged.
- Sandboxes see toolchains read-only and share a writable cache (GOCACHE, GOMODCACHE via an offline-first GOPROXY,
  npm cache). Codex approvals answer immediately and resume on re-run. Migration 00004.

- **CLI gateway** (docs/gateway.md). `conduit hook claude|codex|gemini|antigravity` decides each harness shell call at its
  PreToolUse hook. Ground calls are allowed and recorded. Elevated calls are rewritten to `conduit run --gateway` in the
  sandbox their tier needs. Critical calls wait for the owner's approval through Gatecrasher. Deny never runs. Every hooked
  call is a gate event. Internal errors fail closed (exit 2). `conduit hook install` prints each harness's config.
- Registry-backed effects. Segments carry their Registry identity (`tool:cli/<signature>`, a port of
  `contracts.CLISignature`). Reviewed classifications whose definition hash matches replace the built-in table rating; flag
  raises and the deny floor stand; proposals are recorded, never applied. `conduit serve` refreshes the snapshot every minute
  (`conduit registry refresh|status`).
- `tool_observation/1` aggregates back to the Registry (`registry.observe`, `conduit registry observe [-dry-run]`). Counts and
  flag names only; sandbox violations become `writes_file` and `network` signals.
- Gatecrasher approvals for critical gateway runs (kind `command_run`), with the owner's signed decision verified before a
  run moves. `conduit await <run>` resumes a wait.
- macOS: darwin builds, process identity through `kern.proc.pid`, and Anthropic's sandbox-runtime (`srt`) as the sandbox
  backend (`conduit.gateway.sandbox.backend`). CI runs the suite on macOS with srt required.
- `conduit run -gateway`, `-wait` and `-shape N` (head and tail, with a pointer to the stored output). `conduit gate` runs
  the gateway dry. `conduit effects export` exports the built-in tables as a Registry prior. MCP `exec_check` and `exec_run`
  take `gateway: true`.
- Assist seams (CW-20261201-0030): `gateway.Advisor` returns advice with a severity, and `gateway.Deliverer` delivers it on
  any channel; the hook reply is the default.
- Schema: migration 00002 adds `gate_events`, `attempts.violations` and `runs.gate_approval`.


- Relocate source with history to hollis-skunkworks/conduit, retain independent CI/artifact builds, and defer module identity and live deployment adoption.

The live instance was cut over to this build on 2026-11-13 (`docs/cutover-plan.md`, section 14).

### Changed

- Conduit runs on the Substrate framework: identity module (offline `identity setup`, API keys, sessions), auth guard in
  enforce mode, database module (one goose migration), MCP module, `httphost`. Print-only commands start no file-opening
  module and create nothing; a data directory holding only the old database is refused.
- The data directory is a new layout (`conduit.db`); `conduit migrate-legacy --from OLD.db` copies every row and blob and
  proves the copy. Migrated runs are inert history.
- The API moves from `/v1` to `/api`; scopes become `conduit.read`, `conduit.read.all`, `conduit.run`, `conduit.approve`,
  `conduit.admin`; flags and environment variables become keys in the `SUBSTRATE_CONFIG` file.

### Removed

- Approval by terminal prompt, `-yes`, `-shadow`, local `reject` and `conduit token`: approving is a signed-in person's act
  (`conduit approve|reject --server URL --user NAME <run>`; the password is read from the terminal only).
- Old sha256 tokens (kept as history, never honoured), OpenTelemetry, `-unix` and `-unsafe-bind`.

## v0.0.1 - 2026-10-25

First tagged release. Pre-1.0: interfaces can change between 0.x versions.

### Security

- Require Go 1.26.10 for GO-2026-6809 (crypto/x509); no behavior change.
### Fixed

- Guard terminal descriptor conversions and retain unsigned parser offsets
  until bounds validation, satisfying the pinned CI security linter.
- Isolated the Caster integration test from existing local stores and remote profiles.

### Changed

- Published in the public `hollis-labs/tools` monorepo with preserved history,
  MIT licensing, portable setup examples and per-module Go checks.
- Updated the Go module and install path to `github.com/hollis-labs/tools/conduit`.

### Added

- Initial scaffold.
- `cmdparse`: shell command parsing into segments, wrappers, effect classes; `sh -c`, `ssh`, `xargs` unwrapped to a depth cap.
- `policy`: Deny > Ask > Allow over parsed segments, fail closed; rules file with sandbox obligations.
- `cmdrun`: process-group exec, timeout and tree kill, credential-scrubbed env, redaction, error classes, bubblewrap sandbox profiles (`ro`, `workspace`, `workspace-net`, `protect`).
- Output stored through caster (local fallback); CommandRun and attempts in SQLite.
- CLI: `parse`, `check`, `run`, `ls`, `show`, `recall`, `pick`, `init bash|zsh`, `pending`, `approve`, `reject`, `cancel`, `runbooks`, `token`, `mcp`, `serve`.
- Fuzzy history picker and embedded shell integration.
- Approval flow with expiry and self-approval refusal; named runbooks with validated, per-word-quoted parameters.
- MCP stdio server (no approval tool) and a scoped, token-authenticated HTTP API.
- Terminal-safe rendering of everything submitted text can reach (approval preview, listings, picker, recall).
- Panic containment (now `core/panics` from libs): panics contained at every boundary (goroutines, HTTP, MCP, CLI, parser, policy, executor) with refs, persisted redacted records, `conduit panics`, exit 70; parser and policy fail closed on a panic.
- Run liveness (heartbeat, owner and process-group identity by pid + start time), `conduit reap`, daemon reaper, graceful shutdown drain.
- `exec.read.own` scope; own-only visibility for MCP agents; secrets redacted in command text in views.
- Adopted the shared libs (`core/panics`, `security/redact`, pinned to a main pseudo-version): removed `internal/safe` and `internal/redact`; `httpguard.Handler` replaces the local HTTP recovery middleware; stored output and transport views are redacted by the shared `Redactor` (marker is now `[REDACTED]`, no typed markers); env-name scrubbing uses `redact.SensitiveName` plus conduit's stricter rules. `go` directive 1.26.9 (libs' version).
- Fixed: a bare wrapper with nothing to wrap (`env`, `env -i`) was opaque and asked; it is now the command itself.
- MCP: working directory confined (`-allow-dir`, `-allow-any-dir`), `-see-all` opt-out for own-only visibility, concurrent tool calls; runbook timeouts are ceilings; shared directory resolver with the HTTP API.
- Classifier hardened after independent review: compound redirects, path-qualified commands, env prefixes, strict wrapper options, flag-driven exec; `FuzzParse` and `FuzzDecide`.

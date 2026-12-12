# The CLI gateway

Every shell command an agent runs goes through one checkpoint. The checkpoint works out what the
command is and what it does, then lets it run, confines it in a sandbox, or holds it for the
owner's approval. It records the outcome and reports aggregates back to the Registry. The checkpoint is
the harness's own pre-tool hook. Conduit is what decides and records. The sandbox is the real boundary.

```
agent ─ Bash / exec_command / run_shell_command / run_command
          │  PreToolUse hook: conduit hook <harness>
          ▼
   parse (mvdan/sh) → Registry overlay → gateway policy → tier
          │
   ground    allow as written, record
   elevated  rewrite to `conduit run --gateway --sandbox <profile> -c '<cmd>'`, confined and recorded
   critical  rewrite to `conduit run --gateway --wait 9m ...`: a Gatecrasher approval for the owner, then run
   deny      refuse; never runs
```

## Boundaries: whose sandbox confines a command

Each harness runs under one boundary. Sandboxes are never nested: a harness sandbox forbids the user namespaces bwrap
needs, and Conduit's records must not be writable from inside an agent's sandbox.

- **Conduit boundary** (Claude Code, Antigravity): elevated commands are rewritten to `conduit run --gateway` and run in a
  Conduit sandbox (bwrap on Linux, srt on macOS).
- **Harness boundary** (Codex: `conduit hook codex --boundary harness`; owner decision 2026-12-01): Codex's own sandbox
  confines every command, and Conduit decides, records and routes approvals. The hook runs outside Codex's sandbox, so it
  records gate events and holds a critical command in the hook until the owner's verified Gatecrasher decision, then lets
  Codex run it unchanged (the run is `delegated`). A PostToolUse hook records each call's outcome: exit code and failure,
  never output. If the wait ends first, the command is refused with the approval id, and running the same command again
  resumes the same approval. Elevated commands are allowed as written; gate events record their sandbox as
  `harness:codex`.
- **Codex approvals never block.** A blocked tool call looks hung and Codex cancels it. So the hook files the approval (or
  finds the existing one), waits at most 2 seconds for a decision already made, and otherwise refuses with "sent to the owner
  as apr_…; run the same command again". A re-run picks up the decision.

## For agents

- **Use your shell tool as usual.** Ground commands run unchanged. Elevated commands come back rewritten so they run inside
  `conduit run`. You will see the rewrite, and the extra context says which sandbox the command ran in.
- **If a sandboxed command fails on a write outside your workspace, or on the network, the sandbox refused it.** Say so; do not
  work around it, for example with another interpreter or a different path. The refusal is recorded.
- **A critical command waits for the owner.** The call blocks for up to 9 minutes while the owner decides in Gatecrasher, then
  the command runs or is refused. If the wait ends first, `conduit await <run>` resumes it. The run id is printed.
- **A denied command never runs, in any form.** Don't retry variants of it. Ask the owner.
- **To run something deliberately through Conduit,** use `conduit run --gateway -c '<cmd>'`, or the MCP tools `exec_check`
  (dry run) and `exec_run`. Use `conduit gate '<cmd>'` to see the tier before you run.
- Output comes back as usual. `conduit run -shape 80` prints only the head and tail and points at the full stored output
  (`conduit recall <run>`). Stored output is redacted.

## Tiers

The tier is the most severe of the command's segments. Pipelines, `&&` chains, `sh -c`, `ssh`, `xargs` and substitutions are
unwrapped first, so every segment counts.

| Segment | Tier | Action |
|---|---|---|
| read / none, nothing risky | ground | allow |
| write, exec, unknown program, unparseable or opaque construct, env/flag/path risks | elevated | sandbox `workspace` |
| network (or a network command made destructive, such as `git push --force`) | elevated / critical | sandbox `workspace-net` |
| destructive (including spend), `sudo`, or a Registry classification that writes secrets | critical | approve |
| an operator `ask` rule in the gateway policy | critical | approve |
| the built-in deny floor (`rm -rf /`, `curl … \| sh`, `dd of=/dev/…`, `mkfs`, …) or a `deny` rule | — | deny |

- **Tiers come from effects** (owner decision 2026-12-01, CW-20261201-0037). The Registry's `approval_tier` says who may
  approve a classification; it is recorded with each decision but never sets the runtime tier. Read-only is ground even when
  reviewed as critical. A matched Registry flag rule counts through the effect it sets: a destructive rule makes it critical,
  an exec rule makes it elevated.
- **Sandbox choice.** The profile is the least confining one the command needs: `ro` for reads that must be confined,
  `workspace` for writes, `workspace-net` when any segment talks to the network. An operator rule's `sandbox:` can only make
  it stricter.
- **Compound lines are judged per segment.** A line is split into top-level statements on `;`, `&&` and `||`; a pipeline
  stays one statement. If a critical statement shares a line with others, the line is refused without running anything and
  without asking anyone. The reply names the statement that needs approval and tells the agent to run the rest on its own,
  so read-only work never waits on the owner.
- **How sandbox needs combine.** A line runs unconfined only when every segment is unconfined on its own terms: a known
  local read (ground by its own effect, with no risk flag) or a command an owner rule allows with `sandbox: none` (for
  example `git fetch` and `gh` on the owner's laptop). One segment that needs confinement (a write, a build, an unknown
  program, an unattested construct) confines the whole line, because a sandbox cannot be lifted for one segment of a
  shell line. The owner-rule segments are then named in the reply ("run alone"), so the agent can run them as their own
  command instead of watching them fail in the sandbox. One permissive segment never unconfines the others.
- **Attested loops and `export`.** `for NAME in WORDS; do …; done` is walked once per word, with `$NAME` bound to it, when
  every word is static text that the shell would neither split nor expand (no whitespace, globs or braces; at most 16
  words) and the body never rebinds `NAME` (no assignment, `read`, `eval`, `source`, `declare`, `printf -v`, inner loop
  over the same name, function or arithmetic). Each iteration is judged as it will run, so the hard floor sees
  `rm -rf /` in `for d in build /; do rm -rf $d; done`. Any other loop stays opaque (elevated, confined).
  `export NAME=static …` is attested as an assignment; a name that changes how programs run (`GOFLAGS`, `PATH`, `GIT_*`,
  …) keeps the env-sensitive risk.
- **Dynamic arguments.** A runtime-expanded word is a `dynamic-arg` risk (it could be an option). A word that starts with
  static text that is not an option (`"=== $d"`, `EXIT=$?`) or with a long option carrying its value
  (`--grep="$(…)"`) cannot become another option and carries no such risk.
- **Approval budget.** One harness session may send at most `max_approvals` distinct commands for approval in 30 minutes
  (default 3). A repeat of the same command resumes its approval and does not count. Past the budget, critical commands are
  refused with a reason and nothing is sent.

## Effects from the Registry

The gateway labels each segment with its Registry CLI identity, `tool:cli/<signature>` (for example `tool:cli/git/push`). It
uses the same rule as the Registry's `contracts.CLISignature`, ported and pinned by a parity test. Flags are never identities;
they are classification rules.

Conduit reads `/v1/snapshot` the way mcp-gateway does:
- `conduit serve` refreshes the snapshot every minute, all or nothing, and writes `registry-cli.json` (0600) to the data
  directory. Hooks read that file; `conduit registry refresh` does the same once.
- A classification applies only when it was **reviewed** for the definition the record has now: `review.definition_hash`
  must equal SHA-256 of the RFC 8785 form of `payload.definition.cli`.
- A snapshot older than 10 minutes is stale and is not applied.

| Registry state | Effect used |
|---|---|
| reviewed, hash matches, unconditional | the Registry's effect replaces the table's rating of the binary and subcommand. A raise Conduit made from flags, redirects or scripts (`--force`, `sed -i`, `> file`) is kept if it is higher. A matching `flags_any` rule can only raise it. |
| reviewed, hash matches, input-dependent (`input_dependent` or flag rules) | the reviewed effect is the worst case over all arguments, so Conduit's per-invocation rating decides for a binary it knows (`git branch -a` reads, `git branch -D` deletes); the Registry's effect fills in for binaries Conduit doesn't know, and matched flag rules raise it. |
| proposed only | Conduit's tables. The proposal is recorded, not applied: it is a suggestion for review. |
| hash mismatch, archived, stale, no snapshot | Conduit's tables |
| no record (`unknown`) | Conduit's tables. The tool is listed in the gate event's `unknown`, and an unknown program is elevated (sandboxed). |

The built-in deny floor is decided on the parsed structure, never on effects, so no Registry entry can loosen it.
`conduit effects export` prints Conduit's tables as a Registry prior: identities, the mapping below and the flag rules.

| Conduit | classification/2 |
|---|---|
| none / read | `read_only:true`, `effect:read` |
| write | `effect:write`, `destructive:false` |
| network | `effect:network`, `open_world:true`, `egress:external` |
| exec | `effect:exec`, `executes_code:true` |
| destructive | `effect:destructive`, `destructive:true` (spend is rated destructive) |
| unknown | abstained: the pessimistic default |

## Observations

With `registry.observe: true`, `conduit serve` sends one `tool_observation/1` per tool every 15 minutes, with `source:
conduit-gateway` and a rolling 7-day window. Each one carries only these aggregates:

- calls, errors, sessions, first and last seen;
- harness tool names, harnesses and agents;
- flag **names**;
- signals. A sandbox write violation counts as `writes_file`, a network violation as `network`, and `sudo` as `privileged`.

Argument values, output and command text never leave Conduit. With `observe_gateway_fields: true`, a `gateway` block adds the
verdict, tier, sandbox, violation and exit-class counts; turn it on only once the Registry accepts it. `conduit registry
observe -dry-run` prints exactly what would be sent.

The Registry accepts `tool_observe` only from a configured principal, and only for tools it has a record of. Unknown tools
are reported in the publication result until the Registry registers drafts for them (see Limits).

## Record mode (`critical: record`)

`conduit.gateway.critical: record` runs critical commands instead of holding them for the owner (owner decision,
overnight 2026-12-05). A critical command keeps its tier (`critical`) and the sandbox its tier chose, is recorded as a
gate event whose reasons carry `critical-recorded`, and a `conduit run --gateway` of it is approved, not pending. No
approval budget applies and no compound line is split. Only the hard floor never runs: the built-in denies (`rm -rf /`,
`mkfs`, `dd` to a device, `curl | sh`), deleting or overwriting anything under `/srv/data/backups` or
`~/.local/share/fleet/releases`, force and mirror pushes, direct pushes to `main`/`master`/`release`, `gh repo delete`
and `gh release delete`, plus the policy file's deny rules. Under `sandbox.dev_profile`, Keychain and codesigning
commands stay approval-gated through Gatecrasher. `approve` stays the default.

Read-only `gh` verbs (`view`, `list`, `status`, `diff`, `checks` of `pr`, `issue`, `repo`, `run`, `release`, `workflow`)
are rated read by the built-in tables, and that rating stands over a Registry classification of the whole command group
(the Registry rates `tool:cli/gh/repo` by its worst case, `gh repo delete`).

## Approvals (critical tier)

**Request context for the policy engine** (`request-context/v1`, the shape the Gatecrasher policy-engine builder proposed
and Conduit agreed on CW-20261201-0037). Every `command_run` carries it in `requested.constraints.context` until
Gatecrasher ships its top-level `context` field. It is covered by the request digest.
- `run_id`, `session_id`, `agent` `{id, seat, harness, role}` (seat and role from the planted `CONDUIT_SEAT` and
  `CONDUIT_ROLE`; the agent id is the seat, or `harness:session` when none), `cwd`;
- `workspace` `{root, repo, branch, worktree, worktree_owner_run}`;
- `segments[]`: `{tool_id, effects[], flags[] (names only), paths[], resources[], paths_complete, matched_rules[]}`:
  - each path is `{path, op: read|write|delete|exec, area: tmp|scratch|worktree|workspace|other, created_by?}`. Paths are
    absolute and resolved; a path only known at run time is `""`, which never satisfies an ownership rule;
  - each resource is a branch or worktree `{kind, id, op, created_by?}`;
  - `paths_complete` is true only when Conduit lists every path the segment writes or deletes: its tool's file operands
    are modeled (rm, mv, cp, touch, mkdir, tee, sed -i, chmod, git clone/worktree add, echo/printf/cat redirects) or it only
    reads, no path is only known at run time, and the directory relative paths resolve against is known. Conduit follows
    `cd`/`pushd` through a line (`cd /tmp/x && rm a` names `/tmp/x/a`); after a cd it cannot follow, relative paths are `""`.
    Any other tool that writes (python, make, npm, ...) is `false`;
  - `matched_rules` are the Registry rule ids matched on the segment (`[]` for none);
- `created_by` `{agent, run_id, at}` on a path is set only when Conduit **saw the agent create it** (shell provenance,
  below) or the agent's own harness write tool created it. On a branch it is set when the agent's gate events show it
  created the branch (`switch -c`, `checkout -b`, `branch <name>`). The most specific record decides: the path itself,
  else the nearest directory above it that has one, and of those the latest creation; it counts only if that creation
  was the requesting agent's;
- `evidence[]` (pointers Gatecrasher verifies itself) is empty for now.

The first submit's exact request is stored with the run, so a resumed approval resubmits it unchanged.

A critical run is stored as `pending` and submitted to Gatecrasher, so all approvals stay in one queue:

- `POST /api/gate/v1/approvals` with kind `command_run`, tier `critical`, source `conduit`.
- The request asks for audience `conduit`, scope `conduit.run`, and constraints holding the run id, the command's SHA-256,
  cwd, effect and tools.
- The purpose is the redacted command and the reasons.

Conduit long-polls `/await`, then verifies the decision before moving the run:

- the Ed25519 JWS against `/api/gate/v1/jwks.json`, with audience `conduit`;
- the request id, digest and tier;
- that the decider is the configured owner, as a human. A narrowed decision is refused.
- or, only for a rule listed in `gateway.gatecrasher.accept_policies`, a live policy decision: decider kind `policy`, sub
  `policy:<rule>@<version>`, with the signed `policy` explanation naming that rule and the owner's graduation (the approval
  id of his `policy-graduation` decision). The list ships empty: a rule is added only after the owner graduated it in
  Gatecrasher. A run a policy approved records `approved_by: policy:<rule>@<version>`.

Only then does the run move to `approved` (`approval: gatecrasher:<id>`, `approved_by: <owner sub>`). The gateway policy is
re-checked before it executes. Conduit's own `conduit approve` (password, terminal only) remains for non-gateway runs.

## Monitoring (`conduit gate-report`)

`conduit gate-report [-since 24h] [-json]` summarizes the gateway per seat over the window: harnesses and sessions, the verdict mix (allow, sandbox, approve, deny, split), each approval sent to the owner with its run state, approval-budget hits, policy denies, calls whose outcome failed, sandbox refusals and fail-closed hook answers. It reads the gate events in Conduit's own database; commands appear redacted.

**Hook failures.** `conduit hook` appends each failure to `hook-failures.jsonl` in the data directory. It keeps the time,
harness, seat, agent, kind, class and a short reason, never the command. There are two kinds:
- `fail_closed`: the call was blocked because the hook could not decide (bad input, a database or Registry error).
- `record_error`: a post-tool outcome or a write could not be recorded; the call itself went on.

`conduit serve` (every minute), `conduit sync` and `gate-report` import the log into the `hook_failures` table, once per
entry. A forwarding machine sends its failures with its other records, and the report shows fail-closed answers and hook
errors per seat. Failures that happen before Conduit starts (the binary missing, a harness timeout killing the hook) are
only visible in the harness's own log.

## Reporting views (pull sources)

Three views in Conduit's database are the stable interface for reporting pulls (the shared pipeline's `sqlite` sources).
They carry aggregate-safe columns only: no command text, no directories, no argument values, no reasons.

| View | One row per | Columns |
|---|---|---|
| `report_gate_events` | gateway decision (local and forwarded) | `id`, `at`, `updated_at`, `node`, `seat`, `role`, `harness`, `agent`, `harness_tool`, `action`, `tier`, `effect`, `sandbox`, `tools` (JSON identities), `unknown`, `run_id`, `run_state`, `approval_id`, `outcome_failed`, `outcome_exit_code`, `outcome_unknown`, `violations` (JSON counts) |
| `report_gateway_approvals` | approval sent to Gatecrasher (critical, Keychain, sandbox escalation) | `approval_id`, `run_id`, `gate_event_id`, `at`, `updated_at`, `node`, `seat`, `agent`, `harness`, `tier`, `effect`, `sandbox`, `run_state` |
| `report_hook_failures` | hook failure | `id`, `at`, `updated_at`, `node`, `seat`, `agent`, `harness`, `kind`, `class` |

- `at` and `updated_at` are UTC, `YYYY-MM-DDTHH:MM:SS.sssZ`, so they sort as text.
- `updated_at` moves whenever a row's outcome, run state or approval changes. It is kept by triggers on `gate_events`,
  `runs` and `hook_failures`.
- To pull: use the cursor `(updated_at, id)` and upsert by `id`, or by `approval_id` for approvals.
- Open the database read-only: `file:<data dir>/conduit.db?mode=ro`. It is in WAL mode, and Conduit and its hooks keep
  writing to it.

## Install

### Configuration (`SUBSTRATE_CONFIG`)

```yaml
conduit:
  gateway:
    policy_file: /srv/agent/.config/conduit/gateway-policy.yaml   # missing = the baseline (no rules)
    critical: approve          # approve | record | ask (Claude Code only) | deny
    approval_wait: 9m
    registry:
      url: https://registry.example.org
      token_file: /srv/agent/.config/conduit/registry.token     # registry.read (+ tool_observe to publish)
      observe: true
    gatecrasher:
      url: https://gatecrasher.example.org
      key_file: /srv/agent/.config/conduit/gatecrasher.key      # gatecrasher.approval.submit + .read
      source: conduit
      owner_sub: <the owner's registry id>
    sandbox:
      backend: ""              # go-sandbox (Linux default) | srt (macOS default)
      network_allow: [github.com, "*.github.com", proxy.golang.org]   # srt only
```

### Hooks

`conduit hook install <harness> -env SUBSTRATE_CONFIG=... -env CONDUIT_DATA_DIR=...` prints the exact block to merge into
the harness's configuration.

| Harness | Where | Event / matcher | Fails closed by | `ask` |
|---|---|---|---|---|
| Claude Code | `settings.json` hooks (fleet: `/etc/claude-code/managed-settings.json` or `/Library/Application Support/ClaudeCode/managed-settings.json`, with `allowManagedHooksOnly`) | `PreToolUse` / `Bash`, and `PostToolUse` / `Bash` (outcomes, shell provenance; never blocks) | `"onFailure": "block"`, plus exit 2 on any internal error | yes |
| Codex | `hooks.json` in `CODEX_HOME` (fleet: `/etc/codex`, `requirements.toml` `allow_managed_hooks_only`) | `PreToolUse` / `^(Bash\|exec_command\|shell\|local_shell)$` | exit 2 on any internal error. Codex itself fails open on a hook crash or timeout | no: a critical command is rewritten to wait for Gatecrasher, or denied |
| Gemini CLI | `settings.json` (fleet: `/etc/gemini-cli/settings.json`) | `BeforeTool` / `run_shell_command` | exit 2 | no |
| Antigravity (`agy`) | `.agents/hooks.json` in the working directory (git or not), or `~/.gemini/config/` | `PreToolUse` and `PostToolUse` / `run_command` | natively: verified live, a hook crash, invalid JSON, exit 2 or timeout all block the call | yes, but not used |

**Shell provenance (CW-20261202-0029).** Files a shell command creates are recorded as created by the agent and run,
so Gatecrasher's `own-*` rules can match. Conduit is conservative:

- **What it looks at:** output redirect targets (`>`, `>>`, `&>`), `tee`, `touch`, `mkdir` (with `-p`, the missing
  parents too), the destinations of `cp`, `mv`, `install` (`-d`: every operand) and `ln`, `git clone` and
  `git worktree add`, and the path a lone `mktemp` printed. Paths known only at run time (`$VAR`, globs, an unfollowed
  `cd`) are never claimed.
- **Before:** at PreToolUse the hook records which of those paths do not exist (`gate_events.pre_absent`). A path that
  exists then is never claimed, even if the command overwrites or appends to it.
- **After:** the paths that exist once the command **succeeded** are recorded (`created_paths`), when the post-tool
  event arrives (Claude Code `PostToolUse` on `Bash`; Codex `PostToolUse`, whose exit status Conduit reads from the
  session transcript the event names, because Codex 0.173 sends only the output text; Antigravity `PostToolUse` on
  `run_command`) and when a `conduit run` that came from a gate event finishes with exit 0.
- **Records nothing:** a denied or split call, a failed or interrupted call, a call whose harness reported no exit status,
  a sandbox refusal, and a write a sandbox kept away from the host (a private `/tmp`).
- **`mktemp`:** only when the whole line is one `mktemp` and its output was captured (the Claude Code `stdout`, the Codex
  `Output:` text, a `conduit run`), and the printed path exists and was modified within 5 seconds. `d=$(mktemp -d)` is
  not captured; a later `touch "$d/x"` is dynamic too, so such files stay unknown.
- **Sandbox write log:** neither bwrap nor srt reports the writes it allowed (srt logs only refusals), so there is none
  to read. If a backend gains one, it would feed the same table.
- **Limits:** a path another process creates between PreToolUse and PostToolUse is credited to the command. A directory
  the agent created covers what is inside it.

**Write provenance (post-tool, never blocks).** `conduit hook <harness> --writes` on the harness's own file-writing tools
records which agent created, changed or deleted which file, so `created_by` covers files an agent wrote without a shell
command. It reads paths and the create/change signal only, never file contents, and always exits 0 without output that
changes the call (Antigravity gets `{}`).

| Harness | Event / matcher | Created when |
|---|---|---|
| Claude Code | `PostToolUse` / `Write\|Edit\|MultiEdit\|NotebookEdit` | the Write result says `type: create` |
| Codex | `PostToolUse` / `^apply_patch$` | the patch says `*** Add File` (or `*** Move to`) |
| Antigravity | `PostToolUse` / `write_file`, `edit_file`, `delete_file` (agy 1.x; older builds `write_to_file`, `replace_file_content`, `multi_replace_file_content`) | never claimed (no create signal); recorded as a change |

A file another tool changed later keeps its creator; an edited file has none.

Planted agents get the hook from the planter (agent-system `bin/render.py`, a profile's `conduit_gateway` setting). For your
own sessions, merge the printed block into your user settings yourself.

## The owner's manual sessions on another machine

The owner's own `claude`, `codex` and `agy` sessions on his Mac (home-laptop, by hand or through `agent-boot`) go through the
same hooks as the worker seats. "The hub" below is the machine that runs the seats, Conduit's service and Gatecrasher (owner approval 2026-12-02, CW-20261202-0029). The difference is where the records live:
the Mac decides and records locally, then forwards everything to the Conduit on the hub, so `conduit gate-report` and
Gatecrasher's policy engine there see it.

| | Worker seat (on the hub) | Manual session on the Mac |
|---|---|---|
| Seat / agent | the planted seat | `CONDUIT_SEAT=manual/home-laptop`, `CONDUIT_AGENT=human-driven:<harness>` (`claude-code`, `codex`, `antigravity`) |
| Decides and records | `conduit hook` into the hub's database | `conduit hook` into the Mac's database (`~/.local/share/conduit-gateway`), forwarded by `conduit sync` |
| Elevated | sandboxed (bwrap) | sandboxed (srt, `@anthropic-ai/sandbox-runtime@0.0.83`) |
| Critical | waits in the call (Codex: quick) | **quick approvals**: filed in the hub's Gatecrasher, refused at once with the approval id; run the same command again after the decision |
| Registry | snapshot refreshed every minute | the hub's snapshot, pulled by `conduit sync`; applies for 24 h (`registry.max_age`) |

`gate-report` lists the seat as `manual/home-laptop (owner's manual sessions)`, with the forwarding machine and the calls
per agent. Forwarded records are kept with their node and never count for the hub's own provenance: their paths are on
the Mac.

### Configuration on the Mac

`~/.config/conduit/conduit.yaml` (`SUBSTRATE_CONFIG`):

```yaml
conduit:
  blobs: local                     # run output in the data directory (the default store is not set up on a Mac)
  gateway:
    critical: approve
    quick_approvals: true          # file the approval, wait approval_hold for the decision, else answer "pending"
    approval_hold: 45s             # within the harness's hook timeout (600 s); Codex always 2 s
    max_active: 50                 # runs one principal holds pending, approved or running at once
    approval_ttl: 15m              # pending runs expire after this; approved runs not executed within it expire too
    registry:
      max_age: 24h                 # keep applying the last pulled snapshot while the hub is away
    gatecrasher:
      url: https://gatecrasher.example.org
      key_file: /Users/<you>/.config/conduit/gatecrasher.key   # a dedicated producer key (source conduit), never the owner key
      source: conduit
      owner_sub: human:chrispian
      timeout: 8s                  # an unreachable Gatecrasher refuses the critical command within this
    forward:
      url: https://conduit.example.org
      key_file: /Users/<you>/.config/conduit/ingest.key        # a Conduit API key with only conduit.ingest
      node: home-laptop
      timeout: 10s
    sandbox:
      backend: srt
      srt_path: /Users/<you>/.config/conduit/bin/srt           # wrapper: node + the pinned sandbox-runtime
      network_allow: [github.com, "*.github.com", "*.githubusercontent.com", proxy.golang.org, sum.golang.org, registry.npmjs.org, pypi.org, files.pythonhosted.org]
      allow_trustd: true           # Go verifies TLS only through trustd; needed for module and toolchain downloads in "dev"
      dev_profile: true            # elevated commands run in "dev"; Keychain and codesigning commands need approval
      dev_write: [/Users/<you>/dev/workspaces, /tmp, /private/tmp, $TMPDIR, ~/.gemini/antigravity-cli/brain, ~/.claude/tmp, ~/.codex/tmp, ~/.cache, ~/.npm, ~/go/pkg, ~/Library/Caches]
      dev_ssh_hosts: [<fleet hub>, <its tailnet IP>]   # ssh to these runs outside the sandbox; other ssh stays confined
      escalate: true               # a sandbox refusal files an approval to re-run with the narrowest wider profile
```

### The dev profile and sandbox escalation (manual sessions only)

Worker seats keep `workspace` / `workspace-net`. With `sandbox.dev_profile`, the owner's dev sessions get:

| Profile | Writes | Network | Also | How it is reached |
|---|---|---|---|---|
| `dev` | workspace, scratch, the shared Go/npm caches, plus `dev_write` (the owner's workspaces and repos, `/tmp` and `$TMPDIR`, harness scratch such as `~/.gemini/antigravity-cli/brain`, toolchain caches), plus, for each linked git worktree at or up to two levels under the workspace or a `dev_write` path, its gitdir in the main clone (`<repo>/.git/worktrees/<name>`) and the main clone's `objects`, `refs` and `logs`; never the main clone's `config` or `hooks`, the harness settings and hook files, `~/.config/conduit`, LaunchAgents or `~/.ssh` | the allowlist plus Go toolchain and module hosts (golang.org, go.dev, dl.google.com), Node and Yarn | **localhost socket bind**; **Unix sockets inside the run's own scratch directory**, which is its `TMPDIR` (`/tmp/c<6 hex>` on macOS, short enough for socket paths); reads `~/.ssh/known_hosts` and `~/.ssh/config` (never the keys); `GOTOOLCHAIN` is not forced to `local`, so a `go.mod` toolchain line downloads | every elevated command, no approval |
| `dev-keychain` | as `dev` | as `dev` | the login Keychain is readable (`~/Library/Keychains`), so codesigning identities resolve | **only through the owner's approval** |
| none | everything | everything | | only through the owner's approval |

- **Still unreadable in `dev`:** private keys and everything else in `~/.ssh`, `~/.config/gh` (`hosts.yml` can hold a
  token), the Keychain, Conduit's own config and keys (`~/.config/conduit`), and the other secret paths (`~/.aws`,
  `~/.gnupg`, `~/.netrc`, …). git over ssh and `gh` cannot work in any srt profile (ssh has no direct route out and gh's
  token is in the Keychain); they run under owner rules with `sandbox: none` instead, alone or with reads (see "How
  sandbox needs combine").
- **Linked worktrees** are recognized only when the main clone registered them (its `worktrees/<name>/gitdir` points back
  at the worktree's `.git`), so a `.git` file planted in a writable directory cannot claim another repository.
- **Git control files stay read-only in every writable srt profile** (`workspace`, `workspace-net`, `dev`, `dev-keychain`).
  A confined command may commit, branch, stash and gc, but it may not change what git later *runs*: the hooks, the
  repository config (`core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, filters, …), `commondir` and
  `config.worktree` (which redirect git to another repository's config and hooks), a linked worktree's `.git` file, a
  configured `core.hooksPath` directory (e.g. `.husky`) and the global one from `~/.gitconfig`. An owner-rule git command
  (`git push`, `git fetch`) runs outside the sandbox, so a hook planted from inside would run unconfined.
  - Repositories at, or up to two levels under, the workspace and each `dev_write` path, and the one containing the run's
    directory, get literal denies; srt also refuses to rename or remove their ancestors, so `mv .git .x` cannot step
    around them. Each root also gets the same names as patterns (`<root>/**/.git/hooks/**`, …) for repositories created
    later or deeper. srt's own built-in protection covers only the subtree of the run's directory.
  - Temporary roots (`/tmp`, `$TMPDIR`, the run's scratch, the shared cache) are left alone: tests `git init` there.
  - Trade-off: `git config`, `git remote add`, `git branch -u` and `git init`/`clone` inside a protected root are refused in
    the sandbox; run them on their own (`git clone` has an owner rule) or let the escalation ask the owner.
  - Unconfined git under an owner rule is not rewritten (no `-c core.hooksPath=/dev/null`): that would disable the owner's
    own hooks (pre-commit, husky) and still leave the other config-driven programs; keeping the files out of reach covers both.
- **A gateway run does not inherit Conduit's own configuration.** The rewrite sets `SUBSTRATE_CONFIG` and
  `CONDUIT_DATA_DIR` for `conduit run`; the command it runs starts without them, so a program built on the same
  framework does not try to boot with Conduit's (unreadable) `conduit.yaml`.
- **ssh to fleet hosts** (`dev_ssh_hosts`): a line that is ssh to a listed host, plus reads, runs outside the sandbox, because ssh
  needs `~/.ssh` and direct connections. The remote command is still judged, so the deny floor reaches through ssh. ssh to
  any other host stays confined, and its refusal escalates.
- **Live sessions pick changes up at once.** Each hook call is a new `conduit` process that reads `conduit.yaml` and runs the
  installed binary, so no session needs restarting after a config or binary change. Only the hook command lines in the harness
  settings are read once, when a session starts.
- **Keychain and codesigning are always approval-gated.** `codesign`, `productsign`, `pkgbuild`, `productbuild`, `notarytool`,
  `stapler`, `security` (except `verify-cert`/`cms`) and `xcrun notarytool|stapler|altool|codesign` are critical. The approval
  runs the command in `dev-keychain`. No rule or default ever selects `dev-keychain` or no sandbox.
- **Sandbox refusals become approval requests** (`sandbox.escalate`). When a confined run fails because the sandbox refused
  something, Conduit files a Gatecrasher approval to re-run exactly that command, in that directory, with the narrowest wider
  profile. Keychain reads also count, even when the command exited 0, because a build would otherwise sign ad hoc.
  - **Choosing the profile:** a Keychain refusal gets `dev-keychain`. A network refusal under `workspace` gets `dev`. Any other
    refusal (writes outside the workspace, other hosts, system services) runs with no sandbox.
  - **What the card shows:** the refusals, what the re-run would allow, and which sandbox it runs in.
  - **What the agent is told:** "An approval to re-run it with … is pending with the owner: Gatecrasher apr_…, run …. To wait
    for the decision and run it, use `conduit await <run>`."
  - **Gating:** the hook lets that exact `conduit await` through, and it runs only an owner-approved run, in the sandbox it was
    approved with. A denied command is never escalated, and the hard floor is re-checked before the run.
  - **Repeats and budget:** a repeat resumes the same approval. Escalations count toward the session's approval budget, and
    each one is recorded as a gate event (action approve).
- `CONDUIT_REQUEST_LABEL` (in the harness environment) puts a label at the top of every approval card, for tests.

On the hub: the Conduit API answers on `https://conduit.example.org` (Caddy, tailnet only, and only
`/api/gateway/*` is routed). `POST /api/gateway/ingest` and `GET /api/gateway/registry-snapshot` need the scope
`conduit.ingest`. Ingest keeps only records whose seat starts with `manual/`, so a forwarding machine cannot pose as a
planted seat. Any other record is refused on its own and listed in the answer (`refused`: kind, id, seat, reason); the
rest of the batch is kept. The forwarding machine does not send such records at all: a hook run by hand without
`CONDUIT_SEAT` records a seatless event, which `conduit sync` holds back and prints as `held gate <id>: ... kept here
only` (also with `-q`). Held and refused records stay in the machine's own database; only their outbox entries go. The
Gatecrasher key is listed under `approvals.producers` as `conduit`.

### Install

1. **Back up** everything that changes to `~/.config/conduit/backups/<date>/` (`conduit hook merge -backup-dir` does this
   for the settings files).
2. **Binary and sandbox:** a darwin/arm64 `conduit` at `~/.config/conduit/bin/conduit` (not on PATH, so it shadows
   nothing). `npm install --prefix ~/.config/conduit/srt @anthropic-ai/sandbox-runtime@0.0.83`, plus the `srt` wrapper
   that runs it with an absolute `node`.
3. **Credentials:** `gatecrasher.key` and `ingest.key`, both 0600, created on the hub for this machine only.
4. **Hooks**, merged into the existing files (the owner's own hooks and settings stay; `merge` twice changes nothing):

   | Harness | File | Hooks |
   |---|---|---|
   | Claude Code, by hand | `~/.claude/settings.json` | PreToolUse `Bash` (fail closed), PostToolUse `Bash` and the write tools |
   | Codex, by hand and `agent-boot` shared mode | `~/.codex/hooks.json`, trusted in `~/.codex/config.toml` | PreToolUse/PostToolUse on the shell tools (`--boundary auto`), PostToolUse `apply_patch` |
   | Antigravity, by hand | `~/.gemini/config/hooks.json` (`conduit-gateway`) | PreToolUse/PostToolUse `run_command`, PostToolUse on the write tools |
   | `agent-boot` sessions | the session's own files: `claude-settings.json`, `codex-home/hooks.json`, `.agents/hooks.json` | the same, merged by `~/.config/conduit/agent-boot-hooks.sh` on every boot and resume |

   `agent-boot` bypasses user-level hooks on purpose (Claude `--setting-sources project,local`, Codex its own
   `CODEX_HOME`, agy a private `HOME`), so it calls that script after it renders each session's settings.

   ```sh
   C=~/.config/conduit/bin/conduit; B=~/.config/conduit/backups/$(date +%F)
   ENV="-env SUBSTRATE_CONFIG=$HOME/.config/conduit/conduit.yaml -env CONDUIT_DATA_DIR=$HOME/.local/share/conduit-gateway -env CONDUIT_SEAT=manual/home-laptop"
   $C hook merge claude -file ~/.claude/settings.json -backup-dir $B $ENV -env CONDUIT_AGENT=human-driven:claude-code
   $C hook merge codex -file ~/.codex/hooks.json -backup-dir $B -boundary auto $ENV -env CONDUIT_AGENT=human-driven:codex
   $C hook merge antigravity -file ~/.gemini/config/hooks.json -backup-dir $B $ENV -env CONDUIT_AGENT=human-driven:antigravity
   ```
5. **Codex boundary:** `--boundary auto` uses Codex's own sandbox when Codex runs sandboxed (an interactive `codex`) and
   Conduit's srt sandbox when Codex runs with full access (`agent-boot`: `--dangerously-bypass-approvals-and-sandbox`, or
   `--sandbox danger-full-access` / a profile with `sandbox_mode = "danger-full-access"`). It reads the codex command
   line above the hook (the hook's parent process). The hook input's `permission_mode` is not used: it describes
   approvals, and `codex exec -s workspace-write` sends `bypassPermissions` too.
6. **Forwarding:** a LaunchAgent (`~/Library/LaunchAgents/cloud.nanite.conduit-sync.plist`) runs `conduit sync -q`
   every 60 seconds. `conduit sync` by hand shows what is queued.

### The approval round trip (quick approvals)

1. A critical command (or a Keychain command under `dev_profile`) is filed with Gatecrasher. The hook then waits for the
   decision inside the call for up to `approval_hold`: 45 s on the Mac; always 2 s for Codex, which cancels calls that look
   hung. If the owner approves in that time, the call goes ahead.
2. Otherwise the hook answers **APPROVAL PENDING**. The answer gives the approval and run ids, says the command has not
   run, and tells the agent how to go on:
   - re-run exactly the same command in the same directory once the owner approves; or
   - run `conduit await <run>` to wait up to 9 minutes and then run it.
   It also tells the agent not to change or split the command.
3. **Redemption:** a re-run of the identical command (same text, same directory) by the same agent finds the approved run
   and runs it once, under the approved profile. The same agent means the same `CONDUIT_AGENT`, else the same seat, else
   the same session. This works from any of that agent's sessions, within the approval TTL. For Codex, Codex runs it in
   its sandbox. A run that is done is never redeemed again. Another agent files its own approval.
   A command the owner **denied** answers "DENIED" on every identical re-run within the TTL. It never runs, and it never asks
   again.
4. **Sync:** `conduit sync` also settles pending runs whose approvals were decided, so the report shows the outcome.

### When the hub is unreachable

The hooks never call the hub for ground or elevated commands, so a session never waits on the network for them.

- **Local evaluation keeps working:** the parser, the built-in tables, the gateway policy and the last pulled Registry
  snapshot (for 24 hours; after that the built-in tables decide).
- **Ground** commands run, and **elevated** commands run in the srt sandbox, as usual.
- **Critical** commands are refused within the Gatecrasher timeout (8 s) with: "Gatecrasher on the hub cannot be
  reached right now, so it was not run. While the hub is unreachable, critical commands are refused; ground commands
  run and elevated ones run in the sandbox." Nothing is queued for approval.
- **Records** stay in the Mac's database and outbox; the next successful `conduit sync` sends them, with their outcomes
  and the runs' final states. The sync itself is bounded by `forward.timeout`.

### Uninstall and rollback

```sh
C=~/.config/conduit/bin/conduit
$C hook unmerge claude -file ~/.claude/settings.json -backup-dir ~/.config/conduit/backups/uninstall
$C hook unmerge codex -file ~/.codex/hooks.json -backup-dir ~/.config/conduit/backups/uninstall
$C hook unmerge antigravity -file ~/.gemini/config/hooks.json -backup-dir ~/.config/conduit/backups/uninstall
launchctl bootout gui/$(id -u)/cloud.nanite.conduit-sync; rm ~/Library/LaunchAgents/cloud.nanite.conduit-sync.plist
rm ~/.config/conduit/agent-boot-hooks.sh      # agent-boot then plants sessions without Conduit
```

`unmerge` removes only Conduit's hook groups (commands that run `conduit hook`). To roll a file back to exactly what it
was, copy its backup from `~/.config/conduit/backups/<date>/` over it. The Codex trust entries Conduit added to
`~/.codex/config.toml` are harmless without the hooks; restore the backup to remove them. Run `conduit sync` once more
before deleting `~/.local/share/conduit-gateway`, so nothing queued is lost. On the hub, revoke the two keys (the
Gatecrasher producer entry and the Conduit API key).

## Sandboxes

| Profile | Linux (bubblewrap, go-sandbox) | macOS (srt, @anthropic-ai/sandbox-runtime) |
|---|---|---|
| `ro` | system and cwd read-only, private scratch, no network | writes only to a private scratch directory, no network |
| `workspace` | system read-only, cwd writable, home hidden, no network | writes to cwd and scratch; credential directories unreadable; no network |
| `workspace-net` | as workspace, plus the network (no domain filter) | as workspace, plus the `network_allow` domains only |
| `dev` | as `workspace-net` (bwrap has no domain filter) | as workspace-net, plus the Go/Node toolchain hosts, localhost bind and Go's checksum cache (`~/go/pkg/sumdb`); no forced `GOTOOLCHAIN=local` (manual dev sessions only) |
| `dev-keychain` | as `workspace-net` | as `dev`, with the login Keychain readable; only after the owner's approval |
| `protect` | the whole host, Conduit's state read-only, network | home, cwd and temporary directories writable, Conduit's state not writable, `network_allow` |

**The shared cache under srt.** The cache lives in Conduit's data directory, which srt profiles read-deny; Conduit
re-opens it with srt's `allowRead`, so toolchains read back what they cached.

**Toolchains and caches.** bwrap hides the home directory, so the usual toolchain locations that exist are bound
read-only into every confined profile: `~/.local/go`, `~/.local/node`, `~/go/bin`, `~/go/pkg/mod`, `~/.cargo`, `~/.rustup`
and `/usr/local/go` (`sandbox.read_paths` overrides the list). Confined commands share a writable cache
(`<data dir>/sandbox-cache`, `sandbox.cache_dir`):
- `GOCACHE`, `GOMODCACHE` (filled from the host's download cache through a `file://` `GOPROXY` first, so builds work
  offline in `workspace`), `npm_config_cache` and `XDG_CACHE_HOME`;
- `GOTOOLCHAIN=local`.

Binding paths under `$HOME` gives the sandbox a throwaway home skeleton: a write to `~` inside a sandbox succeeds there but
is discarded; it never reaches the host. Credentials (`~/.ssh` and the rest of home) stay invisible.

**Violations.** On macOS, srt tags every kernel denial of a run with a per-run tag, and Conduit adds a nonce so the tag is
unique. After a failed run, Conduit reads that run's denials from the unified log (`log show`), and each line names the
operation:

- `file-read*` counts as `fs_read`;
- `file-write*` counts as `fs_write`;
- `network*` counts as `network`;
- anything else counts as `other`.

Elsewhere, or when the log has no lines, Conduit estimates from the error output: a read-only file system is `fs_write`, a
DNS or connection refusal is `network`, and "operation not permitted" or "permission denied" is `fs_denied`. The error does
not say read or write, so Conduit does not guess. Treat estimates as a lower bound.

**TLS inside srt (macOS).** srt keeps macOS's `trustd` service unreachable, because srt documents it as an exfiltration
path. Clients that verify certificates through the Security framework therefore fail inside the sandbox. Conduit builds a
CA bundle from the system root keychains and `/etc/ssl/cert.pem`, caches it under the user cache directory, and exports it
to file-based TLS clients (curl, Python, Node, git, pip, cargo) through the standard trust variables, so HTTPS to allowed
domains verifies. The allowlist still applies. Node's fetch also gets `NODE_USE_ENV_PROXY=1`, because without srt's proxy it
cannot even resolve names. Go binaries verify only through the Security framework; they need `sandbox.allow_trustd: true`,
which turns on srt's `enableWeakerNetworkIsolation` for the network profiles only. It is off by default.

Measured on the GitHub macOS runner (srt 0.0.83), HTTPS to an allowed domain:

| Client | srt alone | `/etc/ssl/cert.pem` | Conduit's root bundle | trustd allowed |
|---|---|---|---|---|
| `/usr/bin/curl` | fails | fails | works | fails |
| Python urllib | works | — | works | — |
| git | fails | — | works (`GIT_SSL_CAINFO`) | — |
| Go | fails | fails (ignored) | fails (ignored) | works |

## Code mode (Nanite), later

The execution API that code mode can call is the one agents already use:

- `exec_check` (decide only): returns the parse, verdict and reasons;
- `exec_run`, submitted with gateway semantics, `exec_wait` and `exec_output` (bounded, redacted, labelled untrusted);
- over HTTP, `POST /api/exec` with an API key holding `conduit.run`.

Every call gets the same tier, sandbox, recording and Gatecrasher path as a hooked call. A code-mode backend should submit
each command as its own run, so the per-command tier and sandbox apply, rather than wrapping a whole script in one run.

## Assist layer (CW-20261201-0030), seams only

- **One decision point.** `gateway.Advisor` returns `Advice{Rule, Severity, Message, Rewrite}`. A rewrite is opt-in per rule,
  applies only if the rewritten command is decided no worse than the original, and is recorded and shown to the agent.
  Rule data is meant to live outside the code, next to the Registry classifications.
- **Channel-neutral feedback.** Every message is a `Feedback{Rule, Severity, Message}`. A `gateway.Deliverer` (for
  example messaging or a steer) takes what it can; the rest goes into the hook reply as the deny reason or
  `additionalContext`.
- **Shaped output.** `conduit run -shape N` prints the head and tail and points at the stored raw output.

## Limits

- Hooks see the command the agent asked for, not what it does. The sandbox is the boundary. A command that is allowed (ground)
  runs unconfined; anything it starts in the background, or a script written earlier and run by a read-looking command, is
  beyond the hook. Kernel-level bypass auditing is a follow-up (CW-20261201-0028).
- Native shells cannot all be switched off. Claude Code can deny `Bash` outright, which leaves only `exec_run`. Antigravity can
  too: verified live, `permissions.deny: ["command(*)"]` blocks `run_command`. That also blocks the hook's rewritten
  commands, so on a gateway seat the hook itself is the checkpoint, and it fails closed. Codex and Gemini CLI have no
  confirmed off switch.
- **Antigravity and SSH sessions.** agy skips its keyring login whenever `SSH_CONNECTION`, `SSH_CLIENT` or `SSH_TTY`
  is set, and falls back to interactive OAuth, so `agy -p` "asks for authentication" over ssh even though the owner is
  logged in. For automation launched over ssh (canaries, tests), run
  `env -u SSH_CONNECTION -u SSH_CLIENT -u SSH_TTY -u SSH_AUTH_SOCK agy ...`. Planted seats launch from the systemd seat host
  without these variables and are unaffected. Neither the planter nor Conduit's agy hook depends on the SSH environment:
  the hook runs as agy's child with whatever environment agy has.
- Antigravity hook input carries plain strings (verified live). The adapter also accepts JSON-encoded values, as seen in
  conversation logs.
- A manual machine's fail-closed hook answers (`hook-failures.jsonl`) stay on that machine; `gate-report` on the hub
  does not show them.
- Codex fails open if a hook crashes or times out. Codex also skips untrusted user hooks silently, which the planter's
  `codex-hook-trust` covers.
- Registry argument `pattern` rules are not evaluated yet. A rule with an argument condition never applies, so it cannot loosen
  anything.
- A Registry classification is bound to the record's definition hash, not to the local binary's help output.

## Run slots

Each principal may hold `max_active` runs (default 50) that are pending approval, approved and not yet run, or
running. Before a new run is counted, Conduit expires pending runs older than `approval_ttl` and approved runs not
executed within it, so dead runs never hold a slot, whether or not `conduit serve` (and its reaper) is running.

To see and clear slots by hand, also at the limit:

```
conduit runs active                  # id, state, age, principal, command
conduit runs purge --stale           # pending/approved runs older than 10m (--older-than to change)
conduit runs purge --all-pending
conduit runs purge <run> [<run>...]
```

A purged run moves to `cancelled` with `approval: purged:<who>`. A running run is stopped with `conduit cancel <run>`.

### In Gatecrasher (every gateway, hook-only ones too)

Every gateway with `gateway.gatecrasher` configured reports the runs holding its slots to Gatecrasher, which shows
them per node and principal under **Active runs** and lets the owner purge one run, a principal's stale runs or all of
its pending runs. Nothing listens on the gateway, so no new daemon, port or key is needed:

- **Channel:** `POST /api/gate/v1/runslots/report` with the producer key Conduit already holds
  (`gatecrasher.approval.submit`). The body is the node's active runs (id, principal, state, created time, the command
  redacted and shortened to 300 characters, as approval cards carry it), `max_active`, `approval_ttl` and the results
  of the purge orders it applied; the answer is the purge orders waiting for this node.
- **When:** a forwarding machine (the Mac) reports at the end of every `conduit sync` (its 60 s timer); `conduit serve`
  reports every minute. A view is at most a minute old, and a purge is applied on the next report, then reported back
  in the same sync.
- **Who and when:** an order carries the Gatecrasher user who asked, and the run records `approval:
  purged:gatecrasher:<user>`. Gatecrasher keeps each order with its requester, time and result. Orders name whole run
  ids; a prefix is refused.
- **Node:** `gateway.gatecrasher.node`, else `gateway.forward.node`, else the host name. Gatecrasher binds a node to
  the producer key that first reported it, and gives that node's orders only to that key.
- An unreachable Gatecrasher only skips the report (`conduit sync` prints `run slots: <error>`); nothing else waits on it.

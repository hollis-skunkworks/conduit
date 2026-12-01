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
| destructive, `sudo`, a Registry-reviewed critical classification (other than "executes code" alone) | critical | approve |
| an operator `ask` rule in the gateway policy | critical | approve |
| the built-in deny floor (`rm -rf /`, `curl … \| sh`, `dd of=/dev/…`, `mkfs`, …) or a `deny` rule | — | deny |

- **Sandbox choice.** The profile is the least confining one the command needs: `ro` for reads that must be confined,
  `workspace` for writes, `workspace-net` when any segment talks to the network. An operator rule's `sandbox:` can only make
  it stricter.
- **Registry "critical" because the tool executes code** (`go test`, `make`, `python script.py`): runs as elevated in a mandatory
  sandbox, because the sandbox bounds the code it runs. A Registry tier that is critical for destructive effects, spend or
  secret writes stays critical.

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
| reviewed, hash matches | the Registry's effect replaces the table's rating of the binary and subcommand. A raise Conduit made from flags, redirects or scripts (`--force`, `sed -i`, `> file`) is kept if it is higher. A matching `flags_any` rule can only raise it. |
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

## Approvals (critical tier)

A critical run is stored as `pending` and submitted to Gatecrasher, so all approvals stay in one queue:

- `POST /api/gate/v1/approvals` with kind `command_run`, tier `critical`, source `conduit`.
- The request asks for audience `conduit`, scope `conduit.run`, and constraints holding the run id, the command's SHA-256,
  cwd, effect and tools.
- The purpose is the redacted command and the reasons.

Conduit long-polls `/await`, then verifies the decision before moving the run:

- the Ed25519 JWS against `/api/gate/v1/jwks.json`, with audience `conduit`;
- the request id, digest and tier;
- that the decider is the configured owner, as a human. A narrowed decision is refused.

Only then does the run move to `approved` (`approval: gatecrasher:<id>`, `approved_by: <owner sub>`). The gateway policy is
re-checked before it executes. Conduit's own `conduit approve` (password, terminal only) remains for non-gateway runs.

## Install

### Configuration (`SUBSTRATE_CONFIG`)

```yaml
conduit:
  gateway:
    policy_file: /srv/agent/.config/conduit/gateway-policy.yaml   # missing = the baseline (no rules)
    critical: approve          # approve | ask (Claude Code only) | deny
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
| Claude Code | `settings.json` hooks (fleet: `/etc/claude-code/managed-settings.json` or `/Library/Application Support/ClaudeCode/managed-settings.json`, with `allowManagedHooksOnly`) | `PreToolUse` / `Bash` | `"onFailure": "block"`, plus exit 2 on any internal error | yes |
| Codex | `hooks.json` in `CODEX_HOME` (fleet: `/etc/codex`, `requirements.toml` `allow_managed_hooks_only`) | `PreToolUse` / `^(Bash\|exec_command\|shell\|local_shell)$` | exit 2 on any internal error. Codex itself fails open on a hook crash or timeout | no: a critical command is rewritten to wait for Gatecrasher, or denied |
| Gemini CLI | `settings.json` (fleet: `/etc/gemini-cli/settings.json`) | `BeforeTool` / `run_shell_command` | exit 2 | no |
| Antigravity (`agy`) | `hooks.json` in `~/.gemini/config/` or a workspace `.agents/` | `PreToolUse` / `run_command` | exit 2 (failure behaviour otherwise undocumented) | yes, but not used |

Planted agents get the hook from the planter (agent-system `bin/render.py`, a profile's `conduit_gateway` setting). For your
own sessions, merge the printed block into your user settings yourself.

## Sandboxes

| Profile | Linux (bubblewrap, go-sandbox) | macOS (srt, @anthropic-ai/sandbox-runtime) |
|---|---|---|
| `ro` | system and cwd read-only, private scratch, no network | writes only to a private scratch directory, no network |
| `workspace` | system read-only, cwd writable, home hidden, no network | writes to cwd and scratch; credential directories unreadable; no network |
| `workspace-net` | as workspace, plus the network (no domain filter) | as workspace, plus the `network_allow` domains only |
| `protect` | the whole host, Conduit's state read-only, network | home, cwd and temporary directories writable, Conduit's state not writable, `network_allow` |

Neither backend reports violations directly. Conduit infers them per attempt from the failed command's error output: a
read-only file system or "operation not permitted" counts as a write, "permission denied" as a read, a DNS or connection
refusal as network. Treat the counts as a lower bound.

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
- Native shells cannot all be switched off. Claude Code can deny `Bash` outright, which leaves only `exec_run`. Codex, Gemini CLI
  and Antigravity have no confirmed way to remove their shell tool, so the hook is the checkpoint there.
- Antigravity hook argument values may arrive JSON-encoded. The adapter accepts both forms and answers in the same one.
- Registry argument `pattern` rules are not evaluated yet. A rule with an argument condition never applies, so it cannot loosen
  anything.
- A Registry classification is bound to the record's definition hash, not to the local binary's help output.

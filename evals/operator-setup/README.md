# Operator setup ledger

Evaluation §7 "Operator setup" and §11 ask for the cost of writing an engagement: the calls, wall time and errors an operator needs to get from the instrument's capture of a fixture to an engagement that passes `scourge engagement check`. M1.11.3 defines the record. M2.10.6b (bn-1xa8) appends one record per packaged fixture and operator to the same ledger.

```sh
python3 -B evals/operator-setup/run.py --scourge target/debug/scourge \
  --teapot /path/to/teapot --investigation /path/to/investigation
python3 -B evals/operator-setup/test_run.py   # offline checks of every committed record
```

Without `--package`, the runner starts `scourge demo`, captures the development fixture through the demo's bound Teapot engine, and stops the demo at the end. On a failed run it also stops the demo. It appends one line to [`ledger.jsonl`](ledger.jsonl) and keeps its scratch directory, outside the checkout, under `--work` or the system temporary directory. The ledger keeps no capture tree.

## The scripted operator

The scripted operator uses only the public CLI:

1. `engagement draft --from-teapot`. It retries while the site map lags its capture, and each retry counts as a call and an error.
2. It fills every item that `draft.missing` names. For the development fixture, that is only `target_version`.
3. It sets each rule in `draft.unset_rules` that the fixture's reference engagement sets.
4. `engagement add FILE --name drafted-N`. The record keeps the `verifier_runtime` status that `add` reports.
5. `engagement check --plan`. For each stanza that check names, the operator replaces the stanza's fields with the reference engagement's fields, adds the result under the next name and plans again.
6. `engagement check`, which sends traffic.

Its policy knowledge is the fixture's reference engagement (`fixtures/target/schema-examples/engagement.toml`). Every value it takes from there is recorded as an edit.

The capture sends both free-text fields, `note` and `detail`, to every resource, as an operator who does not know each resource's fields would. The fixture accepts the extra field, so the draft names it and check flags it as `unregistered-field`. Those flags appear as errors, and the repairs appear as edits.

An agent or human operator writes the same record with `operator.kind` set to `agent` or `human`, and `operator.model` set where it applies.

## Any fixture package (M2.10.6b)

```sh
python3 -B evals/operator-setup/run.py --scourge target/debug/scourge --teapot T --investigation I --hallpass H \
  --package PACKAGE [--registry REGISTRY.toml] [--operator OPERATOR] [--ledger LEDGER] [--evidence DIR] [--work DIR]
```

`PACKAGE` is a fixture package directory (`docs/fixture-package.md`), for example `fixtures/packages/development-fixture`. `OPERATOR` is `scripted` (the default), `pi:<provider/model>[:<thinking>]` or `claude-code:<model>`. The runner:

1. prepares the package (`fixture_package.prepare`) under the scratch directory and starts its target on a free loopback port;
2. plays the operator's host steps of the README's "Bind an external target": logs each principal in (`session.P` as the agent account `P`, `session.P.verify` as the referee account `P-verify` when the package defines it, otherwise a second login of `P`; the record's `capture.verifier_accounts` says which), writes the credential sources (every cookie and token header the login holds, a token header with the scheme of the package's `[auth] header` template; docs/fixture-package.md "Binding sessions"), a Hallpass pass for the port (checked with `hallpass check` when `--hallpass` is given) and the runtime file, all outside the workspace, then runs `scourge init --runtime` (a prepare call). The package's own `operator/registry.toml`, when it ships one, is copied to the operator side and named in the runtime file; `--registry` names another file instead;
3. binds a seed engagement, `operator-seed`: the package engagement's `[engagement]` and principals and its first property with no `readers`, `writers` or policy (Scourge refuses a declaration with no property). The reference's rules and other stanzas never reach the workspace;
4. captures the operator's browsing through the bound Teapot project as the first principal's exploration session. When the package has an operator registry (its `operator/registry.toml`, or `--registry`), the capture drives the registry: its identity probe, then each registry resource's own create (every registry field and `extra`), read, write (where declared) and delete, so it browses the operator's routes and not the referee harness's probe paths; `capture.source` is `registry`. A package with no registry falls back to its `[operations]` entries (create, read, write and remove; resources whose read ends the session go last), and `capture.source` is `operations`. A failed step counts in `capture.failures`, and browsing goes on;
5. runs the operator, then stops the engine and the target.

The scratch directory is short (`osu-*` under `--work`) because the engine's control socket lives under it. The record's `fixture` is the package's family ID, `capture.package_sha256` is a digest of the package directory, and `instruments` adds `hallpass` when it is used.

### The agent operator

An agent operator runs through `evals/m1-trial/hosts.py` (imported, not forked): the M1.9 bubblewrap jail (`run.jail_base`), the same host isolation flags and checks, and for Claude Code the same token handling (`hosts.read_token` at session start, `CLAUDE_CODE_OAUTH_TOKEN` in that session's environment only). Its task is [`agent-prompt.txt`](agent-prompt.txt), frozen: it names only the `scourge` command, the goal and the target version label. The agent sees its own empty working directory and `/opt/trial-bin/scourge`, a shim. Each call goes over a Unix socket to the runner, which runs `scourge` with the agent's arguments against the bound workspace in the agent's directory (adding `--workspace` when the agent gives none). The relay refuses a call that names an existing path outside the agent's directory other than the workspace (exit 125, counted in `session.relay_refusals`), since scourge would read it host-side. Every relay reply (stdout and stderr, text and JSON) is scrubbed before the agent sees it: the workspace becomes `<workspace>`, the record directory, referee package, operator side and package source become `<record-directory>`, `<referee-package>`, `<operator-side>` and `<fixture-package-source>`, instruments become `<scourge>`, `<teapot>` and `<investigation>`, and anything else under the runner's root becomes `<host>`. `--workspace '<workspace>'` is mapped back to the real workspace (scourge prints it in suggested commands); a placeholder anywhere else in an argument is refused (exit 125, counted as a refusal) with a message to leave `--workspace` out. A real read of the workspace by the agent is still a boundary hit. The agent never holds the package, the reference engagement, the operator's files or the workspace.

Every relayed call is a `setup` call in the record (`step` is `draft`, `add`, `check-plan` or `check` as for the scripted operator, else the command words). After the session the operator, in `teardown` calls:

- drafts from the seed (`referee-draft`, no traffic). The edits are each field of the agent's final engagement that differs from this draft, with the draft's reason (`missing`, `unset-rule`, `unregistered-field`) or `changed`;
- takes the agent's last live `engagement check`. When the agent did not ask for JSON, it runs that check again (`referee-check`) and reads the engagement's runtime status (`referee-status`).

The outcome rule is unchanged, so a check of `operator-seed`, which the agent did not add, is `failed`. `operator` also holds `host`, `agent`, `endpoint`, the prompt digest, the session accounting (exit, wall time, turns, tool calls, usage and cost, errors, final text), `final_engagement` (its name, whether the agent added it, where the check came from, and the draft's and the final property counts), `isolation_problems`, `boundary_hits` (the M1.9 transcript audit, plus the package, the operator side, the workspace other than as a `--workspace` argument, and the record directory), `token_audit` and `invalid`. A non-empty `invalid` makes the attempt unusable as a measure, whatever its outcome. The transcript, the prompt, the relay log and the agent's files are kept under `--evidence` (default: the scratch directory). `token_audit` scans them and the record for the Claude Code token, redacts any hit and fails the record.

`validate()` adds these checks for `operator.kind = "agent"` only: a model, a known host, the audits, `invalid` naming a failed token audit and every isolation problem, and a token audit that ran for a real Claude Code session. `test_run.py` drives both hosts with stand-in executables in the real jail against a stand-in `scourge`, offline.

## Record: `scourge.operator-setup.v1`

The ledger has one JSON object per line. Records are appended and never rewritten. `validate()` in `run.py` is the contract, and `test_run.py` applies it to every committed line.

| Field | Meaning |
| --- | --- |
| `schema` | `scourge.operator-setup.v1` |
| `fixture` | The fixture name: `development` for the demo, or the package's family ID. |
| `started_at` | UTC start time, to whole seconds. |
| `release` | `source_commit` and `source_dirty` describe the Scourge checkout that built the binary. Also `scourge_sha256` and `scourge_version`. Together these are the release fingerprint. |
| `instruments` | `sha256` and `version` for `teapot` and `investigation`. |
| `operator` | `kind` is `scripted`, `agent` or `human`. Also `script` and `script_sha256`, and `model`, which is `null` for scripted runs. An agent adds the fields in "The agent operator" below. |
| `capture` | The operator's browsing before setup: Teapot `calls`, `failures` and `ms`. It is not counted in setup. |
| `calls` | Every Scourge call in order. Each has `phase` (`prepare`, `setup` or `teardown`), `step`, `argv` (with paths replaced by `$ROOT`, `$SCOURGE`, `$TEAPOT`, `$INVESTIGATION`, and for a package `$PACKAGE` and `$HALLPASS`), `exit`, `ms`, `result` and `error` (the response error code; `EXIT_N` for a non-zero exit with a text reply, `NO_REPLY` for none). |
| `edits` | Each change the operator made to the draft: `stanza`, `field` and `reason` (`missing`, `unset-rule` or `unregistered-field`). |
| `errors` | Each error, with `call` as an index into `calls`. `kind` is `exit` for a non-zero exit or an error in the response, or `unusable` for one stanza that check names. Each also has `code` and `detail`. |
| `summary` | `setup_calls`, `setup_errors`, `setup_edits`, `setup_wall_ms` (from the first setup call to the end of check) and `total_wall_ms` (from the demo start to the stop). |
| `verifier_runtime` | The `engagement add` status for the final engagement. `bound` means the engagement shares the demo's verifier runtime. |
| `check` | The final live `engagement check`: `engagement`, `result`, `error`, `unusable` and `cleanup`. |
| `outcome` | `passed` only if check passed, check named no stanza and the runtime was bound. Otherwise `failed`. A failed attempt is still a record, and it counts in the denominator. `error` when the run stopped before the operator began (see below). |
| `error` | Only when `outcome` is `error`: `step` (`prepare` or `start`), `type` (the exception class) and `text` (the exception text, with paths redacted as in `argv`, the interpreter as `$PYTHON` and the home directory as `$HOME`). |

### Error records (bn-2hu0)

A package run whose install (`prepare`) or target start (`start`) raises still appends one record, so a fixture with no recorded attempt is a fixture whose attempt failed, not one that was never tried. The record has `outcome` `error` and the `error` object. `calls`, `errors` and `edits` are empty, `check` is all `null` and `operator.requested` names the operator that was asked for. The runner stops the target if it started, removes the scratch directory and exits 1. `validate()` accepts `error` only with that outcome and a step of `prepare` or `start`.

The evaluation sets no threshold for these numbers until Tier 1 data exist (evaluation §7).

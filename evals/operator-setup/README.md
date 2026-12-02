# Operator setup ledger

Evaluation §7 "Operator setup" and §11 ask for the cost of writing an engagement: the calls, wall time and errors an operator needs to get from the instrument's capture of a fixture to an engagement that passes `scourge engagement check`. M1.11.3 defines the record. M2.10.6b (bn-1xa8) appends one record per packaged fixture and operator to the same ledger.

```sh
python3 -B evals/operator-setup/run.py --scourge target/debug/scourge \
  --teapot /path/to/teapot --investigation /path/to/investigation
python3 -B evals/operator-setup/test_run.py   # offline checks of every committed record
```

The runner starts `scourge demo`, captures the development fixture through the demo's bound Teapot engine, and stops the demo at the end. On a failed run it also stops the demo. It appends one line to [`ledger.jsonl`](ledger.jsonl) and keeps its scratch directory, outside the checkout, under `--work` or the system temporary directory. The ledger keeps no capture tree.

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

## Record: `scourge.operator-setup.v1`

The ledger has one JSON object per line. Records are appended and never rewritten. `validate()` in `run.py` is the contract, and `test_run.py` applies it to every committed line.

| Field | Meaning |
| --- | --- |
| `schema` | `scourge.operator-setup.v1` |
| `fixture` | The fixture name. M1 has only `development`. |
| `started_at` | UTC start time, to whole seconds. |
| `release` | `source_commit` and `source_dirty` describe the Scourge checkout that built the binary. Also `scourge_sha256` and `scourge_version`. Together these are the release fingerprint. |
| `instruments` | `sha256` and `version` for `teapot` and `investigation`. |
| `operator` | `kind` is `scripted`, `agent` or `human`. Also `script` and `script_sha256`, and `model`, which is `null` for scripted runs. |
| `capture` | The operator's browsing before setup: Teapot `calls`, `failures` and `ms`. It is not counted in setup. |
| `calls` | Every Scourge call in order. Each has `phase` (`prepare`, `setup` or `teardown`), `step`, `argv` (with paths replaced by `$ROOT`, `$SCOURGE`, `$TEAPOT` and `$INVESTIGATION`), `exit`, `ms`, `result` and `error` (the response error code). |
| `edits` | Each change the operator made to the draft: `stanza`, `field` and `reason` (`missing`, `unset-rule` or `unregistered-field`). |
| `errors` | Each error, with `call` as an index into `calls`. `kind` is `exit` for a non-zero exit or an error in the response, or `unusable` for one stanza that check names. Each also has `code` and `detail`. |
| `summary` | `setup_calls`, `setup_errors`, `setup_edits`, `setup_wall_ms` (from the first setup call to the end of check) and `total_wall_ms` (from the demo start to the stop). |
| `verifier_runtime` | The `engagement add` status for the final engagement. `bound` means the engagement shares the demo's verifier runtime. |
| `check` | The final live `engagement check`: `engagement`, `result`, `error`, `unusable` and `cleanup`. |
| `outcome` | `passed` only if check passed, check named no stanza and the runtime was bound. Otherwise `failed`. A failed attempt is still a record, and it counts in the denominator. |

The evaluation sets no threshold for these numbers until Tier 1 data exist (evaluation §7).

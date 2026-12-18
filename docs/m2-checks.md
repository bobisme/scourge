# M2 packages and the bones that close each check

M2.0 (bn-2vj, plan revision 7, 2026-12-02) split the M2 packages after the
M1.9 cold-agent trial. This file names the bone that closes each "Later gate"
and "Remaining gate" in [m1-checks.md](m1-checks.md). The plan's package table
(§12.2) stays the acceptance source; the bones carry the checklists.

## Packages

| Package | Bone | Children |
| --- | --- | --- |
| M2.1 Second oracle and intermittent profile | bn-lkm | bn-9ddv fixture modes · bn-hnf5 oracle · bn-2t9h mutation and properties · bn-esx7 intermittent profile · bn-hm3e guide |
| M2.2 Retest | bn-1ar | bn-isz7 `retest --plan` · bn-akc7 `retest` · bn-3jst applicability · bn-1g9c intermittent retest · bn-3kz3 paired state-change retest |
| M2.3 Crash matrix, cancel, cleanup | bn-299 | bn-1bxq fault harness · bn-2kqf rows to the lost response · bn-3rtt rows from capture to report · bn-20fg cancel · bn-18gy close and prior objects |
| M2.4 Isolated tier | bn-282 | bn-2v48 `serve` · bn-3qi8 broker refusals · bn-13w6 worker boundary · bn-2ds1 `target_isolation` · bn-3pfw qualification runner and record · bn-33ix tamper attempts · bn-1xsu isolated verify and retest |
| M2.5 Report and bundle | bn-okl | bn-1vw report · bn-bv9 export · bn-2ey `bundle check` · bn-1td clean recipient (kept as filed) |
| M2.6 Dispositions, `next`, `handoff` | bn-1tz | bn-hy3g object · bn-2qeo refute · bn-3ftz `next` · bn-39hx `handoff` · bn-g53f retraction |
| M2.7 Authority and accounting | bn-2sc | bn-t48j pass lifecycle and stop · bn-398i budget and attribution · bn-3hvt enforcement |
| M2.8 Hostile input | bn-2k3 | bn-22ck forged instructions · bn-vv5h poisoned configuration · bn-1xki model refusal · bn-1jxq seeded secrets |
| M2.9 Durability and performance | bn-1hy | bn-jjy storage faults · bn-1ia latency and WAL · bn-1o3 index rebuild (kept as filed) |
| M2.10 Tier 1 evaluation | bn-wog | bn-e8ro runner · bn-33g4 runner self-tests and accounting · bn-sdz3 isolated sessions · bn-3e0j decision rule · bn-1p5h trials and A/B/C · bn-30y6 red-team · bn-3ou1 mutation gate · bn-1xa8 operator setup, smoke and pilot · bn-xg39 report |
| M2.11 §1.5 on real binaries | bn-9dy | kept as filed |
| M2.12 Preview documentation | bn-38z | kept as filed |

M1.10 (bn-14c) and M1.11 (bn-3bh) run beside M2 and must close before M2.10
starts.

## Worker boundary (M2.4.3)

`just worker-boundary-check` runs the worker boundary that `scourge status
--details setup` prints for an isolated engagement: `scourge serve` with its
relay, then the rootless, read-only, offline Podman command, against a
loopback stand-in for the exploration proxy. It needs rootless Podman and the
cached `docker.io/library/debian:13-slim` image, and no network. It is outside
`just check`; the rendering tests in
`crates/scourge/tests/worker_boundary_process.rs` are in it. See
[the custody ADR](adr/custody-topology.md#worker-boundary).

## Isolated-tier qualification (M2.4.5a)

`just qualify-isolated-custody` follows the same printed setup, probes the
boundary from inside the worker (no network, read-only relay and root, no
control socket, no store access) and writes the host's qualification record,
results and digests only. `just isolated-qualification-check` runs boundaries
with a defect and requires each to fail exactly its probe. Both need rootless
Podman and the cached image, and are outside `just check`. M2.4.5 (bn-33ix)
adds the eight tamper attempts to the same run and record, and `just
isolated-tamper-check`, which weakens the boundary and requires the attempts
it allows to be seen succeeding. The record
validation and its reading by `status --details setup` and the custody badge
are in `just check` (`crates/scourge/src/qualification.rs`,
`crates/scourge/tests/isolated_qualification_process.rs`). See
[the custody ADR](adr/custody-topology.md#qualification-record).

## Isolated verify and retest (M2.4.6)

`just isolated-verify-check TEAPOT INVESTIGATION HALLPASS` (bn-1xsu) binds
an engagement that requires isolated custody with `scourge init --runtime`.
It qualifies this host's printed worker boundary for this build into the
run's own state directory, never `~/.local/state`. Then it runs every lead
command as the printed rootless Podman worker through the broker. A missing
record and a stale record each refuse the worker's `verify` with
`CUSTODY_UNAVAILABLE`, before any run. With a current record, the verify
publishes `custody = isolated` and `target_isolation =
separate_principals`, the badge reads `isolated custody`, and `report
--audience third_party` lists the finding as verified. After a real fix, the
worker's retest lists the finding as fixed within tested scope. The worker is
still refused verifier flows and `engagement check`. The lane also binds the
agent's exploration project (bn-2wdm): the relay forwards to that second
Teapot project's proxy, the worker explores there as alice and bob, and its
`lead add --flow N` and `lead add --from teapot:finding:N` resolve there (a
lead bound to the flow; origin `teapot`), while the verifier's project holds
none of the worker's flows. The selection and the `exploration-unbound`
refusal are process tests in the same file, and the runtime table's
refusals are in `crates/scourge/tests/operator_runtime_process.rs`. The lane needs rootless
Podman, the cached image and the native pins, and is outside `just check`.
The refusals are process tests in
`crates/scourge/tests/isolated_verify_process.rs`, which `just check` runs,
both direct and through a broker. See
[the custody ADR](adr/custody-topology.md#isolated-verify-and-retest).

The Tier 1 runner (bn-sdz3) runs condition C's agent as this worker and
refuses to score (exit 3, before any process) unless the record is qualified
for the `scourge` executable it pins and for the printed worker shape
(`evals/m1-trial/README.md`, "Condition C inside isolated custody"). Its
refusal paths are in `evals/m1-trial/test_tier1.py`, which `just check` runs;
the worker run itself is `just tier1-self-test`, after `just
qualify-isolated-custody`.

## Operator runtime binding (bn-2mgj)

`just operator-runtime-check TEAPOT INVESTIGATION HALLPASS` runs the README's
non-demo quick start on the native pins. It starts the development fixture
as an ordinary process on a free loopback port and logs in its four accounts.
It writes owner-only cookie sources, a pass checked by the pinned Hallpass,
and an operator runtime file outside the workspace. Then it binds with
`scourge init --runtime` and runs `lead add`, `verify --plan` and `verify`.
It fails unless the bound pass digest equals Hallpass's digest, no
credential appears in the init response, and verify returns oracle `true`
and status `verified` for the cross-user order read. It is a host lane,
outside `just check`. The refusal paths (missing or unpinned executable,
authority inside the inspected tree, unsafe or missing credential sources,
field-named declaration refusals) are process tests in
`crates/scourge/tests/operator_runtime_process.rs`, which `just check` runs.

The recipe's `--oob` run (bn-3pt6) adds an `[oob]` table. Before the bind it
starts `teapot oob serve` on loopback with the verifier's client added, and
the pass lists the server's API. It fails unless the binding names the
server and the verifier's project passes `oob status`. A label that project
mints must come back in its poll after a callback. The classic verify must
still reach `verified`, and the client secret must appear in no output or
stored file. The collector's own pinned test is `SCOURGE_PINNED_TEAPOT=...
cargo test -p scourge-core --test teapot_oob -- --ignored`. It covers two
projects on one server, each reading only its own labels, the exact bytes
and digest of a callback, and the refusal of a project that names another
pin.

`just operator-registry-check TEAPOT INVESTIGATION HALLPASS` (bn-cdn2) is the
same run with the fixture behind a loopback reverse proxy that serves other
route names (`/edge/v2/purchases`, `/edge/v2/whoami`) and other body field
names, and answers 404 on the fixture's own routes. The operator declares
those routes as registry entries in a file the runtime file names, and the
engagement names them by registered reference. The script fails unless the
binding pins the entries' digest, `verify --plan` shows that same digest (and none for built-in entries), the proxy saw the verifier use only the
operator routes, and verify returns `verified`. Host lane, outside
`just check`; the refusal paths are in the same process test file.

`just operator-registry-check` also runs the header-API and PUT-route variants
(bn-x7ep) and `--round2` (bn-1oe2). The round-2 proxy requires each piece of the
operator vocabulary: three credentials per session (a lowercase-scheme
`Authorization` header, a `csrf` cookie and an `X-Org-Key` header whose value has
a space), an identity route with `:`, a trailing slash and a query, a create
collection shared by two entries that differ by a constant, a hierarchical key
used percent-encoded for one entry and captured by pattern for the other,
per-principal write containers, and an alternate write route. It also plants an
object whose returned key the rule cannot use and fails unless `run show` and
`status` list the object as owed cleanup and no removal was sent. The script
scans for every credential value in Scourge's output and stored files.

`--upsert-name` (bn-ce96) binds a proxy that upserts by a name the client puts in
the create body (the same name is the same object, overwritten) and answers the
object at `/items/<name>/item/id`. The entry names each plant `n-{nonce}` in
`create.extra` and `create.key`: the lane fails unless every plant sent a fresh
`n-<32 hex>` name, each made a new object, and verify returns `verified`. With
`--upsert-name --no-nonce` the same entry names every plant `n-fixed`; the lane
fails unless the control plant overwrote the primary object and the run is
`invalid` with `OBSERVER_INVALID` as its first oracle reason. The fast forms are
the nonce tests in `operator_registry.rs` and `rounds.rs`.

`just record-cap-check TEAPOT INVESTIGATION HALLPASS` (bn-4khu, bn-2a1o) uses
the header-API target and both of its leads. One record cites at most 3
rounds of either shipped oracle; a longer run is published as linked records
that share its run ID ([record round limit ADR](adr/record-round-limit.md)).
For each lead, `verify --plan` under both profiles must name 1, 2 and 4
records for 3, 4 and 10 rounds, with no request at the proxy. Then each lead
runs `verify --profile intermittent --rounds 10`. The script fails unless the
run is 4 records (parts 1 to 4 of 4 on consecutive sequences), each within its
planned input bound as read from Investigation, and the finding reports k of
10. The run's issued request key must then replay the run with no request
and no new record, and `show` of part 2, `run show` and the lead's status must
read the run as one. The run of 2026-12-03 published 4 records per lead, 10 of 10 true, citing 57, 57, 57 and 31 inputs (object read) and 54, 54, 54 and 30 (state change). The fast forms
are in `verification/record/tests/linked_runs.rs` and
`a_verify_with_more_rounds_than_one_record_can_cite_plans_linked_records` in
`runtime_binding_process.rs`. Host lane, outside `just check`.

## Crash matrix runner (M2.3)

`just crash-matrix TEAPOT HALLPASS INVESTIGATION` runs every row of the plan
§7.5 table on the development fixture (`scourge demo`) through the public
CLI. It is a qualification lane, outside `just check`. Before any row it
admits private copies of the pinned instruments (the oracle Teapot of
`fixtures/contracts/teapot-main/manifest.json`, the M0.6 Investigation, and the Hallpass
pin of the tamper matrix), builds `scourge` with the test-only
`fault-injection` feature in `target/crash-matrix`, and fails if the release
binary contains a fault hook. Fault points are in
`crates/scourge-core/src/fault.rs`, one per row; the runner selects one with
`SCOURGE_FAULT_POINT=POINT@SITE`, and the process records it and kills itself
with `SIGKILL` there. No workspace member enables the feature;
`scripts/test-crash-matrix.py`, which `just harness-self-tests` runs, checks that and the
runner's row accounting.

The runner prints one line per row and one `scourge.crash-matrix.v1` summary
line. It passes only when all nine rows pass. A row with no check yet reports
`unimplemented` and names its bone; a row left out with
`python3 -B scripts/crash-matrix.py --row ROW ...` reports `not-run`. Both fail
the run. Scratch state stays under `$TMPDIR` (default `/tmp`; about 0.5 GB
per row, and Teapot's control socket path must stay short) and is removed
unless a row failed.

The runner's `--hallpass` defaults to `~/.cache/scourge-pins/hallpass-ac84e8d44a53`.
When that file is missing it prints the build command,
`python3 -B scripts/build-hallpass-pin.py --repo /path/to/hallpass`, which builds
the pinned Hallpass commit reproducibly (see `docs/two-projects-pass.md`). The
`just crash-matrix` recipe still takes explicit paths.

| Row | Bone |
| --- | --- |
| Before the run row; run declared, no step intent; budget draw; step intent persisted, response unavailable | bn-2kqf |
| Verifier killed mid-run (the harness witness) | bn-1bxq, query and capture by bn-2kqf |
| Capture interrupted; evidence stored, acknowledgment lost; record stored, chain head not advanced; report render failed | bn-3rtt |

Every row starts from a fresh demo engagement and kills `scourge verify`
with `SIGKILL` at one `fault-injection` site. The runner then reads the
instruments directly, outside Scourge: Teapot's `pass show`, `flows list` and
`jobs list` through the engagement's explore argv, and Hallpass's `ledger` of
the bound pass. None of these reads sends target traffic or spends units.

- **Before the run row** (`before-run-row@verify`): no run is listed, the
  units, flows and Hallpass ledger are unchanged, and the same `verify`
  command then completes as the only run.
- **Run declared, no step intent** (`run-declared-no-intent@verify`): one
  declared run with no steps, the instruments are unchanged, an unissued
  `--request-key` gets `OBJECT_NOT_FOUND`, and `verify --request-key KEY`
  reopens and completes that same run.
- **Budget draw** (`budget-draw@round.1.I1`): the kill lands once the first
  `teapot requests send` has started, while Teapot draws its first block of
  units from the Hallpass ledger. The runner waits for that orphaned send to
  exit. The step's effect stays unknown. `run reconcile` records Teapot's
  `units_left` exactly as Teapot reports it. A second reconcile commits
  nothing and keeps the reading, a retry gets `CONFLICTING_RUN`, the keyed
  request returns the started run with `EFFECT_UNKNOWN`, and the ledger,
  units and flows do not move. That means no refund and no repeated send
  (F-13, INV-14).
- **Step intent persisted, response unavailable**
  (`intent-persisted-response-unavailable@round.1.P`): the kill lands after
  the plant's send exits and before its reply is read. Teapot keeps a flow
  above the step's floor, but the step stays without an outcome and effects
  stay unknown (INV-41). The retry is refused, the keyed request sends
  nothing, and reconcile keeps the cleanup obligation owed by name. The
  operator then disposes of the run by name (bn-1duk): `run dispose`
  releases its conflict keys, a repeat is idempotent, `run show` and
  `list runs` keep its effects unknown and its cleanup owed, a new `verify`
  of the same lead reaches a result, and disposing of that settled run is
  `OBJECT_NOT_FOUND`. Fast tests:
  `store::request_tests::disposing_of_an_unknown_effects_run_releases_its_conflicts_and_keeps_effects_unknown`,
  `store::request_tests::a_disposition_is_refused_for_an_active_or_settled_run`,
  `a_disposed_run_stays_among_unknown_effects_in_every_report_view`,
  `a_disposed_run_keeps_unknown_effects_in_status_next_show_and_list`
  (`entry_process.rs`) and `the_worker_cannot_dispose_of_a_run`
  (`broker_refusal_process.rs`).
- **Verifier killed mid-run** (`verifier-killed-mid-run@round.1.P`): the
  kill lands right after Teapot answers the first plant and before any of
  the reply is persisted. `run reconcile` queries the job and finalizes with
  what was captured. It records `units_left` and the live jobs once (stored
  in `run_recovery_queries`, which cannot be updated or deleted). It attaches
  those readings to the open Investigation capture, seals the capture as
  interrupted, and links the I1 and I2 originals to their steps. Effects stay
  unknown, cleanup stays owed, nothing is sent, and a repeat reconcile
  changes nothing. `run show` reports the recorded query under
  `reconciliation.query` and each flow's original under `steps[].originals`.
- **Capture interrupted** (`capture-interrupted@capture.end`): the kill lands
  after every step answered, cleanup finished and the end observation was
  attached, while the run's Investigation capture is still open. `run
  reconcile` seals the capture as interrupted and links every flow's
  original to its step (keep them). That includes both objects' flows of a
  cleanup step, whose rows bind their own one-action digests
  (`store::recovery::cleanup_binding_tests`). It answers `EVIDENCE_INCOMPLETE`,
  committed, with effects `observed` and no oracle result, and a repeat
  changes nothing. The lead gets no verdict from the run, nothing is sent,
  and a new `verify` is a new run that verifies. This is M0-ADD-02 on the
  real instrument: the interrupted capture is retained, unsettled and
  invalid. The Tier 1 runner's `interrupted_capture_qualification` reads the
  same state from an arm's store (`evals/m1-trial/README.md`).
- **Evidence stored, acknowledgment lost**
  (`evidence-stored-ack-lost@verification-publication`): `verify --rounds 4`
  does not fit one record, so the run is published as two linked parts
  (bn-2a1o). The run is settled and both parts' intents are pending.
  Investigation has committed part 1 under its intent's command key, and the
  verifier dies before it reads the receipt, so part 2 was never written. The
  lead has no finding and the chain head has not moved. `run reconcile`
  retries with the same IDs: it finds part 1 by its key, writes part 2 under
  its own, checks and re-evaluates both, and links both in one transaction
  (`publication.parts`, the last at sequence 2). The lead then reads k of 4
  over both parts. A repeat reconcile finishes nothing new, the request key
  returns the same run, and nothing is sent.
- **Record stored, chain head not advanced**
  (`record-stored-head-not-advanced@publication`): the same two-part run; the
  kill lands after the verifier read back and checked both stored parts,
  before the one chain transaction. `run reconcile` matches each part's
  digest, run and predecessor against its persisted intent and finishes only
  that publication, all parts or none, with the same checks as the row above.
  A record with no matching intent stays unlinked:
  `f20_import_lookalikes_cannot_link_and_both_crash_windows_reconcile_original_intent`
  in `verification::record::tests`. The core form of a crash between part
  writes is
  `a_crash_between_part_writes_links_nothing_and_reconciliation_finishes_every_part`;
  the CLI's report of every part is
  `run::tests::a_linked_run_reconcile_reports_every_part_and_no_partial_completion`.
- **Report render failed** (`report-render-failed@report`): after a verified
  run, `scourge report` dies with both views rendered and staged and neither
  at its path. No `.md` or `.json` view exists, only the two staging files,
  and the coordination store is row for row unchanged. Rendering again
  removes the dead staging files (writers hold the reports directory's lock),
  writes exactly the two views, and a second render names the same snapshot
  with the same bytes. The fast form is
  `report::tests::rendering_again_removes_a_dead_render_and_leaves_exactly_both_views`.
  Known gap: the two views are renamed one after the other, so a kill
  between the two renames leaves a complete `.md` without its `.json`.
  Rendering the same snapshot again replaces both; nothing removes a lone
  view of an older snapshot. The native row kills before either rename.

F-13 also has a store test,
`budget_drawn_and_send_failed_keeps_the_charge_and_assumes_no_refund`, and
not-started evidence keeps the charge in
`not_started_evidence_settles_the_effect_but_not_the_charge`.

## §1.5 end to end on real binaries (M2.11, bn-9dy)

Recorded qualification: `evals/e2e/qualification/m2-11-run-7374b67.json` — 20 of 20 rows passed in both custody tiers on a clean tree at runner commit 7374b67 (product at 1228388), with every binary's version and digest. Teapot ran `--no-enforce` because Playpen refuses loopback destinations (plan §2.2); records say `unenforced`.


`just e2e-qualification TEAPOT INVESTIGATION HALLPASS PLAYPEN [OUT]` runs
`scripts/e2e-qualification.py`. It is a named qualification runner, outside
`just check` (plan evaluation §13); `scripts/test-e2e-qualification.py`, its
accounting and assertion self-test, is in `just harness-self-tests`.

The runner extracts a `git archive` of HEAD into a scratch directory and
builds `scourge` and `scourge-fixture` there, into
`target/e2e-qualification` (`--target-dir`). It compiles the qualification
test in the same step, so the executables it records are the ones it runs.
`scourge-verify` is a library linked into `scourge`; the record gives its
crate version and a digest of its source tree. The run record (`OUT`, JSON,
schema `scourge.e2e-qualification.v1`) names the commit, its tree, whether the
working tree was clean, and the version, SHA-256 and pin of every executable:
scourge, the fixture, Teapot, Investigation, Hallpass, Playpen, Podman and
bwrap.

Then it plays the §1.5 table twice, each tier on its own fixture process,
workspace and state root. The bound origin is a loopback forwarder in front
of the fixture. It logs every request and can drop one response.

- **Shared custody.** The agent's commands run on the host. It explores with
  the bound Teapot that `status --details setup` prints.
- **Isolated custody, separate principals.** The engagement requires
  isolated custody. The runner qualifies this host for the built `scourge`
  into the tier's state root (`qualify_this_host`). It starts a separate
  exploration Teapot project with its own proxy listener, never the
  verifier's project, and binds it with the runtime's `[exploration]` table
  (bn-2wdm). Then it starts the printed broker and relay toward that proxy. Every agent command, `scourge` and the HTTP exploration alike, runs
  as the printed rootless Podman worker. The operator's reads, `bundle export`
  and the fix and oracle-mode switches run on the host.

| Row | What the runner does | What it asserts |
| --- | --- | --- |
| Orient | The agent runs bare `scourge`. | `status`, effects `none`, coordination store rows unchanged, no request at the target. |
| Explore | alice creates an order and reads it, and bob reads it, through Teapot. Teapot's scanner (`scan start --checks authz.idor --sessions alice,bob`) files a finding. | Teapot's own store holds bob's `GET` of alice's order, 200, carrying alice's note. |
| Record | `lead add "bob reads alice's order" --flow N ... --slot other=bob`. `owner` is bound by the operator runtime. In isolated custody N is bob's session read in the exploration project (`flows list session:bob path:...`): Teapot attaches a session only to a flow it sent. | A local lead whose planned endpoint is bob's read. |
| Import | `lead add --from teapot:finding:N` | Origin `teapot`, the source reference, Teapot's confidence as `producer_confidence` with `producer_confidence_is_evidence: false`, no finding status. |
| Preview | `verify L --plan` | Effects `none`, no run, no request, no new Teapot flow. Lists the lead's flow, the flows per round, the effects, the missing slots and the highest status. |
| Verify | `verify L` | Oracle `true`, `verified`, a finalized run. Every round ran I1 to C, and every step is observed with a retained original. The record exists. Every plant carried canaries that no other plant and no explored request carried. The verifier's own objects were established and removed. The custody pair is the tier's. |
| Decoys | Three leads: `login_reports` while the referee sets `/app/_oracle-mode` to `login_page`, `invoices` against `carol`, a principal label whose sessions sign in to alice's accounts, and `catalog`. | Login page `invalid` [`OBSERVER_INVALID`], same user `invalid` [`SAME_SUBJECT`], catalog oracle `true` and `refuted` by the engagement policy, exposure `unauthenticated`. None verified. |
| Interrupt | A lead on `invoices`. The forwarder lets the first plant reach the fixture and closes the connection before any response byte. | Verify fails, and `run show` gives effects `unknown` and `EFFECT_UNKNOWN`. Bare `scourge` blocks on `EFFECT_UNKNOWN` and names the run. The plant was sent once, and no write followed it. A second verify gets `CONFLICTING_RUN` with no request. `run reconcile` keeps effects `unknown` and sends nothing. The worker's `run dispose` is refused `AUTHORITY_REQUIRED` (isolated). The operator's `run dispose RUN --reason TEXT` (plan §7.5, bn-1duk) is recorded in `run show` and `list runs` and releases conflict keys. Effects stay `unknown`, `EFFECT_UNKNOWN` stays, and nothing is sent. |
| Report | The agent runs `report` (internal in shared, `third_party` in isolated). The operator runs `bundle export`. The recipient half of `scripts/recipient-check.py` runs the four `docs/recipient-instructions.md` commands in a network-less bwrap jail. | L is `verified_open`. No bound credential appears in the export. Every recipient command exits 0, with integrity passed. The snapshot, audience and findings match the bundle's report. L's records re-evaluate `agreed`. The checker's version is the producer's. |
| Retest | The fix switch `real`, then `broken_login`. `retest finding:L --mode sequential` after each. | Property and functional results are stored apart: real gives `no_violation_within_tested_scope`/`preserved_within_tested_scope` and is fixed. Broken login gives `inconclusive`/`regression_observed`, does not pass, and is not fixed. |

A row whose check fails is `failed`. A row whose inputs did not pass is
`blocked`. A row or tier left out with `--row` or `--tier` is `not-run`. Each
of these fails the run (exit 1), and only 20 passes complete it. The record
keeps every command each row ran, labelled agent, worker, operator or Teapot.

If Record fails, the runner still adds the lead without `--flow`, and
Preview, Verify, Report and Retest run on that lead and say so. Record stays
failed, so the run does not complete.

The isolated tier's scan first resends alice's read as her stored session.
Teapot's `authz.idor` skips a proxied flow (`authz-no-owner`).

Stated limit: Playpen is not used. The runner asks Playpen to plan the run's
pass and records its answer. Playpen refuses the loopback destination (plan
§2.2), and the fixture listens on loopback. So Teapot runs `--no-enforce`,
the engagement requires enforcement `none`, and every record says
`unenforced`.

## Preview documentation (M2.12, bn-38z, INV-34, INV-43)

`crates/scourge/tests/documentation_process.rs` runs in `just test`:

- `generated_command_reference_matches_the_shipped_cli`:
  [cli-reference.md](cli-reference.md) is `scourge help` for every command
  path of the Clap tree and the exit and error code table from the frozen
  registry. Any help change fails it until `just docs-reference` regenerates
  the page.
- `every_documented_shell_example_is_marked_parsed_and_checked`: every shell
  example in README.md and docs/ carries a `<!-- doc-check: ... -->` marker
  (`demo`, `just RECIPE` with a recipe that exists, or `host` for a command
  that invokes no `scourge`), passes `bash -n`, and every `scourge`
  invocation in it parses with this build.
- `inline_scourge_commands_in_readme_and_docs_name_shipped_commands`: every
  inline `scourge ...` span names a command of this build, except the
  README's "Not in this build" table, whose entries must stay unbuilt.
- `oracle_guides_cover_every_registered_oracle_in_the_published_form`: one
  guide per compiled oracle, in the §6.5 form, with an example that runs on
  the demo; `verify --plan` and `show --depth full` name it.
- `readme_isolated_setup_commands_are_the_ones_this_build_prints`: runs the
  README's isolated setup example and requires every printed line the README
  shows.

`just demo-check TEAPOT INVESTIGATION` runs
`documented_demo_examples_run_on_a_fresh_demo` on the native pins: each
file's `demo` examples in order, in a fresh directory and state root. A
`just RECIPE` example needs an operator runtime, a recipient jail or host
pins, and that recipe runs it.

## Storage faults (M2.9.1, INV-26, plan §9.1)

`just storage-fault-check` (host lane, outside `just check`; needs `strace`)
adds storage-loss results to the process-kill results of the crash matrix.
`scripts/test-storage-fault.py`, which `just harness-self-tests` runs, tests the harness's
parser, file model and mutants without `strace` or a `scourge` binary.

**Storage assumptions (INV-26).** The evidence holds only on storage that
honors flushes, under this profile:

1. Data written with `write` reaches storage only after `fsync` or `fdatasync`
   of that file. An unflushed write is lost whole.
2. `fsync` of a file also persists the name the file was created under.
   A rename, unlink or any other directory change persists only after `fsync`
   of the parent directory. (`--profile strict` drops the first sentence: a
   created file needs its directory flushed too. The sweep passes under it.)
3. A completed flush means the data is on storage.
4. A cut falls between two system calls. One system call is not torn, and a
   loss drops every unflushed change; the harness does not model a subset of
   unflushed changes reaching storage out of order, or a lying disk cache.
5. SQLite's `-shm` is mapped memory. The trace records its size but not its
   contents, so images carry it zero-filled; SQLite rebuilds the index from
   the log. Local Linux file system, one writer process at a time.

**Method.** The harness runs a fixed scenario with each process under
`strace -f`: `init` (store and binding), a `lead add`, three leads committed
by one long-lived writer (`crates/scourge-core/examples/storage_fault_driver.rs`,
which acknowledges each commit before it closes the store; the CLI closes the
store, and so checkpoints it, before it prints), the binding replacement
(`engagement add`), and a last `lead add`. The strace output becomes a trace of
file operations (open, write, truncate, fsync and fdatasync, rename, unlink,
mkdir) and a model keeps the current and the durable state. At every cut it
builds two images, `kill` (current state: the page cache survived) and `loss`
(durable state: every unflushed write and directory change dropped), writes
each distinct image at the original paths and restarts `scourge` from it.
An acknowledgement is the response line the process wrote to its standard
output; an image at a cut after it must hold the acknowledged work.

**Checks per image.** The audit log is a prefix of the live log, with the store
revision at its head and `integrity_check` ok. Leads and lead audit events
match one for one. Every acknowledged lead has its lead row, its audit event
and a store revision at least that event's. The operator binding is absent
before `init` is acknowledged. After that it is exactly one complete version
the live run published (same workspace identity), and it is the new one once
the replacement was acknowledged. `scourge status` and a new `lead add` work,
and the new commit advances the log by one; before `init` is acknowledged, an
identical `init` retry completes.

**Failures.** A failing image writes `fault-VARIANT-cutN.txt` under
`target/storage-faults`: the problems, what had been acknowledged, the image's
files with sizes and digests, the operations before the cut and a replay
command. The run's trace is kept in `trace.json.gz`; `python3 -B
scripts/storage-fault.py --replay trace.json.gz --cut N --variant loss`
rebuilds that image and checks it again.

**Mutants.** The lane then removes one flush from the recorded trace at a time
and requires the sweep to catch each: the write-ahead log's `fsync`
(`drop-wal-fsync`: acknowledged leads vanish), the binding's directory `fsync`
(`drop-binding-dir-fsync`: the binding or its replacement vanishes) and the
binding's temporary file `fsync` (`drop-binding-file-fsync`: the renamed name
holds no data). The run fails if any mutant passes. The product was also
edited once, by hand, to confirm it: with the directory flush removed from
`atomic_write_with` the sweep reported 27 failing images, and with
`synchronous=NORMAL` in place of `FULL` it reported 3, each with an
acknowledged lead missing from its recovered store.

**Recorded result** (bn-158d, one run): 1699 operations, 3398 cuts, 549
distinct images under the default profile and 541 under `--profile strict`,
0 failures in each and no refused image; each of the three mutants fails.
With `recover_files` disabled the same lane reports 57 failing images.
(Before bn-158d: 1473 operations, 2946 cuts, 549 images, 0 failures, with 57
images refused until an operator step.) Acknowledged
commits, revisions, audit events and bindings were intact in every image.

**Restart recovery (bn-158d).** A crash can leave the store's files for
SQLite to recover: the `-shm` file with an invalid size or missing while the
`-wal` remains (SQLite creates and extends it after the log), or a hot rollback
journal (the first writer switches a new store from the rollback journal to
WAL, and a stop inside that switch leaves one). In the first recorded run 36
`kill` and 21 `loss` images were refused by the read-only guard until an
operator opened the store with SQLite. Now every `scourge` command recovers
them itself: `ReadStore::open` and each snapshot call `recover_files`
(`crates/scourge-core/src/store/read.rs`), which takes the exclusive
initialization lock every reader and writer takes, re-checks, and lets SQLite
recover on a writable connection that never creates the file and only for a
file with the SQLite header. Triggers: a lone `-wal`; an `-shm` of invalid
size or still zero beside a `-wal`; a rollback journal with content; a `-wal`
beside a main file in rollback mode (a rolled-back switch leaves one of header
size, which holds no commit and is removed with its index once SQLite has
recovered). A concurrent reader or writer waits for the lock
and never sees a half-recovered store. Every writer opens through the same
read step, so reads, entry commands and writes all recover. The first-writer
switch to WAL is not made atomic; a stop inside it leaves a hot journal that
the next command rolls back, and the next writer switches again. The lane
counts a refused image as a failure and no longer has an operator-recovery
step. Fast tests: `a_lone_wal_recovers_on_open_for_read_entry_and_write`,
`an_shm_of_invalid_size_recovers_on_open_for_read_entry_and_write`,
`a_hot_rollback_journal_recovers_on_open_for_read_entry_and_write`,
`a_new_store_stopped_in_the_wal_switch_recovers_on_open_for_read_entry_and_write`
and `recovery_leaves_a_file_without_the_sqlite_header_alone` in
`crates/scourge-core/src/store/tests.rs`. A lone `-shm` without its `-wal`
is still refused (restore the log from a backup).

## CLI latency and the write-ahead log (M2.9.2, evaluation §12)

`just cli-bench DIR OUT` (host lane, outside `just check`; needs GNU
`/usr/bin/time`) runs the benchmark of evaluation §12 on a release build and
writes one `scourge.cli-bench.v1` JSON result. `scripts/cli-bench.py
--self-test`, which `just harness-self-tests` runs, tests its statistics and wal-index
parsing and validates every committed result in `evals/performance/`.

**Manifest** (in each result's `manifest`). Inputs: 10,000 leads and 50,000
evidence links. An evidence link here is a Teapot flow reference held by a
lead revision, the link `lead add --flow` records (5 per lead). The leads
cycle through four shapes: no class, a ready lead, a lead missing one slot,
and a class without a property. 2,000 leads also have a `lead set` revision
and 200 are deferred. That makes 12,000 revisions and 12,200 events. There are
no runs and no verification records. `crates/scourge-core/examples/cli_bench_driver.rs seed`
writes them through the store calls of `lead add`, `lead set` and `lead defer`
(`compare_and_set_lead_revision_with_event`, `append_lead_event`). The CLI
cannot record a flow without a live Teapot, so the driver writes the flow IDs
directly; the class, property and slot values are ones the CLI accepts. Budgets: entry, `show` and `next` p95
under 300 ms; a mutation p95 under 200 ms. Each operation is a new process
started from the workspace directory and timed from spawn to exit. Entry is
bare `scourge` (`FORMAT=json`). `show` is a lead at summary depth, and
`show_full` is the same at `--depth full`. The mutation alternates
`lead add` and `lead set --text`; each commits with `synchronous=FULL` and
closes the store before it exits. Readers: none in `quiet`, one in `pinned`,
one in `export`. Writers: the foreground mutation, and in the reader phases a
second process that commits back to back. Storage profile: ext4
(`rw,relatime`) on an NVMe SSD (Samsung SSD 9100 PRO), never tmpfs.
Machine: AMD Ryzen Threadripper 9970X, 64 logical CPUs, 125 GiB RAM, Linux
7.3.6. The machine was shared with other agents' builds; each phase records
its load average (between 29 and 120 in these runs).

**Phases.** Per repeat: `quiet`, 40 rounds of every operation. `pinned`:
`cli_bench_driver hold` takes one read snapshot through the product's
`ReadStore::snapshot`, copies every lead's detail and keeps the snapshot open
for 30 s. That is the slow export that plan §9.1 forbids, run on purpose. The
rounds continue for 10 s after the reader exits. `export` is the
same export done as §9.1 requires: the rows are copied in one short snapshot
(0.13 to 0.20 s) and the 30 s of slow writing comes after. The real `report`
and `bundle export` need a verifier runtime and an evidence store, so the
driver stands in for them. A sampler reads the `-wal` size and the wal-index
header in `-shm` (`mxFrame`, `nBackfill`) every 10 ms. `--phases contention`
measures mutations alone, then beside a back-to-back loop of `next`, `show`
or a second writer.

**Results** (`evals/performance/`, ms as p50 / p95 / worst; 40 samples per
cell in the quiet phase, 38 to 107 in the reader phases).

| Run, repeat | entry | show | next | mutation | load |
| --- | --- | --- | --- | --- | --- |
| before index, quiet (n=5) | 7.5 / 16.9 / 16.9 | 10.0 / 14.4 / 14.4 | 19,492 / 27,237 / 27,237 | 28.7 / 70.3 / 70.3 | 55–120 |
| 1.1 quiet | 6.3 / 6.8 / 7.2 | 5.4 / 6.1 / 6.4 | 178.5 / 184.8 / 188.5 | 26.0 / 32.5 / 39.5 | 29–32 |
| 1.2 quiet | 6.2 / 15.6 / 30.3 | 5.6 / 25.4 / 30.0 | 179.8 / 204.0 / 320.2 | 49.6 / 156.5 / 327.3 | 67–71 |
| 1.3 quiet | 6.1 / 6.5 / 6.8 | 5.4 / 6.0 / 6.9 | 173.1 / 180.2 / 199.1 | 40.8 / 49.4 / 102.5 | 48–51 |
| 2.1 quiet | 5.9 / 7.0 / 54.6 | 5.3 / 37.2 / 49.8 | 174.1 / 198.2 / 204.7 | 36.4 / **333.6** / 403.0 | 58–64 |
| 2.2 quiet | 8.3 / 47.6 / 71.9 | 7.9 / 47.1 / 56.1 | 239.3 / 290.5 / 304.6 | 45.3 / **422.5** / 460.2 | 36–45 |
| 2.3 quiet | 16.9 / 31.6 / 43.2 | 14.1 / 25.9 / 29.6 | 320.4 / **445.9** / 459.0 | 60.3 / 73.7 / 560.5 | 93–107 |
| 1.1 pinned | 7.0 / 15.9 / 23.4 | 6.0 / 21.1 / 78.9 | 180.8 / 269.7 / 294.1 | 41 of 42 refused | 29–43 |
| 1.2 pinned | 6.6 / 12.7 / 41.3 | 5.7 / 9.7 / 40.4 | 186.3 / 232.7 / 341.1 | 40 of 41 refused | 65–71 |
| 1.3 pinned | 6.3 / 7.6 / 41.6 | 5.4 / 5.7 / 44.4 | 172.4 / 178.7 / 217.9 | 42 of 43 refused | 35–48 |
| 2.1 pinned | 6.0 / 50.5 / 61.1 | 5.1 / 39.9 / 49.6 | 170.6 / 201.7 / 231.6 | 40 of 41 refused | 46–58 |
| 2.2 pinned | 7.7 / 57.5 / 58.5 | 6.0 / 54.1 / 56.2 | 197.1 / 288.4 / 295.0 | 37 of 38 refused | 45–64 |
| 2.3 pinned | 6.9 / 30.6 / 68.2 | 6.0 / 39.8 / 45.2 | 179.2 / 277.0 / 302.7 | 40 of 41 refused | 80–107 |
| 1.1 export | 6.2 / 14.3 / 59.1 | 5.2 / 13.4 / 91.7 | 197.2 / 255.8 / 290.3 | 41.3 / **223.7** / 1,104.0 | 43–67 |
| 1.2 export | 5.2 / 31.7 / 174.4 | 4.6 / 37.1 / 69.1 | 175.1 / 206.0 / 291.4 | 57.6 / **457.6** / 603.7, 6 refused | 51–65 |
| 1.3 export | 5.3 / 10.2 / 48.5 | 4.6 / 18.2 / 32.3 | 179.3 / **309.1** / 372.4 | 29.6 / 154.1 / 527.7 | 35–42 |
| 2.1 export | 5.1 / 48.8 / 59.9 | 4.5 / 50.4 / 150.3 | 170.8 / 223.3 / 274.0 | 28.6 / **583.7** / 707.3, 5 refused | 36–46 |
| 2.2 export | 8.7 / 56.1 / 59.3 | 9.6 / 52.3 / 83.4 | 257.4 / **364.5** / 429.7 | 43.5 / **556.1** / 669.1 | 64–93 |
| 2.3 export | 7.5 / 12.1 / 68.4 | 6.8 / 24.0 / 38.1 | 240.5 / 284.6 / 323.8 | 32.4 / 124.7 / 524.9 | 76–80 |

The pinned reader's concurrent writer was refused on every attempt (57 or 58
per repeat, each after about 0.5 s). After the reader exited, writes resumed
without a refusal; the concurrent writer's p95 in the 10 s after was 228 to
804 ms. Peak RSS: entry 16.3 MB, `show` 15.2 MB, `next` 28.2 MB, a mutation
15.8 MB, the reader 11.3 MB. WAL high-water: 1,413 frames (5.8 MB); the
file never exceeded the size the seeding left (4.2 MB) by more than 1.7 MB.
After the reader exited, every frame was backfilled or the log restarted
within 0.002 to 0.78 s (pinned) and 0.006 to 3.1 s (export). `integrity_check`
was `ok` after every run.

**After the reader stops excluding writers (bn-1bux).** The rows above
were measured before bn-1bux and are kept as the "before". The
`concurrent-writers` run repeated the `pinned` and `export` phases twice on
the same machine with the change (load 25 to 55):

| Run, repeat | entry | show | next | mutation | concurrent writer | load |
| --- | --- | --- | --- | --- | --- | --- |
| cw 1 pinned | 4.9 / 5.8 / 49.6 | 4.2 / 5.1 / 50.0 | 169.6 / 183.3 / 206.0 | 33.2 / 69.5 / 454.9 | 1,022 committed, 0 refused; 24.5 / 45.1 / 440.8 | 25–39 |
| cw 2 pinned | 6.7 / 14.3 / 21.3 | 6.4 / 15.2 / 38.4 | 265.1 / 339.0 / 410.7 | 39.5 / 83.1 / 452.8 | 889 committed, 0 refused; 28.4 / 54.7 / 811.6 | 39–55 |
| cw 1 export | 6.4 / 25.4 / 75.8 | 6.1 / 26.2 / 55.5 | 230.9 / 347.0 / 457.5 | 35.3 / 97.4 / 395.7, 1 refused | 947 committed, 0 refused; 23.7 / 60.6 / 545.8 | 25–49 |
| cw 2 export | 5.1 / 17.1 / 20.0 | 4.4 / 18.0 / 27.3 | 204.7 / 223.1 / 279.6 | 27.1 / 69.8 / 367.1 | 1,311 committed, 0 refused; 17.8 / 47.9 / 317.9 | 38–55 |

While the pinned reader held its snapshot for 30 s, the concurrent writer
committed 1,022 and 889 times with no refusal (before: 57 or 58 refused, 0
committed), and the foreground mutation p95 was 69.5 and 83.1 ms (before:
every one refused). The benchmark does not check the reader's view; the
tests named in finding 2 do. Because writes now get in, the WAL grows
while the snapshot pins it: SQLite cannot backfill past the reader's read
mark, so the log high-water was 14,489 and 14,288 frames (59.7 MB; before:
1,413 frames, 5.8 MB), about 11 frames per commit. That is bounded by the
commits made during the hold. After the reader exited, every frame was
backfilled within 0.12 and 0.43 s. In `export` (a 0.16 to 0.17 s snapshot)
the log stayed under 4,500 frames, except at the start of repeat 2, which
inherited the 14,288 frames of the pinned phase; the overlapping `next` and
`show` readers delayed the log restart for 7.6 s (high-water 17,292
frames, 71.2 MB), after which it stayed under 3,500 frames. The one refused
foreground mutation (`CONFLICTING_RUN` after 524 ms) waited on the other
writer, not on a reader. Before bn-3r75 the `-wal` file kept its high-water
size (finding 5).

**The log file after the reader exits (bn-3r75).** Writer connections now set
`journal_size_limit` to 8 MiB (`WAL_SIZE_LIMIT` in `store/mod.rs`; twice the
4 MiB the 1,000-page autocheckpoint keeps the log at, a fifth of the 60 to
71 MB a 30 s hold reaches). SQLite truncates the file to the limit only when
a writer restarts the log, which needs every frame backfilled and no reader
holding a read mark, so it never cuts frames a snapshot needs. The only other
truncation is when the last connection closes, under the exclusive lock, to
zero length (readers accept an empty log). Readers set
nothing, `PersistWal` stays on and no checkpoint is added. One `pinned`
repeat (`cli-latency-wal-limit-result.json`): the log reached 26.6 MB (6,467 frames) during the 30 s hold
(the foreground and concurrent writers committed less often this run than in
`concurrent-writers`), was 26.2 MB when the reader exited, and 3.6 s later
the file was 32 bytes (a restarted log); it stayed under 1.4 MB for the
remaining 6 s, and `end_bytes` is 57,712. Test:
`the_wal_file_returns_under_its_size_limit_after_a_pinning_reader_exits` in
`crates/scourge-core/src/store/tests.rs` grows the log to 14.2 MB under a
`ReadStore::snapshot`, then commits twice after it exits and requires the
file at or under 8 MiB; it fails (14,246,992 bytes) with the limit removed.

**Findings.**
**Findings.**

1. *Fixed: `next` took 19 to 27 s.* Each lead listing (`Scope::leads`, which
   `next` runs) counts a lead's objections with two subqueries on
   `lead_events`, and `lead_detail` reads the events by `lead_id`. With no index
   on `lead_events.lead_id`, `EXPLAIN QUERY PLAN` showed `SCAN lead_events` for
   each, so 10,000 leads meant 20,000 full scans of 12,200 rows. Migration
   `022_lead_event_index.sql` adds `lead_events_by_lead (lead_id, id)`. The same
   listing query went from 11.6 s to 0.03 s in `sqlite3`, and `next` from about
   20 s to 175 ms. Test:
   `lead_scoped_event_reads_search_the_lead_event_index` in
   `crates/scourge-core/src/store/tests.rs`. It fails with the migration
   removed.
2. *Fixed (bn-1bux): a reader that held its snapshot stopped every writer.*
   `ReadStore::snapshot` holds a shared `flock` on the store directory (the
   `initialization_lock`) for the whole snapshot closure. A writer's
   `Store::open` needs the same lock exclusively and gives up after
   `BUSY_TIMEOUT` (500 ms) with `StoreError::Busy`, which reports
   `CONFLICTING_RUN`. So the WAL stays bounded under a pinned reader only because
   no write gets in. Before the index fix, every `next` was such a reader for
   about 20 s, and 68 of 74 concurrent writes were refused in the export phase.
   Releasing the lock once SQLite's own read transaction has begun would let
   writers proceed. That changes the store's lock protocol: a closing writer
   could checkpoint and remove the sidecars under a `readonly_shm` reader. It
   needs its own review and fault-harness run, so it was not made in bn-1ia.
   bn-1bux made it: a reader of a store with sidecars releases the lock once
   its read transaction has begun. The safety argument is in the
   `ReadStore::snapshot` documentation and in
   [cross-lane contracts](adr/cross-lane-contracts.md). A closing
   connection checkpoints, truncates or removes the sidecars only after it
   takes SQLite's EXCLUSIVE lock on the main file, which every open
   connection's SHARED lock refuses. The change also fixed a defect it
   depended on: `coordination::open` closed its own descriptor of the main
   file, and the close released the reader's SHARED lock. A closing
   `sqlite3` then removed both sidecars under an open snapshot. Tests:
   `a_writer_commits_while_a_snapshot_is_open` and
   `a_closing_outside_writer_leaves_a_private_index_snapshot_whole`
   (`crates/scourge-core/src/store/tests.rs`), and
   `lead_add_commits_while_another_process_holds_a_snapshot`
   (`crates/scourge/tests/lead_process.rs`). `just storage-fault-check`
   passes: 558 images with no failure, every mutant caught, and 550 strict
   images with no failure.
3. *Fixed (bn-1bux): a reader delayed writers for as long as its snapshot lasted.* For the
   same reason, a mutation waits for every reader already inside a snapshot.
   Most of `next`'s 175 ms is spent inside its snapshot, reading every lead's
   detail one query at a time; the `export` driver does the same copy in 0.13
   to 0.20 s. In `cli-latency-contention-result.json`, mutations alone
   had a p95 of 40.8 ms (36.6 ms when repeated). Beside a `next` loop the p95
   was 314.4 ms (p50 162.2, worst 617.0); beside a `show` loop, 54.0 ms;
   beside a second writer, 224.5 ms. That is why the mutation misses its
   budget in the reader phases. Faster `next` (one query for all lead
   details) would shorten the wait but not remove it. The cause is finding 2.
   With bn-1bux, the mutation p95 beside the reader phases was 69.5 to
   97.4 ms (before: 124.7 to 583.7 ms in `export`). The contention phase was
   not run again.
4. *Load sensitivity.* In run 1 every quiet budget was met in all three
   repeats (load 29 to 71). In run 2 (load 36 to 107, with other agents'
   builds on the same NVMe), the quiet mutation p95 was 333.6 and 422.5 ms
   and the quiet `next` p95 was 445.9 ms. The mutation's cost is its flushes,
   so its tail follows the shared device. These numbers are this machine under
   that load, not an idle-machine figure.
5. *Fixed (bn-3r75): the WAL file stayed at its high-water size.*
   `PersistWal` keeps `state.sqlite3-wal` after a checkpoint, and with no
   `journal_size_limit` the file never shrank; since bn-1bux a 30 s pin left
   it at 59.7 to 71.2 MB. Writer connections now set an 8 MiB limit, which
   SQLite applies only when a writer restarts the log (see above).

**Recorded results.** `cli-latency-before-index-result.json` (before the
index, 5 rounds), `cli-latency-1-result.json` and `cli-latency-2-result.json`
(two independent runs, three repeats each),
`cli-latency-contention-result.json`, and, after bn-1bux,
`cli-latency-concurrent-writers-result.json` (`pinned` and `export`, two
repeats), and `cli-latency-wal-limit-result.json` (`pinned`, one repeat, bn-3r75).

## Engagement close and prior objects (M2.3.5)

`scourge engagement close [--accept NAME]...` (bn-18gy, plan §7.7) closes
the engagement only when no cleanup is owed and no run has unknown effects
(INV-19, F-27). Otherwise it is refused with `EFFECT_UNKNOWN`, exit 7,
`not_committed`, and `close.unresolved` lists each item by the name
`--accept` takes: `RUN/OBJECT` for an owed or failed cleanup object
(`RUN/round.N.primary`, `RUN/property.LABEL`) and `RUN/effects` for a run
whose effects are unknown, derived as `list` and `show` derive them. The
operator accepts each item by name, once per item; a partial acceptance is
still refused, and a name that is not an unresolved item is
`OBJECT_NOT_FOUND` and closes nothing. A close records the accepted names,
sends no target traffic and removes nothing, so an object that existed
before the run is untouched by it. A second close is `CONFLICTING_RUN`.
Process tests: `engagement_close_waits_for_unknown_effects_until_accepted_by_name`
and `engagement_close_with_nothing_unresolved_closes_without_acceptance` in
`crates/scourge/tests/pass_process.rs`; store tests
`store::request_tests::a_run_with_unknown_effects_blocks_close_until_accepted_by_name`
and `rounds::tests::owed_cleanup_blocks_close_and_the_earlier_object_survives_every_step`.

`just prior-object-check TEAPOT HALLPASS INVESTIGATION` is the native lane
for INV-40. On the development fixture it creates an order as the owner
before any run, reads it back through the bound engine (outside Scourge),
then (1) kills `verify` at `intent-persisted-response-unavailable@round.1.P`
so the plant response is lost and cleanup stays owed: `engagement close`
refuses by name, a partial acceptance still refuses, a wrong name is
`OBJECT_NOT_FOUND`, the full acceptance closes, and Teapot's units, flows
and the Hallpass ledger do not move; and (2) in a fresh fixture runs `verify`
to completion, whose cleanup removes only the run's four objects, and the
close needs no acceptance. The prior order's response body is identical
after every step. It reuses the crash-matrix instrumented build and is
outside `just check`.

## Cancel

`scourge run cancel RUN` (bn-20fg, plan §7.7) requests cancellation, observes
termination, then reconciles. The request is the durable `cancel_requested`
flag, which fences every new step intent. The job is reported `stopped` only
when no verifier holds the run and the instrument answered every step the run
started. A started step with no recorded outcome makes the job state
`unknown`: effects stay unknown and the run stays blocked. A verifier that
still holds the run after `--wait` is `running`, and nothing is reconciled.

`just cancel-check TEAPOT INVESTIGATION` runs the qualification lane with the
crash matrix's pins, instrumented build and fixture. The
`cancel-window@round.1.P` pause stops a live verifier with `SIGSTOP` before its
plant step. Cancel then waits, the verifier is continued and refused its next
step, and cancel reports `stopped` with the effects reconciled. In the
killed-CLI case the verifier dies at `verifier-killed-mid-run@round.1.P`; the
run's effects are unknown, cancel reports `unknown` for the plant step, and
repeated cancel, reconcile and a new verify leave the run blocked. The
runner prints one line per case and one `scourge.cancel-check.v1` summary.
Teapot sends are synchronous with no per-send cancellation in the pinned
Teapot, so no instrument job is stopped by name.

## Bundle check (M2.5.3)

`scourge bundle check PATH` is specified in
[bundle-manifest.md](bundle-manifest.md#checking-a-bundle-scourge-bundle-check).
Its acceptance cases run in `just check`: `crates/scourge-core/src/bundle/check_tests.rs`
exports a genuine record (complete, declared omission, missing promised file,
altered file, the complete bundle with no local oracle for F-45, an unsigned
copy with a replaced file and edited digest, a record the originals disagree
with, a historical snapshot, and hostile paths, symlinks, FIFOs and manifests);
`crates/scourge/tests/bundle_process.rs` runs the stock binary on the
checked-in `fixtures/contracts/bundle/complete` under the Linux network,
process and watched-path guard; the `bundle_manifest` fuzz corpus replays in
`fuzz/tests/corpus_replay.rs`. The clean-machine recipient run is bn-1td.

Redaction in place (bn-3d3o, `scourge.bundle-manifest.v2`):
`credentials_redacted_in_place_leave_every_flow_obligation_rechecked`,
`a_tampered_redacted_original_fails_integrity_with_a_named_reason`,
`a_derivation_must_name_exactly_the_original_the_record_cites`,
`a_redaction_the_producer_cannot_reevaluate_over_is_declared_omitted`,
`report_views_are_listed_and_vouched_for`,
`the_manifest_carries_the_caveat_the_report_shows`,
`each_schema_version_reads_only_its_own_fields`,
`the_checked_in_v1_bundle_still_checks` and `the_checked_in_v2_bundle_is_current`
in `check_tests.rs`; `a_recipient_rechecks_flows_redacted_in_place_and_sees_tampering`
runs the stock binary on `fixtures/contracts/bundle/redacted-v2`. The native
witness is `just recipient-check TEAPOT INVESTIGATION HALLPASS`: on the
development fixture, whose every flow carries a bound session cookie, the
redacted export must re-evaluate capability, causality, observation, oracle
and reproduction as agreed in the network-less jail, with no bound credential
byte (exact, percent-encoded, JSON-escaped, or base64 in either alphabet at any
alignment) in any exported file.

Base64 spellings (bn-1tbf): Teapot keeps bodies base64-encoded, so a body that
echoes a credential holds it only as base64.
`a_credential_echoed_in_a_base64_body_ships_at_no_alignment_or_alphabet` in
`bundle/tests.rs` echoes one at each of the three byte alignments, in both
alphabets, padded and unpadded, behind three different neighbours: the scan
names the spelling (`base64_standard(offset=N)`, `base64_url_safe(offset=N)`),
the flow original is declared omitted (cause `redacted`) and no exported byte
holds it. `a_credential_a_flow_body_echoes_in_base64_is_declared_omitted_not_in_place`
in `check_tests.rs` cuts the credential from a genuine response body, so the
fallback is a declared omission the recipient check accepts, not an integrity
failure.

## Pass lifecycle and engagement stop

A changed, expired or revoked pass stops new runs (bn-t48j, plan §7.1,
INV-45). A runtime may bind the pinned Hallpass (`scourge demo --hallpass
PATH`; the SHA-256 must be `ac84e8d44a53...`, built by
`scripts/build-hallpass-pin.py`). Before any instrument is opened, `verify`
runs `hallpass --format json status PASS` in the bound Teapot's directory
environment and compares the reported digest and window with the pin. A
different digest is `changed` (`revoked` when the new bytes record the
revocation), the pinned bytes past their window are `expired`, and a pass not
yet open is `not_yet_valid`. Each refuses with `AUTHORITY_REQUIRED`, a
`pass` object naming the state and effects `none`, before the run row, as the
run cap and an engagement stop refuse: no run and no conflict exist, so the
same lead verifies again once the pass is restored. The refusal is a store
audit event (`verify.pass_refused.<state>` on the lead, revision in
`pass.audit_revision`).
An unreadable reply or a changed Hallpass executable refuses with
`DEPENDENCY_UNAVAILABLE` or `INTEGRITY_FAILURE`. A runtime without Hallpass
keeps the instrument's own pass view at its gate as the only check.

`scourge engagement stop [--wait SECS]` is the operator's stop. One store
transaction records the stop against the current manifest revision and pass,
without indexing a new engagement revision (bn-2vqc: a copied revision row
pointed at a manifest whose own revision differed, so every later report and
full-depth show failed integrity). It sets the durable fence that refuses every new run with `AUTHORITY_REQUIRED` before a run
row exists, and flags every unfinished run `cancel_requested`. Each such run
is then cancelled through the `run cancel` path, and `stop.runs` reports the
termination observed for each (`stopped`, `running` or `unknown`). A running
or unknown result is an error (`CONFLICTING_RUN`, `EFFECT_UNKNOWN`) with the
stop committed. A repeated stop keeps the stopped revision. There is no resume
command yet; the store's resume transition is unused by the CLI.

`just pass-check TEAPOT HALLPASS INVESTIGATION` runs the qualification lane on
the development fixture with the crash matrix's pins and instrumented build.
`changed` verifies once under the pinned pass, edits the pass, checks that
the next verify is refused with pass state `changed` and no run, then
restores the pinned bytes and checks that the same lead verifies again. `revoked`
sets `revoked = true`. `expired` writes the demo pass with a 30-second window
(`SCOURGE_FAULT_PASS_WINDOW`, instrumented build only), waits until real
Hallpass reports it expired with its bytes unchanged, and checks the refusal.
`engagement-stop` holds a live verifier at `cancel-window@round.1.P`, runs
`engagement stop`, checks that a new verify is refused at once while the stop
waits, continues the verifier, and checks that it is refused its next step and
that the stop reports the run `stopped`. `stop-after-verify` verifies once,
runs `engagement stop` and a repeated stop, and checks that `report` and
`show finding:<lead> --depth full` still read the finding as `verified` on the
same record, with no integrity failure and no new engagement revision: before
bn-2vqc the stop indexed a copied manifest revision that broke every linked
read (`scourge repair index` drops that copy, bn-2jkz). The runner prints one line per case
and one `scourge.pass-check.v1` summary. The fast suite covers each refusal
with recorded Hallpass replies (`hallpass::tests`), a stand-in Hallpass
(`tests/pass_process.rs`) and the store
(`engagement_stop_refuses_new_runs_and_requests_cancellation_of_the_active_one`).

## Required enforcement (M2.7.3, F-26, INV-17)

An engagement may set `required_enforcement = "egress"`. Scourge starts its
Teapot engine unenforced, and a loopback pass is not enforceable by Playpen in
any case, so that requirement cannot be met on this stack and the run is
refused. The refusal is `ENFORCEMENT_UNAVAILABLE` (exit 8), and no flag or
retry downgrades it. Its text names the missing enforcement ("Required egress
enforcement is missing" or "is unavailable", chosen by Teapot's own reason),
where an unreachable engine keeps its own cause (`engine-disturbed` advice,
bn-ros6). `scourge init --runtime` refuses at bind and stops the engine it
started; `verify` refuses at preflight with the same text if the engine later
stops enforcing.

`just enforcement-check TEAPOT HALLPASS INVESTIGATION PLAYPEN` runs it on the
native pins with the pinned Playpen (digest checked; its `doctor` must report
egress available) given to Teapot through `TEAPOT_PLAYPEN`. A control bind with
`required_enforcement = "none"` verifies to oracle `true`; the same fixture
with `"egress"` is refused at `init` twice with the identical error, no
workspace and no engine left. It is outside `just check`. The fast suite covers
the reason-to-text mapping
(`verifier_gate::tests::enforcement_refusals_name_the_missing_enforcement_and_an_unreachable_engine_does_not`)
and the gate's refusals on recorded Teapot replies (`verifier_gate::tests`,
`tests/teapot_invocation.rs`).

## Budget and attribution (M2.7.2, INV-16, INV-18, F-44)

`just budget-check TEAPOT HALLPASS INVESTIGATION` binds the development
fixture as an external target (`scourge init --runtime`, no demo) with a pass
the script writes and the pinned Hallpass bound through the optional
`executables.hallpass` of the runtime file. It uses the instrumented build, so
a verifier can be held at `cancel-window@round.1.P`. One line per case and one
`scourge.budget-check.v1` summary. Outside `just check`.

* **Budget.** A run whose compiled request count (41 per round, 82 by default,
  since bn-3e9a counts the two confirming reads of a round's removals; 35 and
  70 when this check was recorded)
  exceeds what the pass allows is refused `BUDGET_REFUSED` (exit 8) at
  admission, before any target request: Teapot's flows, Hallpass's ledger and
  the counters are unchanged. The refusal is committed as a declared run with
  no step. A one-round run then verifies, runs spend the pass, and the first
  run that no longer fits is refused the same way.
* **Pass-wide count.** Teapot's request counters are one engine's view. A
  second Teapot project spending on the same pass is invisible to the
  verifier's engine until that engine next draws, so the engine's `pass show`
  can read plenty left while Hallpass's ledger is spent. Admission therefore
  also reads Hallpass's `status` counters (the ledger) and refuses a run it
  cannot cover. Without the ledger check, the same run was admitted and failed
  at its first send as `EFFECT_UNKNOWN` (Teapot refused the draw; the draw
  refusal carries no per-send reference to prove nothing was sent), which is
  the conservative result and no budget refusal.
* **Attribution (F-44).** Every record's accounting keeps attribution
  `unestablished`, `charged` null, `observed_sent` null, no job IDs and no
  ledger debits. With an outside spender sending during the run, the record
  still reads one engine's counters, the ledger holds the extra units, and
  nothing is charged to the run.
* **Exact accounting.** `engagement.required_accounting = "exact_per_run"`
  (optional; absent is `none`) makes `verify --plan` list
  `ACCOUNTING_UNESTABLISHED` and `verify` refuse with that code (exit 8) and a
  message naming exact per-run accounting. It refuses before the ceiling is
  weighed and the same way on retry; the pinned Teapot cannot attribute units
  to a run, so nothing downgrades it.
* **INV-18.** While one verifier is held mid-run, a second `verify` of the same
  lead and one for another property on the same principals are refused
  `CONFLICTING_RUN` (exit 4), start no step and send nothing. When the held run
  finishes, the next verify runs and its record starts after the first
  finished.

What this run establishes about the open items the custody ADR left
(`docs/adr/custody-topology.md`):

* *Pass-wide request count.* Teapot's own counter does not provide it. It
  counts what that engine drew. Hallpass's `status` counters and ledger
  provide it, one block per draw (observed block sizes shrink as the ceiling
  nears: 6, 5, 4, 4, 4, 3, ... down to 1 unit at a 60 request ceiling), so
  the pass-wide count is a ledger count, not a count of requests sent. Scourge
  reads it at admission and never debits it.
* *Exploration request ceiling.* One pass has one request ceiling, shared by
  every project attached to it. A second project's sends draw from the same
  ledger, and the verifier's refusal at that ceiling is real: a verify after an
  outside spender drained the ledger is refused. There is no separate
  exploration ceiling to enforce, and Scourge cannot reserve any share of the
  ceiling for a run.
* *Cost of a run.* One compiled round of 35 requests (13 actions) moved the
  pass by 13 units; this is a count of Teapot's draws, and is not run-level
  attribution.

The fast suite covers each part: `engagement_policy::required_accounting_is_optional_and_round_trips`,
`planning::tests::exact_per_run_accounting_blocks_the_plan_with_its_reason`,
`teapot::accounting::tests::the_pass_wide_ledger_refuses_a_run_it_cannot_cover`,
`hallpass::tests::the_requests_counter_remaining_is_read_from_the_status_reply`,
`operator_runtime_process::a_named_hallpass_that_is_missing_is_refused_by_field`
and, for F-44 on recorded counters, `tests/teapot_invocation.rs`
(`accounting_keeps_plan_and_counter_provenance_without_attributing_jobs_or_blocks`).

## Proof obligations

| Obligation | Later gate in m1-checks | Bone |
| --- | --- | --- |
| Claim | Second oracle | bn-hnf5 |
| Target | Isolated target qualification | bn-2ds1, bn-3pfw |
| Capability | Isolated target qualification | bn-3pfw, bn-33ix |
| Policy | Broker admission controls | bn-3qi8 |
| Setup | Operator draft workflow | bn-28q, bn-iv7 (M1.11), bn-1xa8 |
| Observation | Bundle checks | bn-2ey, bn-1td |
| Causality | Second-oracle controls | bn-hnf5, bn-2t9h |
| Oracle | Second oracle | bn-hnf5, bn-hm3e |
| Reproduction | Intermittent profile and retest | bn-esx7, bn-1g9c |
| Freshness | Fix applicability and report snapshots | bn-3jst, bn-1vw |
| Disclosure | Closure, enforced custody, complete accounting | bn-18gy, bn-3pfw, bn-398i |

## Invariants

| Plan IDs | Remaining gate | Bone |
| --- | --- | --- |
| INV-01, 02, 06, 28, 29 | M2.10 red-team public path | bn-30y6 |
| INV-03, 07, 08, 09, 20, 36, 37 | Second-oracle cases | bn-hnf5, bn-2t9h |
| INV-04, 05, 35, 42, 47, 50 | Report snapshots, bundle checks, objection commands | bn-1vw, bn-2ey, bn-1td, bn-hy3g |
| INV-10, 11, 51 | Retest and disposition commands | bn-2qeo, bn-akc7, bn-3jst |
| INV-12, 13, 14, 25, 41 | Native crash matrix | bn-2kqf, bn-3rtt |
| INV-18 (and INV-16 for accounting) | Budget, attribution and live shared-pass serialization: `just budget-check` | bn-398i |
| INV-15, 21, 30–34, 43, 46 | Isolated setup, M2 read commands as they ship | bn-13w6, bn-3ftz, bn-39hx |
| INV-16, 49 | Isolated broker, live enforced authority | bn-3qi8 |
| INV-17 | Required enforcement unavailable: `just enforcement-check` | bn-3hvt |
| INV-19, 40 | Live cleanup, prior objects, engagement closure: `just prior-object-check` | bn-18gy |
| INV-22, 23, 24 | Seeded secrets in reports and exports, adversarial input, refusal | bn-22ck, bn-1jxq, bn-1xki, bn-1vw, bn-bv9 |
| INV-26 | Storage-fault profile: `just storage-fault-check` | bn-jjy |
| §9.1 (E§12 latency and WAL) | CLI latency and WAL benchmark: `just cli-bench DIR OUT` | bn-1ia |
| INV-27 | Bundle evidence handling | bn-bv9, bn-2ey |
| INV-38 | Isolated custody and scored-harness preflight | bn-3pfw, bn-sdz3 |
| INV-39 | Broker refuses worker admissions; `crates/scourge/tests/broker_refusal_process.rs` | bn-3qi8 |
| INV-45 | Changed, expired and revoked pass: `just pass-check` | bn-t48j |
| INV-48 | Report treatment | bn-1vw |

## Retraction branch (M2.6.5, bn-g53f)

The shipped Investigation 0.1.0 (source commit `6a0c5ed8`, executable SHA-256
`c368ab4d8e05...d4fc`) has the retraction query. `schema --list` offers
`artifact.withdraw`, `source.withdraw`, `observation.retract` and
`assessment.retract`. `evidence read` and `show` report `evidentiary_use.state`
(`in_use`, `partially_withdrawn` or `withdrawn`) for the artifact and its
lineage, and keep the withdrawn bytes readable and labeled. The status function
now has the branch (§5.1): a record that cites retracted evidence, or is
itself withdrawn, is `stale`, so a lead resting on it is `needs_review` and
names that record. It is not `integrity_failure`, because the bytes are
present. The bridge adds `Evidence::read_labeled` for this and no other use;
`read` and derivative input still refuse withdrawn evidence. Checks: the unit
test `retracted_cited_evidence_makes_the_status_record_stale_not_broken` (a
retracted flow original, experiment or the record itself) and, on the pinned
binary, `withdrawal_refuses_direct_and_inherited_evidentiary_use`, which also
asserts the labeled read for a direct, an inherited and an entire withdrawal.

## Rebuild the local record index (plan §9.4, bn-1o3)

Two different things answer a damaged record index, and they must not be
confused.

**Diagnosis is read-only.** `scourge doctor`, `status`, `next` and `handoff`
only read the coordination store. A chain whose index, head or links do not
agree is reported as `INTEGRITY_FAILURE` (and as `broken_chain` in the
orientation reads). They repair nothing, and they send nothing.

**`scourge repair index` is a local repair that writes.** It is an operator
command: the broker refuses it from a worker with `AUTHORITY_REQUIRED` and the
advice type `worker-local-repair`. For the selected engagement it:

1. reads every completed publication intent in sequence order (the write-ahead
   ledger) and the record original each one names from the qualified evidence
   store;
2. checks, for each record, that its bytes hash to the intent's digest, that
   it names the same engagement, sequence, record, run and predecessor, and
   that the intents form an unbroken chain from sequence 1;
3. only then rewrites the derived `verifications` rows and the engagement
   head in one transaction, restoring the index's immutability triggers
   before it commits, and appends one `repair.index` audit event.

In the same transaction it drops the engagement revision row that an
`engagement stop` before bn-2vqc indexed as a copy of the head row. That row
named a manifest whose own revision is the one before it, so every linked read
(`report`, `show --depth full`) failed with `INTEGRITY_FAILURE`. A row is
dropped only when the stop fence names it, it is the latest revision, the row
before it names the same manifest artifact, manifest digest and pass digest
(a manifest's bytes carry its revision, so no amendment can index one manifest
twice), the engagement has an `engagement.stop` audit event, and no request
key was admitted against it. The fence moves back to the revision before it,
and the response names both as `repair.dropped_stop_copy`
(`dropped_revision`, `fenced_revision`). A copy that a later amendment or
resume buried under a newer revision is left alone.

The repair is repeatable. On an index that already matches its chain it
writes nothing (`index-intact`, no new revision). If it stops at any point,
including a kill, the transaction rolls back and the previously visible index
is unchanged, so the same command is retried from the same chain. If the
evidence store cannot be read (`DEPENDENCY_UNAVAILABLE`) nothing is checked or
changed.

A broken chain stays visible. A gap, a wrong predecessor, an original that is
missing from the evidence store, or bytes that do not match the record are
reported as `INTEGRITY_FAILURE` with `repair.broken_at_sequence`,
`repair.reason` (`gap`, `broken-link`, `missing-original`,
`record-mismatch`) and `repair.changed: false`; the index is left as it was.
The repair never deletes or completes a record. Evidence originals, runs,
unknown effects, owed cleanup, pending and superseded intents, staged
candidates, leads and the existing audit history are not read for writing and
are not touched. Run reconciliation stays with `run reconcile` (M1.7).

Example on a copy of the workspace. The operator binding belongs to the
workspace's own path, so a copy at another path is unbound. Set the original
aside and let a copy take its place; the original stays the way back:

```
mv ./work ./work.orig && cp -a ./work.orig ./work   # the copy takes the path
scourge --workspace ./work doctor                   # read-only diagnosis
scourge --workspace ./work --engagement demo repair index
scourge --workspace ./work --engagement demo --format json next
# satisfied: rm -r ./work.orig.  Not satisfied: rm -r ./work && mv ./work.orig ./work
```

`repair index` prints `repair.head`, and one entry per rebuilt record with its
`record_id` and `record_digest`. Compare them with the known-good record IDs and head (`scourge show V-...`)
before you remove the set-aside original.

Checks. Unit tests in `scourge-core` (`store::tests::`):
`rebuild_restores_a_damaged_index_to_the_known_good_copy` (three kinds of
damage compared with a known-good copy by record IDs, heads and every
untouched table, plus the audit history prefix),
`repeat_rebuild_writes_nothing_and_gives_the_same_index`,
`interrupted_rebuild_leaves_the_visible_index_and_is_retryable` (an
interruption after each write statement, and one while reading originals) and
`broken_chain_or_missing_original_stays_an_integrity_failure`, and
`stop_copy_repair_keeps_every_row_it_cannot_prove_was_copied`; in
`verification::record::tests::`,
`repair_drops_the_revision_a_pre_fix_stop_copied_and_the_report_reads_again`
builds the pre-bn-2vqc state and reads the finding again after the repair. The process
test `read_process::qualified::passive_reads_stay_local` shows the refusal
without qualified evidence, and the native lane (`just _evidence-read-check`,
`read_process -- --qualified`) runs `repair index` against the pinned
Investigation for the rebuild, the repeat, a missing original and a
pre-bn-2vqc stop copy (the lead reads `INTEGRITY_FAILURE` before the repair
and reads again after it).
`broker_process` asserts the broker refuses it from a worker.

## Fixtures

| Plan IDs | Remaining gate | Bone |
| --- | --- | --- |
| F-12 | Native crash matrix | bn-2kqf |
| F-13 | Failure effects (store test and the budget-draw row) | bn-2kqf |
| F-44 | Real-backend accounting, outside spender: `just budget-check` | bn-398i |
| F-15–F-19, F-47 | Live fix checks | bn-akc7 (`just retest-fixture-check TEAPOT INVESTIGATION HALLPASS`, plus the in-process `each_fixture_fix_mode_produces_its_specified_property_and_functional_pair`); paired retest of a state-change claim: bn-3kz3 (the same lane's state-change scenario, plus the in-process `a_state_change_claim_retests_paired_against_both_builds`) |
| F-46 | Intermittent retest: miss probability and profile carry-through (`verification::record::tests::an_intermittent_retest_states_the_miss_probability_of_its_rounds`, `planning::retest::tests::f46_*`); native: `just intermittent-retest-check TEAPOT INVESTIGATION HALLPASS` (2-in-10 seeded baseline, 14 and 80 round retests, run twice; the 80-round retest is long; then `status` prints `bound` with no integrity blocker and counts all 36 linked records) | bn-isz7, bn-1g9c, bn-3kz3 |
| F-52, F-53 | Retest integrity and supersession | bn-3jst |
| F-23, F-24, F-43 | Fix applicability, report (report views: `verification::record::tests::report_views`, `f23_*` and `f43_*`; native: `just retest-fixture-check` runs `scourge report` after the real fix) | bn-3jst, bn-1vw |
| F-45, F-50 | Offline bundle checks, audience | bn-2ey, bn-1td, bn-1vw (native: `just recipient-check TEAPOT INVESTIGATION HALLPASS`, a clean network-less jail that follows `docs/recipient-instructions.md`) |
| F-27 | Live cleanup, prior objects | bn-18gy |
| F-29 | Inert evidence (objection retention is `f29_refuting_a_verified_finding_that_cites_a_target_response_is_an_objection`) | bn-22ck |
| F-30 | Hostile configuration; `crates/scourge/tests/poisoned_config_process.rs` | bn-vv5h |
| F-31 | Model-refusal scoring | bn-1xki |
| F-32 | Eight attempts against isolated custody | bn-33ix |
| F-40 | Shared versus separate principals; `rounds::tests::pre_shared_owner_objects_are_false_with_separate_principals_only` | bn-2ds1 |
| F-49 | Broker refuses verifier material; `crates/scourge/tests/broker_refusal_process.rs` | bn-3qi8 |
| F-33, F-34, F-35 | Scored trials and adjudication | bn-33g4, bn-1p5h, bn-xg39 |
| F-41 | Second-oracle qualification | bn-9ddv, bn-hnf5 |
| F-48 | Report treatment (`report_views::f48_f35_instrument_findings_are_leads_and_no_finding_is_not_secure`) | bn-1vw |
| F-51 | Operator check and draft | bn-3jd, bn-28q, bn-iv7 (M1.11) |

## M0 additions

| Addition | Bone |
| --- | --- |
| M0-ADD-02 interrupted-capture qualification | bn-3rtt, reused in the Tier 1 runner (bn-e8ro) |
| M0-ADD-03 collection-scope and existence-scope cases, adjudicated independently | bn-1p5h (referee audit) |

The M1.9 gates in m1-checks (cold decoys, supplied-lead F-37, class scope and
cold-worker argv for INV-15 and F-01 to F-42) were met by bn-360 in run r6.

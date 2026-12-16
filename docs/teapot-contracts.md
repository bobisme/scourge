# Teapot instrument contract

This is the M0.1 observation for plan §7.2, not a promise that the verifier's
requirements are met. The machine-readable argument, result and error schemas
are captured under [`fixtures/contracts`](../fixtures/contracts/); their
`schema-*.json` files are verbatim `teapot schema ... --json` envelopes. Each
other JSON file records a real invocation, argv excluding the executable, exit
code and unmodified JSON output. Values such as ports, process IDs and paths
are specific to that capture. All target traffic was to a temporary loopback
HTTP server; the project and engine were isolated and the engine was stopped.

The [inventory](inventory.json) is a historical snapshot: its Teapot checkout
HEAD is source evidence, and its installed digest identifies different bytes.
The installed binary reported no commit, and those bytes were no longer present
when these captures were made. The contract manifest identifies a separate
clean, locked offline build from the exact recorded Git object, not a claim
about the provenance of that historical binary. A build digest is specific to
its toolchain and source export path. The capture harness refuses a binary
whose digest or inventory source pin differs from the manifest.

## Current pin: Teapot main, protocol 2

Scourge now pins Teapot main `25b14a21b` (bn-32if), a release build whose
SHA-256 is `5cc3b20d…`. Teapot main speaks protocol 2 and carries the `teapot
oob` callback collector that `web.ssrf-callback.v1` needs. Its captures,
schemas and manifests are in
[`fixtures/contracts/teapot-main`](../fixtures/contracts/teapot-main/). The
verifier, the planner, the demo and the request-reference lane read that
directory. The files directly under `fixtures/contracts` are the historical
M0 observation. They stay byte-identical because the frozen M0 lock
(`evals/m0-baseline/materials.lock.json`) pins their digests. A verification
bundle recorded by the older build still decodes, because flow reads also
accept the historical read-flow schema.

The new pin brings these changes from Teapot main:

- `config list` can report `intercept.websocket-*` byte, capacity and
  timeout bounds once intercept settings change. The gate admits them only
  as integers.
- A fresh project carries Teapot's bundled scripts.
- A macro step refuses an untyped text body as a possible literal secret. A
  JSON body with a `Content-Type` header is accepted.
- `proxy start --enforce` first asks Playpen `version --format json` for the
  pass-broker identity (the hallpass commit Teapot is built with and
  `pass-broker-v1`). Without it Teapot refuses as
  `playpen-pass-accounting-unsupported`, before the loopback
  `pass-not-enforceable` check.

Each command below is an argv array after the binary, with `P` the project
directory and placeholders each representing one argument. JSON is requested
with `--json`; `advice` accompanies each top-level result. Schemas, rather than
examples below, are the complete output-shape reference.

| Operation | Exact argv and principal JSON result |
|---|---|
| Describe | `--project P --json version` → `version` including `answered_by`, `protocol`, `commit`, and `engine` with `instance`, `project_id`, `enforced`, `policy_locked`; `--project P --json proxy status` → `proxy.engine` and `proxy.health`. Require `answered_by: engine` and match the instance; the CLI alone can answer when no engine is running. |
| Check session | `--project P --json sessions check NAME --url URL` → `check.state`, `reason`, `session_flow`, `anon_flow`, `units`. It sends two requests, not a passive identity test. The captured fixture has `unknown` and `no-rule`; logged-in is not an identity assertion. |
| Send | `--project P --json requests send METHOD URL --session NAME` → `sent.flow` (nullable), `sent.hops[]` with flow, outcome and status, plus `relogin` and `csrf`. Add repeated `--header VALUE`, `--body VALUE`, `--set VALUE`, or `--follow N` only as needed. The success fixture uses a single GET. |
| Multi-step plant | `--project P --json --yes macros run NAME --session NAME` → `run.job`, `outcome`, `steps[]` with each `flow`, and `units`. `--until N` bounds steps. The fixture actually executes a two-step macro. `--project P --json --yes flows replay --macro NAME --step N --session NAME --set EDIT` runs preceding macro steps then replays the selected step with edits; its schema is captured, but that variant was not run here. |
| Read flow | `--project P --json flows show ID --base64 --stored` → `flow` with heads, body base64 and `*_body_info`, state, URL and timing. Bodies are windowed (default 32768, maximum 1048576 per call); use `--offset N --max-body N` and inspect completeness. Captured heads are rendered strings, not proof of original wire bytes. |
| Dry run | `--project P --json macros run NAME --session NAME --dry-run` → `run.units`, `units_left`, `steps`, `dry_run`; `requests send ... --dry-run` instead describes scope and explicitly does not consult the pass. `authz compare ... --sessions NAMES --dry-run` offers its own count and ceiling comparison; it is not a general recipe planner. |
| Units left | `--project P --json pass show` → `pass.ceilings[]` with request `spent`, `left`, `unused` when a ceiling exists. Captured result is unbound with an empty array: it does not demonstrate a pass counter. |
| List jobs | `--project P --json jobs list --limit N` → `jobs[]`, bounded to 1000; use `--before ID` to page. Records include state, times, sent, units, reason and live. |
| Cancel | `--project P --json jobs stop ID` → `stopped.jobs[]`; observe again via jobs list. The capture uses `--all` with no running jobs; it does not establish in-flight cancellation. Ordinary synchronous request sends are not necessarily jobs and no per-send cancellation is established. |
| Edit surface | `--project P --json rules list`, `intercept status`, `intercept rules list`, `scripts list`, `sessions show NAME`, `config list` → respectively `rules`, `intercept`, `rules`, `scripts`, `session`, `settings`. Capture all at start and end, and investigate script hooks, CSRF and relogin; these reads alone do not prove no transformation occurred between snapshots. No bypass mode was established. |

On successful send the returned integer `sent.flow` is the usable lookup, and
each hop supplies a flow where captured; macro steps return their own IDs.
The API also makes flow nullable. This is not a caller-supplied durable
idempotency or correlation key: if the process loses its reply, the returned ID
cannot be relied on. `@last` or searching history cannot safely attribute a send
under concurrency. Unknown outcomes and missing capture require reconciliation;
do not retry a state-changing send as though it was absent. The capture does
not establish complete original HTTP wire bytes, a per-request ledger receipt,
or atomic edit-surface isolation. See [stack facts](stack-facts.md) for the
source-level accounting and pipeline qualifications. No evidence here qualifies
enforcement, pass limits, interrupted sends, concurrency or cancellation.

To reproduce, export the commit recorded in
`fixtures/contracts/teapot-main/manifest.json` and build Teapot with its lockfile
offline, in release mode, with `TEAPOT_GIT_COMMIT` set to that commit. Run `python3 scripts/teapot-contracts.py
--binary /absolute/path/to/teapot` for schema equality and focused semantic checks;
`--capture` replaces the recorded fixtures. A different build digest is refused,
even if built from the same commit. The check is not a full JSON Schema validator
or M1.3 integration suite.

## Scourge invocation conformance

Run `SCOURGE_PINNED_TEAPOT=/absolute/path/to/teapot cargo test -p scourge-core
--test teapot_invocation --locked -- --ignored` with the binary from the
contract manifest. Use a short `TMPDIR` to leave room for Teapot's Unix
socket path. The test uses a disposable project, explicit Teapot directory
environment and an owned loopback HTTP fixture. It checks the captured
operations and both dry-run variants, including the `--before` jobs cursor.
A second pinned test sends one named-session request, runs a declared
two-step plant, replays its second step with an edit, reads every resulting
flow by ID, and then repeats a send after forcing capture failure. Its traffic
stays on the owned loopback listener.

Passive calls sent zero target requests. The explicit session check sent a
session probe and an anonymous control. The fixture checks that both omit
cookie, authorization, proxy-authorization and API-key headers. A bound-instance
mismatch prevented the session check from running. The test covers the live
unbound-pass result. The stored-flow read uses the probe's exact ID and checks
both whole and windowed response bytes with no additional target requests. The
exact job stop test uses a terminal row seeded in the disposable project. It
repeats the stop and observes the same completed row each time. Regular Rust
tests cover in-flight cancellation reply variants, missing observations,
inconsistent IDs, subprocess cleanup and native or wrapper errors. The pinned
run qualifies repeated cancellation of a terminal job. The race tests use
simulated native replies.

The typed flow read keeps stored body windows and their capture metadata with
the original native JSON reply. Teapot's header fields are rendered text and
may be truncated. When Teapot records an edited sent form, the reply carries
that form alongside the captured one. An exact stored ID identifies a row in a
bound project. Run and step attribution require an independent reference.

Job cancellation accepts a job identity recorded for a run and checks its
bound engine before dispatch. It returns the stop acknowledgment and a
separate exact-ID observation from a bounded jobs page. A missing row leaves
follow-up termination unconfirmed. A local transport loss after the stop
subprocess starts leaves the stop request unconfirmed.

`Teapot::send` invokes the frozen `requests send` argv, including only the
optional header, body, edit and follow flags the caller supplied. Its
per-send reference is the reply's nullable `sent.flow`, which must equal the
first hop's flow. Teapot offers no caller-supplied durable reference: if the
local reply is lost, that ID cannot be looked up, and the upstream request
remains open. A follow-up read by a retained ID is read-only.

`Teapot::run_macro` invokes `--yes macros run`, optionally bounded with
`--until`. `Teapot::replay_macro` invokes the frozen schema-only
`--yes flows replay --macro … --step … --session … --set …` variant; the M0.7
capture entry for it remains `null`. The pinned M1.3 test qualifies the tested
two-step live shape only, and does not relabel the frozen M0 capture. Every
step keeps its own `StepRun`: primary, login, and retry flows are typed and
bound to the step that caused them, never merged across steps.

Teapot can report a send outcome while retaining no flow, because capture was
off or was lost. `DispatchEvidence::NoFlow` keeps that state distinct from
`NotSent`, which only a recorded refusal, dry run, or unrun step establishes.
A missing flow is therefore never presented as proof that a request was not
sent. The pinned capture-failure case sets a disposable project's
`budget.min-free-mib` above the free space, starts the engine in
`capture-failed`, and confirms the loopback request arrived with a null flow
in the native reply.

The stored-flow read keeps exact stored body windows beside Teapot's rendered
heads, which are not proof of original wire bytes. It also keeps the flow's
method, status, origin, parent/retry links, tags, note and timing. Teapot's
flow record has no separate destination field, so `destination` is the
`scheme://authority` prefix of the recorded URL.

`scourge_core::teapot` checks the bound project, instance and enforcement
state across separate native invocations. The CLI selects the engine from
the current project lock at each connection. It has no argument for an
expected instance, so the surrounding checks can detect observed changes
without making instance selection atomic with a session probe.

On Linux, each local subprocess has 120 seconds to exit and close both
output pipes. The transport drains both pipes together and caps each at
16 MiB plus one newline, enough for Teapot's maximum server frame rendered
as compact JSON. It discards capture on deadline or overflow, stops the
subprocess group and reaps the direct child. Operator-bound wrappers must
keep their helpers in the subprocess group. A transient
`ExecutableFileBusy` spawn error is retried for up to 100 ms before it is
reported; a concurrent fork can briefly hold an inherited write descriptor to
an executable another local operation is replacing. The executable has not
started in that case, so no effect is repeated. A deadline is
`TRANSPORT_UNAVAILABLE` and output overflow is `INVALID_NATIVE_OUTPUT`.
Both return `DEPENDENCY_UNAVAILABLE` with a redacted diagnostic that preserves
any observed native or wrapper exit. Timing out locally leaves engine-side
session probe dispatch unconfirmed.

## Accounting observations

`Teapot::begin_accounting` takes the declared run ID, request key, approved
pass ID and digest, and resolved absolute pass file. It reads one bounded
native jobs page, `pass show`, and the optional macro dry run.
`AccountingCapture::finish` takes new pass and jobs observations through the
same binding. Each read is bracketed by version probes for the configured
engine, project and pass file. The pass reads also check the approved digest,
pass state, lock and enforcement. These are separate observations. Teapot's
argv does not atomically pin an engine or establish what happened between
reads. A changed pass, observed instance change, decreasing spent counter,
increasing remaining counter, or changed counter ceiling fails closed.

The finished observation contains the frozen `scourge.accounting.v1` record
and its artifact originals. Each artifact carries the command phase, observed
time window, native and wrapper exit status, exact stdout bytes and their
SHA-256. The caller owns persistent evidence storage and the operation between
the snapshots. Partial artifacts stay available when a later read fails.
Native command failures retain the adapter's structured, redacted diagnostic.
A native count outside the immutable record's exact integer range keeps its
original artifact and refuses projection into the record.

`pass show` gives pass-level spent, left and unused values. Each missing
endpoint or individual value remains null, and continuity checks compare
only pairs of observed values. The macro estimate is the requested count,
and its reported `units_left` supplies the nullable dry-run ceiling. The
adapter's comparison is an estimate at observation time, with neither a
reservation nor a guarantee of admission. The preflight API returns
`BUDGET_REFUSED` for an estimate above the observed macro ceiling and
`ACCOUNTING_UNESTABLISHED` when capacity cannot be established or the caller
requires exact per-run costs.

The bounded job observations are useful context. This Teapot pin exposes
neither a job-to-Scourge-run correlation nor evidence covering other pass
spenders, so job IDs from the list stay in the original evidence and
attribution remains `unestablished`. The adapter is not given authenticated
run job receipts here. Run job IDs, admitted, observed sent and charged stay
unset. The proxy status schema does not type its health allocator fields, so
held units remain null. The raw jobs and counters support no per-run debit.
Accounting reads use only version, jobs list, pass show and macro dry-run
argv. The pinned disposable test seeds one job and an existing ledger
reservation through the fixture, then checks the accounting reads leave the
ledger, pass, macro, job and flow observations and target request count intact.

## Verifier edit and enforcement gate

The run coordinator can use `Teapot::with_verifier_admission` with its
named sessions and the engagement's required enforcement to take the
start snapshot before any target-capable work, including a session check.
It can use `Teapot::verifier_preflight` again for the final snapshot. Both
paths read `version`, `proxy status`, `pass show` and the six pinned
edit-surface commands. Every captured edit reading has a redacted
typed report when its decision fields can be decoded. Its digest
covers compact JSON of the native result, excluding envelope advice.
The pinned session operation is `sessions show`. An unexpected values
payload yields neither a typed report nor a digest for that session.

Each refusal carries the edit readings and enforcement facts observed
before it, along with native and wrapper exit evidence and any invocation
diagnostic. Unavailable readings remain absent. This allows the run to
retain an active final surface for its record. Keep native result digests
and the typed reports within verifier custody.

The gate uses the regular listener and a conservative configuration
profile. It admits recognized scope, pass and passive session settings,
corroborates the configured rules and intercept state, and refuses
unclassified configuration, active edits, request or response hooks, and
session relogin, logged-out rules or a paused session. Cookies and CSRF
tokens a verifier session holds are admitted: the target sets them (bn-22su).
A send whose `sent.csrf` reports a replaced token, a fetched source page or
a note is refused as `session_behavior` instead. At run end the gate also
compares each verifier session's `logins`, `created_at`, header names and
secret names, and the `config list` digest, with the start observation; a
difference yields `session_replaced` or `configuration_changed`. An
unavailable or inconsistent edit surface yields `INSTRUMENT_EDITS_ACTIVE`. An unestablished engine identity
or enforcement state, or failure to meet required egress enforcement,
yields `ENFORCEMENT_UNAVAILABLE`. Native `pass-not-enforceable` retains
its refusal evidence. The gate checks the live pass and policy lock across
the pinned replies. The run's authority and accounting checks are separate.

The ignored `pinned_verifier_gate_refuses_before_target_traffic` test uses
the exact Teapot binary and a disposable loopback sink. It exercises the
Teapot startup refusal with a probe-only Playpen stand-in. A clean
admission calls a test dispatcher and the sink counts its request.
The same dispatcher sees zero invocations on the tested refusals.
The version checks around native invocations detect observed identity
changes. Separate snapshots leave room for changes between reads or
before external dispatch.

## Engagement draft reads

`scourge engagement draft --from-teapot` uses the passive adapter on the
Teapot project bound to the selected engagement's instrument. These reads
are not part of the frozen `scourge.teapot-argv.v1` set; like the lead
intake reads above, they are local project-store reads that Teapot
documents as read-only and answers without an engine:

- `--project P --json sitemap show --all --limit 10000` for the method and
  path template of every node.
- `--project P --json params list --location json --limit 500 --offset N`
  for the names of top-level JSON request-body fields. `--values` is never
  passed, and sample values are discarded.
- `--project P --json sitemap show --all --limit 10000 --filter
  'req.body~/[{,]\s*"NAME"\s*:/'` once per field name, for the nodes whose
  requests carried that field. Only names of letters, digits, `_` and `-`
  are queried.

The operator registry pinned in the engagement's verifier runtime, when
there is one, comes from the workspace binding, not from Teapot; it decides
which captured routes become properties (README, "Draft the properties").
A reply with a `backlog`, `more`, `folded` or `filter_cut` value is refused
rather than drafted from part of the capture. Counts, statuses, sessions
and shape keys are dropped. The draft never invokes `findings`, `leads`,
`authz` or any traffic-capable command. The ignored
`qualified_draft_from_the_fixture_capture_is_partial_traffic_free_and_blind_to_findings`
test checks against the pinned binary that the pass counter and newest
flow are unchanged by a draft, and that the draft is byte-identical after an
`authz compare` and an `authz.idor` scan that records a finding.

## Surface map reads

`scourge map` uses the same passive adapter on the Teapot project the
engagement explores in: the bound project under shared custody, the
operator-bound exploration project under isolated custody (as `lead add`
hints; the verifier's project is never read in its place). Like the draft
reads, these are local project-store reads that Teapot documents as
read-only and answers without an engine:

- `--project P --json sitemap show --all --limit 10000`, the draft's read,
  keeping each node's `sessions` as well. The same refusal of a lagging,
  cut or folded view applies.
- `--project P --json params list --location L --limit 500 --offset N` for
  `L` in `path`, `query` and `json`: each row's location, name, endpoint
  count and example endpoint. `--values` is never passed; samples are
  discarded.
- `--project P --json authz matrix --limit 1000 [--after CURSOR]`: each
  row's method, host, path and reference, and each default column's
  session, state and reference. A repeated cursor is refused.
  Statuses, lengths, similarities, flows, reasons and diff commands are
  dropped. Teapot shows at most 8 columns; the map states how many
  sessions with results were not read.
- `--project P --json leads list --state all --limit 1000 [--after ID]`:
  each Teapot lead's id, rule, state, `tested`, endpoint and point name.
  Titles and follow-up commands are dropped. A page that ends on the id it
  was read after is refused. Pages are in rank order, so a rank that moves
  between pages can skip or repeat a Teapot lead; the map says so.

The map is all or nothing: if any read fails, the surface is unknown and
the map answers from the declaration, the registry and the coordination
store with a blocker. It never invokes `findings`, `flows`, `crawl`,
`scan` or any traffic-capable command. The `map_process` tests check the
exact argv against a stand-in, that no value, title or follow-up reaches
the output, that the coordination store is byte-identical, and that a
listener the capture names as the target sees no connection. They also run
a bound `map` under the seccomp read guard with socket, connect and send
forbidden in the CLI and the stand-in it starts, and page both the matrix
and the Teapot lead list across two pages and refuse a repeated cursor.
Teapot's site map keeps at most 16 session names per node and cuts names
at 128 bytes; the map states both limits.

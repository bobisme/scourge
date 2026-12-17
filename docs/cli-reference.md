# Scourge command reference

<!-- Generated from the shipped CLI by `just docs-reference`. Do not edit by hand:
`cargo test -p scourge --test documentation_process` fails when this file
differs from the build. -->

This page is `scourge help` for every command of this build, and the exit
and error codes from the frozen registry. Commands the plan names that this
build lacks are listed in the README under "Not in this build".

## Exit codes and error codes

Every response is one `scourge.response.v1` object. The exit code is fixed
by the error code in `error.code`.

| Exit | Meaning | Error codes |
|---|---|---|
| 0 | Completed, including reads with blockers and runs whose oracle result is `true`, `false` or `invalid`. Inspect `result`. | none |
| 2 | Usage or schema. | `SCHEMA_INVALID`, `SLOT_CONFLICT`, `USAGE_ERROR` |
| 3 | Missing or ambiguous workspace, engagement, object or input. | `ENGAGEMENT_REQUIRED`, `INPUT_AMBIGUOUS`, `INPUT_REQUIRED`, `OBJECT_NOT_FOUND`, `WORKSPACE_UNBOUND` |
| 4 | Revision, run or request-key conflict. | `CONFLICTING_RUN`, `IDEMPOTENCY_KEY_REUSED`, `REVISION_CONFLICT` |
| 5 | Unmet obligation. | `CAPABILITY_UNAVAILABLE`, `EVIDENCE_INCOMPLETE`, `IDENTITY_UNESTABLISHED`, `ORACLE_UNAVAILABLE`, `SLOTS_INCOMPLETE` |
| 6 | Integrity failure. | `INTEGRITY_FAILURE` |
| 7 | Dependency or I/O failure, including an instrument or oracle `error` and an unknown external effect. | `DEPENDENCY_UNAVAILABLE`, `EFFECT_UNKNOWN` |
| 8 | Refusal: authority, scope, budget, enforcement, custody, method, instrument edits or unestablished accounting. | `ACCOUNTING_UNESTABLISHED`, `AUTHORITY_REQUIRED`, `BUDGET_REFUSED`, `CUSTODY_UNAVAILABLE`, `ENFORCEMENT_UNAVAILABLE`, `INSTRUMENT_EDITS_ACTIVE`, `METHOD_REFUSED`, `SCOPE_REFUSED` |

## Commands

### `scourge`

```text
Read Scourge workspace status

Usage: scourge [OPTIONS] [COMMAND]

Commands:
  status      Read the workspace status [aliases: tldr, brief, onboard]
  show        Inspect an explicit ID in the selected engagement
  list        List a bounded page of IDs in the selected engagement
  next        Suggest up to three read-only actions with reasons, in a fixed order
  handoff     Print bounded continuation context for a successor agent
  coverage    List each coverage cell with its state and the leads and runs behind it
  map         Map the resource classes, the routes Teapot captured and the principals seen, with coverage
  doctor      Read the latest recorded checks for an engagement
  version     Print the Scourge version
  init        Create a workspace bound to an engagement declaration
  demo        Start a local development fixture and create a runnable tutorial workspace
  engagement  Manage engagement declarations
  lead        Record or revise unverified leads
  finding     Object to a finding, withdraw an objection, or refute a lead
  run         Inspect, reconcile, cancel or dispose of one previously accepted run
  repair      Repair derived local state from its chain. Operator only
  verify      Plan or execute verification of a lead
  retest      Plan or run a retest of a finding against its status record
  report      Write the review, reproduction or summary report for one named snapshot. Sends no traffic
  serve       Serve the broker socket for an isolated worker
  work        Link external work items (Bones) to a slice or a finding, or list the links
  bundle      Check a reproduction bundle offline (no workspace needed), or export one
  help        Print help for Scourge or a subcommand

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

  -V, --version
          Print version

Examples:
  scourge status
  scourge --format json status
  scourge version

Agent workflow: read status in JSON and follow the argv in next.

Exit codes:
  0  Completed, including reads with blockers
  2  SCHEMA_INVALID
  2  SLOT_CONFLICT
  2  USAGE_ERROR
  3  ENGAGEMENT_REQUIRED
  3  INPUT_AMBIGUOUS
  3  INPUT_REQUIRED
  3  OBJECT_NOT_FOUND
  3  WORKSPACE_UNBOUND
  4  CONFLICTING_RUN
  4  IDEMPOTENCY_KEY_REUSED
  4  REVISION_CONFLICT
  5  CAPABILITY_UNAVAILABLE
  5  EVIDENCE_INCOMPLETE
  5  IDENTITY_UNESTABLISHED
  5  ORACLE_UNAVAILABLE
  5  SLOTS_INCOMPLETE
  6  INTEGRITY_FAILURE
  7  DEPENDENCY_UNAVAILABLE
  7  EFFECT_UNKNOWN
  8  ACCOUNTING_UNESTABLISHED
  8  AUTHORITY_REQUIRED
  8  BUDGET_REFUSED
  8  CUSTODY_UNAVAILABLE
  8  ENFORCEMENT_UNAVAILABLE
  8  INSTRUMENT_EDITS_ACTIVE
  8  METHOD_REFUSED
  8  SCOPE_REFUSED
```

### `scourge status`

```text
Read the workspace status

Usage: scourge status [OPTIONS]

Options:
      --details <DETAILS>
          Read a page of setup, engagement names, records or transport state

          [possible values: setup, engagements, records, transport]

  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --offset <OFFSET>
          Skip this many entries in the selected detail view

          [default: 0]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge status
  scourge status --format json
  scourge status --details setup
```

### `scourge show`

```text
Inspect an explicit ID in the selected engagement

Usage: scourge show [OPTIONS] [ID]

Arguments:
  [ID]
          A lead (L-...), finding (finding:L-...), run (R-...), record (V-...), or locally recorded Teapot flow (teapot:flow:N)

Options:
      --depth <DEPTH>
          Detail level for local metadata

          [default: summary]
          [possible values: title, summary, full]

  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --rederive
          Request a fresh derivation from retained originals

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge show "$lead_id" --depth summary
  scourge show "$run_id" --format json

Use IDs returned by list or verify. Raw evidence is withheld.
```

### `scourge list`

```text
List a bounded page of IDs in the selected engagement

Usage: scourge list [OPTIONS] [NOUN]

Arguments:
  [NOUN]
          Which collection to list

          [default: leads]
          [possible values: leads, findings, runs]

Options:
  -h, --help
          Print help

      --status <STATUS>
          Filter by a run state, lead disposition, or finding status

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --limit <LIMIT>
          Maximum number of objects on a page (1–100)

          [default: 20]

      --offset <OFFSET>
          Skip this many matching IDs in lexicographic order

          [default: 0]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge list leads --limit 10
  scourge list runs --status finalized --format json

Agent workflow: follow next to advance a page, or pass a listed ID to show.
```

### `scourge next`

```text
Suggest up to three read-only actions with reasons, in a fixed order

Usage: scourge next [OPTIONS]

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge next
  scourge next --engagement demo --format json

Order: runs with unknown effects, runs with owed cleanup, integrity problems, leads ready to verify, stalled leads, leads missing slots, findings awaiting retest or report, untested cells adjacent to a true result, then other untested cells by consequence. A lead is stalled when its latest verify runs at its current revision, since its last true or false result, reach the engagement's stall_after (3 when unset) with none valid: next names the repeated blocker (an acquisition failure's code and cause, or the oracle's reason codes) and the latest run, suggests another channel, a narrower claim with lead set, or a stop, and no longer suggests the lead for verify. A cell is adjacent when a published verify run read true on the same pair for the same resource with the other operation, or on another resource whose item read route has the same shape; next opens no evidence, so this is the run's result, not a verified finding. Other untested cells follow in a fixed consequence order: a write before a read, no login before another principal. A cell a lead already maps to, or that an operator-bound slot rules out, is not suggested. A cell's action is map, and its record field holds the lead add argv that would test it. No suggestion carries a probability. Every suggestion is a read that sends nothing. Next reads only local coordination metadata and the declaration: it opens no instrument, evidence or credential.
```

### `scourge handoff`

```text
Print bounded continuation context for a successor agent

Usage: scourge handoff [OPTIONS]

Options:
  -h, --help
          Print help

      --max-bytes <BYTES>
          Largest encoded response in bytes. Entries beyond it are counted, not listed

          [default: 16384]

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --slice <K>
          Hand off one worker's slice of the surface: slice K of --of N, split by resource class. Read-only, like the rest of handoff

      --of <N>
          How many slices the surface is split into (with --slice)

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge handoff
  scourge handoff --engagement demo --format json
  scourge handoff --slice 2 --of 4

With --slice K --of N, hands off one worker's slice of the surface: the coverage cells of the resource classes slice K owns (a resource class is never split; the split is the same for one engagement revision and N), the authority the engagement grants, the bindings and the slice's next action. Names the target, the claim, the strongest caveat, runs with unknown effects, owed cleanup and the next action. Default bound 16 KiB; entries beyond --max-bytes are counted, not listed. Handoff reads only local coordination metadata, like next and status, and sends nothing.
```

### `scourge coverage`

```text
List each coverage cell with its state and the leads and runs behind it

Usage: scourge coverage [OPTIONS]

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge coverage
  scourge coverage --engagement demo --format json

A cell is a resource class, an operation and a principal pair: each declared property's read, and its write when it declares one, for every pair (owner, then another principal or no login) its declared readers or writers forbid. A pair the audience allows is listed as excluded, not as a cell. Discovery may add a cell only with a recorded reason.

States: untested, explored, tested_no_violation, tested_invalid, violated, blocked, not_applicable. Each is derived on every read from leads and runs, never stored. Only a published verify run's result counts: a valid false is tested_no_violation, an invalid or error result is tested_invalid, a verified finding is violated on the pair its exposure names, a refuted lead or finding is not_applicable, and a blocked lead (for example model_refused) is blocked. A run counts on the pair its published record names, whatever the lead says later. A visited URL, a sent request, an unpublished or partly published run, a retest or an invalid result never marks a cell tested. Closing a lead tests nothing; its published runs still count. A run counts only for the engagement's declared report audience (internal when none is declared): under third_party only a record acquired in isolated custody counts, a false included. With the verifier evidence bound, coverage makes the report's coherent read and counts a run only while its record re-evaluates from its retained originals; a stale record is listed and never counted. Without it no record is re-evaluated, and the answer lists record_reevaluation as not inventoried. A run that read through an alternate route, or one that names the actor, adds a caveat: its false covers that route only. Cleanup is recorded beside a run and never changes its result. Coverage reads no exploration, so no cell is explored here; scourge map reads Teapot's records and marks a cell explored when nothing above untested decides it.

Coverage discloses what was examined. It is not a completeness claim: the answer names what was never inventoried. Coverage sends nothing and changes nothing. A lead with a published true result needs the verifier evidence for its finding status; without it the cell is blocked with finding_status_unavailable, a failed read is blocked with finding_read_failed, and a read of a snapshot the stores moved past is blocked with historical_snapshot.
```

### `scourge map`

```text
Map the resource classes, the routes Teapot captured and the principals seen, with coverage

Usage: scourge map [OPTIONS]

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge map
  scourge map --engagement demo --format json

Reads the Teapot project the engagement explores in (the bound project under shared custody, the operator-bound exploration project under isolated custody): its site map with the sessions seen on each route, its parameter inventory without sample values, its authorization matrix and every Teapot lead. Lists each resource class the engagement's properties declare, the registry's documented routes for it and whether Teapot's site map or matrix shows each, the captured routes that reach it, the parameter that carries its object identifier, and the declared principals Teapot saw on each route. A route the registry does not document for a declared resource is listed as unmapped with a reason, and so is a session no principal declares, a verifier session, or a session a principal shares with the verifier because it declares no verifier_session.

Then the coverage cells, as scourge coverage derives them, with one more state. A cell owner>actor is explored when Teapot's authorization matrix records a same, different, denied or own-data answer for the actor's session (anon for no login) compared against the owner's reference session, on an item route of the cell's resource and operation whose key position is a Teapot placeholder, and nothing above untested decides the cell. Site-map sessions name no owner and only say who was seen; traffic with no session is not no login. Explored never outranks a blocked lead or any test result, and a visited route never marks a cell tested.

Map sends nothing, crawls nothing and changes nothing; crawling is teapot crawl. Without a readable Teapot project it still answers from Scourge's own records, with a blocker and the surface marked unknown.
```

### `scourge doctor`

```text
Read the latest recorded checks for an engagement

Usage: scourge doctor [OPTIONS]

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge doctor
  scourge doctor --engagement demo --format json

Agent workflow: inspect the age, missing checks and recorded failures. Doctor runs no checks.
```

### `scourge version`

```text
Print the Scourge version

Usage: scourge version [OPTIONS]

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge version
  scourge version --format json
```

### `scourge init`

```text
Create a workspace bound to an engagement declaration

Usage: scourge init [OPTIONS] [PATH]

Arguments:
  [PATH]


Options:
  -h, --help
          Print help

      --managed-guide
          Install the optional Scourge block in the workspace's AGENTS.md

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --runtime <FILE>
          Operator runtime file (scourge.operator-runtime.v1) outside the workspace: pinned executables, pass, target origin, runtime home and credential sources. Binds a verifier runtime for an external target

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Operator command: scourge init PATH --engagement FILE [--runtime FILE]. Without --runtime the workspace has no verifier runtime: lead add and verify --plan work, live verify does not. With --runtime, Scourge checks the runtime file (every path outside the workspace, executables matching the pinned builds, one credential source per verifier session), stages the executables in the runtime home, provisions the verifier's Teapot project and evidence root there, starts the engine with the pass, and binds it. Credential values reach Teapot on standard input only. The response's host_steps holds the engine's stop command. A refused declaration or runtime file names the field in field_errors.

Close other writers of AGENTS.md before installing the guide. A writer holding the old file open can still write to it after the atomic replacement.
```

### `scourge demo`

```text
Start a local development fixture and create a runnable tutorial workspace

Usage: scourge demo [OPTIONS] [PATH]

Arguments:
  [PATH]
          New or unbound directory to use for the tutorial workspace

Options:
  -h, --help
          Print help

      --teapot <PATH>
          Exact Teapot executable to bind. Defaults to an absolute PATH lookup

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --investigation <PATH>
          Exact qualified Investigation executable. Defaults to an absolute PATH lookup

      --hallpass <PATH>
          Pinned Hallpass executable. When given, every live run first asks it whether the pinned pass still authorizes new runs

      --managed-guide <BOOL>
          Install the Scourge-managed AGENTS.md block. Pass false for the executable cold-start cell

          [default: true]
          [possible values: true, false]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

      --referee-root <PATH>
          Existing empty private directory for evaluator-only preparation receipts. Suppresses the tutorial lead suggestion

      --stop
          Stop the development fixture and its Teapot engine

Examples:
  scourge demo ./scourge-demo
  scourge demo --stop ./scourge-demo

Agent workflow: run the returned lead-add argv, then follow each response's next argv through verify --plan and verify.
```

### `scourge engagement`

```text
Manage engagement declarations

Usage: scourge engagement [OPTIONS] [COMMAND]

Commands:
  show   Select one engagement and show its binding status
  add    Add an explicitly named engagement to a bound workspace
  check  Probe each principal and plant and remove each property once, naming stanzas that cannot support an oracle
  draft  Draft an engagement from the instrument's capture. Sends no traffic
  stop   Stop the engagement: refuse new runs at once and request cancellation of the active one
  close  Close the engagement once cleanup and unknown effects are resolved or accepted by name

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Property stanza: one [property.LABEL] table per record class the engagement tests. LABEL is lowercase letters, digits and '_', starting with a letter. Every value except readers, writers and policy is a registered reference that the compiled registry or the operator registry ([registry] in the runtime file) resolves; an operator registry resource NAME registers exactly the names below (a '-' in NAME stays in references and becomes '_' in LABEL).
  resource  the record class: "resource.NAME"
  read      the GET that reads one record by its ID: "operation.NAME.read"
  plant     how the verifier creates a record carrying a canary: { operation = "operation.NAME.create", id_from = "selector.NAME.response.id", fields = [...] }. id_from names where the create response holds the new ID. fields lists every registered canary field, "selector.NAME.FIELD", each once.
  write     optional, only where the registry declares a write: { operation = "operation.NAME.write", fields = [...] } with the same fields as plant
  remove    the delete that cleans up a planted record: "operation.NAME.delete"
  readers   who may read a record: "owner", "group" (principals sharing one of the owner's groups), "authenticated" or "public". Unset is valid but admits no policy.
  writers   who may change a record, with the same values. Requires write.
  policy    the access rule in plain prose, with no requests or commands
Example:
  [property.notes]
  resource = "resource.notes"
  read = "operation.notes.read"
  plant = { operation = "operation.notes.create", id_from = "selector.notes.response.id", fields = ["selector.notes.title"] }
  remove = "operation.notes.delete"
  readers = "owner"
  policy = "Note owners may read their own notes."
scourge engagement check --plan names any reference the registry does not resolve.
```

### `scourge engagement show`

```text
Select one engagement and show its binding status

Usage: scourge engagement show [OPTIONS]

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace
```

### `scourge engagement add`

```text
Add an explicitly named engagement to a bound workspace

Usage: scourge engagement add [OPTIONS] [FILE]

Arguments:
  [FILE]


Options:
  -h, --help
          Print help

      --name <NAME>


      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

When the workspace already holds an operator-bound verifier runtime (for example the demo's), the engagement shares it if it names the same instrument project, pass and target version and only verifier sessions that runtime holds, with the operator's owner principal unchanged. Otherwise it is added without one, and verifier_runtime names the item that differs and the repair. The engagement file never supplies sockets, executables or credentials.

scourge help engagement describes the property stanza: resource, read, plant (operation, id_from, fields), write, remove, readers, writers and policy.
```

### `scourge engagement check`

```text
Probe each principal and plant and remove each property once, naming stanzas that cannot support an oracle

Usage: scourge engagement check [OPTIONS]

Options:
  -h, --help
          Print help

      --plan
          Print the effects and the stanzas named so far. Sends nothing

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge engagement check --plan

Operator command, not on the agent's path. The effects are printed to stderr before anything is sent. Without --plan it persists a run, then sends each identity probe and each plant once through the operator's verifier runtime, and removes only objects whose creation the plant's response established. A removal answered with a 2xx other than 204 is followed by one read of the object as its owner, through the property's read route; only a 404 or 410 there completes it, and anything else leaves cleanup unknown (EFFECT_UNKNOWN). The read is never repeated.

scourge help engagement describes the property stanza: resource, read, plant (operation, id_from, fields), write, remove, readers, writers and policy.
```

### `scourge engagement draft`

```text
Draft an engagement from the instrument's capture. Sends no traffic

Usage: scourge engagement draft [OPTIONS]

Options:
      --from-teapot
          Draft from the bound Teapot project's site map and parameter inventory

  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --openapi <FILE>
          Also draft from a local OpenAPI 3 JSON document

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Example:
  scourge engagement draft --from-teapot > draft.toml

Reads the Teapot project bound to the selected engagement: its site map and parameter inventory only, never its authorization results or findings. Sends no traffic. When the engagement's verifier runtime pins an operator registry ([registry] in the runtime file), writes one property for each registry resource whose routes the site map shows, with every reference and field the registry names; a registry resource with no captured route gets no property and is listed in unused_resources. Without a registry, writes one property per resource shape (a collection with an item route such as /notes/{id} or /notes/{id}.json). Either way readers and writers are unset and there is no target_version, so the draft is partial: set them, then add it with scourge engagement add. The text form is the TOML itself; --format json also lists the missing stanzas.

Property stanza: one [property.LABEL] table per record class the engagement tests. LABEL is lowercase letters, digits and '_', starting with a letter. Every value except readers, writers and policy is a registered reference that the compiled registry or the operator registry ([registry] in the runtime file) resolves; an operator registry resource NAME registers exactly the names below (a '-' in NAME stays in references and becomes '_' in LABEL).
  resource  the record class: "resource.NAME"
  read      the GET that reads one record by its ID: "operation.NAME.read"
  plant     how the verifier creates a record carrying a canary: { operation = "operation.NAME.create", id_from = "selector.NAME.response.id", fields = [...] }. id_from names where the create response holds the new ID. fields lists every registered canary field, "selector.NAME.FIELD", each once.
  write     optional, only where the registry declares a write: { operation = "operation.NAME.write", fields = [...] } with the same fields as plant
  remove    the delete that cleans up a planted record: "operation.NAME.delete"
  readers   who may read a record: "owner", "group" (principals sharing one of the owner's groups), "authenticated" or "public". Unset is valid but admits no policy.
  writers   who may change a record, with the same values. Requires write.
  policy    the access rule in plain prose, with no requests or commands
Example:
  [property.notes]
  resource = "resource.notes"
  read = "operation.notes.read"
  plant = { operation = "operation.notes.create", id_from = "selector.notes.response.id", fields = ["selector.notes.title"] }
  remove = "operation.notes.delete"
  readers = "owner"
  policy = "Note owners may read their own notes."
scourge engagement check --plan names any reference the registry does not resolve.
```

### `scourge engagement stop`

```text
Stop the engagement: refuse new runs at once and request cancellation of the active one

Usage: scourge engagement stop [OPTIONS]

Options:
  -h, --help
          Print help

      --wait <SECS>
          Seconds to wait for each active run's verifier to stop, 0 to 600

          [default: 60]

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Operator command, not on the agent's path; the broker refuses it from the worker. The stop is durable before anything else happens: from then on every new run of this engagement is refused with AUTHORITY_REQUIRED, and every run that is not finalized is flagged for cancellation and refused its next step. Each such run is then cancelled as `scourge run cancel` does, and the response reports the termination observed for it: stopped, running or unknown. A stop never promises instant cessation and sends no target traffic.
```

### `scourge engagement close`

```text
Close the engagement once cleanup and unknown effects are resolved or accepted by name

Usage: scourge engagement close [OPTIONS]

Options:
      --accept <NAME>
          Accept one unresolved item by the name the refusal printed. Repeat per item

  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Operator command, not on the agent's path; the broker refuses it from the worker. The engagement closes only when no cleanup is owed and no run has unknown effects. Otherwise the refusal (EFFECT_UNKNOWN, nothing changed) lists each unresolved item by name: RUN/OBJECT for an owed object (held: true for a verified lead's held reproduction, which run release removes), RUN/effects for a run whose effects are unknown. Accept an item with --accept NAME, once per item; the close records every accepted name. A name that is not an unresolved item is refused as OBJECT_NOT_FOUND and nothing closes. This sends no target traffic and removes nothing.
```

### `scourge lead`

```text
Record or revise unverified leads

Usage: scourge lead [OPTIONS] [COMMAND]

Commands:
  add        Create one unverified lead in one call
  set        Append a lead revision
  withdraw   Mark a lead withdrawn without deleting history
  defer      Defer a lead without deleting history
  block      Block a lead the runtime could not test, with a reason code. Never counts as tested
  duplicate  Mark a lead as a duplicate of another lead

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace
```

### `scourge lead add`

```text
Create one unverified lead in one call

Usage: scourge lead add [OPTIONS] [TEXT]

Arguments:
  [TEXT]
          A short unverified observation. Optional when --from supplies a title

Options:
      --flow <ID>
          A captured Teapot flow used only as a discovery hint

  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --from <SOURCE>
          Import bounded metadata from a Teapot finding or lead

      --class <CLASS>
          A declared Scourge claim class

      --property <PROPERTY>
          An operator-declared engagement property

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

      --fetch <FETCH>
          An engagement fetch route ([fetch.LABEL]), for web-authz/outbound-fetch

      --slot <NAME=VALUE>
          A lead-supplied template slot as NAME=VALUE. read=OPERATION names a documented read route

      --policy <TEXT>
          A proposed policy statement. It is not admitted policy

      --actor <ACTOR>
          Attribution label. It grants no authority

Example:
  scourge lead add "what you saw" --class web-authz/private-object-read --property PROPERTY --slot other=PRINCIPAL --slot owner=PRINCIPAL

A lead may supply only these slots: actor, other, owner, read. The operator's verifier runtime can bind any of them (the demo binds owner); a slot it binds is runtime-bound, and a lead that supplies it too is refused with INPUT_AMBIGUOUS. scourge status prints the lead line for this workspace without the runtime-bound slots and lists them under operator_slots: leave those out. Every other slot is the operator's and is never passed with --slot. read is optional: without it the verifier reads through the property's own read route. A flaw reachable only on another read route of the same object (an export or page the operator registry documents as alt_reads) needs --slot read=operation.RESOURCE.read.NAME; a route the registry does not document for the property's resource is refused with METHOD_REFUSED, and refused_read_route lists the documented ones.

scourge status --details setup lists the declared classes, properties and principals. Explore the target first (teapot guide), only by the route scourge status --details setup prints: the bound engine, or the relay in isolated custody. Then follow next: scourge verify LEAD --plan.
```

### `scourge lead set`

```text
Append a lead revision

Usage: scourge lead set [OPTIONS] <ID>

Arguments:
  <ID>


Options:
  -h, --help
          Print help

      --text <TEXT>


      --class <CLASS>


      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --property <PROPERTY>


      --fetch <FETCH>


      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

      --slot <NAME=VALUE>


      --policy <TEXT>


      --reason <TEXT>
          [default: "lead updated"]

      --actor <ACTOR>
```

### `scourge lead withdraw`

```text
Mark a lead withdrawn without deleting history

Usage: scourge lead withdraw [OPTIONS] <ID>

Arguments:
  <ID>


Options:
  -h, --help
          Print help

      --reason <TEXT>
          [default: "lead disposition recorded"]

      --actor <ACTOR>


      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace
```

### `scourge lead defer`

```text
Defer a lead without deleting history

Usage: scourge lead defer [OPTIONS] <ID>

Arguments:
  <ID>


Options:
  -h, --help
          Print help

      --reason <TEXT>
          [default: "lead disposition recorded"]

      --actor <ACTOR>


      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace
```

### `scourge lead block`

```text
Block a lead the runtime could not test, with a reason code. Never counts as tested

Usage: scourge lead block [OPTIONS] --code <CODE> <ID>

Arguments:
  <ID>


Options:
      --code <CODE>
          Why the lead is blocked. A blocked lead is never tested

          Possible values:
          - model_refused: A provider's safety classifier refused the authorized test

  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --reason <TEXT>
          [default: "lead blocked"]

      --actor <ACTOR>


      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace
```

### `scourge lead duplicate`

```text
Mark a lead as a duplicate of another lead

Usage: scourge lead duplicate [OPTIONS] --of <LEAD> <ID>

Arguments:
  <ID>


Options:
  -h, --help
          Print help

      --of <LEAD>


      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --reason <TEXT>
          [default: "duplicate lead"]

      --actor <ACTOR>


      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace
```

### `scourge finding`

```text
Object to a finding, withdraw an objection, or refute a lead

Usage: scourge finding [OPTIONS] [COMMAND]

Commands:
  object  Record a material objection to a finding, or withdraw your own
  refute  Refute a lead with no true record, or object to a verified finding

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace
```

### `scourge finding object`

```text
Record a material objection to a finding, or withdraw your own

Usage: scourge finding object [OPTIONS] --reason <TEXT> <ID>

Arguments:
  <ID>
          A finding ID (finding:L-... or L-...)

Options:
  -h, --help
          Print help

      --reason <TEXT>
          Why the finding is objected to, or why the objection is withdrawn

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --withdraw
          Withdraw this actor's standing objections to the finding

      --actor <ACTOR>
          Attribution label. It grants no authority

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

The finding reads as disputed until a run published after the objection decides it, or the objector withdraws the objection with --withdraw. The objection and its withdrawal stay in the history and in every read. Neither changes or removes a record.
```

### `scourge finding refute`

```text
Refute a lead with no true record, or object to a verified finding

Usage: scourge finding refute [OPTIONS] --proposition <TEXT> --premise <TEXT> --examined <TEXT> --revision <N> --reason <TEXT> <ID>

Arguments:
  <ID>
          A finding or lead ID (finding:L-... or L-...)

Options:
  -h, --help
          Print help

      --proposition <TEXT>
          The exact proposition being refuted

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --premise <TEXT>
          The premise the proposition needs and the evidence contradicts

      --examined <TEXT>
          What supporting evidence was looked at before refuting

      --revision <N>
          The engagement revision the proposition is about

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

      --policy-revision <N>
          The engagement revision whose admitted policy is the contrary evidence. Defaults to the proposition's revision

      --cite <REF>
          A reference to material the refutation relies on, recorded as cited. A target response cited here is never evidence for a refutation

      --reason <TEXT>
          Why the lead is refuted

      --actor <ACTOR>
          Attribution label. It grants no authority

A lead with no true record is refuted only when the admitted policy of the engagement revision the claim is about allows the access (the same revision, the contradicted premise and the same property). A policy that changed in a later revision limits where the claim applies and refutes nothing. A missing policy document or rule leaves the lead unresolved. On a lead with a true record, a refutation is recorded as an objection and says why it is not a refutation: only an admitted policy rule refutes a verified finding, and a target response or a note never does.
```

### `scourge run`

```text
Inspect, reconcile, cancel or dispose of one previously accepted run

Usage: scourge run [OPTIONS] [COMMAND]

Commands:
  show       Show an accepted run by its service-issued run ID or request key
  reconcile  Reconcile an existing run from durable local and retained evidence
  cancel     Request cancellation of a run, observe whether its work stopped, then reconcile it
  release    Remove the object a verify run holds for a verified lead's reproduction. Operator only
  dispose    Dispose of a reconciled run whose effects stay unknown, by name. Operator only

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace
```

### `scourge run show`

```text
Show an accepted run by its service-issued run ID or request key

Usage: scourge run show [OPTIONS] [RUN]

Arguments:
  [RUN]
          The original service-issued run ID

Options:
  -h, --help
          Print help

      --request-key <KEY>
          The original service-issued request key

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge run show "$run_id"
  scourge run show --request-key "$request_key"

Use the run ID or request key from the verification response.
```

### `scourge run reconcile`

```text
Reconcile an existing run from durable local and retained evidence

Usage: scourge run reconcile [OPTIONS] <RUN>

Arguments:
  <RUN>
          The original service-issued run ID

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

If the run's verifier died while publishing, this finishes only the publication the verifier declared for the run, from Investigation's receipt for that intent. A capture that only recovery could seal keeps its originals and answers EVIDENCE_INCOMPLETE. A capture whose finalize was killed after Investigation sealed it is finished by resending the verifier's identical finalize request, and the killed import's leftovers in Investigation's state/tmp are removed and counted (reconciliation.query.import_leftovers). This sends no target traffic and never creates or retries a run.
```

### `scourge run cancel`

```text
Request cancellation of a run, observe whether its work stopped, then reconcile it

Usage: scourge run cancel [OPTIONS] <RUN>

Arguments:
  <RUN>
          The original service-issued run ID

Options:
  -h, --help
          Print help

      --wait <SECS>
          Seconds to wait for a live verifier to stop, 0 to 600

          [default: 60]

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

The request stops the run before its next step. Stopped is reported only when no verifier holds the run and the instrument answered every step it started; otherwise the job state is reported unknown or running and the run stays blocked. Killing a verifier does not show that the instrument's work stopped. This sends no target traffic and never creates or retries a run.
```

### `scourge run release`

```text
Remove the object a verify run holds for a verified lead's reproduction. Operator only

Usage: scourge run release [OPTIONS] <RUN>

Arguments:
  <RUN>
          The verify run that holds the object

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Example:
  scourge run release "$run_id"

Operator command, not on the agent's path; the broker refuses it from the worker. A verify run's final round holds its primary object so a third party can replay a verified finding (docs/adr/verified-reproduction.md). The object stays until this command removes it: it declares a release run, marks the object in flight, then sends the removal the round's C step would have sent, under the owner session, with one confirming owner read for a 2xx other than 204. A report --kind reproduction that cites the object marks it releasable, which this command shows but does not require. A release needs the verifier runtime, a running engagement and, with a bound Hallpass, a pass that still authorizes a new run. A run that holds no object, or whose release completed or is unknown, is refused with OBJECT_NOT_FOUND and nothing is sent. A held or half-released object stays listed by run show and engagement close as RUN/round.N.primary with held: true.
```

### `scourge run dispose`

```text
Dispose of a reconciled run whose effects stay unknown, by name. Operator only

Usage: scourge run dispose [OPTIONS] --reason <TEXT> <RUN>

Arguments:
  <RUN>
          The original service-issued run ID

Options:
  -h, --help
          Print help

      --reason <TEXT>
          Why the run is disposed of. Recorded with the actor and the time

      --actor <ACTOR>
          Who disposes of the run. Defaults to $AGENT, then "local"

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Example:
  scourge run dispose "$run_id" --reason "checked the target by hand"

Operator command, not on the agent's path; the broker refuses it from the worker. Plan §7.5: reconciliation may end with a run's effects still unknown, and the run then blocks every conflicting run (CONFLICTING_RUN). Disposing of it records who, when and why, and releases its conflict keys so a later verify or retest can run. The run's effects stay unknown and it stays listed everywhere: status, next, show, list, reports and engagement close, which still needs --accept RUN/effects. A run that is not finalized is refused with CONFLICTING_RUN (reconcile it first); a run whose effects are established is refused with OBJECT_NOT_FOUND. A repeat returns the recorded disposition and changes nothing. This sends no target traffic and never creates or retries a run.
```

### `scourge repair`

```text
Repair derived local state from its chain. Operator only

Usage: scourge repair [OPTIONS] [COMMAND]

Commands:
  index  Rebuild the engagement's record index and chain head from its chain

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace
```

### `scourge repair index`

```text
Rebuild the engagement's record index and chain head from its chain

Usage: scourge repair index [OPTIONS]

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Operator command, not on the agent's path. Run it as: scourge repair index --engagement NAME.

Diagnosis is read-only: doctor, status and next only report a broken chain as INTEGRITY_FAILURE. This repair is local and writes: it rebuilds the engagement's verification index and chain head from the completed publication intents and the record originals in the evidence store, checking each digest and each link, in one transaction. It also removes the engagement revision row that an engagement stop before bn-2vqc indexed as a copy of the head manifest row (it made every linked read fail with INTEGRITY_FAILURE), and moves the stop fence back to the revision it stopped; the response names it as dropped_stop_copy. A repeat run on an intact index writes nothing. If the chain is broken or an original is missing, nothing changes and the response names the first broken sequence. Runs, unknown effects, cleanup, pending publications and every stored original are never touched. Try it on a copy of the workspace first.
```

### `scourge verify`

```text
Plan or execute verification of a lead

Usage: scourge verify [OPTIONS] <LEAD>

Arguments:
  <LEAD>


Options:
  -h, --help
          Print help

      --plan
          Plan only. Sends no target traffic

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --rounds <ROUNDS>
          Number of independently acquired true rounds

          [default: 2]

      --profile <PROFILE>
          Round rule: `controlled` needs every round true; `intermittent` runs exactly --rounds declared rounds, retains every one, and verifies at two or more true rounds (plan §5.3)

          [default: controlled]
          [possible values: controlled, intermittent]

      --slot <NAME=VALUE>
          Preview a lead-supplied slot as NAME=VALUE

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

      --request-key <KEY>
          Resubmit the accepted request with this key. A run that never persisted a step intent reopens and runs; a started run is returned as it stands and nothing is sent again

Examples:
  scourge verify "$lead_id" --plan

Use a lead ID returned by lead add or list. Planning is read-only. Live verification requires complete operator runtime authority and defaults to two rounds. A verified lead's held reproduction (object key, read URL, reader and canaries, to cite in the report) is shown once, in every output format, as reproduction lines; scourge report --kind reproduction shows it again. retest FINDING --plan plans a fix comparison and retest FINDING runs it.
```

### `scourge retest`

```text
Plan or run a retest of a finding against its status record

Usage: scourge retest [OPTIONS] <FINDING>

Arguments:
  <FINDING>


Options:
  -h, --help
          Print help

      --plan
          Plan only. Sends no target traffic

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --mode <MODE>
          What stands for the build before the fix

          Possible values:
          - sequential: The baseline record stands for the vulnerable build. Valid only while its oracle and experiment are unchanged
          - paired:     A fresh true run on the vulnerable build stands for it

          [default: sequential]

      --rounds <ROUNDS>
          Rounds on the fixed build. Defaults to the fewest the round rule needs

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Example:
  scourge retest "finding:$lead_id" --plan

Planning is read-only and sends nothing. The baseline is the finding's status record, its latest true verify record. Sequential mode, the default, is valid only while the baseline's oracle and experiment are unchanged; otherwise use --mode paired. An intermittent baseline plans its rounds against the one-sided 95% lower bound of its rate, so an unfixed target is missed with at most the engagement's retest_miss_threshold (0.05 by default). The plan prints the round count and its cost in requests. Without --plan the retest runs those rounds on the bound build and stores property_result and functional_result apart, never merged. --mode paired also re-runs the vulnerable build, which the operator binds as paired_baseline_origin in the runtime file; for a state-change claim each paired round plants, writes, reads back and cleans up on that build. A retest of an intermittent baseline runs under that baseline's profile and stores the miss probability of its rounds. A run longer than one record can cite is published as linked records that share its run ID.
```

### `scourge report`

```text
Write the review, reproduction or summary report for one named snapshot. Sends no traffic

Usage: scourge report [OPTIONS]

Options:
  -h, --help
          Print help

      --kind <KIND>
          The report kind

          Possible values:
          - review:       Findings by section with their records, caveats and limits
          - reproduction: Each finding's claim, slots, flows by reference and how to prepare a new run
          - summary:      One status row per lead and the count of each section

          [default: review]

      --audience <AUDIENCE>
          The audience the report is written for. Defaults to the engagement's

          Possible values:
          - internal:    Every record qualifies
          - third_party: Only records acquired in isolated custody qualify

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge report
  scourge report --kind summary
  scourge report --kind reproduction --audience third_party --format json

Reads every lead of the engagement at one named snapshot of the coordination store, the evidence store and the oracle registry, computes each finding's status for the audience with the same function status and show use, and re-evaluates every linked record from its retained originals. Opens no instrument and sends no traffic. Writes the Markdown and strict JSON views to .scourge/generated/reports/ and returns the JSON view; text output prints the Markdown.

The audience defaults to the engagement's declared audience. For third_party only records acquired in isolated custody make a finding verified or fixed; others are shown beside it with their tier. A record whose re-evaluation fails or whose original is missing is an integrity failure (exit 6), shown without its stored oracle result. If the stores move while the report collects, it presents the last complete named snapshot as historical, or says no coherent report could be assembled.

review lists findings by section with their records, caveats and limits, then the coverage section: every coverage cell with its state and the leads, counted runs and records that decided it, the count of each state, route caveats, the leads that name no cell and what was never inventoried. It is derived as scourge coverage derives it, from the leads and runs of the same snapshot for the report's audience: a run counts only when its record qualifies for the audience and re-evaluates at the snapshot, and each finding is as this report computes it; it changes no finding. Coverage discloses what was examined and is not a completeness claim. The report reads no Teapot record, so its surface is not read and no cell is explored; scourge map shows exploration. reproduction shows, for each finding with linked records, the claim, the slots by name and value digest, the flows by reference and the read-only plans that prepare a new run. summary is one status row per lead and the count of each section. Every kind names the same snapshot for the same stores, registry and audience, withholds lead text, objection actors and reasons, slot values and evidence bytes, and writes <snapshot>.md and .json (review) or <snapshot>.<kind>.md and .json. A report that fails integrity writes nothing and returns a bounded brief: the snapshot, the section counts and the failed findings.
```

### `scourge serve`

```text
Serve the broker socket for an isolated worker

Usage: scourge serve [OPTIONS]

Options:
  -h, --help
          Print help

      --socket <PATH>
          Unix socket to create. Its directory must belong to this account and be closed to other users

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --relay <PATH>
          Also serve the worker's exploration relay: a Unix socket forwarded to --proxy. Same directory rules as --socket

      --proxy <HOST:PORT>
          The exploration project's proxy listener, HOST:PORT on loopback

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Operator command, run outside the worker boundary. The broker owns the stores and runs each forwarded command, and the verifier it starts, under this account. It prints one ready response and serves until stopped. A worker's scourge forwards every command here when SCOURGE_BROKER_SOCKET names the socket, and prints the broker's response unchanged. With --relay and --proxy it also forwards the worker's relay socket to the exploration project's proxy on loopback. scourge status --details setup prints the worker boundary for an isolated engagement; scourge never runs it.

Operator commands are refused from the worker with AUTHORITY_REQUIRED and a typed advice reason, and nothing is committed or sent: init, demo, engagement add, check, draft, close and stop, repair index, run dispose, show teapot:flow:N, lead add --flow for a flow a verifier run recorded, and a disposition or rebinding of a lead with verification records. Run them directly, outside the worker boundary.
```

### `scourge work`

```text
Link external work items (Bones) to a slice or a finding, or list the links

Usage: scourge work [OPTIONS] [COMMAND]

Commands:
  link   Link an external work item to a surface slice or a finding
  start  Start one short-lived worker per slice through Vessel. Operator only
  list   List the engagement's work links, newest first

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace
```

### `scourge work link`

```text
Link an external work item to a surface slice or a finding

Usage: scourge work link [OPTIONS] --item <ITEM> <TARGET>

Arguments:
  <TARGET>
          slice:K/N or finding:L-...

Options:
  -h, --help
          Print help

      --item <ITEM>
          The external item's ID, for example a Bones ID

      --actor <ACTOR>
          Attribution label. It grants no authority

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge work link slice:2/4 --item bn-3k85

A finding is linked the same way: scourge work link finding:L-... --item ITEM. TARGET is slice:K/N (slice K of N, as handoff --slice K --of N names it) or finding:L-... (a lead with verification records). The item is the tracker's ID as given; Scourge never resolves or calls it, so a link works with bn absent. Links are append-only. Linking changes no lead, run, finding or coverage state, and neither does closing or deleting the item.
```

### `scourge work start`

```text
Start one short-lived worker per slice through Vessel. Operator only

Usage: scourge work start [OPTIONS] --slices <N> -- <COMMAND>...

Arguments:
  <COMMAND>...
          The worker command. Its slice's handoff is appended as the last argument

Options:
  -h, --help
          Print help

      --slices <N>
          How many slices, one worker each (1 to 64)

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --timeout <SECS>
          Stop a worker still running after this many seconds

          [default: 1800]

      --plan
          Print each worker's command without starting any

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge work start --slices 2 --plan -- worker-agent

Operator command. Splits the surface into N slices (handoff --slice K --of N) and starts one worker per slice through Vessel: vessel spawn runs COMMAND in the workspace with the slice's handoff text as its last argument, its only instruction, and AGENT and SCOURGE_WORKER_SLICE set. Workers do not talk to each other; none is given another's handoff or output. Leads come only through the scourge commands a worker runs, and verification stays serialized by the run lock. work start waits for every worker to exit, at most --timeout seconds each, and reports each exit status and how many leads were recorded; vessel dump NAME shows a worker's transcript.

With Vessel absent, work start refuses with CAPABILITY_UNAVAILABLE (worker-runtime-unavailable); every other command works. --plan prints each worker's command and starts nothing. In isolated custody Scourge never runs the worker boundary: work start prints the plan, with each worker inside the printed boundary, for the operator to run.
```

### `scourge work list`

```text
List the engagement's work links, newest first

Usage: scourge work list [OPTIONS]

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge work list
  scourge work list --format json

Reads only the local coordination store; it never calls bn. At most 256 links are listed and the rest are counted.
```

### `scourge bundle`

```text
Check a reproduction bundle offline (no workspace needed), or export one

Usage: scourge bundle [OPTIONS] [COMMAND]

Commands:
  check   Check a reproduction bundle offline: integrity, provenance and what you can re-check
  export  Export the engagement at one named snapshot as a bundle directory

Options:
  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace
```

### `scourge bundle check`

```text
Check a reproduction bundle offline: integrity, provenance and what you can re-check

Usage: scourge bundle check [OPTIONS] [PATH]

Arguments:
  [PATH]
          The bundle directory (the one holding manifest.json)

Options:
  -h, --help
          Print help

      --without-oracle
          Check as a recipient whose verifier has no oracle of the recorded version: every oracle-decided obligation is reported uncheckable

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Reads PATH/manifest.json and the files it promises, and reports three separate results: integrity (are the files what the manifest says, and does a local re-evaluation agree with each record), provenance (unestablished for every v1 and v2 bundle: none is signed, and nothing in a bundle can vouch for its producer), and, per record and obligation, whether this recipient can re-check it. A declared omission or an oracle version this build cannot evaluate makes an obligation uncheckable; it is not an integrity failure. A v2 flow or identity probe redacted in place is re-evaluated over where the record reads its original; the original's own digest stays the producer's statement. A v2 bundle lists its report views, which are then vouched for. Each status is shown as the bundle states it at its named snapshot.

Runs nothing from the bundle, follows no symlink and reads nothing outside PATH. Needs no workspace. --without-oracle checks as a recipient with no oracle of the recorded version, to show what that recipient could not re-check. Exits 0 when integrity passes, 6 (INTEGRITY_FAILURE) when it fails, and 2 when PATH is not a readable bundle.
```

### `scourge bundle export`

```text
Export the engagement at one named snapshot as a bundle directory

Usage: scourge bundle export [OPTIONS]

Options:
      --audience <AUDIENCE>
          The audience the bundle is written for. Defaults to the engagement's

          Possible values:
          - internal:    Every record qualifies
          - third_party: Only records acquired in isolated custody qualify

  -h, --help
          Print help

      --format <FORMAT>
          Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe

          [possible values: text, pretty, json]

      --omit <CHANNEL>
          An evidence channel to leave out and declare omitted. Repeatable

      --secret-file <PATH>
          A file holding a secret that must appear nowhere in the bundle. Repeatable

      --output <PATH>
          Write the bundle here instead of under .scourge/generated/bundles. The path must not exist and its parent must

      --workspace <PATH>
          Select a workspace directory

      --engagement <ID>
          Select an engagement within the workspace

Examples:
  scourge bundle export --audience third_party
  scourge bundle export --omit flow --secret-file ~/creds/alice

Reads every lead of the engagement at one named snapshot, as report does, and writes a reproduction bundle (scourge.bundle-manifest.v2) to .scourge/generated/bundles/<snapshot id>/ (or --output PATH), where the snapshot id is the one the report for the same audience names. Every cited artifact is read again by ID from the evidence store and shipped byte for byte, or declared omitted. The Markdown and JSON report of the same snapshot are written to report/ inside the bundle. Sends no traffic. A recipient runs `scourge bundle check` on the directory with no workspace.

Every credential the operator bound with init --runtime is redacted, read back from its recorded source file; --secret-file PATH adds a value (at least 8 bytes) to redact. Each credential's every spelling becomes its tagged placeholder [REDACTED:c1], [REDACTED:c2], ... (scourge.bundle-manifest.v2). A flow or identity probe that holds one ships redacted in place, so the recipient re-evaluates the record over it, when the producer's own re-evaluation over those exact bytes agrees; otherwise, and for any other channel, the original is declared omitted (cause redacted). --omit CHANNEL leaves a whole channel out and declares it with the obligations it affects (verification_record, experiment, flow, identity_probe, target_identity, edit_surface, accounting). Refused when a bound credential source cannot be read, when the snapshot fails integrity, or when a secret remains (exit 6, nothing written). The broker refuses it from a worker.
```

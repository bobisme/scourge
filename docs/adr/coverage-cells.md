# Coverage cells are derived on every read

**Status** · Adopted 2026-12-11 (bn-2g4x, M3.2a). Implements
[`notes/plan.later.md`](../../notes/plan.later.md) §1.2.

## Context

Plan §1.2 defines a coverage cell as a resource class, an operation and a
principal pair, with seven states. Cells must come only from leads and runs,
an invalid test must never mark coverage, and the answer must show unknown
denominators. The plan leaves open what the parts of a cell are, and whether
a state is stored.

## Decision

**Cell.** The resource class is a property's declared `resource`. The
operation is `read`, or `write` when the property declares one; plant and
remove are setup, not claims. The pair is an owner and an actor, where the
actor is another declared principal or no login. Every shipped oracle run
treats both: F2 and F0/F3 for an object read, W1 and W3 for a state change.

**Bounded set.** A pair is a cell only when the declared audience forbids
it: `owner` forbids every other actor, `group` forbids actors that share no
group with the owner, `authenticated` forbids only no login, `public` forbids
nothing. An undeclared audience forbids every pair. Allowed pairs are listed
as `excluded_pairs`. Two properties with one resource share the cell.
Discovery may add a cell to `coverage_cells` (migration 031) only with a
reason and an author, each non-blank after trimming all whitespace. The cell
must name declared principals, two different ones, and a pair the declared
audience does not allow; each refusal has its own cause. Rows are
append-only.

**No stored state.** `coverage_cells` has no state column. The state is
recomputed on every read by `scourge_core::coverage::derive`. A stored state
would have to be invalidated by every lead event and every publication, and
could drift or be set by hand. The cell set is small (properties × declared
operations × principal pairs), so a recompute is cheap.

**Derivation.** Only a published verify run counts, and only when every part
1..of is on the chain. A run counts on the pair it tested: its published
record's property, oracle, and `owner` and `other` slot digests, matched
against the digests of the declared principal labels. The lead's later
revisions and the operator's current bindings never move a run's result. A
run whose record bytes are not retained, or name no declared pair, is shown
but not counted.

A run also counts only for the audience its record qualifies for, by the
status function's rule: every record for `internal`, only one acquired in
isolated custody for `third_party`. Under `third_party` a shared-custody run
counts for nothing, a `false` included; its basis says `shared custody: does
not qualify for this audience`. And it counts only while its record
re-evaluates from its retained originals at the snapshot: a stale record
(retracted evidence, or an oracle version this build cannot evaluate or has
revoked) or one that fails re-evaluation is listed with that note and never
counted. A run whose record names a declared pair is listed on that pair
even when it does not count. Where no coherent read re-evaluated a counted
run's record, it still counts, and the answer lists `record_reevaluation`
as not inventoried: a stale record there is not detected.

A lead with no counted run is placed on its current pair:
its `owner` and `other` slots, or the operator's bound values for the ones
it omits.

The basis names the read route each run's record used. When that route is
a documented alternate (`alt_reads`), or names `{actor.NAME}`, the cell
carries a caveat: a `false` covers that route only.

| State | From |
|---|---|
| `violated` | A `true` run whose finding is `verified`, on the pair its status record's run tested and its exposure names. |
| `blocked` (finding) | A `true` run whose finding is conditional, disputed, needs review or integrity failure; whose snapshot is historical (`historical_snapshot`); or whose status was not read: no verifier evidence (`finding_status_unavailable`), or a read that failed for another cause (`finding_read_failed`). A finding whose status record names none of the lead's counted runs is not placed: every counted `true` run's pairs are blocked with `finding_record_unmatched`, and `violated` only ever comes from the run the finding names. |
| `not_applicable` | A refutation event (the admitted policy allows the access) on its pair, or a `refuted` finding. |
| `tested_no_violation` | A valid `false` run. The reason names the run and record. |
| `tested_invalid` | Only `invalid` or `error` runs. |
| `blocked` (lead) | The lead's latest disposition is `blocked`, with its code (for example `model_refused`). |
| `explored` | Nothing above, and Teapot's authorization matrix records a `same`, `different`, `denied` or `own-data` answer for the actor's session (or `anon`) compared against the owner's, on an item read route (for a read cell) or write route (for a write cell) of its resource. Only `scourge map` reads it (M3.2b); see Exploration below. |
| `untested` | Nothing above. |

When several leads reach one cell, the highest row in this table decides.
A run's cleanup, including `unknown`, never changes its result
([`oracle-specifications.md`](oracle-specifications.md)): the basis carries
it. An unpublished or partly published run, a retest run or an invalid
result never marks a cell tested. Closing a lead tests nothing; its
published runs still count.

**Disclosure.** Every answer states that coverage discloses what was examined
and is not a completeness claim. It lists what was never inventoried:
resource classes no property declares, undeclared principals, other
operations, routes and parameters, and exploration.

## Consequences

- `scourge coverage` (and `scourge map`) counts for the engagement's
  declared report audience; a declaration that names none declares
  `internal`. With the verifier evidence bound it makes the report's coherent
  read: every lead, run, record re-evaluation and finding at one named
  snapshot. Without it, or when no coherent read completes, it reads leads,
  runs and records at one coordination snapshot with no record
  re-evaluated (the `record_reevaluation` gap), and for a lead with a
  published `true` run reads the qualified finding as `show finding:LEAD
  --depth full` does, at that read's own snapshot of both stores. A finding
  can then be newer than the coordination snapshot, never older: a read
  that is not current maps to `historical_snapshot`, and one that fails
  integrity to `integrity_failure`.
- M3.2b (surface map) produces `explored`; it adds no cells, because `map`
  has no effects. Discovery still adds a cell only through
  `Store::add_coverage_cell`.

## Exploration (M3.2b)

`scourge map` reads Teapot's site map (the sessions seen on each node),
parameter inventory and authorization matrix (each column's latest
comparison) through the passive adapter, and maps each captured route to
the declared resources through the registry's documented routes (compiled
entries plus the bound operator registry).

Only the authorization matrix names whose object a request reached. A
matrix cell explores the coverage cell `owner=O, actor=X` when all of these
hold:

- its state is `same`, `different`, `denied` or `own-data`;
- its comparison reference (the cell's `reference`, else the row's) is the
  `session` of a declared principal `O`;
- its column is the `session` of a declared principal `X` with `X != O`,
  or the `anon` column, which explores `owner=O` with no login;
- the route is a read route (for a read cell) or a write route (for a write
  cell) of the resource, and the captured segment at the registry's key
  position is a Teapot placeholder such as `{uuid}`. A literal there
  (`/orders/new`) is no item request. A route keyed by a query parameter
  explores only when Teapot's parameter inventory shows that parameter on
  the route; otherwise the map adds a limit.

The `reference` state explores nothing: it is the owner's own request.
Site-map sessions name no owner, so they only feed `principals_seen`. No
login is seen only from the explicit `anon` session or the matrix's `anon`
column; a node with an empty session list is traffic of unknown
attribution, and the map lists it as a limit. The verifier's sessions,
sessions no principal declares, and the session of a principal that
declares no `verifier_session` (it shares its session with the verifier)
never count. They are listed in `unmapped_sessions` with the reasons
`verifier_session`, `undeclared` and `shared_with_verifier`. The verifier's
traffic counts only through its published runs.

`explored` sits just above `untested`: it never replaces a blocked lead, a
test result or a finding, and a visited route never makes a cell tested.
Each cell lists the matrix rows that explored it, with the route, the
column, the reference and the state, whatever its state. `scourge coverage`
reads no Teapot and never marks a cell `explored`.

## The report (M3.2c)

The review report (`scourge.report.v2`, bn-242l) ends with a coverage
section. It is a compact view of `derive`: per cell its key, state, reasons,
caveats and the IDs of its leads, counted runs and their records; the count
of each state; the number of excluded pairs; the leads that name no cell;
what was never inventoried; and the disclosure. v1 had no such field and
`deny_unknown_fields` on every report type, so the field needs a new schema
name; a v1 view still decodes.

- **Same snapshot.** The coherent selection reads `coverage_inputs` in the
  coordination transaction that reads the leads, so the section names the
  report's snapshot.
- **Same derivation.** `report::derive_coverage` runs `derive` over the
  selection's inputs for the report's audience. Each run carries the
  standing of its linked record at the snapshot, and each finding enters
  through `finding_read`, the function `scourge coverage` maps its own read
  with, as the report computes it. For `third_party` a shared-custody run
  counts for nothing, so a finding that does not qualify is never
  `violated`. A historical snapshot claims no current finding: its counted
  `true` runs read `historical_snapshot`.
- **No Teapot.** A report needs only the stores and the bound evidence, and
  `report` opens no instrument. It therefore reads no Teapot: no cell is
  `explored`, the section's surface is `not_read`, and it points at
  `scourge map` for exploration.
- The section changes no finding, section or limit. `bundle export` writes
  the same review, coverage included.

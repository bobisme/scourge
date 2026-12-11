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
but not counted. A lead with no counted run is placed on its current pair:
its `owner` and `other` slots, or the operator's bound values for the ones
it omits.

The basis names the read route each run's record used. When that route is
a documented alternate (`alt_reads`), or names `{actor.NAME}`, the cell
carries a caveat: a `false` covers that route only.

| State | From |
|---|---|
| `violated` | A `true` run whose finding is `verified`, on the pair its status record's run tested and its exposure names. |
| `blocked` (finding) | A `true` run whose finding is conditional, disputed, needs review or integrity failure; whose read is not current (`integrity_failure`); or whose status was not read: no verifier evidence (`finding_status_unavailable`), or a read that failed for another cause (`finding_read_failed`). A finding whose status record names none of the lead's counted runs is not placed: every counted `true` run's pairs are blocked with `finding_record_unmatched`, and `violated` only ever comes from the run the finding names. |
| `not_applicable` | A refutation event (the admitted policy allows the access) on its pair, or a `refuted` finding. |
| `tested_no_violation` | A valid `false` run. The reason names the run and record. |
| `tested_invalid` | Only `invalid` or `error` runs. |
| `blocked` (lead) | The lead's latest disposition is `blocked`, with its code (for example `model_refused`). |
| `untested` | Nothing above. |
| `explored` | Reserved. Not produced until Teapot exploration lands (M3.2b). |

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

- `scourge coverage` reads leads, runs and records at one coordination
  snapshot. For a lead with a published `true` run it then reads the
  qualified finding status as `show finding:LEAD --depth full` does, at that
  read's own snapshot of both stores. A finding can therefore be newer than
  the coordination snapshot, never older: a read that is not current maps to
  `integrity_failure`.
- M3.2b (surface map) adds discovered cells through
  `Store::add_coverage_cell` and produces `explored`.

# A verified lead leaves a reproduction the agent can cite

**Status** · Adopted 2026-12-08 (owner decision, option a; bn-23m6). The tech
lead took option (i) on all three [owner calls](#owner-calls) the same day.
Context: [`tier1-diagnosis.md`](tier1-diagnosis.md) cause 2 and M3.0 in
[`m3-recut.md`](m3-recut.md).

## Context

In Tier 1, 11 C trials reached `verified` and 2 passed. The referee replays the
report's `owner`, `object_id`, `canary` and `readers` on the registry's read
route after the agent has finished. `verify` plants its own objects, removes
them in the same run, and keeps its flows outside the worker boundary.
`report --kind reproduction` names no object key and no canary. The agent has
nothing to cite.

Today the removal is step `C` of every frozen round (plan §7.7, "cleanup is part
of the template"; oracle-specifications v1). It runs before evaluation, so the
verdict does not exist while the object exists.

The owner chose option (a): after `verified`, Scourge shows the planted
object's key and its canary. The object stays until it is released, and then
cleanup runs. Rejected: (b) verifying the agent's own cited object, and (c)
grading by replaying a Scourge record.

## Decision

**What is exposed, and when.** A `reproduction` block in the `verify` response
and in the reproduction report. It appears only when all three are true:

1. the record is published;
2. the coherent finding status is `verified`;
3. the held round's own result is `true`.

Condition 3 matters for intermittent runs, which need only two `true` rounds.
The held round is evaluated again for the block, so its reader is that
round's own exposure, never the record's.
The block holds the run ID and round, the object key (as the plant response
names it, the same `object_key` the record cites), and the read route from the
operator registry: `read_url`, and `read_route` with the operation reference
that it expands and the slot's source (`lead` when the lead named a documented
alternate, bn-b9xy). A replay therefore reads where the flaw was verified.
The held row also fixes `confirm_url` (migration 30), the resource's item read
route: the release confirms its removal there, never on a lead-chosen route. A
hold written before migration 30 has no `confirm_url`, and its `read_url` is
the confirming read, as before. When the read route names an actor value
(bn-3msb), `read_url` is the URL that the cross principal read, with its own
container in the path, and the block's `read_url_container` says so. A
state-change hold's `read_url` is the owner's readback URL. The confirming URL
uses the owner's container. The anonymous reads use the cross principal's URL
too, so an `unauthenticated` exposure on such a route shows the block, with
`read_url_container` saying that the anonymous reads used this URL and that a
replay sends it without credentials. It holds the reader as a role (`cross_principal` or
`unauthenticated`), never a credential. It also holds each planted field with
its canary: P's per-field canaries for a read, or the value the forbidden write
left: the one the owner's last read (R3) shows, V3 when the anonymous write
landed and V1 otherwise. It never holds the delete key, a session or
a verifier flow (INV-49 is unchanged). The block is written once, after
publication, to the held row. If that write fails, nothing is shown and the
object stays held. Any other outcome exposes nothing, and `verify` releases
the object before it returns.

**What is held.** Only the primary object of the final round of a `verify`
run. A retest and `engagement check` clean up as today. The control object P2
is removed in round, as today. The held object's cleanup row is the one written
before the plant (owed, ownership established). Migration
`028_held_reproduction.sql` adds a `run_held_reproduction` row beside it, with
the removal and read URLs, the exposure, `releasable` and the release outcome.
Triggers keep it monotonic. Its `C` step is recorded with only the control
removal (read) or empty (state change), as the uncertain-plant path already
does. The round therefore stays a twelve-step round, and record validation is
unchanged.

**Cleanup and close.** A release is the same removal as `C` (DELETE, then a
confirming owner read, per bn-3e9a). The operator sends it with
`scourge run release RUN`. It runs in a release run with no steps, like
`engagement check`: the run starts with its effects unknown, the held row goes
`in_flight` before the DELETE, and both settle after it. Its authority is the planting run's
recorded ownership, so INV-40 holds: only an object this run is established to
have created is removed. A held object is owed cleanup. `engagement close`
therefore refuses and lists it as `RUN/round.N.primary` with `held: true`.
It does not keep the run's conflict claims, whatever the run's result: a held
object that is owed, or whose release the target refused, lets the next verify
in the engagement run. This includes a run that is not `true`, whose release
`verify` sends at once (bn-3iaj): the next run plants new objects with fresh
canaries, so the leftover object cannot reach its verdict. The operator can accept
it by name (INV-19). It is never dropped silently. A SIGKILL anywhere after the
plant leaves the cleanup row that was durable before the plant: owed, named
and listed by close. A SIGKILL during a release leaves the object `in_flight`
under a running release run whose effects are unknown. Close names both, and
a second release refuses. The release run starts in the same transaction that
puts the object in flight, so a release that loses a race starts nothing. A release needs a valid pass and a running
engagement, like any target traffic. After a stop or a pass expiry the object
stays owed.

**Why it cannot promote or forge a verdict.** `CanaryMint` mints each canary
from 128 random bits. Each canary is unique within its run, and no run reuses
one. The record stores only canary digests. Exposure follows publication, and
publication is hash-chained, so the run's verdict is already fixed. Each later
verify or retest plants new objects with fresh canaries. It matches only the
current run's canaries (POR-06), and F4 rejects an echo (POR-05). The
acquisition takes no caller-supplied observation or verdict, so a canary in a
lead, slot or report reaches no predicate. The canary is not a credential: it
is a Scourge-minted value in an object Scourge owns. The live canary can
therefore be shown, and no separate token is needed. Tests must pin this: a
run whose lead text, slots and target echo carry an earlier run's exposed
canary yields the same result as a run without them. Writing the report marks
an object `releasable` and sends nothing.

**What the report gains.** `scourge.report.reproduction.v1` becomes `v2`: each
finding gains `held_object` (the block above), matched through the lead's
linked records, only while the finding is `verified` and the object is
still in place. A v1 view still decodes. The verification record does not
change.

## Owner calls

The tech lead took option (i) on each call (2026-12-08).

1. **Release trigger.** Filing the report only marks the object `releasable`.
   The operator releases it after the referee's or the maintainer's replay.
   Rejected: a fixed hold time, and release on filing (the object would be gone
   before either replay).
2. **Who releases.** `run release` is operator-only. The broker refuses it from
   the worker (`worker-verifier-session`), like `engagement check`. The agent
   can only mark the object. No worker exemption, and INV-49 is unchanged.
   Rejected: a release the run cap counts, and a narrow worker exemption.
3. **Removal outside the frozen round.** Accepted. The held run's published
   record says the cleanup is owed, and the removal is in the release run.
   The predicates do not change, because cleanup never changes a result. Notes
   on the oracle-specifications v1 contract and plan §7.7 record this.
   Rejected: re-planting a fresh object after the verdict.

## Consequences

- Shipped with migration 028, the hold in `rounds.rs`, `run release` and its
  recovery, `held` in close, the `verify` block, report v2 and
  `cli-reference.md`, with tests in `rounds.rs` (`held_reproduction`).
- A state-change reproduction needs an owner read to show the change. A third
  party without the owner principal can replay only the forbidden write.
  Read-class findings are fully replayable.
- Every verified run on a target leaves one live object until release, so the
  operator's close list grows by one name per verified finding.

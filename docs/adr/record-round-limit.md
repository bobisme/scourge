# How many rounds one record cites, and how longer runs will be recorded

**Status** · Adopted 2026-12-03 (bn-4khu). Linked records are built
(bn-2a1o, 2026-12-03): Decision 3 records how. The bn-4khu refusal of a run
longer than one record is replaced by linked records; only the request
ceiling now bounds a run's rounds.

## Context

A verification record is one Investigation derivation. Its inputs are exactly
the artifacts it cites, with the frozen experiment last
(`VerificationV1::lineage_inputs`). Re-evaluation refuses a record whose stored
lineage differs from that list. The pinned Investigation (`c368ab4d`) takes
1 to 64 input Artifact revisions per derivation ("Name 1–64 exact input
Artifact revisions"). A longer list is refused as `Evidence(InvalidInput)`.

Before this change, plain `verify` had no guard. A run of four rounds sent all
of its traffic, then could not record it. bn-akc7 fitted retests to a constant
of three rounds.

What a record cites:

| Part | Inputs | Source |
|---|---|---|
| Each round, `web.private-object-read.v1` | 15 | One retained original per dispatched action: I1, I2, P, P2, F0–F4, I3, I4, and C with two DELETEs and up to two confirming reads. Identity probes cite the originals of their own flows. |
| Each round, `web.forbidden-state-change.v1` | 13 | I1, I2, P, W2, R2, W1, R1, W3, R3, I3, I4, C with its DELETE and up to one confirming read. |

Since bn-3e9a a removal answered with a 2xx other than `204` is followed by
one owner read in the same `C` step, and that read's original is cited like
any other. The table counts those reads, so the bound holds for any target;
a `204` removal sends none and its record cites fewer inputs. The limit is
still 3 rounds for both oracles: (64 − 18) / 15 = 3 and (64 − 18) / 13 = 3.
The measurements below predate the change; the fixture answers `204`, so its
records cite the same inputs as before.
| Fixed, per record | 18 at most | The experiment (1), the edit-surface observations at start and end (2), and up to 15 Teapot accounting readings: job list, pass and macro dry run before the run, then pass and job list after it, each between two engine version reads. Readings that Investigation retains as one artifact count once. |

Measured on the native pins (`just record-cap-check`), the 3-round records
cite 57 inputs (object read) and 54 inputs (state change). Both are the
planned bound exactly. bn-esx7 measured 53 for a state-change record of
3 rounds. That record had one duplicate reading, so it cited one input less.
Four rounds would cite 70 and 66 inputs. Both are over 64.

## Decision 1: one limit per record

`scourge_core::rounds::RecordRoundLimit::for_oracle` computes the limit for
an oracle:

```text
max_rounds = (64 − RECORD_FIXED_INPUTS) / inputs_per_round
```

`inputs_per_round` is the action total of the oracle's dispatch table
(`Recipe::inputs_per_round`). `RECORD_FIXED_INPUTS` is
`1 + 2 + accounting::MAX_RUN_READINGS`. For both shipped oracles the limit is
3 rounds. A new oracle or round shape gets its own limit from the same rule.

Amended 2026-12-15 (bn-3807): a registry resource's setup steps (M3.7) are
sent inside each plant step, before its create, so each adds one send, and
one input, to every plant. `inputs_per_round` is then the action total of
the run's own dispatch table (`RegisteredOperations::inputs_per_round`):
the oracle's, with the setup steps added to P and P2 (object read) or P
(state change). `verify --plan`, admission, `verify` and the record writer
all take it from the resolved run (`RecordRoundLimit::for_plan`,
`for_experiment`, and the executed rounds). A checkout with two setup steps
gives (64 − 18) / 19 = 2 rounds per record for the object-read oracle and
(64 − 18) / 15 = 3 for state change. A resource with no setup steps keeps the
oracle's limit.

bn-4khu refused a run of more rounds than this, in `verify --plan` and at
admission, as `CAPABILITY_UNAVAILABLE` with a `record_rounds` extension.
bn-2a1o removed that refusal: the limit is now the size of each part of a
linked run (Decision 3). `verify --plan` reports it in
`experiment.record_plan` (`records`, `max_rounds_per_record`,
`inputs_per_round`, `fixed_inputs`, `max_inputs`), and `retest --plan` adds
`records` and `max_rounds_per_record` to its `retest` section for its
statistical count, including any paired baseline rounds.

## Decision 2: longer runs become linked records that share a run ID

These options were considered for a run of more rounds than one record can
cite:

1. **Linked records (chosen).** The run is acquired as usual. It is then
   written as ⌈n / max_rounds⌉ records. All of them name the same `run_id`,
   and each cites one contiguous slice of rounds and its own copy of the
   fixed inputs. Each record stays a complete, independently re-evaluable
   derivation under the existing 64-input limit. Each record is also an
   ordinary chain link. The chain invariant in
   [cross-lane-contracts.md](cross-lane-contracts.md) (sequence = predecessor
   + 1, `prev_record_digest` = predecessor digest) does not change.
2. **Two-level lineage.** In this option, round artifacts are derived from
   the originals, and the record is derived from the round artifacts. The
   pinned build can derive from a derivative. This option was rejected, for
   three reasons. First, it breaks the invariant that a record's inputs are
   exactly the artifacts it cites, which re-evaluation and bundle checks
   enforce. Second, the bridge's lineage walk has a bound of 256 records
   (`evidence/lineage.rs`, `MAX_RECORDS`), and an 80-round run has about
   1,100 originals under it, so the walk would refuse with
   `LineageUnverified`. Third, Investigation's own withdrawal report covers
   only 64 lineage records ([evidence-contract.md](evidence-contract.md)).
3. **A larger input limit.** The pinned build has no such limit to raise. It
   needs a new pin and an upstream request.
4. **Fewer fixed inputs.** If the accounting readings were bundled into one
   artifact, the fixed inputs would be 4. That gives (64 − 4) / 15 = 4
   rounds, which does not help a run of 10 or 80 rounds.

## Decision 3: how linked records are built (bn-2a1o)

1. **Record schema.** `scourge.verification.v1` has an optional
   `part {index, of, first_round, last_round}` (shape `record_part`). A run
   that fits one record has no `part`, so its bytes are as before. A longer
   run is ⌈n / max_rounds⌉ records of at most `max_rounds` rounds each
   (`verification::linked::part_ranges`), with `of` ≥ 2. Rounds keep their
   run-wide `number`.
2. **What each part says.** Each part's `result`, `exposure` and
   `reproduction` summarize its own rounds, with the same rule as a single
   record, so each part re-evaluates on its own from its own originals. Every
   other field is the run's and must be equal in every part. A retest's
   `retest` pair is decided once over every round of the run and repeated in
   each part. A part's own re-evaluation checks only the pair's shape; the
   pair is checked against all the run's rounds when the run is read
   (`retest::consistent` on the run's view).
3. **Store.** Migration 020 adds `part_index` and `part_of` to
   `publication_intents` and `verifications` (default 1 of 1 for every
   earlier row), replaces `verifications.run_id UNIQUE` with
   `UNIQUE (run_id, part_index)`, and replaces `publication_one_live_run`
   with `publication_one_live_run_part`. Candidate rows are keyed by their
   intent, so they carry the part through it. Triggers: the intent of part
   k > 1 must name part k − 1's expected sequence + 1 and record digest, and
   part k − 1 must be pending; a chain row of part k > 1 must sit directly on
   part k − 1's row.
4. **Publication: one link transaction.** All parts' records are built
   before anything is written. Their intents are staged in one transaction
   (part 1 expects the head, part k expects part k − 1). Every part is then
   written to Investigation under its own intent key, read back and
   re-evaluated. Then all parts are linked in one coordination transaction.
   We chose this over linking part by part: no reader can ever see part of a
   run on the chain, so a crash between parts never yields a partial k, and
   no rule is needed to keep other runs from linking between parts. If the
   head moved, every part is superseded together and the run is rebuilt on
   the new head. Reconciliation (`reconcile_publication`) finishes all
   pending parts of the run. `run reconcile` finishes them the same way
   (bn-3rtt) and reports every part under `publication.parts`.
5. **Readers.** `verification::linked::runs` is the one place that groups a
   chain's records into runs. A run with a part missing, repeated, out of
   order, not on consecutive sequences, not chained by digest, with rounds
   that do not continue, or with parts that disagree on the run is an error;
   every reader reports `INTEGRITY_FAILURE` and never a shorter run.
   - Status and the coherent finding judge the run's view: every part's
     rounds under the last part's artifact and record ID. S and D name the
     last part; k of n counts all parts' rounds.
   - Re-evaluation of the last part re-evaluates every part: a broken part
     breaks the run, otherwise a retracted or unevaluable part makes it
     stale (the worst standing of its parts).
   - A retest's baseline names the run's last part and that part's digest,
     which chains every part before it. bn-3jst's check is unchanged: the
     baseline must be an earlier run of the chain with that exact digest.
   - `scourge status` reads only the index. Its result, `bound`, names the
     workspace binding, not a finding. It judges each run's part set from
     the part columns with the chain (bn-3kz3): a part missing, out of order
     or off its run's count is a broken chain, so status reports the
     `INTEGRITY_FAILURE` blocker that every finding read reports.
   - The local index checks the part columns (`Scope::run_records`): `show`
     of a part names its `part` and its `run_records`; `run show` and
     `show <run>` list a linked run's `records`.
   - `bundle check` fails a finding whose listed records do not form whole
     runs (`linked_run_broken`).
   - `scourge report` (bn-1vw) lists a linked run as one record entry: the
     run's view under its last part, re-evaluated over every part, its
     observed k of n over all rounds, every part's originals, and every part's
     record artifact in `evidence.parts`. If the chain's records do not form
     whole runs, the finding is in the integrity failure section.
6. **Admission.** The record limit is no longer a refusal. A run is bounded
   by the request ceiling and the pass, checked at preflight before any send.
   A retest fits one record when it can and otherwise keeps its planned
   rounds.

## Consequences

- A run of any number of rounds within the request ceiling records every
  round. A run of one record is unchanged on the wire and in the store.
- The fast tests are in
  `crates/scourge-core/src/verification/record/tests/linked_runs.rs`,
  `verification::linked::tests`, `bundle::check_tests` and
  `a_verify_with_more_rounds_than_one_record_can_cite_plans_linked_records`.
  The native lane is `just record-cap-check`: a 10-round intermittent run
  publishes 4 records and reports k of 10. On 2026-12-03 its parts cited 57,
  57, 57 and 31 inputs (object read) and 54, 54, 54 and 30 (state change).
- bn-1g9c (F-46) can now plan a 10-round baseline (4 records) and retests of
  14 and 80 rounds (5 and 27 records).

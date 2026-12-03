# How many rounds one record cites, and how longer runs will be recorded

**Status** · Adopted 2026-12-03 (bn-4khu). The refusal is built. Linked
records are chosen but not built; the work that remains is listed at the end.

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
| Each round, `web.private-object-read.v1` | 13 | One retained original per dispatched action: I1, I2, P, P2, F0–F4, I3, I4, and C with two DELETEs. Identity probes cite the originals of their own flows. |
| Each round, `web.forbidden-state-change.v1` | 12 | I1, I2, P, W2, R2, W1, R1, W3, R3, I3, I4, C. |
| Fixed, per record | 18 at most | The experiment (1), the edit-surface observations at start and end (2), and up to 15 Teapot accounting readings: job list, pass and macro dry run before the run, then pass and job list after it, each between two engine version reads. Readings that Investigation retains as one artifact count once. |

Measured on the native pins (`just record-cap-check`), the 3-round records
cite 57 inputs (object read) and 54 inputs (state change). Both are the
planned bound exactly. bn-esx7 measured 53 for a state-change record of
3 rounds. That record had one duplicate reading, so it cited one input less.
Four rounds would cite 70 and 66 inputs. Both are over 64.

## Decision 1: one limit, refused before any run

`scourge_core::rounds::RecordRoundLimit::for_oracle` computes the limit for
an oracle:

```text
max_rounds = (64 − RECORD_FIXED_INPUTS) / inputs_per_round
```

`inputs_per_round` is the action total of the oracle's dispatch table
(`Recipe::inputs_per_round`). `RECORD_FIXED_INPUTS` is
`1 + 2 + accounting::MAX_RUN_READINGS`. For both shipped oracles the limit is
3 rounds. A new oracle or round shape gets its own limit from the same rule.

Three callers use this limit:

- `verify --plan` (`lead::plan`) refuses before it resolves or samples
  anything.
- Admission (`verify::live`) refuses after the experiment is frozen and
  before the run row, the locks, the pass check or any adapter.
- `retest` fits its plan with `RetestRun::fit(alternates, max_rounds)`. A plan
  that does not fit gets the same refusal. `retest --plan` still prints the
  statistical round count unfitted (for example, 80 rounds for F-46),
  because that count is the sampling plan and not a run it offers.

The refusal is `CAPABILITY_UNAVAILABLE` with effects `none`. It has a
`record_rounds` extension (`declared_rounds`, `max_rounds`,
`inputs_per_round`, `fixed_inputs`, `max_inputs`) and a `record-rounds`
advice that names the maximum. Both profiles get the same refusal. So today
an intermittent run declares 2 or 3 rounds, and it reports k of 2 or k of 3.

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
   artifact, the fixed inputs would be 4. That gives (64 − 4) / 13 = 4
   rounds, which does not help a run of 10 or 80 rounds.

### What remains to build linked records

This is a separate bone. bn-1g9c depends on it.

1. **Record schema.** Add an optional `part` member to
   `scourge.verification.v1` with `index`, `of`, `first_round` and
   `last_round`. Rounds keep their run-wide `number`. Add the member to the
   contract registry and the schema checks.
2. **Store.** Migration 020 or later. Two constraints allow only one record
   per run: `verifications.run_id UNIQUE`, and the unique index
   `publication_one_live_run` (one pending or complete intent per run). The
   migration replaces both with uniqueness on `(run_id, part_index)`. The
   publication intent and the candidate rows also carry the part.
3. **Publication and recovery.** Write the intents for every part before the
   first link. The parts of a run take consecutive sequences, with no other
   record between them. Recovery finishes the remaining parts in order. A run
   that has a missing part, or parts that are not consecutive, is `broken`
   (`INTEGRITY_FAILURE`). It is never read as a shorter run.
4. **Status (plan §5.1, §5.3).** Judge the run, not the part. A run's
   standing is the worst standing of its parts. The intermittent rule counts
   true rounds over all parts against the declared n, so a run of 2 true
   rounds in part 1 and 0 in part 2 is `true`. The status record S and the
   deciding record D name the run's last part. Reads report k of the
   declared n.
5. **Admission.** The per-record limit becomes the size of each part. The
   total is then bounded only by the request ceiling and the pass, and a
   separate check of the part count can be added.
6. **Readers.** `show`, `run show`, the bundle check and re-evaluation
   handle parts. A retest's baseline names a run, which is the set of its
   parts.

## Consequences

- No run can send traffic that its record cannot cite. The fast test is
  `a_verify_with_more_rounds_than_one_record_can_cite_is_refused_before_any_run`.
  The native lane is `just record-cap-check`.
- bn-1g9c (F-46) plans a 10-round baseline and retests of 14 and 80 rounds.
  That needs linked records. At 3 rounds per record, the baseline is 4
  records, the 14-round retest is 5 records, and the 80-round retest is
  27 records. Until linked records exist, an intermittent run cites at most
  3 rounds. The F-46 figures (59% and 5% miss probability) cannot be
  reached with 3 rounds.

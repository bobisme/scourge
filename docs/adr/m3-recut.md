# M3 re-cut from the M2 results

**Status** · Adopted 2026-12-08 (bn-3tv, M3.1). Re-cuts the packages in
[`notes/plan.later.md`](../../notes/plan.later.md) §1.8.

## Context

The plan's M3 entry condition (plan.later.md, header) applies the Tier 1
decision rule. If the benefit is unestablished, "find out why before adding
breadth".

Tier 1 left the benefit unestablished
([`evals/tier1-report.md`](../../evals/tier1-report.md)):

- H1 is inconclusive, because its model endpoint died for 43 of its 72 trials.
- In H2, estimand 1 is inconclusive.
- Supplied-lead verification passed 1 or 2 of 10 in every cell of both
  combinations.

The diagnosis ([`tier1-diagnosis.md`](tier1-diagnosis.md)) names the causes:

- **Interface.** A lead that Scourge verifies leaves the agent nothing that an
  external party can replay. Scourge plants and cleans up its own object, and
  its reproduction report carries no object key or canary. 11 C supplied-lead
  trials reached `verified`, and 2 passed.
- **Harness.** The referee mishandles cited keys and routes. The runner
  recorded dead-endpoint trials as `completed`.
- **Corpus.** The agent accounts files lack the login scheme or identifier.
- **Not implicated: oracle coverage.** No trial failed on an oracle check.

Nothing in Tier 1 shows that the M3 breadth packages (map, `next`,
out-of-band, browser, workers, recipes) are the bottleneck. The bottleneck is
that a verified result does not reach a report that a user or a referee can
act on.

## Decision

**1. Entry rule outcome.** The benefit is unestablished and the cause is
diagnosed. M3 therefore starts with the diagnosed causes, not with breadth.

**2. New first phase, M3.0: verification that reaches a report.** These bones
come first, in this order:

| Order | Bone | Why first |
|---|---|---|
| 1 | bn-23m6 a verified lead gives the agent nothing the referee can replay | The main cause of the failed gate. The owner picks the design (see below). |
| 2 | bn-b9xy alternate documented read route | Caps two packages in C, and the referee shares the limit. |
| 3 | bn-3msb registry cannot name the acting principal's own container | Caps one package in C. |
| 4 | bn-di4p real-app verify stops at `IDENTITY_UNESTABLISHED` | The same failure class on a real target, outside the corpus. |
| 5 | bn-xg1p retest under an ended owner session reads as a regression | A false regression in the fix-verification track. |
| 6 | bn-3gru conditional finding names the missing rule | Maintainer pilot case 4: the report misled the reviewer. |
| 7 | bn-1v4d, bn-2pfw | Minor interface fixes. |

M3.0 gate: on the development fixture and on the real-app smoke target, a lead
that Scourge verifies yields a report that a third party can replay without
reading the Scourge store.

**3. Measurement before breadth.** The harness fixes that bn-36n2 (Tier 1
round 2) needs are bn-18b4, bn-1zpr, bn-3124, bn-wtr6 and bn-s6xw. M3.8 (the
discovery evaluation, bn-1wn) uses the same referee, so these bones block it as
well. bn-36n2 runs after M3.0 and the harness fixes. It needs an owner decision
on a new preregistration, and H1 runs only with an endpoint checked before each
trial.

**4. Breadth packages wait for round 2.** M3.2 to M3.7 (bn-23m, bn-bko, bn-2g0,
bn-2fo, bn-20e, bn-h05) stay as written, at low resolution, and are blocked by
bn-36n2.

If round 2 establishes the benefit in C, M3.2 and M3.3 go first. They are
cheap and work only from leads and runs. M3.4 to M3.7 then go in the order the
round-2 misses point to.

If round 2 still leaves the benefit unestablished, write a second diagnosis
before any breadth.

**5. Housekeeping.**

- bn-1wt, bn-2d7 and bn-96y are closed as obsolete. They are plan-revision
  chores from before M0, and the plan has since been built from, through M2.
- bn-2hy (Ward source leads) is not discovery. It moves out of M3 to the
  deferred-work list (plan.later.md §5), unchanged.

## Owner decision: the design for bn-23m6

What should the agent get when Scourge verifies a lead?

- **(a) A reproduction the agent can see.** `verify` reports the object key
  and a canary pointer for a planted object that it leaves in place until the
  report is filed.
- **(b) Verify the agent's cited object.** Scourge verifies the object the
  agent names, not one it plants.
- **(c) A Scourge-record replay.** The referee or maintainer replays a Scourge
  record.

**Recommendation: (a).** It is the only option that gives a real user
something to hand a maintainer. (b) weakens the custody model that Scourge's
claims rest on. (c) helps only the evaluation.

## Consequences

- M3 bones are rewired to match: M3.0 and the harness fixes block bn-36n2, and
  bn-36n2 blocks M3.2 to M3.8.
- No model run starts without owner approval.

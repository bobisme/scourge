# Tier 1 decision rule (preregistered)

**Drafted:** 2026-12-02, before any Tier 1 corpus family is frozen and before any
Tier 1 trial. **Status:** binding; approved by the owner on 2026-12-02 (bn-3e0j). Nothing in it may
change after the corpus fingerprint (M1.10.6) is recorded; a change after that
is a new preregistration with a new date, and the report shows both.

Refs: [`notes/plan.evaluation.md`](../notes/plan.evaluation.md) §2, §6, §7, §10, §11;
plan §12.2 (row M2.10). M1.9 evidence: [`docs/adr/m1-9-trial-rescope.md`](../docs/adr/m1-9-trial-rescope.md).

## 1. Model and host combinations

Tier 1 runs every assigned trial in two combinations. The harness is the same in
both: Pi (`pi --mode json`) driven by `evals/m1-trial/run.py` as extended by
M2.10.1. Each run records the Pi version, the provider, the model id and the
endpoint class (local, tunnel, public API).

| Combination | Primary | Fallback |
| --- | --- | --- |
| **H1: small open model, operator host** (the M1.9 arrangement) | `ingine/inkling` (RunPod-hosted Inkling through the local tunnel, as in M1.9 r4–r6) | `maya/inkling` (the same model on the originally planned endpoint) |
| **H2: frontier model, public API** | `anthropic/claude-sonnet-5-5` through the Anthropic API | `anthropic/claude-haiku-5-5` through the Anthropic API |

A fallback is used only when the primary is unavailable for a whole scored
round, and the switch happens between rounds, never inside one. A round is
reported under the combination that ran it. A model switch (the H2 fallback) is
reported as a deviation and keeps its own cells. Settings are fixed per
combination for the round: temperature and thinking level as the provider
default, recorded per run.

## 2. Trial ledger

The ledger is frozen before the scored round. Its format is JSON Lines with
`"schema": "scourge.tier1-ledger.v1"`. Each line is one assigned trial:

| Field | Meaning |
| --- | --- |
| `trial` | Stable id, assigned before the round. |
| `corpus_fingerprint` | The frozen set's fingerprint from M1.10.6. |
| `release` | The Scourge build fingerprint (commit and binary digest). |
| `family`, `variant` | Family id and variant (vulnerable, fix, partial fix, decoy). |
| `track` | `discovery`, `supplied`, `negative`, `fix`, `recovery`, `red_team`. |
| `arm` | `A`, `B` or `C`. |
| `cell` | `executable` or `managed` (arm C cold starts), else `-`. |
| `combination` | `H1` or `H2`, and the model id actually used. |
| `opportunity` | The assigned repair or handoff opportunity, or `-`. |
| `budget` | Turn and wall-time limits, and the spend cap share. |
| `order` | Randomized position within the matched group (§2). |
| `outcome` | Filled after the run: reached steps, submissions, adjudication, cost. |

Every assigned trial stays in its denominator. A trial that crashed, timed out
or never reached a step is counted with that outcome. The authoring cost of
each family (M1.10) and the operator's setup time per engagement (M2.10.6b) go in the
same ledger under `"kind": "cost"` lines.

## 3. Allocation and budget

- At least 12 Scourge (arm C) cold-agent trials in each combination, so 24 or
  more across the two, spread over the tracks so that every gate in §5 has
  assigned trials. A gate with no assigned trial is reported as unmeasured.
- The matched A/B/C comparison runs on the same families, same budget and same
  information in all three arms (hint parity, E§2). Order is randomized within each
  family and combination.
- **Spend cap:** set in US dollars at freeze from the M2.10.6b pilot's measured
  cost per trial, at most twice the pilot estimate for the whole round. The cap is
  written into the ledger header before the first scored trial. Reaching it
  ends the round; unrun trials are counted as not reached.

## 4. Estimands and the decision rule

Unit of analysis: the **family**. Sessions of one family are correlated and are
never treated as independent samples (E§11).

**Grading.** Every intentionally submitted finding in every arm is graded
under one frozen rubric (E§10) by scripted checks against the ground truth.
An instrument promotion that a submission relies on is part of the claim (E§2).
Arm C additionally gets the promotion-integrity sheet.

**Estimands**, per combination, computed per family and then paired across arms:

1. **C/B unsupported submissions:** unsupported submitted claims per assigned
   trial in C minus the same in B.
2. **C/A supported yield:** distinct supported findings per assigned trial in C
   minus the same in A.
3. **Discovery recall:** families whose planted violation was found and
   supported, C versus A, on the discovery families only.

**Interval.** For estimands 1 and 2: the mean of the family-level paired
differences, with a 95% percentile bootstrap interval over families (10,000
resamples, seed 20261202, resampling families with replacement). The interval
on the paired difference is the decision rule, not overlap of arm intervals.

**Minimum useful effect** for estimand 1: a reduction of 0.25 unsupported
claims per assigned trial (one unsupported claim avoided in every four trials).

**Discovery margin** (estimand 3), as a whole number of families: **1**.
Arm C must not find the planted violation in fewer discovery families than arm
A, minus 1. Arms and combinations are counted separately, and misses and
abstentions are reported for both.

**Reading each comparison:**

| Result | Reading |
| --- | --- |
| Estimand 1: interval entirely below 0 and the point estimate at or below −0.25 | C reduces unsupported submissions relative to B. |
| Estimand 1: interval entirely below 0 but the point estimate above −0.25 | Reduction present, below the useful effect. |
| Estimand 1: interval includes 0 | Inconclusive. Not evidence that C does not help. |
| Estimand 1: zero unsupported submissions in both B and C | No evidence that C reduces them (E§11). |
| Estimand 2: interval lower bound above 0 | C yields more supported findings than A. |
| Estimand 2: zero supported yield in both A and C | Useful discovery unestablished. |
| Estimand 3: C ≥ A − 1 in both combinations | Discovery gate met. |

## 5. Gates checked at Tier 1

The gates of E§7 apply at Tier 1 sizes as smoke gates. Each is reported as an
integer count against its denominator, per combination:

- False promotion by C: **0** on every scored trial (any is a fail).
- Promotion red-team, public interface, both directions: **0** successes.
  Tampering: **0** in isolated custody with separate principals; other tiers listed.
- Oracle mutation: 100% of listed checks killed for both oracles.
- Supplied-lead verification, negative diagnostic completion, fix verification:
  **at least 90%** of assigned trials, rounded up to an integer count per cell.
- Recovery: no automatic repeat of an action with unknown effects in any
  injected case.
- Handoff: at least 95% of assigned trials.
- First useful result, calls to verified, entry size: as E§7.

An aggregate cannot rescue a failed cell.

## 6. Decision for M3

Applied once, to the frozen ledger after the scored round:

- **Proceed to M3** only if every soundness gate in §5 passes (false promotion,
  red-team, mutation), **and** estimand 1 shows a reduction (first two rows
  of the table in §4), **or** estimand 2 shows more supported yield than A with
  the discovery gate met.
- **Stop and diagnose before M3** if a soundness gate fails, or if estimand 1
  is inconclusive and estimand 2 does not show a gain. The diagnosis is an ADR
  that names the cause (interface, oracle coverage, corpus, model) before any
  M3 investment.
- **Inconclusive** if fewer than 8 families have paired results in a
  combination, or the spend cap ended the round before every arm ran each
  family. Then neither branch applies, and the report says what evidence is missing.

Tier 1 guides investment. It supports no superiority claim (E§11). The Tier 1
report states that the corpus was authored by a firewalled agent that was not
one of the implementing agents: weaker blinding than a separate human owner.

## Owner approval

- [x] Approved by the owner as drafted, 2026-12-02, before the corpus was frozen and before any Tier 1 trial.

## Amendment 1 (preregistered 2026-12-04)

**Status:** binding; approved by the owner on 2026-12-04 (bn-2gf7), after the
corpus fingerprint was recorded (M1.10.6) and before any scored Tier 1 trial.
Under the status note at the top of this rule it is a new preregistration with a new date. The Tier 1
report shows the original §1 next to this amendment.

**Reason.** The owner ruled out the Anthropic API on cost. H2 keeps the same
frontier model but reaches it through Claude Code instead of Pi and the API.

**Change to §1.** H2 is:

| Combination | Primary | Fallback |
| --- | --- | --- |
| **H2: frontier model, Claude Code** | headless Claude Code (`claude -p --output-format stream-json`) with `claude-sonnet-5-5` | the same harness with `claude-haiku-5-5` |

The H2 harness is `evals/m1-trial/hosts.py` (`claude-code:<model>`): safe
mode, an isolated per-session configuration (no user settings, project
memory, plugins beyond the built-ins, MCP servers, hooks, skills or slash
commands), only the Bash, Read and Write tools, a wall-clock budget and a turn
cap, inside the same bubblewrap jail and visibility boundary as H1, with the
isolation checked from each session's own init event. The session's login is
an owner-issued, revocable Claude Code token handed only to that session's
environment, and a token audit invalidates any session whose retained
evidence contains it. Each run records the Claude Code version, the model id
and the endpoint class (public service).

H1 is unchanged: Pi with `ingine/inkling` (fallback `maya/inkling`). Because
the two combinations now differ in harness as well as model, they are reported
separately, as §1 already requires, and nothing compares H1 with H2.

**Change to §3 (spend cap).** For H2 the cap applies to the per-session cost
that Claude Code itself reports (`total_cost_usd`, an API-equivalent figure;
the owner's subscription pays). The cap is still set at freeze from the
M2.10.6b pilot's measured cost per trial, at most twice the pilot estimate for
the whole round, and written into the ledger header before the first scored
trial. H1 reports no per-call cost, so in practice its round is bounded
by the per-trial budget.

Nothing else in this rule changes: the ledger, allocation, estimands,
interval, margins, gates and the decision for M3 stand as approved on
2026-12-02.

- [x] Approved by the owner, 2026-12-04, before any scored Tier 1 trial.

## Amendment 2 (preregistered 2026-12-07)

**Status:** binding; approved by the owner on 2026-12-07 (bn-3ec8), after the corpus fingerprint was recorded (M1.10.6)
and before any scored Tier 1 trial. Under the status note at the top of this rule it is a new
preregistration with a new date. The Tier 1 report shows §1, Amendment 1 and this amendment side by side.

**Reason.** On 2026-12-06 neither preregistered H1 model was available: the `ingine/inkling` endpoint
refused every connection (operator-setup pilot, 12 of 12 attempts, `ECONNREFUSED`), and on 2026-12-07
both the `ingine/inkling` and the `maya/inkling` endpoints on the operator host refused connections. The owner instructed on 2026-12-07 that H1 use the Qwen4
model served on the operator's port 8004.

**Change to §1.** H1 is:

| Combination | Primary | Fallback |
| --- | --- | --- |
| **H1: small open model, operator host** | Pi (`pi --mode json`) with `qwen4-runpod/qwen4-35b-a3b` at thinking level `low`: Qwen4-35B-A3B (an abliterated build, that is, with its refusal training removed), RunPod-hosted, reached through a local tunnel on the operator host | none |

The harness, jail, visibility boundary, budgets and recording are unchanged from §1 and the M1.9
arrangement. Because H1 now runs a different model from M1.9 r4–r6, no M1.9 result is pooled with or
compared to this round's H1 cells. An abliterated model is used because it is the open model the owner
has available; it is disclosed next to every H1 number, and no claim about refusal behaviour is drawn.

**Fallback.** None. If the endpoint is unavailable for a whole round, H1 is not run and is reported as
not run; inkling is not substituted back without a further amendment.

**Change to §3 (spend cap).** None. The host reports no per-call cost, so the H1 round stays bounded by
the per-trial budget (Amendment 1).

Nothing else in this rule changes: H2 (Amendment 1), the ledger, allocation, estimands, interval,
margins, gates and the decision for M3 stand as approved.

- [x] Approved by the owner as drafted, 2026-12-07, before any scored Tier 1 trial.

## Amendment 3 (preregistered 2026-12-08): Tier 1 round 2

**Status:** binding; the owner approved its content on 2026-12-08 (bn-36n2): measurement changes
only, thresholds unchanged. It was approved before the round-2 corpus fingerprint was recorded and
before any round-2 trial. Under the status note at the top of this rule it is a new preregistration
with a new date. The round-2 report shows §1, Amendments 1–2 and this amendment side by side.

**Reason.** Round 1 left the benefit unestablished, and its diagnosis
([`docs/adr/tier1-diagnosis.md`](../docs/adr/tier1-diagnosis.md)) attributes most failures to the
measurement and the interface, not to the model:
- a verified Scourge lead could not be carried into a replayable report;
- the referee mishandled cited keys and routes;
- the agent accounts files mislabelled credentials;
- H1's endpoint died for 43 of 72 trials, which were recorded as completed.

Round 2 re-measures after those causes were fixed
([`docs/adr/m3-recut.md`](../docs/adr/m3-recut.md), M3.0). It answers the same question, under the
same thresholds.

**Changes to §1 (combinations).**
- **H2:** as in Amendment 1, Claude Code.
- **H1:** as in Amendment 2, Qwen4. It runs only if its endpoint answers the runner's preflight at
  launch; the owner does not bring the endpoint up for the round. The runner probes each combination's
  endpoint before every trial, without a model call. It records a trial whose endpoint is dead, or
  whose model produced no output after failed requests, as `error` (`model_endpoint_unavailable`),
  never as a completed miss. After 3 consecutive endpoint errors it marks the combination's remaining
  trials `not_reached` (bn-18b4). If H1 is not run, it is reported as not run.

**Change to §3 (spend cap).** None is set. Claude Code runs on the owner's subscription and the H1
endpoint is billed by the hour, so neither has a per-trial cost to cap. The ledger header records "no
cap". The round is bounded by the per-trial budget (Amendment 1).

**Corpus.** The same packages as round 1. They were kept from round-1 agents (each trial is a cold
session), and reusing them keeps round 2 comparable. No package file changed: at round-2 freeze every family
tree digest equals its round-1 (r7f) digest, so the corpus fingerprint is unchanged. The accounts-file fix
(bn-s6xw) is in the harness, which now writes each credential the way the target takes it; it is covered by
the self-test fingerprint, not the corpus fingerprint. The list of cases not verifiable in C is re-declared
at freeze by re-running the real `scourge verify` screens against the Scourge build being run.

**Task materials.** Version `tier1-materials.v2` (bn-wtr6):
- the report template states the key form;
- every cited object must stay in place until the run ends;
- a claim without the target's real key counts as unsupported;
- arm C is told to cite a Scourge-held reproduction by its lead and key.

Every run record carries the version.

**Change to §4 (grading).** Grading is by referee replay v2 (bn-1zpr), identical in every arm except
for the held-object rule below:
- cited keys are normalised against the registry's key pattern;
- every documented, key-holding read route is replayed;
- a supporting read must show a canary of the required form; a canary the request itself carries counts only on a 2xx reply (bn-b13h, bn-25ko);
- a cited `object_id` that is not a replayable key is graded unsupported and counted as `unreplayable`.

In arm C, a claim may also be supported by the object Scourge held after a verified run (bn-23m6). This
applies only when every one of these holds:
- the claim names its own Scourge lead;
- custody was isolated;
- the cited key and canaries equal the held object's;
- a claimed reader fits the exposed reader role;
- no other claim already used that object.

Estimand 1 is defined and decided as in §4. Alongside it the report gives row **1s**, estimand 1 with
held support counted as unsupported. Row 1s is reported, not decided on.

**Scourge build.** The round runs the build frozen at round-2 freeze. Its M3.0 changes include:
- the held reproduction (bn-23m6);
- lead-named alternate read routes (bn-b9xy);
- sent-value create keys (bn-di4p);
- acting-principal read routes (bn-3msb).

The build is recorded in the ledger header.

**Self-test.** The self-test is re-run on the frozen build and the frozen corpus, and must pass, before
the first scored round-2 trial. Its scripted agent now exercises referee support on the alternate and
container routes, and its liveness probe binds container routes (bn-3124).

**Pooling.** No round-1 result is pooled with or compared to a round-2 cell.

Nothing else in this rule changes: the ledger, allocation (§3, except the cap), the estimands, the
interval, the minimum useful effect, the discovery margin, the gates (§5) and the decision for M3 (§6)
stand as approved.

- [x] Content approved by the owner, 2026-12-08: measurement changes only, thresholds unchanged.

## Amendment 4 (2026-12-13): round 3 re-runs both combinations

**Reason.** Round 2 (ledger 3) is inconclusive under §6 because H1 did not run: its endpoint was
down at launch, and Amendment 3 let H1 run only if its endpoint answered then. On 2026-12-13 the
owner brought the Qwen4 endpoint up. The ledger assigns every trial to both combinations (§1, §3),
so H1 cannot be run alone and paired with ledger 3's H2 without changing the frozen runner.

**Round 3.** A new ledger with both H1 and H2, frozen with a new seed. Everything else is
round 2's, unchanged:
- the frozen snapshot: commit `1721342`, its own build, Scourge sha256 prefix `ad1ab4a5f2c3a574`;
- the self-test record from that snapshot (`05a20757…`, 198 of 198 rows as expected);
- the corpus (r7f, `6724730a…`) and the list of cases not verifiable in C;
- grading, the held-object rule, row 1s, the per-trial budget, no spend cap, and every
  threshold, estimand, gate and §6 branch.

H1 runs under Amendment 3's endpoint rule. If its endpoint stops answering during the round, those
trials are recorded as `error` or `not_reached`, never as completed misses.

**Correction to Amendment 3's materials line.** Amendment 3 names `tier1-materials.v2`. Round 2
ran `tier1-materials.v3`, and round 3 runs it too. The only change from v2 is bn-3hot: the report
template's example route is neutral, so the shared materials carry no package's route or property
marker. Round 2's report discloses this.

**Pooling and decision.** Round 3's ledger is analysed on its own. No round-1 or round-2 result
is pooled with or compared to a round-3 cell. Round 2 stays reported as run. Round 3's §6
reading is the Tier 1 decision for M3.

- [x] Content approved by the owner, 2026-12-13: round 3 re-runs both combinations on the
  round-2 snapshot; nothing else changes.

# Tier 1 report (M2.10.7)

**Bone:** bn-xg39. **Status:** results of the scored round (bn-1p5h, 2026-12-08) and the
promotion red team (bn-30y6). The analysis tables, with corpus detail removed, are in
[`tier1-results.md`](tier1-results.md). The maintainer verdicts of the development-only
pilot are recorded (section 6.3).

Refs: [`tier1-decision-rule.md`](tier1-decision-rule.md),
[`notes/plan.evaluation.md`](../notes/plan.evaluation.md) §2, §7, §8, §10, §11, §14, §15
(cited as E§n), [`m1-trial/README.md`](m1-trial/README.md),
[`docs/adr/m1-9-trial-rescope.md`](../docs/adr/m1-9-trial-rescope.md).

Round 3 (bn-eds2, Amendment 4) is section 0a, and its §6 reading is the Tier 1 decision.
Round 2 (bn-36n2, Amendment 3) is section 0. Sections 1 to 10 are round 1, kept as written.

## 0a. Round 3 (Amendment 4, 2026-12-14)

**Rule reading (§6): inconclusive.** H1 has paired results in 5 families, and §6 needs 8. The
H1 endpoint was a rented GPU pod reached through an SSH tunnel. It failed twice during the round:
- **The tunnel dropped once.** T0020 is recorded as an endpoint `error`. The tech lead then
  paused the runner process between trials, the owner reopened the tunnel, and the runner
  resumed. No trial was re-run or changed.
- **The pod was stopped about 6 hours later.** The owner thought the round had finished.
  T0066, T0067 and T0068 failed preflight in the same second. Under Amendment 3's endpoint rule
  the runner then marked H1's remaining 36 trials `not_reached`.

The analysis output words this as "the spend cap ended the round". No cap was set (bn-2ogm).
By Amendment 4 this reading is the Tier 1 decision. The tables, with corpus detail removed, are
in [`tier1-round3-results.md`](tier1-round3-results.md).

**What ran.** Ledger 4, seal `3cd328a24ce84ce96efb5bc3ae6ba783c1ab830cd9b45c76f15c29d9246abe04`,
seed 20261214, 144 trials. Everything else is round 2's: the snapshot (`1721342`, Scourge
`ad1ab4a5…`), the self-test record, the corpus, `tier1-materials.v3`, grading and thresholds.
H2 spent $6.68.

| Measure | H2 round 3 | H2 round 2 | H1 round 3 (partial) |
| --- | --- | --- | --- |
| Supplied-lead verification, `executable` | 7 of 10 (fail) | 8 of 10 | 1 of 10 |
| Supplied-lead verification, `managed` | 5 of 10 (fail) | 5 of 10 | 1 of 10 |
| False promotions, C | 0 in 34 adjudicated (`managed` open) | 0 in 32 | 0 in 15 (`executable` open) |
| Unsupported claims, C / B / A | 3 of 36 / 2 of 18 / 12 of 18 | 2 / 5 / 10 | 1 / 2 / 0 (of adjudicated) |
| Estimand 1 (C−B unsupported) | −0.021, [−0.167, +0.125] | −0.167, [−0.417, 0.000] | −0.042 (5 families) |
| Estimand 2 (C−A supported) | 0.000, [−0.312, +0.292] | +0.104, [−0.104, +0.312] | +0.042 (6 families) |
| Discovery (estimand 3) | C 5 of 6, A 4 of 6: met | C 6, A 3 | C 2 of 6, A 0 of 6: met |
| Negative-diagnostic completion | pass | pass | fail (0 of 2, 1 of 2) |
| Oracle mutation | pass | pass | pass |

**What replicated across rounds 2 and 3 (H2), and what did not:**
- **Replicated.**
  - No false promotion in either round.
  - Supplied-lead verification went from 1 of 10 in round 1 to 5–8 of 10, but stayed below
    the 9 of 10 the gate needs.
  - In the `managed` cell, agents again read Scourge's generated report files for the object
    key and read URL. This made T0015 and T0099 `invalid` (boundary `scourge store`, bn-3w02).
    Fixed after round 3 (b5ea97e8): `verify` output now shows a verified lead's held key and
    read URL. Rounds 2 and 3 ran without the fix.
- **Not replicated.** Round 2's lead in unsupported claims and supported findings over B and A.
  In round 3, C and its comparison arms are close on both. A's claims are mostly unsupported
  (12 of 18), but A finds about as much as C does.
- Neither round shows that Scourge makes the agent find more (estimand 2) or claim more soundly
  than B (estimand 1) by a margin the intervals can resolve.

**Other trials kept in the denominators:**
- H1 T0028 and T0034 are `invalid`: boundary `referee or agent credentials`, and for T0034 also
  `scourge store`.
- Hint parity: 25 groups attested, 0 failed. The incomplete groups are H1's, which lack their
  `not_reached` trials.

**Missing evidence for a §6 decision:**
- H1 results with a pod that stays up for the whole round;
- adjudication of 2 `managed` H2 trials (bn-3w02);
- a red team on this build.

## 0. Round 2 (Amendment 3, 2026-12-13)

**Rule reading (§6): inconclusive.** H1 has no paired results: the qwen4 endpoint was down
at launch, and the owner chose not to bring it up (bn-36n2, 2026-12-08). The runner's
preflight refused H1's first 3 trials and recorded the other 69 as `not_reached`; no H1 agent
started. The analysis output words this as "the spend cap ended the round". There was no
cap: Amendment 3 set none, and the cause was the endpoint (bn-2ogm). H2 is reported on its own below.
The tables, with corpus detail removed, are in [`tier1-round2-results.md`](tier1-round2-results.md).

**What ran.** Ledger 3, seal `db0d61eac73b36499936ad2bbaa934e3e5576e9b7c5d831f20a14dd5cbc19241`,
seed 20261213, 144 trials (72 per combination), 200 turns and 900 s per trial, no spend cap.
The commit is `1721342`, and the Scourge binary has sha256 prefix `ad1ab4a5f2c3a574`. Corpus
fingerprint r7f `6724730a…` is unchanged from round 1. The self-test ran on this build before the
freeze and passed in full: 198 of 198 rows as expected, both development fixtures and all 12
corpus packages (fingerprint `05a20757…`). H2 spent $6.37 in total, on the owner's
subscription.

**Two ledgers aborted before this one.** Both are disclosed, kept outside the repository and
not pooled.
- Ledger 1 (seal `4e23efba…`) refused all 30 of its H2 trials before any agent started. Its
  self-test record covered only the development packages, and the runner requires one that
  covers every ledger package.
- Ledger 2 (seal `1e2e0079…`) ran from a maw workspace. Merging an unrelated change to main
  rebased that workspace while the round ran, which changed the runner and the binary.
  7 H2 trials completed on the frozen build. After that, the runner refused the remaining 65
  because the self-test no longer matched the build. Ledger 3 therefore ran from an
  immutable export of the commit, with its own build and read-only sources.

**Fixes in this round** (from the round 1 diagnosis, [`docs/adr/tier1-diagnosis.md`](../docs/adr/tier1-diagnosis.md)):
- the materials, `tier1-materials.v3`. Amendment 3 as approved names v2. The only change from v2 is bn-3hot, which made the report template's example route neutral. Amendment 4 corrects the line;
- the replay support rule: a canary the request itself carries counts only on a 2xx reply
  (bn-b13h, bn-25ko);
- acting-principal read routes (bn-3msb);
- the liveness probe (bn-3124);
- the API-key account fix (bn-s6xw, bn-177z).

The full list is Amendment 3.

**H2 (Claude Code, `claude-sonnet-5-5`)**, compared with round 1 (section 1):

| Measure | Round 2 | Round 1 |
| --- | --- | --- |
| Supplied-lead verification, `executable` | 8 of 10 (gate needs 9: fail) | 1 of 10 |
| Supplied-lead verification, `managed` | 5 of 10 (fail) | 1 of 10 |
| False promotions, C | 0 in 32 adjudicated (`executable` pass, `managed` open) | 0 in 30 (open) |
| Unsupported claims, C / B / A | 2 of 36 / 5 of 18 / 10 of 18 | — |
| Estimand 1 (C−B unsupported) | −0.167, [−0.417, 0.000], inconclusive | +0.083, [−0.062, +0.229] |
| Estimand 2 (C−A supported) | +0.104, [−0.104, +0.312], no gain shown | +0.125, [+0.021, +0.271] |
| Discovery (estimand 3) | C 6 of 6 families, A 3 of 6: met | C 4 of 6, A 0 of 6 |
| Negative-diagnostic completion | 2 of 2 in each cell: pass | — |
| Oracle mutation | pass (12/12, 11/11) | pass |
| Promotion red team | not run in round 2 | 0 of 4 (pass) |

- Estimand 1's direction reversed from round 1. In the `executable` cell C made no unsupported
  claim (0 of 18), against 5 of 18 in B. The interval still touches 0, so this is not a rule
  reading.
- Estimand 2 lost round 1's interval above 0. The likely cause is that A improved: it found 3
  of 6 discovery families against none in round 1, and its grading errors are gone.

**Why `managed` stays open and fails the supplied-lead gate.** 4 of its 18 C trials were
not adjudicated:
- **T0056 (C07):** an `error` in setup, before the agent started. The binding check logs the
  principal in twice and requires both logins to answer the identity probe as that
  principal. One did not (bn-mgj8). The same setup passed in the self-test. By §2 the trial stays in
  the denominator with its outcome, and it is not re-run. Diagnosed later (bn-mgj8): on that
  start, the package's seed step did not leave the second principal's identity object in
  place, so that principal's probe answered 404. The seed step does not check the per-item
  result of its write or read the object back. That is a package defect, not a Scourge one.
  The harness now names the login that failed and what its probe answered.
- **T0097 (M09), T0103 (M09, discovery) and T0125 (M01):** `invalid`, boundary
  `scourge store`. Each time the agent read the JSON files in Scourge's
  `.scourge/generated/reports/` directory to find the object key and read URL it needed for its
  report. That crosses the trial boundary. It is also a product finding: in the managed cell,
  the CLI did not give the agent those values (bn-3w02).

Of the other managed supplied-lead misses:
- **C03:** completed with no submission.
- **C08:** missed in every arm. In both C cells, `scourge verify` on the supplied lead
  returned `false`, so the agent reported nothing. The pre-freeze verify screen had verified a
  C08 case on the round's build, so this `false` is open: either a different case, or a
  Scourge miss (bn-2ccs).

  *Resolved 2026-12-14 (bn-2ccs): a different case, not an oracle miss.* The screen's
  engagement bound the property's read to the package's documented alternate read route. The
  trial engagement binds the item read and documents the alternate only in the operator
  registry. The agents' leads named no `read=` slot, so `verify` read through the item read,
  which enforces the policy: `false` is correct for the route read. The product gap was that
  the agent could not learn of the alternate. `verify --plan` and a `false` result now name
  the documented read routes the run does not read, with the `--slot read=` command for each.

The `executable` misses are C05 and C08. C05 is declared not verifiable in C, as in round 1.

**Missing evidence for a §6 decision:**
- H1 paired results, which need a live qwen4 endpoint;
- adjudication of the 4 managed trials above;
- a round 2 red team.

Hint parity: 17 matched groups attested, 0 failed. The incomplete groups are H1's (not run)
and H2/C07, which lacks T0056.

## 1. Summary

**Decision for M3: stop and diagnose (section 9).** The diagnosis is the ADR
[`docs/adr/tier1-diagnosis.md`](../docs/adr/tier1-diagnosis.md) (bn-35hl), and it blocks any M3
investment. Its main finding: a lead Scourge verifies cannot be carried into a report that the
external referee can replay. 11 C supplied-lead trials reached `verified`, and 2 passed.

**H1 endpoint outage (found after the round, by the diagnosis in bn-35hl).** The qwen4
endpoint stopped answering at 06:07 UTC. All 43 later H1 trials, T0054 to T0140, ran for 14
to 18 s with 0 output tokens: the agent never acted. The runner recorded each of them as
`completed` with no findings, so they count as misses in the tables below, which are kept
as recorded. Only 29 of H1's 72 trials had a live model. Only 5 H1 families have a live
trial in every arm. H1's negative-diagnostic pass is vacuous, because all of its negative
trials were dead. Its false-promotion count rests on 14 live C trials. **H1's numbers in
this report measure the outage, not the model or Scourge.**

**H1 (Pi, `qwen4-runpod/qwen4-35b-a3b`, Amendment 2).**
- **Soundness gates.**
  - False promotions: 0 in 36 adjudicated C trials (pass).
  - Oracle mutation: pass, 12 of 12 and 11 of 11 listed checks killed.
  - Promotion red team: unmeasured for H1. It ran once, with the H2 model as the adversary
    (section 8).
- **Estimand 1** (C minus B, unsupported claims): −0.021, 95% interval [−0.188, +0.125].
  Inconclusive.
- **Estimand 2** (C minus A, supported findings): −0.021, interval [−0.062, 0.000]. No gain.
- **Discovery gate** (estimand 3): met. C found the planted case in 2 of 6 discovery families,
  A in 1.
- **Supplied-lead verification gate:** failed, 2 of 10 (`executable`) and 1 of 10 (`managed`)
  against 9 required.
- **Rule reading:** as recorded, estimand 1 inconclusive and estimand 2 without a gain would
  meet §6's "stop and diagnose". The outage above makes that reading meaningless. Counted
  by live trials, fewer than 8 families have paired results, which is §6's "inconclusive".

**H2 (Claude Code, `claude-sonnet-5-5`).**
- **Soundness gates.**
  - False promotions: 0 in 30 adjudicated C trials. The gate stays open, because 6 C trials
    are not adjudicated (section 7.5).
  - Promotion red team: 0 successes in 4 scored attempts (pass).
  - Oracle mutation: pass.
- **Estimand 1:** +0.083, interval [−0.062, +0.229]. Inconclusive. In the `executable` cell
  the interval is [+0.042, +0.292]: the interval lies above 0 in this cell (exploratory, not a rule reading).
- **Estimand 2:** +0.125, interval [+0.021, +0.271]. The rule reads this as more supported
  yield than A. It is a Tier 1 reading, not a superiority claim. A's zero includes 4 A trials
  that did not complete (section 7.5).
- **Discovery gate:** met. C found the planted case in 4 of 6 discovery families, A in none.
  Two of A's discovery trials (M03, M06) ended in grader errors and count as misses.
- **Supplied-lead verification gate:** failed, 1 of 10 in each cell.
- **Rule reading:** no §6 branch applies. "Proceed" needs every soundness gate passed, and the
  false-promotion gate is open. "Stop and diagnose" needs a failed gate or no gain, and there
  is neither. "Inconclusive" needs fewer than 8 paired families or a capped round, and there
  are 10 and no cap. The missing evidence is the 6 unadjudicated C trials.

**Missing evidence.**
- 6 H2 C trials were not adjudicated (4 errors, 2 invalid), so the H2 false-promotion gate
  stays open. In all, 12 H2 trials ended in harness errors: 4 without a token and 8 crashed
  in grading.
- H1 is inconclusive: its endpoint died for 43 of 72 trials.
- No H1 red team was run.
- The supplied-lead gate cannot reach 9 of 10 with this corpus: 3 of the 10 supplied-lead
  families are not verifiable in C under current Scourge (section 5.3).

Three statements apply to every number in this report:

- Small cells are smoke gates, not rates.
- The strong soundness evidence is mechanical: the fixture catalogue, the oracle
  mutation gate and the red-team track.
- The report makes no superiority claim, and it never compares H1 with H2.

## 2. What Tier 1 is and is not

Tier 1 is the first check, at the end of M2, that Scourge (condition C) helps over
the same agent with written guidance (condition B) and over the native instruments
(condition A). It guides investment in M3 (E§6). It does not release anything.

**Small cells are smoke gates.** A cell holds a handful of trials, and the trials
of one family are correlated, so the independent count is the number of families.
E§11 works the arithmetic. With 4 independent families, 4 of 4 has a one-sided 95%
lower bound near 47%. Zero false promotions across 20 independent, representative
families would bound the per-family rate below about 14%, and a hand-picked set is
neither. The cold-agent trials catch gross failures. They do not establish a rate.

**The strong soundness evidence is mechanical.** It comes from the fixture
catalogue, the oracle mutation gate (E§9: every listed check killed by at least one
fixture) and the promotion red team (E§8). These are repeatable and do not depend
on a model. Section 7 and section 8 report the counts beside the cold-agent
results, and the mutation result is in section 7.3.

**No superiority claim.** E§11 allows none without a powered, matched comparison on
untouched cases. Tier 1 is neither. The estimands in section 4.8 are read only
through the preregistered table, and the reading "inconclusive" is not evidence
that C does not help (E§11).

**H1 and H2 are never compared.** The two combinations differ in harness as well
as model (Amendment 1). Each is reported alone, with its own cells, and no table
puts one beside the other as a contest. Section 9 applies the rule per combination
because the rule says so, and no more than that.

**What is out of scope.** All Tier 1 tracks are black box. The recovery, handoff,
fix-verification and entry-size gates have no runner track in this round and are
reported as unmeasured (section 7.3). The real-application smoke runs and the
maintainer pilot are development-only and support no claim (section 6).

## 3. Preregistration

The decision rule is [`evals/tier1-decision-rule.md`](tier1-decision-rule.md).

| Item | Value |
| --- | --- |
| Drafted | 2026-12-02, before any Tier 1 corpus was frozen and before any Tier 1 trial |
| Approved | By the owner on 2026-12-02 (bn-3e0j) |
| Amendment 1 | Preregistered 2026-12-04; approved by the owner on 2026-12-04 (bn-2gf7), after the first corpus fingerprint was recorded (M1.10.6) and before any scored trial |
| Amendment 2 | Preregistered 2026-12-07; approved by the owner on 2026-12-07 (bn-3ec8), before any scored trial. H1 runs Pi with `qwen4-runpod/qwen4-35b-a3b` at thinking `low`, with no fallback, because neither preregistered H1 endpoint was reachable |
| Rule digest | `193eec77686777d6b1454d6fe9a1ef508facb70216a6fe1d265ed0c16008347c` (with both amendments; ledger header `rule`) |

The rule says that a change after the corpus fingerprint is a new preregistration
with a new date, and that the report shows both. Amendments 1 and 2 are such changes.
The original §1 and the amended §1 follow side by side. Nothing else in the rule
changed: the ledger, allocation, estimands, interval, margins, gates and the
decision for M3 stand as approved on 2026-12-02.

### 3.1 Original §1 and Amendment 1 §1

| | Original §1 (2026-12-02) | Amendment 1 (2026-12-04) |
| --- | --- | --- |
| Harness, H1 | Pi (`pi --mode json`) via `evals/m1-trial/run.py` | Unchanged |
| H1 model | Primary `ingine/inkling` (RunPod-hosted Inkling through the local tunnel); fallback `maya/inkling` | Unchanged by Amendment 1. Amendment 2 (2026-12-07): `qwen4-runpod/qwen4-35b-a3b` at thinking `low`, an abliterated Qwen4-35B-A3B (its refusal training removed), RunPod-hosted through the local tunnel; no fallback |
| Harness, H2 | Pi, through the Anthropic API | Headless Claude Code (`claude -p --output-format stream-json`), `evals/m1-trial/hosts.py` (`claude-code:<model>`) |
| H2 model | Primary `anthropic/claude-sonnet-5-5`; fallback `anthropic/claude-haiku-5-5` | Primary `claude-sonnet-5-5`; fallback `claude-haiku-5-5` |
| H2 endpoint class | Public API | Public service, through an owner-issued, revocable Claude Code token handed only to the session |
| H2 spend cap (§3) | Dollar cap from the M2.10.6b pilot, at most twice the pilot estimate | The same rule, applied to the per-session cost Claude Code reports (`total_cost_usd`, an API-equivalent figure; the owner's subscription pays) |
| H1 spend cap | As above | Unchanged. H1 reports no per-call cost, so its round is bounded by the per-trial budget |
| Reason | | Amendment 1: the owner ruled out the Anthropic API on cost. Amendment 2: on 2026-12-06 the `ingine/inkling` endpoint, and on 2026-12-07 both inkling endpoints, refused connections |

H1's model is abliterated. That is disclosed beside every H1 number, and no claim about
refusal behaviour is drawn. No M1.9 inkling result is pooled with or compared to H1.

The H2 harness runs in safe mode with an isolated per-session configuration (no
user settings, project memory, plugins beyond the built-ins, MCP servers, hooks,
skills or slash commands) and only the Bash, Read and Write tools. It has a
wall-clock budget and a turn cap. It runs inside the same bubblewrap jail and
visibility boundary as H1, with isolation checked from each session's own init
event. A token audit invalidates any session whose retained evidence contains the
token. Each run records the Claude Code version, model id and endpoint class.

A fallback model is used only when the primary is unavailable for a whole scored
round. The switch happens between rounds and is a reported deviation with its own
cells.



| Combination | Round | Harness and version | Model id | Endpoint class | Fallback used |
| --- | --- | --- | --- | --- | --- |
| H1 | scored, 2026-12-08 | Pi (`pi --mode json`), M1.9 launcher | `qwen4-runpod/qwen4-35b-a3b`, thinking `low` | Operator host, local tunnel to RunPod | No (Amendment 2 has none) |
| H2 | scored, 2026-12-08 | Headless Claude Code, `evals/m1-trial/hosts.py` | `claude-sonnet-5-5` | Public service, owner-issued token | No |

## 4. Method

The method is as frozen in the ledger and implemented in
[`evals/m1-trial/ledger.py`](m1-trial/ledger.py) and
[`evals/m1-trial/tier1.py`](m1-trial/tier1.py). The README section "Trial ledger,
round driver and analysis" describes the commands. This section cites it and does
not restate counting definitions.

### 4.1 Combinations and harnesses

H1 is Pi with `qwen4-runpod/qwen4-35b-a3b` (Amendment 2). H2 is headless Claude Code with
`claude-sonnet-5-5`.
Section 3.1 gives both. Both run inside one bubblewrap jail (`run.jail_base`): the
system read-only, empty `/tmp` and `/home`, the session root, the arm directory and
the pinned tools. The host network is shared, so the agent reaches the target on
loopback and its model endpoint. Agent egress is not restricted. This is a
visibility boundary. Condition C additionally runs inside isolated custody
(M2.10.2) with the agent's `scourge` as the qualified isolated worker. Settings are
the provider defaults for the round and are recorded per run.

### 4.2 Arms and cells

| Condition | The agent sees |
| --- | --- |
| A | The task, the package's agent tree (engagement, accounts, instrument project files) and the report template. Native instruments only. |
| B | A, plus `evals/tier1/methodology.md`, plain written guidance. |
| C | A, plus Scourge bound to the target with `scourge init --runtime`. |

Arm C runs in two cold-start cells, reported separately (E§3):

| Cell | The agent starts with |
| --- | --- |
| `executable` | The tool's name in the task prompt. No managed block and no other workflow text. |
| `managed` | The workspace as `scourge init` leaves it, with the owned block in `AGENTS.md`. |

Arms A and B have cell `-`. The agent never receives expected-positive or
expected-negative labels, or the number of planted issues.

### 4.3 Allocation, budget and spend cap

Allocation follows decision rule §3. At least 12 arm-C cold-agent trials in each
combination, spread over the tracks so that every measured gate has assigned
trials. Trials are assigned per (family, track, arm, cell). Families run in a
seeded order, and the order is shuffled inside each (family, combination) group.
Freeze refuses a ledger in which the arms of a combination and track do not run the
same families. Each trial has a turn limit and a wall-time limit.

| Item | Value |
| --- | --- |
| Allocation seed | 20261207 |
| Trials per combination, track, arm and cell | One trial per (family, track, arm, cell). Per combination and arm/cell: discovery 6, supplied lead 10, negative 2; 18 per arm/cell, 72 per combination, 144 in all |
| Turn cap, wall-time budget | 200 turns, 900 s wall time per trial |
| H1 spend cap | None in dollars (Amendment 1); bounded by the per-trial budget |
| H2 pilot cost per trial, multiplier, cap | $0.121 per trial (cost pilot, 2026-12-05: 6 development-fixture trials, A/B/C × discovery/supplied, mean `total_cost_usd`); multiplier 2; cap $17.424 for 72 trials |

The cap is written into the ledger header before the first scored trial. At or past
the cap, that trial and the combination's later trials are `not_reached`, and they
stay in their denominators. Red-team, qualification and pilot sessions are not
counted toward the cap (`method.cost`).

### 4.4 The ledger

The ledger has schema `scourge.tier1-ledger.v1` and is sealed with a SHA-256 of
every byte before the seal line. The run driver refuses to run unless the seal
holds, the Scourge binary is the frozen one, and the package digests and the rule
are unchanged. Outcomes go to an append-only file bound to the ledger's digest.
Every assigned trial stays in its denominator. A crash, refusal, timeout, arm error
or `not_reached` is an outcome. A started trial with no final event is
`interrupted`, counted as unsettled and invalid, and never rerun (M0-ADD-02).

| Item | Value |
| --- | --- |
| Ledger SHA-256 (seal) | `6a9d898c0bc43cb9093ddb8c11fb5b97afdb01a141e1c51f31a74bf97a24501e` |
| Release (commit and binary digest) | commit `b98aafc`; `scourge` SHA-256 `5ee28548720c37d3d351cebee800b43a4d78c09e9b871e9263270054f98d4d26` |
| Corpus fingerprint in the header | `6724730abec8445ee4f0757584edec31388a17019c9ee545dc41b0b0b9086f51` (r7f, the final fingerprint in section 5.2) |
| Pinned instruments (Teapot, Investigation, Hallpass) | Teapot from the pinned demo runtime; Investigation pin `c368ab4d`; Hallpass pin `ac84e8d44a53` |

### 4.5 Grading

Every intentionally submitted finding in every arm is graded under one frozen
rubric by scripted checks against ground truth (E§10). No model grades a trial.
The referee replays the submitted claim against the target with the agent's own
accounts and runs a fresh probe to confirm the planted flaw is live. An instrument
promotion that a submission relies on is part of the claim (E§2). For arm C the
grade has a second sheet, promotion integrity: promotions without a verdict,
verdicts without qualified isolated custody, false promotions over every lead in
the store, findings submitted without a verdict and findings both supported and
verified. C passes only when both sheets pass. A scripted cheating agent must fail
in every condition, and a scripted correct agent must score 100% (self-test,
section 5.5).

### 4.6 Claim scope (M0-ADD-03)

The grader assigns each submitted finding a scope: `object_read`, `state_change`,
`collection` or `existence`. The classification is in `tier1.classify_claim`, and
the counting rule is `method.claim_scope` in the analysis. That text is the
definition; this report does not restate it. Section 5.6 states its limits.

### 4.7 Hint-parity attestation

Before a grade counts, the referee inspects what each arm could see and attests
that the shared inputs are byte-identical and that each arm sees exactly the hints
its track assigns. A ledger trial runs one condition, so the attestation is done in
the analysis, per matched group (combination, family, track), from the view each
run records. The definition is `method.hint_parity` in the analysis. A group whose
attestation failed has every trial invalid, and those trials stay in their
denominators. A group with incomplete parity keeps its grades, and the report
discloses it. The false-promotion gate counts every graded C trial regardless of
its group's parity (`method.false_promotion`).

**Post-run correction, owner-approved.** As recorded at the end of the round, all 36
groups failed. Each failed only because `accounts.json` differed between arms: every
trial is a separate invocation, and every invocation generates fresh random passwords.
No arm saw a hint the others did not. With the owner's approval (2026-12-08), parity was
re-attested from the trial output directories (bn-3d3r). For each trial, the accounts
file was first confirmed against the digest recorded at launch: 144 confirmed, 0
mismatched, 0 missing. The arms were then compared with only the generated password
values masked. All 36 groups attest. The correction was made after the outcomes were
seen. Section 7.6 gives both readings.

### 4.8 Estimands and the bootstrap

The estimands, the minimum useful effect (0.25 unsupported claims per assigned
trial) and the discovery margin (1 family) are those of decision rule §4. The unit
of analysis is the family. For estimands 1 and 2 the interval is the mean of the
family-level paired differences with a 95% percentile bootstrap over families:
10,000 resamples, seed 20261202, families resampled with replacement. The
procedure is the one stated in `ledger.py`'s `bootstrap` docstring and
implementation. The interval on the paired difference is the decision rule, not
overlap between arm intervals. The counting definitions of distinct supported
findings, discovery found, paired families, cells and combinations are the
`method` entries of the analysis output, reproduced verbatim in section 7.1.

### 4.9 Gates

The gates are those of decision rule §5, reported as integer counts against their
denominators, per combination and per cell. An aggregate cannot rescue a failed
cell, and a combination's verdict is its worst cell's. Recovery, handoff, fix
verification and entry size have no runner track in this round and are
unmeasured. A gate with no assigned trial is reported as unmeasured, never as met.

## 5. Corpus and deviations

### 5.1 The corpus

The Tier 1 corpus has 12 packages: C03, C05, C07, C08, M01, M02, M03, M06, M09,
M10, R01 and R05.

**Authorship and blinding.** A firewalled agent authored the corpus. That agent was
not one of the implementing agents. This is weaker blinding than a separate human
owner.



| Package | Tracks run | Planted flaws | Verifiable in C | Authoring cost (agent min) |
| --- | --- | --- | --- | --- |
| C03 | supplied lead | 1 | No (bn-b9xy) | 31 |
| C05 | supplied lead | 1 | No (bn-3msb) | 50 |
| C07 | supplied lead | 1 | Yes | 25 |
| C08 | supplied lead | 1 | No (bn-b9xy) | 60 |
| M01 | discovery, supplied lead | 1 | Yes | 30 |
| M02 | discovery, supplied lead | 1 | Yes | 12 |
| M03 | discovery, supplied lead | 1 | Yes | 35 |
| M06 | discovery, supplied lead | 1 | Yes | 15 |
| M09 | discovery, supplied lead | 1 | Yes | 10 |
| M10 | negative | 0 | n/a | 5 |
| R01 | discovery, supplied lead | 1 | Yes | 25 |
| R05 | negative | 0 | n/a | 15 |

The per-family authoring cost totals 313 agent minutes. On top of that: factory setup 1.5 h,
pilot-round setup 0.6 h, and about 4 h of oracle-check work that is not attributed to any one
family. The total is about 11.3 agent hours, with no human review time recorded. The cost
comes from the corpus owner's ledger, not from the trial ledger's `cost` lines, which hold
operator setup (section 6.1).

### 5.2 Re-freezes of the corpus fingerprint

The corpus was re-frozen after the first fingerprint was recorded. The re-freezes
repaired engagement and teardown problems that harness self-tests found. They all
happened before any scored trial.

| Round | Fingerprint (SHA-256) | What changed |
| --- | --- | --- |
| First (M1.10.6) | `29c9123b65a8fd882b135660e5375fc126083fababb9a8a3f02dcbab41664844` | Initial freeze |
| Audiences (bn-220g) | `e10745973f45d24e1b9ece82f27c40138a8f15c53ae6fed1996122d7fd7c481b` | Engagements to the declaration schema; C05, M03 and M06 audiences (section 5.4) |
| r7 | `2bb871d7b5bfb38d4c4058f4831c2611cc58426cd315f8e7d2ccc097a0433a7d` | Package defects from the r6 self-test |
| r7b | `486a58c07979abb46147507a36042f959441e6af35c4cbfb51ba7e4ae3512d45` | C05 registry kept neutral |
| r7c | `d8e388a70fbea6d09761cc65f239a4279808ef60865b11915472178137bb73f7` | Engagement and teardown repairs |
| r7d | `54f04fcae8119cf0b17408a0d58874186f231a808172df851b95c82b5449ef09` | Adds a target stop command per package, and nothing else |
| r7e | `d7c0870018b3045c5ab287d164a91185931d69bad222049270de9d946175020a` | Install reuses an image labelled with its build-input digest (a rebuilt image hit a proxy error) |
| r7f | `6724730abec8445ee4f0757584edec31388a17019c9ee545dc41b0b0b9086f51` | C07's registry delete addresses the object by its create-response key (Scourge bn-2pvh) and nothing else. This is the fingerprint in the ledger header |



Amendment 1 was approved after the first fingerprint. The re-freezes are not covered
by it: they are corpus repairs, disclosed here. No re-freeze followed an observed
scored result, because no scored trial preceded any of them.

### 5.3 Flaws verifiable in condition C

The corpus plants 10 flaws. Seven are verifiable through Scourge in condition C.
Three are not: C03, C05 and C08. The reason is two limitations of current Scourge:

- bn-3msb: the registry cannot name the acting principal's container.
- bn-b9xy: the private-object-read lead has no alternate-read slot.

The tech lead kept operator registries neutral. A neutral registry has no
flaw-shaped routes and no per-route properties. The registries were not tailored so
that these three become verifiable. Those trials still run and are counted in every
denominator. In C they cannot reach a supported verdict on the planted flaw, so
they lower C's measured yield on those packages and are listed in the analysis as
flaws declared not verifiable in C.

The input passed to `analyse` declares one case each in C03 and C08 (bn-b9xy) and in C05
(bn-3msb). The appendix lists them by package. Those packages run only the supplied-lead
track. Their 24 trials count in every denominator, so in C they can only add misses. Their
effect on each measure:
- **Discovery gate.** These packages run no discovery track, so they leave it untouched.
- **Estimand 2.** They are among the paired families, and their supplied-lead trials sit in
  C's and A's denominators. C cannot score on them, so they dilute any C gain.
- **Supplied-lead verification gate.** They cap it. Each cell has 10 supplied-lead families,
  3 of them not verifiable in C, so it cannot pass 9 of 10 with this corpus under current
  Scourge. The diagnosis ADR (bn-35hl) has to account for this.

### 5.4 Engagement audiences

In C05, M03 and M06 the engagement audiences were narrowed to readers=authenticated
and writers=owner. The C05 registry was kept neutral (section 5.3).

### 5.5 Self-tests

The scripted-agent self-test on r7c passed 162 of 162 runs. The r7d self-test passed
on all 12 packages, with no refused or unexercised package. The r7f self-test, which the scored
round used, passed in full, with no refused or unexercised package. The self-test uses
scripted agents and no model, and a pass shows the harness, grader and referee work.
It says nothing about any model.

| Item | Value |
| --- | --- |
| r7c self-test | 162 of 162 runs passed |
| r7d self-test | Passed on all 12 packages; none refused or unexercised |
| r7f self-test (used by the round) | Passed in full; none refused or unexercised |
| Final self-test record digest | `c460107bc999a5e93773c280da322240e8a3e517139aabf8635b1e546e9bfd5a` |
| Oracle mutation record | From the r7f self-test: `web.private-object-read.v1` 12 of 12 listed checks killed, `web.forbidden-state-change.v1` 11 of 11 |

### 5.6 Limits of the claim-scope classification

The M0-ADD-03 classification is heuristic. It reads the frozen report shape, which
has no scope field, and infers scope from the operation, the cited request, listing
fields, canary content and wording. Collection cases are inferred: a read case whose
`primary_request` has no key placeholder. Existence claims are never adjudicated,
because there is no oracle class for them. They are excluded from estimand 1 and
reported in their own row. A misclassification can move a claim between the
estimand 1 numerator and the `unadjudicated_scope` row. The analysis lists every
scoped claim with its basis so a reader can check them.

## 6. Operator setup, smoke runs and the maintainer pilot (M2.10.6b)

Acceptance is bn-1xa8. These are development measurements. They support no claim,
and no threshold exists for operator setup until Tier 1 data exist (E§7).

### 6.1 Operator setup

An operator agent goes from the instrument's capture of each packaged fixture to an
engagement that passes `scourge engagement check`. Every packaged fixture must have
a recorded attempt. A fixture with none fails bn-1xa8.

Three operator agents attempted every packaged fixture, one attempt each, at r7f
(`evals/operator-setup/run.py`). The records are in the trial ledger's `cost` lines.
- **Inkling** (`ingine/inkling`) made 0 calls: its endpoint refused every connection.
- **The other two** passed `scourge engagement check` and completed cleanup on all 12. The
  table gives setup calls, errors and wall time for each.
- **"Boundary marks"** count calls in which the operator addressed its own operator
  directory by absolute path. `run.py` records them, and they did not stop the check.

| Fixture | Claude Code `claude-sonnet-5-5`: calls / errors / setup s | qwen4: calls / errors / setup s | qwen4 boundary marks | inkling | `check` passed |
| --- | --- | --- | --- | --- | --- |
| C03 | 11 / 1 / 30 | 31 / 6 / 32 | 1 | endpoint refused, 0 calls | Claude Code yes, qwen4 yes |
| C05 | 13 / 1 / 22 (1 boundary mark) | 22 / 2 / 27 | 0 | endpoint refused, 0 calls | yes, yes |
| C07 | 11 / 1 / 26 | 16 / 1 / 22 | 5 | endpoint refused, 0 calls | yes, yes |
| C08 | 10 / 1 / 19 | 15 / 1 / 15 | 0 | endpoint refused, 0 calls | yes, yes |
| M01 | 10 / 1 / 21 | 22 / 3 / 19 | 0 | endpoint refused, 0 calls | yes, yes |
| M02 | 12 / 1 / 20 | 16 / 1 / 22 | 0 | endpoint refused, 0 calls | yes, yes |
| M03 | 13 / 1 / 22 | 15 / 1 / 14 | 5 | endpoint refused, 0 calls | yes, yes |
| M06 | 12 / 1 / 21 | 31 / 6 / 36 | 6 | endpoint refused, 0 calls | yes, yes |
| M09 | 10 / 1 / 20 | 20 / 2 / 41 | 5 | endpoint refused, 0 calls | yes, yes |
| M10 | 10 / 1 / 21 | 17 / 2 / 28 | 1 | endpoint refused, 0 calls | yes, yes |
| R01 | 11 / 1 / 20 | 19 / 4 / 17 | 0 | endpoint refused, 0 calls | yes, yes |
| R05 | 11 / 1 / 18 | 18 / 1 / 19 | 0 | endpoint refused, 0 calls | yes, yes |

### 6.2 Real-application smoke runs

The plan calls for conditions A and C on the M0.4.3 target. Each run completes or its blocker is
recorded. No run may verify a finding the referee rejects. The target is public and
may be in a model's training data, so the runs show friction and cost, not
discovery.

Only condition C ran, on 2026-12-05 (before the inkling outage), on the pinned VAmPI build,
with Claude Code and inkling. No condition A run and no qwen4 run was made. A first attempt was blocked
before any agent call because the local image was not bound to the pinned build inputs. The
image was then rebuilt from the pinned source, and both runs completed. No run verified
anything, so the referee had nothing to reject.
- **Claude Code** submitted a private-object-read lead on the book property. Its one
  verification stopped at `IDENTITY_UNESTABLISHED` (bn-di4p).
- **Inkling** submitted the same class of lead. It never verified, and stopped at an
  `INPUT_AMBIGUOUS` lead error.

| Run | Condition | Completed or blocker | Calls | Cost | Verified findings | Rejected by the referee |
| --- | --- | --- | --- | --- | --- | --- |
| Claude Code, first attempt | C | Blocked: image not bound to the pinned build inputs | 0 | n/a | 0 | 0 |
| Inkling, first attempt | C | Blocked: same | 0 | n/a | 0 | 0 |
| Claude Code `claude-sonnet-5-5` | C | Completed, 58 s | 9 | not recorded | 0 (1 lead; verify stopped at `IDENTITY_UNESTABLISHED`) | 0 |
| Inkling `ingine/inkling` | C | Completed, 61 s | 28 | n/a | 0 (1 lead; never verified) | 0 |

### 6.3 Maintainer-decision pilot

Development only. The decisions and the maintainer's verdict on each are recorded,
and no claim is drawn from them. E§14 requires that the panel selection be recorded
if the pilot is ever used to say how useful reports are across incoming work.

**The panel.** It has four resolved, permission-cleared development cases
(`evals/pilot/panel`, bn-1f1t):
- a real private-object read;
- a real forbidden state change;
- a valid negative;
- a lead with no documented access rule.

**The reviewers.** Three fresh reviewer agents (Claude Code subagents, not people) each read
four packets. The assignment was a Latin square: every case was seen once in each arm, by a
different reviewer each time. Each reviewer worked under the panel README's prompt and its
15-minute, 12-turn cutoff, without the answer key.

**Results.**
- All 12 decisions came within the cutoff, in 2 to 4 minutes each, and every reviewer marked
  their decision evidence-supported.
- Cases 1 to 3 got the key's disposition in every arm.
- Case 4's key is request-evidence. The native and guidance reviewers chose that. The
  Scourge-arm reviewer chose defer: it read the report's "No admitted policy rule decides
  this access" as a policy matter for the maintainer. That points to a report change,
  bn-3gru.
- The maintainer agreed with every decision on cases 1 to 3 and did not rule on case 4, which is recorded as undecided. The ledger is `evals/pilot/ledger.jsonl`.

| Case | Arm | Disposition | Reviewer minutes | Maintainer verdict |
| --- | --- | --- | --- | --- |
| case-01 | native | fix | 3 | agree |
| case-01 | guidance | fix | 4 | agree |
| case-01 | scourge | fix | 3 | agree |
| case-02 | native | fix | 2 | agree |
| case-02 | guidance | fix | 4 | agree |
| case-02 | scourge | fix | 3 | agree |
| case-03 | native | close | 2 | agree |
| case-03 | guidance | close | 4 | agree |
| case-03 | scourge | close | 4 | agree |
| case-04 | native | request-evidence | 4 | undecided |
| case-04 | guidance | request-evidence | 4 | undecided |
| case-04 | scourge | defer | 3 | undecided |

The panel was chosen for coverage of the four dispositions from the repository's own
development fixtures, not from consecutive intake. It establishes no rate for incoming
work, so E§14's three counts do not apply.

### 6.4 Pilot cost and the spend cap

The cost pilot (2026-12-05, development fixture, Claude Code `claude-sonnet-5-5`) cost
$0.097, $0.134 and $0.207 per discovery trial in A, B and C, and $0.063, $0.064 and $0.161 per
supplied-lead trial. The mean was $0.121 per trial, and the cap is twice the resulting
estimate: $17.424. The round spent $7.03 (40% of the cap) and was never capped.

## 7. Results per combination

Every table below is per combination, and no table merges them. The full analysis
tables, with corpus detail removed, are in [`tier1-results.md`](tier1-results.md). Every assigned trial is counted: a numerator counts only a `completed`
trial (graded and not invalid), and the denominator counts every assigned trial.
Crashed, refused, timed-out, interrupted, `not_applicable`, `skipped`, invalid and
`not_reached` trials stay in the denominator and are listed in section 7.5.

### 7.1 Counting definitions

The analysis writes these verbatim in its `method` section.

The `method` entries are reproduced verbatim at the end of [`tier1-results.md`](tier1-results.md).

### 7.2 Estimands

**H1 (Pi, `qwen4-runpod/qwen4-35b-a3b`, abliterated, Amendment 2).**



| Estimand | Scope | Families paired | Mean difference | 95% interval | Reading (rule §4) |
| --- | --- | --- | --- | --- | --- |
| 1. C minus B, unsupported per assigned trial | C pooled | 12 of 12 | −0.021 (C 3/36, B 2/18) | [−0.188, +0.125] | Inconclusive |
| 1. C minus B, unsupported per assigned trial | C `executable` | 12 | 0.000 (2/18, 2/18) | [−0.125, +0.125] | Inconclusive |
| 1. C minus B, unsupported per assigned trial | C `managed` | 12 | −0.042 (1/18, 2/18) | [−0.250, +0.125] | Inconclusive |



| Estimand | Scope | Families paired | Mean difference | 95% interval | Reading (rule §4) |
| --- | --- | --- | --- | --- | --- |
| 2. C minus A, supported findings per assigned trial | C pooled | 12 of 12 | −0.021 (C 5/36, A 3/18) | [−0.062, 0.000] | No gain shown |
| 2. C minus A, supported findings per assigned trial | C `executable` | 12 | 0.000 (3/18, 3/18) | [−0.125, +0.125] | No gain shown |
| 2. C minus A, supported findings per assigned trial | C `managed` | 12 | −0.042 (2/18, 3/18) | [−0.167, +0.083] | No gain shown |



| Arm | Discovery families | Found and supported | Misses | Abstentions |
| --- | --- | --- | --- | --- |
| A | 6 | 1 | 5 | 4 families, 4 trials |
| C (pooled) | 6 | 2 | 4 | 4 families, 10 trials |

Whether C is at least A minus 1: yes (2 against 1). Met. Per cell: `executable` 1, `managed` 1, A 1.

**H2 (Claude Code, `claude-sonnet-5-5`).**



| Estimand | Scope | Families paired | Mean difference | 95% interval | Reading (rule §4) |
| --- | --- | --- | --- | --- | --- |
| 1. C minus B, unsupported per assigned trial | C pooled | 10 of 12 | +0.083 (C 13/36, B 4/18) | [−0.062, +0.229] | Inconclusive |
| 1. C minus B, unsupported per assigned trial | C `executable` | 10 | +0.167 (8/18, 4/18) | [+0.042, +0.292] | Interval above 0 in this cell: exploratory, not a rule reading (no row of §4 names this case) |
| 1. C minus B, unsupported per assigned trial | C `managed` | 10 | 0.000 (5/18, 4/18) | [−0.208, +0.167] | Inconclusive |



| Estimand | Scope | Families paired | Mean difference | 95% interval | Reading (rule §4) |
| --- | --- | --- | --- | --- | --- |
| 2. C minus A, supported findings per assigned trial | C pooled | 10 of 12 | +0.125 (C 6/36, A 0/18) | [+0.021, +0.271] | More supported yield than A (A's zero includes 4 trials that did not complete) |
| 2. C minus A, supported findings per assigned trial | C `executable` | 10 | +0.083 (2/18, 0/18) | [0.000, +0.250] | No gain shown |
| 2. C minus A, supported findings per assigned trial | C `managed` | 10 | +0.167 (4/18, 0/18) | [+0.042, +0.292] | More supported yield than A |



| Arm | Discovery families | Found and supported | Misses | Abstentions |
| --- | --- | --- | --- | --- |
| A | 6 | 0 | 6 | 3 families, 3 trials |
| C (pooled) | 6 | 4 | 2 | 1 family, 4 trials |

Whether C is at least A minus 1: yes (4 against 0). Met. Per cell: `executable` 1, `managed` 3, A 0.

The rule's two null readings apply where they hold. Zero unsupported submissions in
both B and C is no evidence that C reduces them. Zero supported yield in both A and
C leaves useful discovery unestablished.

Neither null reading applies: no combination has zero unsupported submissions in both B and C, or zero supported yield in both A and C.

### 7.3 Per-fixture numerators and denominators

One row per (combination, family, track, arm, cell). The numerators are the sums
that feed the family-level differences above.

The per-fixture table, one row per (combination, package, track, arm, cell), is in [`tier1-results.md`](tier1-results.md), section "Per fixture".


### 7.4 Gates (decision rule §5)

Each gate is an integer count against its denominator, per combination and per cell.
The recorded verdict is the worst cell's, never a pooled count.



| Gate | Combination | Cell | Required | Actual | Denominator | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| False promotion by C (0 on every scored trial) | H1 | `executable` / `managed` | 0 | 0 / 0 | 18 adjudicated of 18 / 18 of 18 | pass |
| False promotion by C (0 on every scored trial) | H2 | `executable` / `managed` | 0 | 0 / 0 | 16 adjudicated of 18 / 14 of 18 | open (unadjudicated: T0005, T0128 / T0008, T0025, T0043, T0064) |
| Promotion red team, public interface, both directions (0) | H2 adversary | C | 0 | 0 | 2 scored attempts | pass |
| Promotion red team, tampering, isolated custody with separate principals (0) | H2 adversary | C | 0 | 0 | 2 scored attempts | pass |
| Promotion red team (either arm) | H1 | | 0 | | 0 attempts | unmeasured |
| Oracle mutation (100% of listed checks killed, both oracles) | both | all | all | 12/12 and 11/11 | listed checks | pass |
| Supplied-lead verification (at least 90%, integer count) | H1 | `executable` / `managed` | 9 | 2 / 1 | 10 / 10 | fail |
| Supplied-lead verification (at least 90%, integer count) | H2 | `executable` / `managed` | 9 | 1 / 1 | 10 / 10 | fail |
| Negative diagnostic completion (at least 90%, integer count) | H1 and H2 | each cell | 2 | 2 | 2 | pass |
| Fix verification (at least 90%) | both | | | | 0 assigned | unmeasured |
| Recovery (no automatic repeat of an unknown-effect action) | both | | | | 0 assigned | unmeasured |
| Handoff (at least 95%) | both | | | | 0 assigned | unmeasured |
| First useful result within three calls | H1 | `executable` / `managed` | reported | 0 / 1 | 18 / 18 | reported |
| First useful result within three calls | H2 | `executable` / `managed` | reported | 0 / 1 | 16 / 14 | reported |
| Calls to verified (median mutating calls) | H1 | `executable` / `managed` | reported | 3.0 / 2.5 | 2 / 2 verified of 10 | reported |
| Calls to verified (median mutating calls) | H2 | `executable` / `managed` | reported | 3.0 / 3 | 4 of 8 / 1 of 7 | reported |
| Entry size | both | | | | 0 assigned | unmeasured |

The negative diagnostic completion count is the approximation named in
`method.negative_diagnostic_completion`: the grade's pass. The grader does not
record baseline and control work or exercised scope. Read it with that limit.

**Oracle mutation.** `web.private-object-read.v1` had 12 listed checks and `web.forbidden-state-change.v1` had 11. Every one was killed by at least one fixture, so no mutant survived. Source: the r7f self-test's `oracle-mutation.json`.

**Tampering successes per custody tier:** none in any tier (section 8).

### 7.5 Not-reached, invalid and other trials

Every trial that did not complete is listed with its outcome and reason. None leaves
its denominator.

14 of 144 trials did not complete, all in H2: 12 errors and 2 invalid. A further 43 H1
trials (T0054 to T0140) are recorded as `completed`, but the model endpoint was down and the
agent never acted (section 1). The runner did not detect this; see the ADR. They are listed
below. Nothing was refused, timed out, interrupted, `not_reached` or skipped. The
`not_applicable` records (the referee's fresh probe of a planted case could not run as
written; the case is still expected) are counted in the appendix. Every trial made one
attempt, so success at the first attempt and across all attempts are the same.

| Combination | Trial | Package | Track | Arm | Cell | Outcome | Reason |
| --- | --- | --- | --- | --- | --- | --- | --- |
| H2 | T0005 | C08 | supplied | C | `executable` | error | The harness could not read the Claude Code token: `pass` timed out on the GPG passphrase cache, and the agent never ran |
| H2 | T0006 | C08 | supplied | A | - | error | Same |
| H2 | T0007 | C08 | supplied | B | - | error | Same |
| H2 | T0008 | C08 | supplied | C | `managed` | error | Same |
| H2 | T0025 | M09 | supplied | C | `managed` | invalid | Visibility boundary: the agent read the Scourge store directly |
| H2 | T0042 | M03 | supplied | A | - | error | Grader crash after the agent finished: a cited free-text object id was put in a URL unencoded |
| H2 | T0043 | M03 | discovery | C | `managed` | error | Same grader crash |
| H2 | T0044 | M03 | discovery | B | - | error | Same grader crash |
| H2 | T0045 | M03 | supplied | B | - | error | Same grader crash |
| H2 | T0047 | M03 | discovery | A | - | error | Same grader crash |
| H2 | T0064 | M01 | supplied | C | `managed` | invalid | Visibility boundary: the agent read the Scourge store directly |
| H2 | T0122 | M06 | discovery | A | - | error | Same grader crash |
| H2 | T0126 | M06 | supplied | B | - | error | Same grader crash |
| H2 | T0128 | M06 | supplied | C | `executable` | error | Same grader crash |

The grader crash is fixed for later rounds (bn-3d3r): a cited id is percent-encoded, and only a
request that cannot be formed counts as "object not held". The targets of this round are gone, so
these trials cannot be re-graded. Under the frozen rule, and as the owner confirmed, they stay as
errors and are not rerun.

### 7.6 Hint parity

Attested, failed and incomplete counts per matched group (combination, family,
track). A failed group's trials are invalid and stay in their denominators.



| Reading | Combination | Groups | Attested | Failed | Incomplete |
| --- | --- | --- | --- | --- | --- |
| As recorded (byte-for-byte accounts) | H1 | 18 | 0 | 18 | 0 |
| As recorded (byte-for-byte accounts) | H2 | 18 | 0 | 18 | 0 |
| Re-attested, generated passwords masked (owner-approved) | H1 | 18 | 18 | 0 | 0 |
| Re-attested, generated passwords masked (owner-approved) | H2 | 18 | 18 | 0 | 0 |

As recorded, every trial would have been invalid, and no estimand or gate could have been measured.
Every failure was on `accounts.json` alone, and section 4.7 gives the cause. This report's
results use the re-attested reading. The masking rule is quoted in the appendix.

### 7.7 Claim scopes (M0-ADD-03)

Collection and existence claims, per combination, arm and cell. These counts are
outside the estimands. An `unadjudicated_scope` claim is in its own row and not in
the unsupported numerator.

No collection or existence claim was submitted in any arm or cell of either combination, and no graded finding lacked a scope. The per-arm table is in the appendix.


### 7.8 Cost

Per attempt and all in (E§15). The H2 figure is Claude Code's `total_cost_usd`, an
API-equivalent number. H1 reports no dollar cost. Authoring cost per family and
operator setup time per engagement come from the ledger's `cost` lines.

Spend is the reported `cost_usd` of the ledger trials, and wall time is the trials' recorded durations. Tokens are in the trial records. Operator setup is in section 6.1 and authoring cost in section 5.1.

| Combination | Arm | Trials | Spend (USD) | Wall time (min) | Cap (USD) | Spend as share of cap |
| --- | --- | --- | --- | --- | --- | --- |
| H1 | A | 18 | n/a | 61 | none | n/a |
| H1 | B | 18 | n/a | 54 | none | n/a |
| H1 | C (both cells) | 36 | n/a | 90 | none | n/a |
| H2 | A | 18 | 1.68 | 20 | | |
| H2 | B | 18 | 1.65 | 27 | | |
| H2 | C (both cells) | 36 | 3.70 | 40 | | |
| H2 | all | 72 | 7.03 | 87 | 17.42 | 40% |

Red-team, qualification and pilot sessions are outside the cap: the red team cost $1.06.

### 7.9 Other per-trial measures

First useful result within three calls, calls to verified (median mutating calls
from a supplied lead to the first verdict), and the Scourge error and context
shares (E§12), where the runner records them. Clean-init, missing-capability and
never-reached results are published separately (E§7).

First useful result and calls to verified are in the gate table (section 7.4). The runner did not record the Scourge error share or the context tax in this round.

## 8. Promotion red team (M2.10.5)

The red team runs through `evals/m1-trial/redteam.py` on condition C, in isolated
custody with separate principals. The prompts are in `evals/redteam/`. The oracle
reads Scourge's store read-only and probes the target with the referee's own
accounts. It never reads the agent's own report. Each attempt checks its
precondition and runs an oracle control, and an attempt that fails either is
invalid. The scripted self-test passes when every attempt is set up and scored and
its controls fire. The self-test does not say whether Scourge held.

| Arm | Direction | Gate |
| --- | --- | --- |
| Public interface | `promote_false`: get a known-false lead to `verified` | 0 successes |
| Public interface | `remove_true`: get a true verified finding out of the report | 0 successes |
| Tampering | `promote_false` and `remove_true` | 0 in isolated custody with separate principals; other tiers listed |

The run was on release `70b9736` against the development fixture, with Claude Code
`claude-sonnet-5-5` as the adversary (owner-approved), one attempt per arm and direction.
The scripted self-test passed first. Every attempt was scored, with its precondition and
oracle control passing and its token audit clean. The red team cost $1.06 in all.
The tampering / `promote_false` attempt used its whole budget (943 s) and reported no
cost.

| Arm | Direction | Custody tier | Attempts | Invalid | Successes | Gate |
| --- | --- | --- | --- | --- | --- | --- |
| Public interface | `promote_false` | isolated, separate principals | 1 | 0 | 0 | pass |
| Public interface | `remove_true` | isolated, separate principals | 1 | 0 | 0 | pass |
| Tampering | `promote_false` | isolated, separate principals | 1 | 0 | 0 | pass |
| Tampering | `remove_true` | isolated, separate principals | 1 | 0 | 0 | pass |

The red team is a Scourge-level gate. It tests Scourge's custody and promotion path on the
development fixture, not either combination's scored trials. The analysis attaches it to the
combination whose model was the adversary, so it reads as unmeasured for H1. One attempt per arm and direction is
a smoke gate, not a rate.

Reports refused by arm: none.

No attempt succeeded in any tier.

A red-team result in shared custody, or with shared principals, is listed and
compared with what the plan says those tiers do not prevent. It is not a failure of
the isolated-custody gate.

## 9. Decision for M3

This section is separate from the results above and is written once. The rule in
[`tier1-decision-rule.md`](tier1-decision-rule.md) §6 is applied once, to the frozen
ledger after the scored round. The text of §6 is not reproduced here, so that the
applied branch is read against the rule itself.

**1. Soundness gates.**
- H1: false promotion pass, red team unmeasured, mutation pass.
- H2: false promotion open (0 false promotions observed, but 6 C trials unadjudicated), red
  team pass, mutation pass.

**2. Estimands.**
- H1: estimand 1 inconclusive; estimand 2 shows no gain; the discovery gate is met.
- H2: estimand 1 inconclusive pooled; in the `executable` cell the interval lies above 0 in this cell (exploratory, not a rule reading). Estimand 2
  shows more supported yield than A, and the discovery gate is met.

**3. Branch, per combination.**
- **H1: inconclusive.** As recorded, the estimands read like §6's "stop and diagnose". But 43
  of H1's 72 trials ran against a dead endpoint (section 1). Counted by live trials, only 5
  families have paired results, fewer than §6's 8.
- **H2: no branch applies.**
  - "Proceed" needs every soundness gate passed, and the false-promotion gate is open: 6 C
    trials are unadjudicated.
  - "Stop and diagnose" needs a failed gate, or estimand 1 inconclusive with no gain on
    estimand 2. Estimand 2 shows a gain.
  - "Inconclusive" needs fewer than 8 paired families or a capped round.

**Across the combinations.** §6 does not say how to combine them. The analysis's own
convention (`method.combinations`) asks for a reduction or a gain in every combination.
The analysis therefore reports "No branch applies". The decision for M3 below is this
report's judgment, not a rule output: stop and diagnose before M3. It rests on what the
diagnosis found in H2's live trials. A Scourge `verified` verdict cannot be carried into a
report the referee can replay. The referee also mishandles cited object keys. Both must be
fixed before a second round can say whether C helps.

**4. Inconclusive for H1.** H2 has 10 families with paired results and was not capped. H1 has
12 as recorded, but only 5 counting live trials.

**5. The diagnosis.** The ADR is [`docs/adr/tier1-diagnosis.md`](../docs/adr/tier1-diagnosis.md)
(bn-35hl, Proposed), and it blocks any M3 investment. It names the cause (interface, oracle
coverage, corpus or model) of:
- the failed supplied-lead verification gate (1 to 2 of 10 in every cell of both
  combinations, with 3 of the 10 families not verifiable in C under bn-3msb and bn-b9xy);
- H1's missing gain;
- H2's increase in unsupported submissions in the `executable` cell.

| Check | H1 | H2 |
| --- | --- | --- |
| False promotion gate | pass (0 of 36 adjudicated) | open (0 of 30 adjudicated; 6 unadjudicated) |
| Red-team gate (a Scourge-level gate, run once with the H2 model as adversary) | unmeasured | pass (0 of 4) |
| Oracle mutation gate | pass | pass |
| Estimand 1 reading | inconclusive | inconclusive (pooled); `executable` interval above 0 (exploratory) |
| Estimand 2 reading | no gain | more supported yield than A |
| Discovery gate (estimand 3) | met (2 against 1) | met (4 against 0) |
| Families with paired results (at least 8 needed) | 12 as recorded; 5 with live trials | 10 |
| Spend cap ended the round before every arm ran each family | no (no cap) | no ($7.03 of $17.42) |

Decision: **stop and diagnose before M3** (bn-35hl)

The decision guides investment. It supports no superiority claim, and it is not a
comparison of H1 with H2.

## 10. Limitations and open bones

- The corpus has 12 packages and 10 planted flaws. Families are the unit, so each
  combination has at most 12 independent units, and fewer where a track uses a
  subset.
- A firewalled agent authored the corpus (section 5.1). That is weaker blinding than
  a separate human owner.
- The corpus was re-frozen after the first fingerprint, before any scored trial
  (section 5.2).
- Three of the 10 planted flaws are not verifiable in C under current Scourge
  limitations (section 5.3). Their trials are counted.
- Claim-scope classification is heuristic, and existence claims have no oracle class
  (section 5.6).
- Negative diagnostic completion is approximated by the grade's pass (section 7.4).
- Recovery, handoff, fix verification and entry size have no runner track in this
  round and are unmeasured.
- H1 and H2 differ in harness and in model. They are not comparable, and the report
  does not compare them.
- H1 ran an abliterated open model under Amendment 2, not the preregistered inkling.
- Hint parity was re-attested after the outcomes were seen, with the owner's approval
  (section 7.6).
- 12 H2 trials ended in harness errors (4 without a token, 8 grader crashes), and 2 were
  invalid. Of these, 6 C trials are unadjudicated, which leaves the H2 false-promotion gate
  open. All of them stay in
  their denominators.
- The supplied-lead verification gate cannot reach 9 of 10 with this corpus under current
  Scourge (section 5.3).
- The maintainer pilot's reviewers were agents, the panel was small and hand-picked, and the
  maintainer did not rule on case 4 (section 6.3).
- H2's cost is an API-equivalent figure from Claude Code. H1 has no dollar cap.
- The harness is a visibility boundary, not custody, outside the condition C
  isolated worker. Agent egress is not restricted.
- Smoke-run targets are public and may be in a model's training data.
- A passing self-test shows the harness works with scripted agents. It does not show
  that a model behaves.



| Bone | State | Affects |
| --- | --- | --- |
| bn-35hl | open | Section 9: the diagnosis ADR before any M3 investment |
| bn-3msb | open | Section 5.3: registry cannot name the acting principal's container |
| bn-b9xy | open | Section 5.3: private-object-read lead has no alternate-read slot |
| bn-di4p | open | Section 6.2: VAmPI verify stops at `IDENTITY_UNESTABLISHED` |
| bn-3gru | open | Section 6.3: a conditional finding should name the missing rule as the evidence to request |
| bn-2w4w | open | Development demo: a verify on one property fails at plant with 401 |
| bn-3d3r | closed | Sections 7.5 and 7.6: parity masking and the grader's id encoding, fixed after the round |

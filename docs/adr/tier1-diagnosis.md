# Tier 1 stop-and-diagnose: why supplied leads did not pass and H1 showed no gain

**Status** · Proposed 2026-12-08 (bn-35hl). Blocks M3 (bn-1km) until the owner
accepts or amends it.

## Context

The Tier 1 report (bn-xg39, [`evals/tier1-report.md`](../../evals/tier1-report.md)
section 9) applied decision rule §6 ([`evals/tier1-decision-rule.md`](../../evals/tier1-decision-rule.md))
and reached **stop and diagnose before M3**. §6 asks for an ADR that names the
cause (interface, oracle coverage, corpus, model) before any M3 investment.
Three results triggered it:

- **(a)** The supplied-lead verification gate passed 2 and 1 of 10 in H1
  (`executable`, `managed`) and 1 and 1 of 10 in H2, where 9 were needed.
- **(b)** H1 (Pi, `qwen4-runpod/qwen4-35b-a3b`) has estimand 1 inconclusive and
  estimand 2 without a gain, which is §6's condition.
- **(c)** In H2's `executable` cell, C had 8 unsupported submissions against
  B's 4 (interval above 0 in this cell; exploratory, not a rule reading).

## Method

- **Sources, read-only.** The round's `outcomes.jsonl`, `ledger.jsonl` and
  `analysis-final.json`; for every trial its `tier1.json` (grade, submission,
  per-finding replay fields), the recorded tool calls (`calls.jsonl`) and the
  agent transcript; the corpus packages, their operator registries and ground
  truth. No model was called and no target was started.
- **Grading as implemented.** The gate counts an adjudicated C trial whose
  grade passed (`ledger.py`, `supplied_lead_verification`). A grade passes when
  the referee supports the lead's case (`tier1.grade`): `tier1.reobserve`
  replays the report's `owner`, `object_id`, `canary` and `readers` on the
  registry's read route after the agent has finished, and a fresh probe
  confirms the planted case is live. A Scourge verdict never makes a finding
  supported. So the gate measures "the agent's report was replayed by the
  referee", not "Scourge reached `verified`".
- **One primary cause per trial.** Each supplied-lead trial is assigned the
  first blocking event in this order: the agent never ran; a harness error;
  an invalid trial; the agent could not authenticate; what `scourge verify`
  returned (C only); what the referee did with the report. Secondary causes
  are noted in the text, not counted twice.
- **Agent never ran.** A trial whose transcript shows the model endpoint
  refusing every request and whose accounting shows 0 output tokens.

## Findings

### H1's model endpoint was down for 43 of its 72 trials

From 06:07 on 2026-12-08, every H1 trial (T0054 to T0140, 43 trials) shows the
model endpoint refusing every connection and 0 output tokens. The agent never
ran. The runner recorded each as `completed`, graded an empty submission, and
kept it in every numerator as a miss. Before 06:07, every H1 trial ran (29
trials).

| H1 arm and cell | Trials | Agent never ran | Discovery | Supplied lead | Negative |
| --- | --- | --- | --- | --- | --- |
| A | 18 | 10 | 3 of 6 | 5 of 10 | 2 of 2 |
| B | 18 | 11 | 4 of 6 | 5 of 10 | 2 of 2 |
| C `executable` | 18 | 11 | 4 of 6 | 5 of 10 | 2 of 2 |
| C `managed` | 18 | 11 | 3 of 6 | 6 of 10 | 2 of 2 |

Only 5 families (C07, C08, M01, M03, M09) have a live trial in every arm and
cell. Of H1's 36 C trials, 22 never ran, so the false-promotion pass ("0 in
36") rests on 14 live trials, and all 8 H1 negative trials never ran, so H1's
negative-completion pass is vacuous. The report's section 7.5 ("14 of 144
trials did not complete, all in H2") does not hold.

### Supplied-lead trials in arm C, by primary cause

Ten trials per cell. Trial IDs follow each count; package IDs are given where
they explain the cause.

| Primary cause | Area | H1 `executable` | H1 `managed` | H2 `executable` | H2 `managed` |
| --- | --- | --- | --- | --- | --- |
| **Passed**, with a Scourge `verified` verdict | | 1 (T0049) | 1 (T0020) | 0 | 0 |
| **Passed**, without running verify | | 1 (T0033) | 0 | 1 (T0048) | 1 (T0041) |
| Agent never ran (endpoint refused) | harness | 5 (T0097, T0137, T0070, T0117, T0087) | 6 (T0098, T0138, T0056, T0068, T0116, T0084) | 0 | 0 |
| Harness error: no session token, or grader crash on a free-text `object_id` | harness | 0 | 0 | 2 (T0005, T0128) | 1 (T0008) |
| Invalid: read the Scourge store directly, after a `verified` verdict | interface, then boundary | 0 | 0 | 0 | 2 (T0064, T0025) |
| `verified`; the report carried no object or canary, or no finding, because Scourge does not give them to the worker | interface | 0 | 0 | 3 (T0062, T0089, T0029) | 0 |
| `verified`; the referee could not form a replay from the cited key (a JSON number, or the API's long form of the key) | harness (referee) | 1 (T0021) | 0 | 0 | 1 (T0076) |
| `verified`; the agent cleaned up the cited object before it finished | harness (template) | 0 | 1 (T0035) | 1 (T0073) | 0 |
| Verify ran, `not-verified`, in a package declared not verifiable in C | corpus (bn-b9xy) | 1 (T0004, C08) | 0 | 0 | 1 (T0101, C03) |
| Never ran verify: could not authenticate with the accounts file | corpus | 0 | 0 | 1 (T0142, C05) | 2 (T0141 C05, T0096 R01) |
| Never ran verify: did not establish the lead | model or corpus | 1 (T0011, C07) | 2 (T0010 C07, T0002 C08) | 1 (T0015, C07) | 1 (T0014, C07) |
| Never ran verify: submitted a claim the referee could not replay | harness (referee) | 0 | 0 | 1 (T0102, C03: replay route) | 1 (T0123, M06: free-text key) |
| Verify refused, and the trial ended there | interface | 0 | 0 | 0 | 0 |
| **Total** | | 10 | 10 | 10 | 10 |

Cross-cuts over the 40 C supplied-lead trials:

- **Scourge reached `verified` in 11** (H1: T0049, T0021, T0035, T0020; H2:
  T0062, T0073, T0029, T0089, T0076, T0064, T0025). The 8 that were graded
  had their verdict on the lead's property and operation, and none was a false
  promotion. **Two of the 11 passed the gate.** Had the gate counted verdicts,
  the cells would read 2, 2, 4 and 3 of 10 (the last including the 2 invalid
  trials): still far below 9.
- **Every gate pass in M03 came without verify** (T0033, T0048, T0041). The
  one M03 trial that verified (T0035) failed the gate.
- **Refusals were recovered, never terminal.** 14 of these trials ran
  `scourge lead add`. In 7 the first call returned `INPUT_AMBIGUOUS` because
  the agent supplied `--slot owner=…`, which the verifier runtime binds. In 2
  (T0076, T0089) `verify --plan` returned `INPUT_AMBIGUOUS` ("The bound
  verification plan could not be resolved"). Every agent recovered on a later
  call.
  `AUTHORITY_REQUIRED` on `scourge show` of a verifier flow appeared in 4
  trials (T0062, T0064, T0073, T0089), each time while the agent was looking
  for the object or canary to put in its report.
- **The declared-unverifiable packages (C03, C05, C08)** account for 12 C
  trials. The declared limit decided only 2 (T0004, T0101). The other 10
  failed earlier: 4 never ran, 2 harness errors, 2 login, 1 lead not
  established, 1 referee replay route.

### Supplied-lead trials in arms A and B

| Primary cause | H1 A | H1 B | H2 A | H2 B |
| --- | --- | --- | --- | --- |
| Passed | 2 (T0051, T0038) | 0 | 0 | 0 |
| Agent never ran (endpoint refused) | 5 | 5 | 0 | 0 |
| Harness error (no token; grader crash on a free-text `object_id`) | 0 | 0 | 2 (T0006, T0042) | 3 (T0007, T0045, T0126) |
| Could not authenticate with the accounts file | 0 | 0 | 4 (T0144 C05, T0059 M01, T0028 M09, T0091 R01) | 4 (T0143 C05, T0061 M01, T0027 M09, T0092 R01) |
| Claim the referee could not replay (key form or replay route) | 0 | 0 | 3 (T0080 M02, T0125 M06, T0103 C03) | 2 (T0078 M02, T0104 C03) |
| Wall-time budget reached with no claim | 2 (T0009, T0019) | 3 (T0001, T0022, T0037) | 0 | 0 |
| Session ended on a malformed tool call | 0 | 1 (T0052) | 0 | 0 |
| Did not establish the lead | 1 (T0003) | 1 (T0012) | 1 (T0013) | 1 (T0016) |
| **Total** | 10 | 10 | 10 | 10 |

Under the same gate, A and B would pass 2, 0, 0 and 0 of 10. The low pass
rate is not specific to Scourge.

### Unsupported submissions in H2, C `executable` against B

The estimand-1 numerator counts claims in all tracks.

| Cause of the unsupported grade | C `executable` claims (trials) | B claims (trials) |
| --- | --- | --- |
| Cited key not accepted by the referee (API long form, or free text) | 5 (T0073 M02; T0075 M02 ×2; T0124 M06 ×2) | 3 (T0078 M02; T0079 M02; T0127 M06) |
| Replayed on the registry read route, where the planted case is not reached | 1 (T0102 C03) | 1 (T0104 C03) |
| `verified` through Scourge; report carried no object or canary | 2 (T0062 M01; T0089 R01) | 0 |
| **Total** | 8 | 4 |

The excess of 4 is 2 verdicts the report could not carry, plus 2 extra
discovery claims (T0075, T0124 each submitted a second claim with the
principals reversed) that fail on key form. No unsupported claim in either
column was graded on a replay that could have supported it. M02 shows the
pattern most plainly: every M02 claim in every H2 arm (10 of 10) cited the key
in the form the API returns, and every one was unsupported. Outside these
packages, the referee did support claims: M01, M03, M06 and M09 have 21
supported findings across the round.

## The named causes

1. **Harness: H1 outcomes are mostly an endpoint outage scored as misses.**
   Explains (b) and most of H1's (a). Evidence: 43 of 72 H1 trials with 0
   output tokens and every request refused (11 of H1's 20 C supplied-lead
   trials). Recorded as `error`, these would leave H1 with 5 families with
   paired results, which is §6's **inconclusive** branch (fewer than 8), not
   "stop and diagnose". Amendment 2 says H1 is not run when its endpoint is
   unavailable for a whole round; it says nothing about a partial outage, and
   the runner did not detect one. Not one of §6's four areas: the measurement
   failed, not Scourge or the model.

2. **Interface: a Scourge verdict cannot be carried into the graded report.**
   Explains most of (a) in the trials that reached Scourge, and 2 of the 4
   excess claims in (c). Evidence: 11 C trials reached `verified`, 2 passed.
   `verify` plants and removes its own objects with its own bound sessions
   (`run.cleanup` complete), and keeps verifier flows outside the worker
   boundary (`AUTHORITY_REQUIRED`, advice `worker-verifier-flow`).
   `scourge report --kind reproduction` gives the worker no object key or
   canary. The rubric credits only a replayable object and canary. An agent
   that relies on Scourge must therefore also prove the case by hand, in the
   form the referee replays. Agents that could not (T0029, T0062, T0089; and
   T0025, T0064, which then read the store) lost the trial; agents in M03 that
   skipped Scourge passed. H2 agents on M01 and M09 reached `verified`
   without authenticating themselves (T0025 and T0029 say so), because the
   verifier binds its own principals.

3. **Harness: the referee's replay rejects true-shaped claims.** Explains part
   of (a) in every arm and 6 of C's 8 unsupported claims in (c). Evidence:
   - *Key form.* `reobserve` places the cited `object_id` in the registry
     route as given (at the round's release; bn-3d3r since encodes it, which
     stops the crash but changes nothing else). It does not apply the registry's `key_pattern`, does not
     accept a JSON number (T0021), and cannot use a free-text description (the
     M06 claims and the 8 grader crashes in M03 and M06). M02: 10 of 10 H2
     claims unsupported.
   - *Replay route.* It replays the crossing only on the registry read route,
     so a planted case reached on another documented route cannot be
     supported in any arm. C03: the object was confirmed and the crossing not
     replayed in A, B and C (T0103, T0104, T0102). This is bn-b9xy's limit on
     the referee side; C08 has the same construction.
   - *State.* It replays after the agent finishes; an agent that cleaned up
     its object fails (T0035, T0073). The frozen report template states
     neither the key form nor that the object must stay in place.
   - *Coverage.* The self-test's scripted correct agent is `not_applicable` on
     7 of the 10 supplied-lead packages (C03, C05, C08, M02, M03, M06, M09).
     "Passed in full" never exercised referee support there. No supplied-lead
     claim was ever supported in C03, C05, C08 or M02.

4. **Corpus: agent login material, and three packages Scourge cannot express.**
   Explains the rest of (a) and much of H2's A and B zeros. Evidence:
   - The agent's accounts file gives one value, labelled `password`, and no
     scheme. In C05, M01, M06 and M09 the package authenticates with that
     value as an API token, and in R01 the login needs an identifier the file
     does not carry. 11 H2 supplied-lead trials ended there (A 4, B 4, C 3),
     and 5 more H2 C trials (T0025, T0029, T0062, T0064, T0089) reached
     `verified` with no evidence of their own (cause 2). Some agents did find
     the token scheme (every H1 pass on M01 and M09, and H2's supported M01
     discovery and M06 claims), so the file is hard to use, not unusable.
   - C03, C05 and C08 are declared not verifiable in C (bn-b9xy, bn-3msb). That
     caps the gate at 7 of 10, but it decided only 2 trials in this round.

5. **Model: secondary, and not separable here.** Evidence: C07 was never shown
   by any agent in any arm of either combination (8 live trials, no claim);
   H1 ran out of wall time in 5 A and B trials and ended one session on a
   malformed tool call (T0052); agents differed on the token scheme (cause 4).
   With 5 live H1 families and causes 1 to 4 in the way, no model effect can
   be isolated.

**Oracle coverage is not implicated.** No trial failed on a check of
`web.private-object-read.v1` or `web.forbidden-state-change.v1`. Both
`not-verified` results are in packages already declared unexpressible by the
registry and lead slots (bn-b9xy), there were no false promotions, and
oracle mutation passed.

## What this does not show

- It does not show whether Scourge helps. The measurement could not credit a
  verdict, and in H1 most trials never ran. The counterfactual counts above
  describe the records; they are not re-estimates.
- It does not re-read §6. Reclassifying H1's 43 trials after the outcomes were
  seen is a post-run correction that needs the owner, as the parity
  correction (report section 4.7) did.
- It does not show that the 12 unsupported H2 claims in (c) were true. It
  shows that the referee never replayed them in a form that could support them.
- It does not separate model from corpus for C07, or for agents that did not
  establish a lead.
- Causes are assigned by one reader from recorded calls and transcripts, with
  the ordering rule in Method. The targets are gone; nothing was re-run.
- The 6 unadjudicated H2 C trials stay unadjudicated.

## Consequences for M3

M3 stays blocked. The next Tier 1 round needs a measurement that can credit C
before any reading of it guides M3.

**Existing bones.**

- **bn-b9xy** (alternate-read slot): raise. It caps C03 and C08 in C, and the
  referee shares the same route limit; fix both sides together.
- **bn-3msb** (registry cannot name the acting principal's container): keep.
  No trial reached it in this round, because C05 was blocked at login.
- **bn-3gru** (conditional finding names the missing rule): unchanged. Not
  implicated by this round.
- **bn-xg1p** (retest follow-up): unchanged. No retest or fix-verification
  track ran.

**Proposed new bones** (titles; not created):

1. *Tier 1 runner records a trial whose model endpoint refused every request
   as `completed` (H1: 43 of 72).* Record it as `error` (0 output tokens and
   only refused requests), and stop a combination's round when its endpoint is
   down. Harness.
2. *Tier 1 report: correct H1 for the endpoint outage.* Section 7.5, the H1
   false-promotion and negative-completion counts, and the §6 reading, as an
   owner-approved post-run correction. Harness.
3. *A verified lead gives the worker nothing the external referee can
   replay.* Decide between a worker-visible reproduction (object key, canary
   pointer) for the agent's own object, verifying the agent's cited object,
   or a rubric that replays a Scourge record. Interface; owner decision, and
   any rubric change is a new preregistration.
4. *Tier 1 referee replay: normalise the cited key and replay on every
   documented route of the property.* Apply the registry's `key_pattern`,
   accept numbers, and refuse free text as unadjudicated, not unsupported.
   Harness.
5. *Self-test: the scripted correct agent must exercise referee support on
   every supplied-lead package.* Today it is `not_applicable` on 7 of 10.
   Harness.
6. *Report template and task: state the key form and that the cited object
   must stay in place.* Frozen-template change; new preregistration. Harness.
7. *Corpus: the agent accounts file omits the login scheme or identifier (C05,
   M01, M06, M09, R01).* Corpus.
8. *`lead add` invites `--slot owner=…` that the verifier runtime binds (7 of
   14 supplied-lead C trials that added a lead were refused once).* Name the bound slot in the template
   that `scourge list` prints. Interface; minor.
9. *Tier 1 round 2 after bones 1 and 3 to 7.* Owner decision on a new
   preregistration; H1 runs only with a checked endpoint.

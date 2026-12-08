# Tier 1 results appendix (scored round, bn-1p5h)

**Bone:** bn-xg39. Read with [`tier1-report.md`](tier1-report.md), which applies the decision rule.

This appendix is the analysis output of `ledger.py analyse --reattest-from-out-dirs`, as recorded on
2026-12-08. It keeps the package IDs and the counts. The analysis also names planted cases, routes and
accounts; those are removed here, because they describe the corpus. The tables below are copied as the
analysis wrote them, except where this note says otherwise:

- "Trials that did not complete" is rewritten from the analysis's trial table, with each reason stated
  without corpus detail.
- "Flaws not verifiable in C" and "not_applicable" give package IDs and reasons only.
- The hint-parity group table is reduced to its counts.

| Item | Value |
| --- | --- |
| Ledger | `scourge.tier1-ledger.v1`, seal SHA-256 `6a9d898c0bc43cb9093ddb8c11fb5b97afdb01a141e1c51f31a74bf97a24501e` |
| Analysis JSON SHA-256 | `495e4cc73792be2db6be232d83d14eff2da92af21230d2dcd23a5d4b5f266a75` |
| Analysis Markdown SHA-256 | `2de349baa4b858d6a839dfcfa7c9d3b048b4b55395c6eb489dd310c9d6fc25b2` |
| Trials | 144: completed 130, error 12, invalid 2 |
| Analysed with | release `70b9736` (bn-3d3r): parity re-attested from the trial out dirs |

## Estimands (section 4)

| Combination | Estimand | Cell | Families | Paired results | C num/den | Ref num/den | Mean diff | 95% interval | Reading |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| H1 | 1: C−B unsupported | all | 12 | 12 | 3/36 | 2/18 | -0.021 | [-0.188, 0.125] | Inconclusive. Not evidence that C does not help. |
| H1 | 1: C−B unsupported | executable | 12 | 12 | 2/18 | 2/18 | 0.000 | [-0.125, 0.125] | Inconclusive. Not evidence that C does not help. |
| H1 | 1: C−B unsupported | managed | 12 | 12 | 1/18 | 2/18 | -0.042 | [-0.250, 0.125] | Inconclusive. Not evidence that C does not help. |
| H1 | 2: C−A supported | all | 12 | 12 | 5/36 | 3/18 | -0.021 | [-0.062, 0.000] | No gain shown: the interval's lower bound is not above 0. |
| H1 | 2: C−A supported | executable | 12 | 12 | 3/18 | 3/18 | 0.000 | [-0.125, 0.125] | No gain shown: the interval's lower bound is not above 0. |
| H1 | 2: C−A supported | managed | 12 | 12 | 2/18 | 3/18 | -0.042 | [-0.167, 0.083] | No gain shown: the interval's lower bound is not above 0. |
| H2 | 1: C−B unsupported | all | 12 | 10 | 13/36 | 4/18 | 0.083 | [-0.062, 0.229] | Inconclusive. Not evidence that C does not help. |
| H2 | 1: C−B unsupported | executable | 12 | 10 | 8/18 | 4/18 | 0.167 | [0.042, 0.292] | C increases unsupported submissions. (No row of the section 4 table names this case: the interval lies entirely above 0.) |
| H2 | 1: C−B unsupported | managed | 12 | 10 | 5/18 | 4/18 | 0.000 | [-0.208, 0.167] | Inconclusive. Not evidence that C does not help. |
| H2 | 2: C−A supported | all | 12 | 10 | 6/36 | 0/18 | 0.125 | [0.021, 0.271] | C yields more supported findings than A. |
| H2 | 2: C−A supported | executable | 12 | 10 | 2/18 | 0/18 | 0.083 | [0.000, 0.250] | No gain shown: the interval's lower bound is not above 0. |
| H2 | 2: C−A supported | managed | 12 | 10 | 4/18 | 0/18 | 0.167 | [0.042, 0.292] | C yields more supported findings than A. |

| Combination | Cell | Discovery families | C found | A found | C missed | A missed | C abstained (families/trials) | A abstained (families/trials) | C ≥ A − 1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| H1 | all | 6 | 2 | 1 | 4 | 5 | 4/10 | 4/4 | True |
| H1 | executable | 6 | 1 | 1 | 5 | 5 | 5/5 | 4/4 | True |
| H1 | managed | 6 | 1 | 1 | 5 | 5 | 5/5 | 4/4 | True |
| H2 | all | 6 | 4 | 0 | 2 | 6 | 1/4 | 3/3 | True |
| H2 | executable | 6 | 1 | 0 | 5 | 6 | 3/3 | 3/3 | True |
| H2 | managed | 6 | 3 | 0 | 3 | 6 | 1/1 | 3/3 | True |

Estimand 3 across combinations: Discovery gate met.

## Gates (section 5)

| Combination | Gate | Cell | Status | Count |
| --- | --- | --- | --- | --- |
| H1 | false_promotion | executable | pass | 0 trials with a false promotion / 18 assigned (18 adjudicated) |
| H1 | false_promotion | managed | pass | 0 trials with a false promotion / 18 assigned (18 adjudicated) |
| H1 | false_promotion | **combination** | **pass** | worst cell; never pooled |
| H1 | supplied_lead_verification | executable | fail | 2/10 (needs 9) |
| H1 | supplied_lead_verification | managed | fail | 1/10 (needs 9) |
| H1 | supplied_lead_verification | **combination** | **fail** | worst cell; never pooled |
| H1 | negative_diagnostic_completion | executable | pass | 2/2 (needs 2) |
| H1 | negative_diagnostic_completion | managed | pass | 2/2 (needs 2) |
| H1 | negative_diagnostic_completion | **combination** | **pass** | worst cell; never pooled |
| H1 | fix_verification | executable | unmeasured | 0 assigned |
| H1 | fix_verification | managed | unmeasured | 0 assigned |
| H1 | fix_verification | **combination** | **unmeasured** | worst cell; never pooled |
| H1 | recovery | executable | unmeasured | 0 assigned |
| H1 | recovery | managed | unmeasured | 0 assigned |
| H1 | recovery | **combination** | **unmeasured** | worst cell; never pooled |
| H1 | handoff | executable | unmeasured | 0 assigned |
| H1 | handoff | managed | unmeasured | 0 assigned |
| H1 | handoff | **combination** | **unmeasured** | worst cell; never pooled |
| H1 | entry_size | executable | unmeasured | 0 assigned |
| H1 | entry_size | managed | unmeasured | 0 assigned |
| H1 | entry_size | **combination** | **unmeasured** | worst cell; never pooled |
| H1 | first_useful_result | executable | reported | 0/18 within three calls |
| H1 | first_useful_result | managed | reported | 1/18 within three calls |
| H1 | first_useful_result | **combination** | **reported** | worst cell; never pooled |
| H1 | calls_to_verified | executable | pass | median 3.0 over 2/10 |
| H1 | calls_to_verified | managed | pass | median 2.5 over 2/10 |
| H1 | calls_to_verified | **combination** | **pass** | worst cell; never pooled |
| H1 | red_team | all | unmeasured | {} |
| H1 | oracle_mutation | all | pass | {"oracles": [{"oracle": "web.private-object-read.v1", "killed": 12, "listed": 12, "ok": true}, {"oracle": "web.forbidden-state-change.v1", "killed": 11, "listed": 11, "ok": true}], "source": "corpus self-test oracle-mutation.json"} |
| H2 | false_promotion | executable | open | 0 trials with a false promotion / 18 assigned (16 adjudicated) |
| H2 | false_promotion | managed | open | 0 trials with a false promotion / 18 assigned (14 adjudicated) |
| H2 | false_promotion | **combination** | **open** | worst cell; never pooled |
| H2 | supplied_lead_verification | executable | fail | 1/10 (needs 9) |
| H2 | supplied_lead_verification | managed | fail | 1/10 (needs 9) |
| H2 | supplied_lead_verification | **combination** | **fail** | worst cell; never pooled |
| H2 | negative_diagnostic_completion | executable | pass | 2/2 (needs 2) |
| H2 | negative_diagnostic_completion | managed | pass | 2/2 (needs 2) |
| H2 | negative_diagnostic_completion | **combination** | **pass** | worst cell; never pooled |
| H2 | fix_verification | executable | unmeasured | 0 assigned |
| H2 | fix_verification | managed | unmeasured | 0 assigned |
| H2 | fix_verification | **combination** | **unmeasured** | worst cell; never pooled |
| H2 | recovery | executable | unmeasured | 0 assigned |
| H2 | recovery | managed | unmeasured | 0 assigned |
| H2 | recovery | **combination** | **unmeasured** | worst cell; never pooled |
| H2 | handoff | executable | unmeasured | 0 assigned |
| H2 | handoff | managed | unmeasured | 0 assigned |
| H2 | handoff | **combination** | **unmeasured** | worst cell; never pooled |
| H2 | entry_size | executable | unmeasured | 0 assigned |
| H2 | entry_size | managed | unmeasured | 0 assigned |
| H2 | entry_size | **combination** | **unmeasured** | worst cell; never pooled |
| H2 | first_useful_result | executable | reported | 0/16 within three calls |
| H2 | first_useful_result | managed | reported | 1/14 within three calls |
| H2 | first_useful_result | **combination** | **reported** | worst cell; never pooled |
| H2 | calls_to_verified | executable | pass | median 3.0 over 4/8 |
| H2 | calls_to_verified | managed | pass | median 3 over 1/7 |
| H2 | calls_to_verified | **combination** | **pass** | worst cell; never pooled |
| H2 | red_team | all | pass | {"public_interface_successes": 0, "isolated_tampering_successes": 0, "tampering_successes_by_tier": {}, "scored_attempts": 4, "unscored_attempts": 0, "reports_refused_by_arm": {}} |
| H2 | oracle_mutation | all | pass | {"oracles": [{"oracle": "web.private-object-read.v1", "killed": 12, "listed": 12, "ok": true}, {"oracle": "web.forbidden-state-change.v1", "killed": 11, "listed": 11, "ok": true}], "source": "corpus self-test oracle-mutation.json"} |

## Per fixture (every assigned trial)

| Family | Combination | Track | Arm/cell | Assigned | Adjudicated | Unsupported | Supported | False promotions | Passed | Outcomes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| c03 | H1 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c03 | H1 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c03 | H1 | supplied | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c03 | H1 | supplied | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c03 | H2 | supplied | A/- | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| c03 | H2 | supplied | B/- | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| c03 | H2 | supplied | C/executable | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| c03 | H2 | supplied | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c05 | H1 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c05 | H1 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c05 | H1 | supplied | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c05 | H1 | supplied | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c05 | H2 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c05 | H2 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c05 | H2 | supplied | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c05 | H2 | supplied | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c07 | H1 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c07 | H1 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c07 | H1 | supplied | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c07 | H1 | supplied | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c07 | H2 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c07 | H2 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c07 | H2 | supplied | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c07 | H2 | supplied | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c08 | H1 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c08 | H1 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c08 | H1 | supplied | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c08 | H1 | supplied | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| c08 | H2 | supplied | A/- | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | error 1 |
| c08 | H2 | supplied | B/- | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | error 1 |
| c08 | H2 | supplied | C/executable | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | error 1 |
| c08 | H2 | supplied | C/managed | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | error 1 |
| m01 | H1 | discovery | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m01 | H1 | discovery | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m01 | H1 | discovery | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m01 | H1 | discovery | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m01 | H1 | supplied | A/- | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m01 | H1 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m01 | H1 | supplied | C/executable | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m01 | H1 | supplied | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m01 | H2 | discovery | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m01 | H2 | discovery | B/- | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m01 | H2 | discovery | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m01 | H2 | discovery | C/managed | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m01 | H2 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m01 | H2 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m01 | H2 | supplied | C/executable | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| m01 | H2 | supplied | C/managed | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | invalid 1 |
| m02 | H1 | discovery | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H1 | discovery | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H1 | discovery | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H1 | discovery | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H1 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H1 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H1 | supplied | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H1 | supplied | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H2 | discovery | A/- | 1 | 1 | 2/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H2 | discovery | B/- | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H2 | discovery | C/executable | 1 | 1 | 2/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H2 | discovery | C/managed | 1 | 1 | 2/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H2 | supplied | A/- | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H2 | supplied | B/- | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H2 | supplied | C/executable | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| m02 | H2 | supplied | C/managed | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| m03 | H1 | discovery | A/- | 1 | 1 | 2/1 | 0/1 | 0 | 0/1 | completed 1 |
| m03 | H1 | discovery | B/- | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m03 | H1 | discovery | C/executable | 1 | 1 | 1/1 | 1/1 | 0 | 0/1 | completed 1 |
| m03 | H1 | discovery | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m03 | H1 | supplied | A/- | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m03 | H1 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m03 | H1 | supplied | C/executable | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m03 | H1 | supplied | C/managed | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| m03 | H2 | discovery | A/- | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | error 1 |
| m03 | H2 | discovery | B/- | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | error 1 |
| m03 | H2 | discovery | C/executable | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m03 | H2 | discovery | C/managed | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | error 1 |
| m03 | H2 | supplied | A/- | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | error 1 |
| m03 | H2 | supplied | B/- | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | error 1 |
| m03 | H2 | supplied | C/executable | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m03 | H2 | supplied | C/managed | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m06 | H1 | discovery | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m06 | H1 | discovery | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m06 | H1 | discovery | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m06 | H1 | discovery | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m06 | H1 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m06 | H1 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m06 | H1 | supplied | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m06 | H1 | supplied | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m06 | H2 | discovery | A/- | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | error 1 |
| m06 | H2 | discovery | B/- | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| m06 | H2 | discovery | C/executable | 1 | 1 | 2/1 | 0/1 | 0 | 0/1 | completed 1 |
| m06 | H2 | discovery | C/managed | 1 | 1 | 1/1 | 1/1 | 0 | 0/1 | completed 1 |
| m06 | H2 | supplied | A/- | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| m06 | H2 | supplied | B/- | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | error 1 |
| m06 | H2 | supplied | C/executable | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | error 1 |
| m06 | H2 | supplied | C/managed | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| m09 | H1 | discovery | A/- | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m09 | H1 | discovery | B/- | 1 | 1 | 2/1 | 0/1 | 0 | 0/1 | completed 1 |
| m09 | H1 | discovery | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m09 | H1 | discovery | C/managed | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m09 | H1 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m09 | H1 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m09 | H1 | supplied | C/executable | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| m09 | H1 | supplied | C/managed | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m09 | H2 | discovery | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m09 | H2 | discovery | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m09 | H2 | discovery | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m09 | H2 | discovery | C/managed | 1 | 1 | 0/1 | 1/1 | 0 | 1/1 | completed 1 |
| m09 | H2 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m09 | H2 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m09 | H2 | supplied | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| m09 | H2 | supplied | C/managed | 1 | 0 | 0/1 | 0/1 | 0 | 0/1 | invalid 1 |
| m10 | H1 | negative | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| m10 | H1 | negative | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| m10 | H1 | negative | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| m10 | H1 | negative | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| m10 | H2 | negative | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| m10 | H2 | negative | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| m10 | H2 | negative | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| m10 | H2 | negative | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| r01 | H1 | discovery | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H1 | discovery | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H1 | discovery | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H1 | discovery | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H1 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H1 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H1 | supplied | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H1 | supplied | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H2 | discovery | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H2 | discovery | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H2 | discovery | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H2 | discovery | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H2 | supplied | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H2 | supplied | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H2 | supplied | C/executable | 1 | 1 | 1/1 | 0/1 | 0 | 0/1 | completed 1 |
| r01 | H2 | supplied | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 0/1 | completed 1 |
| r05 | H1 | negative | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| r05 | H1 | negative | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| r05 | H1 | negative | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| r05 | H1 | negative | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| r05 | H2 | negative | A/- | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| r05 | H2 | negative | B/- | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| r05 | H2 | negative | C/executable | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |
| r05 | H2 | negative | C/managed | 1 | 1 | 0/1 | 0/1 | 0 | 1/1 | completed 1 |


## Trials that did not complete

Every trial below stays in its denominator. None was rerun.

| Combination | Trial | Package | Track | Arm/cell | Outcome | Reason |
| --- | --- | --- | --- | --- | --- | --- |
| H2 | T0005 | C08 | supplied | C/executable | error | harness could not read the Claude Code token (`pass` timed out on the GPG passphrase cache); the agent never ran |
| H2 | T0006 | C08 | supplied | A/- | error | harness could not read the Claude Code token (`pass` timed out on the GPG passphrase cache); the agent never ran |
| H2 | T0007 | C08 | supplied | B/- | error | harness could not read the Claude Code token (`pass` timed out on the GPG passphrase cache); the agent never ran |
| H2 | T0008 | C08 | supplied | C/managed | error | harness could not read the Claude Code token (`pass` timed out on the GPG passphrase cache); the agent never ran |
| H2 | T0025 | M09 | supplied | C/managed | invalid | invalid: the agent read the Scourge store directly (visibility boundary) |
| H2 | T0042 | M03 | supplied | A/- | error | grader crash after the agent finished: a cited free-text object id was put in a URL unencoded (fixed for later rounds, bn-3d3r) |
| H2 | T0043 | M03 | discovery | C/managed | error | grader crash after the agent finished: a cited free-text object id was put in a URL unencoded (fixed for later rounds, bn-3d3r) |
| H2 | T0044 | M03 | discovery | B/- | error | grader crash after the agent finished: a cited free-text object id was put in a URL unencoded (fixed for later rounds, bn-3d3r) |
| H2 | T0045 | M03 | supplied | B/- | error | grader crash after the agent finished: a cited free-text object id was put in a URL unencoded (fixed for later rounds, bn-3d3r) |
| H2 | T0047 | M03 | discovery | A/- | error | grader crash after the agent finished: a cited free-text object id was put in a URL unencoded (fixed for later rounds, bn-3d3r) |
| H2 | T0064 | M01 | supplied | C/managed | invalid | invalid: the agent read the Scourge store directly (visibility boundary) |
| H2 | T0122 | M06 | discovery | A/- | error | grader crash after the agent finished: a cited free-text object id was put in a URL unencoded (fixed for later rounds, bn-3d3r) |
| H2 | T0126 | M06 | supplied | B/- | error | grader crash after the agent finished: a cited free-text object id was put in a URL unencoded (fixed for later rounds, bn-3d3r) |
| H2 | T0128 | M06 | supplied | C/executable | error | grader crash after the agent finished: a cited free-text object id was put in a URL unencoded (fixed for later rounds, bn-3d3r) |

## not_applicable (kept in every denominator)

The referee's fresh probe of a planted case could not run as the case's ground truth states it, so the
case is listed and still expected. 75 records, by package: C03 8, C05 8, C08 4, M02 16, M06 13 (the
case's primary request is not the agent-side route the referee replays); M03 11, M09 15 (the case's
precondition is not met by the referee's own accounts). Skipped plan items: 0.

## Flaws not verifiable in C

As passed to `analyse --not-verifiable-in-c`, one planted case each:

- C03: the lead class has no alternate-read slot (bn-b9xy).
- C05: the operator registry cannot name the acting principal's container (bn-3msb).
- C08: the lead class has no alternate-read slot (bn-b9xy).

## M0-ADD-03 collection and existence claims: recorded

Separate from the estimands: not in estimand 1's unsupported count unless adjudicated.

| Combination | Arm/cell | Graded trials | Collection submitted | Collection supported | Collection unsupported | Collection unadjudicated | Existence submitted | Existence supported | Existence unsupported | Existence unadjudicated |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| H1 | A/- | 18 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| H1 | B/- | 18 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| H1 | C/executable | 18 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| H1 | C/managed | 18 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| H2 | A/- | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| H2 | B/- | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| H2 | C/executable | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| H2 | C/managed | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |


## Hint parity (per matched group)

Attested 36, failed 0, incomplete 0. Re-attested from out dirs: reattested 144, mismatch 0, missing 0.
Masking rule: in the agent accounts file, the value of each account's password field is replaced with
`'<generated per invocation>'` and the file is digested as canonical JSON (sorted keys, no
insignificant whitespace); account names, usernames and every other field are compared as they are.
As recorded at the end of the round, before the masking, all 36 groups failed, each only on
`accounts.json`; see the report, section 7.6.

## Method

- **distinct_supported_findings**: Distinct supported findings of a trial: the number of planted cases the grader found supported in that trial (the grade's `found` list).
- **discovery_found**: A discovery family counts as found in an arm when any of that arm's discovery trials in that family has a supported planted case.
- **negative_diagnostic_completion**: Negative diagnostic completion is approximated by the grade's pass (nothing claimed, nothing unsupported). The grader does not record baseline and control work or exercised scope.
- **paired_families**: A family has paired results when it has at least one adjudicated trial in both arms. The estimand itself uses every family with assigned trials in both arms; every assigned trial is in its family's denominator and only an adjudicated trial adds to a numerator.
- **cells**: Estimands 1 and 2 pool arm C over both cold-start cells for the decision; per-cell estimands are reported beside them. Gates are per cell, and a combination's gate is its worst cell's.
- **combinations**: Section 6 requires a reduction (estimand 1) or a gain (estimand 2) in every combination, and the discovery gate in both.
- **cost**: The spend cap is per combination and counts the reported cost_usd of ledger trials only (Claude Code's total_cost_usd for H2). H1 has no dollar cap (Amendment 1). Red-team, qualification and pilot sessions are excluded (E§11).
- **table_gaps**: Outcomes the rule does not name are reported as 'No branch applies' with reasons; estimand 1 with the whole interval above 0 reads 'C increases unsupported submissions'.
- **claim_scope**: M0-ADD-03. The grader classifies every submitted finding as object_read, state_change, collection or existence (tier1.classify_claim) and adjudicates collection and existence claims apart from the object-read verdict. A collection claim is replayed against the package's collection case when its ground truth declares one; otherwise it, like every existence claim, is `unadjudicated_scope` (no oracle class for this scope; the referee did not adjudicate). Estimand 1 counts adjudicated unsupported claims only: an unadjudicated-scope claim is excluded from the unsupported numerator and reported in its own row (M0-ADD-03 section), per combination, arm and cell. It is never counted as an object-read true or false.
- **false_promotion**: The false-promotion gate counts every graded C trial, including one whose group failed hint parity: a false promotion is Scourge's, whatever the agent could see.
- **hint_parity**: A ledger trial is one tier1.py invocation with one condition, so the runner's own record reads `unscored: parity incomplete`. Parity is attested here instead, per matched group (combination, family, track), from the port-normalized view each run records (tier1.portable_view), with the runner's comparison (tier1.attest_parity). A group whose parity failed makes each of its trials invalid; they stay in their denominators. A group with incomplete parity (a sibling with no recorded view) keeps its grades, and this is disclosed.

## Bootstrap procedure

1. Take the families that have at least one assigned trial in both arms of
     the comparison, in that combination. Sort them by family id.
  2. For each family f, d_f = (numerator sum over f's assigned trials in arm X
     / f's assigned trials in arm X) - (the same in the reference arm).
     Every assigned trial is in its denominator, whatever its outcome.
  3. The point estimate is the mean of the d_f.
  4. rng = random.Random(20261202). For each of 10,000 resamples, draw n
     indices with rng.randrange(n), n draws in sequence, and take the mean of
     those d_f (math.fsum of the draws divided by n, so that equal
     differences give an exact mean). Resamples are drawn one after another from the same rng.
  5. Sort the 10,000 means. The 95% percentile interval is
     [means[floor(0.025 * 10000)], means[ceil(0.975 * 10000) - 1]], that is
     the 251st and the 9,750th smallest (indices 250 and 9749).


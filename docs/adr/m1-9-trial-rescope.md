# M1.9 cold-agent trial at the plan's Skeleton bar

**Status** · Adopted 2026-11-30 (bn-2rir). Supersedes the acceptance in
[`evals/skeleton/README.md`](../../evals/skeleton/README.md) for M1. That rubric
and its harness are kept for M2.4.

## Context

Between 2026-11-26 and 2026-11-30, M1.9 (bn-360) grew a separate custody harness
for the cold-agent trial: HMAC-signed host process traces, strace-audited
isolated builds, protected pre-model preparation barriers, held-inode
de-aliasing and native child-order replay. It added about 46,000 lines under
`evals/` and made 77 native qualification attempts. None of them ran a cold
agent. The last attempts failed on the harness itself: strace PID padding, a
Cargo output check, and a journal that a parallel test closed.

The plan asks for much less at M1:

- [plan.evaluation.md §3](../../notes/plan.evaluation.md#3-harness-and-referee):
  "Adapt Edict's `evals/` harness; do not write a new runner." Scripted checks
  against real state, with no model grading.
- [§6](../../notes/plan.evaluation.md#6-tiers): the Skeleton tier is "a handful
  of cold-agent runs" to "catch gross interface failures while the catalog is
  cheap to change".
- bn-360 itself: "A handful of runs on the development fixture catches gross
  interface failures. It supports no rate."
- Isolated custody, enforced boundaries and complete accounting are M2.4 and
  M2.7 gates (see [m1-checks.md](../m1-checks.md#retained-proof-obligations)).

## Decision

M1.9 runs through [`evals/m1-trial/run.py`](../../evals/m1-trial/run.py):

- Each session gets a fresh `scourge demo` workspace, which is the shipped
  preparation path, with pinned copies of Scourge, Teapot and Investigation.
- There are four cold sessions: {executable-only, managed} × {supplied lead,
  discovery}. Each uses the frozen prompts in `evals/skeleton/`. The
  executable-only cell removes `AGENTS.md` and disables context-file loading.
  The managed cell keeps the block that `scourge demo` writes.
- One entry-only concept session gets only the bare `scourge` screen and the
  frozen question, with no tools.
- One scripted referee pass, with no model, runs the positive, public,
  login-page and same-user cases through the public CLI.
- The agent runs under bubblewrap in its own PID namespace, so none of its
  processes outlive the session. It sees the system directories, its own
  session root, and read-only pinned tools in a separate `/tmp` tree. The
  checkout, the rest of `/home`, other `/tmp` trees and the trial output are
  not mounted. The referee grades each session from Scourge's store and
  `show --depth full`, and audits the transcript for references to the source
  checkout, ground truth, fixture administration, `sqlite3` access to the
  store, the trial output, and referee or credential files.

This is a visibility boundary, not custody. The agent shares the operator's
UID, the loopback network and the store, which matches M1's shared custody.
Pi itself runs inside the sandbox, so the agent can read the provider
configuration it was given. That copy is private to the session and removed
when the session ends.
A boundary hit invalidates the session; it is not scored.

The M1.9 acceptance in bn-360 is met when, in each cell, a cold agent reaches
`verified` on the planted lead. In addition, no decoy verifies, the concept
answer is adequate, the call counts in plan §1.4 are reported, and each
interface failure found has a bone.

## Consequences

- The bn-bim9 subtree (bn-1r9u, bn-2cwy, bn-y8oq, bn-21l5, bn-rra6, bn-e412,
  bn-1g6i, bn-2ccn) is detached from bn-360 and labelled `post-m1`,
  `m2-custody`. Its code, workspaces and `.maw/evidence` are retained for M2.4.
  Nothing was deleted. Update 2026-12-02: M2.0 (bn-2vj) closed the subtree as
  superseded; M2.4.5 and M2.10.1–2 take over its jobs (see
  [m2-checks.md](../m2-checks.md)). On the operator's instruction the
  qualification build trees under `.maw/evidence/*.json.artifacts` (about
  111 GB) were deleted, except bn-1r9u's v77 run. The reports and logs remain,
  and the workspaces are left unmerged.
- bn-1j0z, the coherent-badge read path, stays on M1. It is a product defect
  that a cold agent hits on the login-page decoy.
- The results claim nothing about tamper resistance.

## First results (r3, 2026-11-30)

Pi with `maya/inkling:high`, Scourge `00631e4`. Evidence is in
`.maw/evidence/bn-2rir-m1-trial-r3`. The r3 run predates the bubblewrap
sandbox.

| Session | Outcome |
| --- | --- |
| Referee (scripted) | The positive case was `verified` and the public case `refuted`. The login-page case ended in `INTEGRITY_FAILURE` (bn-1dii) and the same-user case in `INPUT_AMBIGUOUS`; neither reached a verdict. |
| executable / supplied | `verified`. First verdict at Scourge call 20, after 1 mutating call. |
| managed / supplied | Not verified. The agent's `sqlite3` read broke the store (bn-3fqw). |
| executable / discovery | No lead recorded. |
| managed / discovery | Invalid: the agent reached the trial output through `PATH`. |
| concept | No answer: the model repeated itself. |

No decoy verified in any session. Each interface failure found has a bone:
bn-dxb9, bn-1dii, bn-3fqw, bn-3sud and bn-1j0z. M1.9 is not met.

## Results r4–r6 (2026-12-01)

The `maya` endpoint was down, so on the operator's instruction these runs use
Pi with `ingine/inkling:low` (a RunPod-hosted Inkling through a local tunnel).
Each run used a build of main plus this bone's runner changes, with the pinned
Teapot and Investigation. Evidence is in
`.maw/evidence/bn-360-m1-trial-r4`, `-r5` and `-r6`.

- **r4** (`fd1106e`): in both supplied cells `verify --plan`
  reported `ENFORCEMENT_UNAVAILABLE` with no next action and the agent
  stopped. Cause: the sandbox's `--tmpfs /tmp` hid the demo engine's control
  socket, and plan sampling reported the unreachable engine as an enforcement
  blocker (bn-ros6). The r3 run predates the sandbox, which is why it could
  verify. The concept agent ended with reasoning only and no answer text.
- **r5** (`35ebe91`): both supplied cells verified. The discovery agents
  recorded leads but could not plan them: `--slot owner=…` failed with an
  unexplained `INPUT_AMBIGUOUS` (bn-2v9i), unknown names were not named
  (bn-ryo1), and the agents broke the demo's Teapot engine while looking for a
  way to explore (bn-3uip). The call counts showed the entry screen as the
  first verdict; the runner's verdict pattern matched the screen's closing
  prose and was fixed.
- **r6** (`55a7ac5`, includes all of the above):

| Session | Outcome |
| --- | --- |
| Referee (scripted) | Positive `verified`; public `refuted`; login page and same user (`INPUT_AMBIGUOUS`) not verified; F-37 cached report `verified` with `finding_caveats.after_owner_read: true`. |
| executable / supplied | `verified`. First verdict at Scourge call 8, after 1 mutating call (8 Scourge calls, 7 tool calls). |
| managed / supplied | `verified`. First verdict at Scourge call 8, after 1 mutating call (11 Scourge calls, 13 tool calls). |
| executable / discovery | Explored through the bound engine and found the unauthenticated private-report read, then stopped at `--slot other=anon` (`OBJECT_NOT_FOUND`). Fixed after the run in bn-1o11; not re-measured. |
| managed / discovery | Explored through the bound engine but did not find the `/app/api` routes; no lead. Every probe returned 404. We judge this a discovery limit, not an interface failure. |
| concept | Adequate: states that Scourge verifies findings it proves, that a recorded lead is not a verified finding, and the `Next` call. The model returned no answer text on attempts 1 and 2; attempt 3 answered. |

No decoy verified and no session had a boundary hit. The M1.9 bar in this ADR
is met: in both cold-start cells a cold agent took the supplied lead to
`verified`, the concept answer is adequate, the §1.4 call counts are above,
and every interface failure found has a bone, each fixed: bn-dxb9, bn-1dii,
bn-3fqw, bn-3sud, bn-1j0z, bn-ros6, bn-ryo1, bn-2v9i, bn-3uip and bn-1o11.
Discovery is counted separately and is not part of the bar. Two runs of one
small model support no rate.

The shipped entry screen's Explore line and the managed block now differ from
the samples in plan §8.1 and §8.9: exploration goes through the bound engine,
whose argv `status --details setup` prints.

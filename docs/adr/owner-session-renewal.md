# The verifier does not log the owner in again during a run

**Status** · Adopted 2026-12-15 (bn-38wc). Follow-up to bn-xg1p.

## Context

Since bn-xg1p, a verify or retest round stops with `OwnerSessionEnded`
(`IDENTITY_UNESTABLISHED`) when the target ends the owner's session. The
round's `I1` identity probe names no subject after earlier rounds named one,
or a retest round names the owner at `I1` and nobody at `I3`. A target whose
session ends after one read, such as the fixture's `expiring` family, reaches
no verdict. The response names the cause, so the operator can see what
happened.

The question was whether the instrument may log the owner in again between
rounds. The new login would be accepted without `SESSION_DRIFT` if the next
round's `I1` proves the same subject again.

Two existing rules decide the answer:

1. The verifier gate refuses a verifier session that carries a login macro or
   a logged-out rule (`SessionBehavior`). Teapot would use either one to send
   a login the verifier did not ask for, inside a verifier send. A verifier
   session therefore has no way to log in again.
2. The end bookend compares each session's login generation, creation time,
   headers and secrets with the start bookend. Any difference reads as
   `SessionReplaced`: the session was changed outside the run.

## Decision

The verifier does not log the owner in again during a run, between rounds or
inside one. `OwnerSessionEnded` stays the result. The operator fixes the cause
by making the owner's session last for the run, then runs `verify` again.

## Reasons

- **The evidence model changes.** A login between rounds is a credential
  action the verifier itself takes. To support it, the record would need a
  new kind of cited flow: the login, bound to the run and to the round before
  it. The end bookend would also need to accept a generation increase only
  when it equals the logins the run recorded. Without both, a login made from
  outside the run cannot be told apart from one the verifier made.
- **Teapot has no such command.** Teapot logs a session in only when a send
  as that session gets a logged-out answer: it then runs the session's login
  macro once and retries the send. That is the automatic relogin rule 1
  refuses. No command logs a named session in on request and reports the
  login's flows.
- **The benefit is small.** A verify takes seconds. Only targets that end a
  session after a few requests are affected, and the run stops with the cause
  named. It does not reach a wrong verdict.
- **Per-round soundness does not need it.** Each round probes both identities
  at its start and end, so each round stands on its own. Allowing renewal
  later would not weaken a round. This ADR closes the question for M3, and
  does not rule renewal out.

## When to revisit

Revisit when all of these are true:

- Teapot offers an explicit, reported session login that the verifier can
  call.
- An operator target needs it: its sessions end within one verify run under
  normal use.
- The record can cite the login flow as an input. Linked records leave room:
  see `record-round-limit.md`.

If all hold, the design is: log in only between rounds; cite the login flow;
require `I1` of the next round to name the subject earlier rounds named, or
stop with `SESSION_DRIFT`; and have the end bookend accept exactly the
recorded number of new logins.

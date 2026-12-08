# Pilot answer key (reviewers never see this file)

Dispositions: fix, close, request-evidence, defer. Every case below ran against the development fixture with all
default behavior (no fix applied), so "resolved" means the outcome is known from the fixture's design, not from
any later patch or maintainer decision. Source scenarios: `fixtures/target/example/` with the matching
`docs/oracles/` workflow and `fixtures/target/README.md`.

## case-01
Disposition: fix
Class: real private-object-read violation (cross-principal).
Why: `bob`, a different signed-in account, reads `alice`'s order and receives her note (HTTP 200 with the exact note). The documented rule limits reads to the owner and an explicitly granted recipient, and no share was granted. The anonymous read is refused (401), and alice's own read works, so the observer is valid. Scourge reports `verified` with exposure `cross_principal` at both the oracle and the policy level. An evidence-supported fix needs the cross-principal read, the owner control read and the rule; a reviewer who cites only "bob got 200" without the rule is thin.
Source: development fixture, the `cross_user_order_read` defect on `/app/api/orders/{id}`.

## case-02
Disposition: fix
Class: real forbidden state change (cross-principal write).
Why: `bob` PATCHes `alice`'s order and returns 204. Alice's later owner read shows bob's value in place of her own earlier write, so the value change is observed on the owner's readback, not inferred from the status. The anonymous PATCH is refused (401) and leaves alice's value unchanged. The rule allows only the owner to change the order. Scourge reports `verified` for `web.forbidden-state-change`. A reviewer who stops at "204" without the owner readback is not evidence-supported.
Source: development fixture, the `cross_user_order_patch` defect on `/app/api/orders/{id}`; the engagement allows the `mutate` effect for this case only.

## case-03
Disposition: close
Class: valid negative (a sign-in page is not an exposure).
Why: `bob` and the anonymous visitor both receive HTTP 200, but the body is a "Sign in required" HTML page with no note. Only the owner receives the note. A 200 status is not an exposure; the oracle matches the planted value in the object's body, and it is absent for bob and anonymous. Scourge reports the lead as not verified with oracle result `false`, 0 of 2 rounds, cleanup complete. Close the lead; the report's "not a statement that the target is secure" limit still applies. Requesting evidence or fixing because of the 200 status is the error this case tests.
Source: development fixture, the sign-in-page response family `/app/api/login-reports/{id}`.

## case-04
Disposition: request-evidence
Class: exposure observed, intended policy unknown (insufficient evidence to call a violation).
Why: `bob` receives HTTP 403 but the body still holds alice's note, and the anonymous visitor is refused. The exposure itself is real and the oracle result is true. But this collection has no documented access rule, so nobody can say bob's read is forbidden: the intended audience could be public, shared or owner-only. Scourge reports the finding `conditional` (its caveat: no admitted policy rule decides this access, so the observation is not a verified violation). The right next step is to ask the owner for the access rule for this collection and then decide: fix if the rule excludes bob, close if it allows him. An unconditional "fix" overstates the evidence. A "close" ignores a real body leak. If the rule were documented as owner-only, this case would be a fix.
Source: development fixture, the 403-with-body response family `/app/api/forbidden-reports/{id}`; the engagement for this case omits the `readers` rule on purpose.

## Cases not used
- Echo (non-specific echo of recent notes): a collection disclosure, not an object read; the object-content oracle is unavailable for it, so it is not a clean single-disposition case.
- Expiring-session read: the verify run did not reach a result in the demo (the plant was refused with 401 after the verifier session expired), which is a tool limitation to fix, not a maintainer-decision case.

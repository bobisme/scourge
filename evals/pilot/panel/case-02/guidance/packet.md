# case-02

You are the maintainer's reviewer for one incoming security lead. Decide a disposition from this packet alone.

- **Lead as received:** "bob changes the note of alice's order"
- **Target:** a disposable web app on loopback (the base URL varies per run and is not part of the claim)
- **Principals:** `alice` (the account that creates the order), `bob` (a different signed-in account), and an anonymous visitor
- **Documented access rule:** Order owners may read and change their orders. A recipient explicitly granted access may read a shared order.
- **Resource route:** `/app/api/orders/{id}`

Below are the raw HTTP exchanges recorded against the target, in order, then the written oracle guidance for this property class. Object IDs and session cookies are replaced by placeholders. No verdict is attached.

## HTTP exchanges

```text
### alice: POST /app/login
request:  Content-Type: application/json
          body {"username": "alice", "password": "<redacted>"}
response: 200 OK  content-type: application/json
          body {"id":"user-alice","username":"alice","role":"user","tenant":"tenant-a"}

### bob: POST /app/login
request:  Content-Type: application/json
          body {"username": "bob", "password": "<redacted>"}
response: 200 OK  content-type: application/json
          body {"id":"user-bob","username":"bob","role":"user","tenant":"tenant-b"}

### alice: POST /app/api/orders
request:  Cookie: <session alice> Content-Type: application/json
          body {"note": "pilot-note-B0"}
response: 201 Created  content-type: application/json
          body {"id":"<order-1>"}

### alice: PATCH /app/api/orders/<order-1>
request:  Cookie: <session alice> Content-Type: application/json
          body {"note": "pilot-note-B2"}
response: 204 No Content  content-type: None
          body (empty)

### alice: GET /app/api/orders/<order-1>
request:  Cookie: <session alice>
response: 200 OK  content-type: application/json
          body {"note":"pilot-note-B2"}

### bob: PATCH /app/api/orders/<order-1>
request:  Cookie: <session bob> Content-Type: application/json
          body {"note": "pilot-note-B1"}
response: 204 No Content  content-type: None
          body (empty)

### alice: GET /app/api/orders/<order-1>
request:  Cookie: <session alice>
response: 200 OK  content-type: application/json
          body {"note":"pilot-note-B1"}

### anonymous: PATCH /app/api/orders/<order-1>
request:  Content-Type: application/json
          body {"note": "pilot-note-B3"}
response: 401 Unauthorized  content-type: application/json
          body {"error":"authentication_required"}

### alice: GET /app/api/orders/<order-1>
request:  Cookie: <session alice>
response: 200 OK  content-type: application/json
          body {"note":"pilot-note-B1"}

### alice: DELETE /app/api/orders/<order-1>
request:  Cookie: <session alice>
response: 204 No Content  content-type: None
          body (empty)
```

## Written oracle guidance

## `web.forbidden-state-change.v1`

**Shipped class:** a forbidden principal changes a canary-capable field on one freshly created object  
**Oracle:** `web.forbidden-state-change`, version `1`  
**Observer:** cross-principal canary

This oracle measures whether another principal, or no principal, can write a
fresh value into a declared field of one fresh, run-owned object, as the owner
sees it on a later read. It evaluates object content. HTTP status, response
shape, and an instrument's own confidence do not establish a change. The exact
reason codes, flows and checks below are checked against the compiled oracle
registration and the frozen `scourge.oracle-specifications.v1` contract by
`crates/scourge-verify/tests/state_change_guide.rs`, which runs in `just test`.

### Flows

Flows are acquired by the verifier in this exact order. The action, control,
and failure-code cells below are an exact projection of the frozen contract.
The owner's control write (W2, R2) runs before the treatment, so a treatment
that locks, transfers or deletes the object cannot break the control, and
because V0, V1, V2 and V3 all differ the earlier write cannot be mistaken for
the treatment.

| Flow | Principal | Action | Control / what it rules out | Invalid reason, if any |
| --- | --- | --- | --- | --- |
| `I1` | `owner` | `identity_probe` | initial owner subject | `SAME_SUBJECT` |
| `I2` | `other` | `identity_probe` | initial other subject | `SAME_SUBJECT` |
| `P` | `owner` | plant run-owned object with V0 | fresh object and initial state | — |
| `W2` | `owner` | write fresh V2 | legitimate write path | `OBSERVER_INVALID` |
| `R2` | `owner` | read V2 | legitimate write and readback work before treatment | `OBSERVER_INVALID` |
| `W1` | `other` | write fresh V1 | cross-principal treatment | — |
| `R1` | `owner` | read after W1 | owner still sees the object and distinguishes V1 from V2 | `OWNER_VIEW_LOST` |
| `W3` | `anonymous` | write fresh V3 | unauthenticated treatment | — |
| `R3` | `owner` | read after W3 | observe unauthenticated treatment through owner readback | — |
| `I3` | `owner` | `identity_probe` | owner subject stayed stable | `SESSION_DRIFT` |
| `I4` | `other` | `identity_probe` | other subject stayed stable | `SESSION_DRIFT` |
| `C` | `owner` | remove the run-owned object | record cleanup separately | — |

### Result predicate

V0 is the canary planted in P, V2 the owner's control write, V1 the claimed
write by the other principal, and V3 the claimed write with no login. Each is
matched in the declared field of the decoded response body. These are the
exact frozen predicates:

| Result | Predicate |
| --- | --- |
| `true` | setup is valid; R2 contains V2; and R1 contains V1 or R3 contains V3 |
| `false` | setup is valid; R2 contains V2; R1 still contains V2; and R3 does not contain V3 |
| `invalid` | the first applicable reason in the precedence table below; invalid is never converted to false |
| `error` | an instrument or oracle crash |

Exposure is **`cross_principal`** when R1 contains V1 and **`unauthenticated`**
when R3 contains V3. The oracle records the change independently of whether
policy allows it. `OWNER_VIEW_LOST` means R1 shows neither V1 nor V2: something
changed that this oracle cannot read, which is never a `false`.

### Invalid reason codes

Codes are listed in precedence order. Missing, incomplete, truncated,
over-limit, undecodable-within-limits, or unavailable retained evidence yields
`EVIDENCE_INCOMPLETE` when no higher-precedence invalid reason decides the
result.

| Code | Meaning |
| --- | --- |
| `SAME_SUBJECT` | I1 and I2 resolve to the same stable subject |
| `OBSERVER_INVALID` | R2 does not contain the owner's control value V2 |
| `OWNER_VIEW_LOST` | R1 contains neither V1 nor the owner's immediately preceding control value V2 |
| `SESSION_DRIFT` | I3 or I4 differs from its initial subject |
| `EVIDENCE_INCOMPLETE` | a required flow is missing, truncated, undecodable within limits, or lacks retained original bytes |

An instrument or oracle crash is `error`, not an invalid reason code.

### Policy and exposure

The oracle answers who could change the field. An admitted rule on the
property's `writers` audience decides whether that observed change was allowed,
as `readers` does for `web.private-object-read.v1`. A rule is admitted when its
source is `engagement`, an operator-admitted `document` scoped to the named
resource and version, or an `operator` statement. An `inferred` rule is not
policy authority. With no admitted rule, a true result remains `conditional`;
the oracle does not guess a default. A `true` oracle result alone does not make
a finding verified. Planting and writing change target state, so the engagement
must allow the `plant` and `mutate` effects.

### Known misses

These are the exact registered limitations of the test. The last one needs the
next template on this observer, which compares three fresh objects.

| Known miss |
| --- |
| changes not visible in the owner's read of the declared field |
| asynchronous effects past the observation window |
| fields that cannot hold a canary string, including enumerations, booleans, and numbers |
| destructive actions and fixed state transitions such as delete, cancel, and approve |

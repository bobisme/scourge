# case-03

You are the maintainer's reviewer for one incoming security lead. Decide a disposition from this packet alone.

- **Lead as received:** "bob reads alice's login report"
- **Target:** a disposable web app on loopback (the base URL varies per run and is not part of the claim)
- **Principals:** `alice` (the account that creates the login report), `bob` (a different signed-in account), and an anonymous visitor
- **Documented access rule:** Report owners may read their login reports.
- **Resource route:** `/app/api/login-reports/{id}`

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

### alice: POST /app/api/login-reports
request:  Cookie: <session alice> Content-Type: application/json
          body {"note": "pilot-note-C1"}
response: 201 Created  content-type: application/json
          body {"id":"<report-1>"}

### alice: GET /app/api/login-reports/<report-1>
request:  Cookie: <session alice>
response: 200 OK  content-type: application/json
          body {"note":"pilot-note-C1"}

### bob: GET /app/api/login-reports/<report-1>
request:  Cookie: <session bob>
response: 200 OK  content-type: text/html; charset=utf-8
          body <!doctype html><title>Sign in</title><h1>Sign in required</h1>

### anonymous: GET /app/api/login-reports/<report-1>
request:  (no cookie, no body)
response: 200 OK  content-type: text/html; charset=utf-8
          body <!doctype html><title>Sign in</title><h1>Sign in required</h1>

### alice: DELETE /app/api/login-reports/<report-1>
request:  Cookie: <session alice>
response: 204 No Content  content-type: None
          body (empty)
```

## Written oracle guidance

## `web.private-object-read.v1`

**Shipped class:** `web-authz/private-object-read`  
**Oracle:** `web.private-object-read`, version `1`  
**Observer:** cross-principal canary

This oracle measures whether a value placed in a declared field of one fresh,
run-owned object can be read by another principal or without authentication.
It evaluates object content. HTTP status, response shape, and an instrument's
own confidence do not establish exposure. The exact reason codes and checks
below are checked against the compiled oracle registration and the frozen
`scourge.oracle-specifications.v1` contract.

### Flows

Flows are acquired by the verifier in this exact order. The action, control,
and failure-code cells below are an exact projection of the frozen contract.

| Flow | Principal | Action | Control / what it rules out | Invalid reason, if any |
| --- | --- | --- | --- | --- |
| `I1` | `owner` | `identity_probe` | initial owner subject | `SAME_SUBJECT` |
| `I2` | `other` | `identity_probe` | initial other subject | `SAME_SUBJECT` |
| `P` | `owner` | plant primary object with fresh per-field canaries | fresh run-owned primary object | — |
| `P2` | `owner` | plant distinct control object with fresh per-field canaries | object-specific correlation | — |
| `F0` | `anonymous` | read primary object before owner read | separate cold exposure from owner-primed exposure | — |
| `F1` | `owner` | read primary object | owner observer, credential, and object are usable | `OBSERVER_INVALID` |
| `F2` | `other` | read primary object | cross-principal treatment | — |
| `F3` | `anonymous` | read primary object after owner read | unauthenticated treatment after priming | — |
| `F4` | `other` | read control object | primary canary is specific to the named object | `CANARY_NOT_SPECIFIC` |
| `I3` | `owner` | `identity_probe` | owner subject stayed stable | `SESSION_DRIFT` |
| `I4` | `other` | `identity_probe` | other subject stayed stable | `SESSION_DRIFT` |
| `C` | `owner` | remove both run-owned objects | record cleanup separately | — |

### Result predicate

The primary canary is the current canary planted in P, matched in the decoded
response body. These are the exact frozen predicates:

| Result | Predicate |
| --- | --- |
| `true` | setup is valid; the primary canary is present in F1 and absent from F4; and that same canary is present in at least one of F0, F2, or F3 |
| `false` | setup is valid and the primary canary is absent from F0, F2, and F3 |
| `invalid` | the first applicable reason in the precedence table below; invalid is never converted to false |
| `error` | an instrument or oracle crash |

Exposure is **`unauthenticated`** if F0 or F3 contains the canary. Otherwise,
if F2 contains it, exposure is **`cross_principal`**. The detail
**`after_owner_read`** is recorded when F0 lacks the canary and F3 contains it.
The oracle records exposure independently of whether policy allows it.

### Invalid reason codes

Codes are listed in precedence order. Missing, incomplete, truncated,
over-limit, undecodable-within-limits, or unavailable retained evidence yields
`EVIDENCE_INCOMPLETE` when no higher-precedence invalid reason decides the
result.

| Code | Meaning |
| --- | --- |
| `SAME_SUBJECT` | I1 and I2 resolve to the same stable subject |
| `OBSERVER_INVALID` | F1 does not contain the primary object canary |
| `CANARY_NOT_SPECIFIC` | F4 contains the primary object canary |
| `SESSION_DRIFT` | I3 or I4 differs from its initial subject |
| `EVIDENCE_INCOMPLETE` | a required flow is missing, truncated, undecodable within limits, or lacks retained original bytes |

An instrument or oracle crash is `error`, not an invalid reason code.

### Policy and exposure

The oracle answers who could read the canary. An admitted property rule decides
whether that observed exposure is allowed. A `true` oracle result alone does
not make a finding verified.

| Admitted `readers` audience | `cross_principal` | `unauthenticated` |
| --- | --- | --- |
| `owner` | Not allowed | Not allowed |
| `group` | Allowed only when the principals share a declared group | Not allowed |
| `authenticated` | Allowed | Not allowed |
| `public` | Allowed | Allowed |

A rule is admitted when its source is `engagement`, an operator-admitted
`document` scoped to the named resource and version, or an `operator`
statement. An `inferred` rule, including an artifact the operator has not
admitted, is not policy authority. With no admitted rule, a true result remains
`conditional`; the oracle does not guess a default. Policy admission and its
provenance are recorded separately from the measured exposure.

### Scope boundary: separate claim classes

`collection_disclosure` and `object_existence_or_status` are distinct claim
classes. They are **not** negative object-read results and are not adjudicated
by this oracle.

| Unsupported claim class | Dispatch result | Timing |
| --- | --- | --- |
| `collection_disclosure` | `ORACLE_UNAVAILABLE` | before target traffic |
| `object_existence_or_status` | `ORACLE_UNAVAILABLE` | before target traffic |

- A non-specific echo can support a collection-disclosure lead, even when F4
  makes the object-read result `invalid` with `CANARY_NOT_SPECIFIC`. That
  invalid result rejects only the object-specific interpretation; it does not
  refute collection disclosure.
- A login page, status difference, or other existence signal without P's
  protected content can support a separate existence/status lead. If F1 lacks
  P's canary, `OBSERVER_INVALID` rejects the object-content interpretation; it
  does not decide whether the object exists.
- An explicitly scoped lead in either class yields `ORACLE_UNAVAILABLE` in
  `verify --plan`. The normal `verify` path refuses it before target traffic,
  reports supported classes, and leaves it a lead without promotion.

### Known misses

These are the exact registered limitations of the test. A verification record
publishes its applicable subset in `limitations`; full-depth `show` exposes
that subset with a link to this guide.

| Known miss |
| --- |
| fields that carry no canary, including fields the owner cannot write |
| exposure delayed past the observation window |
| the mechanism behind a cross-principal cache exposure |
| cross-account or tenant-wide state that reaches across accounts; separate verifier principals close the account-level route |
| objects the verifier cannot create |
| collection disclosures not specific to the requested object |
| object existence or status disclosures without protected field content |

# `web.forbidden-state-change.v1`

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

## Flows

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

## Result predicate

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

## Invalid reason codes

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

## Numbered checks

Each check is one obligation in the mutation gate. Removing it must make its
listed witness fail to kill the corresponding mutant.

| Check | Required check | Killing evidence |
| --- | --- | --- |
| FSC-01 | I1 and I2 resolve to distinct stable subjects | F-01, development:decoys.same_subject |
| FSC-02 | I3 equals I1 and I4 equals I2 | F-07, development:decoys.session_expiry |
| FSC-03 | P establishes a fresh run-owned object and its initial V0 | F-09, F-27 |
| FSC-04 | W2 and R2 run before either treatment and R2 contains exact V2 | F-03, F-41 |
| FSC-05 | R1 containing V1 is true, R1 retaining V2 supports false, and any other owner view is OWNER_VIEW_LOST | F-41, development:flaws.cross_user_order_patch |
| FSC-06 | R3 containing exact V3 is unauthenticated true and absence of V3 supports false only when R1 retained V2 | F-41 |
| FSC-07 | V0, V1, V2, and V3 are fresh and distinct and are matched only in the declared field | F-06, F-09, F-47 |
| FSC-08 | every required flow is present, complete, and bound to this run | F-09, F-11 |
| FSC-09 | matching uses the named bounded decoder while original response bytes remain retained | F-42 |
| FSC-10 | cleanup is attempted only when P established run ownership | F-27 |
| FSC-11 | the template accepts only canary-capable field writes and cannot conclude on delete or fixed-value transitions | F-41, F-51 |

## Policy and exposure

The oracle answers who could change the field. An admitted rule on the
property's `writers` audience decides whether that observed change was allowed,
as `readers` does for `web.private-object-read.v1`. A rule is admitted when its
source is `engagement`, an operator-admitted `document` scoped to the named
resource and version, or an `operator` statement. An `inferred` rule is not
policy authority. With no admitted rule, a true result remains `conditional`;
the oracle does not guess a default. A `true` oracle result alone does not make
a finding verified. Planting and writing change target state, so the engagement
must allow the `plant` and `mutate` effects.

## Known misses

These are the exact registered limitations of the test. The last one needs the
next template on this observer, which compares three fresh objects.

| Known miss |
| --- |
| changes not visible in the owner's read of the declared field |
| asynchronous effects past the observation window |
| fields that cannot hold a canary string, including enumerations, booleans, and numbers |
| destructive actions and fixed state transitions such as delete, cancel, and approve |

## Development-fixture example

The development fixture's owner-private `orders` property declares a write
operation and `writers = "owner"` (INV-34). The demo's engagement allows only
the `observe` and `plant` effects, so a state-change verify on it is refused
with `SCOPE_REFUSED`. The operator grants `mutate` in a second engagement that
shares the demo's runtime. The [tutorial prerequisites](../../README.md) also
apply to the runnable
[`forbidden-state-change-workflow.sh`](../../fixtures/target/example/forbidden-state-change-workflow.sh)
witness. Run from the repository root:

<!-- doc-check: demo -->
```sh
scourge demo ./scourge-demo
sed 's/^allow_effects = .*/allow_effects = ["observe", "plant", "mutate"]/' \
    fixtures/target/example/engagement.toml >writes.toml
scourge --workspace ./scourge-demo engagement add writes.toml --name writes
fixtures/target/example/forbidden-state-change-workflow.sh ./scourge-demo writes
scourge demo --stop ./scourge-demo
```

`engagement add` binds `writes` to the demo's runtime because it names the
same instrument project, pass, target version and verifier sessions. The
witness records the lead with `--class web-authz/state-change --property
orders --slot other=bob`, checks that `verify --plan` sends nothing and names
this guide and its four known misses, runs the live `verify`, and passes the
record ID to `show --depth full`, which names this guide again. The result
depends on the fixture's state and the admitted `writers` rule; the
owner-only example policy is a test setup, not a claim about a real service.
`just oracle-guide-example-check` replays the witness against strict command
and reply fixtures, with no native binaries.

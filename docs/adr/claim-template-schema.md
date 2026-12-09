# Claim template schema

**Status** · M0.7.1 freeze for the versioned template contract. Oracle
availability and control sufficiency are not established by it.

## Problem

A template fixes what a lead's claim means: the slots it needs, the ordered
flows, the controls, the oracle, the cleanup and the retest variants. A single
"controls passed" flag is not enough, because a negative result supports a
bounded claim only when the signal could have been seen.
[Plan §6.2](../../notes/plan.md#62-templates-and-slots)
[Plan §6.3](../../notes/plan.md#63-controls-have-a-purpose)

M0.4.5 found the failure this contract must prevent in shape: agents took an
echo that supported a collection disclosure and restated it under an
object-read claim. The same evidence cannot be judged by another class's
oracle. [M0.4.5 decision](baseline-taxonomy-decision.md)

## Decision

[`schemas/claim-template.v1.schema.json`](../../schemas/claim-template.v1.schema.json)
(`scourge.claim-template.v1`) describes one class. The recipe is an ordered list
of steps. Each step names a registered operation, the slots it binds, its effect
class from §7.8 and the controls it carries. Every control names a step, the
alternative explanation it rules out and the reason code a failure produces.

Slots declare a kind and who may supply them:

| Slot kind | May be supplied by | Meaning |
| --- | --- | --- |
| `principal` | operator or lead | The principal pair a lead proposes |
| `property` | operator only | A `read`, `plant`, `remove` or `write` reference the declared property fixes |
| `policy`, `observation`, `artifact`, `selector` | operator or lead, per slot | Other bindings |

The rule that a `property` slot is operator-only is the schema expression of
INV-36: a lead that supplies owner-side requests is asking the verifier to act
as the victim on the agent's instructions, and such a record reaches
`conditional` at best.

**Lead-named read route (bn-b9xy).** Template version 2 of
`web-authz/private-object-read` declares `read` as a `selector` that the
operator or the lead may supply. `plant` and `remove` stay operator-only
property slots. When no channel supplies `read`, the declared property's
`read` fills it, so a lead that names no route resolves as in version 1. A
supplied value must be a safe read (INV-37). It must also be a read route that
the trusted registry documents for the property's resource: the item read or
one of its `alt_reads`. Any other value is `METHOD_REFUSED` before traffic,
and the refusal (`refused_read_route`) lists the documented routes. INV-36
still holds. The lead chooses among routes that the operator registered for
the same object. It does not supply a request, a method, a path or another
resource. The slot records the lead as its supplier, and the experiment digest
binds the route. `web-authz/state-change` keeps `read` as a property slot.

The routes are documented by the registry of the engagement's bound verifier
runtime: the compiled entries plus its operator entries. When no runtime
binding resolves, `lead add`, `lead set` and `verify --plan` refuse a supplied
`read` as `CAPABILITY_UNAVAILABLE` (`refused_read_route.reason` is
`registry_binding_missing`); they never check it against the compiled entries
alone. The route governs the treatment reads (F0 to F4) and a replay's
`read_url`. Reads that confirm a removal, in cleanup and in `run release`, go
to the resource's item read route only (INV-40).

The version bump changes every private-object-read experiment digest, also
for a lead that names no route. A lead verified under version 1 therefore
cannot take a sequential retest: the plan refuses it as `experiment_changed`
(F-19). Retest it with `--mode paired`, which re-runs the current experiment
on the vulnerable build the operator binds as `paired_baseline_origin`, so the
comparison does not rest on the version 1 baseline's digest.

The class and the oracle scope must agree. `web-authz/private-object-read`
binds `object_read`; a collection, existence or state-change proposition binds
its own scope. `oracle.web.private-object-read.v1` is pinned to the object-read
class and scope. Cleanup names a step with the `plant` effect, because a run
removes only objects it created (INV-40). Retest variants carry both the
security-property and the legitimate-path dimension.

## Guarantees and limits

Slot bindings cover exactly the declared slots, and property slots are
operator-only. A lead-supplied `read` selector names only a route that the
registry documents for the property's resource. Step IDs are unique. Control references are bidirectional: every
control names a step that lists it, and every listed control exists and names
that step. Cleanup and retest steps resolve. Both retest dimensions are present.
Every non-`none` effect is in the engagement's `allow_effects`.

The template confers no runtime authority. Registered operation and oracle IDs
are inert references resolved by trusted pack code, and no step carries a
request, method, route, payload, credential or command. A shape-valid template
is not evidence that a class is available, that its controls are sufficient or
that cleanup succeeds. `web.private-object-read.v1` names the object-read scope
only, so the F-08 collection disclosure and the F-03 existence proposition need
distinct classes and remain leads until one ships; the verifier must surface
`ORACLE_UNAVAILABLE` and refuse dispatch for them.

## Evidence and revisit trigger

`just schema-check` validates
[`fixtures/target/schema-examples/claim-template-private-object-read.json`](../../fixtures/target/schema-examples/claim-template-private-object-read.json)
and exercises duplicate steps, invalid operation IDs, an unlisted effect,
unknown and mismatched control references, a cleanup step without the plant
effect, a lead-supplied property slot, missing retest dimensions and every
class/scope mismatch above.

Reopen this contract at M1.5, when the mutation suite shows which checks a
template's controls must name, or when a second oracle is specified.

# Engagement schema

**Status** · M0.7.1 freeze for the versioned engagement declaration. The
operational verifier input contract remains open. This ADR replaces the earlier
M0.7.1 offline review subset; every constraint that subset encoded is retained
by the contract and by `just schema-check`.

## Problem

The engagement file is the largest setup cost and the thing every lead is
resolved against. Its shape in plan §4.6 is a proposal until the baseline and
the fixture have exercised it. [Plan §4.6](../../notes/plan.md#46-the-engagement-file)

§4.6 also writes request lines, response pointers, a plant macro name and a pass
path into the file. Those are dispatch inputs. A declaration that carries them
can be read as an executable instruction, and a reader cannot tell a reference
from a request. The schema therefore keeps every operational field inert.

## Decision

[`schemas/engagement.v1.schema.json`](../../schemas/engagement.v1.schema.json)
(`scourge.engagement.v1`) is the contract, and
[`fixtures/target/schema-examples/engagement.toml`](../../fixtures/target/schema-examples/engagement.toml)
is the development fixture's declaration. It covers engagement metadata, both
principals with an identity probe and an optional verifier session, and all
twelve fixture properties.

Every operational field is a registered reference with a typed namespace. The
file names no request, method, route, host, address, credential, payload or
command.

| Field | Registered reference |
| --- | --- |
| `engagement.pass` | `pass.*` |
| `engagement.instrument.project` | `project.*` |
| `engagement.target_version` | `version.*` |
| `principal.session`, `principal.verifier_session` | `session.*`, unique in the file |
| `principal.groups` | `group.*` |
| `principal.identity_probe.operation` | `operation.*` |
| `principal.identity_probe.subject` | `selector.*` |
| `property.resource` | `resource.*` |
| `property.read`, `property.remove` | `operation.*` |
| `property.write` | `operation.*` plus `selector.*` writable fields |
| `property.plant` | `operation.*` plus a `selector.*` ID source and `selector.*` canary fields |

`readers` and `writers` keep the four plan audiences `owner`, `group`,
`authenticated` and `public`. `writers` requires a `write` operation; a
declared write with no `writers` rule admits nothing, which is the §4.6 draft
state. `required_custody`, `required_enforcement`, `allow_effects`,
`max_verify_runs`, `retest_miss_threshold` and `audience` carry the limits of
plan §§4.6, 5.1, 7.8 and 6.8. `required_accounting` is optional (`none`, the
default, or `exact_per_run`): an engagement that demands exact per-run
accounting is refused with `ACCOUNTING_UNESTABLISHED` until an instrument can
attribute units to a run (plan §7.4, F-44). Adding it did not change any
existing field or required list. `stall_after` is optional too (an integer of
at least 1; 3 when unset): after that many verify attempts of one lead
revision with no valid result, `next` names the lead as stalled with its
repeated blocker (plan.later §1.3, bn-bko). It changes no other field.

A `fetch` table is optional too (bn-1qr6, docs/adr/out-of-band-observer.md).
Each `[fetch.<label>]` names a route that makes the target fetch a URL the
caller chooses. It has an `operation` of the form `operation.NAME.fetch` for
the registry's `fetches.NAME`, a `policy`, and an optional `fetchers` rule:
`none`, `authenticated` or `public`. Owner and group mean nothing for an
outbound request, so `fetchers` is not one of the four audiences. An unset
`fetchers` admits no rule. A fetch label cannot also be a property label. An
engagement must declare at least one `property` or one `fetch`. An engagement
with no `fetch` table has the same canonical bytes and digest as before.

A `script` table is optional as well (bn-ntr3, docs/adr/browser-observer.md).
Each `[script.<label>]` names a stored field that another principal's browser
renders. It has a `store` of the form `operation.NAME.create`, a `field` of
the form `selector.NAME.FIELD`, a `page` of the form `operation.PAGE.page` for
the registry's `pages.PAGE`, a `remove` of the form `operation.NAME.delete`,
a `payload` (`script-tag`, `img-onerror` or `svg-onload`), a `policy`, and an
optional `scripters` rule: `none`, `authenticated` or `public`. The store,
field and removal name one resource. An unset `scripters` admits no rule. A
script label cannot also be a property or fetch label. An engagement must
declare at least one `property`, `fetch` or `script`. An engagement with no
`script` table has the same canonical bytes and digest as before.

`engagement.target_version` is required for every schema-valid engagement.
Every admitted engagement-source policy rule names a `target_version` that the
local check must match against this declaration, so an engagement that declared
no version could never admit one of its own rules. Requiring the version for the
whole engagement keeps the cross-contract obligation at its source rather than
leaving a schema-valid but unadmittable shape.

## Guarantees and limits

Parsing is strict. UTF-8 is decoded with duplicate keys rejected before
validation, including nested keys and keys that become equal after decoding
escapes. Unknown versions, tables and fields are invalid. Explicit `null`,
non-finite numbers, booleans in integer fields, fractional integers and
malformed UTC timestamps are invalid. Every identifier is checked by its own
namespace and spelling, and prose is single-line, bounded and free of control
characters.

Shape conveys no authority. A declared property is not an admitted rule, which
is why the policy rule is a separate contract. Concrete registry IDs, their
request shapes, methods and the §6.2 safe-method rule for a lead-supplied read
belong to the trusted operation registry and the verifier; this file carries no
grammar for them. Pass contents, digest pinning and revocation belong to
Hallpass integration (§7.1, INV-45). The identity probe names a registered
operation, not a response shape, so its subject selector resolves in the
registry too.

## Operator registry entries

The compiled registry resolves the fixture's references only. An operator
binding an external target extends it with entries declared in the operator
runtime file (`[registry]`, inline or a file outside the inspected tree; see
README, "Declare the target's routes"). The declaration grammar does not
change: an entry `NAME` registers `resource.NAME`, `operation.NAME.read`,
`operation.NAME.create`, `operation.NAME.delete`,
`selector.NAME.response.id` and `selector.NAME.<field>`, and a property names
them like any other reference. The entry's methods, paths and body fields stay
in the binding, never in the declaration, so the declaration remains inert
(INV-36). `scourge init --runtime` refuses a declaration whose references the
extended registry does not resolve, naming the stanza. An entry cannot replace
a compiled resource, a read must be `GET`, and the binding pins the entries
with a digest that the frozen execution plan and every run step carry.

An entry's `alt_reads.NAME` registers `operation.NAME.read.ALT` as another read
route of the same object. A property may name it as its `read`. A
private-object-read lead may also name it as its `read` slot (bn-b9xy), so a
flaw on one route needs no property per route. The declaration grammar does
not change. Only the registry decides which routes are documented for a
resource.

## Evidence and revisit trigger

`just schema-check` validates the example against the schema, checks that
the operator-facing
[`fixtures/target/example/engagement.toml`](../../fixtures/target/example/engagement.toml)
is the same declaration, compares its principals, property names and
`readers`/`writers`/`policy` values against the referee's request map
[`fixtures/target/referee/operations.toml`](../../fixtures/target/referee/operations.toml),
and exercises missing fields, including an omitted `target_version`, invalid
references, reused session labels, executable-shaped content and unknown
versions. The recipe runs inside `just check`.

Reopen this contract when the operational verifier input contract freezes, when
the fixture gains or loses a resource route, or if M1.11's `engagement draft`
needs a field this file cannot express.

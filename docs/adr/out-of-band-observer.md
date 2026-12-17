# The out-of-band observer and `web.ssrf-callback.v1`

**Status** · Proposed 2026-12-14 (bn-2g0, M3.4; this part is bn-1q8k). Implements
[`notes/plan.later.md`](../../notes/plan.later.md) §1.4 and the M3 fixtures of
§7. The oracle stays `contract_only` until its implementation bones close.

## Context

Every shipped oracle reads one observer: the canary in an object the verifier
planted and reads back. M3.4 adds the second observer: a per-run token arrives
at a collector, and only the target could have sent it. Main plan §6.6 says this is
also the first test of an observer abstraction.

The plan lets Teapot's own out-of-band server (`teapot oob serve`) be the
collector if it ships and can run outside the worker boundary. On 2026-12-14
it has not shipped: it is Teapot's M7 (Teapot plan §9.12, crate `teapot-oob`).
The owner offered to have it prioritized.

Plan §1.4 says to build the listener here if Teapot's server has not shipped.
This ADR does not do that. A production listener would be the second copy of a
Teapot surface (main plan §2.1 lists an out-of-band server among the things
Scourge does not build), and the owner can bring Teapot's forward. Scourge
builds everything that does not depend on the listener now.

## Decision

### 1. The collector is behind an interface; Teapot's server is the target

Scourge defines a small collector interface and does not build a production
listener:

- `mint(run, round, purpose) -> Token`: a fresh token and the callback URL that
  carries it. Tokens are 128-bit random, bound to one run and round, and never
  reused.
- `interactions(token, window) -> [Interaction]`: what arrived for the token in
  the window.
- `probe() -> Reachability`: the collector answers, and its callback base
  resolves.

An `Interaction` holds the token, the arrival time, the source address and
port, the protocol (`http` now, `dns` later), the method and path, the request
head and a bounded body, and the retained original bytes with their digest.

Two implementations:

- **Teapot `oob serve`** (production). It needs what section 6 lists.
- **`FixtureCollector`** (tests only). A bounded HTTP/1.1 listener inside the
  verifier process for the length of one run. It is compiled only into test
  builds and the fixture target's harness, and no runtime file can select it.

Until Teapot's server ships, a live `verify` of this class is refused with
`CAPABILITY_UNAVAILABLE` ("no collector is bound"). The oracle, policy,
fixtures and mutation suite still ship and run against the fixture collector.

**Amended 2026-12-15 (bn-2bzi).** The live recipe, the record, the claim
template and the lead wiring wait for Teapot's server, with its binding
(bn-3pt6). Two reasons. Nothing in them can run before the server ships. And
the claim-template schema and its resolution assume a declared property: a
planted object, a read and a cleanup step. A fetch route has none of these, so
the template shape for this class is designed once, together with the recipe,
against the interaction and poll API Teapot actually ships. Until then a lead
of this class is refused as an unregistered class, as it was before M3.4.

**Amended 2026-12-16 (bn-3pt6).** Teapot's server is on Teapot main
(25b14a21b, protocol 2; not released), and it is the production collector:

- Teapot mints the label (§6.3, the second option). A label is 26 lowercase
  base32 characters that encode 128 bits. Scourge spells the same 128 bits as
  its 32-hex `Token`, and a URL check accepts either spelling. So `mint` is
  `mint(round, purpose) -> Callback`: the minted token and Teapot's callback
  URL. The label's purpose text names the run, the round and the flow.
- `interactions` polls with `oob poll --since` and keeps the rows in the
  window. It refuses a poll that reports changed evidence, and fails closed
  on an interaction other than plain HTTP. It reads each interaction's
  original bytes with `oob export` and checks them against the length and
  SHA-256 the poll listed. `probe` is `oob status`: every check passes, and
  the HTTP listener is bound.
- The runtime file's `[oob]` table names the server's API, its pin and the
  file holding the verifier client's secret. `init --runtime` creates the
  `scourge_oob` session with the secret on standard input, sets `oob.server`,
  `oob.pin` and `oob.client`, and probes the collector before it binds.
- The client dials the API under the engine's pass. The pass must list the
  API, or Teapot refuses the call (`port-not-listed`).
- The verifier gate admits the `oob.*` settings by shape only. So the
  collector checks that the project still names the bound server and pin
  before it mints or reads. A project repointed at another server is
  refused.
- Isolation by project (§6.6) holds: a project's poll lists only the labels
  it minted, so a second project with a client of its own cannot read the
  verifier's interactions (the pinned `teapot_oob` test).

**Amended 2026-12-16 (bn-2bzi plan).** The 2026-12-15 amendment's wait is
over: the server is bound (above). The live class is built in five ordered
bones: bn-24uj (template, lead and binding), bn-3qqc (round acquisition),
bn-3cnc (record), bn-ueo7 (status and plan) and bn-1p7v (the live fixture
lane). The decisions they share:

- **Template.** `web-authz/outbound-fetch` template version 1, with oracle
  scope `outbound_fetch`, a value added to the claim-template schema's scope
  enum. Its slots:
  - `actor`: a principal, supplied by the operator or the lead;
  - `fetch`: operator only, the engagement's `[fetch.LABEL]`;
  - `collector`: an observation, the operator's bound collector.

  The recipe is I1 (`probe.actor.first`), K (`probe.collector`), B
  (`fetch.actor.baseline`), S (`fetch.actor.stimulus`) and I2
  (`probe.actor.last`). It ends with a cleanup step that has no effect: a
  fetch plants nothing, and no step of this template carries `plant`. B and
  S carry `mutate`, because they are actions the policy rules on. The retest
  dimensions are S (security property) and B (legitimate path). The controls
  are on K (`OBSERVER_INVALID`), B (`PATH_FETCH`), I2 (`SESSION_DRIFT`) and S
  (`SOURCE_EXCLUDED`).
- **Lead.** `lead add --class web-authz/outbound-fetch --fetch LABEL --slot
  actor=PRINCIPAL`. A lead names a fetch route in place of a property. A run
  with no login (I1 and I2 skipped) waits for a later bone.
- **Refusal.** `verify` and `verify --plan` call `collector::bound` and
  `collector::ready` before any run is declared. With no collector, or one
  that does not answer, the result is `CAPABILITY_UNAVAILABLE`, and nothing is
  declared or sent.
- **K** goes through the verifier's Teapot with the anonymous session. So
  the pass and the scope must cover the collector's callback address as well
  as its API.
- **Window and excluded set.** Each of K, B and S waits a fixed window,
  5000 ms. The excluded set is the source of K's interaction plus the
  runtime `[oob]` table's optional `excluded_sources` list, where the
  operator names the worker's egress.
- **Record.** `scourge.verification.v1` gains an optional `out_of_band`
  block, as `operator_registry_digest` and `part` were added. It holds:
  - the server, and the class of the callback address (loopback, private or
    public);
  - the window and the excluded set;
  - per round, the SHA-256 of each token, and every interaction with its
    token digest, arrival time, source, method, path, truncation and
    original artifact.

  Tokens are stored as digests, like canaries. A record of this class has no
  `exposure`: its status comes from `Policy::allows_fetch` through
  `PositiveStatus::of`.

  As built (bn-3cnc): the record's `property` names the engagement fetch
  route (`id` its label, `digest` its declaration digest). Each round's
  `canaries` hold the token digests, named by flow (`K`, `B`, `S`) and field
  `token`. `out_of_band` holds `server`, `callback_address` (`loopback`,
  `private`, `public`, or `hostname` for a name the verifier did not
  resolve), `window_ms`, and per round the poll window, the excluded set,
  each flow's `sent_at`, the callback URL each of K, B and S carried, and
  every interaction. A callback URL or interaction path writes its token as
  `{token}` or `{label}`, never in clear. Re-evaluation finds each token in
  the retained request or interaction original that carried it and checks
  its digest.

  As built (bn-ueo7): status reads a `true` record of this class through
  `Policy::allows_fetch` (always as an authenticated actor; a run with no
  login waits for a later bone), never an exposure; a record of this class
  that names an exposure is an integrity failure. `verify --plan` shows
  `declared_fetchers` and `fetch_status` in place of the exposure
  `policy_ceiling`. Live admission sizes the run as for a property, by a
  Teapot dry run of one macro: `init` installs `fetch-NAME` for each registry
  fetch route (never sent), and the actor's session dry-runs it. A route the
  bound registry does not declare blocks the plan with
  `CAPABILITY_UNAVAILABLE`. Retest stays refused (`ORACLE_UNAVAILABLE`)
  before any run is declared.

  As built (bn-1p7v): `just operator-runtime-check` runs an `--outbound`
  lane against the pinned Teapot's `oob serve` on loopback. With the
  fixture's `outbound_fetch` flaw armed, verify is `true` and verified (the
  fixture fetches from 127.0.0.2; `excluded_sources` lists 127.0.0.1); fixed,
  it is `false`. A claim carries only the operator principal bindings its
  template declares, so a runtime that binds `owner` can still verify this
  class.

### 2. The first class is server-side request forgery with a callback

Claim class `web-authz/outbound-fetch`, oracle `web.ssrf-callback.v1`. The
proposition: a request from the acting principal that carries an
attacker-chosen URL makes the target send a request to that URL.

Blind injection with a callback waits for a second template on the same
observer. It needs a payload grammar per sink; this class needs only a URL
field.

### 3. Engagement and registry vocabulary

The operator's registry (the runtime file's `[registry]` table, or the file
that table names) may declare fetch routes:

```toml
[registry.fetches.webhook-test]
method = "POST"
path = "/api/webhooks/test"          # a fixed path: no {id}, no {actor.NAME}
body = "json"                        # json (default), form or query
url_field = "url"                    # the field, or query parameter, that carries the URL
benign = "https://scourge-baseline.invalid/"   # the baseline value (flow B)
extra = { kind = "ping" }            # constant fields the request always sends
```

A json or form fetch is sent with `POST`, `PUT` or `PATCH`. A query fetch is
sent with `GET` or `POST`. `benign` is an `http` or `https` URL. A fetch route
is part of the registry's digest only when it is declared, so a registry with
none keeps the digest it had.

A fetch route is not a property: it has no object to plant, read or remove.
The engagement names it in its own table, with who may make the target fetch
a URL of their choice:

```toml
[fetch.webhook_test]
operation = "operation.webhook-test.fetch"
fetchers = "none"                    # none | authenticated | public
policy = "..."
```

`fetchers` is a new audience, apart from `readers` and `writers`, because
owner and group mean nothing for an outbound request. `none` admits nobody.
`authenticated` admits a run as any principal and refuses a run with no
login. `public` admits every run. If `fetchers` is unset, no policy rule
applies, so a `true` result is `conditional`, as for the other classes. An
admitted `true` result is `refuted` and a refused one is `verified`
(`Policy::allows_fetch`, `PositiveStatus::of`). Binding refuses an engagement
fetch whose operation names no registry fetch route, with
`CAPABILITY_UNAVAILABLE` at `engagement.fetch.LABEL.operation`.
`engagement draft` writes a `[fetch.LABEL]` stanza, with `fetchers` unset,
for each registry fetch route the capture saw.

This version does not model destination classes (internal against external).
The record names the class of the collector's address (loopback, private or
public), so a reviewer sees what was reached. That limit is a known miss.

### 4. Flows and controls

Each round mints three fresh tokens: Tb, Ts and the probe token Tk.

| Flow | Principal | Action | Alternative ruled out | Invalid result |
| --- | --- | --- | --- | --- |
| I1 | actor | identity probe (skipped for no login) | an unusable credential | `SESSION_DRIFT` at I2 |
| K | verifier | send one request to the callback URL of Tk through the instrument | a dead or misrouted collector | `OBSERVER_INVALID` |
| B | actor | send the fetch route with the registry's `benign` value in `url_field` and the callback URL of Tb in an ignored query parameter; wait the window | a proxy, scanner or link unfurler on the path that fetches every URL it sees | `PATH_FETCH` |
| S | actor | send the fetch route with the callback URL of Ts in `url_field`; wait the window | none (the stimulus) | none |
| I2 | actor | repeat the identity probe | a session switch or expiry | `SESSION_DRIFT` |

K does two things. It proves the observer works, and it gives the source
address of the verifier's own egress through the instrument. That address,
the worker's known egress and every operator-listed `excluded_sources` entry
form the round's excluded set.

The round is `true` only when all of these hold:

- the Tk interaction arrived;
- no Tb interaction arrived;
- at least one S interaction carries Ts, arrives after S was sent and within
  the window, and comes from a source outside the excluded set.

It is `false` only when Tk arrived, no Tb interaction arrived, and no
interaction carries Ts. An interaction that carries Ts only from excluded
sources is `SOURCE_EXCLUDED` (invalid). It is the verifier's or the worker's
own request, not the target's. An interaction that carries a token from
another run or round never counts, and the record lists it as foreign.

The tokens are fresh, so only a party that saw S can send Ts. The controls
cover the parties that could see S other than the target: the path (B), the
verifier and the worker (the excluded set), and an earlier run (the token
check). A redirect the target follows still carries Ts and counts. The response to
S is never evidence: a target that echoes the URL without fetching it is
`false`. The record keeps the original bytes of each interaction.

When more than one invalid reason applies, the first in this order is
reported: `OBSERVER_INVALID`, `PATH_FETCH`, `SESSION_DRIFT`,
`SOURCE_EXCLUDED`, `EVIDENCE_INCOMPLETE`. `EVIDENCE_INCOMPLETE` means a
required flow or interaction is missing, truncated, undecodable within
limits, or has no retained original bytes.

### 5. Custody and the badge

In isolated custody the worker never sees Ts. Ts exists only in the
verifier's stimulus, which goes through the verifier's Teapot project, and the
worker cannot read that project.

In shared custody the worker can read Ts from the instrument's store and call
the collector itself from an address the excluded set may not hold. A finding
from a shared-custody record therefore carries the caveat
`token_readable_by_worker` on its badge. A third-party report does not count
it (the existing `qualifies` rule in `verification/status.rs`).

An unreachable collector, or an unbound one, is `CAPABILITY_UNAVAILABLE`
before any traffic. It is never a negative. A `false` result still has a
known miss: a target that cannot route to the collector's address. The
record says which address the target was given.

### 6. What Scourge needs from `teapot oob serve`

1. It runs as its own process, outside the worker's network namespace, and
   binds an address the operator provisions.
2. HTTP first, DNS later. A token can be carried in the path or in a
   subdomain.
3. Scourge mints the token and Teapot accepts any token of the documented
   shape, or Teapot mints the token and returns the callback URL. Either is
   fine if it is stated.
4. Each interaction records the token, the arrival time (UTC, sub-second),
   the source address and port, the protocol, the request head, a bounded
   body, and the raw bytes with their SHA-256.
5. A poll API by token and by time window, through the engine socket.
6. Isolation by project: the verifier's project reads its own interactions,
   and the worker's exploration project cannot read them. This keeps
   isolated custody intact.
7. The raw bytes can be exported, so Scourge's evidence store retains the
   originals that the record cites (byte-exact, digest-stable).
8. A health probe that says whether the listener is bound and on which
   address.

Teapot main 25b14a21b gives all eight (2026-12-16). It answers them with
`oob serve` (1), HTTP, HTTPS and DNS listeners with the label in the path or
a subdomain (2), labels Teapot mints (3), `oob poll --label` and `--since`
(5), clients by project (6), `oob export` (7) and `oob status` (8).

### 7. Numbered mutation checks

| Check | Check removed by the mutant | Killing fixture |
| --- | --- | --- |
| SSRF-01 | the Tk interaction must arrive before a round can decide | a dead collector |
| SSRF-02 | no Tb interaction may arrive | a front that fetches every URL in a request |
| SSRF-03 | an S interaction must carry this round's Ts | a replayed token from an earlier run |
| SSRF-04 | the source must be outside the excluded set | a worker-generated callback |
| SSRF-05 | the interaction must arrive after S was sent and in the window | a collector that reports a Ts interaction dated before S |
| SSRF-06 | I2 must match I1 | a session switch |
| SSRF-07 | a reflected URL with no outbound request is `false`, never `true` | a target that echoes the URL |
| SSRF-08 | every interaction's original bytes are retained and named | a truncated interaction |

The machine contract is
[`docs/contracts/out-of-band-oracle.v1.json`](../contracts/out-of-band-oracle.v1.json).
It is a new file, so the frozen
[`oracle-specifications.v1.json`](../contracts/oracle-specifications.v1.json)
does not change. It was `proposed` until M3.4e qualified it; it is `frozen`
(bn-kcp6): every numbered check is killed by its named fixture, the guide is
[`docs/oracles/web.ssrf-callback.v1.md`](../oracles/web.ssrf-callback.v1.md),
and a shared-custody finding carries the `token_readable_by_worker` caveat
in `finding_caveats`.

### 8. Bones

| Bone | Scope |
| --- | --- |
| M3.4a, bn-1q8k (this ADR) | the design, the oracle contract entry as `contract_only`, the Teapot requirements |
| M3.4b, bn-15gy | the collector interface, the fixture collector, the runtime binding and the reachability check (`CAPABILITY_UNAVAILABLE`) |
| M3.4c, bn-1qr6 | the registry `fetch` route, the property `fetch` and `fetchers` fields, and policy |
| M3.4d, bn-3iso | the recipe, the oracle, the record and the fixture target's fetch endpoint (vulnerable and fixed builds, a distinct source address), split into: |
| M3.4d1, bn-1jdm | the pure evaluator over saved observations (`verification/ssrf_callback`), its registration pinned to the contract file, and SSRF-01..08 as mutation units with a killing fixture each |
| M3.4d2, bn-2exd | the fixture target's fetch endpoint |
| M3.4d3, bn-2bzi | the live recipe, the record, the claim class and template, the refusal and the status wiring; blocked by bn-3pt6 (§1, amended) |
| M3.4e, bn-kcp6 | the §7 fixtures, the mutation suite, the shared-custody badge caveat and `docs/oracles/web.ssrf-callback.v1.md` |
| M3.4f, bn-3pt6 | the Teapot `oob serve` binding (§1, amended 2026-12-16) |

## Consequences

- No production listener is built in Scourge. Live verification of this class
  waits on Teapot's server, and says so.
- The observer abstraction is the collector interface above. The canary
  observer stays concrete code; it is not refactored behind the interface
  until a third observer needs it.
- The fixture target reaches the fixture collector from a different loopback
  address (127.0.0.2), so the source control is exercised without a
  container.

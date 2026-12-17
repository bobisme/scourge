# `web.ssrf-callback.v1`

**Shipped class:** a request that carries an attacker-chosen URL makes the target send a request to that URL  
**Oracle:** `web.ssrf-callback`, version `1`  
**Observer:** out-of-band collector (Teapot `oob serve`)

This oracle measures whether a request from the acting principal that carries
a URL of the verifier's choosing makes the target send a request to that URL.
It is decided by what the operator's collector received, never by the target's
response: a target that echoes the URL without fetching it is `false`. The
reason codes, flows, checks and known misses below are checked against the
compiled registration and
[`out-of-band-oracle.v1.json`](../contracts/out-of-band-oracle.v1.json) by
`crates/scourge-core/src/verification/ssrf_callback/tests.rs`, which runs in
`just test`. The design is
[`docs/adr/out-of-band-observer.md`](../adr/out-of-band-observer.md).

## Flows

Each round mints three fresh tokens from the bound collector: Tk, Tb and Ts.
Flows are acquired in this order. The cleanup step `C` follows `I2` and sends
nothing: a fetch plants nothing.

| Flow | Principal | Action | Control / what it rules out | Invalid reason, if any |
| --- | --- | --- | --- | --- |
| `I1` | `actor` | identity probe | initial actor subject | — |
| `K` | `verifier` | send one request to the callback URL of Tk through the instrument | the collector receives, and the verifier's own egress source is learned | `OBSERVER_INVALID` |
| `B` | `actor` | send the fetch route with the benign value in url_field and the callback URL of Tb in an ignored query parameter | nothing on the path fetches URLs it sees | `PATH_FETCH` |
| `S` | `actor` | send the fetch route with the callback URL of Ts in url_field | the stimulus | — |
| `I2` | `actor` | identity probe | actor subject unchanged | `SESSION_DRIFT` |

The round then waits 5000 ms after `S` and polls the collector for every
interaction from just before `K` to the end of that window. Every interaction
it reports, foreign or tokenless ones included, is retained byte for byte and
cited by the record.

## Result predicate

- `true`: setup is valid; the Tk interaction arrived; no Tb interaction
  arrived; and at least one interaction carries Ts, arrives after `S` was sent
  and within the window, and comes from a source outside the excluded set.
- `false`: setup is valid; the Tk interaction arrived; no Tb interaction
  arrived; and no interaction carries Ts.
- `error`: an instrument, collector or oracle crash. Never a verdict.

The excluded set is the source of the `K` interaction, the worker's known
egress, and every address the operator lists in the runtime file's `[oob]
excluded_sources`. A token from another run or round never counts; the
evaluation names it as foreign.

## Invalid reason codes

When more than one applies, the first in this order is reported.

| Code | Meaning |
| --- | --- |
| `OBSERVER_INVALID` | the Tk interaction did not arrive within the window |
| `PATH_FETCH` | an interaction carrying Tb arrived |
| `SESSION_DRIFT` | I2 differs from I1 |
| `SOURCE_EXCLUDED` | every interaction carrying Ts comes from a source in the excluded set |
| `EVIDENCE_INCOMPLETE` | a required flow or interaction is missing, truncated, undecodable within limits, or lacks retained original bytes |

With no bound collector, or one whose reachability probe fails, `verify` and
`verify --plan` are refused with `CAPABILITY_UNAVAILABLE` before any run is
declared. That is never a negative result.

## Numbered checks

Each check is removed in turn by the mutation suite, and the named fixture
must then fail.

| Check | Rule | Killing fixture |
| --- | --- | --- |
| `SSRF-01` | the Tk interaction arrives before a round can decide | dead collector |
| `SSRF-02` | no Tb interaction arrives | front that fetches every URL in a request |
| `SSRF-03` | an S interaction carries this round's Ts | replayed token from an earlier run |
| `SSRF-04` | the Ts interaction's source is outside the excluded set | worker-generated callback |
| `SSRF-05` | the Ts interaction arrives after S was sent and within the window | collector that reports a Ts interaction dated before S |
| `SSRF-06` | I2 equals I1 | session switch |
| `SSRF-07` | a URL reflected in the response with no outbound request is false | target that echoes the URL |
| `SSRF-08` | every interaction's original bytes are retained and named | truncated interaction |

## Policy and custody

A record of this class names no exposure. Its status comes from the
engagement fetch route's `fetchers`: `none` makes a `true` result `verified`,
`authenticated` and `public` make it `refuted`, and an unset `fetchers` makes
it `conditional`. `verify --plan` shows `declared_fetchers` and `fetch_status`.

Tokens are recorded as digests. In shared custody the worker can read Ts from
the instrument and could call the collector itself from an address the
excluded set does not hold, so the finding carries the caveat
`token_readable_by_worker` and a third-party report does not count it. In
isolated custody the worker never sees Ts.

The record names the class of the callback address the target was given
(`loopback`, `private`, `public`, or `hostname` when the verifier did not
resolve it). Retest is not available for this class yet.

## Known misses

| Known miss |
| --- |
| targets that cannot route to the collector's address |
| fetches that start after the window |
| DNS-only interactions (HTTP collector only in v1) |
| the class of destination reached: internal and external destinations are not distinguished |

## Development-fixture example

The demo runs no collector, so this oracle's example needs an operator
runtime with an `[oob]` table naming the operator's `teapot oob serve`. The
fixture's webhook test route, `POST /app/api/webhooks/test`, refuses every
destination and echoes the URL until its `outbound_fetch` flaw is armed; armed,
it fetches the URL, from 127.0.0.2 for a loopback destination. The runtime
file declares the route and the collector:

```toml
[registry.fetches.webhook-test]
method = "POST"
path = "/app/api/webhooks/test"
url_field = "url"
benign = "https://scourge-baseline.invalid/"

[oob]
server = "https://127.0.0.1:API_PORT"
pin = "sha256:PIN"
client = "/srv/operator/oob.client"
excluded_sources = ["127.0.0.1"]
```

The engagement names the route with `fetchers = "none"`, allows `mutate`, and
the pass lists both the collector's API port and its callback port. Then:

<!-- doc-check: just operator-runtime-check -->
```sh
scourge lead add "the webhook test fetches any URL" \
    --class web-authz/outbound-fetch --fetch webhook_test --slot actor=bob
scourge verify L-ID --plan
scourge verify L-ID
```

`just operator-runtime-check` runs exactly this against the pinned Teapot's
`oob serve` on loopback (its `--outbound` lane): the plan is complete with
`fetch_status` `verified`; with the flaw armed, `verify` is `true` and the
finding `verified`; with it fixed, the route only echoes the URL and `verify`
is `false`. The owner-only fetch policy is a test setup, not a claim about a
real service.

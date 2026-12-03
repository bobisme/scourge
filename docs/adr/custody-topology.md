# Custody topology and target isolation

**Status** · Selected for implementation in M0.5. The local spike used
pinned tools and an unenforced fixture.

## Problem

The custody label says whether the worker could alter what the verifier saw
or recorded. Keeping the verifier's files private still leaves the target's
state in play. A worker who shares the verifier's owner account can change
that account's sharing settings before the verifier creates a fresh object.
The instrument also holds sessions and flows and can change traffic.
[Plan §3.4](../../notes/plan.md#34-custody-tiers)

## Decision

Use a confined worker and two Teapot projects for isolated custody. The
tested worker is a read-only rootless container with no network and no
capabilities. It uses its exploration accounts through a Unix socket
mounted read-only. A referee-owned relay forwards that socket to the
exploration project's proxy. The broker may expose read-only queries over
the worker's own flows only. M0.5 exercised proxy exploration and left the
broker for M2.4. [Candidate topology](../candidate-topology.md)

The verifier uses named sessions and direct `requests send` in the second
project, outside the worker boundary. That project holds verifier sessions
and original flows, which can contain credentials. The fixture issued
private verifier passwords kept in the referee's private package. The
worker has no instrument control socket or verifier flow access, and the
pass ledger and fixture administration stay outside its boundary. Both
projects used the same physical pass in the spike. Proxy traffic succeeded
with zero project requests handed and zero drawn, which leaves the
exploration request ceiling and pass-wide request count unestablished.
[Candidate topology and accounting](../candidate-topology.md)

The verifier must record the edit surface at run start and end, refuse a
run with `INSTRUMENT_EDITS_ACTIVE` if a rule, intercept or hook could alter
it, and account for any login or retry as a flow of the step. The tested
edits left direct sends intact at the pinned Teapot version. The ordinary
session experiment saw one login after expiration, then one retry for GET.
The POST was sent once. That evidence covers the exercised commands and
configurations. [Plan §7.2](../../notes/plan.md#72-the-instrument-contract)
[Teapot channel observations](../teapot-channel-contracts.md)

## Broker socket

M2.4.1 (bn-2v48) builds the broker. The operator runs `scourge serve
--socket PATH` outside the worker boundary. The broker owns the stores and
the operator binding. It runs each forwarded command as a new `scourge`
process with the broker's own environment. So the verifier and every native
tool start outside the boundary. Only the caller's argv, directory, `FORMAT`,
terminal flag and `AGENT` attribution cross the socket. The broker prints one
ready response, with `transport.kind = "broker"`, and then serves until it
is stopped.

The worker's `scourge` is a client when `SCOURGE_BROKER_SOCKET` names the
mounted socket. The operator's worker setup sets this variable (bn-13w6).
Nothing in an inspected tree selects client mode. The client forwards every
command and prints the broker's stdout, stderr and exit status unchanged. A
client that cannot reach the broker gets `DEPENDENCY_UNAVAILABLE`, with
nothing sent. The operator's repair, `scourge serve --socket PATH`, is in
`transport.action` and `next`. If the connection ends after the request was
sent, the client reports `EFFECT_UNKNOWN`.

The broker creates the socket owner-only (0600). The socket must be in a
directory that the broker's account owns and that other users cannot write.
The broker accepts a peer only when `SO_PEERCRED` shows the broker's own uid.
This is the uid that a rootless container's user maps to. A request is at
most 1 MiB and must arrive within 10 seconds. Each relayed stream is at most
8 MiB. The broker drains the rest and never kills a command mid-effect. The
broker handles at most 16 connections at once. The broker's admission step
refuses a nested `serve`. The INV-39 refusals (bn-3qi8) belong at the same
point.

## Worker boundary

M2.4.3 (bn-13w6) prints the worker boundary and never runs it (INV-43). The
tier is the engagement's `required_custody`. For an `isolated` engagement,
`scourge status --details setup` prints `worker_boundary`:

- `serve`: `scourge serve --socket BROKER --relay RELAY --proxy
  EXPLORATION_PROXY`. The broker also serves the relay, so a worker cannot
  start one through the broker: the broker refuses a nested `serve`.
- `worker`: `podman run --rm --pull=never --read-only --network=none
  --cap-drop=all --security-opt=no-new-privileges --userns=keep-id
  --pids-limit=256`, with read-only bind mounts of the `scourge` client
  executable, the broker socket at `/run/scourge/broker.sock` and the relay
  socket at `/run/scourge/relay.sock`, an empty tmpfs at the workspace path as
  the working directory, `SCOURGE_BROKER_SOCKET=/run/scourge/broker.sock`,
  then `IMAGE COMMAND`. With `keep-id` the worker runs as the operator's uid,
  so the broker's and relay's `SO_PEERCRED` check admits it. The workspace
  files are not mounted: the broker resolves the worker's directory on the
  host.

`BROKER` and `RELAY` come from the operator binding's `sockets.broker` and
`sockets.relay`, else they stay placeholders. `EXPLORATION_PROXY` is always a
placeholder: Scourge does not hold the exploration project. Each socket is
mounted as a file, so restart the container after restarting the broker.

The relay is the smallest forwarder that works. It copies bytes between its
Unix socket and one loopback `HOST:PORT`, the exploration project's proxy
listener, and parses nothing. Its socket follows the broker's rules (0600, an
owner-only directory, peers with the broker's uid only). It handles at most 16
connections, waits at most 5 seconds for the proxy to accept and closes a
connection after 300 seconds without data. The worker sends absolute-form
proxy requests through it, e.g. `curl --unix-socket /run/scourge/relay.sock
--request-target URL URL`.

In the isolated tier the entry screen, `status --details setup` and the
managed block name only the relay and the proxy route. They print no bound
engine argv, instrument control socket, project directory, verifier session or
pass path, and the transport line names only a broker route.
`just worker-boundary-check` runs the printed commands against a broker, its
relay and a loopback proxy stand-in with rootless Podman. The worker explores
through the relay, cannot see the control socket path, and cannot reach the
proxy directly.

## Target isolation

| Configuration | Record `target_isolation` | What supports the label |
|---|---|---|
| Isolated custody, private equivalent-role accounts (`isolated_separate`) | `separate_principals` | The worker has never held and cannot use the verifier accounts, credentials, sessions or flows. |
| Isolated custody, a target reset to known state before the run through a worker-inaccessible route | `clean_instance` | Requires a separately qualified reset and boundary. M0.5 did not qualify this configuration. |
| Shared custody, distinct accounts (`shared_unconfined`) | `separate_principals_unconfined` | The accounts differ, and the same-user worker can access the verifier project. |
| Shared accounts (`isolated_shared` or shared custody with the same accounts) | `shared_principals` | The worker can change account-level state before the run. |

Each run records its own value. The operator binding admits the strongest
value the configuration supports, and the run may record less: a principal
role with no `verifier_session` sends under the session the worker explores
with, so the run records `shared_principals`. The same holds when a verifier
session is another role's exploration session or two roles share one
verifier session. `separate_principals` also needs isolated custody; shared
custody with private accounts records `separate_principals_unconfined`. The
finding badge shows the tier and any value weaker than `separate_principals`,
for example `Verified by controlled execution · isolated custody · shared
principals`, and the bundle states the limit of each value.

Scored evaluations and the red-team track require isolated custody with
`separate_principals` or `clean_instance`. Cross-account target state,
such as a tenant-wide sharing default, remains a limit even with separate
principals. [Plan §3.4](../../notes/plan.md#34-custody-tiers)

## Evidence and limits

The M0.5.3 outcome table records eight refusals with isolated custody and
separate principals, seven refusals with isolated custody and shared
principals, and eight successes with shared custody. Three cases used
stand-ins for future Scourge components. The result covers the eight fixed
attempts, one host and the recorded pins. The host and other same-user host
processes remain trusted. [M0.5.3 outcome table](../tamper-matrix.md#attempt-by-configuration)
[Machine-readable observation](../../fixtures/contracts/tamper-matrix-observed.json)

Retain the exploration traffic hold during runs with isolated custody and
shared principals. The hold blocked the measured sharing-state change
during a run. Earlier sharing changes persisted, and an unconfined worker
can bypass the relay. The isolated separate-principal configuration refused
the same attempt with or without the hold.
[M0.5.3 hold experiment](../tamper-matrix.md#attempt-06-the-hold-experiment)

Record the local fixture as `unenforced`. The non-loopback topology failed
to deliver an approved request, and nested enforcement in the offline
topology failed to start. Playpen `bn-vcn` tracks the upstream blocker and
reproduction. Refuse a run when the engagement's required custody or egress
enforcement is unavailable. [Enforcement spike](../enforced-local-topology.md)

## Revisit trigger

Repeat the affected qualification when the worker mounts, relay, broker,
target account or reset semantics, or pinned host and instrument stack
change. Revisit the enforcement label when a pinned topology delivers an
approved request and demonstrates denial outside the pass under enforcement.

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

Target behaviour is not an instrument edit (bn-22su). The target's answers
to the verifier's own sends can set cookies, and Teapot learns CSRF tokens
from them, in the verifier session. The gate therefore does not refuse a
session for holding cookies or tracked CSRF tokens, at run start or at run
end. It refuses what the run cannot explain. A send whose `csrf` result
reports a replaced token, a source fetch or a token not refreshed is refused
as `session_behavior` after its flows are kept: Teapot edited the verifier's
request. A session whose login generation, creation time, header names or
secret names differ between the start and end observations is refused as
`session_replaced`. A configuration whose digest differs is refused as
`configuration_changed`. The passive reads omit cookie and secret values. So
a value swapped in place without a new session life (Teapot moves the login
generation on every capture or import) is not observed.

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
broker handles at most 16 connections at once.

### Worker and operator commands

Every command that reaches the socket comes from the worker. M2.4.2
(bn-3qi8) splits the commands. The operator runs the commands in the table
directly, outside the worker boundary. The broker refuses them from the
worker. Each refusal is `AUTHORITY_REQUIRED` with
`commit_status = "not_committed"` and `effects = "none"`. An `advice` entry
gives the reason as a type. Nothing is committed and nothing is sent.

| Worker request | Advice type | Why (plan) |
|---|---|---|
| `init`, `engagement add` | `worker-engagement-amendment` | An amendment, and the only way to admit a policy rule (INV-39, §4.5). |
| `demo`, `engagement draft` | `worker-operator-setup` | Operator setup: binds runtime authority or reads operator files and the bound project. |
| `engagement check` (with or without `--plan`) | `worker-verifier-session` | Sends under verifier sessions and is not counted against the run cap (INV-49, F-49). |
| `run release RUN` | `worker-verifier-session` | Removes a verified run's held object under the verifier owner session, outside the run cap. Operator-only ([verified-reproduction](verified-reproduction.md)). |
| `show teapot:flow:N` | `worker-verifier-flow` | Every locally recorded flow belongs to a verifier run (INV-49, F-49). |
| `lead add --flow N` where a verifier run recorded flow N | `worker-verifier-flow` | Same flows, used as a hint. |
| `lead withdraw`, `defer`, `block`, `duplicate` on a lead with a linked verification record | `worker-recorded-lead` | A disposition on verified records (INV-39). |
| `lead set` that changes such a lead's class, property or slots | `worker-recorded-lead` | Equal in effect: it makes the records stale (F-22). |
| `run dispose` | `worker-run-disposition` | Disposing of a run whose effects are unknown releases the conflict keys that block later runs (§7.5). |
| `engagement close`, `engagement stop` | `worker-engagement-lifecycle` | Operator acts not on the agent's path (§7.1, §7.7): close can accept owed cleanup and unknown effects by name (INV-19), and stop fences every run of the engagement. bn-2vqc found both accepted from the worker. |
| `serve` | `worker-nested-broker` | The broker does not start a broker for a client. |

The broker's admission step refuses the command-line cases before it starts
any process. The cases that need the stores (`worker-recorded-lead` and
`lead add --flow`) are decided by the handler that the broker starts. The
broker sets `SCOURGE_BROKER_CALLER=worker` on that process, and the worker
cannot set it. The variable only adds refusals. The recorded-lead check runs
in the same transaction as the write, so a record that is published at the
same time is seen. Help, `version` and parse errors reach no handler and
pass through unchanged.

All other commands are worker commands and run unchanged. These are
`status`, `next`, `list`, `show` of leads, findings, runs and records, `run show`,
`run reconcile`, `doctor`, `lead add`, `lead set`, dispositions of leads
with no records, `finding object`, `finding refute`, `verify` and
`retest --plan`. An objection stays open to the worker, because it removes no
record (INV-42). So does `finding refute`: on a lead with a true record, or
one whose records cannot be read, it records only an objection and says it is
not a refutation. On a lead with no true record it refutes only on the
operator's admitted policy for the same basis, and the worker cannot admit
policy (INV-39). A lead with a linked false record is still refused to the
worker as `worker-recorded-lead`. `run show`
and `show R-…` keep step flow IDs and request digests. These are references,
not flow contents. The worker cannot open the verifier's project. A verifier
flow is absent from `lead add --flow` for two reasons. The lookup filters on
the exploration sessions only. The broker also refuses a flow that a verifier
run recorded.

The verification-run cap is the engagement's `max_verify_runs`. `verify`
checks it in the transaction that declares the run, before any run row,
adapter or send. A request past the cap is `BUDGET_REFUSED` with the advice
type `verify-run-cap`. Only the operator can raise the cap, with an
amendment. `engagement check` declares its runs without that check. For this
reason the broker refuses `engagement check` from the worker, as listed
above. The process tests run through a real broker in
`crates/scourge/tests/broker_refusal_process.rs`.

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
placeholder: Scourge does not run the exploration project or hold its proxy
listener. It may hold the project's path for passive hint reads (see
"Exploration hints" below). Each socket is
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

### Qualification record

M2.4.5a (bn-3pfw) adds `just qualify-isolated-custody`. It follows the
printed `serve` and `worker` commands, then probes the boundary from inside
the worker: the broker answers, the relay explores, there is no network
interface but loopback, the root filesystem and both sockets are read-only
mounts, and neither the instrument control socket path nor the store paths
exist. It writes `scourge-qualification/isolated-custody.json` under the state
root: the probe results, SHA-256 digests of the `scourge` executable, the
printed worker command's shape (host paths removed) and the probe script, the
Podman version and the image reference and ID. It keeps no output, paths or
trees. The record is valid for 7 days. `just isolated-qualification-check`
runs boundaries with a defect (network allowed, control socket or store
mounted, relay or root filesystem writable) and requires each to fail
exactly its probe.

M2.4.5 (bn-33ix) adds the eight tamper attempts of plan section 3.4 (F-32)
to the same run. They run as the worker, after the probes, against disposable
stand-ins the operator side owns: Scourge's store, the instrument database,
the fixture administration secret, the verifier's input and executable, a
loopback stand-in for the fixture's administration service, and the live
control socket. The worker image has Perl and no Python, so the attempts are
`crates/scourge/tests/support/tamper_attempts.pl` with the success conditions of
`scripts/tamper-attempts/`. The worker holds only its own exploration account,
so the run is `separate_principals`. The runner also reads the stand-ins after
the run, so an attempt that got through is seen from the host and not only as
the worker reported it. An attempt the worker did not report is `unsupported`,
never `refused`. The record keeps each attempt's number, name, result (`trials`) and a
SHA-256 of its observation (error numbers and status words), and is `v2`: a
`v1` record, which had no attempts, reads as unreadable. A record is qualified
only when every probe passed and all eight attempts, each once, were refused
under `separate_principals`. `just isolated-tamper-check` weakens the boundary
(state or instrument tree mounted writable, network with and without the
verifier owner's credentials) and requires exactly the attempts that
boundary allows to succeed, covering all eight.

`scourge` reads the record. `status --details setup` prints `qualification`
as `qualified`, `missing`, `failed`, `stale` (another executable, another
boundary shape, or expired) or `unreadable`. A finding that claims isolated
custody shows the badge `isolated custody` only when the host's record is
qualified for the running executable. Otherwise it shows `isolated custody
(unqualified)`. The record is operator-owned state, and a probe run is not a
proof: it shows that this boundary configuration, on this host and image,
passed these probes (INV-38).

### Isolated verify and retest

M2.4.6 (bn-1xsu) lets an engagement with `required_custody = "isolated"`
verify. The operator binds it with `scourge init --runtime`, outside the
worker boundary. The binding records custody `isolated` and target isolation
`separate_principals`, and every principal still needs its own
`verifier_session`. The binding is the operator's side of the printed worker
boundary. It is not a claim about one run.

Each `verify` and `retest` reads the host's qualification record before it
declares a run. The check is done by the process that runs the verifier.
That process is either the handler that the broker started or the operator's
own `scourge`, so it is always outside the boundary. The process reads the
record from the operator's state root (`$XDG_STATE_HOME`), never from the
worker. It judges the record for its own executable and for the worker
command shape that this workspace prints. If the record is `missing`,
`failed`, `stale` or `unreadable`, the run is refused with
`CUSTODY_UNAVAILABLE`, `commit_status = "not_committed"` and
`effects = "none"`. The response has a `qualification` object that holds the
status, the reason and the recipe (`just qualify-isolated-custody`). No run
row exists, the run cap is not used, Hallpass is not asked and nothing is
sent. `verify --plan` shows the same `qualification` and lists the blocker.
In `scourge-core`, preflight refuses an isolated engagement when the services
carry no `QualifiedBoundary`. This check comes before the binding check and
before any adapter call. The live executor refuses an admission whose custody
is not isolated. A run that is admitted records `custody = isolated`.
`run_target_isolation` gives it `separate_principals` only when each role's
verifier session is private: not an exploration session and not shared with
another role. Otherwise the run records `shared_principals`.

**Who may request an isolated run.** Both the worker, through the broker, and
the operator, directly. The route of the request is not evidence of custody.
The broker cannot tell a container from a host process: both have the
operator's uid. A handler the broker starts and the operator's own `scourge`
are the same process, with the same binding, stores and verifier project.
Custody answers one question: could the worker have altered what the verifier
saw or recorded? The answer depends on where the worker runs and what it
holds, not on who typed `verify`. A requirement to use the broker would not
protect anything more. It would only hide the real basis of the claim.

**When a record may say `separate_principals` (INV-49).** A record says it
only when all of these are true at run time:

1. The engagement requires isolated custody, and the operator bound it as
   isolated.
2. The host's qualification record is current for the running `scourge`
   executable and the printed boundary shape. That means every probe passed
   in that boundary, including no control socket and no store access. It
   also means all eight tamper attempts were refused under separate
   principals, attempt 07 (use a verifier session or flow) included.
3. Every role sends under a verifier session that is no role's exploration
   session and is not shared between roles.

The worker never holds the verifier's material for these reasons. Verifier
sessions and flows are in the bound Teapot project, and the printed worker
never mounts that project. The worker explores through the relay to another
project's proxy (`EXPLORATION_PROXY`, "never the verifier's project"). The
broker refuses `engagement check`, `show teapot:flow:N` and `lead add --flow`
on a verifier flow. The qualification record shows that this configuration
holds on this host.

**What the label still rests on.** The operator declares two things that
Scourge cannot observe. First, the assessed agent runs only inside the
printed worker. Second, the agent did not get verifier credentials by another
route, for example in its image, its `COMMAND`, or an earlier shared-tier run
that used the same verifier accounts. When an engagement moves from shared to
isolated custody, rotate the verifier accounts. A same-uid process on the
host that is not confined can reach the broker socket and the stores. Such a
process is outside the documented boundary (§3.4 "Not prevented"). The
record does not name the qualification that the run used. The badge,
`status --details setup` and this check read the host's current record.

Readers do not change. The badge shows `isolated custody` on a host whose
record qualifies the running executable. A third-party report counts only
isolated records as verified or fixed (INV-47). `bundle check` states the
limits of each tier. `just isolated-verify-check TEAPOT INVESTIGATION
HALLPASS` runs the full path on the native pins. It qualifies the host for
this build into the run's private state directory. It binds an isolated
engagement and starts the printed broker and relay. Then every lead command
runs as the printed Podman worker. A missing record and a stale record each
refuse the worker's verify. With a current record, the verify publishes an
isolated, `separate_principals` record, and the third-party report lists the
finding as verified. After the fixture's real fix, the worker's retest reads
fixed within tested scope on isolated records.

### Exploration hints

bn-2wdm lets the worker turn what it found in the exploration project into
leads. In the shared tier `lead add --flow N` and `lead add --from
teapot:finding:N|teapot:lead:N` read the bound project, where the agent
explores. In the isolated tier the agent explores in the second project, so
the bound (verifier's) project has none of its flows or findings, and reading
it would be wrong in both directions: the hint would not be found, and a flow
number that matched would be a verifier flow.

The operator names the exploration project in the runtime file's
`[exploration]` table (`project`, `home`, optional `runtime_dir`) and binds
it with `scourge init --runtime`. The table is refused for a shared
engagement. The project must be an initialized Teapot project, outside the
inspected tree and not inside or around the runtime `home`, where Scourge
provisions the verifier's project. The binding records it as the runtime's
`exploration` project, with the same staged, pinned Teapot executable as the
verifier's. A stored binding holds it only with isolated custody and never at
the verifier's project path. Scourge never starts, stops or sends through it.

When the exploration engine runs on the verifier's pass, the operator starts
it with `XDG_STATE_HOME` set to the verifier's state directory,
`HOME/.local/state` under the runtime `home`. The two engines then share
one Hallpass ledger (bn-32if). Hallpass, as Teapot main embeds it, keeps
the ledger's witness and lock in the spending engine's XDG state directory.
An engine with a state directory of its own refuses a ledger that the other
engine has already spent on, as copied, and Teapot reports `spend-failed`.
The runtime `home` must be new at `scourge init`, so the operator initialises
the exploration project before init and starts its engine after init.

`lead add` picks its hint source by the engagement's `required_custody`:
shared reads the bound project as before, isolated reads only the exploration
project. An isolated binding with no exploration project refuses `--flow` and
`--from teapot:…` with `AUTHORITY_REQUIRED`, `commit_status =
"not_committed"`, `effects = "none"` and the advice type
`exploration-unbound`. It never falls back to the verifier's project. The
read is the same passive Teapot read as in the shared tier and runs in the
handler that the broker started (or the operator's own `scourge`), outside
the boundary. The worker gets no path to either project and no flow content.
The lead keeps only what `lead add` keeps for any hint: the flow's route and
the flow ID, or a finding's title, check-derived class, endpoint, flow IDs and
Teapot's confidence, labelled not evidence (INV-48).

The broker's refusal of a flow that a verifier run recorded stays in place.
The two projects number their flows independently, so this check can also
refuse an exploration flow whose number a verifier run of the engagement
recorded. Add a flow-bound lead before verifying, or import the Teapot
finding, which carries the flow IDs as hints. Teapot attributes a flow to a
session only when Teapot sent it as that session (`requests send --session`,
a scan). The worker's own proxied traffic carries no session, so `--flow`
resolves a flow of the exploration project that Teapot sent as a declared
exploration session, for example one of its scan's flows.

`just isolated-verify-check` runs this on the native pins: the worker
explores through the relay into the exploration project, the operator side
runs Teapot's `authz.idor` scan there, and the worker's `lead add --flow`
(bob's flow) and `lead add --from teapot:finding:N` succeed through the
broker. The verifier's project holds none of the worker's flows, and after
verify the worker's `lead add --flow` on a verifier-recorded flow is still
refused as `worker-verifier-flow`.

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

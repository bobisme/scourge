# Scourge

![Scourge. Verify security findings. A three-lashed leather whip rests on a scratched wooden table in raking window light.](assets/scourge-cover.webp)

Scourge is a security verification tool for AI agents and human testers. An agent explores a target with ordinary tools and records what it sees as **leads**. Scourge then decides, with ordinary code, which leads are **verified findings**. The verifier re-runs the test itself, with fresh canaries and controls.

> **Status: M2 (complete HTTP) is an HTTP-scoped preview. Not a release.** The §1.5 end-to-end qualification passes on real binaries in shared and isolated custody (`just e2e-qualification`). The Tier 1 evaluation (M2.10) has not run, so there are no trial results yet, and the latency and WAL measurements (M2.9) are open. On qualified Teapot and Investigation executables the CLI records leads and verifies them with two oracles (`web.private-object-read.v1` and `web.forbidden-state-change.v1`), retests a finding (sequential, paired, or under an intermittent baseline), recovers from crashes (`run reconcile`, `run dispose`), runs in shared custody or in the isolated tier behind a printed worker boundary, writes review, reproduction and summary reports, and exports bundles that a recipient checks offline with `bundle check`. `scourge demo PATH` supplies a disposable local workspace for the tutorial. Run repository tests with `just test`, or all pre-commit checks with `just check`. The [command reference](docs/cli-reference.md) is generated from this build; the [M1](docs/m1-checks.md) and [M2](docs/m2-checks.md) check inventories list the native qualification commands.

## The problem

Agents that look for vulnerabilities often report false findings. A `200 OK`, a scanner alert, a crash or a reflected marker can look like proof and not be proof. Common causes:

- two session labels resolve to the same user;
- the object is public by design;
- a login page returns 200;
- a cached response is replayed;
- a fix "works" only because it broke authentication.

Scourge's job is to make that kind of false promotion hard to produce and easy to detect, without making the search for bugs slower.

## Design in brief

- **Explore freely, verify strictly.** Exploration uses the native instruments directly, under their own scope and budget enforcement. Confirmation goes through `scourge verify` only, which acquires every observation it judges.
- **Agents propose; code decides.** An agent supplies a claim and its bindings. It never supplies an observation, an oracle result or a `verified` flag. A finding's status is computed from immutable verification records every time it is read.
- **Controls are part of the claim.** The first oracle (`web.private-object-read.v1`) creates its own objects with fresh canaries, then needs an owner read, an other-user read, anonymous reads, a different-object read, and identity probes before and after. HTTP status codes play no part.
- **Measurement and policy are separate.** A test can show who received the canary. Only policy says whether they should have. The operator puts a rule on record for each resource (owner only, group, any logged-in user, or public). With no admitted rule a finding is `conditional`, not `verified`, and an agent cannot admit one.
- **The agent does not act as the victim.** Requests the verifier sends as an object's owner come from the engagement file, never from a lead.
- **What an instrument concludes is a lead.** Teapot has findings, a `certain` confidence and a `fixed` state of its own. In a Scourge workspace those are leads until `scourge verify` has run.
- **Honest labels.** Separate fields record execution, evidence completeness, the oracle result, reproduction and cleanup. An invalid test is never reported as a negative, and a negative is never reported as "secure". Each badge shows its custody tier (shared or isolated).
- **Fix verification is a comparison.** A retest checks that the observer still works and that legitimate behavior is intact, then tries the original test and nearby variants. A fix that breaks login is `inconclusive`, not fixed.
- **Black-box by default.** When source code is available, a separate tool, Ward, does the static analysis. Scourge has no Ward import yet; it is not on the v1 release path ([`plan.later.md`](notes/plan.later.md) §3).

The tutorial needs the exact Teapot and Investigation executables listed in the
[Teapot qualification manifest](fixtures/contracts/teapot-main/manifest.json) and
[Investigation conformance record](fixtures/contracts/evidence/investigation-conformance.json).
Put those executables on the absolute entries of `PATH` or pass their paths
using `--teapot PATH` and `--investigation PATH`. The shell walkthrough also uses
`jq`.

<!-- doc-check: demo -->
```sh
workspace=./scourge-demo
scourge demo "$workspace"
scourge --workspace "$workspace" status
lead_id="$(
    scourge --format json --workspace "$workspace" lead add "bob reads alice's order" \
        --class web-authz/private-object-read --property orders \
        --slot other=bob |
        jq -er '.lead.id'
)"
scourge --workspace "$workspace" verify "$lead_id" --plan
scourge --workspace "$workspace" verify "$lead_id"
scourge demo --stop "$workspace"
```

The demo starts a loopback development fixture and its dedicated Teapot
engine, installs the managed guide, and returns the lead command in `next`.
The demo binds Alice as the owner through the workspace's runtime authority,
so a lead supplies only `other`. A slot has one supplier: a lead that also
supplies `owner` is refused with `INPUT_AMBIGUOUS`.
`verify --plan` is read-only. The explicit live `verify` call runs the verifier
against the local fixture. The fixture and engine stop after eight hours or
when you run the stop command. The workspace and evidence remain available
after stopping.

`scourge next` prints up to three actions with their reasons, in a fixed
order: runs with unknown effects, runs that still owe cleanup, integrity
problems, leads ready to verify, leads missing slots, then findings with
linked records (a disputed one first). Every action is a read that sends
nothing. `next` reads only local coordination metadata, and when a run or
the record chain needs attention its first action is the `Next` line of
`scourge status`.

`scourge coverage` lists every coverage cell of the engagement with its
state and its basis: the lead IDs, run IDs and oracle results behind it. A
cell is a resource class, an operation and a principal pair: each declared
property's read, and its write when it declares one, for every pair (owner,
then another principal or no login) that its declared `readers` or `writers`
forbid. Pairs the audience allows are listed as excluded. The states are
`untested`, `explored`, `tested_no_violation`, `tested_invalid`, `violated`,
`blocked` and `not_applicable`, derived on every read from leads and runs and
never stored. Only a published verify run's result counts, on the pair its
record names: a visited URL, a sent request, an unpublished or partly
published run, a retest or an invalid result never marks a cell tested.
Closing a lead tests nothing; its published runs still count. A run counts
only for the engagement's declared report audience (`internal` when none is
declared): for `third_party` only a record acquired in isolated custody
counts, a `false` included. With the verifier evidence bound, a run counts
only while its record re-evaluates from its retained originals; without it
the answer lists `record_reevaluation` as not inventoried. A run that read
through an alternate route, or one that names the actor, adds a caveat that
its `false` covers that route only. Coverage reads no Teapot, so no cell is
`explored` there. Coverage discloses what was examined and is not a
completeness claim: every answer names what was never inventoried, such as
resource classes no property declares. It sends nothing and changes nothing.
See the [coverage ADR](docs/adr/coverage-cells.md).

`scourge map` is the surface map. It reads the Teapot project the engagement
explores in through the passive adapter: the site map with the sessions seen
on each route, the parameter inventory without sample values, the
authorization matrix and every Teapot lead. For each resource class the
properties declare, it lists the registry's documented routes and whether
Teapot captured each, the captured routes that reach the class, the path
path placeholder or query key that carries the object identifier, and the
declared principals seen on each route. Routes and sessions that do not map
are listed with a reason (`no_registry_route`, `resource_not_declared`,
`verifier_session`, `shared_with_verifier`, `undeclared`), and query or JSON
parameters whose names read as identifiers are listed as such. The map then
gives the coverage cells, with `explored` for a cell `owner>actor` that
nothing above `untested` decides and where Teapot's authorization matrix
recorded the actor's session (or `anon`) compared against the owner's
reference session on an item read or write route of its resource. Site-map
sessions name no owner, so they explore nothing.
`explored` never replaces a blocked lead or a test result, and a visited
route never marks a cell tested. Map sends nothing, crawls nothing (that is
`teapot crawl`) and changes nothing. Without a readable Teapot project it
still answers from Scourge's own records, with a blocker and the surface
marked `unknown`. A published API schema is not imported by `map` yet; see
[Teapot contracts](docs/teapot-contracts.md#surface-map-reads) for the exact
reads.

A run whose reconciliation ends with its effects still unknown keeps its
conflict keys, so every later `verify` or `retest` of the same pass, session
or resource is refused with `CONFLICTING_RUN`. After checking the target, the
operator disposes of the run by name (plan §7.5):
`scourge run dispose RUN --reason TEXT [--actor NAME]`. The store records who,
when and why, and releases the run's conflict keys. Nothing else changes: the
run's effects stay unknown, its cleanup stays owed, and `status`, `next`,
`show`, `list runs` and every report still list it, marked as disposed of;
`engagement close` still needs `--accept RUN/effects`. A run that is not
finalized is refused with `CONFLICTING_RUN` (run `scourge run reconcile RUN`
first), and a run whose effects are established with `OBJECT_NOT_FOUND`. A
repeat returns the recorded disposition. The broker refuses the command from
the worker.

`scourge retest FINDING --plan` plans a fix comparison against the finding's
status record and sends nothing: it says whether a sequential comparison is
valid, how many rounds the retest needs and what they cost in requests. The
live `scourge retest FINDING` runs it and stores `property_result` and
`functional_result` apart (never merged); `--mode paired` also re-runs the
vulnerable build, bound by the operator as `paired_baseline_origin` in the
runtime file. Paired mode works for both claim classes: a state-change
claim's paired rounds run its own plant, writes, owner readbacks and cleanup
on the vulnerable build, then on the build under test.

`scourge report` writes a report for one named snapshot as Markdown and
strict JSON under `.scourge/generated/reports/` and sends nothing. It
reads every lead at one snapshot of the coordination store, the evidence store
and the oracle registry, computes each finding's status with the function
`status` and `show` use, and re-evaluates every linked record from its
retained originals; a record that does not re-evaluate, or whose original is
missing, is an integrity failure (exit 6) and is shown without its stored
oracle result. `--audience third_party` counts only records acquired in isolated
custody as verified or fixed and shows the others beside them with their
tier. `--kind review` (the default) lists findings by section with their
records, caveats and limits; `--kind reproduction` shows each finding's
claim, its slots by name and value digest, its flows by reference and the
read-only plans that prepare a new run; `--kind summary` is one status row per
lead with the count of each section. A review ends with a coverage section
derived as `scourge coverage` derives it, from the same snapshot (see "Read
a report"). Every kind names the same snapshot for the same stores and
audience and withholds the same text. A report that fails
integrity writes nothing and its response is a bounded brief: the snapshot,
the section counts and at most 16 failed findings.

`scourge next` cannot tell a verified finding from one whose last answer was
false, so it points at `scourge show finding:LEAD --depth full`; that read
computes the status and hands a finding to `scourge report`, and a verified
one first to `scourge retest finding:LEAD --plan`.

### Read a report

After the tutorial, the stopped demo still holds its records. A report reads
them and sends nothing, so the engine need not run:

<!-- doc-check: demo -->
```sh
scourge --workspace ./scourge-demo report
scourge --workspace ./scourge-demo report --kind summary
```

Text output prints the Markdown; `--format json` returns the strict JSON
view. Both are written under `.scourge/generated/reports/`, named by the
snapshot. Read a review report from the top:

1. **Header.** `Snapshot` names the moment the report describes: the
   coordination revision, the chain checkpoint (sequence and head), the
   evidence checkpoint and the oracle registry digest. `(current)` means the
   stores did not move while it was collected; otherwise the report says it
   is historical. `Audience` is `internal` or `third_party`. `Integrity:
   passed` means every linked record re-evaluated from its retained
   originals to its stored result.
2. **Limits.** What the report cannot claim. "No verified finding" never
   means "secure": a report speaks only about the leads, classes and routes
   that were tested, under the conditions recorded. A report with any
   shared-custody record says that its chain does not stop a determined
   same-account forger (see "Custody tiers" below).
3. **Sections,** in this order: verified findings; verified findings fixed
   within tested scope; disputed or refuted findings; conditional findings
   (an oracle `true` with no admitted policy rule); findings that need review;
   findings not qualified for this audience; integrity failures; leads;
   withdrawn, duplicate and deferred leads; runs with unknown effects; runs
   with owed cleanup. Each heading carries its count; `--kind summary`
   prints only the counts and one row per lead.
4. **Each finding,** under `### LEAD (status)`: `Applicability` (how far a
   fix holds: `fixed_within_tested_scope` only while a passing retest is the
   deciding record, otherwise `unestablished`), `Qualified for this
   audience`, the `Status record` and the `Deciding record`, the `Claim`
   (property, template and version) and the `Strongest caveat`, the one limit
   that most restricts what you may conclude.
5. **The record table:** one row per linked record with its role, kind
   (`verify` or `retest`), `Re-evaluation` (`agrees`, `stale` or
   `integrity_failure`), `Observed` (the oracle result and its true rounds
   of all rounds; for a retest also its baseline record, property result
   and functional result),
   `Custody`, `Qualifies`, `Target isolation`, the target, `Effects` and
   `Cleanup`. Anything but `complete` cleanup left something on the target.
6. **Under each record:** the run and its time span, the oracle with its
   digest, profile and enforcement, the record artifact, one `Original:`
   line per retained original (artifact ID and SHA-256, the file name in a
   bundle), `Limit:` lines for the custody tier and target isolation, and
   `Not tested:` lines, the oracle's published known misses.
7. **Coverage,** last: the standing sentence that coverage discloses what
   was examined and is not a completeness claim, the count of each state,
   one row per coverage cell with its state and the leads, counted runs and
   records that decided it, route caveats, the leads that name no cell, and
   what was never inventoried. It is derived from the leads and runs of the
   report's own snapshot for the report's audience: a run counts only when
   its record qualifies for that audience and re-evaluates at the snapshot,
   and each finding is as the report computes it. It changes no finding. A report reads no Teapot, so its
   surface is `not_read` and no cell is `explored`; `scourge map` shows
   exploration. The JSON view is `scourge.report.v2`; a v1 view, written
   before coverage, still reads.

`--kind reproduction` shows, per finding with records, the claim, the slots by
name and value digest, the flows by reference and the read-only plans that
prepare a new run. Every kind withholds lead text, objection actors and
reasons, slot values and evidence bytes. A report for `--audience
third_party` counts only records acquired in isolated custody as verified or
fixed; the demo's shared-custody finding appears there under "not qualified
for this audience".

### Hand a report and bundle to a reviewer

The producer writes both and sends nothing. `bundle export` redacts the
credentials the binding recorded, read back from their source files. The
demo writes the cookie of each session it creates to an owner-only file in
its private runtime home and records those paths; `scourge init --runtime`
(below) records the sources the operator's runtime file names. A binding
that records no credential source cannot prove a credential stays out, so
its export is refused with `CAPABILITY_UNAVAILABLE` and writes nothing. On
the stopped demo:

<!-- doc-check: demo -->
```sh
scourge --workspace ./scourge-demo report --audience third_party
scourge --workspace ./scourge-demo bundle export --audience third_party
```

`bundle export` writes `.scourge/generated/bundles/<snapshot id>/` (or
`--output PATH`). It reads every cited artifact again by ID and ships it byte
for byte, and it writes the Markdown and JSON report of the very snapshot it
exports into `report/` inside the bundle, so the pair always agrees. It
redacts every credential the binding recorded (read back from the source
files), in every spelling, including base64;
`--secret-file PATH` only adds values. An export that cannot read a bound
source, or would ship a bound credential, is refused. The verifier's flows
carry the session cookie, so each flow and identity probe that holds a
credential ships redacted in place (`scourge.bundle-manifest.v2`): each
credential becomes a tagged placeholder (`[REDACTED:c1]`, ...) and nothing
else changes, so the recipient still re-evaluates the record over it. The
recipient cannot confirm that the redacted copy came from the original's
bytes: that link is the producer's statement. A flow whose base64 body
echoed a credential, and any other channel that holds one, is declared
omitted (cause `redacted`) and whatever depends on it reads `uncheckable`.
`--omit CHANNEL` leaves a whole channel out the same way (cause `excluded`). The broker refuses
`bundle export` from a worker: it ships the verifier's flows. Send the
reviewer the bundle directory, a `scourge` binary and
[docs/recipient-instructions.md](docs/recipient-instructions.md), and nothing
else. `just demo-check` runs the commands below on the demo's export in a
clean jail; `just recipient-check` rehearses the whole handoff (below).

The recipient needs no workspace, network, store or model. In the export
directory:

<!-- doc-check: demo -->
```sh
./checker/scourge --version
./checker/scourge bundle check bundle
./checker/scourge --format json bundle check bundle
./checker/scourge bundle check bundle --without-oracle
```

`bundle check` returns three separate results. Exit 0 means integrity passed,
whatever provenance and inspectability say; exit 6 means it failed.

| Result | Reads as |
|---|---|
| `integrity passed` | Every promised file is present with its stated digest, and each record agrees with its manifest sections. |
| `integrity failed`, `failure <kind> <subject>` | A file is missing or altered, or a record disagrees. Do not rely on the bundle. |
| `provenance unestablished unsigned` | Nothing proves who produced it; version 1 bundles are unsigned. Compare `manifest_digest` with the producer over a channel you trust. |
| `finding ... as stated at the snapshot` | The producer's status at the named snapshot. History. It is not recomputed, and it authorizes nothing. |
| `claim`, `applicability` | The property and template the finding is about, how many things were not tested, and how far a fix holds. |
| `custody <tier> qualifies for audience yes/no` | The tier the evidence was acquired in. For a third party only `isolated` counts as verified. |
| `effects <x> cleanup <y>` | Residual effect on the target: anything but `cleanup complete` leaves something behind. |
| `reevaluation agreed` | The recipient's oracle re-ran the original bytes and got the record's result. |
| `reevaluation agreed over redacted originals` | The same, over flows redacted in place. |
| `reevaluation not run` | The recipient could not. Each `obligation ... uncheckable` line says why; this is not an integrity failure. |
| `evidence <channel> shipped N` | The originals are in `bundle/files/sha256/<digest>`. |
| `evidence <channel> redacted in place N` | Each file is the original with every credential replaced by its placeholder. |
| `evidence <channel> omitted (excluded or redacted) N` | The producer declared them left out. Whatever depends on them is uncheckable. |
| `obligation <name> uncheckable recorded oracle version not installed` | The recipient's checker lacks the recorded oracle, so it did not re-evaluate. `--without-oracle` shows this case on a build that has the oracle. |

The report (`bundle/report/<snapshot>.md`) gives, per finding, the `Claim`, the
`Strongest caveat`, the status and deciding records, a table with each
record's custody, effects and cleanup, and `Not tested` lines. Its
`Original:` digests name the files under `bundle/files/sha256/`.
`just recipient-check TEAPOT INVESTIGATION HALLPASS` exports a third-party
bundle with its report (credentials redacted automatically) and one with a channel omitted,
then runs only the commands in `docs/recipient-instructions.md` inside a
`bwrap --unshare-all` jail with a tmpfs home that holds only the export, and
reconciles record IDs, the snapshot, custody labels and evidence links across
the Markdown, the JSON and the checker's output. It also checks the recipient
without the oracle, and that `report` runs with no network.

### Custody tiers: what each prevents

Custody answers one question: could the assessed agent have altered what the
verifier saw or recorded? Every record, badge, report row and bundle line
names its tier (plan §3.4).

**Shared custody** is the default, and the demo's tier. The agent and the
verifier run as the same Unix account, with no boundary between them. Shared
custody does not prevent an agent from doing any of these (all eight
succeeded in the [tamper matrix](docs/tamper-matrix.md)):

- write Scourge's coordination store or the instrument's database;
- read the target's administration secret;
- plant input where the verifier will read it;
- replace the `scourge` executable;
- change the owner account's sharing state on the target before or during a
  run, so the target shares the verifier's fresh object by itself;
- send under a verifier session, or replay credentials from a verifier
  run's flows;
- add an instrument rule, intercept or hook that edits a verifier send or
  its response.

What still holds in shared custody: the verifier is a separate process that
takes no observation, result or `verified` flag from the agent; `report`,
`bundle check` and `retest` re-evaluate every record from its retained
originals; and the records are hash-chained, which detects accidents and
casual edits but not a determined same-account forger. Reports state this
limit. A report or bundle for a third party (`--audience third_party`) never
counts a shared-custody record as verified or fixed.

**Isolated custody** requires all of the following. Scourge prints the host
commands and never runs them (INV-43):

1. The engagement sets `required_custody = "isolated"`.
2. The operator binds it with `scourge init --runtime` (below), outside the
   worker boundary. Every principal has its own `verifier_session`, an
   account the agent has never held: not an exploration session and not
   shared between roles. Rotate the verifier accounts when an engagement
   moves from shared to isolated custody.
3. The agent explores in a second Teapot project that the operator runs,
   named in the runtime file's `[exploration]` table, never in the
   verifier's project.
4. The operator runs the printed broker (`scourge serve`, with its relay to
   the exploration proxy) and runs the agent only inside the printed
   worker: rootless Podman, read-only, no network, no capabilities, with
   only the broker and relay sockets and the `scourge` client mounted.
5. The host is qualified for this exact `scourge` executable and boundary
   with `just qualify-isolated-custody`: it follows the printed commands,
   probes the boundary from inside the worker and requires all eight tamper
   attempts to be refused. The record lasts 7 days. Without a current record,
   `verify` and `retest` are refused with `CUSTODY_UNAVAILABLE` and send
   nothing, and an isolated badge reads `isolated custody (unqualified)`.

Isolated custody does not prevent anything outside the documented boundary
(an unconfined process of the operator's account can reach the broker
socket and the stores), or target state that reaches across accounts, such
as a tenant-wide default that shares new objects. When the verifier has to
use the worker's accounts the record says `shared_principals`, and account
level tampering before the run is listed as not prevented. See the
[custody ADR](docs/adr/custody-topology.md).

The setup page prints the commands. From the repository root, bind an
isolated copy of the example engagement (no runtime is needed to print them):

<!-- doc-check: demo -->
```sh
sed 's/^required_custody = .*/required_custody = "isolated"/' \
    fixtures/target/example/engagement.toml >isolated.toml
scourge init ./isolated-orders --engagement isolated.toml
scourge --workspace ./isolated-orders status --details setup
```

On a host with no qualification record, with this checkout's `scourge` at
`/home/me/bin/scourge` and the workspace at `/home/me/work/isolated-orders`,
the boundary lines read:

```text
Boundary  isolated custody. The operator runs these on the host, outside the worker boundary. Scourge never runs them.
Host  scourge serve --socket BROKER_SOCKET --relay RELAY_SOCKET --proxy EXPLORATION_PROXY
Worker  podman run --rm '--pull=never' --read-only '--network=none' '--cap-drop=all' '--security-opt=no-new-privileges' '--userns=keep-id' '--pids-limit=256' --mount 'type=bind,src=/home/me/bin/scourge,dst=/usr/local/bin/scourge,ro=true' --mount 'type=bind,src=BROKER_SOCKET,dst=/run/scourge/broker.sock,ro=true' --mount 'type=bind,src=RELAY_SOCKET,dst=/run/scourge/relay.sock,ro=true' --mount 'type=tmpfs,dst=/home/me/work/isolated-orders,tmpfs-mode=1777' --workdir /home/me/work/isolated-orders --env 'SCOURGE_BROKER_SOCKET=/run/scourge/broker.sock' IMAGE COMMAND
Replace  EXPLORATION_PROXY with the exploration project's proxy listener, IMAGE and COMMAND with the worker image and agent command
Explore  only through the relay to the exploration proxy: curl --unix-socket /run/scourge/relay.sock --request-target URL URL
Qualification  missing. no qualification record on this host. Run just qualify-isolated-custody before scored or third-party use
```

`BROKER_SOCKET` and `RELAY_SOCKET` become the paths the operator binding
names in `sockets.broker` and `sockets.relay`; each must be in a directory
only the operator's account can change. `EXPLORATION_PROXY` is the
exploration project's proxy listener on loopback. `--format json` returns
the same commands as argv arrays under `worker_boundary`. The shared demo's
setup page prints no boundary; its caveat reads "Shared custody allows the
same account to alter its local state."

### Bind an external target (no demo)

The demo owns its fixture and engine. For a target you run yourself, the
operator binds it with `scourge init --runtime`. Scourge then builds the same
verifier runtime the demo builds: a Teapot project for the verifier, the
engine with your pass, verifier sessions and an Investigation evidence root.
The operations registry in this build is the development fixture's. A target
with other routes declares its own entries in the runtime file (see "Declare
the target's routes" below); `just operator-runtime-check` runs this whole
flow against the fixture started as an ordinary process.

The operator does these host steps. Scourge never does them:

1. Start the target and note its origin, for example `http://127.0.0.1:3000`.
2. Write a Hallpass pass for that address and check it:
   `hallpass check pass.toml`. Use the engagement's pass reference as its `id`.
3. Log in each account the engagement names. Save each session cookie value
   in its own file, mode `0600`, outside the workspace. Every principal needs
   a `verifier_session` with its own account; exploration sessions are
   optional. Verify observes and sends under the verifier sessions only, so
   a binding with no credential for an exploration session verifies.
4. Write the runtime file outside the workspace:

```toml
schema_version = "scourge.operator-runtime.v1"
origin = "http://127.0.0.1:3000"
environment = "simulated"            # original, reconstructed, instrumented or simulated
home = "/home/me/scourge-op/home"    # new or empty; Scourge provisions it (mode 0700)
pass = "/home/me/scourge-op/pass.toml"
owner = "alice"                      # optional: binds the owner slot, as the demo does

[executables]                        # must match the pinned builds
teapot = "/opt/pins/teapot"
investigation = "/opt/pins/investigation"
hallpass = "/opt/pins/hallpass"      # optional: observes the pass before each run and reads its pass-wide ledger

[credentials.alice_verify]           # Teapot session name: session.alice.verify
cookie = "scourge_session"
source = "/home/me/scourge-op/creds/alice_verify"

[credentials.bob_verify]
cookie = "scourge_session"
source = "/home/me/scourge-op/creds/bob_verify"
```

A cookie name is an RFC 6265 token: 1 to 128 letters, digits and
``!#$%&'*+-.^_`|~``, so `app.access_token` and `__Host-id` are names. A space,
`=`, `;`, `,`, a quote or another separator is refused with the field named
(`credentials.alice_verify.cookie`).

A session that authenticates by a request header instead of a cookie names the
header, and optionally a scheme (such as `Bearer`, `Token` or `Basic`), where the
cookie name was. Exactly one of `cookie` and `header` is allowed per session,
and `scheme` applies to `header` only:

```toml
[credentials.alice_verify]
header = "Authorization"      # or a custom header such as "X-Api-Key"
scheme = "Bearer"             # optional; absent means the source's text is the whole value
source = "/home/me/scourge-op/creds/alice_verify"
```

The source file holds the secret on one line, in visible characters with no
space (for `Basic`, the base64 text). Scourge sends it as `Authorization:
Bearer <secret>` only to the target's origin, through a Teapot session that
names that origin. The value is read once, goes to Teapot on standard input,
and is redacted everywhere a cookie value is: flows, records, bundles, stdout,
stderr and diagnostics. A header name the verifier or the transport owns is
refused with the field named (`credentials.alice_verify.header`): `Host`,
`Content-Length`, `Content-Type`, `Content-Encoding`, `Cookie`, `Set-Cookie`,
`Expect` and the hop-by-hop headers (`Connection`, `Keep-Alive`, `TE`,
`Trailer`, `Transfer-Encoding`, `Upgrade`, `Proxy-*`).

When `verify` ends `invalid`, the response and `show` of the run or record
name the oracle's own reason codes (`SAME_SUBJECT`, `OBSERVER_INVALID`,
`CANARY_NOT_SPECIFIC`, `OWNER_VIEW_LOST`, `SESSION_DRIFT`,
`EVIDENCE_INCOMPLETE`): `verification.reason_codes` in `verify`,
`oracle_reasons` in `show` of a run, `record.reason_codes` in `show` of a
record, and `oracle reason  CODE` lines in text. The error code stays the
frozen one.

The scheme is free text of letters, digits and `._~+-` (at most 32), kept
exactly as written, so `bearer`, `JWT` and `ApiKey` all work. With no scheme,
the source's text is the whole header value and may contain spaces inside it
(`Bearer abc def`), but not at either end; with a scheme, the secret has no
space. The header-name refusals below apply either way.

A session may hold several credentials, for an application that wants a cookie
and a header together, or two headers. The first is the table's own
`cookie` or `header`; each `also` entry adds one more of either kind (same
`cookie`, `header`, `scheme` and `source` fields, no nesting). Every
secret is read from its own source, sent to Teapot (the first on standard
input, the rest through owner-only files in the runtime home that Scourge
deletes at once), and redacted wherever a cookie is. A cookie name or header
name may not repeat within a session.

```toml
[credentials.alice_verify]
cookie = "sid"
source = "/home/me/scourge-op/creds/alice_sid"
also = [{ header = "X-Csrf-Token", source = "/home/me/scourge-op/creds/alice_csrf" }]
```

Then bind and work as in the demo:

<!-- doc-check: just operator-runtime-check -->
```sh
scourge init ./orders --engagement fixtures/target/example/engagement.toml \
    --runtime /home/me/scourge-op/runtime.toml
scourge --workspace ./orders status --details setup
scourge --workspace ./orders lead add "bob reads alice's order" \
    --class web-authz/private-object-read --property orders --slot other=bob
scourge --workspace ./orders verify "$lead_id" --plan
scourge --workspace ./orders verify "$lead_id"
```

`init --runtime` refuses before it creates anything when a path is inside the
workspace, an executable is missing or differs from its pin, a verifier
session has no credential source, or a source is readable by group or
others. Each refusal names the field in `error.message` and in
`field_errors`. A refused engagement declaration names its stanza the same
way. Scourge reads each credential once and passes it to Teapot on standard
input. It never prints a credential and never puts one in an argv. The init
response's `host_steps` holds the command that stops the engine. Run it when
the engagement ends. A restarted engine is a new instance, and verify refuses
it. Bind a new workspace after a restart.

An engagement with `required_custody = "isolated"` runs the agent in the
printed worker boundary, and the agent explores in a second Teapot project
that the operator runs, never the verifier's (see
[custody topology](docs/adr/custody-topology.md)). Name that project in an
`[exploration]` table so that `lead add --flow N` and `lead add --from
teapot:finding:N` (or `teapot:lead:N`) can read their hints from it:

```toml
[exploration]                        # isolated custody only
project = "/home/me/scourge-op/explore/project"   # an initialized Teapot project
home = "/home/me/scourge-op/explore"              # the HOME its engine runs with
runtime_dir = "/home/me/scourge-op/explore/run"   # optional: its XDG_RUNTIME_DIR
```

Scourge starts nothing there. It reads the same metadata it reads in the
shared tier (a flow's route and session, a finding's title, check, endpoint,
flow IDs and confidence), with the pinned Teapot, outside the worker
boundary. `init --runtime` refuses the table for a shared engagement, and a
project that is missing, not initialized, inside the workspace, or inside or
around the runtime `home`, naming the field. Under isolated custody with no
`[exploration]` table, `lead add --flow` and `--from teapot:…` are refused
with `AUTHORITY_REQUIRED` and the advice type `exploration-unbound`; they
never read the verifier's project instead. A lead with text, `--class`,
`--property` and `--slot` still works.

For out-of-band verification (`web.ssrf-callback.v1`, not live yet), the
operator runs Teapot's `teapot oob serve` outside the worker boundary and
names it in an `[oob]` table. Add the verifier's client with `teapot oob
client add` before the server starts, and keep the secret it prints in an
owner-only file:

```toml
[oob]
server = "https://203.0.113.7:9443"   # the API address `oob serve` printed
pin = "sha256:<64 hex digits>"        # the pin `oob serve` printed
client = "/home/me/scourge-op/creds/oob.client"   # the client secret, 0600
```

`init --runtime` makes the verifier's project that client: the secret goes
to Teapot on standard input, in the `scourge_oob` session, and never into an
argv or the workspace. The verifier's engine dials the server's API under the
pass, so the pass must list that address and port as a destination.
`init --runtime` checks that the project reaches the server with the bound
pin, and fails with `DEPENDENCY_UNAVAILABLE` if it does not. The worker's
exploration project, if it uses the server, needs a client of its own: a
project reads only the labels it minted.

A target that sets cookies on its answers, such as a CSRF cookie
(`Set-Cookie: _csrf=...`), is fine: Teapot keeps the cookie and tracks the
token in the verifier session, and verify accepts that as the target's own
behaviour. Verify refuses with `INSTRUMENT_EDITS_ACTIVE` and names the reason
in `error.message` and in `gate_reason` when the instrument, not the target,
changed the run: `session_behavior` when Teapot replaced a token value a
verifier request carried (a header or field whose name contains `csrf` or
`xsrf`, such as an `also` header named `X-Csrf-Token`, matched to a cookie
the target set) or fetched a page first; `session_replaced` when a verifier
session was re-captured, removed and created again, or had its headers or
secrets changed during the run; `configuration_changed` when the Teapot
configuration changed during the run. Do not change verifier sessions while
a verify runs. For `session_behavior`, send the token under a name Teapot
does not track, or leave it to the target's cookie.

Any other failure after a verify or retest run was accepted names its cause
as the error's variant path, such as `Evidence.BackendTimeout`: at the end of
`error.message`, in `acquisition_cause`, and in the run record, which
`scourge show RUN` and `scourge run show RUN` print as `acquisition_failure`.
The cause holds identifiers only, never a status, message or request body.

If the verifier was killed while Investigation committed the run's capture
(after the seal, before the commit), `scourge run reconcile RUN` finishes that
commit: it resends the verifier's identical finalize request, which is the
only request a sealed capture accepts, and links the originals it retains.
It then removes the `capture-import_*.tmp` files the killed commit left in
Investigation's `state/tmp`, while it holds Investigation's commit lock.
`reconciliation.query` records `capture: "finished"` (or `"interrupted"` if
the verifier had sealed the capture as interrupted) and `import_leftovers`:
the files removed, their total size, and how many held this capture's
items. If the resend fails, the capture stays `"sealed"`, nothing is
removed, and the run answers `EVIDENCE_INCOMPLETE`.

#### Declare the target's routes

The compiled registry resolves the engagement's references (`resource.orders`,
`operation.orders.read`, `selector.orders.note`) to the fixture's routes. For a
target that serves other routes, the operator adds entries in a `[registry]`
table of the runtime file, or in a file the table names. Both must sit outside
the workspace. An entry `purchases` registers `resource.purchases`,
`operation.purchases.read|create|delete`, `selector.purchases.response.id` and
`selector.purchases.<field>`. The engagement refers to them by those names, as
it does for the compiled ones, and `engagement draft` writes a property with
those names for each entry whose routes the capture shows (see "Draft the
properties" below).

```toml
[registry]
file = "/home/me/scourge-op/registry.toml"   # or put the tables below inline, as [registry.resources.purchases]

# registry.toml
[identity]                                    # optional: the GET identity probe route
path = "/edge/v2/whoami"

[resources.purchases]
fields = { note = "memo", detail = "remarks" } # selector name = JSON body field that carries its canary
read   = { method = "GET",    path = "/edge/v2/purchases/{id}" }
create = { method = "POST",   path = "/edge/v2/purchases" }
delete = { method = "DELETE", path = "/edge/v2/purchases/{id}" }
```

The entries extend the compiled registry and never replace one (a name the
compiled registry has is `SLOT_CONFLICT`). `create` is a `POST` to the
collection path, `read` and `delete` use the collection path followed by
`/{id}`, `read` must be `GET` (any other method is `METHOD_REFUSED`, INV-37),
and one to four selectors name the body fields that carry canaries. Init
validates the entries and checks that every property and identity probe the
engagement declares resolves in the registry it will pin, before it creates or
sends anything. A refusal names the field, for example
`registry.resources.purchases.read.method` or
`engagement.property.purchases.resource`. The binding pins the entries with
their digest (`verifier_runtime.registry.digest` in the init response); the
digest changes the registry digest the verifier freezes into the execution
plan and every run step, so a run admitted against other entries is refused.
Entries cannot come from the inspected tree, from a lead, from the engagement
declaration or from a worker's forwarded command.
`just operator-registry-check` runs the fixture behind a loopback proxy that
serves other route names and binds it this way.

##### Routes real applications use

An entry may use more of the request grammar. Every addition is optional and
an entry without them means exactly what it did above, with the classic rules
(`POST` create, read and delete at the collection path plus `/{id}`). Naming
any of `body`, `extra`, `key`, `canary_prefix`, `write` or `alt_reads` on an
entry (or a JSON pointer as a `fields` target) moves that entry to the
grammar below; `create.body = "json"` alone is enough. The registry digest
covers each addition.

```toml
[identity]
path    = "/api/v1/me"
subject = "/data/login"        # JSON pointer of the subject in the probe response; default /id

[resources.notes]
fields        = { note = "/data/attributes/memo" }  # selector = body name, or a JSON pointer (JSON bodies)
canary_prefix = "scg-"                              # text the application requires before each canary
read   = { method = "GET", path = "/api/projects/{id}/notes/" }
create = { method = "PUT", path = "/api/projects", body = "form", key = "/data/slug", extra = { kind = "note" } }
delete = { method = "DELETE", path = "/api/projects/{id}/notes/" }
write  = { method = "PUT", path = "/api/projects/{id}", body = "json", fields = { note = "/memo" } }

[resources.notes.alt_reads.export]                  # operation.notes.read.export
method = "GET"
path   = "/api/projects/{id}/notes.json?format=full"
```

- Paths are templates. `{id}` stands where the object's key goes, once per
  path, anywhere: in a nested route (`/projects/{id}/notes/`), before a
  suffix (`/{id}.json`, `/{id}/export`), inside a segment (`/items:{id}`) or in
  a fixed query string. A trailing slash is kept. Segments use letters,
  digits and `_.~:-`; `.` and `..` are refused. `create` has no `{id}` and
  may differ from the `read` and `delete` collections.
- `create.method` is `POST` or `PUT`. `create.body` is `json` (default) or
  `form` (`application/x-www-form-urlencoded`; plain field names only).
  `create.extra` holds constant extra body fields (strings, at most 8).
  `canary_prefix` is put before each canary the verifier writes. It is 1 to 64
  characters of letters, digits and `_.-/:`, so a target that wants a
  URL-shaped value (`https://c.example/`) can be planted. The prefix goes in a
  body value only (form bodies percent-encode it); the oracle looks for the
  bare 32-character canary in responses, so a prefix never changes what
  matches. `?`, `#`, spaces and `\` stay refused.
- JSON `fields` and `extra` pointers follow one grammar, the same as the fixture
  package format. A numeric token indexes a list and creates it:
  `/items/0/name` builds `{"items":[{"name":...}]}`. Index 0 starts a list and an
  index equal to its length appends; a gap (`/items/2/name` with no `/items/1/...`)
  is refused when the registry loads (`SCHEMA_INVALID` naming the field).
  Any other token is an object member, and `-` has no special meaning.
- `create.key` says where the response names the new object's key, which then
  stands in `{id}` for every later request: a JSON pointer into the body
  (`"/data/slug"`; a string or whole number; `""` is a bare JSON string body)
  or `"location"` (the `Location` header, matched against the `read` template).
  Absent means `/id`. The key may be a slug or any server-assigned value of
  letters, digits, `-` and `_`. An operator create may answer `200` or `201` when the key rule extracts a key, and `204` only with `key = "location"`; the compiled fixture still answers `201`.
- `create.key = "sent:NAME"` is for a target whose create response names no
  key at all and that reads the object by a name the client chose (VAmPI's
  `POST /books/v1` answers only `{"status": "success", ...}`). The key is the
  value the plant sent in `create.extra.NAME`, which must name `{nonce}`, so
  every plant names an object that did not exist before it:

  ```toml
  create = { method = "POST", path = "/books/v1", key = "sent:book_title", extra = { book_title = "scg-{nonce}" } }
  ```

  The create must still answer `200` or `201`. `create.key_pattern` and
  `key_slashes` apply to the sent value as they do to a response value.
  Registry load refuses, naming `create.key`, a `sent:NAME` whose
  `create.extra.NAME` is missing or names no `{nonce}`. In the verification
  record, a plant response that names no key tells the two plants of a round
  apart by the request each sent, with its canaries taken out (bn-di4p).
- `{nonce}` is a per-plant value for a target that names (or upserts) an
  object by a name the client chooses. For each plant the verifier mints a
  fresh 32-character hexadecimal nonce and puts the same value in wherever the
  create path, a `create.extra` value or the `create.key` pointer names
  `{nonce}`:

  ```toml
  create = { method = "POST", path = "/api/items", key = "/items/n-{nonce}/item/id", extra = { name = "n-{nonce}" } }
  ```

  Each plant then gets its own object, and its key is read under its own
  name. Without it, both plants of a round send the same name, the second
  overwrites the first, and the run is `invalid` with `OBSERVER_INVALID`. A
  nonce is minted only for a create that names one, never repeats in a run
  (not across plants, rounds, or the canaries), and is kept with the round's
  plant (`P`, and `P2` for the control) and in the plant request the run step
  binds. Registry load refuses, with `SCHEMA_INVALID` naming the field: a
  `{nonce}` in `create.key` when neither `create.path` nor a `create.extra`
  value sends it; any other `{name}` placeholder in the create path, a
  `create.extra` value or `create.key` ("unknown placeholder"); and a
  placeholder in a `write` or `alt_writes` constant, which is sent as written.
  A `{nonce}` in the create path alone moves the entry to this grammar.
- A `fields` target is a body field name, or a JSON pointer such as
  `/data/attributes/memo` that nests the canary in the request. No two
  targets or constants may share or nest in a field.
- `write` registers `operation.notes.write` for
  `web.forbidden-state-change.v1`: its own method (`PUT`, `PATCH` or `POST`),
  item path template, body encoding and constants. Its `fields` must name a
  body location for every registered selector. The control read of that
  oracle uses the `read` route, which may differ from the write route.
- `alt_reads` register further safe `GET` routes of the same object (item,
  list, page, export) as `operation.notes.read.<name>`. A property's `read`
  may name one; the verifier then reads every object through it (the item
  `read` route stays registered for the lead-read safe-method guard). A
  route with no `{id}` is sent as written.
- A private-object-read lead may name one too, without a property per route:
  `scourge lead add ... --property notes --slot read=operation.notes.read.export`.
  The treatment reads go through that route only, so a flaw that only the
  export shows is verified there. The value must be the item read or an
  `alt_reads` route of the property's own resource; anything else is refused
  with `METHOD_REFUSED` and `refused_read_route` lists the documented routes.
  The bound runtime's registry decides what is documented: with no runtime
  binding, a supplied `read` is `CAPABILITY_UNAVAILABLE`. A verified lead's
  held reproduction names the route it used (`read_route`).
- Every read that confirms a removal (cleanup and `run release`) goes to the
  resource's item `read` route, never to a property's or lead's alternate, so
  a cached or lagging export cannot block or fake a removal (INV-40).
- The private-object-read template is version 2 from bn-b9xy. A lead verified
  under version 1 has a different experiment digest, so a sequential retest of
  it is refused as `experiment_changed`; retest it with `--mode paired`
  (which needs `paired_baseline_origin` in the runtime file).
- `identity.subject` is the JSON pointer of the subject in the identity probe
  response; `identity.path` is as before.
- A read route may name a value of the principal that sends it, for a flaw
  that is reached through the reader's own container path with another
  principal's object key (the server ignores the container and fetches by
  key). `{actor.subject}` is the identity subject; `{actor.NAME}` is a field
  that `identity.fields` declares as a JSON pointer into the identity probe
  response (at most four; a string or whole number):

  ```toml
  [identity]
  path   = "/api/v1/me"
  fields = { login = "/data/login" }

  [resources.orders]
  read = { method = "GET", path = "/api/v1/users/{actor.login}/orders/{id}" }
  # or as an alternate: [resources.orders.alt_reads.mine] path = "/api/v1/users/{actor.login}/orders/{id}"
  ```

  Each request takes its own sender's value from that sender's identity
  probe (`I1`, `I2`) in the same round, never from a lead, a worker or the
  engagement. The owner's read (`F1`) and every read that confirms a removal
  go to the owner's container. Every other read (`F0`, `F2`, `F3`, `F4`) goes
  to the cross principal's container: the anonymous principal has no identity,
  so it reads at the same URL as the cross principal, and the `F4` control at
  that container covers all four. The value is put in percent-encoded, so it
  cannot add a segment or a query. In `verify`, a probe that does not name a
  value a route needs plants nothing and stops the run
  (`IdentityNotEstablished`). In a retest it records a round with no plant and
  no read, as when no object is held. `engagement check` lists the property as
  `identity-unestablished`. A held reproduction's `read_url` is the URL the
  cross principal read, and also the URL the anonymous reads used; its
  `read_url_container` says that its path holds the cross principal's own
  container. Both `cross_principal` and `unauthenticated` exposures show the
  reproduction. Registry load
  refuses, with `SCHEMA_INVALID` naming the route: an `{actor.NAME}` that the
  identity table does not declare, a malformed one, an actor value in a create,
  delete or write route (each always has one sender), and `create.key =
  "location"` with an actor value in the `read` route. An actor value in the
  `read` route moves the entry to this grammar. The digest covers
  `identity.fields`.

Round 2 additions, all optional and all in the digest. An entry without them
means what it did before.

```toml
[identity]
path = "/api/v1/me/"                 # the item-path template grammar, without {id}:
                                     # trailing slash, ':' in a segment, fixed query

[resources.docs]
fields = { note = "/body/text" }
read   = { method = "GET", path = "/api/v1/{id%}/doc" }
create = { method = "POST", path = "/api/v1/docs", key = "/name", key_pattern = "docs/{key}", key_slashes = true, extra = { kind = "doc" } }
delete = { method = "DELETE", path = "/api/v1/{id%}/doc" }
write  = { method = "PUT", path = "/api/v1/containers/attacker/{id}", owner_path = "/api/v1/containers/owner/{id}", body = "json", fields = { note = "/text" } }

[resources.docs.alt_writes.audit]    # operation.docs.write.audit
method = "PATCH"
path   = "/api/v1/audit/{id}"
fields = { note = "/text" }
```

- Keys with `/`. `create.key_slashes = true` lets the key be several segments
  (`prefix/uid`), each of letters, digits, `-` and `_`. An empty segment,
  `.`, `..` and any other character are refused, so a key cannot climb out of
  its route. `create.key_pattern` captures the key from part of the value the
  `key` rule found: the text before and after the single `{key}` must match
  the value exactly (a prefix strip is `"docs/{key}"`; a suffix is
  `"{key}/meta"`). Without `key_slashes` a key with `/` is unusable.
- `{id}` puts the key in as it is, so `a/b` is two segments. `{id%}` puts it
  in percent-encoded (`a%2Fb`), and only where a template says so. A
  `Location` key is matched against the `read` template and decoded the same
  way. Both may stand once per path, in place of one `{id}`.
- Key rules are checked before any traffic. A plant that returns a key the
  rule cannot use (wrong pattern, a character or segment the rule refuses)
  establishes no ownership: no removal is sent, the object's cleanup stays
  `owed`, and `run show` and `status` list it until the operator accepts it.
- A removal is observed, not trusted. A `204` with a complete response
  completes it. Any other 2xx (many targets answer DELETE with `200`) is
  followed by exactly one read of the object through the property's `read`
  route, as the owner that planted it, in the same cleanup step: a `404` or
  `410` there completes the removal and its flow is kept as evidence; any
  other answer, or none, leaves the cleanup `unknown`. The read is never
  repeated, also not by recovery. A 4xx or 5xx removal is `failed` and sends
  no read. `verify --plan` lists the reads as `confirm_reads` of `C` and its
  request bound counts them; `engagement check --plan` lists one per
  property.
- A delete key, for a target that reads an object by its server ID but
  deletes it only by name or path (a DELETE by ID answers `200` and deletes
  nothing). `delete.key` is a second selector into the create response, with
  the grammar of `create.key`: a JSON pointer (`""` for a bare JSON string) or
  `"location"` (matched against the `delete` template), the plant's
  `{nonce}`, and its own `delete.key_pattern` and `delete.key_slashes`:

  ```toml
  read   = { method = "GET", path = "/items/{id}/content" }
  create = { method = "POST", path = "/api/items", key = "/items/upload-{nonce}.txt/item/id", extra = { name = "upload-{nonce}.txt" } }
  delete = { method = "DELETE", path = "/api/items/root:/{id}:", key = "/items/upload-{nonce}.txt/item/name" }
  ```

  At each plant the verifier reads both values from the create response and
  records the delete key with the planted object, in the same write as the
  object key. The removal fills `{id}` in the `delete` route with the
  recorded delete key; every other route, the confirming owner read of a
  `200` removal included, takes the object key. A delete key may also hold
  `.` and `~` inside a segment (`report.txt`), never a `.` or `..` segment.
  A plant whose response does not name a usable delete key establishes no
  ownership, so no removal is sent by the object key in its place. Recovery,
  `run show` and `engagement close` list the recorded value as `delete_key`
  beside `object_id` and never read it from the target again; the store
  refuses to add, change or drop it once the object key is recorded.
  `engagement check --plan` and `verify --plan` name the delete key on the
  removal (`delete_key` of the `C` dispatch; `by delete key ...` in text);
  request counts do not change. Without `delete.key` the delete takes the
  object key as before. Registry load refuses, with `SCHEMA_INVALID` naming
  `delete.key` or `delete.key_pattern`: a key that is not a pointer or
  `location`, a `{nonce}` the create does not send, an unknown placeholder,
  an invalid pattern, and `key_pattern` or `key_slashes` without `key`. A
  resource without a `create` is refused as before. The delete key is part
  of the registry route, not the engagement: `engagement draft` writes the
  same `remove = "operation.NAME.delete"`.
- Setup steps, for a target that makes an object only after earlier
  requests (a checkout that turns a cart into an order). Each
  `[[registry.resources.NAME.setup]]` step is a `GET`, `POST`, `PUT` or
  `PATCH` of a fixed path, sent by the owner before each create, in order.
  `bind` names values in its response by JSON pointer (`""` for a bare JSON
  string), and later steps' paths and `extra` values and the create's path
  and `extra` put them in as `{setup.NAME}`:

  ```toml
  [registry.resources.checkout-orders]
  fields = { note = "note", detail = "detail" }
  read   = { method = "GET", path = "/app/api/orders/{id}" }
  create = { method = "POST", path = "/app/api/carts/{setup.cart}/checkout" }
  delete = { method = "DELETE", path = "/app/api/orders/{id}" }

  [[registry.resources.checkout-orders.setup]]
  method = "POST"
  path = "/app/api/carts"
  bind = { cart = "/id" }

  [[registry.resources.checkout-orders.setup]]
  method = "POST"
  path = "/app/api/carts/{setup.cart}/items"
  extra = { sku = "fixture-sku" }
  ```

  A bound value is a string or whole number in the object key's grammar
  (letters, digits, `-` and `_`), so it cannot change a path's shape. A step
  may also name the plant's `{nonce}`. Registry load refuses, naming the
  step's field (`...setup.[1].path`): a `{setup.NAME}` no earlier step
  binds, a name bound twice (`SLOT_CONFLICT`), another method, a body on a
  `GET`, an `{id}` or actor value, and more than four steps, four values a
  step or eight in all. Setup steps are part of the registry digest only
  when declared.

  The verifier sends the steps inside each plant step, as owner sends
  before the create, with each value put in as it is bound. The plan and
  admission count them, and the record names their flows
  (`P.setup.1.request`, then `P.request`), so the reproduction lists them.
  The plant's observation is always its create. A step that is not
  answered with a `2xx`, or whose answer does not name a value it binds,
  stops the plant step: the create is not sent, so nothing is planted and
  no removal is owed. A verify then stops as for a refused create. The
  objects the steps make (the cart) are not removed. Each step adds a send
  to every plant, so a resource with setup steps can fit fewer rounds in
  one record (two steps: two object-read rounds instead of three). The
  engagement check's plant-and-remove probe sends the steps in the same
  way.
- `write.owner_path` is the route of the owner's control write; `write.path`
  is the route of the treatment writes (the other principal and the anonymous
  one). Both are item templates, so each can name a different container.
  Without `owner_path` every write goes to `path`.
- `alt_writes.<name>` registers `operation.<resource>.write.<name>`: further
  writes of the same object, each with its own method, `path`, `owner_path`,
  body and `fields`. A property's `write.operation` may name any of them.
  Two writes of one resource that say the same thing are `SLOT_CONFLICT`.
- Operator entries may share a create collection when their create requests
  differ (different `extra` constants, canary `fields`, `canary_prefix`, body
  encoding or method), as a collection that serves several kinds does. Two
  entries whose creates are the same, and any sharing among classic entries,
  stay `SLOT_CONFLICT` at `create.path`.

A refusal names its field: `registry.resources.notes.create.key` (not a
pointer), `...alt_reads.export.method` (`METHOD_REFUSED` for an unsafe
method), `...write.fields` (a write with no canary field for a selector),
`...read.body` (a body on a route that sends none), `...create.body`,
`...read.path`, `...fields.note`. Size limits stay: at most 32 resources, four
fields, eight constants and four alternate reads per resource, templates of at
most 256 bytes.

##### Fetch routes

A fetch route makes the target send a request to a URL the caller names. It
is the claim surface of the out-of-band oracle `web.ssrf-callback.v1`
([`docs/adr/out-of-band-observer.md`](docs/adr/out-of-band-observer.md)). The
registry declares it under `fetches`, and the engagement names it in its own
`[fetch.LABEL]` table, not as a property:

```toml
[registry.fetches.webhook-test]      # operation.webhook-test.fetch
method = "POST"                      # POST, PUT or PATCH; GET or POST for body = "query"
path = "/api/webhooks/test"          # fixed: no {id}, no {actor.NAME}
body = "json"                        # json (default), form or query
url_field = "url"
benign = "https://scourge-baseline.invalid/"
```

```toml
[fetch.webhook_test]                 # in the engagement
operation = "operation.webhook-test.fetch"
fetchers = "none"                    # none | authenticated | public; unset admits no rule
policy = "Only the server's own webhooks may call out."
```

Binding refuses an engagement fetch that names no registry route
(`CAPABILITY_UNAVAILABLE` at `engagement.fetch.webhook_test.operation`) and a
malformed route by field (`registry.fetches.webhook-test.benign`). The
registry digest covers each fetch route. A lead names a fetch route with
`lead add --class web-authz/outbound-fetch --fetch LABEL --slot actor=PRINCIPAL`;
`verify` needs the operator's `[oob]` collector, and the finding's status
reads `fetchers`. `init --runtime` installs a dry-run macro `fetch-NAME` for
each route, which admission uses to size the run; it is never sent. The pass
must list the collector's callback port as well as its API, and `[oob]
excluded_sources` should name the verifier's and worker's egress. Retest is
not available for this class yet.

##### Pages and stored-script surfaces

A page is a `GET` of an HTML document where a victim's browser looks. It is
part of the claim surface of the planned browser oracle
`web.stored-script.v1`
([`docs/adr/browser-observer.md`](docs/adr/browser-observer.md)). The registry
declares it under `pages`, with the victim's actions after the navigation from
a fixed vocabulary. No other action exists, and no agent-written or
operator-written script runs in the page:

```toml
[registry.pages.board]               # operation.board.page
path = "/app/board/{id}"             # at most one {id}: the key of the stored object; no {actor.NAME}
actions = [
  { click = "#show-post" },          # a CSS selector, 1 to 256 printable characters
  { wait_ms = 500 },                 # 1 to 5000
]                                    # at most eight actions
```

The engagement pairs a registry resource's create, one of its registered
fields, a page and the same resource's delete in its own `[script.LABEL]`
table:

```toml
[script.board_post]                  # in the engagement
store = "operation.posts.create"
field = "selector.posts.body"        # a registered field of the store's resource
page = "operation.board.page"
remove = "operation.posts.delete"    # the store's resource's delete
payload = "img-onerror"              # script-tag | img-onerror | svg-onload
scripters = "none"                   # none | authenticated | public; unset admits no rule
policy = "No user's post may run script in another user's session."
```

The verifier builds the payload from `payload` and the round's token. The
agent never writes it. A field or removal of another resource than the store's
is refused as malformed (`script.*.field`). Binding refuses a key that names
nothing registered (`CAPABILITY_UNAVAILABLE` at
`engagement.script.board_post.page`) and a malformed page by field
(`registry.pages.board.actions.[1]`). The registry digest covers each page.
The draft writes no `[script]` table, because only the operator knows which
field a page renders. It counts a captured page as accounted for and lists a
page it never saw as `operation.NAME.page`. The oracle is not built yet, so no
lead can name a script surface.

#### Draft the properties

An engagement names what it tests in one `[property.LABEL]` table per record
class. `LABEL` is lowercase letters, digits and `_`, starting with a letter.
Every value except `readers`, `writers` and `policy` is a registered
reference; a registry entry `NAME` registers exactly the ones below (a `-` in
`NAME` stays in references and becomes `_` in `LABEL`).

| Key | Meaning |
|---|---|
| `resource` | The record class: `"resource.NAME"`. |
| `read` | The `GET` that reads one record by its ID: `"operation.NAME.read"`, or an alternate read `"operation.NAME.read.ALT"`. |
| `plant` | How the verifier creates a record that carries a canary: `{ operation = "operation.NAME.create", id_from = "selector.NAME.response.id", fields = [...] }`. `id_from` names where the create response holds the new ID. `fields` lists every registered canary field, `"selector.NAME.FIELD"`, once each. |
| `write` | Optional, only where the registry declares a write: `{ operation = "operation.NAME.write", fields = [...] }`, with the same fields as `plant`. |
| `remove` | The delete that cleans up a planted record: `"operation.NAME.delete"`. |
| `readers` | Who may read a record: `"owner"`, `"group"` (principals sharing one of the owner's groups), `"authenticated"` or `"public"`. Unset is valid but admits no policy. |
| `writers` | Who may change a record, with the same values. Requires `write`. |
| `policy` | The access rule in plain prose, with no requests or commands. |

```toml
[property.notes]
resource = "resource.notes"
read = "operation.notes.read"
plant = { operation = "operation.notes.create", id_from = "selector.notes.response.id", fields = ["selector.notes.title"] }
remove = "operation.notes.delete"
readers = "owner"
policy = "Note owners may read their own notes."
```

`scourge help engagement` prints the same description, so an agent with no
documents on disk can write a property.

`scourge engagement draft --from-teapot` writes these tables from the
instrument's capture. It reads the Teapot site map and parameter inventory,
sends no traffic, and leaves `readers`, `writers` and `target_version` unset.

- With an operator registry pinned in the engagement's verifier runtime, it
  writes one property for each registry resource that has a captured route.
  A route is captured when a site-map node has its method and its path
  matches the route's template segment by segment. The template's query is
  ignored, and its `{id}`, `{id%}` and `{nonce}` match a templated segment
  (`/notes/{noteId}`), the same text around a placeholder (`/docs/{x}.json`
  for `/docs/{id}.json`), or a literal value the capture saw
  (`/posts/hello-world-x1y2`, `/files/by-name/x.txt`). With
  `create.key_slashes`, a whole-segment `{id}` matches several segments. The
  property takes every reference and field from the registry: the read, the
  create with `selector.NAME.response.id`, the delete, the write when the
  entry declares one, and all registered fields, so fields nested in the body
  (`/post/body`) are drafted too. A resource with no captured route gets no
  property and is listed in `unused_resources` (and in the TOML header). A
  property's route that the capture never saw is still filled from the
  registry and listed in `uncaptured`. Captured endpoints that no registry
  route accounts for are counted in `unused_endpoints`.
- Without a registry, it groups the capture by shape: a collection path with
  an item route (`/notes/{id}` or `/notes/{id}.json`) that is read, written
  or removed, and a `POST` to the collection that plants. It names references
  by the compiled registry's convention and takes fields from top-level JSON
  body fields only. A nested field such as `$.post.body` has no selector
  spelling, so it is left out and `plant.fields` is listed as missing. A
  read that is a suffix route (`/notes/{id}/view`), routes under different
  prefixes, and items the capture never templated are not shapes; bind a
  registry to draft them.

## Not in this build

The [command reference](docs/cli-reference.md) lists every command this build
has. The plan names these, and this build does not have them:

| Capability | Milestone |
|---|---|
| `scourge schema`, `scourge guide TOPIC` and the `plumbing` commands (plan §8.3) | Not scheduled to a work package yet |
| Tier 1 model-trial evaluation and its report | M2.10 (not run) |
| Latency and WAL measurements | M2.9 |
| API schema and scanner imports into the surface map, out-of-band canaries, browser adapter, parallel workers | M3 |
| SIP and media verification through Sippycup | M4 |
| Tier 2 evaluation, support matrix, backup and restore, packaging, release documentation | M5 |
| Leads imported from Ward | Not on the v1 release path ([`plan.later.md`](notes/plan.later.md) §3) |

## Planned stack

Scourge coordinates existing tools rather than replacing them:

| Tool | Role |
|---|---|
| [Teapot](https://github.com/bobisme/teapot) | HTTP workbench: capture, sessions, replay, authz compare, scanner, and its own leads and findings |
| [Sippycup](https://github.com/bobisme/sippycup) | SIP/RTP protocol testing (later milestone) |
| [Hallpass](https://github.com/bobisme/hallpass) | Approval passes and budget accounting |
| [Playpen](https://github.com/bobisme/playpen) | Network egress confinement |
| [Bones](https://github.com/bobisme/bones) | Work tracking |
| Investigation | Evidence custody (in development) |
| Ward | Static analysis of source, when source is available |
| [Edict](https://github.com/bobisme/edict) | Model for bootstrap, managed instructions and the evaluation harness |
| [Vessel](https://github.com/bobisme/vessel) | Optional worker lifecycle |

## Documents

- [`notes/plan.md`](notes/plan.md): the implementation plan, revision 7. Binding decisions, architecture, domain model, the verifier and its two oracle specifications, milestones M0–M2, numbered invariants and the fixture catalog.
- [`notes/plan.evaluation.md`](notes/plan.evaluation.md): evaluation protocol and release gates.
- [`notes/plan.later.md`](notes/plan.later.md): milestones M3–M5 and deferred work.
- [`notes/plan.research.md`](notes/plan.research.md): research ledger with inspection depth, and the record of what was read in the stack.
- [`notes/plan.disposition.md`](notes/plan.disposition.md): what was done with every change the six reviews proposed, and the calls that still await the owner. It is §16 of the plan.
- [`notes/plan.rev1.md`](notes/plan.rev1.md): revision 1, superseded. Its §24 holds the review disposition that led to revision 2.
- [`notes/plan.review.1.md`](notes/plan.review.1.md), [`2`](notes/plan.review.2.md), [`3`](notes/plan.review.3.md): reviews of revision 1. Their section and line references point into `plan.rev1.md`.
- [`notes/plan.review.4.md`](notes/plan.review.4.md), [`5`](notes/plan.review.5.md): reviews of revision 2. Their line references point into `notes/plan.md` at commit `9d7ef0b`.
- [`notes/plan.review.6.md`](notes/plan.review.6.md): review of revision 3. Its line references point into `notes/plan.md` at commit `9115059`.

## Roadmap

M0 retained the verifier-led scope and froze the engagement, claim-template,
cross-lane and oracle contracts. M1 closed on 2026-12-01: in the cold-agent
trial, cold agents took a supplied lead to `verified` in both cold-start
cells and no decoy verified ([trial ADR](docs/adr/m1-9-trial-rescope.md)).
M2 is split into child packages ([M2 checks](docs/m2-checks.md)). Its
features are in this build and the §1.5 end-to-end qualification passes on
real binaries; the Tier 1 evaluation (M2.10), which is M2's other exit
condition, has not run.

Investigation, the evidence store, is built first. Then:

1. **M0 — evidence before design:** check facts about the stack, build a development fixture that can run both oracles, run baseline trials on it with plain tools, prove the custody boundary, check conformance against Investigation.
2. **M1 — walking skeleton:** lead to verified finding with one oracle, used by a cold agent.
3. **M2 — complete HTTP (HTTP-scoped preview; Tier 1 evaluation pending):** second oracle, fix verification, crash recovery, isolated custody, reports and offline-checkable bundles.
4. **M3 — discovery:** surface map, coverage, out-of-band canaries, browser adapter, parallel workers.
5. **M4 — protocol:** SIP and media verification with Sippycup.
6. **M5 — release:** held-out evaluation, support matrix, documentation.

## Name

`scourge` is a working codename.

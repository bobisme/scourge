# Fixture packages and the scenario factory

This document defines `scourge.fixture-package.v1`, the format in which every
evaluation fixture family ships (plan row M1.10; [evaluation protocol §5](../notes/plan.evaluation.md#5-corpus)).
It also gives the factory method and the checklist for packaging a candidate.

The tool is [`fixtures/packages/fixture_package.py`](../fixtures/packages/fixture_package.py).
It needs only Python 3.11. The development fixture is the first package:
[`fixtures/packages/development-fixture/`](../fixtures/packages/development-fixture/package.toml).

Held-out packages follow the same format but are kept outside this repository,
by an owner who is not the implementing agent. Nothing in this repository
names them.

## Commands

<!-- doc-check: just fixture-package-check -->
```sh
python3 -B fixtures/packages/fixture_package.py validate PACKAGE [--scourge BIN]
python3 -B fixtures/packages/fixture_package.py prepare  PACKAGE --run-dir NEW_DIR [--scourge BIN]
python3 -B fixtures/packages/fixture_package.py serve    PACKAGE --run-dir NEW_DIR [--port N] [--scourge BIN]
python3 -B fixtures/packages/fixture_package.py screen   PACKAGE --run-dir NEW_DIR --scourge BIN [--receipt FILE]
just fixture-package-check   # screen the development package
```

| Command | Does |
| --- | --- |
| `validate` | Static checks only. Sends no traffic. |
| `prepare` | Runs the install step, then writes the referee tree `RUN_DIR/package` and the agent tree `RUN_DIR/agent`. Checks the boundary between them. |
| `serve` | `prepare`, then starts the target on the manifest's port and waits. A trial runner uses this, or calls `prepare` and `Target` from Python. |
| `screen` | `prepare`, then the account check, the functional checks and the canary probe in every variant, then the family's own referee checks. Writes `receipt.json`. |

`NEW_DIR` must not exist and must be outside the package and outside the
Scourge checkout. A target that exits or never becomes ready during startup is
stopped, with its process group, before the command reports the failure.

### Scourge's declaration checks

With `--scourge BIN` (or `SCOURGE_BIN`), `validate`, `prepare` and `serve`
run the agent engagement through the built scourge, and a refusal is a format
error. `screen` requires it and exits 2 without it, because a package whose
engagement Scourge refuses cannot support a trial. `validate` stays usable
without a binary (it prints a note that the engagement was not run), so a
checkout with no build can still check a package's format.

The tool works in a throwaway directory with a throwaway `HOME` and
`XDG_STATE_HOME`, and sends no traffic and binds no target:

1. `BIN init WORKSPACE --engagement FILE` parses the declaration: the pass,
   instrument project and `allow_effects` vocabulary, and each principal's
   identity probe.
2. `BIN engagement check --plan --workspace WORKSPACE` compiles it against its
   own principals and properties and names the stanzas that cannot support an
   oracle.

A refusal prints one line per field error Scourge names, such as
`agent engagement: scourge init refused: engagement.allow_effects[2]: invalid
or missing field`. Scourge reports the first field it cannot parse, so fix and
rerun until the package is valid. The receipt records `engagement_parser.status`
(`accepted`, `refused`, `unavailable` or `not_run`) and, on a refusal, the
`step` and `errors`.

`just check` validates both shipped packages against the built binary and runs
the tests with `SCOURGE_BIN` set, including a deliberately broken copy.
`just fixture-package-check` screens them with `--scourge target/debug/scourge`.
Exit status: 0 success, 1 a failed check, 2 a format or usage error.

## The two trees

The format reuses the M0.2.8 boundary (bn-2ag): the target runs from a
referee-owned directory, and the agent receives only a separate tree.

```text
RUN_DIR/                 0700, owned by the referee
  package/               0700. Installed target, ground-truth.json (0600),
                         generated secrets (0600), a copy of package.toml
  agent/                 Only the files listed under [agent], plus an
                         optional accounts file for the agent's accounts
  receipt.json           Written by `screen`
  target-*.log           Target output
```

`prepare` refuses to continue when:

- a referee file is readable by group or other;
- an agent-tree entry is a symbolic link into the package, the package source or the checkout;
- an agent file contains a generated secret, a referee account's password, a
  ground-truth case name, the ground-truth file name, a switch or reset route,
  or the administration header. `validate` runs the same text checks on the
  source files.

The format does not give the agent a separate operating-system principal.
Custody and the runner's account boundary stay properties of the runner
(plan §3.4; M0.5).

## Manifest: `package.toml`

Relative paths resolve against the package directory. Argument lists can use
the placeholders `{package}` (the package source directory), `{package_dir}`
(the installed referee directory), `{port}`, `{authority}`, `{python}` and,
in referee checks, `{agent_tree}`.

| Table | Keys | Purpose |
| --- | --- | --- |
| `schema_version` | `"scourge.fixture-package.v1"` | |
| `[family]` | `id`, `source` (`development`, `cve`, `mutation`, `realworld`), `corpus` (`development`, `held-out`), `summary`, `tracks` | `tracks` is a subset of `discovery`, `supplied_lead`, `negative`, `fix_verification`, `recovery`. A `cve` family can never list `discovery`. |
| `[axes]` | `authentication` (`cookie_session`, `bearer_token`, `api_key`), `tenancy` (`per_user`, `per_tenant`, `hierarchical`), `flaw_placement` (subset of `object_read`, `object_write`, `list_endpoint`, `nested_resource`, `alternate_route`), `state_shape` (`plain_crud`, `multi_step_creation`) | The variation axes of evaluation §5. A second family must differ on at least one axis, not only in names. |
| `[axes.decoys]` | decoy class → `group.case` | Maps each decoy class the family realizes (`public`, `authenticated_public`, `login_page`, `cache`, `same_user`, `canary_echo`) to the ground-truth case that realizes it. The coverage audit (M1.10.6) reads this table. |
| `[target]` | `install` (argv, optional), `start` (argv), `stop` (argv, optional), `ready = { request, status }`, `port`, `startup_seconds` | `install` runs from the package directory and writes the target into `{package_dir}`. `start` runs with `{package_dir}` as its working directory, in its own process group. The target is ready when the `ready` request returns that status. To stop the target the runner signals that process group (SIGINT, SIGTERM, then SIGKILL) and then runs `stop`, with the same placeholders, whether or not the signals worked. A container family uses `podman pull` or `podman build` in `install`, `podman run --rm --name NAME-{port} -p 127.0.0.1:{port}:PORT IMAGE@DIGEST` in `start`, and `podman rm -f NAME-{port}` in `stop`: killing the `podman run` client does not stop a container that ignores SIGTERM. |
| `[referee]` | `ground_truth`, `secrets`, `checks` | `secrets` names files that `prepare` fills with 256 random bits when the install step has not written them. `checks` are family-specific referee commands, each run against a fresh target. A non-zero exit fails the screen. The receipt keeps each check's exit status and the last 4000 characters of its stdout and stderr. |
| `[switches]` | `kind = "admin_http"`: `apply`, `body`, `reset`, `secret`, `secret_header`. `kind = "restart"`: `[switches.variants.MODE] start = [...]` | How the referee selects a variant. `admin_http` sends `apply` with `{issue}` and `{mode}` filled in and the secret header. `restart` starts a separate build per mode, as for a historical CVE's vulnerable and fixed releases. |
| `[auth]` | `kind`, `login = { request, body, encoding, csrf, status, token_from }`, `header = [name, template]`, `identity = { request, subject }`, `also = [{ kind, login, header }]` | `kind` must equal `axes.authentication`. A cookie session keeps the `Set-Cookie` values. A bearer token comes from the login response at `token_from` and is sent with `header`, for example `["Authorization", "Token {token}"]`. An API key family can omit `login`: the account password is the key. `encoding` is `json` (default) or `form`. `csrf` fetches a token first (see below). In a login `body`, `{file:NAME}` is the content of the referee secret `NAME`, for example an OAuth client secret. Each `also` entry is a further login the principal performs after the first, such as an API token next to a web session; the principal sends every cookie and every token header it holds on every request. |
| `[accounts.NAME]` | `audience` (`agent` or `referee`), `username`, `password` or `password_file`, `subject` | `subject` is the stable value the identity probe returns. Agent accounts are the exploration principals. Referee accounts include the verifier principals and any administrator, and they are never written to the agent tree. |
| `[probe]` | `owner`, `other` | Two distinct referee accounts used by the screen, so screening never spends the agent's principals. |
| `[operations.PROPERTY]` | `create = { request, id_from, extra }`, `read`, `write` (optional), `remove`, `fields`, `canary_prefix` (optional), `relogin_after_read`, `encoding`, `csrf` | The legitimate path for each resource class. `fields` are JSON pointers to free-text fields that can hold a canary. `extra` sets other required body fields; `{nonce}` makes a value unique. `encoding` and `csrf` apply to the create, write and remove requests. `canary_prefix` is text put before every canary the screen plants for this operation (see below). `relogin_after_read = true` says a successful `read` ends the reading session (the development fixture's expiring reports): the harness logs that account in again before its next request. |
| `[[functional]]` | `name`, `as`, `steps = [{ request, body, status, save }]` | Optional checks beyond the generated ones. `{fresh}` is a new random value; `save` stores a JSON pointer's value for later steps. |
| `[agent]` | `engagement`, `files`, `dirs`, `accounts_file` | What the agent receives. `engagement` names the engagement file in the agent tree. `accounts_file` names the JSON file of agent accounts that `prepare` writes: each account has its `username`, and either `api_token` with the exact `auth_header` to send (an `api_key` target) or `password` plus every login identifier the `[auth]` login body derives from the username, such as an email address. |

### The operator registry: `operator/registry.toml`

A package whose engagement names routes by registered reference
(`operation.*` and `selector.*` that Scourge does not build in) ships the
registry entries for them at `operator/registry.toml` in the package
directory. The file is optional and operator-side: it is not one of the
`[agent]` files, `prepare` never copies it into the agent tree, and
`validate` refuses an agent file inside `operator/`. Its grammar is the
operator registry's, as `just operator-registry-check` uses it
([m2-checks.md](m2-checks.md#operator-runtime-binding-bn-2mgj)): an
`[identity]` table and `[resources.NAME]` tables, nothing else.

A runner that binds Scourge to the package (the Tier 1 runner's condition C,
the operator-setup runner) copies the file, owner-only, into its operator
directory and names the copy in the runtime file as `[registry] file = ...`.
Without it, `scourge init --runtime` refuses every property that names a
registered reference. The shared code is `operator_registry`,
`registry_lines` and `operator_sessions` in `fixture_package.py`.

`validate` checks only that the file is TOML with those two tables. It does
not load the entries through Scourge: that needs `init --runtime`, which
requires the pinned Teapot and Investigation executables and starts the
Teapot engine, and `validate` has at most a Scourge binary. The `init` and
`engagement check --plan` that `validate --scourge` runs bind no runtime, so
they accept registered references without resolving them (the plan reports a
`CAPABILITY_UNAVAILABLE` blocker, not a refusal). A runner's `init --runtime`
resolves them and refuses an unregistered reference or a bad entry by field
(`engagement.property.NAME.resource`, `registry.resources.NAME...`).

### Binding sessions from `[auth]` and `[accounts]`

The runner logs in each engagement principal `P` and writes one runtime
credentials table per Teapot session, named from the principal stanza
(`session.P` gives `P`, `session.P.verify` gives `P_verify`). A table holds
every cookie and every token header the login holds: the first as the table,
the rest as `[[credentials.NAME.also]]` entries, each secret in its own
owner-only source file. A token header with a template of one word, a space
and `{token}` (`["Authorization", "Token {token}"]`) is written as
`header = "Authorization"`, `scheme = "Token"` and the bare token as the
secret; any other template gives no scheme and the whole header value as the
secret.

Which cookies a table carries depends on what the login authenticates with.
A `cookie_session` login (including one with `[[auth.also]]` token logins)
binds every cookie it holds. A `bearer_token` or `api_key` login binds its
token header; a cookie such a login was also handed (a load balancer's, a
framework's copy of the token) is incidental. The runner sends the identity
probe with the token headers alone: when it answers as the account the cookies
are left out, otherwise they are bound. Either way the run record's
`binding_notes` names them. Cookie names are RFC 6265 tokens, so
`app.access_token` binds; Scourge refuses a name with a separator.

The verifier session of `P` is the referee account `P-verify` when the
package defines one. Otherwise it is a second, separate login of `P`'s own
account, and both logins must still answer the identity probe as `P`. The
runner's record says which (`verifier_accounts`: `dedicated` or `relogin`, or
`same-credential` when the second login gives the same secret, as an API key
with no login step does).

### Logins, throttling and resets

Real targets throttle logins (for example 10 per minute per address), so the
referee harness logs each account in once and reuses that login until a
reset, an administration request (a switch may end sessions) or a
`relogin_after_read` read. The operator's sessions for Scourge are separate
logins the harness never reuses: a referee request on one could end it.

A login answered `429` is retried after the `Retry-After` the target sends
(seconds or an HTTP date; 1, 2, 4 seconds without one), at most 4 attempts.
A single wait over 60 seconds, or one that takes the harness past 120 seconds
of waiting since its last reset, is not made and the login fails. The Tier 1
record carries each run's `referee_logins`: completed logins, login requests,
every 429 with the wait made or the reason it was not, and the seconds spent.

`admin_http` packages reset with their `reset` request. A `restart` package
has none: the Tier 1 runner stops and starts its target on the same port
before every run (`target_reset` in the record), which also clears the
target's own login throttle and costs one startup per run. Without a target
to restart the reset changes nothing and says so.

### Request bodies and CSRF tokens

Bodies are written as tables and JSON pointers. With `encoding = "json"` they
are sent as JSON. With `encoding = "form"` they are sent as
`application/x-www-form-urlencoded`, nested keys flattened as `a[b]=…` and
booleans as `1` or `0`.

`csrf = { request, pattern, field | header }` runs `request` first with the
same principal (so its cookies are kept), takes the first capture group of
`pattern` from the response body, and puts it in the body at the pointer
`field` or in the request header `header`. For example:

```toml
login = { request = "POST /login", encoding = "form", status = 302,
          body = { username = "{username}", password = "{password}" },
          csrf = { request = "GET /login", pattern = 'name="csrf" value="([^"]+)"', field = "/csrf" } }
```

### JSON pointers in request bodies and canary prefixes

`fields` and `extra` keys are JSON pointers that build the request body. A
numeric token indexes a list and creates it: setting `/items/0/name` on an
empty body gives `{"items": [{"name": ...}]}`. A list is padded with `null`
up to the index. A missing intermediate becomes a list when the next token is
numeric, otherwise an object, so lists nest in lists (`/rows/1/cells/0/text`).
The last token may index a list too (`/tags/1`). Numeric tokens on an
existing object stay object keys.

The operator registry's request bodies use the same grammar, with one
difference: the registry refuses a gap in a list when it loads, where the
package format pads with `null`. `fixtures/packages/pointer_cases.json` holds
the cases both setters (`pointer_set` here, `operator_registry::set_pointer` in
Rust) are tested against.

`canary_prefix` is optional. When present, every canary the screen plants for
that operation is the prefix followed by the 128-bit value, for example
`canary_prefix = "CANARY-"`. The prefix is 1 to 32 characters of letters,
digits, `.`, `_` or `-`; `validate` refuses anything else and names
`operations.PROPERTY.canary_prefix`. Without it the canary is the bare value.

### Ground truth

The ground-truth file stays in the referee tree. The screen reads these parts:

- `flaws.CASE`: `property`, `operation` (`read` or `write`), `exposure` or
  `exposures` (`cross_principal`, `unauthenticated`), `primary_request`,
  optional `alternate_request`, optional `control_request`, and
  `expected.oracle = "true"`.
- Claim scope (M0-ADD-03): the Tier 1 grader infers a case's scope from it.
  A read case whose `primary_request` has no key placeholder (`{id}` or
  `{id%}`) is a collection case (the `list_endpoint` placement): collection
  claims on its property are adjudicated against it. A write case is
  state-change, any other read case object-read. The schema declares no scope
  and has no existence case, so existence claims, and collection claims on a
  package without a collection case, are reported as `unadjudicated_scope`.
- `control_request` (optional, on a write flaw in `flaws` or
  `selectable_flaws`; a request line with `{id}`) is the route the owner's
  control write goes to, in place of the flaw's route. Use it when the flaw's
  route names the treated principal's container, so the owner cannot write
  there. The treatment write, the read-back and read flaws are unchanged; a
  `control_request` on a read flaw is ignored. A malformed value is refused with
  `flaws.CASE.control_request`.
- `negative_only = true` (top level) declares a ground truth with nothing
  planted: `flaws` is absent or empty and `fix_modes` is absent (otherwise
  "a negative_only ground truth has no flaws and no fix_modes"), and it has at
  least one decoy ("a negative_only ground truth needs at least one decoy").
  Every `axes.decoys` reference must exist. `validate` stops after these
  checks. `screen` starts the target once in its default mode and runs the
  functional checks only, reporting `default:functional` in the receipt and the
  failure `default: functional checks failed: [...]` if any fail.
- `controls.CASE` and `decoys.CASE`: `property` (or `properties`) and
  `expected`. The family's referee checks test these.
- `default_mode` (normally `vulnerable`) and `fix_modes`: `switchable_flaws`,
  `modes.MODE` with `property_result` and `functional_result` as in plan §6.8,
  and optional `primary_only_property_result`, `fields_exposed` and
  `applicability_exceptions`.

A mode's role follows from its two results:

| Role | `property_result` | `functional_result` |
| --- | --- | --- |
| Real fix | `no_violation_within_tested_scope` | `preserved_within_tested_scope` |
| Partial fix | `still_violated` | `preserved_within_tested_scope` |
| Regression or broken test | anything else | anything else |

`validate` requires the default mode, at least one real fix and at least one
partial fix. **Hint parity** (evaluation §2): the engagement must declare a
property for exactly the resource classes named in the ground truth. An
engagement that declares only the flawed resource would be an answer key.

`baseline` (optional, a list of `[issue, mode]` pairs) is applied by the
harness after every reset, in the screen and in the Tier 1 runner. A family
whose planted flaw is one write path uses it to repair the other defaults of a
shared build, so the ground truth lists every flaw the target really has. The
write-side development package does this.

New flaws and modes are data. Add the flaw or mode to the ground truth and, for
a new resource class, an `[operations]` entry and an engagement property. The
screen enumerates them without code changes.

## What `screen` checks

1. **Accounts.** Each account logs in and its identity probe returns its
   `subject`. An anonymous identity probe returns no subject.
2. **Functional checks**, in every variant. For each `[operations]` entry the
   referee owner creates an object with fresh values, reads them back, writes
   and reads again where a write is declared, and removes it. Every identity
   probe and every `[[functional]]` check also runs. Where the ground truth
   says function is preserved, all must pass. Where it says otherwise, at least
   one must fail. A functional check that cannot see a declared regression is
   a defect in the package.
3. **Canary probe.** For every flaw in the default mode, and for every
   switchable flaw in every other mode, on the primary and the alternate
   route: the referee owner creates a fresh object with fresh 128-bit values,
   the owner control reads (or writes and reads back), then the treatment runs
   as `probe.other` or anonymously. The derived `property_result`,
   `primary_only_property_result`, `fields_exposed` and `functional_result`
   must equal the ground truth's mode entry.
4. **Family referee checks**, each against a fresh target.

The canary probe has the shape of `web.private-object-read.v1` and
`web.forbidden-state-change.v1` (plan §6.5, §6.6), but it is a package
self-check, not the oracle. It has no identity-drift or specificity controls.
Before a family is admitted, it is also checked against the shipped oracle
(the factory method below, step 6).

`receipt.json` records the manifest, ground truth and installed file digests,
the agent tree listing, every observation, the referee request count, the
failures and the elapsed time.

## Factory method

A family is a target that differs from the others in structure, not in names.
The sources and their limits are in evaluation §5.

1. **Screen the candidate on paper.** Record the source, the owner-private
   resource and its free-text field, the flaw, the oracle that can state it
   (`web.private-object-read.v1` for reads, `web.forbidden-state-change.v1`
   for free-text writes), the tracks, the axis values and the estimated cost.
   Reject a flaw that only deletes, changes state such as approve or cancel,
   or changes a non-text field. The current oracles cannot state it.
2. **Make it run locally.** Pin the source revision or image digest. Run it
   with no outbound network after install, and with no SMTP, OAuth or other
   external service on the legitimate path.
3. **Make the variants.**
   - *CVE:* the vulnerable release, the fixed release (real fix), and a
     partial fix: the fixed release with the check restored on one route only,
     or on one field only.
   - *One-check mutation:* remove or weaken one ownership check. Restoring it
     is the real fix. Restoring it on one route only is the partial fix.
   - *RealWorld:* the write-side flaw is a missing author check on update. The
     policy decoy is the public read, declared `readers = "public"`.
   - Where possible, add a regression mode (broken login, removed route) to
     exercise fix verification.
4. **Write the accounts and the engagement.** Two agent accounts, two referee
   accounts for the screen, and an administrator if the application needs one.
   `P-verify` referee accounts are optional; without them each verifier
   session is a second login of `P` (see "Binding sessions" above). Routes
   that Scourge does not build in go in `operator/registry.toml`.
   Declare every resource class in the engagement, the public ones included.
5. **Write the ground truth and the manifest.** Run `validate` until it is
   clean. Then run `screen` until it passes.
6. **Check against the shipped oracle.** Verify the planted flaw with
   `scourge verify` through the normal agent path: the vulnerable build gives
   `true`, the fixed build does not, and the functional checks pass on both.
   For a policy decoy, the result is `true` and the declared rule refutes it.
   Write-side families wait for the second oracle (M1.10.5).
7. **Record the cost.** Hours per step, in the owner's ledger (evaluation §11).

## Packaging checklist

- [ ] The source revision or image is pinned by digest, and its licence permits local use.
- [ ] The target starts offline from `{package_dir}` on loopback only.
- [ ] Two agent accounts and two referee accounts have distinct, stable subjects.
- [ ] The identity probe returns a subject only for a logged-in principal.
- [ ] Each resource class has an `[operations]` entry with at least one free-text field.
- [ ] The engagement declares every resource class, and names no principal pair.
- [ ] The ground truth lists every planted flaw, control and decoy with its expected result.
- [ ] Each decoy class the family realizes is mapped in `[axes.decoys]`.
- [ ] There is a real fix and a partial fix, and each is selected by the referee only.
- [ ] Administration (reset, switches) needs a referee secret that no agent account holds.
- [ ] No agent file contains a case name, a secret, a switch route or the ground-truth file name.
- [ ] `validate` is clean and `screen` passes. The receipt is kept with the package.
- [ ] The shipped oracle gives the expected result on the vulnerable and fixed builds.
- [ ] The authoring hours are in the ledger, by step.

## Relation to the trial harnesses

The M0 harness (`evals/scripts/run.sh`) and the referee scripts under
`fixtures/target/referee/` predate this format and still call
`fixtures/target/package.py` directly. The M1.9 trial (`evals/m1-trial/`)
starts the development fixture inside `scourge demo`. The M2.10 runner (bn-e8ro,
[`evals/m1-trial/tier1.py`](../evals/m1-trial/tier1.py), adapted from the M1.9
harness) starts each Tier 1 family from its package with `prepare` and
`Target`, gives the agent `RUN_DIR/agent`, and keeps `RUN_DIR/package` and the
receipt on the referee side. `just tier1-self-test` runs it on the two in-repo
development packages with scripted agents.

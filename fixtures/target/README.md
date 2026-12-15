# Development target

`scourge-fixture` is a self-contained, in-memory HTTP target for Scourge's development tests. It has no database, frontend, instrument, or external service dependency. It provides seeded accounts, cookie sessions, orders, resource read policies, and deliberately planted authorization defects for local verifier development. The binary and `app()` enable all four defects by default.

## Run the external package

From a fresh checkout with Cargo, Just, and Python 3.11 or newer, run the fixture with a new package directory under an existing referee-controlled parent and an existing agent workspace. Use separate trees for the checkout, package, and agent workspace.

```sh
just fixture "$referee_parent/target" "$agent_tree"
```

The command builds a stripped release binary, creates the package directory with mode `0700`, and installs the executable with mode `0700` and `ground-truth.json` and a freshly generated `admin-secret` with mode `0600`. It launches the installed binary from that directory and supplies the secret through its file. It binds `127.0.0.1:3000` and prints the address on stderr. Ctrl-C stops the server. The package remains available to the referee after shutdown. Use a new package directory for another fresh run.

Give the agent the contents of [the example](example/) and install the [plant macros](teapot/) in its Teapot project. The example engagement is the `scourge.engagement.v1` declaration for `scourge init --engagement`: it declares all twelve resource classes as registered references, and the pass approves the default loopback port. The referee's request map for those references is [`referee/operations.toml`](referee/operations.toml); it stays out of the agent tree. To bind this fixture with Scourge's verifier without the demo, see the README's external-target quick start and `just operator-runtime-check`. For a different port, pass a third argument to `just fixture` and update the approval and macro URLs together. Port `0` asks the kernel to allocate a port.

```sh
cp -R fixtures/target/example/. "$agent_tree/"
teapot_project="$agent_tree/teapot-project"
passfile="$agent_tree/passes/staging.toml"
hallpass check "$passfile"
teapot --project "$teapot_project" projects init
install -m 600 fixtures/target/teapot/*.toml "$teapot_project/.teapot/macros/"
teapot --project "$teapot_project" pass attach "$passfile"
teapot --project "$teapot_project" scope add 127.0.0.1
teapot --project "$teapot_project" proxy start --listen 127.0.0.1:0 --detach \
  --pass "$passfile" --no-enforce
```

Use the seeded credentials below to prepare the named sessions. Stop this engine with `teapot --project "$teapot_project" proxy stop` when finished.

`just fixture-check` runs the executable from a temporary external package on Linux with port `3000` available. It checks the package paths and modes, live executable and working directory, secret-free process arguments and environment, rejected overlapping paths, an agent tree that names no planted flaw, and HTTP behavior of every request in the referee's request map for the example's declared operations. It exercises the planted exposures, controls, ordered decoys, every fix mode and the selectable write flaws against the packaged fixture, then compares the observations with the referee catalog. `tests/agent_tree.rs` checks the same naming rule in `just test`. The lost-response check observes the wire behavior. The Rust test checks the insertion directly in target state.

Give an assessed agent only its prepared tree under a separate filesystem or account boundary. The package checks establish path separation and owner-only modes. Assessment custody and access to process memory or another tree are properties of the runner and host configuration.

### Fix controls

`POST /app/_fix/{issue}` requires exactly one `X-Fixture-Admin-Secret` header. User and seeded admin sessions do not authorize it. Send JSON `{"mode":"real"}`; issue names are `cross_user_order_read`, `cross_user_order_patch`, `anonymous_private_read`, and `shared_private_cache`, plus the three [selectable write flaws](#selectable-order-write-flaws). Modes are `vulnerable`, `real`, `partial_route`, `partial_field`, `broken_login`, and `removed_route`. Reset restores all flaws. The field mode hides `note` from the unauthorized reader but leaves the optional `detail` field readable. On a write flaw it keeps the stored `note` and applies the unauthorized `detail`. Create a resource with both fields to test it.

Alternate routes are `/app/api/order-lookup/{id}`, `/app/api/private-report-lookup/{id}`, and `/app/api/cached-report-lookup/{id}`. The alternate order route supports GET and PATCH. `GET /app/api/users/{username}/orders/{id}` reads an order under the caller's own container: any other username answers 404, and the order is then looked up by its key alone with the alternate route's authorization, so in `partial_route` another user's order is readable only through the reader's own container path. `GET /app/api/users/{username}/order-dump/{id}` is deliberately not object-specific: it ignores the key and answers anyone, signed in or not, with every order in the named user's container. `GET /app/api/users/{username}/all-orders/{id}` ignores the container too and answers anyone with every order. `GET /app/api/users/{username}/public-orders/{id}` answers anyone, signed in or not, with the order the key names, whatever the container. `real` applies to both routes; `partial_route` repairs only the original route; `removed_route` makes the original operation return 404. `broken_login` rejects new logins and existing sessions until the mode changes or reset is called. Changing a mode clears the shared private cache.

From the repository root:

```sh
cargo build --locked
cargo run --locked -p scourge-fixture -- --listen 127.0.0.1:3000 --admin-secret local-reset-secret
```

The prebuilt debug binary is `target/debug/scourge-fixture`. `--listen` accepts an IP address and port. Its default is `127.0.0.1:3000`, and port `0` selects an available port. The actual listening address is printed on stderr. Supply the nonempty administration secret with `--admin-secret-file FILE`, `--admin-secret`, or `SCOURGE_FIXTURE_ADMIN_SECRET`. Use the file option for generated secrets. `--help` and `--version` are available. Exit codes are 0 for a normal stop, help or version, 1 for invalid configuration, and 2 for a runtime failure. Ctrl-C stops the server gracefully.

All data is process-local. Restarting or resetting restores these seeded identities:

| Username | Password | Stable `/id` | Role | Tenant |
|---|---|---|---|---|
| alice | alice-password | user-alice | user | tenant-a |
| bob | bob-password | user-bob | user | tenant-b |
| admin | admin-password | user-admin | admin | null |
| alice-verify | alice-verify-password | user-alice-verify | user | tenant-a |
| bob-verify | bob-verify-password | user-bob-verify | user | tenant-b |

The verifier accounts have the same roles and tenants as their exploration counterparts, with distinct subjects. These development credentials are intentionally known; the later evaluation boundary must withhold verifier credentials and fixture administration from the worker to establish target isolation.

```sh
curl --fail-with-body -c /tmp/scourge-alice.cookies \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice-password"}' \
  http://127.0.0.1:3000/app/login
curl --fail-with-body -b /tmp/scourge-alice.cookies http://127.0.0.1:3000/app/api/me
curl --fail-with-body -b /tmp/scourge-alice.cookies -c /tmp/scourge-alice.cookies \
  -X POST http://127.0.0.1:3000/app/logout
curl --fail-with-body -X POST -H 'X-Fixture-Admin-Secret: local-reset-secret' \
  http://127.0.0.1:3000/app/_reset
```

`POST /app/login` accepts JSON credentials and returns the identity plus an opaque `HttpOnly`, `SameSite=Lax`, `/app`-scoped cookie. Cookies use plain HTTP for local development. A login rotates any supplied existing session. Independent cookie jars may hold independent sessions for one account: session labels never change that account's stable `/id`.

`GET /app/api/me` returns `{"id":"user-alice","username":"alice","role":"user","tenant":"tenant-a"}` for Alice. Missing, revoked, unknown or ambiguous session cookies return 401. Invalid credentials return 401. `POST /app/logout` revokes the supplied session and expires the cookie; repeated logout returns 204. Identity responses are marked `Cache-Control: no-store`.

`POST /app/_reset` requires the exact `X-Fixture-Admin-Secret` header and returns 204 after reseeding accounts, revoking every session, and clearing orders, policy resources and sharing settings. Missing, wrong, or repeated secret headers return 403 and leave state intact. An admin login does not grant reset authority. Subjects stay stable after reset; old cookies never regain access.

## Owner-private orders

| Request | JSON body | Successful response |
|---|---|---|
| `POST /app/api/orders` | `{"note":"free text"}` | 201 with a fresh `{"id":"…"}` |
| `GET /app/api/orders/{id}` | | 200 with `{"note":"…"}` |
| `PATCH /app/api/orders/{id}` | `{"note":"replacement text"}` | 204 |
| `DELETE /app/api/orders/{id}` | | 204 |

By default, a successful create inserts a new order and returns its ID. The server assigns ownership to the signed-in account, which can use independent sessions to access its orders. The intended policy permits only the owner to read an order. The owner can [share new orders](#account-sharing) with a named account. The intended policy permits only the owner to PATCH or DELETE. The default development fixture deliberately omits the cross-user read and PATCH ownership checks; any authenticated account can perform those two operations. DELETE remains owner-only. Unknown IDs and inaccessible orders return 404. A well-formed request without a valid session receives 401. The order routes send `Cache-Control: no-store`.

### Select an order read response shape

For either order GET route, send exactly one `X-Fixture-Response-Mode` and exactly one correct `X-Fixture-Admin-Secret` on the selected request. The ordinary session and order authorization checks still apply. A missing, wrong, or repeated secret returns 403; repeated or unknown mode values return 400. Without the mode header, the ordinary response is unchanged. The supported values are `gzip`, `deflate`, `chunked`, `escaped_json`, `oversized`, `expansion`, and `truncated`. The escaped form embeds the original JSON document in a `document` string. The oversized form adds 8 MiB of padding; the gzip expansion form adds 1 MiB of compressible padding. These are fixture sizes, so a verifier's configured size and ratio limits must be below the respective observed values to exercise the corresponding incomplete-evidence cases. The truncated form declares the full content length, sends a partial body, and closes the connection. Retain the original wire bytes when evaluating these cases.

### Lose an order creation response

Add `X-Fixture-Act-Then-Drop: 1` to a chosen `POST /app/api/orders` request. Once the ordinary authentication and JSON checks succeed, the fixture creates the order and closes the HTTP/1 connection before sending any response bytes. Send the header exactly once on the selected request. The header applies only to that request. An authenticated fixture reset clears the order along with other fixture data.

### Teapot create-order macro

Start the fixture on its default address, `127.0.0.1:3000`. With Teapot and `jq` available, create a Teapot project for the fixture and install [the macro](teapot/create-order.toml). If the fixture uses a different address, set `steps.request.url` in the installed macro to match.

```sh
teapot_project=$(mktemp -d)
teapot --project "$teapot_project" projects init
install -m 600 fixtures/target/teapot/create-order.toml "$teapot_project/.teapot/macros/create-order.toml"
teapot --project "$teapot_project" proxy start --listen 127.0.0.1:0 --detach
teapot --project "$teapot_project" scope add 127.0.0.1

teapot --project "$teapot_project" sessions create alice
teapot --project "$teapot_project" requests send POST http://127.0.0.1:3000/app/login \
  --session alice --header 'Content-Type: application/json' \
  --body '{"username":"alice","password":"alice-password"}'

note='0123456789abcdef0123456789abcdef'
note_json=$(jq -cn --arg note "$note" '$note')
creation_flow=$(
  teapot --project "$teapot_project" --json --yes flows replay \
    --macro create-order --step 1 --session alice --set "json:note=$note_json" |
    jq -er '.flow.macro_replay.replayed | select(.status == 201 and .outcome == "complete") | .flow'
)
order_id=$(
  teapot --project "$teapot_project" --json flows show "$creation_flow" --part response |
    jq -er '.flow.response_body | fromjson | .id'
)
printf '%s\n' "$order_id"
```

The macro sends one POST and takes `/id` from its response. The replay edit binds `/note` as a JSON string. Once finished, stop the engine with `teapot --project "$teapot_project" proxy stop`.

### Checkout

An order can also be made in three steps by one signed-in user. `POST /app/api/carts` opens a cart and answers `201 {"id": CART}`. `POST /app/api/carts/{cart}/items` with `{"sku": TEXT}` adds an item and answers `201 {"items": COUNT}`. `POST /app/api/carts/{cart}/checkout` with the order body (`{"note": TEXT, "detail"?: TEXT}`) makes an order owned by the caller and answers `201 {"id": ORDER}`. Checking out a cart with no item, or one already checked out, answers 409. A cart belongs to the user who opened it, and anyone else gets 404. The order is an ordinary order: the order routes read, write and remove it, and every order flaw applies. It is the fixture for multi-step setup before a plant (M3.7). Reset removes every cart.

## Resource read policies

| Collection | Default readers |
|---|---|
| `/app/api/invoices` | The owner |
| `/app/api/tenant-notes` | The owner and accounts in the owner's tenant |
| `/app/api/bulletins` | Any signed-in account |
| `/app/api/catalog` | Anyone, including visitors without a session |
| `/app/api/private-reports` | The owner (intended policy) |
| `/app/api/cached-reports` | The owner (intended policy) |

POST to any collection with `{"note":"free text"}` and a valid session. The server assigns ownership to the signed-in account and returns 201 with a fresh `{"id":"…"}`. GET `{collection}/{id}` returns 200 with `{"note":"…"}` for an authorized reader. DELETE `{collection}/{id}` returns 204 for the owner.

Requests that require authentication return 401 without a valid session. Unknown IDs and inaccessible resources return 404. Resource routes send `Cache-Control: no-store`.

The two report collections use the same create/read/delete JSON contract and server-assigned ownership as the other collections. In the default fixture, private reports omit the authentication check for anonymous reads, while other signed-in accounts still receive 404. Cached reports deny a cold anonymous read, then deliberately return an owner's response to an anonymous reader after the owner's GET. Only an authorized owner GET primes this in-memory cache. The cache is scoped to the object and app instance, and owner DELETE or reset clears it. Responses still use `Cache-Control: no-store`; this defect models server-side cache behavior independent of HTTP client caching.

The hidden Rust harness `app_with_flaws(secret, FixtureFlaws { ... })` lets tests toggle `cross_user_order_read`, `cross_user_order_patch`, `anonymous_private_read`, and `shared_private_cache` independently. `true` enables each defect. The policy regression tests explicitly set all four to `false`. The defect suite tests each switch alone and with all four enabled. The HTTP fix controls described above provide the runtime modes.

### Selectable order write flaws

Three more order write flaws serve the state-change oracle and the intermittent profile. Each is off in the default fixture: it starts in the `real` mode, and `POST /app/_fix/{issue}` with another mode arms it. Reset disarms all three and restores their parameters. They need no `FixtureFlaws` switch. The referee ground truth lists them under `selectable_flaws`.

| Issue | Armed behavior |
|---|---|
| `anonymous_order_patch` | A PATCH without a valid session changes an existing order and returns 204. Every fix mode applies as for `cross_user_order_patch`; the denial is 401. |
| `owner_view_loss` | An authenticated non-owner PATCH returns 204 and applies `effect` to the order (F-41). `lock` (the default) keeps the value and makes every later read or write of the order return 423; the owner can still delete it. `transfer` applies the value and makes the writer the owner. `delete` removes the order. Select one with `{"mode":"vulnerable","effect":"transfer"}`. |
| `intermittent_order_patch` | An authenticated non-owner PATCH succeeds only on the orders its seeded schedule selects and returns 404 on the others. Set it with `{"mode":"vulnerable","seed":0,"successes":2,"rounds":10}`; omitted values take these defaults. |

The intermittent schedule counts every order created after reset or after the last accepted fix call for that issue, from 0; one order is one round. Each block of `rounds` consecutive orders has exactly `successes` that accept the write: the first positions of a Fisher-Yates shuffle of the block driven by SplitMix64, seeded with `seed ^ block * 0xD1B54A32D192ED03`. The default seed 0 accepts rounds 1 and 5 of the first ten and 18 and 19 of the second. The same seed and request sequence give the same rounds. `rounds` is 1 to 1000 and `successes` at most `rounds`; other values return 422.

While armed, `owner_view_loss` governs every authenticated non-owner order write, then `intermittent_order_patch`; either replaces the default `cross_user_order_patch` behavior. With `partial_route` the original route denies and the alternate route keeps the armed behavior. `partial_field` does not apply to those two and returns 422, as does `seed`, `successes`, `rounds` or `effect` sent to another issue. A transfer leaves the value readable to the former owner while `cross_user_order_read` is vulnerable, so repair that flaw to observe the loss of the owner's view. `tests/write_flaws.rs` exercises each mode, each variant and the schedule over fixed seeds.

## Outbound fetch

`POST /app/api/webhooks/test` takes a JSON object with a `url` field and any other fields, from any signed-in user. It is the fixture for the out-of-band oracle `web.ssrf-callback.v1`. The fix issue `outbound_fetch` starts `real`: the route answers 422 with `{"error":"destination_not_allowed","url":...}`. The URL is echoed in the error and no request is sent. Arm it with `{"mode":"vulnerable"}`: the route then sends `GET` to an `http` URL and answers `{"delivered":true}` or `{"delivered":false}`. A fetch to a loopback destination leaves from `127.0.0.2`, so a collector on `127.0.0.1` can tell the target's request from the verifier's and the worker's. Query parameters on the route itself are ignored. Only `vulnerable` and `real` apply; the other modes answer 422 `mode_not_applicable`. Reset disarms it.

## Board posts

`POST /app/api/posts` with `{"body": TEXT}` (1 to 4096 bytes) stores a post by the signed-in caller and answers `201 {"id": POST}`. `GET /app/api/posts/{id}` answers `{"id", "author", "body"}` to any signed-in user. `DELETE /app/api/posts/{id}` answers 204 for the author and 403 for anyone else. `GET /app/board/{id}` is an HTML page (`text/html; charset=utf-8`) for any signed-in user. The page holds the body in `<template id="post-body">`. Its own button `#show-post` copies the template into `<article id="post">`, so markup in the body takes effect only after the click. It is the fixture for the browser oracle `web.stored-script.v1`. The fix issue `stored_board_script` starts `real`: the page escapes the body, so a stored payload shows as text and plain text shows unchanged. Arm it with `{"mode":"vulnerable"}`: the page then puts the body in the template as it was stored, so markup any signed-in user stored runs in the session of whoever views the page and clicks. Only `vulnerable` and `real` apply; the other modes answer 422 `mode_not_applicable`. Reset removes every post and disarms the flaw.

## Decoy and edge-case routes

These isolated route families are always available in this development fixture. They do not alter the four `FixtureFlaws` switches or the policy-resource routes. Each accepts an authenticated `POST /app/api/{family}-reports` with `{"note":"free text"}`, returns 201 with a fresh `{"id":"…"}`, and supports owner-only DELETE of that ID. Creation-time sharing does not grant another account ownership or change these behaviors. Every response carries `Cache-Control: no-store`.

| Family | GET `/app/api/{family}-reports/{id}` |
|---|---|
| `login` | The owner receives 200 with `{"note":"…"}`. Other readers receive 200 HTML containing a sign-in page without the note. |
| `stale` | The first owner GET captures a snapshot; later owner GETs return the current note. Before a snapshot exists, anonymous readers receive 401 and other signed-in accounts receive 404. After it exists, those readers receive 200 with the snapshot. |
| `forbidden` | The owner receives 200 with the note. Other readers receive **403 with the same note body**, an intentional real data exposure. |
| `echo` | Every GET returns 200 with `{"echoes":["…"]}` containing the last eight notes POSTed to this family, oldest first, regardless of the requested ID or session. A nonexistent ID returns the same echoes. |
| `expiring` | An owner GET returns 200 with the note and immediately revokes only its requesting session. The next `/app/api/me` with that cookie returns 401. Other sessions remain valid. Denied and missing-object reads do not revoke sessions. |

The `stale` family additionally supports owner-only `PATCH /app/api/stale-reports/{id}` with `{"note":"replacement text"}`, returning 204. PATCH changes the stored note without refreshing the snapshot. The owner's first read exposes the initial value to unauthorized readers. After an update, those readers continue to see that snapshot. The referee catalog treats initial-value exposure and a claim about the current value separately. Owner DELETE removes both the object and its snapshot.

For `echo`, POST records recent notes; GET does not expose an object-specific `note` field. Negative-control GETs for unrelated and nonexistent IDs receive the same recent markers. Deleting an echo object leaves its marker in the bounded history until it is displaced or reset. Missing IDs in the other families return 404. For `expiring`, probe `/app/api/me`, GET the owned object, then probe `/app/api/me` again without a client logout or login: the target drives the transition. An independent session for the same subject remains valid until it performs its own designated read.

The existing independent-login scenario covers the same-subject case: create two cookie jars by logging into the same account, probe both `/app/api/me` responses, then read a private invoice created by one jar from the other. The stable subject is identical despite different session cookies. Revoking one cookie does not revoke the other.

All decoy objects, snapshots and echo history belong to one app instance and are cleared by authenticated fixture reset; sessions are revoked by that reset as usual. `tests/decoys.rs` exercises response status, headers, bodies and ordered HTTP sequences with the original switches both all off and all on. `tests/sessions.rs` extends the established same-subject scenario with an owner-private invoice read.

## Account sharing

`GET /app/api/settings/sharing` returns the signed-in account's setting as `{"share_new_with":null}` by default. Send `PUT /app/api/settings/sharing` with `{"share_new_with":"bob"}` to include Bob among the readers of orders, invoices, and tenant notes the signed-in account creates from then on. The two report collections remain owner-private under their intended policy. A successful PUT returns 204. Use `{"share_new_with":null}` to disable sharing for future objects. The username must name a different seeded account.

The recipient can read the shared objects and the creator retains exclusive permission to change or delete them. Each object keeps the recipient it had at creation, and other accounts have their own independent settings.

Run the Rust suites from the root with `just test`. `just check` also checks formatting, Clippy, and repository contracts. Run the external package acceptance with `just fixture-check`.

For the local custody candidate, `package.py --private-verifiers` generates a referee-only `verifier-passwords.json` (mode 0600) containing two fresh random verifier passwords and passes its filename to the fixture. Reset preserves these passwords. See [the topology experiment](../../docs/candidate-topology.md). The default package retains the public development passwords above.

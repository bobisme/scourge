# The browser observer and `web.stored-script.v1`

**Status** · Proposed 2026-12-15 (bn-2fo, M3.5; this part is bn-241b).
Implements [`notes/plan.later.md`](../../notes/plan.later.md) §1.5 and the M3
fixtures of §7. The oracle stays `contract_only` until its implementation
bones close.

## Context

M3.5 adds the third observer: a claimed effect fires in a victim's browser
session. The first class is stored cross-site scripting across principals.
RECEIPT is the precedent ([`notes/plan.research.md`](../../notes/plan.research.md)
§3, R29). A naive "did script run in a browser" check accepted 111 claims, and
10 of them were real. A clean replay with strict separation accepted none that
were false. The plan copies these parts of that design:

- a fresh environment per verification;
- the stimulus sent with attacker-only credentials;
- the victim in a real browser with victim-only credentials;
- a sentinel with a single-use token, installed by the verifier through the
  browser's debugging protocol;
- a fixed vocabulary of victim actions.

The plan also says to evaluate an existing browser automation CLI before
taking a library dependency. Two candidates are on the development host.

- `agent-browser` 0.45. It has per-session browsers, init scripts,
  `--allowed-domains`, cookie setting and console capture. It cannot report,
  in a form the page cannot forge, which execution context called a function.
  An init script's function and its secrets are readable by any script in the
  same world, including a framed attacker page. Its daemon, shared default
  session, saved flows and plugins are a larger trust surface than the
  verifier needs.
- Teapot's own browser driver (`teapot browser`, the browser crawl). It
  drives Chromium over `--remote-debugging-pipe` with no automation crate. It
  binds a stored session to the browser's proxy listener, so the browser holds
  no credential, and every page request is a retained flow in the project. It
  already uses isolated worlds, `Network.setCookie`, dialogs and the frame
  tree. Its sandbox stays on: Teapot refuses the switches that turn it off.

Main plan §2.1 says Scourge does not build what Teapot provides. A second CDP
driver in Scourge would be a second copy of a Teapot surface. This is the same
choice the out-of-band ADR made for the listener
([`out-of-band-observer.md`](out-of-band-observer.md) §1).

## Decision

### 1. The victim browser is Teapot's; Scourge builds the rest now

Scourge asks Teapot for one more browser command (§6). It builds the oracle,
the fixture target's flaw, the registry and engagement vocabulary, and the
fixtures now. The live recipe waits for that command. A browser adapter in
Scourge sits behind a small interface, as the collector does. The interface
reports visits and sentinel calls (§4). Tests use a scripted fake.

### 2. The first class is stored script across principals

The claim class is `web-script/stored-cross-principal` and the oracle is
`web.stored-script.v1`. The proposition: content that the attacker principal
(`other`) stores through a registered route makes script run in the owner's
browser session when the owner views a registered page.

Reflected script waits for a second template on the same observer. Its
stimulus is the victim's own navigation, so it needs a different separation
argument. Cross-site request forgery uses this observer together with the
canary observer, and also waits.

### 3. Registry and engagement vocabulary

The operator's registry may declare pages. A page is a `GET` of an HTML
document, the place the victim looks:

```toml
[registry.pages.board]
path = "/app/board/{id}"             # {id}: the key of the object the stimulus stored, or a fixed path
actions = [                           # the fixed victim vocabulary, in order
  { click = "#show-post" },           # a CSS selector the registry declares, at most 256 bytes
  { wait_ms = 500 },                  # at most 5000
]
```

The vocabulary is navigate (the page itself, always first), `click` and
`wait_ms`. No other action exists. No agent-written or operator-written
script runs in the victim's page. The verifier sends a page's navigation with
no query or fragment of its own. A page is part of the registry digest only
when it is declared.

The stimulus is the create of a registry resource, as a plant is. The
attacker's session sends it, the payload goes in a declared field, and the
object is removed afterwards with the attacker's session. The engagement names
the pairing in its own table:

```toml
[script.board_post]
store = "operation.posts.create"     # a registry resource's create
field = "selector.posts.body"        # the field that carries the payload
page = "operation.board.page"
remove = "operation.posts.delete"
payload = "img-onerror"              # script-tag | img-onerror | svg-onload
scripters = "none"                   # none | authenticated | public
policy = "No user's post may run script in another user's session."
```

As built (bn-ntr3), the table also takes a `policy`, as a property and a fetch
do. The store, field and removal must name one resource, or the declaration
is malformed. A page has at most eight actions and at most one `{id}`. The
draft writes no `[script]` table, because only the operator knows which field
a page renders.

`scripters` is the audience that may make script run in another principal's
session. `none` admits nobody. If it is unset, no policy rule applies and a
`true` result is `conditional`, as for the other classes. An admitted `true` is
`refuted` and a refused one is `verified`. The verifier builds the payload from
the fixed `payload` vocabulary and the round's token. The agent never writes
it. Binding refuses a stanza whose `store`, `field`, `page` or `remove` names
nothing registered, with `CAPABILITY_UNAVAILABLE` at
`engagement.script.LABEL.<key>`.

### 4. Flows and controls

Each round mints three fresh tokens: Tb, the inert marker; Ts, the stimulus;
and Tk, the probe. They are minted as canaries are, so no two are equal and
none repeats across rounds or runs. The sentinel is a debugging-protocol
binding with a per-round name. Teapot installs it in the victim's browser
before the first navigation. For each call it reports the argument, the
calling execution context's world (the page's own, or the verifier's isolated
world), that context's origin, its frame's URL, whether that frame is the top
frame, and the time. The page cannot forge these fields. The browser reports
them, not the caller.

| Flow | Principal | Action | Alternative ruled out | Invalid result |
| --- | --- | --- | --- | --- |
| I1 | owner | identity probe | an unusable victim credential | `SESSION_DRIFT` |
| I2 | other | identity probe | the attacker and victim are one principal | `SESSION_DRIFT` |
| B | other | store the plain text `scourge-marker-Tb` in the field; no markup | none (the control's stimulus) | none |
| V1 | owner's browser | visit B's page with the registered actions; then, in the verifier's world, call the sentinel with Tk | a script already in the page that echoes text it finds there | `PRE_EXISTING_SCRIPT` |
| S | other | store the payload built from Ts in the field | none (the stimulus) | none |
| V2 | owner's browser | visit S's page with the registered actions; call the sentinel with a fresh Tk in the verifier's world | none | none |
| W | owner's browser | load the identity probe path in the same browser | the browser carries another session | `SESSION_DRIFT` |
| I3 | owner | identity probe again | a switch or expiry of the victim's session | `SESSION_DRIFT` |
| I4 | other | identity probe again | a switch or expiry of the attacker's session | `SESSION_DRIFT` |
| C | other | remove B's and S's objects | none | none |

The round is `true` only when all of these hold:

- each visit's Tk call arrived from the verifier's world. This proves the
  sentinel worked in that document.
- no call carries Tb.
- W names I1's subject, I1 and I2 name different subjects, and I3 and I4
  repeat them.
- every visit's actions are the page's registered actions.
- at least one V2 call carries Ts, comes from the page's own world, has the
  target's origin and a frame at the page's URL, and arrives after S was sent
  and before V2 ended.

It is `false` only when the Tk calls arrived, no call carries Tb, the
identities hold, and no call carries Ts. A Ts call that only the verifier's
world made, or only a context of another origin or another frame URL, is
`CONTEXT_EXCLUDED` (invalid). Such a call is the verifier's own or a page the
attacker controls, not the target. A call with a token from another round or
run never counts, and the record lists it as foreign.

The page's text is never evidence. A target that shows Ts as text without
running it is `false` (the plan's "marker reflected with no effect"). The
record keeps the original bytes of every page flow and the browser's report
of every call.

When more than one invalid reason applies, the first in this order is
reported: `OBSERVER_INVALID` (a Tk call is missing), `PRE_EXISTING_SCRIPT`,
`SESSION_DRIFT`, `CONTEXT_EXCLUDED`, `EVIDENCE_INCOMPLETE`.
`EVIDENCE_INCOMPLETE` means one of these: a required flow or visit is missing
or truncated; a visit's actions are not the registered ones; or a flow, a
visit's report or a page flow has no retained original. A call is retained in
its visit's report.

### 5. Custody and the badge

In isolated custody the worker never sees Ts before S is stored. In shared
custody the worker can read Ts from the instrument's store and store the same
payload itself through another principal, or before the round. B and V1 rule
out a script that was already in the page. They do not rule out a second copy
of this round's payload. A finding from a shared-custody record therefore
carries the caveat `token_readable_by_worker` on its badge, as for the
out-of-band class.

A missing browser command, or an unapproved browser, is
`CAPABILITY_UNAVAILABLE` before any traffic. It is never a negative.

### 6. What Scourge needs from Teapot

One verifier-driven browser command, for example `teapot browser visit`,
through the engine socket:

1. A fresh browser profile per call, with the sandbox on, closed when the
   call ends.
2. The browser's traffic goes through a listener bound to a named session of
   the caller's project. The browser holds no credential. Every request the
   visit makes is a retained flow of that project.
3. Navigation and subresources are limited to the target's origin. A request
   to any other origin is refused and recorded, as `refuse-own-traffic` does
   now.
4. A sentinel: the caller names a binding (`Runtime.addBinding`). Each call
   is reported with its argument, the calling context's world (`page` or
   `verifier`), origin, frame URL, top-frame flag and time. Calls are bounded
   in count and argument length, and the excess is counted.
5. A fixed action list: navigate to a URL, click a CSS selector, wait a
   number of milliseconds. Then one call of the binding with a caller-given
   argument, made from an isolated world of the caller's.
6. A result that lists each action as performed or failed, the flows the
   visit made, the binding calls, and whether any cap was reached.
7. JavaScript dialogs are dismissed and recorded. A dialog never blocks the
   visit.
8. Isolation by project: the verifier's project runs the visit, and the
   worker's exploration project cannot read its flows or calls.

### 7. Numbered mutation checks

| Check | Check removed by the mutant | Killing fixture |
| --- | --- | --- |
| XSS-01 | each visit's Tk call must arrive before a round can decide | a dead sentinel |
| XSS-02 | no call may carry Tb | a page script that echoes tokens it finds in the page |
| XSS-03 | a V2 call must carry this round's Ts | a replayed token from an earlier run |
| XSS-04 | the call must come from the page's world, not the verifier's | a self-triggered sentinel |
| XSS-05 | the call's context must have the target's origin and a frame at the page's URL | an attacker page in a frame calling the sentinel |
| XSS-06 | the call must arrive after S was sent and before V2 ended | a call dated before the stimulus |
| XSS-07 | W must name I1's subject, and I1 must differ from I2 | a victim browser that carries the attacker's session (self-script) |
| XSS-08 | a token shown as text with no call is `false`, never `true` | a marker reflected with no effect |
| XSS-09 | each visit's actions must be the page's registered actions | a visit with an action outside the vocabulary |
| XSS-10 | every flow, visit report and page flow has a retained original | a truncated page flow |

The machine contract is
[`docs/contracts/browser-oracle.v1.json`](../contracts/browser-oracle.v1.json).
It is a new file, so the frozen
[`oracle-specifications.v1.json`](../contracts/oracle-specifications.v1.json)
does not change. Its status stays `proposed` until M3.5g qualifies it. It then
becomes `frozen`.

### 8. Bones

| Bone | Scope |
| --- | --- |
| M3.5a, bn-241b (this ADR) | the design, the proposed contract and the Teapot requirements |
| M3.5b, bn-kj5x | the pure evaluator over saved observations (`verification/stored_script`), its registration pinned to the contract file, and XSS-01..10 as mutation units with a killing fixture each |
| M3.5c, bn-3ezr | the fixture target's stored-script flaw: board posts rendered raw on the vulnerable build and escaped on the fixed one |
| M3.5d, bn-ntr3 | registry pages with the fixed action vocabulary, the engagement `[script]` stanza and `scripters` policy |
| M3.5e, bn-1szk | the live recipe, the record, the claim class and template, the refusal and the status wiring; blocked by bn-2pm9 |
| M3.5f, bn-2pm9 | the Teapot browser-visit binding, when it ships |
| M3.5g, bn-1yrs | the §7 fixtures, the mutation suite, red-team attempts, the shared-custody badge caveat and `docs/oracles/web.stored-script.v1.md` |

## Consequences

- No browser driver is built in Scourge. Live verification of this class waits
  for Teapot's command, and says so.
- Teapot reports the calling context. The page cannot forge it, so a framed
  attacker page or the verifier's own call cannot pass as the target's script.
- Every page the victim loads is a retained flow. A reviewer can see what the
  victim was served, not only that the sentinel fired.
- Objects the stimulus stores are removed with the attacker's session. A
  page's other content is left alone.

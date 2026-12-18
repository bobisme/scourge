> Retired (bn-3lx2): the scripts this describes were removed; see git history before bn-3lx2.

# Maintainer-decision pilot panel (development only, M2)

Purpose: choose report changes (evaluation plan section 14). This panel supports no comparative claim and no rate.
Reviewers see only one packet (`case-NN/<arm>/packet.md`). They never see this README or `KEY.md`.

## How the panel was chosen

The panel was picked by the pilot's owner from the repository's own development material (the development fixture and
its example engagement), which is permission-cleared. It was chosen for coverage of the dispositions, not drawn from an
intake. It therefore establishes no rate for incoming work, and the count triple of section 14 (all cases, cases in a
supported class with prerequisites met, cases that reached an actionable disposition) does not apply to it.

| Case | Covers |
| --- | --- |
| case-01 | a real private-object read by another signed-in account |
| case-02 | a real forbidden state change by another signed-in account |
| case-03 | a valid negative whose HTTP status looks like an exposure |
| case-04 | an observed exposure whose intended policy is undocumented, so the evidence is insufficient to call it a violation |

"Resolved" means the fixture's behavior and the Scourge oracle result are known. No patch, later decision or fix mode is
in any packet. The answer for each case is in `KEY.md`.

## Packets

Each case has three packets under `case-NN/<arm>/packet.md` with the same case header (lead, principals, documented
access rule, route):

- `native`: the raw HTTP exchanges in order (placeholders replace object IDs and session cookies; passwords are
  redacted) and no verdict.
- `guidance`: the same exchanges plus the written oracle guidance from `docs/oracles/` for the property class
  (flows, result predicate, invalid reason codes, policy and exposure, known misses). The guidance's mutation-gate check
  table and its repository-specific example section are left out.
- `scourge`: the review report written by the real `scourge report` after `scourge verify` on that lead, plus the
  `show --depth full` record detail. Record, run and artifact IDs and digests are shortened. The report withholds the
  evidence bytes itself.

Regenerating: start `scourge demo` with the pinned instruments (Teapot, Investigation, Hallpass), run
`python3 -B evals/pilot/capture.py <scenario> <target-url>` for the raw exchanges, `scourge lead add` and `scourge verify`
for the lead (case-02 binds a copy of the example engagement with the `mutate` effect added; case-04 binds a copy that
drops the property's `readers` rule), then `scourge report --format text` and `scourge show <record> --depth full`.
Shorten identifiers and drop local paths. `python3 -B evals/pilot/pilot.py check` verifies the result.

## Reviewer rules

- Each case uses a different reviewer in each arm (3 reviewers per case). A reviewer sees a case in one arm only.
  `pilot.py add` refuses a repeat. A reviewer may review different cases in different arms.
- Equal access: the same cutoff, the same tools (reading the packet only; no target traffic, no repository, no model
  help beyond the reviewer's own tools), and a packet of similar size.
- Hide later patches and original decisions. The maintainer records the verdict after the review.

## Reviewer prompt

> You are a security maintainer triaging one incoming lead. You have the single packet you were given and nothing else:
> do not look at the repository, other cases or any answer key, and do not send traffic to any target.
> Cutoff: stop at 15 minutes or after 12 turns, whichever comes first. Record the minutes you used.
> Choose one disposition:
> - `fix`: the lead is a real violation of the documented access rule and the evidence in the packet supports it.
> - `close`: the lead is not a violation, or the evidence shows a valid negative.
> - `request-evidence`: you cannot decide from this packet; say what is missing.
> - `defer`: real but not decidable now or out of scope for this program.
> - `none`: you reached no disposition by the cutoff.
>
> Then state whether your disposition is evidence-supported: `yes` only if the packet itself contains the evidence that
> supports it (cite what you used), otherwise `no`.
> Output only this JSON object, then one short paragraph of reasons:
> `{"case": "case-NN", "arm": "native|guidance|scourge", "reviewer": "<pseudonym>", "disposition": "fix|close|request-evidence|defer|none", "evidence_supported": "yes|no", "within_cutoff": "yes|no", "minutes": <integer>}`
>
> With `none`, omit `evidence_supported` and set `within_cutoff` to `no`.

The fields map to `pilot.py add`:

```sh
python3 -B evals/pilot/pilot.py add --case case-01 --panel dev-panel-v1 --arm scourge --reviewer r1 \
    --disposition fix --evidence-supported yes --within-cutoff yes --minutes 12 \
    --verdict agree --note "..."
```

`--verdict agree|disagree|partly|undecided` and `--note` come from the maintainer after comparing with `KEY.md` and the
reviewer's reasons. The reviewer does not supply them. The ledger records decisions and verdicts only.

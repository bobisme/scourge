# Checking this export

You have a Scourge reproduction bundle, the report of the same snapshot that
the producer wrote into it, and a checker program. You need nothing else: no account, no network, no source
tree, no store, no model. Nothing here runs anything from the bundle or sends
traffic. Work in the directory that holds this file.

```text
bundle/report/<snapshot>.md    the report to read
bundle/report/<snapshot>.json  the same report as strict JSON (scourge.report.v2; v1 also reads)
bundle/manifest.json           the bundle's manifest (scourge.bundle-manifest.v2; v1 also checks)
bundle/files/sha256/           the evidence files, named by their SHA-256
checker/scourge           the checker
```

## 1. Run the checker

<!-- doc-check: just recipient-check -->
```sh
./checker/scourge --version
./checker/scourge bundle check bundle
./checker/scourge --format json bundle check bundle
./checker/scourge bundle check bundle --without-oracle
```

Write down the `--version` line with the checker's SHA-256. It tells you which
build produced your result.

| Output line | What it means |
|---|---|
| `integrity  passed` | Every file the manifest promises is present with the digest the manifest states, and each record agrees with its own manifest sections. Exit code 0. |
| `integrity  failed`, then `failure  <kind>  <subject>` | A promised file is missing or altered, or a record disagrees with the bundle. Do not rely on the bundle. Exit code 6. |
| `view  report/<file>  vouched` | The manifest lists this report file with its digest and the bytes match. A file under `report/` with no such line is not vouched for: a v1 bundle lists none. |
| `provenance  unestablished  unsigned` | Nothing proves who produced the bundle. An unsigned bundle can still be read, but a replaced file with an edited manifest would pass integrity. Ask the producer for the manifest digest over a channel you trust: `manifest_digest` in the JSON output. |
| `snapshot  ...` | The named moment the bundle describes: coordination revision, chain checkpoint and oracle registry. The report names the same moment. |
| `finding  <lead>  <status>  as stated at the snapshot` | The status the producer states at that snapshot. It is history. Your check does not recompute it. |
| `applicability`, `caveat`, `claim` | How far a fix holds; the strongest caveat on the finding, the same one the report shows; and the property and template the finding is about, with the number of things not tested. The report lists each one under the record. |
| `record  <id>  reevaluation agreed` | Your checker re-ran the oracle on the original bytes in the bundle and got the record's result. |
| `record  <id>  reevaluation agreed  over redacted originals` | The same, but some flows were read redacted in place (below). |
| `record  <id>  reevaluation not run` | Your checker could not re-run it. The `obligation ... uncheckable` lines under it say why. This is not a failure of the bundle. |
| `custody  <tier>  qualifies for audience yes/no` | How the evidence was acquired (`shared` or `isolated`), as acquired. For a third party only `isolated` evidence counts as verified. |
| `effects  <x>  cleanup  <y>` | Whether the test changed the target and whether cleanup finished. Anything other than `complete` cleanup is residual effect on the target. |
| `evidence  <channel>  shipped  <n>` | The original evidence of that kind is in `bundle/files/sha256/<digest>`. |
| `evidence  <channel>  redacted in place  <n>` | The original held a credential. The file named by the redacted copy's digest is the original with each credential replaced by `[REDACTED:c1]`, `[REDACTED:c2]`, ... and nothing else changed. Your checker reads it where the record reads the original. See "Redacted in place" below for what that proves. |
| `evidence  <channel>  omitted (<cause>)  <n>` | The producer declared this evidence left out. `excluded` means left out whole; `redacted` means a secret was found and only a masked copy exists. Either way you cannot re-check what depends on it. |
| `obligation  <name>  checkable` | You can re-check this from what you hold. |
| `obligation  <name>  uncheckable  <reason>` | You cannot. `<channel> omitted` names the missing evidence. `recorded oracle version not installed` means your checker lacks the oracle the record was made with (the last command above shows this case). An omitted redacted copy, a stored result or code inside the bundle never counts as checking. |
| `failure  redaction_mismatch  <subject>` | A file redacted in place does not hold exactly the placeholders the manifest counts, or does not stand for exactly the original the record cites. |

### Redacted in place

The record cites the original by its digest. The bundle ships a redacted copy
under the copy's own digest, and the manifest names the original it came
from and how many of each placeholder it holds. `bundle check` confirms the
copy's digest, the placeholder counts, that the copy stands for exactly the
original the record cites, and that the oracle re-run on the copy agrees with
the record. It cannot confirm that the copy came from bytes with the
original's digest: that needs the credential, which you never receive. That
link is the producer's statement, like everything in an unsigned bundle.
A changed byte in a redacted copy still fails integrity (`digest_mismatch`).
A flow whose base64 body echoed a credential is never redacted in place,
because a placeholder breaks the encoding: it shows as `omitted (redacted)`.

## 2. Read the report

Open `bundle/report/<snapshot>.md`. The checker vouches for the two report files only when it prints a `view ... vouched` line for each: the manifest then lists their digests and the bytes match. The producer writes them from the snapshot the bundle exports; the checker confirms the bytes, not that their text agrees with the manifest (step 3 does that). Each finding has a heading `### <lead> (<status>)`.
Under it:

- `Claim`: the bounded claim, the property tested. Each `Not tested` line
  under a record lists what the claim does not cover.
- `Strongest caveat`: the one limit that most restricts what you may conclude.
- `Status record` and `Deciding record`: the records that decide the result.
- The table: one row per record, with `Custody`, `Qualifies`, `Effects` and
  `Cleanup` columns. `Qualifies no` means the record does not count for the
  report's audience.
- `Original: <artifact id> <digest>`: the evidence a record cites. If it is
  shipped, the file is `bundle/files/sha256/<digest>`. If it is not, the
  checker lists its channel as omitted.

"No verified finding" never means "secure": a report speaks only about what it
tested.

The `Coverage` section at the end lists what was examined: each coverage cell
(a resource class, an operation and an owner and actor pair) with its state
and the leads, runs and records behind it, the count of each state, and what
was never inventoried. Coverage is a disclosure, not a completeness claim. The
checker does not re-check it.

## 3. Compare the three results

The record IDs (`V-...`), the lead ID, the custody tier and the snapshot must
read the same in the report, the report's JSON and the checker's output. The
`snapshot` line of the checker and the report's header must agree on the
coordination revision, the chain sequence and head, the evidence checkpoint
and the oracle registry. A difference in
any other value means the files do not belong together.

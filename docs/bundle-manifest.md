# Reproduction bundle: `scourge.bundle-manifest.v2`

**Status** · M2.5.2 (bn-bv9) and M2.5.3 (bn-2ey); v2 (bn-3d3o) adds
redaction in place, the finding's caveat and vouched report views. `bundle
check` reads v1 and v2; an export writes v2. The export side is
`scourge_core::bundle`; the recipient check is `scourge bundle check PATH`
(`scourge_core::bundle::check`), described in
[Checking a bundle](#checking-a-bundle-scourge-bundle-check) below.

A reproduction bundle is a directory. Scourge assembles it from a named
snapshot (plan §10.3) and Investigation reads by artifact ID (plan §9.2). It
never calls an Investigation export operation. This file is the normative
description of the layout and the manifest. A change to a field name, a value
or a rule below is a new schema version, not an edit.

## Layout

~~~text
<bundle>/
  manifest.json            scourge.bundle-manifest.v2, canonical JSON
  files/sha256/<digest>    the exact bytes whose SHA-256 is <digest>
  report/<name>            the report views of the same snapshot (v2: listed under views)
~~~

- `manifest.json` is canonical JSON: object keys sorted at every depth,
  compact, UTF-8. Unknown fields are refused at every level.
- Every other file is content-addressed. Its path is `files/sha256/` followed
  by the lowercase hex SHA-256 of its bytes. No path carries record content,
  so a path cannot leak a secret.
- Two exported artifacts with the same bytes share one file.
- The producer writes the directory under a private staging name, flushes
  each file and directory, and renames it into place. It never replaces an
  existing path (plan §9.1).

To check integrity without Scourge: for each entry in `files`, hash the bytes
at `path`. The hash must equal `digest` and the last path component. A
promised file that is absent, or a file whose hash differs, is an integrity
failure. `scourge bundle check` does this and more; see below.

## Manifest

| Field | Meaning |
| --- | --- |
| `schema` | `scourge.bundle-manifest.v2` (an export writes it) or `scourge.bundle-manifest.v1` (still checked). The fields marked v2 are required in v2 and refused in v1. |
| `producer` | `name` and `version` of the Scourge build that wrote the bundle. |
| `investigation` | `version`, `source_commit` and `binary_sha256` of the qualified Investigation build that served every read, and `read_interface`, the shipped interface used (`inv.selector.v1` evidence read by artifact ID). |
| `snapshot` | The named snapshot: `coordination_revision`, the chain checkpoint `chain`, Investigation's own checkpoint `evidence` as it reported it, the oracle `registry_version`, and `freshness` (`current` or `historical`, plan §10.3). |
| `audience` | `internal` or `third_party` (plan §5.1). |
| `redaction` | The redaction policy: transformation `version`, the `placeholder` (v1: `[REDACTED]`; v2: the pattern `[REDACTED:<tag>]`), the secret spellings (`forms`) that were replaced and, v2, `substitutions`: one `{tag, placeholder}` per declared secret (`c1`, `c2`, ... in declaration order; never a value or a length). |
| `files` | One entry per exported artifact (below). |
| `omissions` | One entry per omitted channel and reason (below). |
| `findings` | Sections 1 to 8 of plan §10.1 for each selected lead. |
| `checking` | Section 9 of plan §10.1. |
| `views` | v2: each report file under `report/` with its `path`, `digest` and `size_bytes`. `bundle check` vouches for the bytes of each one listed; a file there that is not listed is not vouched for. |

### `files[]`

| Field | Meaning |
| --- | --- |
| `path` | `files/sha256/<digest>`. |
| `digest`, `size_bytes` | SHA-256 and length of the file bytes. |
| `artifact` | The Investigation artifact (`artifact_id`, `digest`) whose exact bytes the file holds. `artifact.digest` equals `digest`. |
| `form` | `original`: the artifact a record cites, byte for byte. `redacted`: a derivative that Investigation recorded for this export, whose original is declared omitted. `redacted_in_place` (v2): a derivative that stands for its original (below). |
| `channels` | The evidence channels that cite the artifact (below). |
| `derived_from` | Present exactly when `form` is not `original`: the `original` artifact, the lineage `transformation` and `version` Investigation recorded (`scourge bundle redaction`, `scourge.bundle-redaction.v2`; v1 bundles name `.v1`), and, exactly for `redacted_in_place`, `substitutions`: each tag whose placeholder occurs in the file with its `count`. |

A redacted derivative is an ordinary Investigation artifact with its own ID,
digest and lineage. Its original stays in Investigation unchanged and still
resolves to its original digest (INV-27). A `redacted` file never satisfies an
obligation (plan §10.2).

### Redaction in place (v2)

A target whose every request carries the bound session cookie would
otherwise ship every flow omitted. A `redacted_in_place` file is the original
with each spelling of each declared secret replaced by that secret's tagged
placeholder, and no other byte changed. The record keeps citing the original
O (ID and digest D_o); the file is the derivative R with its own digest D_r.
The manifest chains them: the entry's `artifact` is R, `derived_from.original`
is O, `derived_from.substitutions` counts the placeholders in R.

The exporter ships an original in place only when every channel citing it is
`flow` or `identity_probe` (the oracle reads a retained response from them,
never a credential), the original holds no `[REDACTED:` text of its own, and
the compiled oracle, re-evaluating each record that cites it over exactly the
bytes that ship, agrees with the record. Otherwise the original is declared
omitted with cause `redacted`, as in v1.

`bundle check` vouches, across the redaction step, that:

1. R's bytes hash to D_r and have `size_bytes` (else `digest_mismatch` or
   `size_mismatch`);
2. R holds exactly the counted placeholders of declared tags and no other
   `[REDACTED:` text (else `redaction_mismatch`);
3. `derived_from.original` is exactly the artifact the record cites, ID and
   digest, it is cited only as `flow` or `identity_probe`, and it is neither
   also shipped nor declared omitted (else `redaction_mismatch` or
   `redaction_out_of_channel`);
4. the recorded oracle, reading R where the record reads O, agrees with the
   record (else `reevaluation_disagrees` or `reevaluation_failed`).

It does not vouch that R was derived from bytes hashing to D_o: recomputing
D_o needs the secret, which never ships (INV-23). That link is the producer's
statement and Investigation's lineage record, exactly as unauthenticated as
the rest of an unsigned bundle (see Provenance). Before v2 those originals
were omitted and nothing about them could be checked, so the recipient learns
strictly more, and every tamper it could detect before it still detects.

### Channels and `omissions[]`

A channel is named by the record field that cites the artifact.

| Channel | Cited at | Obligations affected when omitted |
| --- | --- | --- |
| `verification_record` | the record itself | all eleven |
| `experiment` | the lineage input whose digest is `experiment_digest` | claim, setup, causality, oracle, reproduction |
| `flow` | `rounds[].flows[].original` | observation, causality, oracle, reproduction |
| `identity_probe` | `rounds[].identities[].original` | capability, oracle |
| `target_identity` | `target.tls_identity`, `retest.paired_baseline_target` | target |
| `edit_surface` | `edit_surface_start[]`, `edit_surface_end[]` | disclosure |
| `accounting` | any artifact inside `accounting` | disclosure |

A record that cites an artifact anywhere else is refused with
`INTEGRITY_FAILURE`; the exporter does not guess a channel.

Each omission has `channel`, `reason`, `artifacts` (the omitted originals by ID
and digest) and `obligations` (plan §5.4). `reason` is `excluded` when the
exporter left the whole channel out, or `redacted` when the original held a
declared secret and only its derivative ships. An omission names what is
missing and what it affects. It never includes the omitted content.

Every artifact a selected record cites, plus each record and its experiment,
appears exactly once: as a `files` entry with `form: original`, as the
`derived_from.original` of a `redacted_in_place` entry, or in `omissions`. An artifact cited by two channels is listed under each. Artifacts
named only as a lead event's evidence are references and are not exported.

### `findings[]`

Each finding names `lead_id`, its `status` at the snapshot for the audience
(`status`, `lead_state` and `last_outcome` for a lead, `applicability`,
`status_record`, `deciding_record`, `qualified`, `policy_source` and, v2,
`caveat`: the `code` and `text` of the strongest caveat, the one the report of
the same snapshot shows for the finding) and
`records`, the lead's record IDs in chain order. The eight sections follow.
Per-record sections carry `record_id`.

| Section | Field | Contents |
| --- | --- | --- |
| 1 | `claim` | `property` and `template` from the latest record, `observed` (per record: kind, result, exposure, fields crossed), and `not_tested`, the oracle's known misses. |
| 2 | `versions` | Profile, template, oracle ID, version and digest, experiment digest, verifier and instrument versions and digests, and `operator_registry_digest` for a record verified through operator-declared registry entries (absent for built-in entries). |
| 3 | `target` | Target identity and strength, environment kind, observation window. |
| 4 | `principals` | Each principal role with its instrument session names (credential references, never values), each record's policy rule, and the policy source. |
| 5 | `experiment` | The experiment artifact, run ID, slots (digests, never values) and every flow and identity probe with its original, completeness and decoder. |
| 6 | `custody` | Custody tier as acquired, `qualifies_for_audience`, target isolation, enforcement, accounting and edit-surface evidence, and the stated limits of the tier and of the target isolation. |
| 7 | `oracle` | Result and reproduction, per-round result, exposure and reason codes, and the known misses. |
| 8 | `challenges` | Every attributed lead event (objections included), per-record effects and cleanup outcome, and what would invalidate the finding. |

Export never changes a custody tier. A shared-custody record exported for a
third party keeps `custody: shared` and has `qualifies_for_audience: false`
(INV-47, INV-50).

### `checking`

Section 9: the chain `checkpoint`, the `schemas` the bundle uses
(`scourge.bundle-manifest.v2`, `scourge.verification.v1`,
`scourge.accounting.v1`), the file `layout` and offline checking
`instructions`.

## Redaction

The exporter takes a set of declared secrets. Each must be at least 8 bytes
and must not occur in the placeholder. For each secret it replaces the exact
bytes, the percent-encoded spelling (upper and lower case hex), the
JSON-escaped spelling and every base64 spelling with its tagged placeholder
`[REDACTED:<tag>]` (v1: `[REDACTED]` for all), in every exported artifact and
in every string in the manifest. A placeholder names which declared secret it
replaced, never its length. Anything still found after redaction refuses the
export and no bundle is written. The policy's `forms` are `exact`,
`percent_encoded`, `json_escaped`, `base64_standard` and `base64_url_safe`
(bundles before bn-1tbf list only the first three).

Base64 (bn-1tbf). Teapot keeps request and response bodies base64-encoded, so a
body that echoes a credential holds it only as base64 characters, which
depend on where the credential starts in its 3-byte group. For each of the
three alignments the exporter takes the characters that encode the secret's
bits alone, trimming any character that mixes in a neighbouring byte, so the
spelling matches whatever surrounds it, padded or not, in the standard (`+`,
`/`) and the URL-safe (`-`, `_`) alphabet. An 8-byte secret still pins at least
10 characters (60 bits) at every alignment, so a chance match in other
encoded bytes is about one in 2^60 per position; that is why the 8-byte
minimum also holds for base64. A placeholder inside a base64 value breaks the
encoding, so an original holding a base64 spelling never ships in place: it
is declared omitted with cause `redacted`. The export result
(`bundle_export.redacted_spellings`) names, per
redacted original, which spelling of which tag it held (`exact`,
`percent_encoded`, `json_escaped`, `base64_standard(offset=N)`,
`base64_url_safe(offset=N)`), never a value. Other encodings (hex, base64
wrapped across lines, a JSON `\/` escape inside base64) are not detected, so
declare such a spelling as a secret of its own.

Personal data that is not a declared secret is removed by omitting its
channel.

## Producing a bundle

`scourge_core::bundle::export(evidence, selection, options, destination)`:

- `Selection::new(audience)` and `Selection::push(lead, origin, coherent_read)` collect
  leads read for that audience. Reads from different snapshots are refused.
- `ExportOptions` holds the declared `secrets`, the channels to `omit` and the
  report `views` to write and list.
- Every record is read again by ID, its digest checked against the snapshot
  reference, and its citations read by ID with digests checked. A mismatch
  is `INTEGRITY_FAILURE` and no bundle is written.

`scourge bundle export [--audience A] [--omit CHANNEL]... [--secret-file PATH]...
[--output PATH]` calls it for every lead of the engagement at one named
snapshot, as `report` reads them, and writes
`.scourge/generated/bundles/<snapshot id>/` unless `--output` names the
destination. The snapshot id is the one `report` names for the same audience.
The export is refused with exit 6, and writes nothing, when the snapshot fails
integrity or a declared secret remains. Every credential bound with
`init --runtime` is redacted; `--secret-file` adds more.

The native witness is
`bundle_export_reads_by_id_and_records_redaction_lineage` in
`crates/scourge-core/tests/evidence.rs`; run it with
`SCOURGE_INVESTIGATION_BIN=... just evidence-bridge-check`.

## Checking a bundle: `scourge bundle check`

~~~text
scourge [--format text|pretty|json] bundle check PATH
~~~

`PATH` is the bundle directory. The command needs no workspace, operator
binding or state directory, and refuses `--workspace` and `--engagement`. It
runs nothing from the bundle, opens no socket, starts no process and reads
nothing outside `PATH` (plan §10.2, INV-15). It returns three separate results
(plan §10.2), in the response member `bundle_check`
(`scourge.bundle-check.v1`):

| Result | Field | Values |
| --- | --- | --- |
| Integrity | `integrity.status`, `integrity.failures[]` | `passed` or `failed`; each failure has a `kind` and a `subject` (a promised path, artifact ID or record ID, never file content) |
| Provenance | `provenance.status`, `provenance.reason` | always `unestablished`, `unsigned` in v1 and v2 (below) |
| Inspectability | `findings[].records[].obligations[]` | per record and obligation (plan §5.4): `checkable`, or `uncheckable` with `reasons` |

Per finding the report also carries `claim` (the property and template, what
each record observed, and what was not tested), and per record `custody` (tier,
whether it qualifies for the audience, target isolation), `effects` (effects
and cleanup) and `evidence`: each cited artifact with its channel and
`availability`, which is `shipped`, `redacted_in_place`, `omitted` with its
`cause`, or `integrity_failure`. `views` lists the report files whose bytes
were vouched for. All of these are as the bundle states them; the manifest
sections they come from are compared with the shipped records (integrity).
`--without-oracle` checks as a recipient with no oracle of the recorded
version.

The response also carries `manifest_digest` (SHA-256 of the manifest bytes
checked), `snapshot` and `audience` exactly as the manifest names them, and,
per finding, `stated_at_snapshot`: the status the bundle states at that named
snapshot. That status is history. The check does not recompute it from live
state, and a historical receipt authorizes nothing (plan §10.2). Beside it,
each record shows what this recipient could check: `reevaluation` (`agreed`,
`disagreed` or `not_run`), `over_redacted_originals: true` when it read a
file redacted in place, and the obligations.

Exit codes follow the registry: 0 when integrity passes (whatever provenance
and inspectability say), 6 `INTEGRITY_FAILURE` when it fails (the full report
is still in `bundle_check`), and 2 `USAGE_ERROR` when `PATH` is not a readable
bundle. The text form prints one line per result, finding, record, obligation
and failure; integrity failures also print the error line on stderr.

### Integrity

Integrity fails (INV-04) when:

| `kind` | Meaning |
| --- | --- |
| `missing_file` | A promised file is absent. |
| `unsafe_file` | A promised path, or a directory on it, is a symlink, FIFO, device or directory. It is not opened. |
| `file_too_large` | A promised file is over 64 MiB, the most a recipient hashes. |
| `unreadable_file` | A promised file exists and cannot be read. |
| `size_mismatch`, `digest_mismatch` | The bytes differ from `size_bytes` or `digest` (a promised file or a listed view). |
| `entry_mismatch` | `path`, `digest` and `artifact.digest` do not name the same bytes. |
| `duplicate_artifact` | One artifact ID is promised with two digests. |
| `omitted_and_shipped` | An artifact is both an original file and a declared omission. |
| `omission_obligations` | An omission lists obligations other than its channel affects (table above). |
| `undeclared_redaction` | A `redacted` file's original is not declared omitted with reason `redacted`. |
| `redaction_mismatch` | A `redacted_in_place` file does not hold exactly its counted placeholders of declared tags, or its original is not exactly the record's citation, or is also shipped or declared omitted. |
| `redaction_out_of_channel` | A `redacted_in_place` file is cited by a channel other than `flow` or `identity_probe`. |
| `record_invalid`, `duplicate_record` | A record file is not one canonical `scourge.verification.v1` record per record ID. |
| `record_mismatch` | A record names another lead or engagement than its finding and snapshot. |
| `section_mismatch` | A per-record section (versions, target, experiment, custody, oracle, effects, policy rule) differs from the one derived again from the shipped record. |
| `undeclared_omission`, `record_missing` | A cited artifact or listed record is neither shipped as an original nor declared omitted. |
| `reevaluation_disagrees` | The local oracle re-evaluated the shipped originals and disagrees with the record. |
| `reevaluation_failed` | Re-evaluation refused the originals as malformed or inconsistent. |
| `linked_run_broken` | A run published as linked records (`part` in each record) has a part missing, repeated or out of order among its finding's records, or its parts disagree on the run. The subject is the first part listed. |

A declared omission and an unavailable oracle are never integrity failures
(F-45).

### Inspectability

An obligation is `checkable` when every original it depends on is shipped
intact (or, v2, redacted in place and vouched for as above) and, for the five obligations the oracle decides (capability,
observation, causality, oracle, reproduction), the record was re-evaluated by
a locally installed oracle of the recorded ID, version and digest and agreed.
The other six depend only on the channels that cite them (the table under
[Channels](#channels-and-omissions)). Otherwise it is `uncheckable` with one or
more reasons:

| `reason` | Meaning |
| --- | --- |
| `omitted` (`channel`, `cause`) | The channel's originals are declared omitted, `excluded` or `redacted`. |
| `integrity_failure` (`channel`) | The channel's originals failed integrity. |
| `oracle_unavailable` | This recipient has no oracle of the recorded version and digest. Nothing is substituted. |
| `reevaluation_disagrees` | The originals were re-evaluated and disagree. |

Re-evaluation needs every lineage input of the record, so an omitted channel
leaves all five oracle obligations uncheckable as well as the channel's own.
A `redacted` derivative, a stored result and anything executable in the
bundle never satisfy an obligation. The local oracles are the ones compiled into this
build (`LocalOracles::installed`); the bundle cannot add one.

### Withdrawn evidence

The manifest has no withdrawal field. The exporter reads every
artifact through Investigation's refusing `read`, so an export whose selected
records cite withdrawn (retracted) evidence fails with `INTEGRITY_FAILURE` and
writes nothing; it never ships withdrawn bytes as an original. `bundle check`
therefore treats each shipped original as not withdrawn at export. A
withdrawal made after export is invisible to an offline recipient, who has no
evidence store to ask; the named snapshot is the limit of what the bundle can
say. Shipping a lead whose evidence was retracted, with the affected channel
declared rather than refused, needs a new manifest version.

### Provenance

A manifest names its producer, but nothing in an unsigned bundle can
authenticate that claim, and a key or manifest supplied by the bundle itself
never can (plan §10.2). Neither manifest version carries a signature, so
every bundle is `unestablished` with reason `unsigned`, and can still be
useful. A copy whose file was replaced and whose manifest entry was edited to
the new digest passes integrity; only provenance could tell it from the
original, and for an unsigned bundle it cannot.

A signed bundle needs, in a new schema version: a detached signature over the
exact manifest bytes (whose SHA-256 is `manifest_digest`) by a producer key;
a recipient-owned trust policy outside every inspected tree, under the
operator's state directory like the operator binding (plan §3.3), naming the
keys and producers it accepts; and a check that verifies the signature only
against that policy and returns `established` only on a match. A key, a
certificate or a trust statement shipped inside the bundle is ignored.

### Hostile input

A bundle comes from someone else. The check fails closed:

- Every listed view must be `report/` and one file name of at most 128 bytes
  from `[A-Za-z0-9._-]` not starting with a dot, listed once.
- Every promised `path` must be exactly `files/sha256/<64 lowercase hex>`. An
  absolute path, `..`, `.`, an empty or extra component or any other spelling
  refuses the whole manifest with `USAGE_ERROR` before any file is read.
- Files are opened relative to a descriptor for `PATH`, one component at a
  time with `O_NOFOLLOW`, and only after `fstatat(AT_SYMLINK_NOFOLLOW)` shows a
  regular file; the opened descriptor must be that same file. A symlink on the
  way fails as `unsafe_file` and its target is never opened, even when it
  holds the right bytes. `manifest.json` itself must be a regular file.
- A manifest over 8 MiB is refused unread; a manifest that is not canonical
  JSON of this schema (malformed, duplicate member, unknown field, wrong
  shape, non-canonical bytes) is `USAGE_ERROR`. Neither panics.
- The manifest reader is the fuzz target `bundle_manifest`
  ([fuzz/README.md](../fuzz/README.md)); its corpus replays in `just check`.

The checked-in [`fixtures/contracts/bundle/complete`](../fixtures/contracts/bundle/complete)
is a complete v1 bundle exported from a genuine record, frozen as the v1
exporter wrote it. [`fixtures/contracts/bundle/redacted-v2`](../fixtures/contracts/bundle/redacted-v2)
is the same record exported as v2 with two values its flow heads carry
declared as secrets, so every flow ships redacted in place, plus one listed
view. The unit tests in `crates/scourge-core/src/bundle/check_tests.rs` keep
the v2 one current and check both, and `crates/scourge/tests/bundle_process.rs`
checks them with the stock binary under the Linux network, process and
watched-path guard. `just recipient-check` exports a real fixture target whose
every flow carries the bound session cookie and checks, in a network-less
jail, that the five oracle obligations are re-evaluated and agree with no
bound credential byte in any exported file.

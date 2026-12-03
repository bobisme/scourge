# Reproduction bundle: `scourge.bundle-manifest.v1`

**Status** · M2.5.2 (bn-bv9). The export side is implemented in
`scourge_core::bundle`. The recipient check (`bundle check`, bn-2ey) reads this
format and is not part of this change.

A reproduction bundle is a directory. Scourge assembles it from a named
snapshot (plan §10.3) and Investigation reads by artifact ID (plan §9.2). It
never calls an Investigation export operation. This file is the normative
description of the layout and the manifest. A change to a field name, a value
or a rule below is a new schema version, not an edit.

## Layout

~~~text
<bundle>/
  manifest.json            scourge.bundle-manifest.v1, canonical JSON
  files/sha256/<digest>    the exact bytes whose SHA-256 is <digest>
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
failure.

## Manifest

| Field | Meaning |
| --- | --- |
| `schema` | Always `scourge.bundle-manifest.v1`. |
| `producer` | `name` and `version` of the Scourge build that wrote the bundle. |
| `investigation` | `version`, `source_commit` and `binary_sha256` of the qualified Investigation build that served every read, and `read_interface`, the shipped interface used (`inv.selector.v1` evidence read by artifact ID). |
| `snapshot` | The named snapshot: `coordination_revision`, the chain checkpoint `chain`, Investigation's own checkpoint `evidence` as it reported it, the oracle `registry_version`, and `freshness` (`current` or `historical`, plan §10.3). |
| `audience` | `internal` or `third_party` (plan §5.1). |
| `redaction` | The redaction policy: transformation `version`, the fixed `placeholder` and the secret spellings (`forms`) that were replaced. |
| `files` | One entry per exported artifact (below). |
| `omissions` | One entry per omitted channel and reason (below). |
| `findings` | Sections 1 to 8 of plan §10.1 for each selected lead. |
| `checking` | Section 9 of plan §10.1. |

### `files[]`

| Field | Meaning |
| --- | --- |
| `path` | `files/sha256/<digest>`. |
| `digest`, `size_bytes` | SHA-256 and length of the file bytes. |
| `artifact` | The Investigation artifact (`artifact_id`, `digest`) whose exact bytes the file holds. `artifact.digest` equals `digest`. |
| `form` | `original`: the artifact a record cites, byte for byte. `redacted`: a derivative that Investigation recorded for this export. |
| `channels` | The evidence channels that cite the artifact (below). |
| `derived_from` | Present exactly when `form` is `redacted`: the `original` artifact, and the lineage `transformation` and `version` Investigation recorded (`scourge bundle redaction`, `scourge.bundle-redaction.v1`). |

A redacted derivative is an ordinary Investigation artifact with its own ID,
digest and lineage. Its original stays in Investigation unchanged and still
resolves to its original digest (INV-27). A redacted file never satisfies an
obligation (plan §10.2).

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
appears either as a `files` entry with `form: original` or in `omissions`,
never both. An artifact cited by two channels is listed under each. Artifacts
named only as a lead event's evidence are references and are not exported.

### `findings[]`

Each finding names `lead_id`, its `status` at the snapshot for the audience
(`status`, `lead_state` and `last_outcome` for a lead, `applicability`,
`status_record`, `deciding_record`, `qualified`, `policy_source`) and
`records`, the lead's record IDs in chain order. The eight sections follow.
Per-record sections carry `record_id`.

| Section | Field | Contents |
| --- | --- | --- |
| 1 | `claim` | `property` and `template` from the latest record, `observed` (per record: kind, result, exposure, fields crossed), and `not_tested`, the oracle's known misses. |
| 2 | `versions` | Profile, template, oracle ID, version and digest, experiment digest, verifier and instrument versions and digests. |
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
(`scourge.bundle-manifest.v1`, `scourge.verification.v1`,
`scourge.accounting.v1`), the file `layout` and offline checking
`instructions`.

## Redaction

The exporter takes a set of declared secrets. Each must be at least 8 bytes
and must not occur in the placeholder. For each secret it replaces the exact
bytes, the percent-encoded spelling (upper and lower case hex) and the
JSON-escaped spelling with `[REDACTED]`, in every exported artifact and in every
string in the manifest. Anything still found after redaction refuses the
export and no bundle is written. Spellings other than these, such as base64, are
not detected, so declare them as secrets of their own.

Personal data that is not a declared secret is removed by omitting its
channel.

## Producing a bundle

`scourge_core::bundle::export(evidence, selection, options, destination)`:

- `Selection::new(audience)` and `Selection::push(lead, coherent_read)` collect
  leads read for that audience. Reads from different snapshots are refused.
- `ExportOptions` holds the declared `secrets` and the channels to `omit`.
- Every record is read again by ID, its digest checked against the snapshot
  reference, and its citations read by ID with digests checked. A mismatch
  is `INTEGRITY_FAILURE` and no bundle is written.

The native witness is
`bundle_export_reads_by_id_and_records_redaction_lineage` in
`crates/scourge-core/tests/evidence.rs`; run it with
`SCOURGE_INVESTIGATION_BIN=... just evidence-bridge-check`.

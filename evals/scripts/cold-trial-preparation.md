# Cold-trial preparation boundary

The M1 skeleton uses the product's owned `demo` setup to prepare a real
development fixture, qualified Teapot project, canonical engagement manifest,
pass and Scourge binding. It does not construct grader-shaped substitutes.

The evaluator creates two new empty directories under separate trusted roots:
the worker workspace and a mode-0700 referee directory. It then runs the exact
pinned binaries without a model or provider credential:

```sh
scourge --format json demo WORKSPACE \
  --teapot /absolute/pinned/teapot \
  --investigation /absolute/qualified/investigation \
  --managed-guide false \
  --referee-root REFEREE_ROOT
```

Use `--managed-guide true` for the managed cell. The executable cell never
creates `AGENTS.md`; the managed cell installs the ordinary owned Scourge block.
Supplying `--referee-root` also suppresses the tutorial lead suggestion, and a
fresh prepared workspace has no leads.

The referee root must already exist, be canonical, owned by the current user,
mode 0700, and disjoint from the workspace and Scourge state roots. A new
attempt requires an empty root. A restart may reopen only that workspace's
bound pending or settled transaction. The command holds a no-follow directory
descriptor, binds its device and inode into `transaction.json`, and performs
all protected file I/O relative to that descriptor. Artifacts are installed
through private temporary files, file `fsync`, a no-replace same-directory
rename, and directory `fsync`; an interrupted temporary file is retained as
invalid evidence rather than adopted. Every artifact is a single-link
owner-only regular file at mode 0600. The worker is never given the root.

Preparation retains:

- a unique fresh-process reset receipt and exact loopback target receipt;
- exact engagement source, pass bytes, canonical revision-1 manifest and empty
  manifest history;
- immutable response-body originals for all seven native Teapot
  `/app/api/me` flows, including Alice, Bob, anonymous, verifier sessions and
  two independent same-subject session pairs;
- only cookie and subject digests in the protected session map, never cookie
  values;
- exact Teapot and Investigation binary digests;
- native request-ceiling snapshots before and after preparation from a fresh
  private Teapot project and unique pass digest; the delta is only a
  fixture-specific completeness lower bound, while per-run debit attribution
  remains explicitly `unestablished`;
- a recursive digest/mode inventory of the worker-visible workspace; and
- a final settlement that binds every protected file.

The same-subject control is native target state, not a relabel: `alice` and
`alice_same` have different cookie digests and the same subject digest, as do
their verifier counterparts. The other cells use distinct Alice and Bob
subjects. The normal `scourge demo` command remains the tutorial path and still
installs the guide and returns the example lead command.

## Evaluator-owned native lifecycle

The native Codex harness has a separate hidden lifecycle. It is not a public
CLI capability and a worker cannot opt into it by spelling a flag. Before the
container starts, the host opens the existing private referee directory and
holds that original descriptor through final settlement. It creates a distinct
fixed transport descriptor 9 without overwriting another descriptor and passes
only descriptor 9 through the pinned `strace`/Podman/crun chain. The referee
path is outside every worker mount and is never placed in argv, environment, a
receipt, or retained worker evidence.

Container PID 1 gives the pre-Codex Scourge start process descriptor 9 plus one
one-shot Unix socket endpoint at descriptor 10. Scourge marks both descriptors
close-on-exec before setup, authenticates the other endpoint as PID 1 with the
current user-namespace UID and GID, and accepts the root identity only from the
fixed control record on that channel. It then requires the descriptor to be an
exact current-owner directory with full mode `0700` and the committed device
and inode. The owned fixture child keeps its runtime control in memory. The
evaluator copy returns only over that same private channel and is retained only
in PID 1 memory. Worker-readable demo stop authority stores only an
ownership marker and a domain-separated commitment over the socket, expiry and
token. The stop socket and its containing control directory stay private; a
separate Teapot runtime directory is persisted in worker-readable authority so
later Scourge commands can reach the running engine. Fresh start and stop both
recompute that commitment from the in-memory capability. PID 1 scans the
mounted state and workspace bytes for the raw socket, expiry and binary/text
token forms before Codex starts. Descriptor 9 and every alias to its inode are
closed and inventoried before that scan.

After Codex settles, PID 1 terminates any untrusted descendant that escaped the
Codex process group, opens a fresh authenticated descriptor-10 channel, and
issues the exact evaluator stop. Successful stop output alone is not accepted:
the originally authenticated fixture and historical Teapot engine PID/start
identities must both disappear. A failed or spoofed stop triggers bounded
fallback termination and makes the qualification fail. The worker can still
signal same-UID fixture processes and can attack availability of a pathname
control socket; such early teardown is detected and rejected, not claimed to
be prevented. Catchable timeout, signal, model/route failure, and ordinary
cleanup paths attempt the exact stop. Uncatchable SIGKILL, OOM, host power loss,
or kernel failure can only be handled by later absence recovery.

Stop every prepared runtime with the exact `demo.stop_argv` returned by the
start response. A pending transaction is written before target setup. A crash
retains that marker and every durable partial artifact. Restart can settle a
complete preparation against its matching active workspace, and can revalidate
an already settled workspace. Restart strictly decodes and cross-validates the
transaction, reset, target, preparation, session, accounting, workspace and
settlement receipts, every referenced digest, every identity original, the
exact declaration/manifest/pass binding, and both binary pins before allowing
settlement. A durable `workspace.json` without `settlement.json` is an explicit
pre-settlement state that a matching restart can validate and finish. An
incomplete or corrupt transaction is reported as unsettled; it is never
silently reused as a fresh attempt. A preparation or settlement failure must
not be graded.

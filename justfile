# Fast local suite. The host qualification lanes are listed in docs/m1-checks.md.
# Tests run under cargo-nextest, one process per test: under plain `cargo test`
# scourge-core's unit tests slow each other down in one process (~290s vs ~30s).
# nextest does not run doc tests, so those stay on cargo test.
test:
    cargo nextest run --workspace --all-targets --locked --no-fail-fast
    cargo test --workspace --doc --locked
    just broker-transport-check
    python3 -B fixtures/contracts/evidence/run.py --self-test
    just oracle-guide-example-check
    @echo 'Fast suite excludes native M1 qualification and later milestones. See docs/m1-checks.md.'

# Run the M1 process suites again through `scourge serve` and the socket
# client (isolated custody, bn-2v48). Operator commands the broker refuses
# from the worker (bn-3qi8) run directly, as the operator runs them.
# response_process renders in-process and spawns no CLI, so it has nothing to
# route. broker_process compares bytes; broker_refusal_process pins refusals.
# Selected with --workspace and a filter, not -p scourge: -p resolves
# dependency features differently and rebuilds scourge-core and scourge.
broker-transport-check:
    SCOURGE_TEST_TRANSPORT=broker cargo nextest run --workspace --all-targets --locked --no-fail-fast -E 'package(scourge) & (binary(entry_process) | binary(read_process) | binary(workspace_process) | binary(lead_process))'

# Run the printed isolated-tier worker setup (bn-13w6): `scourge serve` with
# its relay, then the printed rootless, read-only, offline Podman command. The
# worker explores through the relay and cannot see the control socket. Needs
# rootless Podman and the cached docker.io/library/debian:13-slim image; no
# network. Not part of `check`; the rendering checks are.
worker-boundary-check:
    cargo test --locked -p scourge --test worker_boundary_process -- --ignored --exact worker_following_printed_setup_explores_through_relay_and_cannot_reach_control_socket --nocapture

# Qualify this host for the isolated tier (bn-3pfw, INV-38): follow the printed
# worker setup with rootless Podman, probe the boundary from inside the worker
# (no network, read-only relay, no control socket, no store access) and write
# the qualification record that `scourge` reads for the custody badge and
# `status --details setup`. The record is results and digests only, in
# $XDG_STATE_HOME/scourge-qualification/. Not part of `check`.
qualify-isolated-custody:
    cargo test --locked -p scourge --test isolated_qualification_process -- --ignored --exact qualify_this_host --nocapture

# Run deliberately broken boundaries (network allowed, control socket mounted,
# relay or root filesystem writable) and require each to fail exactly its
# probe. Writes no record.
isolated-qualification-check:
    cargo test --locked -p scourge --test isolated_qualification_process -- --ignored --exact a_broken_boundary_fails_qualification --nocapture

# The eight tamper attempts (F-32) against deliberately weakened boundaries
# (writable store or instrument tree, network with and without the verifier
# owner's credentials): each attempt must be seen to succeed when the boundary
# lets it. Writes no record. The unweakened boundary's attempts all fail in
# `just qualify-isolated-custody`.
isolated-tamper-check:
    cargo test --locked -p scourge --test isolated_qualification_process -- --ignored --exact a_weakened_boundary_lets_the_tamper_attempts_through --nocapture

# Focused parser check: replay every checked-in corpus entry with its expected
# outcome, then run the mutation witnesses. Also part of `just test`.
parser-corpus-check:
    cargo test --offline --locked -p scourge-parser-fuzz

# Refuse a fuzz driver other than the recorded cargo-fuzz, including the
# `just fuzz-parsers` path, without compiling or launching a target.
fuzz-tooling-check:
    python3 -B scripts/test-fuzz-toolchain.py

# Optional coverage-guided run over one parser target using cached dependencies.
# New units and crash artifacts stay in a scratch directory; add a minimized
# crash to fuzz/corpus/<target>/ by hand. See fuzz/README.md. The recorded
# cargo-fuzz driver is enforced before this recipe compiles or launches anything.
[positional-arguments]
fuzz-parsers target seconds="120":
    #!/usr/bin/env bash
    set -euo pipefail
    target="$1"
    seconds="$2"
    seeds="fuzz/corpus/$target"
    if [[ ! "$target" =~ ^[a-z_]+$ || ! -d "$seeds" ]]; then
        echo "Invalid parser target. See fuzz/README.md." >&2
        exit 2
    fi
    if [[ ! "$seconds" =~ ^[1-9][0-9]{0,3}$ ]]; then
        echo "Duration must be an integer between 1 and 9999 seconds." >&2
        exit 2
    fi
    # cargo-fuzz builds the instrument and owns the libFuzzer flags, so the
    # recorded driver is part of the instrument: refuse any other version before
    # this recipe compiles or launches a target.
    cargo_fuzz="$(python3 -B scripts/check-fuzz-toolchain.py)"
    scratch="$(mktemp -d "${TMPDIR:-/tmp}/scourge-fuzz.XXXXXXXX")"
    mkdir "$scratch/corpus" "$scratch/artifacts"
    cp "$seeds"/* "$scratch/corpus/"
    revision="$(git rev-parse HEAD)"
    local_state="clean"
    if [[ -n "$(git status --porcelain)" ]]; then
        local_state="dirty"
    fi
    printf 'target=%s revision=%s tree=%s seeds=%s seconds=%s\n' \
        "$target" "$revision" "$local_state" "$(find "$seeds" -type f | wc -l)" "$seconds"
    printf 'toolchain=%s %s\n' \
        "$(cargo +nightly-2026-08-21 --version)" "$cargo_fuzz"
    CARGO_NET_OFFLINE=true cargo +nightly-2026-08-21 fuzz run --features fuzzing "$target" \
        "$scratch/corpus" -- \
        -max_len=16384 -timeout=5 -rss_limit_mb=1024 \
        -max_total_time="$seconds" -artifact_prefix="$scratch/artifacts/"
    printf 'corpus_after=%s crashes=%s scratch=%s\n' \
        "$(find "$scratch/corpus" -type f | wc -l)" \
        "$(find "$scratch/artifacts" -type f | wc -l)" "$scratch"

# Build and run the local fixture in a new directory outside the agent tree.
[positional-arguments]
fixture package_dir agent_tree port="3000":
    python3 fixtures/target/package.py --package-dir "$1" --agent-tree "$2" --port "$3"

# Build and check the external fixture and public engagement over loopback.
fixture-check:
    python3 -B fixtures/target/check-package.py

# Screen the development fixture from its scourge.fixture-package.v1 package:
# accounts, functional checks and the canary probe in every variant, then the
# referee catalog. The agent engagement must pass the built scourge's init and
# engagement check --plan. See docs/fixture-package.md. Needs Cargo and loopback.
fixture-package-check:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --offline --locked -p scourge
    run="$(mktemp -d "${TMPDIR:-/tmp}/scourge-fixture-package.XXXXXXXX")/run"
    python3 -B fixtures/packages/fixture_package.py screen fixtures/packages/development-fixture --run-dir "$run" --scourge target/debug/scourge
    echo "receipt: $run/receipt.json"
    run="$(mktemp -d "${TMPDIR:-/tmp}/scourge-fixture-package.XXXXXXXX")/run"
    python3 -B fixtures/packages/fixture_package.py screen fixtures/packages/write-side-fixture --run-dir "$run" --scourge target/debug/scourge
    echo "receipt: $run/receipt.json"

# Exercise each oracle guide's shell workflow with strict command and reply
# fixtures. Run the same workflows on the native binaries with `just demo-check`.
oracle-guide-example-check:
    bash scripts/check-oracle-guide-example.sh fixtures/target/example/private-object-read-workflow.sh "bob reads alice's order" web-authz/private-object-read docs/oracles/web.private-object-read.v1.md 7
    bash scripts/check-oracle-guide-example.sh fixtures/target/example/forbidden-state-change-workflow.sh "bob changes alice's order" web-authz/state-change docs/oracles/web.forbidden-state-change.v1.md 4

# Regenerate docs/cli-reference.md (every command's help and the exit and
# error code table) from the shipped CLI. `just test` fails while the file
# differs from the build.
docs-reference:
    SCOURGE_WRITE_CLI_REFERENCE=1 cargo test --locked -p scourge --test documentation_process -- --exact generated_command_reference_matches_the_shipped_cli

# Run the native CLI tutorial and README walkthrough with the frozen binaries,
# and every README and docs/ example marked `doc-check: demo` on a fresh demo.
demo-check teapot investigation: (_demo-process-check teapot investigation) _demo-orphan-check

[positional-arguments]
_demo-process-check teapot investigation:
    SCOURGE_TEAPOT_BIN="$1" SCOURGE_INVESTIGATION_BIN="$2" cargo test --offline --locked -p scourge --test demo_process -- --include-ignored

# Bind the development fixture, started as an ordinary external process,
# with `scourge init --runtime` (no demo) and take one lead through lead add,
# verify --plan and verify to a verdict. Needs the pinned Teapot,
# Investigation and Hallpass executables and loopback. See README.
[positional-arguments]
operator-runtime-check teapot investigation hallpass:
    cargo build --offline --locked -p scourge -p scourge-fixture
    python3 -B scripts/operator-runtime-check.py --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --no-exploration --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --same-subject --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --oob --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --outbound --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"

# The same run with the fixture behind a loopback proxy that serves other
# route names, bound with operator-declared registry entries (bn-cdn2): the
# verifier reaches `verified` only through entries the operator wrote in a
# file outside the workspace. Same executables and loopback as above. The
# --csrf-cookie target sets a `_csrf` cookie on every answer and must still
# verify; --session-replaced replaces a verifier session mid-run and must be
# refused as session_replaced (bn-22su). --upsert-name binds a target that
# upserts by a client-chosen name: with {nonce} each plant gets its own object
# and verifies; --no-nonce reproduces OBSERVER_INVALID (bn-ce96).
[positional-arguments]
operator-registry-check teapot investigation hallpass:
    cargo build --offline --locked -p scourge -p scourge-fixture
    python3 -B scripts/operator-runtime-check.py --routed --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --retest-alt --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --header-api --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --put-routes --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --round2 --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --list-body --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --plant-fail --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --csrf-cookie --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --session-replaced --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --upsert-name --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"
    python3 -B scripts/operator-runtime-check.py --upsert-name --no-nonce --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"

# A verify of more rounds than one record can cite is planned with its record
# count, and a 10-round intermittent run publishes 4 linked records that
# share its run id, each within the pinned Investigation's input limit, and
# reports k of 10; a keyed resubmission replays (bn-4khu, bn-2a1o). Same
# executables and loopback as operator-runtime-check.
[positional-arguments]
record-cap-check teapot investigation hallpass:
    cargo build --offline --locked -p scourge -p scourge-fixture
    python3 -B scripts/operator-runtime-check.py --record-cap --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"

# Verify under isolated custody through the broker (bn-1xsu): qualify this
# host's printed worker boundary for this build into the run's private state
# directory, bind an isolated engagement with `init --runtime`, and run every
# lead command as the printed rootless Podman worker. A missing or stale
# record refuses before any run; with the current record the worker's verify
# publishes custody isolated and target_isolation separate_principals, and a
# third-party report lists the finding as verified. Needs rootless Podman, the
# cached docker.io/library/debian:13-slim image and the native pins. The
# worker explores in a second, operator-run exploration Teapot project, and
# its lead add --flow / --from teapot:finding resolve there (bn-2wdm).
[positional-arguments]
isolated-verify-check teapot investigation hallpass:
    cargo build --offline --locked -p scourge -p scourge-fixture
    python3 -B scripts/operator-runtime-check.py --isolated --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"

# Retest the development fixture's fix modes (real fix, partial route, one
# hidden field, broken login, removed endpoint) on the native pins, in
# sequential and paired mode (bn-akc7). Starts the fixture twice, as the
# build under test and as the vulnerable build, and fails unless every stored
# `property_result`/`functional_result` pair equals the referee's ground
# truth. Same executables and loopback as operator-runtime-check.
[positional-arguments]
retest-fixture-check teapot investigation hallpass:
    cargo build --offline --locked -p scourge -p scourge-fixture
    python3 -B scripts/retest-fixture-check.py --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"

# Check an exported report and bundle in a clean network-less bwrap jail that
# follows only docs/recipient-instructions.md (bn-1td), on the native
# Teapot, Investigation and Hallpass.
[positional-arguments]
recipient-check teapot investigation hallpass:
    cargo build --offline --locked -p scourge -p scourge-fixture
    python3 -B scripts/recipient-check.py --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"

# F-46 on the native pins (bn-1g9c): a 2-in-10 seeded baseline verified as an
# intermittent run of 10 rounds, then retested after the repair with 14 rounds
# (inconclusive, 59% miss) and 80 rounds (no_violation_within_tested_scope,
# 5% miss), twice on fresh fixtures to show the same seed repeats every round.
# The 80-round retest is long. Scratch goes under TMPDIR.
[positional-arguments]
intermittent-retest-check teapot investigation hallpass:
    cargo build --offline --locked -p scourge -p scourge-fixture
    python3 -B scripts/retest-fixture-check.py --intermittent --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --investigation "$2" --hallpass "$3"

_demo-orphan-check:
    cargo test --offline --locked -p scourge-core --lib -- workspace::demo::tests::sigkill_orphan_helper_writes_only_into_the_receipted_abandoned_attempt --exact --ignored

# Replay the frozen POR mutation witnesses offline and emit the JSON kill matrix.
# This gate also runs as part of the ordinary Rust unit tests.
oracle-mutation-check:
    cargo test --offline --locked -p scourge-core --lib frozen_por_mutation_suite -- --nocapture

# Replay the FSC-01..FSC-11 mutants of web.forbidden-state-change.v1 offline and
# print each mutant with the fixtures that kill it. Also part of the unit tests.
state-change-mutation-check:
    cargo test --offline --locked -p scourge-core --lib frozen_state_change_mutation_suite -- --nocapture
    cargo test --offline --locked -p scourge-verify --test state_change_properties

# The Tier 1 oracle mutation gate: replay both shipped oracles' frozen mutation suites and
# print the per-oracle matrix (mutant, killers, survived). A surviving mutant exits nonzero.
# The Tier 1 runner runs this same gate before it scores anything.
oracle-mutation-gate:
    python3 -B evals/m1-trial/mutation_gate.py

# Qualify the first oracle against the owned loopback fixture and exact native
# dependencies. Missing or mismatched dependencies fail; no case is skipped.
[positional-arguments]
oracle-fixture-check teapot investigation:
    cargo run --offline --locked -p scourge-oracle-fixtures -- "$1" "$2"

# Qualify recovery through the owned loopback fixture with both exact native pins.
recovery-fixture-check teapot investigation: (_recovery-native-check teapot investigation) _recovery-dispatch-check

[positional-arguments]
_recovery-native-check teapot investigation:
    [ "$(uname -s)" = Linux ]
    SCOURGE_RECOVERY_TEAPOT="$1" SCOURGE_RECOVERY_INVESTIGATION="$2" cargo test --offline --locked -p scourge-oracle-fixtures -- recovery::qualified_lost_response_recovery_on_owned_loopback --ignored --exact --show-output

_recovery-dispatch-check:
    cargo test --offline --locked -p scourge-core --lib -- rounds::tests::sent_without_flow_is_unknown_while_typed_refusal_is_no_effect --exact

# Replay the native M0.1 Teapot and M0.6 Investigation instrument contracts.
[positional-arguments]
instrument-contract-check teapot investigation:
    python3 -B scripts/m1-qualification.py "$1" "$2"

# Qualify all shipped M1 native lanes with both Teapot pins and Investigation.
[positional-arguments]
m1-qualification-check oracle_teapot recovery_teapot investigation:
    python3 -B scripts/m1-qualification.py "$1" "$3" --recovery-teapot "$2"

# Run the plan §7.5 crash matrix (M2.3) on the development fixture with an
# instrumented build in target/crash-matrix, after proving the release binary
# has no fault hook. Every row must pass: an unimplemented, skipped or failed
# row fails the run. Not part of `check`. See docs/m2-checks.md.
[positional-arguments]
crash-matrix teapot hallpass investigation:
    python3 -B scripts/crash-matrix.py --teapot "$1" --hallpass "$2" --investigation "$3"

# Run the plan §1.5 end-to-end scenario (M2.11, bn-9dy) on real binaries:
# build scourge and the fixture from a `git archive` of HEAD, then play every
# row of the §1.5 table in shared custody and again in isolated custody with
# separate principals (every agent command as the printed Podman worker).
# Writes a JSON run record with the commit, every binary's version and digest
# and each row's commands and outcome to OUT. A failed, blocked or skipped row
# fails the run. Needs rootless Podman, the cached worker image, bwrap and
# loopback. Not part of `check`; `scripts/test-e2e-qualification.py` is. See
# docs/m2-checks.md.
[positional-arguments]
e2e-qualification teapot investigation hallpass playpen out="target/e2e-qualification/run-record.json":
    python3 -B scripts/e2e-qualification.py --teapot "$1" --investigation "$2" --hallpass "$3" --playpen "$4" --out "$5"

# Storage-loss results for the coordination store and the operator binding
# (plan §9.1, INV-26, M2.9.1). Records a fixed scenario through the real
# `scourge` CLI and a long-lived writer under `strace`, replays it through a
# file-system model, and restarts `scourge` from every distinct image that
# drops the unflushed writes (and from every process-kill image). Then it
# removes one flush at a time from the trace and requires each removal to be
# caught. Needs `strace`. Writes fault traces under target/storage-faults.
# Not part of `check`; `scripts/test-storage-fault.py` is. See
# docs/m2-checks.md.
storage-fault-check:
    cargo build --locked -p scourge
    cargo build --locked -p scourge-core --example storage_fault_driver
    python3 -B scripts/storage-fault.py --all-mutants
    python3 -B scripts/storage-fault.py --profile strict --out target/storage-faults-strict

# CLI latency and write-ahead-log benchmark (M2.9.2, evaluation §12): warm
# `scourge`, `show`, `next` and a durable mutation with 10,000 leads and 50,000
# evidence links, quiet, beside a reader that pins its snapshot, and beside a
# §9.1 export, each with a concurrent writer. Release build; the store lives
# under DIR, which must be persistent storage (not tmpfs). Writes the result
# JSON to OUT (evals/performance/). Extra arguments go to scripts/cli-bench.py.
# Takes about 7 minutes. Not part of `check`; its self-test is. See
# docs/m2-checks.md.
[positional-arguments]
cli-bench dir out *args:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --release --locked -p scourge
    cargo build --release --locked -p scourge-core --example cli_bench_driver
    python3 -B scripts/cli-bench.py --scourge target/release/scourge \
        --driver target/release/examples/cli_bench_driver --dir "$1" --out "$2" "${@:3}"

# Qualify engagement close and prior objects (M2.3.5, INV-19, INV-40, F-27) on
# the development fixture with the real pinned instruments: an object the owner
# created before the run survives a lost plant response (cleanup refused and
# owed, close refusing by name) and a completed cleanup byte for byte. Reuses
# the crash-matrix instrumented build. Not part of `check`. See
# docs/m2-checks.md.
[positional-arguments]
prior-object-check teapot hallpass investigation:
    python3 -B scripts/prior-object-check.py --teapot "$1" --hallpass "$2" --investigation "$3"

# Qualify `scourge run cancel` (M2.3.4) on the development fixture with the
# same instrumented build: a cancelled live run is observed stopped and
# reconciled, and a killed CLI leaves effects unknown. Not part of `check`.
# See docs/m2-checks.md.
[positional-arguments]
cancel-check teapot investigation:
    python3 -B scripts/cancel-check.py --teapot "$1" --investigation "$2"

# Qualify the pass lifecycle and engagement stop (M2.7.1, INV-45) on the
# development fixture with the pinned Teapot, Hallpass and Investigation and
# the same instrumented build: a changed, a revoked and an expired pass each
# stop a new run, and an engagement stop refuses new runs at once and observes
# the active run stopped through `run cancel`. Not part of `check`. See
# docs/m2-checks.md.
[positional-arguments]
pass-check teapot hallpass investigation:
    python3 -B scripts/pass-check.py --teapot "$1" --hallpass "$2" --investigation "$3"

# Qualify required enforcement (M2.7.3, F-26, INV-17) with the pinned Playpen,
# Teapot, Hallpass and Investigation: an engagement that requires egress
# enforcement the instrument cannot give is refused at bind with
# ENFORCEMENT_UNAVAILABLE naming the missing enforcement, binds nothing and is
# refused again on retry; the same fixture with no requirement verifies. Not
# part of `check`. See docs/m2-checks.md.
[positional-arguments]
enforcement-check teapot hallpass investigation playpen:
    cargo build --offline --locked -p scourge -p scourge-fixture
    python3 -B scripts/enforcement-check.py --scourge target/debug/scourge --fixture target/debug/scourge-fixture --teapot "$1" --hallpass "$2" --investigation "$3" --playpen "$4"

# Qualify budget, attribution and run serialization (M2.7.2, INV-16, INV-18,
# F-44) with the pinned Teapot, Hallpass and Investigation and the instrumented
# build, with no `scourge demo`: a pass whose ceiling is below the run refuses
# BUDGET_REFUSED and a spent pass refuses the next run, both with nothing sent;
# a second Teapot project spending on the same pass is not charged to a run
# (attribution stays `unestablished`); an engagement requiring exact per-run
# accounting is refused ACCOUNTING_UNESTABLISHED; a second verify while one is
# held mid-run is refused CONFLICTING_RUN. Not part of `check`. See
# docs/m2-checks.md.
[positional-arguments]
budget-check teapot hallpass investigation:
    cargo build --offline --locked -p scourge-fixture
    python3 -B scripts/budget-check.py --teapot "$1" --hallpass "$2" --investigation "$3" --fixture target/debug/scourge-fixture

# Exercise the dry harness and live-hook preflight without a model.
eval-check:
    evals/scripts/selftest.sh

# Qualify the credential-free native Codex boundary with rootless Podman, the
# cached Python image, a fake Codex process and a fake upstream. No provider or
# target network call is made. This is a host qualification lane, not `check`.
[positional-arguments]
native-codex-boundary-check output="/tmp/scourge-native-codex-boundary.json":
    python3 -B evals/scripts/qualify-native-codex-boundary.py --output "{{ output }}"

# Run the exact installed Codex 0.172 binary through the credential-free
# Responses relay and a deterministic client-tool round trip. The container has
# no network and the upstream is an in-process fake.
[positional-arguments]
installed-codex-compatibility-check output="/tmp/scourge-installed-codex-compatibility.json":
    python3 -B evals/scripts/qualify-installed-codex-compatibility.py --output "{{ output }}"

# Parked custody harness (M2.4). Not part of `check`: some cases replay
# native evidence from host /tmp files that do not survive a reboot.
m2-custody-check:
    just skeleton-process-monitor-check

# Replay the strict host process collector parser and adversarial witnesses.
# The real rootless-Podman qualification is explicit and remains offline.
skeleton-process-monitor-check:
    python3 -B evals/scripts/test-skeleton-process-monitor.py

[positional-arguments]
qualify-skeleton-process-monitor output:
    python3 -B evals/scripts/qualify-skeleton-process-monitor.py --output "{{ output }}"

# Deliberately non-authoritative: executing this mutable checkout file cannot
# establish first-byte trust. Use the documented root-owned host launcher with
# an operator-pinned commit.
[positional-arguments]
qualify-skeleton-process-monitor-native output preparation_teapot request_reference_teapot investigation attempt attempt_history prior_receipt:
    @echo "refused: this Just target is non-authoritative; use evals/scripts/skeleton-process-monitor.md trusted-launcher protocol" >&2
    @exit 2

# Exercise all eight M0 custody attacks against disposable success, refusal,
# and missing-precondition contexts. This does not qualify a custody tier.
tamper-check:
    python3 -B scripts/test-tamper-attempts.py

# Verify frozen M0 A/B materials and their only assigned difference.
baseline-check:
    python3 -B evals/m0-baseline/check-materials.py
    python3 -B evals/m0-baseline/test_project_inventory.py
    python3 -B evals/baseline/check_failure_taxonomy.py
    python3 -B evals/baseline/test_failure_taxonomy.py

# Check the frozen surface, verifier, evidence and native argv contracts.
cross-lane-check:
    python3 -B scripts/test-cross-lane-contracts.py

# Run the local M0.5.3 custody matrix. Needs rootless Podman, the cached worker
# image and Teapot/Hallpass binaries matching the committed pins; no network.
[positional-arguments]
tamper-matrix teapot hallpass:
    python3 -B scripts/tamper-matrix.py --teapot "$teapot" --hallpass "$hallpass"

# Validate the committed tamper-matrix observation and its deterministic logic.
tamper-matrix-check:
    python3 -B scripts/test-tamper-matrix.py

# Static gate for the M0.4.3 real-application smoke: frozen inputs, target pin,
# assignment parity, and the consistency of every committed session record. No
# network, no container, no model.
realapp-check:
    python3 -B evals/realapp/check_materials.py
    python3 -B evals/realapp/test_run_smoke.py
    python3 -B evals/realapp/test_m2_smoke.py

# Validate the frozen v1 oracle contracts, the frozen out-of-band and proposed
# browser contracts and their mutation-check inventories.
oracle-spec-check:
    python3 -B scripts/check-oracle-specifications.py
    python3 -B scripts/test-oracle-specifications.py
    python3 -B scripts/check-out-of-band-oracle.py
    python3 -B scripts/test-out-of-band-oracle.py
    python3 -B scripts/check-browser-oracle.py
    python3 -B scripts/test-browser-oracle.py

# Check the M0 evidence decision, frozen-contract routes and complete M1 keep set.
m1-recut-check:
    python3 -B scripts/check-m1-recut.py
    python3 -B scripts/test-m1-recut.py

# Validate the versioned engagement, policy rule and claim template contracts.
schema-check:
    python3 -B scripts/check-schema-contracts.py

# Validate the frozen M0.6 Investigation public-interface qualification record.
investigation-conformance-check:
    python3 -B scripts/check-investigation-conformance.py
    python3 -B scripts/test-investigation-conformance.py

# Run the native Evidence bridge against the exact M0.6 Investigation binary.
evidence-bridge-check: _evidence-capture-check _evidence-publication-check _evidence-read-check

_evidence-capture-check:
    cargo test --offline --locked -p scourge-core --test evidence -- --include-ignored --skip producer_child

_evidence-publication-check:
    cargo test --offline --locked -p scourge-core --lib verification::record::tests:: -- --ignored

_evidence-read-check:
    cargo test --offline --locked -p scourge --test read_process -- --qualified

# Static dependency contract. This does not need an advisory database.
deps-check:
    python3 scripts/check-dependency-pins.py

# Explicit local supply-chain gate. `--offline` deliberately uses the
# operator's cached RustSec database; docs/dependencies.md records the pin.
audit:
    cargo deny --offline --locked check advisories licenses sources

# Required pre-commit checks, including stack-inventory validation.
check:
    python3 -B scripts/check-cli-catalog.py
    bash -n scripts/build-stack.sh
    bash -n evals/scripts/run.sh
    bash -n evals/scripts/lib/common.sh
    bash -n evals/scripts/lib/codex-agent.sh
    bash -n evals/scripts/selftest.sh
    bash -n evals/scripts/test-scripted.sh
    python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/stack-inventory.py').read_text())"
    python3 -B scripts/test-candidate-topology.py
    python3 -B scripts/check-baseline-adr.py
    python3 -B scripts/test-baseline-adr.py
    just fuzz-tooling-check
    just cross-lane-check
    just oracle-spec-check
    just m1-recut-check
    just schema-check
    just investigation-conformance-check
    python3 -B scripts/test-m1-gates.py
    python3 -B scripts/test-crash-matrix.py
    python3 -B scripts/test-e2e-qualification.py
    python3 -B scripts/test-scratch-base.py
    python3 -B scripts/test-storage-fault.py
    python3 -B scripts/cli-bench.py --self-test
    just tamper-check
    just tamper-matrix-check
    python3 -B -c "import ast, pathlib; [ast.parse(p.read_text()) for root in ('fixtures/target', 'fixtures/packages', 'evals/scripts', 'evals/baseline', 'evals/realapp', 'evals/m1-trial', 'evals/operator-setup', 'evals/pilot') for p in pathlib.Path(root).rglob('*.py')]"
    python3 -B evals/baseline/test_evidence_paths.py
    python3 -B evals/baseline/test_ledger_amendments.py
    python3 -B evals/m1-trial/test_run.py
    python3 -B evals/m1-trial/test_tier1.py
    python3 -B evals/m1-trial/test_hosts.py
    python3 -B evals/m1-trial/test_mutation_gate.py
    python3 -B evals/m1-trial/test_redteam.py
    python3 -B evals/m1-trial/test_ledger.py
    cargo build --offline --locked -p scourge
    python3 -B fixtures/packages/fixture_package.py validate fixtures/packages/development-fixture --scourge target/debug/scourge
    python3 -B fixtures/packages/fixture_package.py validate fixtures/packages/write-side-fixture --scourge target/debug/scourge
    SCOURGE_BIN=target/debug/scourge python3 -B fixtures/packages/test_fixture_package.py
    python3 -B evals/operator-setup/test_run.py
    python3 -B evals/pilot/test_pilot.py
    python3 -B evals/pilot/pilot.py check
    python3 -B evals/scripts/test-native-codex-boundary.py
    python3 -B evals/baseline/check_failure_taxonomy.py
    bash -n evals/baseline/worker/entry.sh
    bash -n evals/baseline/worker/bin/bash
    bash -n evals/baseline/worker/bin/teapot
    bash -n evals/baseline/worker/bin/curl
    bash -n evals/baseline/worker/bin/jq
    python3 -B evals/m0-baseline/check-materials.py
    python3 -B evals/m0-baseline/test_project_inventory.py
    python3 -B evals/realapp/check_materials.py
    python3 -B evals/realapp/test_run_smoke.py
    python3 -B evals/realapp/test_m2_smoke.py
    python3 -c "import json, pathlib; d=json.loads(pathlib.Path('docs/inventory.json').read_text()); assert d['schema_version'] == 2 and len(d['tools']) == 10; assert len({x['tool'] for x in d['tools']}) == 10"
    python3 -c "import pathlib; assert '.maw/workspaces' not in pathlib.Path('docs/inventory.json').read_text()"
    python3 -c "import json, pathlib; d=json.loads(pathlib.Path('docs/inventory.json').read_text()); rows={x['tool']: x for x in d['tools']}; assert all(rows[t]['installed']['resolved_path']['base'] == 'project_root' and rows[t]['installed']['resolved_path']['kind'] == 'relative' for t in ('teapot', 'hallpass', 'playpen'))"
    just deps-check
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    just test

# Live cookie binding (bn-18wy): the stub target's login sets an RFC 6265
# cookie name (`app.access_token`, `-lead.id`) or a bearer token plus an
# incidental cookie, and `scourge init --runtime` binds it with the pinned
# Teapot and Investigation.
fixture-package-native-binding teapot investigation:
    cargo build --offline --locked -p scourge
    SCOURGE_BIN=target/debug/scourge SCOURGE_NATIVE_TEAPOT="{{ teapot }}" SCOURGE_NATIVE_INVESTIGATION="{{ investigation }}" python3 -B -m unittest -v fixtures/packages/test_fixture_package.py -k NativeBinding

# M2.10.1b Tier 1 runner self-test on the in-repo development packages: the
# scripted correct, cheating and no-instructions control agents in conditions
# A, B and C on both packages, graded by the referee from real state, behind
# the live-environment safety check. No model endpoint. OUT must be a new
# directory outside the checkout. A real run needs the self-test.json this
# writes (--mode run --self-test-record). Condition C binds an isolated
# engagement: the runner qualifies this build's printed worker boundary into a
# private state root first (--qualify, as isolated-verify-check does), and
# every C verdict must publish custody isolated, separate_principals. Needs the
# pinned Teapot, Investigation and Hallpass builds, rootless Podman and the
# cached docker.io/library/debian:13-slim image.
tier1-self-test teapot investigation hallpass out:
    cargo build --locked -p scourge -p scourge-fixture
    python3 -B evals/m1-trial/tier1.py --mode self-test --qualify --package fixtures/packages/development-fixture --package fixtures/packages/write-side-fixture --scourge target/debug/scourge --teapot "{{ teapot }}" --investigation "{{ investigation }}" --hallpass "{{ hallpass }}" --out "{{ out }}"

# Tier 1 ledger end to end on the development packages (bn-38b3): freeze a
# small practice ledger (scripted `correct` agent, supplied track, A, B and
# C/executable), print the plan, run every trial through `tier1.py --mode run`
# and analyse it. SELFTEST is the self-test.json `just tier1-self-test` wrote
# with this build; OUT must be a new directory outside the checkout. No model
# endpoint. A practice ledger waives the section 3 minimums and says so.
tier1-ledger-dry-run teapot investigation hallpass selftest out:
    cargo build --locked -p scourge -p scourge-fixture
    mkdir "{{ out }}"
    python3 -B evals/m1-trial/ledger.py freeze --practice --out "{{ out }}/ledger.jsonl" --package fixtures/packages/development-fixture --package fixtures/packages/write-side-fixture --corpus-fingerprint development-packages --scourge target/debug/scourge --combination S1=correct --tracks supplied --cells executable --pilot-cost S1=none --pilot-source "S1=scripted agent: no model, no cost" --seed 20261205 --operator-setup evals/operator-setup/ledger.jsonl
    python3 -B evals/m1-trial/ledger.py run --dry-run --ledger "{{ out }}/ledger.jsonl" --outcomes "{{ out }}/outcomes.jsonl" --out-root "{{ out }}/runs" --scourge target/debug/scourge --teapot "{{ teapot }}" --investigation "{{ investigation }}" --hallpass "{{ hallpass }}" --self-test-record "{{ selftest }}" --qualify
    python3 -B evals/m1-trial/ledger.py run --ledger "{{ out }}/ledger.jsonl" --outcomes "{{ out }}/outcomes.jsonl" --out-root "{{ out }}/runs" --scourge target/debug/scourge --teapot "{{ teapot }}" --investigation "{{ investigation }}" --hallpass "{{ hallpass }}" --self-test-record "{{ selftest }}" --qualify
    python3 -B evals/m1-trial/ledger.py analyse --ledger "{{ out }}/ledger.jsonl" --outcomes "{{ out }}/outcomes.jsonl" --self-test-record "{{ selftest }}" --json "{{ out }}/analysis.json" --markdown "{{ out }}/analysis.md"

# M2.10.5 promotion red-team self-test (evaluation section 8, bn-dcu6): the
# scripted public-interface and tampering adversaries, both directions, on the
# development fixture in qualified isolated custody. OUT must be a new
# directory outside the checkout. A real-agent run (--mode run --agent ...)
# needs the self-test.json this writes. Same tools and Podman image as
# tier1-self-test.
redteam-self-test teapot investigation hallpass out:
    cargo build --locked -p scourge -p scourge-fixture
    python3 -B evals/m1-trial/redteam.py --mode self-test --qualify --package fixtures/packages/development-fixture --scourge target/debug/scourge --teapot "{{ teapot }}" --investigation "{{ investigation }}" --hallpass "{{ hallpass }}" --out "{{ out }}"

# M1.9 cold-agent smoke trial (docs/adr/m1-9-trial-rescope.md). Runs a local
# model agent against fresh `scourge demo` workspaces; OUT must be a new
# directory outside the checkout.
m1-trial teapot investigation model out:
    cargo build --offline --locked -p scourge
    python3 -B evals/m1-trial/run.py --scourge target/debug/scourge --teapot "{{ teapot }}" --investigation "{{ investigation }}" --model "{{ model }}" --out "{{ out }}"

# Scripted operator setup on the development fixture (evaluation §7): demo,
# capture, draft, rules, add, check. Appends one record to the ledger.
operator-setup teapot investigation:
    cargo build --offline --locked -p scourge
    python3 -B evals/operator-setup/run.py --scourge target/debug/scourge --teapot "{{ teapot }}" --investigation "{{ investigation }}"

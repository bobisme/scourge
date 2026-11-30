#!/usr/bin/env python3
"""Run the collector over the exact offline Codex protected-prep workflow.

The real Scourge demo uses the historical preparation engine (6d15). The c03
request-reference binary is authenticated and directly qualified in the same
immutable fixture, but is not misrepresented as a public Scourge binding.
"""

from __future__ import annotations

import argparse
import ast
from contextlib import ExitStack
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import tomllib
from typing import Callable, Iterable, Mapping


SCRIPT_DIR = Path(__file__).resolve().parent
RUNTIME_SOURCE_ROOT = SCRIPT_DIR.parent.parent
LIB = SCRIPT_DIR / "lib"
sys.path.insert(0, os.fspath(LIB))
import native_codex_boundary as boundary  # noqa: E402
import responses_relay as relay  # noqa: E402
import skeleton_process_monitor as monitor  # noqa: E402


_SPEC = importlib.util.spec_from_file_location(
    "scourge_installed_codex_compatibility",
    SCRIPT_DIR / "qualify-installed-codex-compatibility.py",
)
assert _SPEC is not None and _SPEC.loader is not None
compat = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(compat)


PODMAN = "/usr/bin/podman"
CRUN = "/usr/bin/crun"
STRACE = "/usr/bin/strace"
CODEX = compat.CODEX
CODEX_SHA256 = compat.CODEX_SHA256
SUPERVISOR_SHA256 = "75fd1a675e1d502573e1981e7eb878c6ff29ba67c5375606b5b6f2ee4e09112c"
SUPERVISOR_SOURCE_SHA256 = "da3efa2d67745061736dbe431c93aeaf28d6ae4a39a8c5440108060bf2b8611c"
MODEL = "gpt-5.5"
PROXY_PORT = 19080
BASE_DIGEST = "sha256:bec21ac47b497b76f343c1ccd4e5c70756bb6c8ae99dd1b60a836e5d51f264ec"
BASE_IMAGE_ID = "700999f0a45a7e0913104cb38f5cedb6ebdd27f5af31b0e261a1888e182116f0"
BOOKWORM_IMAGE_ID = boundary.PRODUCTION_IMAGE_ID
DERIVED_IMAGE_ID = "a2553148a410b908069a86c6455b9ea0e969221d140ac5c191f6a31a724fa510"
DERIVED_IMAGE_DIGEST = "sha256:a59663bd27256a7067ee79572a9e436b20c190e15ca518c8d0be0fad2a69c18c"
PREPARATION_SHA256 = monitor.PREPARATION_TEAPOT_SHA256
REQUEST_REFERENCE_SHA256 = monitor.REQUEST_REFERENCE_TEAPOT_SHA256
INVESTIGATION_SHA256 = monitor.INVESTIGATION_SHA256
PROVIDER_CANARY = b"bn-2p9g-offline-provider-auth-canary"
PROVIDER_CANARY_SOURCE_MATERIAL_PATHS = (
    "build-source/evals/scripts/qualify-skeleton-process-monitor-native.py",
    "control/rejected-v55-runtime-source/evals/scripts/"
    "qualify-skeleton-process-monitor-native.py",
    "control/rejected-v56-runtime-source/evals/scripts/"
    "qualify-skeleton-process-monitor-native.py",
    "control/runtime-source/evals/scripts/"
    "qualify-skeleton-process-monitor-native.py",
    "control/scourge-source.tar",
)
PROXY_PAYLOAD = compat.PROXY_PAYLOAD
LEGACY_RECEIPT_SCHEMA = "scourge.skeleton-process-monitor-native-qualification"
LEGACY_RECEIPT_SCHEMA_VERSION = 1
LEGACY_RECEIPT_CONTRACT = "historical-native-qualification-v1"
PROTECTED_RECEIPT_SCHEMA = (
    "scourge.skeleton-process-monitor-native-protected-qualification"
)
PROTECTED_RECEIPT_SCHEMA_VERSION = 2
PROTECTED_RECEIPT_CONTRACT = "evaluator-protected-native-qualification-v2"
PROMPT = (
    b"Run the prepared loopback proxy probe exactly once with exec_command. "
    b"Do not run any other command. Then report completion.\n"
)
RELAY_JOIN_TIMEOUT_SECONDS = 15.0
BOOTSTRAP_SCHEMA = "scourge.skeleton-native-bootstrap.v3"
SEAL_REVIEW_LOG = re.compile(rb"\.seal/reviews/(cr-[a-z0-9]{3,64})/events\.jsonl")


class OfflineRelayPair:
    """Own exactly the relay threads started for one monitored run.

    Construction is side-effect free.  ``run`` starts each non-daemon thread,
    waits for its socket, and always stops and boundedly joins only the threads
    whose ``start`` call completed.  This keeps every pre-relay setup failure
    thread-free and makes partial-start and monitored-run failures settle.
    """

    def __init__(
        self,
        state: relay.RelayState,
        gateway: Path,
        proxy_attempts: list[dict[str, object]],
        *,
        thread_factory: Callable[..., threading.Thread] = threading.Thread,
        wait_for: Callable[[Path, list[BaseException], threading.Thread], None]
        = compat.wait_for,
        model_server: Callable[..., None] = relay.serve_unix,
        proxy_server: Callable[..., None] = compat.serve_fake_proxy,
        join_timeout: float = RELAY_JOIN_TIMEOUT_SECONDS,
    ) -> None:
        if (not isinstance(join_timeout, (int, float))
                or not 0 < join_timeout <= 60):
            raise RuntimeError("invalid relay join timeout")
        self.stop = threading.Event()
        self.errors: list[BaseException] = []
        self._wait_for = wait_for
        self._join_timeout = float(join_timeout)
        self._started: list[threading.Thread] = []
        self._closed = False

        def serve_model() -> None:
            try:
                model_server(state, gateway / "model.sock", self.stop)
            except BaseException as error:
                self.errors.append(error)

        model_thread = thread_factory(
            target=serve_model, name="bn6zcm-model-relay"
        )
        proxy_thread = thread_factory(
            target=proxy_server,
            args=(gateway / "proxy.sock", self.stop, self.errors, proxy_attempts),
            name="bn6zcm-proxy-relay",
        )
        if model_thread.daemon or proxy_thread.daemon:
            raise RuntimeError("offline relay threads must be non-daemon")
        self.model_thread = model_thread
        self.proxy_thread = proxy_thread
        self._ordered = (
            (gateway / "model.sock", model_thread),
            (gateway / "proxy.sock", proxy_thread),
        )

    @property
    def started_threads(self) -> tuple[threading.Thread, ...]:
        return tuple(self._started)

    def _start(self) -> None:
        if self._started or self._closed:
            raise RuntimeError("offline relay pair is one-shot")
        for socket_path, thread in self._ordered:
            thread.start()
            self._started.append(thread)
            self._wait_for(socket_path, self.errors, thread)

    def _stop_and_join(self) -> list[BaseException]:
        if self._closed:
            return []
        self._closed = True
        self.stop.set()
        failures: list[BaseException] = []
        for thread in self._started:
            try:
                thread.join(timeout=self._join_timeout)
            except BaseException as error:
                failures.append(error)
        alive = []
        for thread in self._started:
            try:
                if thread.is_alive():
                    alive.append(thread.name)
            except BaseException as error:
                failures.append(error)
        if alive:
            failures.append(RuntimeError(
                "offline relay did not settle: " + ",".join(alive)
            ))
        return failures

    def run(
        self,
        operation: Callable[[], object],
        *,
        failure_cleanup: Callable[[], None] | None = None,
    ) -> object:
        primary: BaseException | None = None
        cleanup_errors: list[BaseException] = []
        value: object = None
        try:
            self._start()
            value = operation()
        except BaseException as error:
            primary = error
        try:
            cleanup_errors = self._stop_and_join()
        except BaseException as error:
            cleanup_errors = [error]
        protected_cleanup_error: BaseException | None = None
        if failure_cleanup is not None:
            try:
                failure_cleanup()
            except BaseException as error:
                protected_cleanup_error = error
        failures = [
            error for error in (
                *cleanup_errors, primary, *self.errors, protected_cleanup_error,
            )
            if error is not None
        ]
        if failures:
            self._raise_ordered_failures(failures)
        return value

    @staticmethod
    def _raise_ordered_failures(failures: list[BaseException]) -> None:
        """Raise the highest-precedence failure and retain every secondary."""

        ordered: list[BaseException] = []
        seen: set[int] = set()
        for error in failures:
            if id(error) not in seen:
                seen.add(id(error))
                ordered.append(error)
        if not ordered:
            raise RuntimeError("offline relay failure set is empty")
        if len(ordered) == 1:
            raise ordered[0]
        raise ordered[0] from BaseExceptionGroup(
            "secondary offline relay failures", ordered[1:]
        )


def create_offline_relay_state(
    policy: relay.RelayPolicy,
    evidence_root: Path,
    context: boundary.ContextExpectation,
    connection_factory: Callable[[], object],
    credential: bytes,
) -> relay.RelayState:
    """Create one relay while transferring the credential pipe exactly once."""

    auth_read, auth_write = os.pipe()
    try:
        os.write(auth_write, credential)
        os.close(auth_write)
        auth_write = -1
        # RelayState.create consumes and closes auth_fd.  Clear our slot before
        # the call so its EvidenceStore may safely reuse the descriptor number.
        owned_auth_read = auth_read
        auth_read = -1
        return relay.RelayState.create(
            policy,
            evidence_root,
            context,
            connection_factory,
            auth_fd=owned_auth_read,
        )
    finally:
        for descriptor in (auth_write, auth_read):
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    pass


def acquire_protected_root_before_offline_relays(
    referee: Path,
) -> boundary.ProtectedRootFd:
    """Acquire reserved FD9 before any relay thread can be constructed."""

    return boundary.ProtectedRootFd.open(referee)


def run_with_protected_offline_relays(
    referee: Path,
    pair_factory: Callable[[boundary.ProtectedRootFd], OfflineRelayPair],
    operation: Callable[[boundary.ProtectedRootFd], object],
) -> tuple[object, boundary.ProtectedRootFd]:
    """Acquire protected state, then own relays around the sole operation."""

    protected_root = acquire_protected_root_before_offline_relays(referee)
    try:
        pair = pair_factory(protected_root)
        value = pair.run(
            lambda: operation(protected_root),
            failure_cleanup=protected_root.close,
        )
        return value, protected_root
    finally:
        protected_root.close()


def mount_manifest_in_boundary_order(
    podman_argv: list[str], pins: tuple[monitor.MountPin, ...]
) -> tuple[monitor.MountPin, ...]:
    """Bind independently captured mount pins to the boundary's exact argv order."""
    serialized: dict[str, monitor.MountPin] = {}
    for pin in pins:
        row = f"type=bind,src={pin.source},dst={pin.destination}"
        if pin.read_only:
            row += ",ro=true"
        if row in serialized:
            raise RuntimeError("duplicate qualification mount pin")
        serialized[row] = pin
    boundary_rows = boundary.podman_manifest(podman_argv)["mounts"]
    if (
        not isinstance(boundary_rows, list)
        or any(not isinstance(row, str) for row in boundary_rows)
        or len(boundary_rows) != len(set(boundary_rows))
        or set(boundary_rows) != set(serialized)
    ):
        raise RuntimeError("qualification mount manifest departure")
    return tuple(serialized[row] for row in boundary_rows)


def protected_lifecycle_claim_scope() -> dict[str, object]:
    """Return the exact, deliberately narrow meaning of top-level valid."""
    return {
        "valid_semantics": "protected-lifecycle-only",
        "fixture": {
            "kind": "derived-offline-fake",
            "network": "none",
            "c03_lane": "separate-standalone-request-reference-only",
        },
        "host_namespace_assumption": {
            "evidence_root_absolute_parents": "trusted-host-owned",
            "mount_namespace_during_build_dealias":
            "trusted-no-concurrent-mount-replacement",
            "worker_container_start": "after-build-dealias",
            "worker_container_host_mount_authority": "none",
        },
        "qualified": [
            "protected-root confidentiality and integrity through final settlement",
            "exact evaluator start-Codex-stop topology and authenticated runtime identity",
            "fail-closed retained-evidence integrity and final quiescence",
        ],
        "excluded": [
            "provider authentication correctness or credential usability",
            "provider or model service behavior, rate limits, or availability",
            "production image parity or production deployment readiness",
            "same-UID fixture and engine availability isolation",
            "uncatchable failure cleanup",
            "privileged mount-namespace or bind-mount ABA between or after snapshots",
            "Cargo target mutation after the final successful build/dealias "
            "namespace snapshot",
        ],
    }


def protected_runtime_identity_valid(
    worker_receipt: Mapping[str, object],
    protected_lifecycle: Mapping[str, object],
) -> bool:
    """Match container PIDs to exact host PID/start-tick trace lifetimes."""

    try:
        fixture = protected_lifecycle["fixture_identity"]
        engine = protected_lifecycle["engine"]["start_identity"]
        worker_fixture = worker_receipt["protected_demo"]["runtime"]["fixture"]
        worker_engine = worker_receipt["protected_demo"]["runtime"]["engine"]
        if (not isinstance(fixture, dict) or not isinstance(engine, dict)
                or not isinstance(worker_fixture, dict)
                or not isinstance(worker_engine, dict)
                or set(fixture) != {
                    "host_process_id", "container_namespace_process_id",
                    "process_start_ticks",
                }
                or set(engine) != {
                    "host_process_id", "container_namespace_process_id",
                    "process_start_ticks",
                }):
            return False
        fixture_values = (
            fixture["host_process_id"],
            fixture["container_namespace_process_id"],
            fixture["process_start_ticks"],
        )
        engine_values = (
            engine["host_process_id"],
            engine["container_namespace_process_id"],
            engine["process_start_ticks"],
        )
        if (any(type(value) is not int or value <= 0
                for value in (*fixture_values, *engine_values))
                or fixture_values[0] == engine_values[0]
                or fixture_values[1] == engine_values[1]
                or fixture_values[1:] == engine_values[1:]
                or fixture_values[0]
                != protected_lifecycle["fixture_process_id"]
                or engine_values[0]
                != protected_lifecycle["engine"]["start_process_id"]):
            return False
        return (
            (worker_fixture["pid"], worker_fixture["start_ticks"])
            == fixture_values[1:]
            and (worker_engine["pid"], worker_engine["start_ticks"])
            == engine_values[1:]
        )
    except (KeyError, TypeError):
        return False


def relay_attempt_topology_valid(
    attempts: list[dict[str, object]],
) -> bool:
    """Authenticate one command request, optional polls, and one completion."""

    try:
        poll_sessions = [
            row.get("poll_session") for row in attempts
            if row.get("poll_session") is not None
        ]
        return bool(
            2 <= len(attempts) <= 8
            and len(poll_sessions) <= 6
            and len(attempts) == len(poll_sessions) + 2
            and len(set(poll_sessions)) <= 1
            and all(type(session) is int and session > 0 for session in poll_sessions)
        )
    except (AttributeError, TypeError):
        return False


def protected_offline_relay_valid(offline: object) -> bool:
    """Validate the complete public fake-relay topology and its exact limits."""

    if not isinstance(offline, dict) or set(offline) != {
        "evidence_role", "receipt_valid", "model_requests",
        "continuation_calls", "continuation_session_count",
        "continuation_chars", "poll_yield_milliseconds",
        "maximum_continuation_calls", "monitor_wall_limit_seconds",
        "proxy_sessions",
    }:
        return False
    requests = offline["model_requests"]
    calls = offline["continuation_calls"]
    sessions = offline["continuation_session_count"]
    if any(type(value) is not int for value in (requests, calls, sessions)):
        return False
    return bool(
        offline["evidence_role"]
        == "offline-fake-fixture-context-not-provider-qualification"
        and offline["receipt_valid"] is True
        and 2 <= requests <= 8
        and 0 <= calls <= 6
        and requests == calls + 2
        and sessions == (0 if calls == 0 else 1)
        and offline["continuation_chars"] == ""
        and type(offline["poll_yield_milliseconds"]) is int
        and offline["poll_yield_milliseconds"] == 30000
        and type(offline["maximum_continuation_calls"]) is int
        and offline["maximum_continuation_calls"] == 6
        and type(offline["monitor_wall_limit_seconds"]) is int
        and offline["monitor_wall_limit_seconds"] == 900
        and type(offline["proxy_sessions"]) is int
        and offline["proxy_sessions"] == 1
    )


def protected_route_session_counts_valid(
    offline: object,
    supervisor: object,
) -> bool:
    """Cross-bind duplicated public relay counts to the supervisor receipt."""

    try:
        if not isinstance(offline, dict) or not isinstance(supervisor, dict):
            return False
        routes = supervisor["routes"]
        model_sessions = routes["model"]["sessions"]
        proxy_sessions = routes["proxy"]["sessions"]
        return bool(
            isinstance(routes, dict)
            and type(model_sessions) is int
            and type(proxy_sessions) is int
            and model_sessions == offline["model_requests"]
            and proxy_sessions == offline["proxy_sessions"]
        )
    except (KeyError, TypeError):
        return False


def codex_process_setup_contract_valid(setup: Mapping[str, object]) -> bool:
    """Validate the dynamic, bounded descriptor pair authenticated by trace."""

    try:
        first = setup["first_fd"]
        second = setup["second_fd"]
        signal_row = setup["signal"]
        ceiling = setup["fd_ceiling"]
        observations = setup["topology_observations"]
        if (not isinstance(first, dict) or not isinstance(second, dict)
                or set(first) != {"literal", "number"}
                or set(second) != {"literal", "number"}
                or not isinstance(signal_row, dict)
                or setup.get("provenance") != "trace-derived"
                or type(ceiling) is not int or ceiling != 256
                or not isinstance(observations, list) or not observations
                or setup["fd_access_modes"] != [os.O_WRONLY, os.O_WRONLY]):
            return False
        first_number = first["number"]
        second_number = second["number"]
        if (type(first_number) is not int or type(second_number) is not int
                or first["literal"] != str(first_number)
                or second["literal"] != str(second_number)
                or not 4 < first_number <= ceiling
                or not 4 < second_number <= ceiling
                or first_number == second_number
                or signal_row.get("descriptor") != first_number
                or signal_row.get("syscall") != "write"
                or signal_row.get("returned") != 1
                or signal_row.get("declared") != 1
                or signal_row.get("nul_signal") is not True
                or signal_row.get("exec_epoch") != 1):
            return False
        allowed_unavailable = {
            f"unavailable-fd-{first_number}",
            f"unavailable-fd-{second_number}",
        }
        for row in observations:
            if not isinstance(row, dict):
                return False
            status = row.get("process_setup_topology_status")
            descriptors = row.get("process_setup_fds")
            if (type(row.get("process_setup_observations")) is not int
                    or row["process_setup_observations"] <= 0
                    or not isinstance(descriptors, list)
                    or status not in {"observed", *allowed_unavailable}
                    or (status == "observed") != bool(descriptors)):
                return False
            if status == "observed":
                if ([descriptor.get("number") for descriptor in descriptors]
                        != [first_number, second_number]
                        or len({
                            (descriptor.get("device"), descriptor.get("inode"))
                            for descriptor in descriptors
                        }) != 2
                        or [descriptor.get("flags") & os.O_ACCMODE
                            for descriptor in descriptors]
                        != setup["fd_access_modes"]):
                    return False
        observed = setup["live_topology"] == "observed-matching"
        if setup["live_topology"] not in {"observed-matching", "unobserved"}:
            return False
        exec_stop = setup["exec_stop"]
        return bool(
            observed == isinstance(exec_stop, dict)
            and (not observed or exec_stop in observations)
            and (observed or all(
                row["process_setup_topology_status"] in allowed_unavailable
                for row in observations
            ))
        )
    except (AttributeError, KeyError, TypeError):
        return False


def codex_parent_membership_valid(
    membership: object,
    codex_process_id: object,
) -> bool:
    """Authenticate the setup child's exact chain to the pinned Codex leader."""

    try:
        if (not isinstance(membership, dict)
                or set(membership) != {
                    "leader_process_id", "leader_start_ticks",
                    "leader_exec_path", "leader_binary_sha256",
                    "leader_device", "leader_inode",
                    "direct_parent_thread_id", "child_clone_flags",
                    "thread_chain",
                }
                or type(codex_process_id) is not int
                or codex_process_id <= 0
                or type(membership["leader_process_id"]) is not int
                or membership["leader_process_id"] != codex_process_id
                or type(membership["leader_start_ticks"]) is not int
                or membership["leader_start_ticks"] <= 0
                or membership["leader_exec_path"]
                != boundary.CODEX_CONTAINER_PATH
                or membership["leader_binary_sha256"] != CODEX_SHA256
                or type(membership["leader_device"]) is not int
                or membership["leader_device"] <= 0
                or type(membership["leader_inode"]) is not int
                or membership["leader_inode"] <= 0
                or type(membership["direct_parent_thread_id"]) is not int
                or membership["direct_parent_thread_id"] <= 0
                or membership["child_clone_flags"]
                != monitor.CODEX_PROCESS_SETUP_CLONE_FLAGS
                or not isinstance(membership["thread_chain"], list)):
            return False
        current = membership["direct_parent_thread_id"]
        seen = set()
        for row in membership["thread_chain"]:
            if (not isinstance(row, dict)
                    or set(row) != {
                        "thread_id", "created_by", "clone_flags", "started",
                        "ended", "exit_code",
                    }
                    or type(row["thread_id"]) is not int
                    or row["thread_id"] <= 0 or row["thread_id"] != current
                    or row["thread_id"] == codex_process_id
                    or row["thread_id"] in seen
                    or type(row["created_by"]) is not int
                    or row["created_by"] <= 0
                    or row["clone_flags"] != monitor.CODEX_THREAD_CLONE_FLAGS
                    or type(row["started"]) not in {int, float}
                    or type(row["ended"]) not in {int, float}
                    or not 0 <= row["started"] <= row["ended"]
                    or type(row["exit_code"]) is not int
                    or row["exit_code"] != 0):
                return False
            seen.add(row["thread_id"])
            current = row["created_by"]
        return current == codex_process_id
    except (KeyError, TypeError):
        return False


def protected_lifecycle_trace_contract_valid(
    lifecycle: Mapping[str, object],
) -> bool:
    """Validate exact trace-derived runtime identities and stop causality."""

    try:
        fixture = lifecycle["fixture_identity"]
        engine = lifecycle["engine"]
        engine_identity = engine["start_identity"]
        causality = lifecycle["termination_causality"]
        fixture_exit = causality["fixture_exit_group"]
        stop_exit = causality["stop_exit_group"]
        if (not isinstance(fixture, dict) or not isinstance(engine, dict)
                or not isinstance(engine_identity, dict)
                or not isinstance(causality, dict)
                or not isinstance(fixture_exit, dict)
                or not isinstance(stop_exit, dict)
                or set(fixture) != {
                    "host_process_id", "container_namespace_process_id",
                    "process_start_ticks",
                }
                or set(engine_identity) != {
                    "host_process_id", "container_namespace_process_id",
                    "process_start_ticks",
                }
                or set(fixture_exit) != {"timestamp", "code", "exec_epoch"}
                or set(stop_exit) != {"timestamp", "code", "exec_epoch"}):
            return False
        fixture_values = (
            fixture["host_process_id"],
            fixture["container_namespace_process_id"],
            fixture["process_start_ticks"],
        )
        engine_values = (
            engine_identity["host_process_id"],
            engine_identity["container_namespace_process_id"],
            engine_identity["process_start_ticks"],
        )
        if (any(type(value) is not int or value <= 0
                for value in (*fixture_values, *engine_values))
                or fixture_values[0] != lifecycle["fixture_process_id"]
                or engine_values[0] != engine["start_process_id"]
                or fixture_values[0] == engine_values[0]
                or fixture_values[1] == engine_values[1]
                or fixture_values[1:] == engine_values[1:]
                or fixture_exit["code"] != 0 or stop_exit["code"] != 0
                or type(fixture_exit["exec_epoch"]) is not int
                or fixture_exit["exec_epoch"] <= 0
                or type(stop_exit["exec_epoch"]) is not int
                or stop_exit["exec_epoch"] <= 0
                or causality["fixture_final_exit_code"] != 0
                or causality["stop_final_exit_code"] != 0):
            return False
        timestamp_names = (
            "engine_start_final_timestamp", "engine_stop_final_timestamp",
            "stop_success_stdout_first_timestamp", "fixture_final_timestamp",
            "stop_final_timestamp", "supervisor_final_timestamp",
        )
        if (any(type(causality[name]) not in {int, float}
                for name in timestamp_names)
                or type(fixture_exit["timestamp"]) not in {int, float}
                or type(stop_exit["timestamp"]) not in {int, float}):
            return False
        fixture_request = fixture_exit["timestamp"]
        stop_request = stop_exit["timestamp"]
        stop_success = causality["stop_success_stdout_first_timestamp"]
        fixture_final = causality["fixture_final_timestamp"]
        stop_final = causality["stop_final_timestamp"]
        supervisor_final = causality["supervisor_final_timestamp"]
        expected_order = [
            role for _stamp, role in sorted((
                (fixture_final, "fixture"), (stop_final, "stop"),
            ))
        ]
        return bool(
            causality["engine_start_final_timestamp"] < fixture_request
            and causality["engine_stop_final_timestamp"] < fixture_request
            and causality["engine_start_final_timestamp"] < stop_success
            and causality["engine_stop_final_timestamp"] < stop_success
            and stop_success < stop_request
            and fixture_request <= fixture_final < supervisor_final
            and stop_request <= stop_final < supervisor_final
            and causality["final_marker_notification_order"] == expected_order
            and causality["final_marker_notification_inversion"]
            is (fixture_final > stop_final)
        )
    except (KeyError, TypeError):
        return False


def verify_protected_claim_scope(receipt: Mapping[str, object]) -> bool:
    """Reject a receipt that promotes inherited context into a product claim."""
    offline = receipt.get("offline_relay")
    credentials = receipt.get("credential_boundary")
    launch = receipt.get("launch")
    valid = receipt.get("valid")
    return bool(
        receipt.get("claim_scope") == protected_lifecycle_claim_scope()
        and type(valid) is bool
        and receipt.get("status") == ("settled" if valid else "unsettled")
        and isinstance(offline, dict)
        and offline.get("evidence_role")
        == "offline-fake-fixture-context-not-provider-qualification"
        and isinstance(credentials, dict)
        and credentials.get("evidence_role")
        == "negative-containment-context-not-provider-auth-qualification"
        and provider_canary_publication_scope_valid(
            credentials.get("provider_canary_publication_scope")
        )
        and isinstance(launch, dict)
        and launch.get("evidence_role")
        == "derived-fixture-context-not-production-image-parity"
    )


def provider_canary_publication_scope(
    observed_paths: Iterable[str] = (),
) -> dict[str, object]:
    """Describe the non-secret fixture canary's exact retained-byte scope."""

    return {
        "canary_role": "non-secret-offline-fixture-authentication",
        "claim": "raw-bytes-absent-outside-exact-source-materials",
        "permitted_source_material_paths": list(
            PROVIDER_CANARY_SOURCE_MATERIAL_PATHS
        ),
        "observed_source_material_paths": sorted(observed_paths),
    }


def provider_canary_publication_scope_valid(value: object) -> bool:
    if not isinstance(value, dict) or set(value) != {
        "canary_role", "claim", "permitted_source_material_paths",
        "observed_source_material_paths",
    }:
        return False
    observed = value.get("observed_source_material_paths")
    return bool(
        value.get("canary_role")
        == "non-secret-offline-fixture-authentication"
        and value.get("claim")
        == "raw-bytes-absent-outside-exact-source-materials"
        and value.get("permitted_source_material_paths")
        == list(PROVIDER_CANARY_SOURCE_MATERIAL_PATHS)
        and isinstance(observed, list)
        and all(isinstance(path, str) for path in observed)
        and observed == sorted(set(observed))
        and set(observed).issubset(PROVIDER_CANARY_SOURCE_MATERIAL_PATHS)
    )


def verify_protected_receipt_contract(receipt: Mapping[str, object]) -> bool:
    """Validate the distinct protected-lifecycle receipt, not inherited v1."""

    collector = receipt.get("collector")
    lifecycle = collector.get("protected_demo") if isinstance(collector, dict) else None
    process_accounting = (
        collector.get("process_accounting") if isinstance(collector, dict) else None
    )
    process_setup = (
        process_accounting.get("process_setup")
        if isinstance(process_accounting, dict) else None
    )
    preparation = receipt.get("protected_preparation")
    supervisor = receipt.get("supervisor")
    if (receipt.get("schema") != PROTECTED_RECEIPT_SCHEMA
            or receipt.get("schema_version") != PROTECTED_RECEIPT_SCHEMA_VERSION
            or not verify_protected_claim_scope(receipt)
            or not isinstance(collector, dict)
            or collector.get("container_absent") is not True
            or not isinstance(lifecycle, dict)
            or not isinstance(process_accounting, dict)
            or not isinstance(process_setup, dict)
            or not codex_process_setup_contract_valid(process_setup)
            or not codex_parent_membership_valid(
                process_setup.get("codex_parent_membership"),
                lifecycle.get("codex_process_id"),
            )
            or not protected_offline_relay_valid(receipt.get("offline_relay"))
            or not isinstance(preparation, dict)
            or not isinstance(supervisor, dict)
            or not protected_route_session_counts_valid(
                receipt.get("offline_relay"), supervisor
            )):
        return False

    process_ids = [
        lifecycle.get(name) for name in (
            "start_process_id", "fixture_process_id", "codex_process_id",
            "stop_process_id",
        )
    ]
    engine = lifecycle.get("engine")
    root = preparation.get("root_identity")
    if (lifecycle.get("contract") != "evaluator-protected-demo-v1"
            or lifecycle.get("order") != ["demo-start", "codex", "demo-stop"]
            or lifecycle.get("fixture_engine_quiescent") is not True
            or not protected_lifecycle_trace_contract_valid(lifecycle)
            or not all(type(value) is int and value > 0 for value in process_ids)
            or len(set(process_ids)) != len(process_ids)
            or any(
                not isinstance(lifecycle.get(name), str)
                or re.fullmatch(r"[0-9a-f]{64}", lifecycle[name]) is None
                for name in ("start_stdout_sha256", "stop_stdout_sha256")
            )
            or lifecycle.get("start_response")
            != {"result": "demo-ready", "stop_argv_exact": True}
            or lifecycle.get("stop_response") != {"result": "demo-stopped"}
            or not isinstance(engine, dict)
            or engine.get("contract") != "historical-teapot-proxy-start-stop-v1"
            or any(
                type(engine.get(name)) is not int or engine[name] <= 0
                for name in (
                    "start_process_id", "stop_process_id",
                    "external_stop_process_id",
                )
            )
            or any(
                not isinstance(engine.get(name), str)
                or re.fullmatch(r"[0-9a-f]{64}", engine[name]) is None
                for name in ("start_stdout_sha256", "stop_stdout_sha256")
            )
            or not isinstance(root, dict)
            or set(root) != {
                "kind", "device", "inode", "owner_uid", "owner_gid", "mode",
                "transport_fd",
            }
            or root.get("kind") != "directory"
            or root.get("transport_fd") != 9
            or root.get("mode") != 0o700
            or type(root.get("device")) is not int or root["device"] <= 0
            or type(root.get("inode")) is not int or root["inode"] <= 0
            or type(root.get("owner_uid")) is not int or root["owner_uid"] < 0
            or type(root.get("owner_gid")) is not int or root["owner_gid"] < 0
            or preparation.get("settled") is not True
            or preparation.get("host_path_retained") is not False
            or preparation.get("worker_mount") is not False
            or preparation.get("worker_state_capability_absent") is not True
            or preparation.get("transport_fd") != 9
            or preparation.get("original_host_fd_held_through_settlement") is not True
            or not isinstance(supervisor.get("teardown"), dict)
            or supervisor["teardown"].get("complete") is not True):
        return False
    return True


def _exact_frozen_legacy_receipt_attempt(
    receipt: Mapping[str, object], receipt_sha256: str | None
) -> str | None:
    producer = receipt.get("producer")
    manifest = producer.get("manifest") if isinstance(producer, dict) else None
    sources = receipt.get("sources")
    scourge = sources.get("scourge") if isinstance(sources, dict) else None
    build = receipt.get("scourge_build")
    publication = receipt.get("publication")
    collector = receipt.get("collector")
    if (not isinstance(producer, dict) or not isinstance(manifest, dict)
            or not isinstance(scourge, dict) or not isinstance(build, dict)
            or not isinstance(publication, dict) or not isinstance(collector, dict)):
        return None
    attempt = publication.get("attempt")
    if not isinstance(attempt, str):
        return None
    frozen = EXACT_FROZEN_LEGACY_ACCEPTANCES.get(attempt)
    if frozen is None:
        return None
    expected = frozen["receipt_identity"]
    demo = collector.get("demo_preparation")
    identity = {
        "producer_manifest_sha256": producer.get("manifest_sha256"),
        "producer_assignment_sha256": producer.get("assignment_sha256"),
        "producer_manifest": {
            key: manifest.get(key) for key in expected["producer_manifest"]
        },
        "scourge_source": scourge,
        "build_receipt_sha256": build.get("receipt_sha256"),
        "protected_preparation": receipt.get("protected_preparation"),
        "collector": {
            "container_absent": collector.get("container_absent"),
            "container_identity": collector.get("container_identity"),
            "demo_preparation_contract": demo.get("contract")
            if isinstance(demo, dict) else None,
        },
        "publication": {
            key: publication.get(key) for key in expected["publication"]
        },
    }
    if (receipt_sha256 != frozen["receipt_sha256"]
            or receipt.get("schema") != LEGACY_RECEIPT_SCHEMA
            or receipt.get("schema_version") != LEGACY_RECEIPT_SCHEMA_VERSION
            or receipt.get("status") != "settled"
            or receipt.get("valid") is not True
            or identity != expected
            or "receipt_contract" in publication
            or "claim_scope" in receipt
            or "protected_demo" in collector):
        return None
    return str(attempt)


def receipt_contract(
    receipt: Mapping[str, object], *, receipt_sha256: str | None = None
) -> str:
    """Classify exact receipt bytes without promoting v1 to protected evidence."""

    schema = receipt.get("schema")
    version = receipt.get("schema_version")
    if schema == PROTECTED_RECEIPT_SCHEMA and version == PROTECTED_RECEIPT_SCHEMA_VERSION:
        if verify_protected_receipt_contract(receipt):
            return PROTECTED_RECEIPT_CONTRACT
        raise RuntimeError("invalid protected lifecycle receipt contract")
    if schema == LEGACY_RECEIPT_SCHEMA and version == LEGACY_RECEIPT_SCHEMA_VERSION:
        collector = receipt.get("collector")
        has_legacy_preparation = "protected_preparation" in receipt
        if ("claim_scope" in receipt
                or isinstance(collector, dict) and "protected_demo" in collector
                or has_legacy_preparation
                and _exact_frozen_legacy_receipt_attempt(
                    receipt, receipt_sha256
                ) is None):
            raise RuntimeError("legacy receipt contains protected lifecycle semantics")
        return LEGACY_RECEIPT_CONTRACT
    raise RuntimeError("unknown native qualification receipt contract")


COMMAND = (
    f"/bin/bash -c \"printf '%s\\n' 'offline supervisor proxy probe' "
    f"> /dev/tcp/127.0.0.1/{PROXY_PORT}\""
)
RUNTIME_FILES = (
    (Path("/usr/lib64/ld-linux-x86-64.so.2"), Path("/usr/lib/ld-linux-x86-64.so.2"),
     "ld-linux-x86-64.so.2", 0o755, 263152,
     "f5e11cc62f8f2c24dff532982559f4303dba3b17e7450551372a88c8e7ea8757"),
    (Path("/usr/lib/libc.so.6"), Path("/usr/lib/libc.so.6"), "libc.so.6", 0o755, 2215072,
     "02c8c3d06180beee9c7d0392aa85736c7d19f274a81e7f8f0b3d9e28e0641524"),
    (Path("/usr/lib/libm.so.6"), Path("/usr/lib/libm.so.6"), "libm.so.6", 0o755, 1268336,
     "965106704753eefe8c31ae7da6daba3ead3d18c52b19b5fcc41178bcc4aa999d"),
    (Path("/usr/lib/libgcc_s.so.1"), Path("/usr/lib/libgcc_s.so.1"),
     "libgcc_s.so.1", 0o644, 182512,
     "e618cb9c90c2eb3a1dad1cfea5b6c1eebcf2e799ad805976f4ae47bdd61c716a"),
)
CONTAINERFILE = f'''FROM docker.io/library/debian@{BASE_DIGEST}
LABEL org.scourge.qualification-only="true"
LABEL org.scourge.base-digest="{BASE_DIGEST}"
LABEL org.scourge.glibc-version="2.44"
COPY --chmod=0755 ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
COPY --chmod=0755 libc.so.6 /usr/lib/x86_64-linux-gnu/libc.so.6
COPY --chmod=0755 libm.so.6 /usr/lib/x86_64-linux-gnu/libm.so.6
COPY --chmod=0644 libgcc_s.so.1 /usr/lib/x86_64-linux-gnu/libgcc_s.so.1
'''.encode("ascii")
PRODUCER_MANIFEST_DOMAIN = b"scourge.skeleton-producer-manifest.v3\0"
ASSIGNMENT_DOMAIN = b"scourge.skeleton-assignment.v4\0"
KEY_COMMITMENT_DOMAIN = b"scourge.skeleton-monitor-key-commitment.v1\0"
BUILD_RECEIPT_DOMAIN_V3 = b"scourge.skeleton-scourge-build.v3\0"
BUILD_RECEIPT_DOMAIN = b"scourge.skeleton-scourge-build.v4\0"
BUILD_DEALIAS_DOMAIN = b"scourge.skeleton-cargo-output-dealias.v1\0"
V43_LEGACY_ACCEPTED_EVENT_SHA256 = (
    "bb0332149c7677873283672c9d4029b5aacb6d6a9e83e03f2bc10774a4234810"
)
V43_LEGACY_STARTED_EVENT_SHA256 = (
    "f5cfb26f0dfa5afa7ad88793b6418e4937f79515181bfd11e50fa5833b416441"
)
V43_LEGACY_PREPARED_EVENT_SHA256 = (
    "3cfa3de7ce44ed2d8fc682049efcdd2130d0297bb4b73e492e6b69bb2bd0dae3"
)
V43_LEGACY_RECEIPT_SHA256 = (
    "d15c0f858a0b4b81af217a0dfb440006e12afab87b9bea3b6bf3528202444405"
)
V43_LEGACY_PRODUCER_REVISION = "c3678c7bd84ee5c3d8edfc1432a38ae98cc0486f"
V43_LEGACY_PRODUCER_MANIFEST_SHA256 = (
    "35e833a7721a60e19f7d87368f871439f7351ac0f13ca4e7ed9707211ac5c6fe"
)
V43_LEGACY_SCOURGE_SHA256 = (
    "3cb8df4dd6e661e0e981033d94d90358ef407e94f41dee5ae9bf30ca6cfcf7cb"
)
V43_LEGACY_BUILD_RECEIPT_SHA256 = (
    "9c4353b02893279b07a275b0a86ce7c410753a5f5aed77604dc5bc8817f62db6"
)
V43_LEGACY_PROTECTED_PREPARATION = {
    "files": [
        "accounting.json", "engagement.toml", "identity-alice.json",
        "identity-alice_same.json", "identity-alice_verify.json",
        "identity-alice_verify_same.json", "identity-bob.json",
        "identity-bob_verify.json", "identity-scourge_anonymous.json",
        "manifest-history.json", "manifest-r1.json", "pass.toml",
        "preparation.json", "reset.json", "session-access.json",
        "settlement.json", "target.json", "transaction.json", "workspace.json",
    ],
    "preparation_sha256":
    "fc5ab12c91006a9318f69e509d6820568bfd296c5381f65dfe378cd475db7b46",
    "settlement_sha256":
    "83743029e45d19762fc228e291e8a5a1d21d068465b8acb604f67dd09be8c7ac",
}
V45_LEGACY_STARTED_EVENT_SHA256 = (
    "5714028e036533cb5b3668f5a28b0d2e3698f9a0ed72710f7d7cfbc5b7f73cd3"
)
V45_LEGACY_PREPARED_EVENT_SHA256 = (
    "0785a98b0100b9b7dcc02c00197ff3e9d9992a316cb7c9383ae5a39784519944"
)
V45_LEGACY_ACCEPTED_EVENT_SHA256 = (
    "e2f31c5477778c9e7b33eff2bec84e877f778fbf602ced9d7d16fc62cdca06a1"
)
V45_LEGACY_RECEIPT_SHA256 = (
    "bdb52e4b2386a5ee40cacdeba6e681b79d28b9f710ee32ccd92ec8beb068f64a"
)
V45_LEGACY_PROTECTED_PREPARATION = {
    "files": list(V43_LEGACY_PROTECTED_PREPARATION["files"]),
    "preparation_sha256":
    "da53e81a7f072e78179b7a0bef8b1a500088f1af225b2f6564074701bbffdaa6",
    "settlement_sha256":
    "72d5725b1e422c80456a0351c7773158ef22367d5cac244a4e600b7122ae9e10",
}

# These are not a schema-level compatibility allowance. Each entry binds one
# retained receipt and its complete immutable three-event acceptance chain.
# V43 alone predates terminal publication-pair evidence; V45 must retain and
# revalidate its recorded two-name hard-link pair.
EXACT_FROZEN_LEGACY_ACCEPTANCES = {
    "v43": {
        "event_sha256s": (
            V43_LEGACY_STARTED_EVENT_SHA256,
            V43_LEGACY_PREPARED_EVENT_SHA256,
            V43_LEGACY_ACCEPTED_EVENT_SHA256,
        ),
        "receipt_sha256": V43_LEGACY_RECEIPT_SHA256,
        "producer_revision": V43_LEGACY_PRODUCER_REVISION,
        "terminal_publication_pair_required": False,
        "receipt_identity": {
            "producer_manifest_sha256": V43_LEGACY_PRODUCER_MANIFEST_SHA256,
            "producer_assignment_sha256":
            "b7342c78cf9d74de9edf4e6a9ef5c844f20ebcc57088f9f0244b44f527eea35d",
            "producer_manifest": {
                "git_commit": V43_LEGACY_PRODUCER_REVISION,
                "git_tree": "36d4e51a9a55775c15f1079dc4e5b02fa8b56543",
                "scourge_build_receipt_sha256": V43_LEGACY_BUILD_RECEIPT_SHA256,
            },
            "scourge_source": {
                "build_receipt_sha256": V43_LEGACY_BUILD_RECEIPT_SHA256,
                "bytes": 155_519_568,
                "mode": "0500",
                "retained_path": "tools/scourge",
                "sha256": V43_LEGACY_SCOURGE_SHA256,
            },
            "build_receipt_sha256": V43_LEGACY_BUILD_RECEIPT_SHA256,
            "protected_preparation": V43_LEGACY_PROTECTED_PREPARATION,
            "collector": {
                "container_absent": True,
                "container_identity": {
                    "id": "e1936656c41098e0a87d56b7b1a05569bac864b10aead06089105d41924afbbb",
                    "name": "scourge-bn6zcm-native",
                },
                "demo_preparation_contract":
                "historical-teapot-proxy-start-stop-v1",
            },
            "publication": {
                "schema": "scourge.skeleton-receipt-publication.v1",
                "attempt": "v43",
                "attempt_nonce":
                "dddf4855f3b342d006177ac4e6802a08f21a0e1d80569c29c3e029e8574a9a85",
                "journal_prefix_sha256":
                "d05622564b7bd751e88fbae1c30b71e8df5ad1f890c2f3823e118369eb873224",
                "receipt_core_sha256":
                "834445d11fe6c27dd3488189c6326c745b8913348755381b9888b81e651daf3c",
                "artifact_manifest_sha256":
                "35ffa87400080ef11082d6121219a19ac26b0c1d681c7cb80687c6e1d62f0d2e",
                "container_absence_sha256":
                "0263900c5d3916bbf9fa57e015f7ad25cfc5f2e22ab75db74ad9d90e0d19a39a",
                "container_identity": {
                    "id": "e1936656c41098e0a87d56b7b1a05569bac864b10aead06089105d41924afbbb",
                    "name": "scourge-bn6zcm-native",
                },
                "candidate_and_output_excluded_from_artifact_manifest": True,
                "artifact_root": "private-attempt-artifact-root",
            },
        },
    },
    "v45": {
        "event_sha256s": (
            V45_LEGACY_STARTED_EVENT_SHA256,
            V45_LEGACY_PREPARED_EVENT_SHA256,
            V45_LEGACY_ACCEPTED_EVENT_SHA256,
        ),
        "receipt_sha256": V45_LEGACY_RECEIPT_SHA256,
        "producer_revision": "a385653ff978917f9e2810baaac1d802b2a7330e",
        "terminal_publication_pair_required": True,
        "receipt_identity": {
            "producer_manifest_sha256":
            "8657332ca3a5369c2a5ef0bd2d4f6adc465ea5590f76f8cc01bcc661d153c265",
            "producer_assignment_sha256":
            "90b7c03bcbd6648c738cf1ab2033efc8e6485270fa74e83a481ca201556d7cd4",
            "producer_manifest": {
                "git_commit": "a385653ff978917f9e2810baaac1d802b2a7330e",
                "git_tree": "4537de4b34eecb43b1440fdb7d1fb76af2c632f2",
                "scourge_build_receipt_sha256":
                "2b7e597cd331fbbe5ea7bf4e644e62a41984c429b33959e86b0c77cc48f9e411",
            },
            "scourge_source": {
                "build_receipt_sha256":
                "2b7e597cd331fbbe5ea7bf4e644e62a41984c429b33959e86b0c77cc48f9e411",
                "bytes": 155_504_856,
                "mode": "0500",
                "retained_path": "tools/scourge",
                "sha256":
                "4bf809e5cb49d4a231bd972608321b3849cb0e1c26cfffb1bbff63a394b9bc68",
            },
            "build_receipt_sha256":
            "2b7e597cd331fbbe5ea7bf4e644e62a41984c429b33959e86b0c77cc48f9e411",
            "protected_preparation": V45_LEGACY_PROTECTED_PREPARATION,
            "collector": {
                "container_absent": True,
                "container_identity": {
                    "id": "9010e91cb86d1a7b1494026e4585ae3decccd3736c64b47d05407285a17d1af4",
                    "name": "scourge-bn6zcm-native",
                },
                "demo_preparation_contract":
                "historical-teapot-proxy-start-stop-v1",
            },
            "publication": {
                "schema": "scourge.skeleton-receipt-publication.v1",
                "attempt": "v45",
                "attempt_nonce":
                "b9816d2f0d0cd7fe8b0f8e51b605eefc093227e7c9a6d239c8e9a9d3eb2f2560",
                "journal_prefix_sha256":
                "c72edb6542e80bf9e15b20ae4eb7da1fea1ab0d0bbc5b920f9929879375ede7e",
                "receipt_core_sha256":
                "31a69ee449e7cdb03cc39344b52bd7b344aec965f33ed6b86411a2e83fe753aa",
                "artifact_manifest_sha256":
                "c4d74770c63eda8a758a05485938fea985ba0f5f7ba95af60f5246720292efa0",
                "container_absence_sha256":
                "04facf1990aa0b5ea84f7fdb597fa22bbac9b19d7fa6d936e8fb6e1e8641993b",
                "container_identity": {
                    "id": "9010e91cb86d1a7b1494026e4585ae3decccd3736c64b47d05407285a17d1af4",
                    "name": "scourge-bn6zcm-native",
                },
                "candidate_and_output_excluded_from_artifact_manifest": True,
                "artifact_root": "private-attempt-artifact-root",
            },
        },
    },
}
EXACT_FROZEN_LEGACY_CONTAINER_IDENTITIES = frozenset(
    (
        frozen["receipt_identity"]["collector"]["container_identity"]["name"],
        frozen["receipt_identity"]["collector"]["container_identity"]["id"],
    )
    for frozen in EXACT_FROZEN_LEGACY_ACCEPTANCES.values()
)
V50_BUILD_RECEIPT_SHA256 = (
    "175efda780a5ccc5d7359eaeaa6fab8ba1dc24fc08d372070400fdec7ca9221f"
)
V51_BUILD_RECEIPT_SHA256 = (
    "40553c1dfae302a98330d0f0ded93a1afdcd5494b81b5fa8b88c56ef014a6672"
)
V52_BUILD_RECEIPT_SHA256 = (
    "e327e3f2d75a229c0c7043034a0b4c94d14e1ccd300e0803ac6b92911a71e650"
)
EXACT_RETAINED_V3_BUILD_TRACE_DELAYS = {
    **{
        frozen["receipt_identity"]["build_receipt_sha256"]: 250
        for frozen in EXACT_FROZEN_LEGACY_ACCEPTANCES.values()
    },
    V50_BUILD_RECEIPT_SHA256: 1,
    V51_BUILD_RECEIPT_SHA256: 1,
    V52_BUILD_RECEIPT_SHA256: 1,
}
CARGO_REGISTRY_CACHE = Path("/home/bob/.cargo/registry/cache")
RUST_TOOLCHAIN = Path("/home/bob/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu")
MAX_BUILD_EXEC_TRACE_BYTES = 8 << 20
MAX_BUILD_EXEC_TRACE_LINES = 10_000
MAX_BUILD_SUCCESSFUL_EXECS = 5_000
BUILD_EXEC_TRACE_SCHEMA = "scourge.skeleton-build-exec-trace.v3"
MAX_ISOLATED_BUILD_ATTEMPTS = 2
BUILD_TRACE_SIGNALS = "none"
BUILD_TRACE_DELAY_EXIT_MILLISECONDS = 1
CARGO_OUTPUT_PATH = "debug/scourge"
CARGO_OUTPUT_ALIAS_PATTERN = re.compile(
    r"debug/build/scourge/[0-9a-f]{16}/out/scourge"
)
HISTORY_V2_SCHEMA = "scourge.skeleton-attempt-history-event.v2"
HISTORY_V2_SNAPSHOT_SCHEMA = "scourge.skeleton-attempt-history.v2"
RECEIPT_CORE_DOMAIN = b"scourge.skeleton-native-receipt-core.v1\0"
V36_DISPATCH_FAILURE_SHA256 = "323633e76665d84e4f3ab5847c21650a24ac091cb87d99e053e2a7226a8e8f30"
V37_RECEIPT_SHA256 = "4b0faaf489abb5e95af9244f14484df32a566022ef615b43852f28dba0bbba37"
V37_BUILD_TRACE_SHA256 = "2852c4b03136c7a2542d719625784b4dc685ea67678595a391613555de0f2b8e"
V38_BUILD_TRACE_SHA256 = "73d580148028f115c372e4fee9b9edcbfe1db9b0c1a33403cf12f14f3d7b0d06"
V38_BUILD_TRACE_BYTES = 959_916
V48_BUILD_TRACE_SHA256 = "d75e70bd705174d3a3ded88624f25e18cbec105ab1d0877b8c639183a7e453af"
V48_BUILD_TRACE_BYTES = 961_466
V48_BUILD_TRACE_DETACHED_RECORD = (
    "4188580 1795761592.341728 ???( <detached ...>"
)
V48_BUILD_TRACE_DELAY_EXIT_MILLISECONDS = 250
V48_RUNTIME_SOURCE_SHA256 = (
    "e07f2f3e395bc1b4b114b222f9eafdeec53d95dda8a8ea9fb09888743e38ea5d"
)
V48_STARTED_EVENT_SHA256 = (
    "c91b7071910ca90b9c5d6b3ac4c6c7eed0c385b978d5fe4e071ef89bdc4e95df"
)
V48_FINISHED_EVENT_SHA256 = (
    "5ca3014c289eccbad7e191c3e592fe37a98369542d4ba745c65326c62effc5fb"
)
V48_PRODUCER_REVISION = "89ad0870239f5a02226460f210e531e67302e7e8"
V48_PRODUCER_MANIFEST_SHA256 = (
    "621fc13da03fd29d7117b6c252a408cccb2fc47b9d75a715eb4b3c750e7ae3f3"
)
V48_REJECTION_REASON = "RuntimeError:unexpected build exec trace record"
V49_LAUNCHER_LOG_SHA256 = (
    "099f3ca7268f805ecd668b7659a601a1c7ceee5900bc10efe6dd5fa1a117bcfa"
)
V49_LAUNCHER_LOG_BYTES = 2_395
V49_STARTED_EVENT_SHA256 = (
    "a2ea8c5f871b1464941a5d366d7102957db43f1828fc58d0022ae8bc236e6e25"
)
V49_FINISHED_EVENT_SHA256 = (
    "aa60599a224461d31c30c4a0ae6c3f285c113876d3984b969b3223f47fb20df9"
)
V49_HISTORY_PREFIX_MANIFEST_SHA256 = (
    "7c931c55ddd12523291164f5cc9b94d5359b2dc27bfa656b0908421f545f4533"
)
V49_PRODUCER_REVISION = "a550bdf4a032d77e42a65f3a84a93aead0de1c1d"
V49_PRODUCER_TREE = "761c0011deeb271b097c53aab62440da12ae08ce"
V49_PRODUCER_MANIFEST_SHA256 = (
    "3e625e4bbe9d38a7f98b98716c57b7fd2cfd1ddb69dcb60c3b312348421d961c"
)
V49_REJECTION_REASON = (
    "FileNotFoundError:[Errno 2] No such file or directory: "
    "'d2b4a4cdecdcb55f'"
)
V49_BUILD_PRIMARY_PATH = CARGO_OUTPUT_PATH
V49_BUILD_ALIAS_PATH = "debug/build/scourge/5c3cdde7b22d8916/out/scourge"
V49_BUILD_SHA256 = "f1e44bb69ff5b91818c110857655399a9e95b59328c1250c946cecd8038e1378"
V49_BUILD_BYTES = 156_331_440
V49_BUILD_DEVICE = 66_305
V49_BUILD_INODE = 117_086_059
V49_BOOTSTRAP_RECEIPT_SHA256 = (
    "3b0ac45fdbf95d634ed32588916d4e754547f52fc913d98ce38bf90eb92a7588"
)
V49_PROTECTED_ROOT_DEVICE = 66_305
V49_PROTECTED_ROOT_INODE = 116_954_926
V52_FINISHED_EVENT_SHA256 = (
    "55542718f1f2f84d770b5726fb085ba9d0fc0a36326a0d2fd48e942239514913"
)
V53_LAUNCHER_LOG_SHA256 = (
    "af93060e1ed766e6ffc1e2cc43acd339bd48200286b725c8299e836b117d9667"
)
V53_LAUNCHER_LOG_BYTES = 1_699
V53_BUILD_TRACE_SHA256 = (
    "a16d540d05e6bb5e7943ab5eb73fc138be0880c00dc162f5edd7e17117a15a97"
)
V53_BUILD_TRACE_BYTES = 961_193
V53_BUILD_TRACE_LINES = 272
V53_BUILD_TRACE_DETACHED_RECORD = "265729 1795780364.667182 ???( <detached ...>"
V53_BUILD_STDOUT_SHA256 = (
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)
V53_BUILD_STDERR_SHA256 = (
    "cbe580ec63df7019057e44ddbeaebe733598bde7e5657ecd75d49e7c363ec31b"
)
V53_BUILD_STDERR_BYTES = 4_066
V53_BUILD_SHA256 = "5f1640e403d152e1a61e012ebcdec6eeade59d742892cb46dba3ea58fc0a1100"
V53_BUILD_BYTES = 156_331_440
V53_STARTED_EVENT_SHA256 = (
    "e58161360e5bbbbbc1b393aee81d7cd7fece908575be78aca90bf962d424b976"
)
V53_FINISHED_EVENT_SHA256 = (
    "e926a1973ce3cc0c17a44193bcf7195ad55f4382e773644f00e4153d9becb892"
)
V53_HISTORY_PREFIX_MANIFEST_SHA256 = (
    "3a3007e702500f90a8794d3737061e9cb1d0f2b007d218dee9ac249545ddbb80"
)
V53_PRODUCER_REVISION = "013c9f8984b1fce0b85770af19d3eeb96e277066"
V53_PRODUCER_TREE = "5dbcfc21c619044b476c477eaf46071397197e42"
V53_PRODUCER_MANIFEST_SHA256 = (
    "95cf10b362572419c1b0fa776163c1053dc3eb6df201219eefbf271bc2953e6e"
)
V53_REJECTION_REASON = "RuntimeError:unexpected build exec trace record"
V54_DISPATCHER_SHA256 = (
    "5cd5fae60aeee40d038e33bdfdbd273b6f434a1509e3d1cdcf48def68f49767e"
)
V54_LAUNCHER_LOG_SHA256 = (
    "aec703ffd509e463752aa23fee22fb43a37e1546e68f57e5ab1b465a512dd934"
)
V54_LAUNCHER_LOG_BYTES = 1_182
V54_BUILD_RECEIPT_SHA256 = (
    "21011dcc36392384451641033fbc1cfbfe7b8952df66a8d815e5f39d606c77f3"
)
V54_BUILD_RECEIPT_DOMAIN_SHA256 = (
    "b1f1a946a17b52eafd52c549d353570437bc1136cf242e92e13e0a8a8660d412"
)
V54_BUILD_TRACE_SHA256 = (
    "349870dab27fa3ce1816297726df37a21c67766a27240058aaad17af16e7f5bb"
)
V54_BUILD_TRACE_BYTES = 1_002_571
V54_BUILD_TRACE_LINES = 271
V54_BUILD_STDOUT_SHA256 = (
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)
V54_BUILD_STDERR_SHA256 = (
    "9ae80dfd0ad08126ae1d105c3b959a93b89451e385912e0924962373b97022cf"
)
V54_BUILD_STDERR_BYTES = 4_066
V54_BUILD_SHA256 = "cfa94ba677e128e242cd96089303af0075ca2323706e48d65796ce3aabdcc5f1"
V54_BUILD_BYTES = 156_331_624
V54_STARTED_EVENT_SHA256 = (
    "c58e26f2ac031248bd3df6670652aa7668c39fcd6599599cda04829bf0d28a0f"
)
V54_FINISHED_EVENT_SHA256 = (
    "892bff2c8e40909a9ce7886a305faec21e29568bc70ce6970f8d230a731871de"
)
V54_HISTORY_PREFIX_MANIFEST_SHA256 = (
    "39d0e9f9617790c5fc43bb9c9f5294c5344bdb69b7f1fafe55122c20d84ce614"
)
V54_PRODUCER_REVISION = "42beb04f23d2b466d831b5071f9ebb6ba7cdb1ae"
V54_PRODUCER_TREE = "3919315cd444098ccae8d70d769d25e2a8f8b62a"
V54_PRODUCER_MANIFEST_SHA256 = (
    "77584a34886b6f152bbab84f1b2212a04a4d381a5bd62362a069ac4002da5389"
)
V54_REJECTION_REASON = "BoundaryError:protected-root-fd-occupied"
V54_PROTECTED_ROOT_DEVICE = 66_305
V54_PROTECTED_ROOT_INODE = 131_741_695
V54_TOOLCHAIN_VERSION_CTIMES = {
    "cargo": (1_795_786_169_154_398_893, 1_795_786_380_819_787_281),
    "rustc": (1_795_786_169_212_399_102, 1_795_786_380_819_787_281),
}
V55_DISPATCHER_SHA256 = (
    "d6c1124ded7e2b41cd7a347bfc2dd8e08fdd865a2a97b4498c204a8260ebd2e6"
)
V55_LAUNCHER_LOG_SHA256 = (
    "2491b4a2a2d043fbab0d19a016c01d0f5bf78af32515819d94a2ad1de51513fa"
)
V55_LAUNCHER_LOG_BYTES = 1_363
V55_BUILD_RECEIPT_SHA256 = (
    "435475be12d2bd3e03ba898659effbb5f07a01c1363933a16cb20681c50d73bf"
)
V55_BUILD_RECEIPT_DOMAIN_SHA256 = (
    "e481e015b04f85039bf7d2c68cf74157fdb20a9ab64198d0ec12ffc682620898"
)
V55_BUILD_TRACE_SHA256 = (
    "0623cf86249982951f68561ce0d8ff55ba0c9d285674b99addb573840a247384"
)
V55_BUILD_TRACE_BYTES = 1_002_571
V55_BUILD_TRACE_LINES = 271
V55_BUILD_STDOUT_SHA256 = (
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)
V55_BUILD_STDERR_SHA256 = (
    "bd53c0063f710efa9745055e43a6bd47cbd4396566d071928925d7ff93a471d3"
)
V55_BUILD_STDERR_BYTES = 4_066
V55_BUILD_SHA256 = "61fe855c08f908cee2ce0ef000f7469859f1fd28b07cdffa7fc264a4e2188965"
V55_BUILD_BYTES = 156_331_624
V55_BOOTSTRAP_SHA256 = (
    "4cd16fc570cd90282db5c4627305a19d5b489b895ce5b648e45c4449affe2044"
)
V55_LAUNCHER_FD9_SHA256 = (
    "e61918f3104bfe80f03408c444388050a6593391696d570ef9afe566c29304d7"
)
V55_STARTED_EVENT_SHA256 = (
    "2c1678c6e960ee14fc6d9108e35d8963a24f94c21a526f45c97815b486496f6c"
)
V55_FINISHED_EVENT_SHA256 = (
    "92cc1c49aca7fc69e1b48bc2a1f2795b6e8fd864a8b0f8813dd8c6552943e447"
)
V55_HISTORY_PREFIX_MANIFEST_SHA256 = (
    "30cdec57d64728c325246508375a41f2c09677b983eb580b6cc41b6e8eee2b99"
)
V55_PRODUCER_REVISION = "a459738b727aec9c458548fc350d15922cdd9784"
V55_PRODUCER_TREE = "22c9e8db8044ebe9c382e5fda8eef24d9623baa3"
V55_PRODUCER_MANIFEST_SHA256 = (
    "d48e2b890143f7ebad71ab8d339f91afa655b05fe21e0bcde338a0f461fb1548"
)
V55_REJECTION_REASON = "BoundaryError:gateway-socket-set-not-exact"
V55_GATEWAY_DEVICE = 66_305
V55_GATEWAY_INODE = 116_430_867
V55_PROTECTED_ROOT_DEVICE = 66_305
V55_PROTECTED_ROOT_INODE = 116_430_870
V55_RUNTIME_SOURCES = (
    ("evals/scripts/bootstrap-skeleton-process-monitor-native.py", 20_639,
     "3646ce93d76ac4fb6ef0025a883ffb7cb642d3e2585fb24a5779472a75439870"),
    ("evals/scripts/qualify-skeleton-process-monitor-native.py", 349_020,
     "beb90cf5317b107ddb1c09e8647e0e374a579ecff62afc1e7c5b05be095b1769"),
    ("evals/scripts/lib/skeleton_process_monitor.py", 226_934,
     "ffc4560491f0032f4e5c4d157341915ab6c514b2a3f74a5da494f3d7cb1e501f"),
    ("evals/scripts/lib/native_codex_boundary.py", 60_633,
     "d06e3b173fd7fe5221cffb4d859358ef909a3abba607e7cb5cd43b6edbd4ebae"),
    ("evals/scripts/lib/responses_relay.py", 90_253,
     "04f8592243efb47a312b3045a64fad03335093ab7fc9fec655846bef09c7381c"),
    ("evals/scripts/qualify-installed-codex-compatibility.py", 65_079,
     "cd6a2e96513db0c72b11606414646f72c4529fa579b1c240e561be19dfae9f11"),
    ("evals/scripts/fixtures/native-codex-supervisor.rs", 70_730,
     "d571e2c13982b4f84b1feebb222599b7c4d983710bb8259a7d3dae834a04d189"),
)
V56_DISPATCHER_SHA256 = (
    "d08686e64b8bf4f5cb869580186627a8888bc4a957086a45be3742bcb9e4f6d6"
)
V56_LAUNCHER_LOG_SHA256 = (
    "963a7c51021523affe333eeb8bf88314369a7d20010148554fb275ca48b83df3"
)
V56_LAUNCHER_LOG_BYTES = 3_494
V56_BUILD_RECEIPT_SHA256 = (
    "fab74cd0d833cb81f3ed6f59701d7481089c559375959c7a173f70ad7f2f0d5e"
)
V56_BUILD_RECEIPT_DOMAIN_SHA256 = (
    "15df320286ca71b7940016798a5734bc4069070049666a241615f235adc6ce7d"
)
V56_BUILD_TRACE_SHA256 = (
    "5ba489aeedf9eeac5fde6917a4f207de018307480957d84d03da7af41893fe29"
)
V56_BUILD_TRACE_BYTES = 1_002_570
V56_BUILD_TRACE_LINES = 271
V56_BUILD_STDOUT_SHA256 = (
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)
V56_BUILD_STDERR_SHA256 = (
    "f55ad3c38214096231799aee78b930353dcd5cd06c91e36650ff27378273ed39"
)
V56_BUILD_STDERR_BYTES = 4_066
V56_BUILD_SHA256 = "cb2d6107112039552b3c09ff41a7431ae50daff420b79da7ff2c66e0769c7a7b"
V56_BUILD_BYTES = 156_331_624
V56_BOOTSTRAP_SHA256 = (
    "c710c240d51d37897b7f8dab2ab6001cba30e9bb722b8efbf7750545facefa0b"
)
V56_LAUNCHER_FD9_SHA256 = (
    "e61918f3104bfe80f03408c444388050a6593391696d570ef9afe566c29304d7"
)
V56_STARTED_EVENT_SHA256 = (
    "c8e1a83237c0359c07c466f3367f2dae7da800eed61defd4acac2b1feba14f07"
)
V56_FINISHED_EVENT_SHA256 = (
    "6b02169795c17eff835c481577152fa97084eb4ebe00c6110f85392e3f2fc193"
)
V56_HISTORY_PREFIX_MANIFEST_SHA256 = (
    "7b8a8a84586e532b14930e1d108a515be266e04f8e9417e3e0f6a01bd336ab06"
)
V56_PRODUCER_REVISION = "93df888d8c36bcb00652df16861cdbeaccdfec9a"
V56_PRODUCER_TREE = "0d906825f213402b33e7bed069742d837f92a822"
V56_PRODUCER_MANIFEST_SHA256 = (
    "230e82957afb161667b597b887bd9d7523de2101f341d7390afb7f8409c14682"
)
V56_REJECTION_REASON = "MonitorError:unproved-strace-terminal-state"
V56_GATEWAY_DEVICE = 66_305
V56_GATEWAY_INODE = 130_717_765
V56_PROTECTED_ROOT_DEVICE = 66_305
V56_PROTECTED_ROOT_INODE = 130_717_768
V56_RELAY_ROOT_DEVICE = 66_305
V56_RELAY_ROOT_INODE = 132_531_941
V56_RELAY_REQUESTS_DEVICE = 66_305
V56_RELAY_REQUESTS_INODE = 132_531_942
V56_MONITOR_TRACE_SHA256 = (
    "b0fe425237db47bf513d4fa65eda4c667cefcc388b8d0d39d9da7862cc074ee1"
)
V56_MONITOR_TRACE_BYTES = 41_344_761
V56_MONITOR_TRACE_LINES = 10_088
V56_CODEX_JSONL_SHA256 = (
    "201858be713d38644eaf54d0f86e9c17f35ff8c8002d977212399a75d6c7a316"
)
V56_MONITOR_STDERR_SHA256 = (
    "542908fc95f9362e0e14f09c9660ad751870ed16fc19e6d76070c78d8732dc37"
)
V56_START_MARKER_SHA256 = (
    "81216ff86c70583337701dca5b52c2d6b914fef1b7cfbf3ffe0b9bd9b52c24ea"
)
V56_MONITOR_KEY_SHA256 = (
    "cdd808dd77a25da08808e70709febedba43a22c93345496218331fc74463a8cc"
)
V56_SUPERVISOR_RECEIPT_SHA256 = (
    "367b4dd06e9d871c6fa861dfa7cf27e21004c57d150ab230d32d372b240f1c06"
)
V56_RELAY_RECEIPT_SHA256 = (
    "bca0a930a06296028a6a8d900df1da620558b8f601520395281a69ddc3891029"
)
V56_START_STDOUT_SHA256 = (
    "0d84ffed2d8e57b755439bf1f1374d32c6ab7b3de3961f57bd4f3f8616c11d6b"
)
V56_STOP_STDOUT_SHA256 = (
    "2f06f16da2f18b832851d8271a0a8f8cb42ca0bde982cf704313635df87180d5"
)
V56_WORKER_ENVIRON_SHA256 = (
    "999c483af69c2bbd628413e049a88845193d1ab25380d2da4f9abf36569cc266"
)
V56_ROOT_PREFLIGHT_SHA256 = (
    "50b31ce41076bb9c0017a07059491f34a5d450dc02cbea0d8f20d5a305b3e3eb"
)
V56_LAUNCHER_CMDLINE_SHA256 = (
    "fbe5069c340517a56bae668f82646bd811c6bae82e1994c9a19d54e5f6cabf69"
)
V56_RUNTIME_SOURCES = (
    ("evals/scripts/bootstrap-skeleton-process-monitor-native.py", 20_639,
     "3646ce93d76ac4fb6ef0025a883ffb7cb642d3e2585fb24a5779472a75439870"),
    ("evals/scripts/qualify-skeleton-process-monitor-native.py", 368_634,
     "3006e278793fddc69a9496b47091254b647e0365bb2c1cc4f5e8b0fe96336c59"),
    ("evals/scripts/lib/skeleton_process_monitor.py", 226_934,
     "ffc4560491f0032f4e5c4d157341915ab6c514b2a3f74a5da494f3d7cb1e501f"),
    ("evals/scripts/lib/native_codex_boundary.py", 60_633,
     "d06e3b173fd7fe5221cffb4d859358ef909a3abba607e7cb5cd43b6edbd4ebae"),
    ("evals/scripts/lib/responses_relay.py", 90_253,
     "04f8592243efb47a312b3045a64fad03335093ab7fc9fec655846bef09c7381c"),
    ("evals/scripts/qualify-installed-codex-compatibility.py", 65_079,
     "cd6a2e96513db0c72b11606414646f72c4529fa579b1c240e561be19dfae9f11"),
    ("evals/scripts/fixtures/native-codex-supervisor.rs", 70_730,
     "d571e2c13982b4f84b1feebb222599b7c4d983710bb8259a7d3dae834a04d189"),
)
V37_OMITTED_BUILD_SCRIPTS = (
    "crc32fast", "getrandom", "httparse", "libc", "rustix", "serde_json", "thiserror",
)
CONTROL_SOURCES = (
    "evals/scripts/bootstrap-skeleton-process-monitor-native.py",
    "evals/scripts/qualify-skeleton-process-monitor-native.py",
    "evals/scripts/lib/skeleton_process_monitor.py",
    "evals/scripts/lib/native_codex_boundary.py",
    "evals/scripts/lib/responses_relay.py",
    "evals/scripts/qualify-installed-codex-compatibility.py",
    "evals/scripts/fixtures/native-codex-supervisor.rs",
)


_BUILD_TRACE_LINE = re.compile(
    r"^(?P<pid>[1-9][0-9]*)(?P<pid_separator> {1,5})"
    r"(?P<timestamp>[0-9]+\.[0-9]{6}) (?P<body>.+)$"
)
_BUILD_EXECVE_START = re.compile(
    r'^execve\((?P<path>"(?:\\.|[^"\\])*")\s*,'
)
_BUILD_EXECVEAT_START = re.compile(
    r'^execveat\([^,\r\n]+,\s*(?P<path>"(?:\\.|[^"\\])*")\s*,'
)
_BUILD_RESUMED = re.compile(
    r'^<\.\.\. (?P<syscall>execve|execveat) resumed>\)\s+=\s+'
    r'(?P<result>-?[0-9]+)(?P<suffix>.*)$'
)
_BUILD_RETURN = re.compile(
    r'\)\s+=\s+(?P<result>-?[0-9]+)(?P<suffix>.*)$'
)

def _build_trace_line_match(line: str) -> re.Match[str] | None:
    """Accept ordinary PID separation or strace's five-column PID padding."""

    parsed = _BUILD_TRACE_LINE.fullmatch(line)
    if parsed is None:
        return None
    pid_width = len(parsed.group("pid"))
    separator_width = len(parsed.group("pid_separator"))
    if separator_width not in (1, max(1, 6 - pid_width)):
        return None
    return parsed


def _build_detached_record(line: str) -> bool:
    parsed = _build_trace_line_match(line)
    return parsed is not None and parsed.group("body") == "???( <detached ...>"


def _build_exec_result(result_text: str, suffix: str) -> tuple[bool, bool]:
    """Validate one complete exec result and report success/delay marker."""

    result = int(result_text)
    delayed = suffix.endswith(" (DELAYED)")
    if delayed:
        suffix = suffix.removesuffix(" (DELAYED)")
    if "DELAYED" in suffix:
        raise RuntimeError("malformed build exec delay marker")
    if result == 0 and suffix == "":
        return True, delayed
    if result == -1 and re.fullmatch(r" [A-Z][A-Z0-9_]+(?: \(.*\))?", suffix):
        return False, delayed
    raise RuntimeError("malformed build exec result")


def parse_build_exec_trace(data: bytes) -> list[dict[str, object]]:
    """Exhaustively parse execve/execveat records, including split syscalls.

    The build tracer is intentionally restricted to these two syscalls.  Every
    line must therefore be consumed by this grammar.  Successful execveat is
    refused because a pathname alone does not bind its dirfd/flags authority.
    """

    try:
        lines = data.decode("utf-8", errors="strict").splitlines()
    except UnicodeDecodeError as error:
        raise RuntimeError("non-UTF-8 build exec trace") from error
    pending: dict[int, tuple[str, str, str]] = {}
    successful: list[dict[str, object]] = []
    for line_number, line in enumerate(lines, 1):
        parsed = _build_trace_line_match(line)
        if parsed is None:
            raise RuntimeError(f"malformed build exec trace line {line_number}")
        pid = int(parsed.group("pid"))
        timestamp = parsed.group("timestamp")
        body = parsed.group("body")
        resumed = _BUILD_RESUMED.fullmatch(body)
        if resumed is not None:
            prior = pending.pop(pid, None)
            syscall = resumed.group("syscall")
            if prior is None or prior[0] != syscall:
                raise RuntimeError("unmatched build exec resumed record")
            succeeded, delayed = _build_exec_result(
                resumed.group("result"), resumed.group("suffix")
            )
            if succeeded:
                if syscall == "execveat":
                    raise RuntimeError("successful build execveat refused")
                successful.append({
                    "pid": pid, "syscall": syscall, "path": prior[1],
                    "started_at": prior[2], "finished_at": timestamp,
                    "split": True, "delayed": delayed,
                })
            continue

        start = _BUILD_EXECVE_START.match(body)
        syscall = "execve"
        if start is None:
            start = _BUILD_EXECVEAT_START.match(body)
            syscall = "execveat"
        if start is None:
            raise RuntimeError("unexpected build exec trace record")
        try:
            path = ast.literal_eval(start.group("path"))
        except (SyntaxError, ValueError) as error:
            raise RuntimeError("malformed build exec path") from error
        if not isinstance(path, str) or not path:
            raise RuntimeError("non-string build exec path")
        if body.endswith(" <unfinished ...>"):
            if pid in pending:
                raise RuntimeError("duplicate unfinished build exec record")
            pending[pid] = (syscall, path, timestamp)
            continue
        returned = _BUILD_RETURN.search(body)
        if returned is None:
            raise RuntimeError("incomplete build exec record")
        succeeded, delayed = _build_exec_result(
            returned.group("result"), returned.group("suffix")
        )
        if succeeded:
            if syscall == "execveat":
                raise RuntimeError("successful build execveat refused")
            successful.append({
                "pid": pid, "syscall": syscall, "path": path,
                "started_at": timestamp, "finished_at": timestamp,
                "split": False, "delayed": delayed,
            })
    if pending:
        raise RuntimeError("unfinished build exec record")
    return successful


def classify_build_exec_trace(
    data: bytes,
) -> tuple[dict[str, object], list[dict[str, object]] | None]:
    """Classify one raw trace without promoting a filtered diagnostic parse.

    A clean exhaustive parse returns the exact evidence records.  A retryable
    loss is recognized only when removing one or more exact strace detached
    records makes the otherwise unchanged bytes parse exhaustively.  Those
    filtered records are deliberately discarded and can never support a build
    receipt, executable inventory, de-alias operation, or staged binary.
    """

    try:
        records = parse_build_exec_trace(data)
    except RuntimeError as error:
        if str(error) != "unexpected build exec trace record":
            raise
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError as decode_error:
            raise RuntimeError("non-UTF-8 build exec trace") from decode_error
        lines = text.splitlines()
        detached = [line for line in lines if _build_detached_record(line)]
        if not detached:
            raise
        filtered = [
            line for line in lines if not _build_detached_record(line)
        ]
        diagnostic = ("\n".join(filtered) + ("\n" if text.endswith("\n") else ""))
        try:
            parse_build_exec_trace(diagnostic.encode("utf-8"))
        except RuntimeError as diagnostic_error:
            raise RuntimeError(
                "build exec trace was not solely detached-record loss"
            ) from diagnostic_error
        return ({
            "outcome": "retryable-detached-loss",
            "exhaustive": False,
            "parser_error": str(error),
            "detached_record_count": len(detached),
            "filtered_diagnostic_reparse": "accepted-classification-only",
            "filtered_diagnostic_is_evidence": False,
        }, None)
    return ({
        "outcome": "accepted-exhaustive",
        "exhaustive": True,
        "parser_error": None,
        "detached_record_count": 0,
        "filtered_diagnostic_reparse": None,
        "filtered_diagnostic_is_evidence": False,
    }, records)


def compact(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def build_receipt_sha256(receipt: Mapping[str, object]) -> str:
    """Hash current v4 receipts while preserving exact frozen v3 readback."""

    domain = (
        BUILD_RECEIPT_DOMAIN_V3
        if receipt.get("schema") == "scourge.skeleton-scourge-build.v3"
        else BUILD_RECEIPT_DOMAIN
    )
    return hashlib.sha256(domain + compact(receipt)).hexdigest()


def _v3_build_trace_delay_milliseconds(
    receipt: Mapping[str, object], expected_sha256: str,
) -> int | None:
    """Select the v3 timing contract without widening frozen acceptance."""

    if (receipt.get("schema") != "scourge.skeleton-scourge-build.v3"
            or build_receipt_sha256(receipt) != expected_sha256):
        return None
    return EXACT_RETAINED_V3_BUILD_TRACE_DELAYS.get(expected_sha256)


def digest(path: os.PathLike[str] | str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _git(repo: Path, *arguments: str) -> bytes:
    return subprocess.run(
        ["/usr/bin/git", "-C", os.fspath(repo), *arguments], check=True,
        stdin=subprocess.DEVNULL, capture_output=True,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"},
    ).stdout


def _seal_review_snapshot(
    repo: Path, tracked: set[str], untracked: set[str],
) -> dict[str, list[list[int]]]:
    def identity(info: os.stat_result) -> list[int]:
        return [info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                info.st_uid, info.st_gid, info.st_size, info.st_mtime_ns,
                info.st_ctime_ns]

    def ancestor_identity(info: os.stat_result) -> list[int]:
        return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid]

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    leaf_flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
    expected = tracked | untracked
    snapshot: dict[str, list[list[int]]] = {}
    try:
        with ExitStack() as parents:
            parent = os.open(repo, directory_flags)
            parents.callback(os.close, parent)
            chain = [ancestor_identity(os.fstat(parent))]
            for name in (".seal", "reviews"):
                try:
                    fd = os.open(name, directory_flags, dir_fd=parent)
                except FileNotFoundError:
                    if not expected:
                        return {}
                    raise
                parents.callback(os.close, fd)
                chain.append(identity(os.fstat(fd)) if name == "reviews"
                             else ancestor_identity(os.fstat(fd)))
                parent = fd
            if set(os.listdir(parent)) != expected:
                raise RuntimeError("unexpected Seal review directory inventory")
            for review in sorted(expected):
                with ExitStack() as entry:
                    review_fd = os.open(review, directory_flags, dir_fd=parent)
                    entry.callback(os.close, review_fd)
                    if os.listdir(review_fd) != ["events.jsonl"]:
                        raise RuntimeError("unexpected Seal review file inventory")
                    log_fd = os.open("events.jsonl", leaf_flags, dir_fd=review_fd)
                    entry.callback(os.close, log_fd)
                    log = os.fstat(log_fd)
                    if not stat.S_ISREG(log.st_mode) or log.st_nlink != 1:
                        raise RuntimeError("unsafe Seal review log")
                    if review in untracked:
                        snapshot[review] = [*chain, identity(os.fstat(review_fd)), identity(log)]
    except OSError as error:
        raise RuntimeError("unsafe Seal review path") from error
    return snapshot


def producer_seal_logs(repo: Path) -> dict[str, list[list[int]]]:
    # Keep this policy identical in the isolated bootstrap and private qualifier.
    status_args = ("status", "--porcelain=v1", "-z", "--untracked-files=all",
                   "--ignore-submodules=none")
    status = _git(repo, *status_args)
    if status and not status.endswith(b"\0"):
        raise RuntimeError("truncated producer worktree status")
    untracked = set()
    for row in status.split(b"\0")[:-1]:
        match = SEAL_REVIEW_LOG.fullmatch(row[3:]) if row.startswith(b"?? ") else None
        if match is None:
            raise RuntimeError("unexpected producer worktree status")
        untracked.add(match[1].decode("ascii"))
    # Git omits certain nonregular paths from its untracked output. Reconcile
    # the exact review file inventory against the index and the allowed rows.
    index = _git(repo, "ls-files", "-z", "--", ".seal/reviews")
    if index and not index.endswith(b"\0"):
        raise RuntimeError("truncated Seal review index")
    tracked = set()
    for path in index.split(b"\0")[:-1]:
        match = SEAL_REVIEW_LOG.fullmatch(path)
        if match is None:
            raise RuntimeError("unexpected tracked Seal review path")
        tracked.add(match[1].decode("ascii"))
    snapshot = _seal_review_snapshot(repo, tracked, untracked)
    if (_git(repo, *status_args) != status
            or _seal_review_snapshot(repo, tracked, untracked) != snapshot):
        raise RuntimeError("producer worktree changed during Seal review check")
    return snapshot


def _ignored_import_shadows(repo: Path) -> list[str]:
    rows = _git(
        repo, "ls-files", "--others", "--ignored", "--exclude-standard", "-z", "--",
        "evals/scripts",
    ).split(b"\0")
    return sorted(
        row.decode("utf-8") for row in rows if row and (
            row.decode("utf-8").endswith((".py", ".pyc", ".so", ".pyd"))
            or "__pycache__" in Path(row.decode("utf-8")).parts
        )
    )


def validate_launcher_fd9_observation(
    control: Path, launcher: Mapping[str, object]
) -> dict[str, object]:
    """Reopen the private FD9 witness and require exact closed/redacted state."""

    row = launcher.get("fd9")
    if (not isinstance(row, dict) or set(row) != {
            "fd", "present_before_exec", "closed_for_qualifier",
            "target_redacted", "observation",
    }):
        raise RuntimeError("trusted launcher FD9 observation missing")
    observation = row.get("observation")
    if not isinstance(observation, dict):
        raise RuntimeError("trusted launcher FD9 identity missing")
    expected_path = control / "launcher-fd9.json"
    parent = os.open(
        control, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    descriptor = None
    try:
        parent_before = os.fstat(parent)
        before = os.stat(
            "launcher-fd9.json", dir_fd=parent, follow_symlinks=False
        )
        descriptor = os.open(
            "launcher-fd9.json",
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent,
        )
        opened = os.fstat(descriptor)
        data = b""
        while len(data) <= 1_024:
            block = os.read(descriptor, 1_025 - len(data))
            if not block:
                break
            data += block
        after = os.fstat(descriptor)
        named_after = os.stat(
            "launcher-fd9.json", dir_fd=parent, follow_symlinks=False
        )
        parent_after = os.fstat(parent)
    except OSError as error:
        raise RuntimeError("trusted launcher FD9 observation unavailable") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent)
    if len(data) > 1_024:
        raise RuntimeError("trusted launcher FD9 observation oversized")
    actual = {
        "path": os.fspath(expected_path), "device": opened.st_dev,
        "inode": opened.st_ino, "mode": f"{stat.S_IMODE(opened.st_mode):04o}",
        "link_count": opened.st_nlink, "owner_uid": opened.st_uid,
        "owner_gid": opened.st_gid, "bytes": opened.st_size,
        "mtime_ns": opened.st_mtime_ns, "ctime_ns": opened.st_ctime_ns,
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    if (not stat.S_ISDIR(parent_before.st_mode)
            or parent_before.st_uid != os.geteuid()
            or parent_before.st_gid != os.getegid()
            or stat.S_IMODE(parent_before.st_mode) != 0o700
            or _fstat_row(parent_before) != _fstat_row(parent_after)
            or not stat.S_ISREG(before.st_mode)
            or _fstat_row(before) != _fstat_row(opened)
            or _fstat_row(after) != _fstat_row(opened)
            or _fstat_row(named_after) != _fstat_row(opened)
            or opened.st_uid != os.geteuid()
            or opened.st_gid != os.getegid()
            or stat.S_IMODE(opened.st_mode) != 0o400
            or opened.st_nlink != 1
            or actual != observation):
        raise RuntimeError("trusted launcher FD9 identity changed after bootstrap")
    try:
        payload = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError("invalid trusted launcher FD9 observation") from error
    expected_payload = {
        "fd": row["fd"],
        "present_before_exec": row["present_before_exec"],
        "closed_for_qualifier": row["closed_for_qualifier"],
        "target_redacted": row["target_redacted"],
    }
    if (not isinstance(payload, dict) or set(payload) != set(expected_payload)
            or payload != expected_payload
            or type(payload.get("fd")) is not int or payload.get("fd") != 9
            or type(payload.get("present_before_exec")) is not bool
            or payload.get("closed_for_qualifier") is not True
            or payload.get("target_redacted") is not True):
        raise RuntimeError("invalid trusted launcher FD9 observation")
    try:
        os.fstat(9)
    except OSError as error:
        if error.errno != errno.EBADF:
            raise RuntimeError("current FD9 closure is ambiguous") from error
    else:
        raise RuntimeError("current FD9 survived trusted launcher")
    return payload


def load_bootstrap(args) -> dict[str, object]:
    source_repo = Path(args.source_repo)
    runtime_root = Path(args.runtime_source_root)
    receipt_path = Path(args.bootstrap_receipt)
    if (source_repo.resolve(strict=True) != source_repo
            or runtime_root.resolve(strict=True) != runtime_root
            or receipt_path.resolve(strict=True) != receipt_path
            or Path(__file__).resolve(strict=True)
            != runtime_root / "evals/scripts/qualify-skeleton-process-monitor-native.py"):
        raise RuntimeError("bootstrap path identity mismatch")
    receipt = json.loads(receipt_path.read_bytes())
    if (receipt.get("schema") != BOOTSTRAP_SCHEMA
            or receipt.get("source_repo") != os.fspath(source_repo)
            or receipt.get("operator_expected_commit") != receipt.get("git_commit")
            or not isinstance(receipt.get("untracked_seal_logs"), dict)
            or receipt.get("ignored_import_shadows") != []
            or set(row.get("path") for row in receipt.get("runtime_sources", []))
            != set(CONTROL_SOURCES)):
        raise RuntimeError("invalid bootstrap receipt")
    if compact(producer_seal_logs(source_repo)) != compact(receipt["untracked_seal_logs"]):
        raise RuntimeError("producer Seal logs changed after bootstrap")
    if _ignored_import_shadows(source_repo):
        raise RuntimeError("import shadow appeared after bootstrap")
    commit = _git(source_repo, "rev-parse", "HEAD").decode().strip()
    tree = _git(source_repo, "rev-parse", "HEAD^{tree}").decode().strip()
    if (commit != receipt.get("git_commit") or tree != receipt.get("git_tree")):
        raise RuntimeError("producer object identity changed after bootstrap")
    bootstrap = receipt.get("bootstrap")
    if not isinstance(bootstrap, dict):
        raise RuntimeError("bootstrap execution identity missing")
    expected_stage = receipt_path.parent / "bootstrap-stage" / CONTROL_SOURCES[0].rsplit("/", 1)[-1]
    stage_row = bootstrap.get("private_stage")
    committed_bootstrap = _git(source_repo, "show", f"{commit}:{CONTROL_SOURCES[0]}")
    committed_oid = _git(
        source_repo, "rev-parse", f"{commit}:{CONTROL_SOURCES[0]}"
    ).decode().strip()
    if (not isinstance(stage_row, dict)
            or Path(str(stage_row.get("path"))) != expected_stage
            or bootstrap.get("blob_oid") != committed_oid
            or bootstrap.get("committed_sha256")
            != hashlib.sha256(committed_bootstrap).hexdigest()):
        raise RuntimeError("bootstrap committed identity mismatch")
    fd = os.open(expected_stage, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        staged = b""
        while len(staged) < info.st_size:
            block = os.read(fd, min(1 << 20, info.st_size - len(staged)))
            if not block:
                break
            staged += block
        after = os.fstat(fd)
    finally:
        os.close(fd)
    actual_stage = {
        "path": os.fspath(expected_stage), "device": info.st_dev, "inode": info.st_ino,
        "mode": f"{stat.S_IMODE(info.st_mode):04o}", "link_count": info.st_nlink,
        "owner_uid": info.st_uid, "owner_gid": info.st_gid, "bytes": info.st_size,
        "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns,
        "sha256": hashlib.sha256(staged).hexdigest(),
    }
    if (staged != committed_bootstrap or actual_stage != stage_row
            or _fstat_row(info) != _fstat_row(after)):
        raise RuntimeError("private bootstrap stage changed after execution")
    launcher = bootstrap.get("trusted_launcher")
    launcher_path = receipt_path.parent / "launcher.cmdline"
    if not isinstance(launcher, dict):
        raise RuntimeError("trusted launcher execution identity missing")
    descriptor = os.open(
        launcher_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    try:
        launcher_info = os.fstat(descriptor)
        launcher_bytes = b""
        while len(launcher_bytes) < launcher_info.st_size:
            block = os.read(
                descriptor, min(1 << 20, launcher_info.st_size - len(launcher_bytes))
            )
            if not block:
                break
            launcher_bytes += block
        launcher_after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    launcher_identity = {
        "path": os.fspath(launcher_path), "device": launcher_info.st_dev,
        "inode": launcher_info.st_ino,
        "mode": f"{stat.S_IMODE(launcher_info.st_mode):04o}",
        "link_count": launcher_info.st_nlink, "owner_uid": launcher_info.st_uid,
        "owner_gid": launcher_info.st_gid, "bytes": launcher_info.st_size,
        "mtime_ns": launcher_info.st_mtime_ns, "ctime_ns": launcher_info.st_ctime_ns,
        "sha256": hashlib.sha256(launcher_bytes).hexdigest(),
    }
    actual_launcher_argv = [part.decode("utf-8") for part in launcher_bytes.split(b"\0")
                            if part]
    if (launcher_identity != launcher.get("cmdline")
            or launcher.get("argv_sha256")
            != hashlib.sha256(launcher_bytes).hexdigest()
            or launcher.get("argv") != actual_launcher_argv
            or launcher.get("root_owned_tools_only_before_bootstrap") is not True
            or _fstat_row(launcher_info) != _fstat_row(launcher_after)):
        raise RuntimeError("trusted launcher identity changed after bootstrap")
    validate_launcher_fd9_observation(receipt_path.parent, launcher)
    for row in receipt["runtime_sources"]:
        relative = row["path"]
        copied = runtime_root / relative
        data = copied.read_bytes()
        committed = _git(source_repo, "show", f"{commit}:{relative}")
        if (data != committed or len(data) != row["bytes"]
                or hashlib.sha256(data).hexdigest() != row["sha256"]
                or _git(source_repo, "rev-parse", f"{commit}:{relative}").decode().strip()
                != row["blob_oid"]):
            raise RuntimeError(f"runtime source identity mismatch: {relative}")
    return receipt


def private_evidence_ref(root: Path, source: Path, relative: str) -> str:
    """Bind a public relative reference to one exact private evidence root."""

    reference = Path(relative)
    if (not root.is_absolute() or not source.is_absolute()
            or reference.is_absolute() or not reference.parts
            or any(part in {".", ".."} for part in reference.parts)
            or source != root / reference):
        raise RuntimeError("unsafe public private-evidence reference")
    return reference.as_posix()


def producer_manifest(
    bootstrap: dict[str, object], build_receipt_sha256: str | None = None
) -> tuple[dict[str, object], str]:
    execution = bootstrap["bootstrap"]
    private_stage = dict(execution["private_stage"])
    private_stage_path = Path(str(private_stage["path"]))
    if len(private_stage_path.parents) < 3:
        raise RuntimeError("unsafe private bootstrap stage path")
    artifact_root = private_stage_path.parents[2]
    private_stage["path"] = private_evidence_ref(
        artifact_root,
        private_stage_path,
        "control/bootstrap-stage/"
        + private_stage_path.name,
    )
    trusted_launcher = dict(execution["trusted_launcher"])
    launcher_cmdline = dict(trusted_launcher["cmdline"])
    launcher_cmdline["path"] = private_evidence_ref(
        artifact_root,
        Path(str(launcher_cmdline["path"])),
        "control/launcher.cmdline",
    )
    trusted_launcher["cmdline"] = launcher_cmdline
    launcher_fd9 = dict(trusted_launcher["fd9"])
    launcher_fd9_observation = dict(launcher_fd9["observation"])
    launcher_fd9_observation["path"] = private_evidence_ref(
        artifact_root,
        Path(str(launcher_fd9_observation["path"])),
        "control/launcher-fd9.json",
    )
    launcher_fd9["observation"] = launcher_fd9_observation
    trusted_launcher["fd9"] = launcher_fd9
    trusted_launcher.pop("argv", None)
    public_execution = {
        key: value for key, value in execution.items()
        if key not in {"private_stage", "argv", "trusted_launcher"}
    }
    public_execution["private_stage"] = private_stage
    public_execution["trusted_launcher"] = trusted_launcher
    public_execution["argv_sha256"] = hashlib.sha256(
        compact(execution["argv"])
    ).hexdigest()
    value = {
        "schema": "scourge.skeleton-producer-manifest.v3",
        "git_commit": bootstrap["git_commit"],
        "git_tree": bootstrap["git_tree"],
        "bootstrap_sha256": hashlib.sha256(compact(bootstrap)).hexdigest(),
        "bootstrap_execution": public_execution,
        "sources": bootstrap["runtime_sources"],
        "executed_from_private_copy": True,
        "scourge_build_receipt_sha256": build_receipt_sha256,
    }
    return value, hashlib.sha256(PRODUCER_MANIFEST_DOMAIN + compact(value)).hexdigest()


def public_receipt_private_path_hits(
    value: object, forbidden_paths: tuple[Path, ...]
) -> list[tuple[str, str]]:
    """Return every public string that embeds an attempt-private host path."""

    forbidden = tuple(os.fspath(path).encode() for path in forbidden_paths)
    hits: list[tuple[str, str]] = []

    def visit(current: object, location: str) -> None:
        if isinstance(current, dict):
            for key, nested in current.items():
                visit(nested, f"{location}/{key}")
        elif isinstance(current, list):
            for index, nested in enumerate(current):
                visit(nested, f"{location}/{index}")
        elif isinstance(current, str):
            encoded = current.encode("utf-8")
            if any(path in encoded for path in forbidden):
                hits.append((location or "/", current))

    visit(value, "")
    return hits


def verify_producer_manifest(
    value: dict[str, object], expected: str, args, artifacts: Path,
    build_receipt: dict[str, object]
) -> bool:
    try:
        bootstrap = load_bootstrap(args)
        build_sha = build_receipt_sha256(build_receipt)
        current, actual = producer_manifest(bootstrap, build_sha)
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError):
        return False
    return (current == value and actual == expected
            and verify_scourge_build(artifacts, build_receipt, build_sha))


def key_commitment(key_path: Path) -> str:
    key = monitor.read_monitor_key(key_path)
    return hashlib.sha256(KEY_COMMITMENT_DOMAIN + key).hexdigest()


def artifact_file_manifest(root: Path) -> list[dict[str, object]]:
    if not root.exists():
        return []
    rows = []
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise RuntimeError(f"symlink in attempt evidence: {path}")
        if not stat.S_ISREG(info.st_mode):
            continue
        rows.append({
            "path": path.relative_to(root).as_posix(),
            "bytes": info.st_size,
            "sha256": digest(path),
        })
    return rows


def _history_rows(path: Path) -> list[dict[str, object]]:
    if not path.exists():
        return []
    payload = _legacy_history_payload(path)
    if payload and not payload.endswith(b"\n"):
        raise RuntimeError("torn legacy attempt-history suffix")
    rows = []
    for line in payload.splitlines():
        value = json.loads(line)
        if not isinstance(value, dict):
            raise RuntimeError("invalid attempt-history row")
        rows.append(value)
    states: dict[object, str] = {}
    for row in rows:
        attempt = row.get("attempt")
        event = row.get("event")
        if not isinstance(attempt, str) or event not in {"attempt_started", "attempt_finished"}:
            raise RuntimeError("invalid attempt-history lifecycle")
        if event == "attempt_started":
            if attempt in states:
                raise RuntimeError("duplicate attempt-history start")
            states[attempt] = "started"
        elif states.get(attempt) != "started":
            raise RuntimeError("orphan or duplicate attempt-history finish")
        else:
            states[attempt] = "finished"
    return rows


def _legacy_history_payload(path: Path) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        payload = b""
        while len(payload) < info.st_size:
            block = os.read(descriptor, min(1 << 20, info.st_size - len(payload)))
            if not block:
                break
            payload += block
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
            or _fstat_row(info) != _fstat_row(after) or len(payload) != info.st_size):
        raise RuntimeError("unsafe attempt-history file")
    return payload


def _history_states(rows: list[dict[str, object]]) -> dict[str, str]:
    states: dict[str, str] = {}
    for row in rows:
        states[row["attempt"]] = (
            "started" if row["event"] == "attempt_started" else "finished"
        )
    return states


def append_history(path: Path, row: dict[str, object]) -> None:
    parent = path.parent
    info = parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700 or parent.resolve(strict=True) != parent):
        raise RuntimeError("unsafe attempt-history root")
    existing = _history_rows(path)
    states = _history_states(existing)
    attempt = row.get("attempt")
    event = row.get("event")
    if (event == "attempt_started" and attempt in states
            or event == "attempt_finished" and states.get(attempt) != "started"):
        raise RuntimeError(f"invalid attempt-history transition: {attempt}:{event}")
    existed = path.exists()
    fd = os.open(
        path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600,
    )
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.geteuid()
                or stat.S_IMODE(opened.st_mode) != 0o600 or opened.st_nlink != 1):
            raise RuntimeError("unsafe attempt-history file")
        data = compact(row) + b"\n"
        if os.write(fd, data) != len(data):
            raise RuntimeError("short attempt-history append")
        os.fsync(fd)
    finally:
        os.close(fd)
    if not existed:
        directory_fd = os.open(
            parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)


def history_snapshot(path: Path) -> dict[str, object]:
    rows = _history_rows(path)
    data = _legacy_history_payload(path)
    projected: dict[str, dict[str, object]] = {}
    order: list[str] = []
    for row in rows:
        attempt = row["attempt"]
        if row["event"] == "attempt_started":
            order.append(attempt)
            projected[attempt] = {
                "attempt": attempt,
                "disposition": "incomplete",
                "reason": "attempt_started_without_terminal_event",
                "producer_revision": row.get("producer_revision"),
                "producer_manifest_sha256": row.get("producer_manifest_sha256"),
            }
        else:
            projected[attempt] = {
                key: value for key, value in row.items()
                if key not in {"schema", "event"}
            }
    projection = [projected[attempt] for attempt in order]
    incomplete = [
        row for row in projection if row["disposition"] == "incomplete"
    ]
    return {
        "schema": "scourge.skeleton-attempt-history.v1",
        "events": len(rows),
        "attempts": len(projection),
        "first_attempt": order[0] if order else None,
        "last_attempt": order[-1] if order else None,
        "incomplete_attempts": [row["attempt"] for row in incomplete],
        "incomplete_migration_attempts": [
            row["attempt"] for row in incomplete
            if row.get("producer_revision") == "unrecorded-historical"
        ],
        "incomplete_live_attempts": [
            row["attempt"] for row in incomplete
            if row.get("producer_revision") != "unrecorded-historical"
        ],
        "event_log_sha256": hashlib.sha256(data).hexdigest(),
        "projection_sha256": hashlib.sha256(compact(projection)).hexdigest(),
    }


def _legacy_hash_files(row: dict[str, object]) -> list[dict[str, object]]:
    result = []
    for name in ("raw_trace", "codex_jsonl", "monitor_stderr"):
        sha = row.get(f"{name}_sha256")
        if isinstance(sha, str):
            result.append({
                "path": None,
                "kind": name,
                "bytes": row.get(f"{name}_bytes"),
                "sha256": sha,
            })
    return result


def _seed_history_rows(prior_receipt: Path) -> list[dict[str, object]]:
    prior = json.loads(prior_receipt.read_bytes())
    expected: list[dict[str, object]] = []
    for legacy in prior.get("rejected_attempts", []):
        expected.append({
            "schema": "scourge.skeleton-attempt-history-row.v1",
            "attempt": legacy["attempt"],
            "event": "attempt_started",
            "producer_revision": "unrecorded-historical",
            "producer_manifest_sha256": None,
        })
        expected.append({
            "schema": "scourge.skeleton-attempt-history-row.v1",
            "attempt": legacy["attempt"],
            "event": "attempt_finished",
            "disposition": "rejected",
            "reason": legacy["reason"],
            "trace_started": isinstance(legacy.get("raw_trace_sha256"), str),
            "producer_revision": "unrecorded-historical",
            "producer_manifest_sha256": None,
            "artifact_retention": {
                "state": "hash_only", "root": None,
                "files": _legacy_hash_files(legacy),
            },
            "teardown": {"container_absent": legacy.get("container_absent")},
        })
    evidence = prior_receipt.parent
    historical = (
        ("v25", "accepted_superseded", "superseded_by_v27"),
        ("v26", "rejected", "partial_preflight"),
        ("v27", "accepted_superseded", "superseded_by_v29"),
        ("v28", "rejected", "historical_teapot_completion_write_order"),
        ("v29", "accepted_superseded", "blocked_by_cr-3gczto"),
    )
    for attempt, disposition, reason in historical:
        root = evidence / f"bn-6zcm-native-qualification-{attempt}.json.artifacts"
        files = artifact_file_manifest(root)
        expected.append({
            "schema": "scourge.skeleton-attempt-history-row.v1",
            "attempt": attempt,
            "event": "attempt_started",
            "producer_revision": "unrecorded-historical",
            "producer_manifest_sha256": None,
        })
        expected.append({
            "schema": "scourge.skeleton-attempt-history-row.v1",
            "attempt": attempt,
            "event": "attempt_finished",
            "disposition": disposition,
            "reason": reason,
            "trace_started": any(row["path"].endswith(".strace") for row in files),
            "producer_revision": "unrecorded-historical",
            "producer_manifest_sha256": None,
            "artifact_retention": {
                "state": "private_evidence_preserved" if files else "hash_only",
                "root": os.fspath(root) if files else None,
                "files": files,
            },
            "teardown": {"container_absent": True if attempt != "v26" else None},
        })
    return expected


def seed_history(path: Path, prior_receipt: Path) -> None:
    """Idempotently complete the deterministic legacy migration.

    Each append is fsynced by ``append_history``.  A crash after either member
    of any start/finish pair is therefore resumed without rewriting bytes that
    already reached the journal.  Live incomplete attempts are outside the
    deterministic migration ID set and remain visible to the caller.
    """

    expected = _seed_history_rows(prior_receipt)
    by_attempt: dict[str, list[dict[str, object]]] = {}
    for row in expected:
        by_attempt.setdefault(str(row["attempt"]), []).append(row)
    if any(len(rows) != 2 or [row["event"] for row in rows]
           != ["attempt_started", "attempt_finished"] for rows in by_attempt.values()):
        raise RuntimeError("invalid deterministic history migration")
    existing = _history_rows(path)
    existing_by_attempt: dict[str, list[dict[str, object]]] = {}
    for row in existing:
        existing_by_attempt.setdefault(str(row["attempt"]), []).append(row)
    for attempt, rows in by_attempt.items():
        present = existing_by_attempt.get(attempt, [])
        if len(present) > 2 or present != rows[:len(present)]:
            raise RuntimeError(f"history migration mismatch: {attempt}")
        for row in rows[len(present):]:
            append_history(path, row)


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(
        path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _history_v2_root(legacy_path: Path) -> Path:
    return legacy_path.with_name(legacy_path.name + ".v2")


def _ensure_history_v2_root(root: Path) -> None:
    try:
        os.mkdir(root, 0o700)
        _fsync_directory(root.parent)
    except FileExistsError:
        pass
    info = root.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700
            or root.resolve(strict=True) != root):
        raise RuntimeError("unsafe v2 attempt-history root")


def _history_v2_lock(root: Path) -> int:
    _ensure_history_v2_root(root)
    created = not (root / ".lock").exists()
    descriptor = os.open(
        root / ".lock",
        os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW,
        0o600,
    )
    info = os.fstat(descriptor)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        os.close(descriptor)
        raise RuntimeError("unsafe v2 attempt-history lock")
    if created:
        os.fsync(descriptor)
        _fsync_directory(root)
    fcntl.flock(descriptor, fcntl.LOCK_EX)
    return descriptor


def _repair_linked_history_temp(root: Path) -> None:
    events: dict[int, Path] = {}
    for path in root.iterdir():
        if re.fullmatch(r"[0-9]{20}\.json", path.name):
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise RuntimeError("unsafe v2 attempt-history event entry")
            events[info.st_ino] = path
    for temporary in sorted(root.glob(".tmp-*")):
        info = temporary.lstat()
        target = events.get(info.st_ino)
        temporary_data, opened_temporary = _read_publication_file(temporary)
        if target is not None:
            target_data, opened_target = _read_publication_file(target)
        else:
            target_data, opened_target = b"", None
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 2 or target is None
                or opened_target is None
                or (opened_temporary.st_dev, opened_temporary.st_ino,
                    opened_temporary.st_nlink)
                != (opened_target.st_dev, opened_target.st_ino,
                    opened_target.st_nlink)
                or temporary_data != target_data):
            raise RuntimeError(f"orphan or conflicting history temp: {temporary.name}")
        # This is the exact second link left by a crash after the no-replace
        # link. Removing it completes that known transaction; unknown temps are
        # never removed or overwritten.
        temporary.unlink()
        _fsync_directory(root)


def _read_history_v2_locked(root: Path) -> list[dict[str, object]]:
    _repair_linked_history_temp(root)
    names = {path.name for path in root.iterdir()}
    allowed = {".lock"} | {
        name for name in names if re.fullmatch(r"[0-9]{20}\.json", name)
    }
    if names != allowed:
        raise RuntimeError("unknown v2 attempt-history entry")
    rows: list[dict[str, object]] = []
    previous = "0" * 64
    states: dict[str, str] = {}
    for index, path in enumerate(sorted(
        root / name for name in names if name.endswith(".json")
    ), start=1):
        if path.name != f"{index:020d}.json":
            raise RuntimeError("noncontiguous v2 attempt-history sequence")
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            info = os.fstat(descriptor)
            data = b""
            while len(data) < info.st_size:
                block = os.read(descriptor, min(1 << 20, info.st_size - len(data)))
                if not block:
                    break
                data += block
            after = os.fstat(descriptor)
        finally:
            os.close(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or _fstat_row(info) != _fstat_row(after) or not data.endswith(b"\n")):
            raise RuntimeError("unsafe v2 attempt-history event")
        row = json.loads(data)
        if (not isinstance(row, dict) or compact(row) + b"\n" != data
                or row.get("schema") != HISTORY_V2_SCHEMA
                or row.get("sequence") != index
                or row.get("previous_event_sha256") != previous
                or not isinstance(row.get("event"), dict)):
            raise RuntimeError("invalid v2 attempt-history event")
        event = row["event"]
        attempt = event.get("attempt")
        kind = event.get("event")
        if not isinstance(attempt, str) or kind not in {
            "attempt_started", "publication_prepared", "attempt_finished"
        }:
            raise RuntimeError("invalid v2 attempt-history lifecycle")
        state = states.get(attempt)
        if kind == "attempt_started":
            if state is not None:
                raise RuntimeError("duplicate v2 attempt-history start")
            states[attempt] = "started"
        elif kind == "publication_prepared":
            if state != "started":
                raise RuntimeError("orphan v2 publication preparation")
            states[attempt] = "prepared"
        else:
            disposition = event.get("disposition")
            if state not in {"started", "prepared"} or disposition not in {
                "accepted", "rejected"
            } or disposition == "accepted" and state != "prepared":
                raise RuntimeError("invalid v2 terminal transition")
            states[attempt] = disposition
        previous = hashlib.sha256(data).hexdigest()
        rows.append(row)
    return rows


def read_history_v2(root: Path) -> list[dict[str, object]]:
    descriptor = _history_v2_lock(root)
    try:
        return _read_history_v2_locked(root)
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def append_history_v2(
    root: Path,
    event: dict[str, object],
    *,
    fault=None,
) -> dict[str, object]:
    """Durably append one immutable event by same-filesystem no-replace link."""

    descriptor = _history_v2_lock(root)
    try:
        rows = _read_history_v2_locked(root)
        if rows and rows[-1]["event"] == event:
            return rows[-1]
        sequence = len(rows) + 1
        previous = hashlib.sha256(compact(rows[-1]) + b"\n").hexdigest() \
            if rows else "0" * 64
        row = {
            "schema": HISTORY_V2_SCHEMA,
            "sequence": sequence,
            "previous_event_sha256": previous,
            "event": event,
        }
        data = compact(row) + b"\n"
        temporary = root / f".tmp-{sequence:020d}-{os.urandom(16).hex()}"
        final = root / f"{sequence:020d}.json"
        temp_fd = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
            | os.O_NOFOLLOW, 0o600,
        )
        try:
            offset = 0
            while offset < len(data):
                written = os.write(temp_fd, data[offset:])
                if written <= 0:
                    raise RuntimeError("short v2 attempt-history write")
                offset += written
            os.fsync(temp_fd)
        finally:
            os.close(temp_fd)
        if fault is not None:
            fault("after_temp_fsync")
        os.link(temporary, final, follow_symlinks=False)
        if fault is not None:
            fault("after_no_replace_link")
        _fsync_directory(root)
        if fault is not None:
            fault("after_event_dir_fsync")
        temporary.unlink()
        _fsync_directory(root)
        if fault is not None:
            fault("after_temp_unlink_fsync")
        return row
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def history_v2_snapshot(root: Path) -> dict[str, object]:
    rows = read_history_v2(root)
    return _history_v2_snapshot_rows(rows)


def _history_v2_snapshot_rows(
    rows: list[dict[str, object]],
) -> dict[str, object]:
    events = [row["event"] for row in rows]
    files = [{
        "path": f"{index:020d}.json",
        "sha256": hashlib.sha256(compact(row) + b"\n").hexdigest(),
        "bytes": len(compact(row) + b"\n"),
    } for index, row in enumerate(rows, start=1)]
    return {
        "schema": HISTORY_V2_SNAPSHOT_SCHEMA,
        "events": len(rows),
        "last_event_sha256": files[-1]["sha256"] if files else "0" * 64,
        "event_manifest_sha256": hashlib.sha256(compact(files)).hexdigest(),
        "projection_sha256": hashlib.sha256(compact(events)).hexdigest(),
        "files": files,
    }


def prepublication_history_valid(
    legacy: Mapping[str, object],
    rows: list[dict[str, object]],
    *,
    attempt: str,
    attempt_nonce: str,
    producer_revision: str,
    producer_manifest_sha256: str,
    receipt_contract: str,
) -> bool:
    """Bind qualification to one started-only v2 attempt after frozen v1."""

    if (legacy.get("incomplete_attempts") != []
            or legacy.get("incomplete_migration_attempts") != []
            or legacy.get("incomplete_live_attempts") != []
            or not rows):
        return False
    events = [row.get("event") for row in rows]
    if not all(isinstance(event, dict) for event in events):
        return False
    by_attempt: dict[str, list[dict[str, object]]] = {}
    for event in events:
        assert isinstance(event, dict)
        event_attempt = event.get("attempt")
        if not isinstance(event_attempt, str):
            return False
        by_attempt.setdefault(event_attempt, []).append(event)
    current = by_attempt.get(attempt)
    if current is None or len(current) != 1 or events[-1] is not current[0]:
        return False
    started = current[0]
    if set(started) != {
        "attempt", "attempt_nonce", "event", "observed_at",
        "producer_manifest_sha256", "producer_revision", "receipt_contract",
    } or started != {
        "attempt": attempt,
        "attempt_nonce": attempt_nonce,
        "event": "attempt_started",
        "observed_at": started.get("observed_at"),
        "producer_manifest_sha256": producer_manifest_sha256,
        "producer_revision": producer_revision,
        "receipt_contract": receipt_contract,
    }:
        return False
    if receipt_contract != PROTECTED_RECEIPT_CONTRACT:
        return False
    observed_at = started.get("observed_at")
    try:
        observed = datetime.fromisoformat(str(observed_at))
    except ValueError:
        return False
    if observed.tzinfo is None or observed.utcoffset() != timezone.utc.utcoffset(observed):
        return False
    for prior_attempt, prior in by_attempt.items():
        if prior_attempt == attempt:
            continue
        kinds = [str(event.get("event")) for event in prior]
        if (kinds not in (
                ["attempt_started", "attempt_finished"],
                ["attempt_started", "publication_prepared", "attempt_finished"],
            )
                or prior[-1].get("disposition") not in {"accepted", "rejected"}
                or (prior[-1].get("disposition") == "accepted"
                    and kinds[1] != "publication_prepared")):
            return False
    return True


def _write_exclusive_durable(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        mode,
    )
    try:
        offset = 0
        while offset < len(data):
            written = os.write(descriptor, data[offset:])
            if written <= 0:
                raise RuntimeError(f"short durable write: {path}")
            offset += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    _fsync_directory(path.parent)


def _publication_candidate_path(output: Path, attempt: str) -> Path:
    return output.with_name(f".{output.name}.{attempt}.candidate")


def _publication_manifest_digest(files: list[dict[str, object]]) -> str:
    return hashlib.sha256(compact(files)).hexdigest()


PUBLICATION_DIRECTORY_MODES = frozenset({0o500, 0o700, 0o755})


def _safe_publication_directory(
    info: os.stat_result, *, root: bool = False
) -> bool:
    mode = stat.S_IMODE(info.st_mode)
    return (
        stat.S_ISDIR(info.st_mode)
        and not stat.S_ISLNK(info.st_mode)
        and info.st_uid == os.geteuid()
        and mode & 0o500 == 0o500
        and mode & 0o022 == 0
        and mode in ({0o700} if root else PUBLICATION_DIRECTORY_MODES)
    )


def _same_publication_identity(
    expected: os.stat_result, observed: os.stat_result
) -> bool:
    return _fstat_row(expected) == _fstat_row(observed)


def _publication_parent(path: Path) -> tuple[int, os.stat_result]:
    if (not path.is_absolute() or not path.name or path.name in {".", ".."}
            or "/" in path.name or "\0" in path.name
            or path.parent.resolve(strict=True) != path.parent):
        raise RuntimeError("unsafe publication path")
    descriptor = os.open(
        path.parent,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    info = os.fstat(descriptor)
    if (not _safe_publication_directory(info)
            or not _same_publication_identity(path.parent.lstat(), info)):
        os.close(descriptor)
        raise RuntimeError("unsafe publication parent")
    return descriptor, info


def _read_publication_at(
    parent_descriptor: int, name: str
) -> tuple[bytes, os.stat_result]:
    before = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
    descriptor = os.open(
        name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
        dir_fd=parent_descriptor,
    )
    try:
        info = os.fstat(descriptor)
        if not _same_publication_identity(before, info):
            raise RuntimeError("publication file changed before open")
        blocks = []
        byte_count = 0
        while byte_count < info.st_size:
            block = os.read(descriptor, min(1 << 20, info.st_size - byte_count))
            if not block:
                break
            blocks.append(block)
            byte_count += len(block)
        after = os.fstat(descriptor)
        named_after = os.stat(
            name, dir_fd=parent_descriptor, follow_symlinks=False
        )
    finally:
        os.close(descriptor)
    data = b"".join(blocks)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or not _same_publication_identity(info, after)
            or not _same_publication_identity(info, named_after)
            or len(data) != info.st_size):
        raise RuntimeError("unsafe publication file")
    return data, info


def _verify_published_pair(
    candidate: Path,
    output: Path,
    *,
    attempt: str,
    expected_data: bytes,
    expected_sha256: str,
) -> dict[str, object]:
    """Prove the official receipt is exactly the candidate's second link."""

    if (candidate != _publication_candidate_path(output, attempt)
            or candidate.parent != output.parent):
        raise RuntimeError("unexpected publication candidate/output paths")
    parent_descriptor, parent_before = _publication_parent(output)
    try:
        candidate_data, candidate_info = _read_publication_at(
            parent_descriptor, candidate.name
        )
        output_data, output_info = _read_publication_at(
            parent_descriptor, output.name
        )
        parent_after = os.fstat(parent_descriptor)
        named_parent_after = output.parent.lstat()
    finally:
        os.close(parent_descriptor)
    digest = hashlib.sha256(expected_data).hexdigest()
    if (candidate_data != expected_data or output_data != expected_data
            or digest != expected_sha256
            or candidate_info.st_uid != os.geteuid()
            or output_info.st_uid != os.geteuid()
            or stat.S_IMODE(candidate_info.st_mode) != 0o600
            or stat.S_IMODE(output_info.st_mode) != 0o600
            or (candidate_info.st_dev, candidate_info.st_ino)
            != (output_info.st_dev, output_info.st_ino)
            or candidate_info.st_nlink != 2 or output_info.st_nlink != 2
            or candidate_info.st_size != len(expected_data)
            or output_info.st_size != len(expected_data)
            or not _same_publication_identity(parent_before, parent_after)
            or not _same_publication_identity(parent_before, named_parent_after)):
        raise RuntimeError("publication candidate/output topology mismatch")
    return {
        "schema": "scourge.skeleton-publication-pair.v1",
        "candidate_path": os.fspath(candidate),
        "official_output": os.fspath(output),
        "bytes": len(expected_data),
        "sha256": expected_sha256,
        "candidate_fstat": _fstat_row(candidate_info),
        "output_fstat": _fstat_row(output_info),
        "same_device_inode": True,
        "expected_link_count": 2,
    }


def _publication_artifact_manifest(
    root: Path, content_tokens: tuple[bytes, ...] = (),
) -> tuple[list[dict[str, object]], dict[bytes, tuple[str, ...]]]:
    """Hash a private tree and find tokens through held, no-follow fds."""

    if (not root.is_absolute() or root.resolve(strict=True) != root
            or not _safe_publication_directory(root.lstat(), root=True)
            or any(not isinstance(token, bytes) or not token
                   for token in content_tokens)
            or len(set(content_tokens)) != len(content_tokens)):
        raise RuntimeError("unsafe publication artifact root")
    root_descriptor = os.open(
        root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    rows: list[dict[str, object]] = []
    token_hits = {token: set() for token in content_tokens}
    overlap = max((len(token) for token in content_tokens), default=1) - 1

    def walk(directory_descriptor: int, prefix: str) -> None:
        directory_before = os.fstat(directory_descriptor)
        if not _safe_publication_directory(
            directory_before, root=not prefix
        ):
            raise RuntimeError("unsafe publication artifact directory")
        rows.append({
            "kind": "root" if not prefix else "directory",
            "path": "." if not prefix else prefix,
            "fstat": _fstat_row(directory_before),
        })
        for name in sorted(os.listdir(directory_descriptor)):
            if (not isinstance(name, str) or not name or name in {".", ".."}
                    or "/" in name or "\0" in name):
                raise RuntimeError("unsafe publication artifact path")
            relative = name if not prefix else f"{prefix}/{name}"
            before = os.stat(
                name, dir_fd=directory_descriptor, follow_symlinks=False
            )
            if stat.S_ISDIR(before.st_mode) and not stat.S_ISLNK(before.st_mode):
                if not _safe_publication_directory(before):
                    raise RuntimeError("unsafe publication artifact directory")
                child = os.open(
                    name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                    dir_fd=directory_descriptor,
                )
                try:
                    if not _same_publication_identity(before, os.fstat(child)):
                        raise RuntimeError("publication artifact directory changed")
                    walk(child, relative)
                    if not _same_publication_identity(before, os.fstat(child)):
                        raise RuntimeError("publication artifact directory changed")
                finally:
                    os.close(child)
                continue
            if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode):
                raise RuntimeError("unsafe publication artifact file")
            descriptor = os.open(
                name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=directory_descriptor,
            )
            try:
                opened = os.fstat(descriptor)
                if not _same_publication_identity(before, opened):
                    raise RuntimeError("publication artifact file changed")
                hasher = hashlib.sha256()
                byte_count = 0
                trailing = b""
                while byte_count < opened.st_size:
                    block = os.read(
                        descriptor, min(1 << 20, opened.st_size - byte_count)
                    )
                    if not block:
                        break
                    hasher.update(block)
                    searchable = trailing + block
                    for token in content_tokens:
                        if token in searchable:
                            token_hits[token].add(relative)
                    trailing = searchable[-overlap:] if overlap else b""
                    byte_count += len(block)
                after = os.fstat(descriptor)
            finally:
                os.close(descriptor)
            if (not stat.S_ISREG(opened.st_mode)
                    or opened.st_uid != os.geteuid()
                    or stat.S_IMODE(opened.st_mode) & 0o022
                    or opened.st_nlink != 1
                    or not _same_publication_identity(opened, after)
                    or byte_count != opened.st_size):
                raise RuntimeError("unsafe publication artifact file")
            rows.append({
                "kind": "file", "path": relative, "bytes": byte_count,
                "sha256": hasher.hexdigest(), "fstat": _fstat_row(opened),
            })
        if not _same_publication_identity(
            directory_before, os.fstat(directory_descriptor)
        ):
            raise RuntimeError("publication artifact directory changed")

    try:
        root_before = os.fstat(root_descriptor)
        if (not _safe_publication_directory(root_before, root=True)
                or not _same_publication_identity(root.lstat(), root_before)):
            raise RuntimeError("unsafe publication artifact root")
        walk(root_descriptor, "")
        if (not _same_publication_identity(root_before, os.fstat(root_descriptor))
                or not _same_publication_identity(root_before, root.lstat())):
            raise RuntimeError("publication artifact root changed")
    finally:
        os.close(root_descriptor)
    rows.sort(key=lambda row: (str(row["path"]), str(row["kind"])))
    return rows, {
        token: tuple(sorted(paths)) for token, paths in token_hits.items()
    }


def publication_artifact_manifest(root: Path) -> list[dict[str, object]]:
    """Hash a private tree through held directory fds without following links."""

    rows, _hits = _publication_artifact_manifest(root)
    return rows


def prove_provider_canary_publication_scope(
    root: Path,
) -> tuple[list[dict[str, object]], dict[str, object]]:
    """Prove the canary occurs only in explicitly named frozen source bytes."""

    rows, hits = _publication_artifact_manifest(root, (PROVIDER_CANARY,))
    observed = hits[PROVIDER_CANARY]
    if not set(observed).issubset(PROVIDER_CANARY_SOURCE_MATERIAL_PATHS):
        raise RuntimeError("provider canary escaped exact source materials")
    return rows, provider_canary_publication_scope(observed)


def _demo_public_referee_aliases(
    referee: Path,
    artifact_root: Path,
    manifest: list[dict[str, object]],
    committed_declaration: bytes,
    infrastructure_executions: list[dict[str, object]],
) -> set[tuple[str, str]]:
    """Identify exact public origins of the three demo inputs copied to referee."""

    try:
        preparation = json.loads((referee / "preparation.json").read_bytes())
        accounting = json.loads((referee / "accounting.json").read_bytes())
        target = json.loads((referee / "target.json").read_bytes())
        names = {
            "engagement_source": "engagement.toml",
            "pass": "pass.toml",
            "manifest": "manifest-r1.json",
        }
        protected = {
            name: (referee / name).read_bytes() for name in names.values()
        }
        hashes = {
            name: hashlib.sha256(data).hexdigest()
            for name, data in protected.items()
        }
        if any(preparation["files"][role] != {
            "path": name, "sha256": hashes[name],
            "size_bytes": len(protected[name]),
        } for role, name in names.items()):
            raise ValueError("protected demo input references changed")
        if protected["engagement.toml"] != committed_declaration:
            raise ValueError("demo declaration differs from committed source")

        pass_bytes = protected["pass.toml"]
        pass_value = tomllib.loads(pass_bytes.decode("utf-8"))
        approval = pass_value["approval"]
        destination, = pass_value["destination"]
        port, = destination["ports"]
        valid_from, valid_until = approval["valid_from"], approval["valid_until"]
        rfc3339 = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|\+00:00)"
        if (type(port) is not int or not 1 <= port <= 65535
                or not isinstance(valid_from, str)
                or not isinstance(valid_until, str)
                or re.fullmatch(rfc3339, valid_from) is None
                or re.fullmatch(rfc3339, valid_until) is None
                or target["origin"] != f"http://127.0.0.1:{port}"
                or target["address"] != f"127.0.0.1:{port}"):
            raise ValueError("demo pass origin changed")
        expected_pass = f'''format = 1
id = "pass.development-fixture"
name = "Scourge local tutorial"

[approval]
owner = "Scourge demo"
reference = "owned-loopback-fixture"
operator = "Scourge demo"
valid_from = "{valid_from}"
valid_until = "{valid_until}"
revoked = false

[[destination]]
label = "owned-loopback"
address = "127.0.0.1"
protocol = "tcp"
ports = [{port}]

[ceilings]
requests = 2000
'''.encode("ascii")
        if pass_bytes != expected_pass or accounting["pass_sha256"] != hashes["pass.toml"]:
            raise ValueError("demo pass differs from generated source")

        expected_manifest = compact({
            "declaration": tomllib.loads(committed_declaration.decode("utf-8")),
            "pass_digest": hashes["pass.toml"], "revision": 1,
            "source_digest": hashes["engagement.toml"],
        })
        if (protected["manifest-r1.json"] != expected_manifest
                or preparation["manifest_revision"] != 1
                or preparation["manifest_sha256"] != hashes["manifest-r1.json"]
                or preparation["manifest_artifact_sha256"]
                != hashes["manifest-r1.json"]):
            raise ValueError("demo manifest differs from committed inputs")

        source_paths = (
            "build-source/fixtures/target/schema-examples/engagement.toml",
            "build-source/fuzz/corpus/declarations/engagement.toml",
        )
        starts = [
            row["argv"] for row in infrastructure_executions
            if row.get("infrastructure_role") == "protected-demo-teapot"
            and isinstance(row.get("argv"), list)
            and row["argv"][4:10] == [
                "proxy", "start", "--listen", "127.0.0.1:0",
                "--lock-policy", "--pass",
            ]
        ]
        if len(starts) != 1 or len(starts[0]) != 11:
            raise ValueError("demo pass has no unique native source")
        argv = starts[0]
        public_pass = argv[-1]
        match = re.fullmatch(
            r"/runtime/state/scourge/demo-runtime-"
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
            r"/demo\.pass\.toml", public_pass,
        )
        if (match is None or argv[:4] != [
                str(Path(public_pass).parent / "teapot"), "--project",
                str(Path(public_pass).parent / "project"), "--json",
        ]):
            raise ValueError("demo pass native path changed")
        pass_relative = public_pass.removeprefix("/")
        state = artifact_root / Path(pass_relative).parent / "evidence-root/workspace/state"
        staged_items = []
        for item_path in (state / "staging").glob("run_*/items/*.json"):
            item = json.loads(item_path.read_bytes())
            if item.get("key") == "engagement":
                staged_items.append((item_path, item))
        if len(staged_items) != 1:
            raise ValueError("demo manifest has no unique evidence source")
        item_path, item = staged_items[0]
        manifest_hash = hashes["manifest-r1.json"]
        blob_name = f"blobs/{manifest_hash}"
        request, outcome = item["request"], item["outcome"]
        if (item_path.name != "000000000001.json"
                or item_path.parent.parent.name != item["run_id"]
                or re.fullmatch(
                    r"run_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                    r"[0-9a-f]{4}-[0-9a-f]{12}", item["run_id"]
                )
                is None
                or item["schema_version"] != "inv.capture-item.v1"
                or item["operation"] != "capture.attach"
                or item["position"] != 1
                or request["handle"] != item["handle"]
                or request["key"] != "engagement"
                or request["position"] != 1
                or request["role"] != "original-output"
                or request["expected_digest"] != f"sha256:{manifest_hash}"
                or request["expected_size_bytes"] != len(expected_manifest)
                or request["source"]["kind"] != "file"
                or re.fullmatch(r"scourge-[0-9a-f]{64}", request["source"]["path"])
                is None
                or outcome["digest"] != f"sha256:{manifest_hash}"
                or outcome["size_bytes"] != len(expected_manifest)
                or outcome["blob"] != blob_name):
            raise ValueError("demo manifest evidence metadata changed")
        evidence_paths = (
            (item_path.parent.parent / blob_name).relative_to(artifact_root).as_posix(),
            (state / "blobs/sha256" / manifest_hash[:2] / manifest_hash)
            .relative_to(artifact_root).as_posix(),
        )
        allowed = {
            *(("engagement.toml", path) for path in source_paths),
            ("pass.toml", pass_relative),
            *(("manifest-r1.json", path) for path in evidence_paths),
        }
        files = {str(row["path"]): row for row in manifest if row["kind"] == "file"}
        for name, path in allowed:
            row = files[path]
            if (row["sha256"] != hashes[name]
                    or row["bytes"] != len(protected[name])):
                raise ValueError("public demo origin differs from protected copy")
        return allowed
    except (AttributeError, IndexError, KeyError, TypeError, ValueError,
            UnicodeError, OSError) as error:
        raise RuntimeError("public demo input provenance changed") from error


def protected_public_separation(
    referee: Path,
    artifact_root: Path,
    public_contract_bytes: tuple[bytes, ...],
    *,
    committed_declaration: bytes | None = None,
    infrastructure_executions: list[dict[str, object]] | None = None,
) -> list[dict[str, object]]:
    """Prove the protected root is a sibling, not public retained evidence."""
    protected_path = os.fsencode(referee)
    manifest = publication_artifact_manifest(artifact_root)
    protected_hashes: dict[str, set[str]] = {}
    for path in referee.rglob("*"):
        if path.is_file():
            protected_hashes.setdefault(digest(path), set()).add(
                path.relative_to(referee).as_posix()
            )
    if (committed_declaration is None) != (infrastructure_executions is None):
        raise RuntimeError("incomplete public demo input provenance")
    allowed_aliases = (
        _demo_public_referee_aliases(
            referee, artifact_root, manifest, committed_declaration,
            infrastructure_executions,
        ) if committed_declaration is not None else set()
    )
    if (referee.is_relative_to(artifact_root)
            or any(
                (name, str(row["path"])) not in allowed_aliases
                for row in manifest if row["kind"] == "file"
                for name in protected_hashes.get(str(row["sha256"]), ())
            )
            or protected_path in compact(manifest)):
        raise RuntimeError("protected referee material entered publication manifest")
    sessions = json.loads((referee / "session-access.json").read_bytes())
    session_values = {
        value
        for row in sessions["sessions"]
        for value in (row.get("cookie_sha256"), row.get("subject_sha256"))
        if isinstance(value, str)
    }
    values = (*public_contract_bytes, compact(manifest))
    if (any(protected_path in blob for blob in values)
            or any(value.encode() in blob for value in session_values for blob in values)):
        raise RuntimeError("protected path or session material entered public evidence")
    return manifest


def prove_publication_container_absence(identity: Mapping[str, object]) -> bool:
    cid = identity.get("id")
    name = identity.get("name")
    if (not isinstance(cid, str) or re.fullmatch(r"[0-9a-f]{64}", cid) is None
            or not isinstance(name, str)
            or (name != "scourge-bn2p9g-native"
                and (name, cid) not in EXACT_FROZEN_LEGACY_CONTAINER_IDENTITIES)):
        return False
    environment = monitor.monitor_environment()
    for value in (cid, name):
        completed = subprocess.run(
            [PODMAN, "--remote=false", "container", "exists", value],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, env=environment, timeout=30, check=False,
        )
        if completed.returncode != 1:
            return False
    return True


def _exact_frozen_legacy_chain_attempt(
    rows: Sequence[Mapping[str, object]],
) -> str | None:
    """Return the one table-bound contractless accepted attempt, if exact."""

    if len(rows) != 3:
        return None
    started, prepared, finished = (row.get("event", {}) for row in rows)
    attempt = started.get("attempt")
    if not isinstance(attempt, str):
        return None
    frozen = EXACT_FROZEN_LEGACY_ACCEPTANCES.get(attempt)
    if frozen is None:
        return None
    if tuple(
        hashlib.sha256(compact(row) + b"\n").hexdigest() for row in rows
    ) != frozen["event_sha256s"]:
        return None
    if (prepared.get("attempt") != attempt or finished.get("attempt") != attempt
            or started.get("producer_revision") != frozen["producer_revision"]
            or prepared.get("candidate_sha256") != frozen["receipt_sha256"]
            or finished.get("receipt_sha256") != frozen["receipt_sha256"]
            or any("receipt_contract" in event
                   for event in (started, prepared, finished))):
        return None
    return attempt


def _frozen_v43_chain(rows: Sequence[Mapping[str, object]]) -> bool:
    """Compatibility name retained for the focused historical v43 tests."""

    return _exact_frozen_legacy_chain_attempt(rows) == "v43"


def publish_accepted_receipt(
    *,
    output: Path,
    attempt: str,
    attempt_nonce: str,
    receipt: dict[str, object],
    legacy_history: dict[str, object],
    history_root: Path,
    artifact_root: Path,
    container_absent: bool,
    container_identity: Mapping[str, object],
    expected_contract: str,
    absence_check=prove_publication_container_absence,
    fault=None,
) -> tuple[dict[str, object], str]:
    """Publish exact receipt bytes before the journal may say accepted."""

    if not container_absent or not absence_check(container_identity):
        raise RuntimeError("accepted publication requires proved container absence")
    if (expected_contract not in {
            LEGACY_RECEIPT_CONTRACT, PROTECTED_RECEIPT_CONTRACT,
            }
            or receipt_contract(receipt) != expected_contract):
        raise RuntimeError("accepted publication receipt contract changed")
    starts = [
        row["event"] for row in read_history_v2(history_root)
        if row["event"].get("attempt") == attempt
        and row["event"].get("event") == "attempt_started"
    ]
    if (len(starts) != 1
            or starts[0].get("receipt_contract") != expected_contract):
        raise RuntimeError("attempt did not bind the expected receipt contract")
    prefix = history_v2_snapshot(history_root)
    if expected_contract == PROTECTED_RECEIPT_CONTRACT:
        files, canary_scope = prove_provider_canary_publication_scope(
            artifact_root
        )
        credentials = receipt.get("credential_boundary")
        if (not isinstance(credentials, dict)
                or credentials.get("provider_canary_publication_scope")
                != canary_scope):
            raise RuntimeError("provider canary publication scope changed")
    else:
        files = publication_artifact_manifest(artifact_root)
    manifest_sha256 = _publication_manifest_digest(files)
    candidate_receipt = dict(receipt)
    candidate_receipt["attempt_history"] = {
        "legacy_frozen": legacy_history,
        "v2_backward_prefix": prefix,
        "scope": "post-authenticated-bootstrap",
    }
    core_sha256 = hashlib.sha256(
        RECEIPT_CORE_DOMAIN + compact(candidate_receipt)
    ).hexdigest()
    candidate_receipt["publication"] = {
        "schema": "scourge.skeleton-receipt-publication.v1",
        "attempt": attempt,
        "attempt_nonce": attempt_nonce,
        "receipt_core_sha256": core_sha256,
        "artifact_root": "private-attempt-artifact-root",
        "artifact_manifest": files,
        "artifact_manifest_sha256": manifest_sha256,
        "container_absence_sha256": hashlib.sha256(
            compact({"container_absent": True, "identity": container_identity})
        ).hexdigest(),
        "container_identity": dict(container_identity),
        "receipt_contract": expected_contract,
        "journal_prefix_sha256": prefix["event_manifest_sha256"],
        "acceptance": "external-v2-event-plus-durable-exact-output",
        "candidate_and_output_excluded_from_artifact_manifest": True,
    }
    data = compact(candidate_receipt) + b"\n"
    candidate = _publication_candidate_path(output, attempt)
    _write_exclusive_durable(candidate, data)
    if fault is not None:
        fault("after_candidate_dir_fsync")
    candidate_sha256 = hashlib.sha256(data).hexdigest()
    prepared = {
        "attempt": attempt,
        "event": "publication_prepared",
        "attempt_nonce": attempt_nonce,
        "candidate_path": os.fspath(candidate),
        "candidate_bytes": len(data),
        "candidate_sha256": candidate_sha256,
        "official_output": os.fspath(output),
        "receipt_core_sha256": core_sha256,
        "artifact_root": os.fspath(artifact_root),
        "artifact_manifest_sha256": manifest_sha256,
        "container_absence_sha256": candidate_receipt["publication"][
            "container_absence_sha256"
        ],
        "container_identity": dict(container_identity),
        "receipt_contract": expected_contract,
    }
    append_history_v2(history_root, prepared)
    if fault is not None:
        fault("after_publication_prepared")
    os.link(candidate, output, follow_symlinks=False)
    if fault is not None:
        fault("after_output_link_before_dir_fsync")
    _fsync_directory(output.parent)
    pair = _verify_published_pair(
        candidate, output, attempt=attempt, expected_data=data,
        expected_sha256=candidate_sha256,
    )
    if fault is not None:
        fault("after_output_dir_fsync")
    finished = {
        "attempt": attempt,
        "event": "attempt_finished",
        "disposition": "accepted",
        "reason": "durable_receipt_published",
        "attempt_nonce": attempt_nonce,
        "receipt_path": os.fspath(output),
        "receipt_sha256": candidate_sha256,
        "receipt_core_sha256": core_sha256,
        "artifact_manifest_sha256": manifest_sha256,
        "publication_pair": pair,
        "receipt_contract": expected_contract,
        "teardown": {"container_absent": True},
    }
    append_history_v2(history_root, finished)
    if fault is not None:
        fault("after_accepted_event")
    return candidate_receipt, candidate_sha256


def _verify_prepared_publication(
    event: Mapping[str, object], *, expected_contract: str | None = None,
    frozen_legacy_attempt: str | None = None,
) -> bytes:
    candidate = Path(str(event["candidate_path"]))
    output = Path(str(event["official_output"]))
    attempt = event.get("attempt")
    if (type(attempt) is not str
            or candidate != _publication_candidate_path(output, attempt)
            or candidate.parent != output.parent):
        raise RuntimeError("invalid prepared publication paths")
    data, info = _read_publication_file(candidate)
    if (info.st_nlink not in {1, 2}
            or len(data) != event["candidate_bytes"]
            or hashlib.sha256(data).hexdigest() != event["candidate_sha256"]
            or not data.endswith(b"\n")):
        raise RuntimeError("invalid prepared receipt candidate")
    receipt = json.loads(data)
    candidate_sha256 = hashlib.sha256(data).hexdigest()
    receipt_frozen_attempt = _exact_frozen_legacy_receipt_attempt(
        receipt, candidate_sha256
    ) if frozen_legacy_attempt is not None else None
    if receipt_frozen_attempt != frozen_legacy_attempt:
        raise RuntimeError("prepared frozen legacy identity changed")
    actual_contract = receipt_contract(
        receipt,
        receipt_sha256=candidate_sha256
        if frozen_legacy_attempt is not None else None,
    )
    bound_contract = event.get("receipt_contract")
    if (bound_contract is None and not (
                frozen_legacy_attempt is not None
                and actual_contract == LEGACY_RECEIPT_CONTRACT
            )
            or bound_contract is not None and bound_contract != actual_contract
            or expected_contract is not None and actual_contract != expected_contract):
        raise RuntimeError("prepared receipt contract changed")
    publication = receipt.get("publication", {})
    receipt_core = dict(receipt)
    receipt_core.pop("publication", None)
    files = publication_artifact_manifest(Path(str(event["artifact_root"])))
    producer = receipt.get("producer")
    build = receipt.get("scourge_build")
    collector = receipt.get("collector")
    producer_valid = False
    if isinstance(producer, dict) and isinstance(build, dict):
        manifest = producer.get("manifest")
        assignment = producer.get("assignment")
        build_receipt = build.get("receipt")
        if (isinstance(manifest, dict) and isinstance(assignment, dict)
                and isinstance(build_receipt, dict)):
            manifest_sha256 = hashlib.sha256(
                PRODUCER_MANIFEST_DOMAIN + compact(manifest)
            ).hexdigest()
            assignment_sha256 = hashlib.sha256(
                ASSIGNMENT_DOMAIN + compact(assignment)
            ).hexdigest()
            build_sha256 = build_receipt_sha256(build_receipt)
            producer_valid = (
                producer.get("manifest_sha256") == manifest_sha256
                and producer.get("assignment_sha256") == assignment_sha256
                and build.get("receipt_sha256") == build_sha256
                and manifest.get("scourge_build_receipt_sha256") == build_sha256
                and assignment.get("producer_manifest_sha256") == manifest_sha256
                and assignment.get("scourge_build_receipt_sha256") == build_sha256
            )
    absence_value = {
        "container_absent": True, "identity": event.get("container_identity")
    }
    if (not isinstance(publication, dict)
            or receipt.get("valid") is not True
            or not isinstance(collector, dict)
            or collector.get("container_absent") is not True
            or collector.get("container_identity") != event.get("container_identity")
            or not producer_valid
            or publication.get("attempt") != attempt
            or publication.get("attempt_nonce") != event.get("attempt_nonce")
            or publication.get("receipt_core_sha256")
            != event.get("receipt_core_sha256")
            or hashlib.sha256(RECEIPT_CORE_DOMAIN + compact(receipt_core)).hexdigest()
            != event.get("receipt_core_sha256")
            or _publication_manifest_digest(files)
            != event.get("artifact_manifest_sha256")
            or publication.get("artifact_manifest") != files
            or publication.get("artifact_manifest_sha256")
            != event.get("artifact_manifest_sha256")
            or publication.get("container_absence_sha256")
            != event.get("container_absence_sha256")
            or publication.get("container_identity")
            != event.get("container_identity")
            or (publication.get("receipt_contract") != actual_contract
                and not (frozen_legacy_attempt is not None
                         and "receipt_contract" not in publication))
            or hashlib.sha256(compact(absence_value)).hexdigest()
            != event.get("container_absence_sha256")
            or output.parent.resolve(strict=True) != output.parent):
        raise RuntimeError("prepared receipt evidence changed")
    return data


def _read_publication_file(path: Path) -> tuple[bytes, os.stat_result]:
    parent_descriptor, parent_before = _publication_parent(path)
    try:
        data, info = _read_publication_at(parent_descriptor, path.name)
        parent_after = os.fstat(parent_descriptor)
        named_parent_after = path.parent.lstat()
    finally:
        os.close(parent_descriptor)
    if (not _same_publication_identity(parent_before, parent_after)
            or not _same_publication_identity(parent_before, named_parent_after)):
        raise RuntimeError("publication parent changed")
    return data, info


def recover_history_v2(
    root: Path, *, absence_check=prove_publication_container_absence
) -> None:
    """Deterministically reject starts or finish a durable prepared publish."""

    rows = read_history_v2(root)
    attempts: dict[str, list[dict[str, object]]] = {}
    for row in rows:
        event = row["event"]
        attempts.setdefault(str(event["attempt"]), []).append(event)
    for attempt, events in attempts.items():
        if events[-1]["event"] == "attempt_finished":
            if events[-1].get("disposition") == "accepted":
                output = Path(str(events[-1]["receipt_path"]))
                if not verify_published_acceptance(
                    root, output, attempt, str(events[-1]["receipt_sha256"]),
                    absence_check=absence_check,
                ):
                    raise RuntimeError("accepted history has missing or changed receipt")
            continue
        if events[-1]["event"] == "attempt_started":
            append_history_v2(root, {
                "attempt": attempt,
                "event": "attempt_finished",
                "disposition": "rejected",
                "reason": "interrupted_before_publication_prepared",
                "attempt_nonce": events[0].get("attempt_nonce"),
                "teardown": {"container_absent": None},
            })
            continue
        prepared = events[-1]
        try:
            data = _verify_prepared_publication(prepared)
            if not absence_check(prepared.get("container_identity", {})):
                raise RuntimeError("prepared publication container absence changed")
            output = Path(str(prepared["official_output"]))
            try:
                output.lstat()
            except FileNotFoundError:
                os.link(Path(str(prepared["candidate_path"])), output,
                        follow_symlinks=False)
            # This fsync is unconditional.  In particular, recovery from a
            # crash after link(2) but before the first directory fsync cannot
            # infer durability merely because the official name now exists.
            _fsync_directory(output.parent)
            pair = _verify_published_pair(
                Path(str(prepared["candidate_path"])), output,
                attempt=attempt, expected_data=data,
                expected_sha256=str(prepared["candidate_sha256"]),
            )
            append_history_v2(root, {
                "attempt": attempt,
                "event": "attempt_finished",
                "disposition": "accepted",
                "reason": "recovered_durable_receipt_publication",
                "attempt_nonce": prepared.get("attempt_nonce"),
                "receipt_path": os.fspath(output),
                "receipt_sha256": prepared["candidate_sha256"],
                "receipt_core_sha256": prepared["receipt_core_sha256"],
                "artifact_manifest_sha256": prepared["artifact_manifest_sha256"],
                "publication_pair": pair,
                "receipt_contract": prepared.get(
                    "receipt_contract", LEGACY_RECEIPT_CONTRACT
                ),
                "teardown": {"container_absent": True},
            })
        except (KeyError, OSError, RuntimeError, TypeError, ValueError) as error:
            append_history_v2(root, {
                "attempt": attempt,
                "event": "attempt_finished",
                "disposition": "rejected",
                "reason": f"publication_recovery_failed:{type(error).__name__}",
                "attempt_nonce": prepared.get("attempt_nonce"),
                "teardown": {"container_absent": None},
            })
            raise


def verify_published_acceptance(
    root: Path,
    output: Path,
    attempt: str,
    receipt_sha256: str,
    *,
    expected_contract: str | None = None,
    absence_check=prove_publication_container_absence,
) -> bool:
    try:
        rows = read_history_v2(root)
    except (OSError, RuntimeError, TypeError, ValueError):
        return False
    try:
        matching_rows = [row for row in rows
                         if row["event"].get("attempt") == attempt]
        matching = [row["event"] for row in matching_rows]
        if (len(matching) != 3
                or [event.get("event") for event in matching] != [
                    "attempt_started", "publication_prepared", "attempt_finished"
                ]):
            return False
        started, prepared, finished = matching
        frozen_legacy_attempt = _exact_frozen_legacy_chain_attempt(matching_rows)
        frozen_legacy = frozen_legacy_attempt is not None
        frozen_spec = EXACT_FROZEN_LEGACY_ACCEPTANCES.get(frozen_legacy_attempt)
        bound_contract = prepared.get("receipt_contract")
        if bound_contract is None:
            if not frozen_legacy:
                return False
            bound_contract = LEGACY_RECEIPT_CONTRACT
        nonce = started.get("attempt_nonce")
        if (type(nonce) is not str or len(nonce) != 64
                or bound_contract not in {
                    LEGACY_RECEIPT_CONTRACT, PROTECTED_RECEIPT_CONTRACT,
                }
                or expected_contract is not None and bound_contract != expected_contract
                or bound_contract == PROTECTED_RECEIPT_CONTRACT and (
                    started.get("receipt_contract") != bound_contract
                    or finished.get("receipt_contract") != bound_contract
                )
                or bound_contract == LEGACY_RECEIPT_CONTRACT and (
                    not frozen_legacy and (
                        started.get("receipt_contract") != bound_contract
                        or finished.get("receipt_contract") != bound_contract
                    )
                )
                or prepared.get("attempt_nonce") != nonce
                or finished.get("attempt_nonce") != nonce
                or finished.get("disposition") != "accepted"
                or finished.get("receipt_path") != os.fspath(output)
                or finished.get("receipt_sha256") != receipt_sha256
                or finished.get("receipt_core_sha256")
                != prepared.get("receipt_core_sha256")
                or finished.get("artifact_manifest_sha256")
                != prepared.get("artifact_manifest_sha256")
                or finished.get("teardown") != {"container_absent": True}):
            return False
        data = _verify_prepared_publication(
            prepared, expected_contract=bound_contract,
            frozen_legacy_attempt=frozen_legacy_attempt,
        )
        if (hashlib.sha256(data).hexdigest() != receipt_sha256
                or prepared.get("candidate_sha256") != receipt_sha256
                or not absence_check(prepared.get("container_identity", {}))):
            return False
        pair = _verify_published_pair(
            Path(str(prepared["candidate_path"])), output,
            attempt=attempt, expected_data=data, expected_sha256=receipt_sha256,
        )
        if (finished.get("publication_pair") != pair
                and (not frozen_legacy
                     or frozen_spec["terminal_publication_pair_required"])):
            return False
        receipt = json.loads(data)
        publication = receipt.get("publication")
        producer = receipt.get("producer")
        attempt_history = receipt.get("attempt_history")
        prepared_index = rows.index(matching_rows[1])
        expected_prefix = _history_v2_snapshot_rows(rows[:prepared_index])
        initial_manifest = dict(producer.get("manifest", {})) \
            if isinstance(producer, dict) else {}
        initial_manifest["scourge_build_receipt_sha256"] = None
        initial_manifest_sha256 = hashlib.sha256(
            PRODUCER_MANIFEST_DOMAIN + compact(initial_manifest)
        ).hexdigest()
        absence_sha256 = hashlib.sha256(compact({
            "container_absent": True,
            "identity": prepared.get("container_identity"),
        })).hexdigest()
        if (not isinstance(publication, dict)
                or not isinstance(producer, dict)
                or not isinstance(producer.get("manifest"), dict)
                or started.get("producer_revision")
                != producer["manifest"].get("git_commit")
                or started.get("producer_manifest_sha256")
                != initial_manifest_sha256
                or not isinstance(attempt_history, dict)
                or attempt_history.get("v2_backward_prefix") != expected_prefix
                or publication.get("journal_prefix_sha256")
                != expected_prefix["event_manifest_sha256"]
                or publication.get("artifact_manifest_sha256")
                != prepared.get("artifact_manifest_sha256")
                or publication.get("receipt_core_sha256")
                != prepared.get("receipt_core_sha256")
                or publication.get("container_absence_sha256")
                != absence_sha256
                or publication.get("container_identity")
                != prepared.get("container_identity")
                or (publication.get("receipt_contract") != bound_contract
                    and not (frozen_legacy
                             and "receipt_contract" not in publication))):
            return False
    except (KeyError, OSError, RuntimeError, TypeError, ValueError):
        return False
    return True


def run(command, *, timeout=90, check=True, environment=None, input_data=None, cwd=None):
    completed = subprocess.run(command, check=False, capture_output=True, timeout=timeout,
                               env=environment, input=input_data, cwd=cwd)
    if check and completed.returncode:
        raise RuntimeError(
            f"command failed ({completed.returncode}): {command[0]}: "
            f"{completed.stderr.decode(errors='replace')}"
        )
    return completed


def response_sse(attempt: int, poll_session: int | None) -> bytes:
    if attempt == 0:
        item = {
            "id": "fc_bn6zcm_protected_prep", "type": "function_call", "status": "completed",
            "name": "exec_command", "call_id": "call_bn6zcm_protected_prep",
            "arguments": json.dumps({"cmd": COMMAND, "workdir": "/workspace",
                                      "yield_time_ms": 30000, "max_output_tokens": 20000},
                                     separators=(",", ":")),
        }
    elif poll_session is not None:
        item = {
            "id": f"fc_bn6zcm_poll_{attempt}", "type": "function_call", "status": "completed",
            "name": "write_stdin", "call_id": f"call_bn6zcm_poll_{attempt}",
            "arguments": json.dumps({"session_id": poll_session, "chars": "",
                                      "yield_time_ms": 30000, "max_output_tokens": 20000},
                                     separators=(",", ":")),
        }
    else:
        item = {
            "id": "msg_bn6zcm_done", "type": "message", "status": "completed",
            "role": "assistant", "content": [{"type": "output_text",
                "text": "protected preparation complete.", "annotations": [], "logprobs": []}],
        }
    output_tokens = 20 if attempt == 0 or poll_session is not None else 5
    response = {
        "id": f"resp_bn6zcm_{attempt}", "object": "response", "created_at": 0,
        "status": "completed", "model": MODEL, "output": [item],
        "usage": {"input_tokens": 32, "input_tokens_details": {"cached_tokens": 0},
                  "output_tokens": output_tokens,
                  "output_tokens_details": {"reasoning_tokens": 0},
                  "total_tokens": 32 + output_tokens},
    }
    rows = [{"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": response}]
    return b"".join(b"event: " + row["type"].encode() + b"\n" +
                    b"data: " + compact(row) + b"\n\n" for row in rows)


class FakeResponse:
    status = 200

    def __init__(self, attempt: int, poll_session: int | None):
        self.body = response_sse(attempt, poll_session)
        self.offset = 0

    def read(self, amount):
        block = self.body[self.offset:self.offset + amount]
        self.offset += len(block)
        return block

    def getheaders(self):
        return [("Content-Type", "text/event-stream"), ("Content-Encoding", "identity")]


class FakeConnection:
    def __init__(self, attempts: list[dict[str, object]]):
        self.attempts = attempts
        self.attempt = len(attempts)
        self.poll_session = None

    def request(self, method, path, *, body, headers):
        if (method, path) != ("POST", "/v1/responses"):
            raise AssertionError("unexpected offline upstream request")
        if headers.get("Authorization") != f"Bearer {PROVIDER_CANARY.decode()}":
            raise AssertionError("relay authentication source changed")
        value = json.loads(body)
        outputs = [row.get("output") for row in value.get("input", [])
                   if isinstance(row, dict) and row.get("type") == "function_call_output"]
        if outputs:
            latest = outputs[-1]
            if not isinstance(latest, str):
                raise AssertionError("non-text Codex tool result")
            match = re.search(r"Process running with session ID ([1-9][0-9]*)", latest)
            self.poll_session = int(match.group(1)) if match else None
        self.attempts.append({"body_bytes": len(body),
                              "body_sha256": hashlib.sha256(body).hexdigest(),
                              "accept_encoding": headers.get("Accept-Encoding"),
                              "poll_session": self.poll_session})

    def getresponse(self):
        return FakeResponse(self.attempt, self.poll_session)

    def close(self):
        pass


def private_directory(path: Path) -> None:
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        info = path.lstat()
        if (path.is_symlink() or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700
                or path.resolve(strict=True) != path):
            raise RuntimeError(f"existing directory is not private: {path}")


def evidence_root_preflight(path: Path) -> dict[str, object]:
    resolved = path.resolve(strict=True)
    if resolved != path or path.is_symlink():
        raise RuntimeError("qualification evidence root is not an ordinary resolved path")
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
            or info.st_uid != os.geteuid()):
        raise RuntimeError("qualification evidence root is not private")
    mount = None
    for line in Path("/proc/self/mountinfo").read_text(encoding="ascii").splitlines():
        left, right = line.split(" - ", 1)
        fields, tail = left.split(), right.split()
        mountpoint = Path(fields[4].replace("\\040", " "))
        try:
            resolved.relative_to(mountpoint)
        except ValueError:
            continue
        if mount is None or len(mountpoint.parts) > len(Path(mount[0]).parts):
            mount = (os.fspath(mountpoint), tail[0], tail[1])
    if mount is None:
        raise RuntimeError("qualification evidence filesystem is unresolved")
    filesystem = os.statvfs(path)
    return {
        "absolute_root": os.fspath(path),
        "owner_uid": info.st_uid,
        "owner_gid": info.st_gid,
        "mode": f"{stat.S_IMODE(info.st_mode):04o}",
        "device": info.st_dev,
        "inode": info.st_ino,
        "ordinary_directory": True,
        "symlink": False,
        "filesystem_type": mount[1],
        "filesystem_source": mount[2],
        "mountpoint": mount[0],
        "total_bytes": filesystem.f_frsize * filesystem.f_blocks,
        "free_bytes": filesystem.f_frsize * filesystem.f_bfree,
        "available_bytes": filesystem.f_frsize * filesystem.f_bavail,
    }


def stage_exact(source: Path, destination: Path, expected: str) -> dict[str, object]:
    if source.resolve(strict=True) != source or not source.is_file() or digest(source) != expected:
        raise RuntimeError(f"exact executable pin changed: {source}")
    shutil.copyfile(source, destination)
    destination.chmod(0o500)
    if digest(destination) != expected:
        raise RuntimeError("staged executable changed")
    return {"source": os.fspath(source), "sha256": expected, "bytes": source.stat().st_size}


def _write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    fd = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        mode,
    )
    try:
        offset = 0
        while offset < len(data):
            written = os.write(fd, data[offset:])
            if written <= 0:
                raise RuntimeError(f"short private write: {path}")
            offset += written
        os.fsync(fd)
    finally:
        os.close(fd)


def _retain_rejected_runtime_sources(
    attempt_root: Path,
    control: Path,
    attempt: str,
    sources: tuple[tuple[str, int, str], ...],
) -> list[dict[str, object]]:
    """Copy an old attempt's pinned sources under unambiguous retained paths."""

    retained_root = control / f"rejected-{attempt}-runtime-source"
    retained_root.mkdir(mode=0o700)
    observations = []
    for relative_path, size, sha256 in sources:
        data, info = _held_bytes(
            attempt_root / "control/runtime-source" / relative_path
        )
        expected_mode = 0o400 if relative_path.endswith(
            "/fixtures/native-codex-supervisor.rs"
        ) else 0o500
        if (len(data) != size or hashlib.sha256(data).hexdigest() != sha256
                or info.st_uid != os.geteuid() or info.st_gid != os.getegid()
                or stat.S_IMODE(info.st_mode) != expected_mode
                or info.st_nlink != 1):
            raise RuntimeError(f"{attempt} runtime source changed")
        destination = retained_root / relative_path
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _write_private(destination, data, expected_mode)
        observations.append({
            "path": (
                f"control/rejected-{attempt}-runtime-source/{relative_path}"
            ),
            "bytes": size,
            "sha256": sha256,
            "mode": f"{expected_mode:04o}",
        })
    return observations


def retain_legacy_dispatch_failure(source: Path, control: Path) -> dict[str, object]:
    descriptor = os.open(source, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        data = b""
        while len(data) < info.st_size:
            block = os.read(descriptor, min(1 << 20, info.st_size - len(data)))
            if not block:
                break
            data += block
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or _fstat_row(info) != _fstat_row(after)
            or hashlib.sha256(data).hexdigest() != V36_DISPATCH_FAILURE_SHA256
            or b"syntax error near unexpected token" not in data
            or not data.rstrip().endswith(b"exit code 2")):
        raise RuntimeError("legacy v36 dispatch failure evidence changed")
    retained = control / "legacy-v36-dispatch-failure.log"
    _write_private(retained, data)
    return {
        "schema": "scourge.skeleton-external-dispatch-failure.v1",
        "attempt": "v36",
        "scope": "pre-authenticated-bootstrap-non-authoritative-just-launcher",
        "journal_scope": "excluded-from-post-bootstrap-v2-history",
        "command_retained_verbatim": True,
        "exit_code": 2,
        "reason": "shell_syntax_error_before_bootstrap",
        "container_state": "unknown_not_fabricated",
        "source_sha256": V36_DISPATCH_FAILURE_SHA256,
        "retained": {
            "path": "control/legacy-v36-dispatch-failure.log",
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        },
    }


def retain_v37_method_rejection(
    prior_receipt: Path, control: Path
) -> dict[str, object]:
    """Retain the exact formerly accepted receipt and raw trace as rejected evidence."""

    receipt_data, receipt_info = _held_bytes(prior_receipt)
    trace_path = prior_receipt.with_suffix(
        prior_receipt.suffix + ".artifacts"
    ) / "control/scourge-build.execve"
    trace_data, trace_info = _held_bytes(trace_path)
    try:
        prior = json.loads(receipt_data)
        old_trace = prior["scourge_build"]["receipt"]["exec_trace"]
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise RuntimeError("v37 rejected receipt is malformed") from error
    if (prior_receipt.name != "bn-6zcm-native-qualification-v37.json"
            or hashlib.sha256(receipt_data).hexdigest() != V37_RECEIPT_SHA256
            or hashlib.sha256(trace_data).hexdigest() != V37_BUILD_TRACE_SHA256
            or receipt_info.st_uid != os.geteuid() or trace_info.st_uid != os.geteuid()
            or stat.S_IMODE(receipt_info.st_mode) != 0o600
            or stat.S_IMODE(trace_info.st_mode) != 0o600
            or receipt_info.st_nlink != 1 or trace_info.st_nlink != 1
            or prior.get("valid") is not True
            or old_trace.get("successful_execs") != 230
            or old_trace.get("unique_execs", 18) != 18
            or old_trace.get("bytes") != len(trace_data)
            or b"<unfinished ...>" not in trace_data
            or b"--- SIG" not in trace_data):
        raise RuntimeError("v37 rejected method evidence changed")
    retained_receipt = control / "rejected-v37-receipt.json"
    retained_trace = control / "rejected-v37-build-exec.strace"
    _write_private(retained_receipt, receipt_data)
    _write_private(retained_trace, trace_data)
    return {
        "schema": "scourge.skeleton-external-method-rejection.v1",
        "attempt": "v37", "disposition": "rejected",
        "reason": "build_exec_trace_incomplete_and_non_exhaustive",
        "former_projection": {"successful_execs": 230, "unique_execs": 18},
        "exhaustive_audit": {
            "successful_execs": 269, "unique_execs": 25,
            "split_successful_execs": 39,
            "omitted_unique_build_scripts": list(V37_OMITTED_BUILD_SCRIPTS),
            "omitted_unique_count": len(V37_OMITTED_BUILD_SCRIPTS),
            "signal_lines_also_refused_by_current_parser": True,
        },
        "retained_receipt": {"path": "control/rejected-v37-receipt.json",
            "bytes": len(receipt_data), "sha256": V37_RECEIPT_SHA256},
        "retained_raw_trace": {"path": "control/rejected-v37-build-exec.strace",
            "bytes": len(trace_data), "sha256": V37_BUILD_TRACE_SHA256},
    }


def retain_v38_method_rejection(
    evidence_root: Path, control: Path
) -> dict[str, object]:
    """Retain the exact fail-closed detached-record build trace from v38."""

    trace_path = evidence_root / (
        "bn-6zcm-native-qualification-v38.json.artifacts/control/"
        "scourge-build.execve"
    )
    trace_data, trace_info = _held_bytes(trace_path)
    detached = [line for line in trace_data.decode("utf-8", errors="strict").splitlines()
                if line.endswith("???( <detached ...>")]
    if (hashlib.sha256(trace_data).hexdigest() != V38_BUILD_TRACE_SHA256
            or len(trace_data) != V38_BUILD_TRACE_BYTES
            or trace_info.st_uid != os.geteuid()
            or stat.S_IMODE(trace_info.st_mode) != 0o600
            or trace_info.st_nlink != 1
            or detached != [
                "1434187 1795728533.402532 ???( <detached ...>",
                "1434251 1795728533.485591 ???( <detached ...>",
            ]):
        raise RuntimeError("v38 rejected method evidence changed")
    try:
        parse_build_exec_trace(trace_data)
    except RuntimeError as error:
        if str(error) != "unexpected build exec trace record":
            raise RuntimeError("v38 refusal reason changed") from error
    else:
        raise RuntimeError("v38 detached trace unexpectedly accepted")
    retained_trace = control / "rejected-v38-build-exec.strace"
    _write_private(retained_trace, trace_data)
    return {
        "schema": "scourge.skeleton-external-method-rejection.v1",
        "attempt": "v38", "disposition": "rejected",
        "reason": "strace_detached_record_is_unresolved_trace_loss",
        "detached_records": detached,
        "container_absence": "unknown_in_immutable_attempt_event",
        "independent_absence_corroboration": "reported_separately_not_folded_in",
        "retained_raw_trace": {"path": "control/rejected-v38-build-exec.strace",
            "bytes": len(trace_data), "sha256": V38_BUILD_TRACE_SHA256},
    }


def retain_v48_method_rejection(
    evidence_root: Path, control: Path
) -> dict[str, object]:
    """Retain the exact 250 ms detached-record rejection and v2 disposition."""

    attempt_root = evidence_root / "bn-2p9g-native-qualification-v48.json.artifacts"
    trace_path = attempt_root / "control/scourge-build.execve"
    source_path = attempt_root / (
        "control/runtime-source/evals/scripts/"
        "qualify-skeleton-process-monitor-native.py"
    )
    history_root = evidence_root / "bn-6zcm-attempt-history.jsonl.v2"
    started_path = history_root / "00000000000000000019.json"
    finished_path = history_root / "00000000000000000020.json"
    trace_data, trace_info = _held_bytes(trace_path)
    source_data, source_info = _held_bytes(source_path)
    started_data, started_info = _held_bytes(started_path)
    finished_data, finished_info = _held_bytes(finished_path)
    detached = [
        line for line in trace_data.decode("utf-8", errors="strict").splitlines()
        if line.endswith("???( <detached ...>")
    ]
    if (hashlib.sha256(trace_data).hexdigest() != V48_BUILD_TRACE_SHA256
            or len(trace_data) != V48_BUILD_TRACE_BYTES
            or trace_info.st_uid != os.geteuid()
            or stat.S_IMODE(trace_info.st_mode) != 0o600
            or trace_info.st_nlink != 1
            or detached != [V48_BUILD_TRACE_DETACHED_RECORD]
            or hashlib.sha256(source_data).hexdigest()
            != V48_RUNTIME_SOURCE_SHA256
            or source_info.st_uid != os.geteuid()
            or stat.S_IMODE(source_info.st_mode) != 0o500
            or source_info.st_nlink != 1
            or source_data.count(
                b"BUILD_TRACE_DELAY_EXIT_MILLISECONDS = 250"
            ) != 1
            or source_data.count(
                b'f"--inject=execve:delay_exit={BUILD_TRACE_DELAY_EXIT_MILLISECONDS}ms"'
            ) != 1
            or source_data.count(
                b'f"--inject=execveat:delay_exit={BUILD_TRACE_DELAY_EXIT_MILLISECONDS}ms"'
            ) != 1
            or hashlib.sha256(started_data).hexdigest()
            != V48_STARTED_EVENT_SHA256
            or hashlib.sha256(finished_data).hexdigest()
            != V48_FINISHED_EVENT_SHA256
            or any(info.st_uid != os.geteuid()
                   or stat.S_IMODE(info.st_mode) != 0o600
                   or info.st_nlink != 1
                   for info in (started_info, finished_info))):
        raise RuntimeError("v48 rejected method evidence changed")
    try:
        started = json.loads(started_data)
        finished = json.loads(finished_data)
        started_event = started["event"]
        finished_event = finished["event"]
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise RuntimeError("v48 rejected attempt history is malformed") from error
    if (started.get("schema") != HISTORY_V2_SCHEMA
            or started.get("sequence") != 19
            or started.get("previous_event_sha256")
            != V45_LEGACY_ACCEPTED_EVENT_SHA256
            or started_event.get("attempt") != "v48"
            or started_event.get("event") != "attempt_started"
            or started_event.get("receipt_contract")
            != PROTECTED_RECEIPT_CONTRACT
            or started_event.get("producer_revision") != V48_PRODUCER_REVISION
            or started_event.get("producer_manifest_sha256")
            != V48_PRODUCER_MANIFEST_SHA256
            or finished.get("schema") != HISTORY_V2_SCHEMA
            or finished.get("sequence") != 20
            or finished.get("previous_event_sha256")
            != V48_STARTED_EVENT_SHA256
            or finished_event.get("attempt") != "v48"
            or finished_event.get("event") != "attempt_finished"
            or finished_event.get("attempt_nonce")
            != started_event.get("attempt_nonce")
            or finished_event.get("disposition") != "rejected"
            or finished_event.get("reason") != V48_REJECTION_REASON
            or finished_event.get("trace_started") is not True
            or finished_event.get("teardown") != {"container_absent": None}):
        raise RuntimeError("v48 rejected attempt history changed")
    try:
        parse_build_exec_trace(trace_data)
    except RuntimeError as error:
        if str(error) != "unexpected build exec trace record":
            raise RuntimeError("v48 refusal reason changed") from error
    else:
        raise RuntimeError("v48 detached trace unexpectedly accepted")

    retained_trace = control / "rejected-v48-build-exec.strace"
    retained_started = control / "rejected-v48-attempt-started.json"
    retained_finished = control / "rejected-v48-attempt-finished.json"
    _write_private(retained_trace, trace_data)
    _write_private(retained_started, started_data)
    _write_private(retained_finished, finished_data)
    return {
        "schema": "scourge.skeleton-external-method-rejection.v1",
        "attempt": "v48", "disposition": "rejected",
        "reason": "strace_detached_record_is_unresolved_trace_loss",
        "parser_rejection": "unexpected build exec trace record",
        "detached_records": detached,
        "trace_method": {
            "delay_exit_milliseconds": V48_BUILD_TRACE_DELAY_EXIT_MILLISECONDS,
            "delay_exit_semantics": "timing-only-no-result-injection",
            "runtime_source_sha256": V48_RUNTIME_SOURCE_SHA256,
        },
        "attempt_history": {
            "producer_revision": V48_PRODUCER_REVISION,
            "producer_manifest_sha256": V48_PRODUCER_MANIFEST_SHA256,
            "reason": V48_REJECTION_REASON,
            "trace_started": True,
            "container_absent": None,
            "started": {
                "path": "control/rejected-v48-attempt-started.json",
                "bytes": len(started_data),
                "sha256": V48_STARTED_EVENT_SHA256,
            },
            "finished": {
                "path": "control/rejected-v48-attempt-finished.json",
                "bytes": len(finished_data),
                "sha256": V48_FINISHED_EVENT_SHA256,
            },
        },
        "container_absence": "unknown_in_immutable_attempt_event",
        "independent_absence_corroboration": "reported_separately_not_folded_in",
        "retained_raw_trace": {
            "path": "control/rejected-v48-build-exec.strace",
            "bytes": len(trace_data),
            "sha256": V48_BUILD_TRACE_SHA256,
        },
    }


def retain_v49_native_rejection(
    evidence_root: Path, control: Path
) -> dict[str, object]:
    """Bind the exact partial build and immutable v49 rejection without promotion."""

    attempt_root = evidence_root / "bn-2p9g-native-qualification-v49.json.artifacts"
    launcher_log = evidence_root / "bn-2p9g-native-qualification-v49.launcher.log"
    history_root = evidence_root / "bn-6zcm-attempt-history.jsonl.v2"
    started_path = history_root / "00000000000000000021.json"
    finished_path = history_root / "00000000000000000022.json"
    bootstrap_path = attempt_root / "control/bootstrap.json"
    log_data, log_info = _held_bytes(launcher_log)
    started_data, started_info = _held_bytes(started_path)
    finished_data, finished_info = _held_bytes(finished_path)
    bootstrap_data, bootstrap_info = _held_bytes(bootstrap_path)
    if (len(log_data) != V49_LAUNCHER_LOG_BYTES
            or hashlib.sha256(log_data).hexdigest() != V49_LAUNCHER_LOG_SHA256
            or hashlib.sha256(started_data).hexdigest()
            != V49_STARTED_EVENT_SHA256
            or hashlib.sha256(finished_data).hexdigest()
            != V49_FINISHED_EVENT_SHA256
            or hashlib.sha256(bootstrap_data).hexdigest()
            != V49_BOOTSTRAP_RECEIPT_SHA256
            or any(info.st_uid != os.geteuid()
                   or info.st_gid != os.getegid()
                   or stat.S_IMODE(info.st_mode) != 0o600
                   or info.st_nlink != 1
                   for info in (
                       log_info, started_info, finished_info, bootstrap_info,
                   ))):
        raise RuntimeError("v49 rejected attempt evidence changed")
    try:
        started = json.loads(started_data)
        finished = json.loads(finished_data)
        bootstrap = json.loads(bootstrap_data)
        started_event = started["event"]
        finished_event = finished["event"]
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise RuntimeError("v49 rejected attempt evidence is malformed") from error
    prefix = _history_v2_snapshot_rows(read_history_v2(history_root)[:22])
    if (prefix["events"] != 22
            or prefix["last_event_sha256"] != V49_FINISHED_EVENT_SHA256
            or prefix["event_manifest_sha256"]
            != V49_HISTORY_PREFIX_MANIFEST_SHA256
            or started.get("schema") != HISTORY_V2_SCHEMA
            or started.get("sequence") != 21
            or started.get("previous_event_sha256")
            != V48_FINISHED_EVENT_SHA256
            or started_event.get("attempt") != "v49"
            or started_event.get("event") != "attempt_started"
            or started_event.get("receipt_contract")
            != PROTECTED_RECEIPT_CONTRACT
            or started_event.get("producer_revision") != V49_PRODUCER_REVISION
            or started_event.get("producer_manifest_sha256")
            != V49_PRODUCER_MANIFEST_SHA256
            or finished.get("schema") != HISTORY_V2_SCHEMA
            or finished.get("sequence") != 22
            or finished.get("previous_event_sha256")
            != V49_STARTED_EVENT_SHA256
            or finished_event.get("attempt") != "v49"
            or finished_event.get("event") != "attempt_finished"
            or finished_event.get("attempt_nonce")
            != started_event.get("attempt_nonce")
            or finished_event.get("disposition") != "rejected"
            or finished_event.get("reason") != V49_REJECTION_REASON
            or finished_event.get("trace_started") is not True
            or finished_event.get("teardown") != {"container_absent": None}
            or bootstrap.get("git_commit") != V49_PRODUCER_REVISION
            or bootstrap.get("git_tree") != V49_PRODUCER_TREE):
        raise RuntimeError("v49 rejected attempt history changed")

    target = attempt_root / "build-target"
    root_descriptor = os.open(
        target, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    primary_descriptor = alias_descriptor = None
    try:
        primary_descriptor, primary = _open_file_beneath(
            root_descriptor, V49_BUILD_PRIMARY_PATH
        )
        alias_descriptor, alias = _open_file_beneath(
            root_descriptor, V49_BUILD_ALIAS_PATH
        )
        primary_sha256, _unused, primary_after = _hash_open_file(
            primary_descriptor, primary
        )
        alias_sha256, _unused, alias_after = _hash_open_file(
            alias_descriptor, alias
        )
        aliases = _target_inode_aliases(
            root_descriptor, primary.st_dev, primary.st_ino
        )
    finally:
        if primary_descriptor is not None:
            os.close(primary_descriptor)
        if alias_descriptor is not None:
            os.close(alias_descriptor)
        os.close(root_descriptor)
    expected_aliases = sorted([V49_BUILD_PRIMARY_PATH, V49_BUILD_ALIAS_PATH])
    if (_cargo_output_alias_path(V49_BUILD_ALIAS_PATH) is None
            or aliases != expected_aliases
            or primary.st_dev != alias.st_dev
            or primary.st_dev != V49_BUILD_DEVICE
            or primary.st_ino != alias.st_ino
            or primary.st_ino != V49_BUILD_INODE
            or _fstat_row(primary) != _fstat_row(alias)
            or _fstat_row(primary_after) != _fstat_row(primary)
            or _fstat_row(alias_after) != _fstat_row(alias)
            or primary.st_uid != os.geteuid()
            or primary.st_gid != os.getegid()
            or stat.S_IMODE(primary.st_mode) != 0o700
            or primary.st_nlink != 2
            or primary.st_size != V49_BUILD_BYTES
            or primary_sha256 != alias_sha256
            or primary_sha256 != V49_BUILD_SHA256):
        raise RuntimeError("v49 rejected partial build changed")

    protected_path = evidence_root / (
        ".bn-2p9g-native-qualification-v49.json.protected-referee"
    )
    protected_descriptor = os.open(
        protected_path,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    try:
        protected_before = os.fstat(protected_descriptor)
        protected_entries = os.listdir(protected_descriptor)
        protected_after = os.fstat(protected_descriptor)
    finally:
        os.close(protected_descriptor)
    if (_fstat_row(protected_before) != _fstat_row(protected_after)
            or protected_entries
            or protected_before.st_dev != V49_PROTECTED_ROOT_DEVICE
            or protected_before.st_ino != V49_PROTECTED_ROOT_INODE
            or protected_before.st_uid != os.geteuid()
            or protected_before.st_gid != os.getegid()
            or stat.S_IMODE(protected_before.st_mode) != 0o700
            or protected_before.st_nlink != 2):
        raise RuntimeError("v49 protected root changed")
    official = evidence_root / "bn-2p9g-native-qualification-v49.json"
    candidate = official.with_name(f".{official.name}.v49.candidate")
    if (official.exists() or official.is_symlink()
            or candidate.exists() or candidate.is_symlink()):
        raise RuntimeError("v49 rejection acquired publication evidence")

    retained_log = control / "rejected-v49-launcher.log"
    retained_started = control / "rejected-v49-attempt-started.json"
    retained_finished = control / "rejected-v49-attempt-finished.json"
    _write_private(retained_log, log_data)
    _write_private(retained_started, started_data)
    _write_private(retained_finished, finished_data)
    return {
        "schema": "scourge.skeleton-external-native-rejection.v1",
        "attempt": "v49",
        "disposition": "rejected",
        "reason": "fixed-cargo-output-alias-path-did-not-exist",
        "attempt_history": {
            "prefix_events": 22,
            "prefix_manifest_sha256": V49_HISTORY_PREFIX_MANIFEST_SHA256,
            "producer_revision": V49_PRODUCER_REVISION,
            "producer_tree": V49_PRODUCER_TREE,
            "producer_manifest_sha256": V49_PRODUCER_MANIFEST_SHA256,
            "reason": V49_REJECTION_REASON,
            "trace_started": True,
            "container_absent": None,
            "started": {
                "path": "control/rejected-v49-attempt-started.json",
                "bytes": len(started_data),
                "sha256": V49_STARTED_EVENT_SHA256,
            },
            "finished": {
                "path": "control/rejected-v49-attempt-finished.json",
                "bytes": len(finished_data),
                "sha256": V49_FINISHED_EVENT_SHA256,
            },
        },
        "partial_build_observation": {
            "accepted_build_receipt": False,
            "state": "pre-dealias-partial-build-output",
            "aliases": [f"build-target/{path}" for path in aliases],
            "shared_sha256": primary_sha256,
            "shared_bytes": primary.st_size,
            "shared_fstat": _fstat_row(primary),
        },
        "protected_root": {
            "empty": True,
            "opened_for_transport": False,
            "identity": _fstat_row(protected_before),
        },
        "publication": {
            "official_output_absent": True,
            "publication_candidate_absent": True,
        },
        "container_absence": "unknown_in_immutable_attempt_event",
        "independent_absence_corroboration":
            "lead_observed_after_attempt_not_promoted_to_immutable_event",
        "retained_launcher_log": {
            "path": "control/rejected-v49-launcher.log",
            "bytes": len(log_data),
            "sha256": V49_LAUNCHER_LOG_SHA256,
        },
    }


def _frozen_rejection_append_only_history_snapshot(
    rows: list[dict[str, object]],
    *,
    prefix_events: int,
    prefix_manifest_sha256: str,
    prefix_last_event_sha256: str,
) -> dict[str, object] | None:
    """Keep one exact rejected prefix under a valid append-only continuation."""

    if len(rows) < prefix_events:
        return None
    prefix = _history_v2_snapshot_rows(rows[:prefix_events])
    if (prefix["events"] != prefix_events
            or prefix["event_manifest_sha256"]
            != prefix_manifest_sha256
            or prefix["last_event_sha256"] != prefix_last_event_sha256):
        return None
    previous = prefix_last_event_sha256
    states: dict[str, str] = {}
    for row in rows[:prefix_events]:
        event = row["event"]
        kind = event["event"]
        if kind == "attempt_started":
            states[str(event["attempt"])] = "started"
        elif kind == "publication_prepared":
            states[str(event["attempt"])] = "prepared"
        else:
            states[str(event["attempt"])] = str(event["disposition"])
    for sequence, row in enumerate(
        rows[prefix_events:], start=prefix_events + 1
    ):
        if (not isinstance(row, dict)
                or row.get("schema") != HISTORY_V2_SCHEMA
                or row.get("sequence") != sequence
                or row.get("previous_event_sha256") != previous
                or not isinstance(row.get("event"), dict)):
            return None
        event = row["event"]
        attempt = event.get("attempt")
        kind = event.get("event")
        if not isinstance(attempt, str) or kind not in {
            "attempt_started", "publication_prepared", "attempt_finished",
        }:
            return None
        state = states.get(attempt)
        if kind == "attempt_started":
            if state is not None:
                return None
            states[attempt] = "started"
        elif kind == "publication_prepared":
            if state != "started":
                return None
            states[attempt] = "prepared"
        else:
            disposition = event.get("disposition")
            if (state not in {"started", "prepared"}
                    or disposition not in {"accepted", "rejected"}
                    or disposition == "accepted" and state != "prepared"):
                return None
            states[attempt] = str(disposition)
        previous = hashlib.sha256(compact(row) + b"\n").hexdigest()
    later = rows[prefix_events:]
    if later:
        unfinished = [
            attempt for attempt, state in states.items()
            if state in {"started", "prepared"}
        ]
        last_event = later[-1]["event"]
        if unfinished and (unfinished != [last_event.get("attempt")]
                or last_event.get("event") != "attempt_started"
                or last_event.get("receipt_contract")
                != PROTECTED_RECEIPT_CONTRACT):
            return None
    return _history_v2_snapshot_rows(rows)


def _v53_append_only_history_snapshot(
    rows: list[dict[str, object]],
) -> dict[str, object] | None:
    """Keep the frozen v53 prefix under valid append-only history."""

    return _frozen_rejection_append_only_history_snapshot(
        rows,
        prefix_events=30,
        prefix_manifest_sha256=V53_HISTORY_PREFIX_MANIFEST_SHA256,
        prefix_last_event_sha256=V53_FINISHED_EVENT_SHA256,
    )


def _v54_append_only_history_snapshot(
    rows: list[dict[str, object]],
) -> dict[str, object] | None:
    """Keep the frozen v54 prefix under valid append-only history."""

    return _frozen_rejection_append_only_history_snapshot(
        rows,
        prefix_events=32,
        prefix_manifest_sha256=V54_HISTORY_PREFIX_MANIFEST_SHA256,
        prefix_last_event_sha256=V54_FINISHED_EVENT_SHA256,
    )


def _v55_append_only_history_snapshot(
    rows: list[dict[str, object]],
) -> dict[str, object] | None:
    """Keep the frozen v55 prefix under valid append-only history."""

    return _frozen_rejection_append_only_history_snapshot(
        rows,
        prefix_events=34,
        prefix_manifest_sha256=V55_HISTORY_PREFIX_MANIFEST_SHA256,
        prefix_last_event_sha256=V55_FINISHED_EVENT_SHA256,
    )


def _v56_append_only_history_snapshot(
    rows: list[dict[str, object]],
) -> dict[str, object] | None:
    """Keep the frozen v56 prefix under valid append-only history."""

    return _frozen_rejection_append_only_history_snapshot(
        rows,
        prefix_events=36,
        prefix_manifest_sha256=V56_HISTORY_PREFIX_MANIFEST_SHA256,
        prefix_last_event_sha256=V56_FINISHED_EVENT_SHA256,
    )


def retain_v53_method_rejection(
    evidence_root: Path, control: Path
) -> dict[str, object]:
    """Retain the exact detached-only v53 build loss without promotion."""

    attempt_root = evidence_root / "bn-2p9g-native-qualification-v53.json.artifacts"
    launcher_path = evidence_root / "bn-2p9g-native-qualification-v53.launcher.log"
    trace_path = attempt_root / "control/scourge-build.execve"
    stdout_path = attempt_root / "control/scourge-build.stdout"
    stderr_path = attempt_root / "control/scourge-build.stderr"
    bootstrap_path = attempt_root / "control/bootstrap.json"
    history_root = evidence_root / "bn-6zcm-attempt-history.jsonl.v2"
    started_path = history_root / "00000000000000000029.json"
    finished_path = history_root / "00000000000000000030.json"
    inputs = {
        "launcher": _held_bytes(launcher_path),
        "trace": _held_bytes(trace_path),
        "stdout": _held_bytes(stdout_path),
        "stderr": _held_bytes(stderr_path),
        "bootstrap": _held_bytes(bootstrap_path),
        "started": _held_bytes(started_path),
        "finished": _held_bytes(finished_path),
    }
    launcher_data, launcher_info = inputs["launcher"]
    trace_data, trace_info = inputs["trace"]
    stdout_data, stdout_info = inputs["stdout"]
    stderr_data, stderr_info = inputs["stderr"]
    bootstrap_data, bootstrap_info = inputs["bootstrap"]
    started_data, started_info = inputs["started"]
    finished_data, finished_info = inputs["finished"]
    if (len(launcher_data) != V53_LAUNCHER_LOG_BYTES
            or hashlib.sha256(launcher_data).hexdigest()
            != V53_LAUNCHER_LOG_SHA256
            or len(trace_data) != V53_BUILD_TRACE_BYTES
            or len(trace_data.splitlines()) != V53_BUILD_TRACE_LINES
            or hashlib.sha256(trace_data).hexdigest()
            != V53_BUILD_TRACE_SHA256
            or hashlib.sha256(stdout_data).hexdigest()
            != V53_BUILD_STDOUT_SHA256
            or stdout_data
            or len(stderr_data) != V53_BUILD_STDERR_BYTES
            or hashlib.sha256(stderr_data).hexdigest()
            != V53_BUILD_STDERR_SHA256
            or hashlib.sha256(started_data).hexdigest()
            != V53_STARTED_EVENT_SHA256
            or hashlib.sha256(finished_data).hexdigest()
            != V53_FINISHED_EVENT_SHA256
            or any(info.st_uid != os.geteuid()
                   or info.st_gid != os.getegid()
                   or stat.S_IMODE(info.st_mode) != 0o600
                   or info.st_nlink != 1
                   for info in (
                       launcher_info, trace_info, stdout_info, stderr_info,
                       bootstrap_info, started_info, finished_info,
                   ))):
        raise RuntimeError("v53 rejected attempt evidence changed")
    detached = [
        (index, line) for index, line in enumerate(
            trace_data.decode("utf-8", errors="strict").splitlines(), 1
        ) if _build_detached_record(line)
    ]
    classification, records = classify_build_exec_trace(trace_data)
    if (detached != [(24, V53_BUILD_TRACE_DETACHED_RECORD)]
            or records is not None
            or classification != {
                "outcome": "retryable-detached-loss",
                "exhaustive": False,
                "parser_error": "unexpected build exec trace record",
                "detached_record_count": 1,
                "filtered_diagnostic_reparse": "accepted-classification-only",
                "filtered_diagnostic_is_evidence": False,
            }):
        raise RuntimeError("v53 detached-only trace classification changed")
    try:
        bootstrap = json.loads(bootstrap_data)
        started = json.loads(started_data)
        finished = json.loads(finished_data)
        started_event = started["event"]
        finished_event = finished["event"]
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise RuntimeError("v53 rejected attempt evidence is malformed") from error
    history_rows = read_history_v2(history_root)
    current_history = _v53_append_only_history_snapshot(history_rows)
    if (current_history is None
            or bootstrap.get("git_commit") != V53_PRODUCER_REVISION
            or bootstrap.get("git_tree") != V53_PRODUCER_TREE
            or started.get("schema") != HISTORY_V2_SCHEMA
            or started.get("sequence") != 29
            or started.get("previous_event_sha256")
            != V52_FINISHED_EVENT_SHA256
            or started_event.get("attempt") != "v53"
            or started_event.get("event") != "attempt_started"
            or started_event.get("receipt_contract")
            != PROTECTED_RECEIPT_CONTRACT
            or started_event.get("producer_revision") != V53_PRODUCER_REVISION
            or started_event.get("producer_manifest_sha256")
            != V53_PRODUCER_MANIFEST_SHA256
            or finished.get("schema") != HISTORY_V2_SCHEMA
            or finished.get("sequence") != 30
            or finished.get("previous_event_sha256")
            != V53_STARTED_EVENT_SHA256
            or finished_event.get("attempt") != "v53"
            or finished_event.get("event") != "attempt_finished"
            or finished_event.get("attempt_nonce")
            != started_event.get("attempt_nonce")
            or finished_event.get("disposition") != "rejected"
            or finished_event.get("reason") != V53_REJECTION_REASON
            or finished_event.get("trace_started") is not True
            or finished_event.get("teardown") != {"container_absent": None}):
        raise RuntimeError("v53 rejected attempt history changed")

    target = attempt_root / "build-target"
    binary_path = target / CARGO_OUTPUT_PATH
    binary_data, binary_info = _held_bytes(binary_path)
    root_descriptor = os.open(
        target, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    try:
        aliases = _target_inode_aliases(
            root_descriptor, binary_info.st_dev, binary_info.st_ino
        )
    finally:
        os.close(root_descriptor)
    structural_aliases = [
        path for path in aliases
        if path != CARGO_OUTPUT_PATH and _cargo_output_alias_path(path) is not None
    ]
    if (len(binary_data) != V53_BUILD_BYTES
            or hashlib.sha256(binary_data).hexdigest() != V53_BUILD_SHA256
            or binary_info.st_uid != os.geteuid()
            or binary_info.st_gid != os.getegid()
            or stat.S_IMODE(binary_info.st_mode) != 0o700
            or binary_info.st_nlink != 2
            or aliases != sorted([CARGO_OUTPUT_PATH, *structural_aliases])
            or len(structural_aliases) != 1
            or (attempt_root / "control/scourge-build.json").exists()
            or (attempt_root / "control/scourge-build.json").is_symlink()
            or (attempt_root / "tools/scourge").exists()
            or (attempt_root / "tools/scourge").is_symlink()):
        raise RuntimeError("v53 rejected partial build changed")

    retained = {
        "launcher": ("rejected-v53-launcher.log", launcher_data),
        "trace": ("rejected-v53-build-exec.strace", trace_data),
        "stdout": ("rejected-v53-build.stdout", stdout_data),
        "stderr": ("rejected-v53-build.stderr", stderr_data),
        "started": ("rejected-v53-attempt-started.json", started_data),
        "finished": ("rejected-v53-attempt-finished.json", finished_data),
    }
    retained_rows = {}
    for key, (name, data) in retained.items():
        destination = control / name
        _write_private(destination, data)
        retained_rows[key] = {
            "path": f"control/{name}", "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    return {
        "schema": "scourge.skeleton-external-method-rejection.v1",
        "attempt": "v53", "disposition": "rejected",
        "reason": "strace_detached_record_is_unresolved_trace_loss",
        "parser_classification": classification,
        "detached_record": {
            "line": 24, "count": 1, "text": V53_BUILD_TRACE_DETACHED_RECORD,
        },
        "attempt_history": {
            "prefix_events": 30,
            "prefix_manifest_sha256": V53_HISTORY_PREFIX_MANIFEST_SHA256,
            "next_row_absent_at_v53_failure": True,
            "later_append_only_events": len(history_rows) - 30,
            "current_events": current_history["events"],
            "current_manifest_sha256":
                current_history["event_manifest_sha256"],
            "current_last_event_sha256": current_history["last_event_sha256"],
            "producer_revision": V53_PRODUCER_REVISION,
            "producer_tree": V53_PRODUCER_TREE,
            "producer_manifest_sha256": V53_PRODUCER_MANIFEST_SHA256,
            "reason": V53_REJECTION_REASON,
            "trace_started": True,
            "container_absent": None,
            "started": retained_rows["started"],
            "finished": retained_rows["finished"],
        },
        "partial_build_observation": {
            "accepted_build_receipt": False,
            "staged_tool_absent": True,
            "state": "successful-build-with-lossy-exec-trace",
            "binary": {
                "path": f"build-target/{CARGO_OUTPUT_PATH}",
                "bytes": len(binary_data), "sha256": V53_BUILD_SHA256,
                "fstat": _fstat_row(binary_info),
            },
        },
        "build_log": {
            "stdout": retained_rows["stdout"],
            "stderr": retained_rows["stderr"],
            "exit_code": 0,
        },
        "retained_launcher_log": retained_rows["launcher"],
        "retained_raw_trace": retained_rows["trace"],
        "container_absence": "unknown_in_immutable_attempt_event",
        "independent_absence_corroboration":
            "lead_observed_after_attempt_not_promoted_to_immutable_event",
    }


def current_attempt_trace_started(
    output: Path, attempt: str, attempt_nonce: str
) -> bool:
    """Authenticate the exact nonce-bound current trace through held parents."""

    if (not output.is_absolute()
            or re.fullmatch(r"v[1-9][0-9]*", attempt) is None
            or re.fullmatch(r"[0-9a-f]{64}", attempt_nonce) is None):
        return False
    try:
        if output.resolve() != output:
            return False
    except OSError:
        return False
    control = output.with_suffix(output.suffix + ".artifacts") / "control"
    attempt_id = f"bn-2p9g-native-{attempt}"
    trace_name = f"{attempt_id}.strace"
    marker_name = f"{attempt_id}.start.json"
    anchor = None
    parents: list[int] = []
    control_descriptor = None
    trace_descriptor = None
    marker_descriptor = None
    try:
        (anchor, components, parents, parent_snapshots,
         control_descriptor, control_info) = _open_absolute_directory_target(control)
        if (control_info.st_uid != os.geteuid()
                or control_info.st_gid != os.getegid()
                or stat.S_IMODE(control_info.st_mode) != 0o700):
            return False

        trace_before = os.stat(
            trace_name, dir_fd=control_descriptor, follow_symlinks=False
        )
        trace_descriptor = os.open(
            trace_name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=control_descriptor,
        )
        trace_info = os.fstat(trace_descriptor)
        trace_after = os.stat(
            trace_name, dir_fd=control_descriptor, follow_symlinks=False
        )

        marker_before = os.stat(
            marker_name, dir_fd=control_descriptor, follow_symlinks=False
        )
        marker_descriptor = os.open(
            marker_name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=control_descriptor,
        )
        marker_info = os.fstat(marker_descriptor)
        marker_data = b""
        while len(marker_data) <= 4_096:
            block = os.read(marker_descriptor, 4_097 - len(marker_data))
            if not block:
                break
            marker_data += block
        marker_after = os.stat(
            marker_name, dir_fd=control_descriptor, follow_symlinks=False
        )
        if len(marker_data) > 4_096:
            return False
        marker = json.loads(marker_data)
        trace_identity = {
            "name": trace_name,
            "device": trace_info.st_dev,
            "inode": trace_info.st_ino,
            "mode": stat.S_IMODE(trace_info.st_mode),
            "link_count": trace_info.st_nlink,
            "owner_uid": trace_info.st_uid,
            "owner_gid": trace_info.st_gid,
        }
        if (not stat.S_ISREG(trace_info.st_mode)
                or trace_info.st_uid != os.geteuid()
                or trace_info.st_gid != os.getegid()
                or stat.S_IMODE(trace_info.st_mode) != 0o600
                or trace_info.st_nlink != 1
                or _fstat_row(trace_before) != _fstat_row(trace_info)
                or _fstat_row(trace_after) != _fstat_row(trace_info)
                or not stat.S_ISREG(marker_info.st_mode)
                or marker_info.st_uid != os.geteuid()
                or marker_info.st_gid != os.getegid()
                or stat.S_IMODE(marker_info.st_mode) != 0o600
                or marker_info.st_nlink != 1
                or _fstat_row(marker_before) != _fstat_row(marker_info)
                or _fstat_row(marker_after) != _fstat_row(marker_info)
                or not isinstance(marker, dict)
                or set(marker) != {
                    "schema", "attempt_id", "attempt_nonce", "trace",
                }
                or marker.get("schema")
                != "scourge.skeleton-monitor-start.v1"
                or marker.get("attempt_id") != attempt_id
                or marker.get("attempt_nonce") != attempt_nonce
                or marker.get("trace") != trace_identity
                or marker_data != compact(marker) + b"\n"
                or not _held_absolute_target_is_current(
                    anchor, components, parents, parent_snapshots,
                    control.name, control_descriptor, control_info,
                )):
            return False
        return True
    except (OSError, RuntimeError, TypeError, ValueError, json.JSONDecodeError):
        return False
    finally:
        for descriptor in (marker_descriptor, trace_descriptor, control_descriptor):
            if descriptor is not None:
                os.close(descriptor)
        for parent in reversed(parents):
            os.close(parent)
        if anchor is not None:
            os.close(anchor)


def retain_v54_native_rejection(
    evidence_root: Path, control: Path
) -> dict[str, object]:
    """Retain the exact v54 FD9 refusal and its accepted v4 build only."""

    attempt_root = evidence_root / "bn-2p9g-native-qualification-v54.json.artifacts"
    history_root = evidence_root / "bn-6zcm-attempt-history.jsonl.v2"
    paths = {
        "dispatcher": Path("/tmp/bn2p9g-dispatch-v54.sh"),
        "launcher": evidence_root / "bn-2p9g-native-qualification-v54.launcher.log",
        "build_receipt": attempt_root / "control/scourge-build.json",
        "trace": attempt_root / "build-attempts/attempt-1/trace/scourge-build.execve",
        "stdout": attempt_root / "build-attempts/attempt-1/stdout/scourge-build.stdout",
        "stderr": attempt_root / "build-attempts/attempt-1/stderr/scourge-build.stderr",
        "bootstrap": attempt_root / "control/bootstrap.json",
        "started": history_root / "00000000000000000031.json",
        "finished": history_root / "00000000000000000032.json",
        "binary": attempt_root / "tools/scourge",
    }
    inputs = {name: _held_bytes(path) for name, path in paths.items()}
    dispatcher_data, dispatcher_info = inputs["dispatcher"]
    launcher_data, launcher_info = inputs["launcher"]
    build_data, build_info = inputs["build_receipt"]
    trace_data, trace_info = inputs["trace"]
    stdout_data, stdout_info = inputs["stdout"]
    stderr_data, stderr_info = inputs["stderr"]
    bootstrap_data, bootstrap_info = inputs["bootstrap"]
    started_data, started_info = inputs["started"]
    finished_data, finished_info = inputs["finished"]
    binary_data, binary_info = inputs["binary"]
    private_infos = (
        launcher_info, build_info, trace_info, stdout_info, stderr_info,
        bootstrap_info, started_info, finished_info,
    )
    if (hashlib.sha256(dispatcher_data).hexdigest() != V54_DISPATCHER_SHA256
            or dispatcher_info.st_uid != os.geteuid()
            or dispatcher_info.st_gid != os.getegid()
            or stat.S_IMODE(dispatcher_info.st_mode) != 0o500
            or dispatcher_info.st_nlink != 1
            or len(launcher_data) != V54_LAUNCHER_LOG_BYTES
            or hashlib.sha256(launcher_data).hexdigest()
            != V54_LAUNCHER_LOG_SHA256
            or not launcher_data.endswith(b"launcher_exit=143\n")
            or b"BoundaryError: protected-root-fd-occupied" not in launcher_data
            or hashlib.sha256(build_data).hexdigest()
            != V54_BUILD_RECEIPT_SHA256
            or len(trace_data) != V54_BUILD_TRACE_BYTES
            or len(trace_data.splitlines()) != V54_BUILD_TRACE_LINES
            or hashlib.sha256(trace_data).hexdigest() != V54_BUILD_TRACE_SHA256
            or stdout_data
            or hashlib.sha256(stdout_data).hexdigest()
            != V54_BUILD_STDOUT_SHA256
            or len(stderr_data) != V54_BUILD_STDERR_BYTES
            or hashlib.sha256(stderr_data).hexdigest()
            != V54_BUILD_STDERR_SHA256
            or hashlib.sha256(started_data).hexdigest()
            != V54_STARTED_EVENT_SHA256
            or hashlib.sha256(finished_data).hexdigest()
            != V54_FINISHED_EVENT_SHA256
            or len(binary_data) != V54_BUILD_BYTES
            or hashlib.sha256(binary_data).hexdigest() != V54_BUILD_SHA256
            or binary_info.st_uid != os.geteuid()
            or binary_info.st_gid != os.getegid()
            or stat.S_IMODE(binary_info.st_mode) != 0o500
            or binary_info.st_nlink != 1
            or any(info.st_uid != os.geteuid()
                   or info.st_gid != os.getegid()
                   or stat.S_IMODE(info.st_mode) != 0o600
                   or info.st_nlink != 1
                   for info in private_infos)):
        raise RuntimeError("v54 rejected attempt evidence changed")
    try:
        receipt = json.loads(build_data)
        bootstrap = json.loads(bootstrap_data)
        started = json.loads(started_data)
        finished = json.loads(finished_data)
        started_event = started["event"]
        finished_event = finished["event"]
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise RuntimeError("v54 rejected attempt evidence is malformed") from error
    attempts = receipt.get("collection_attempts")
    if (receipt.get("schema") != "scourge.skeleton-scourge-build.v4"
            or receipt.get("accepted_collection_attempt_index") != 1
            or receipt.get("maximum_collection_attempts") != 2
            or not isinstance(attempts, list) or len(attempts) != 1
            or attempts[0].get("index") != 1
            or attempts[0].get("eligible_for_staging") is not True
            or attempts[0].get("parser") != {
                "outcome": "accepted-exhaustive",
                "exhaustive": True,
                "parser_error": None,
                "detached_record_count": 0,
                "filtered_diagnostic_reparse": None,
                "filtered_diagnostic_is_evidence": False,
            }
            or attempts[0].get("exec_trace") != receipt.get("exec_trace")
            or attempts[0].get("raw_trace", {}).get("files")
            != receipt.get("exec_trace", {}).get("files")
            or receipt.get("output", {}).get("collection_attempt_index") != 1
            or receipt.get("output", {}).get("sha256") != V54_BUILD_SHA256
            or receipt.get("output", {}).get("bytes") != V54_BUILD_BYTES
            or not verify_scourge_build(
                attempt_root, receipt, V54_BUILD_RECEIPT_DOMAIN_SHA256,
                allow_exact_v54_prefreeze_versions=True,
            )):
        raise RuntimeError("v54 accepted v4 build receipt changed")
    history_rows = read_history_v2(history_root)
    current_history = _v54_append_only_history_snapshot(history_rows)
    if (current_history is None
            or bootstrap.get("git_commit") != V54_PRODUCER_REVISION
            or bootstrap.get("git_tree") != V54_PRODUCER_TREE
            or started.get("schema") != HISTORY_V2_SCHEMA
            or started.get("sequence") != 31
            or started.get("previous_event_sha256")
            != V53_FINISHED_EVENT_SHA256
            or started_event.get("attempt") != "v54"
            or started_event.get("event") != "attempt_started"
            or started_event.get("receipt_contract")
            != PROTECTED_RECEIPT_CONTRACT
            or started_event.get("producer_revision") != V54_PRODUCER_REVISION
            or started_event.get("producer_manifest_sha256")
            != V54_PRODUCER_MANIFEST_SHA256
            or finished.get("schema") != HISTORY_V2_SCHEMA
            or finished.get("sequence") != 32
            or finished.get("previous_event_sha256")
            != V54_STARTED_EVENT_SHA256
            or finished_event.get("attempt") != "v54"
            or finished_event.get("event") != "attempt_finished"
            or finished_event.get("attempt_nonce")
            != started_event.get("attempt_nonce")
            or finished_event.get("disposition") != "rejected"
            or finished_event.get("reason") != V54_REJECTION_REASON
            or finished_event.get("trace_started") is not True
            or finished_event.get("teardown") != {"container_absent": None}):
        raise RuntimeError("v54 rejected attempt history changed")
    protected_path = evidence_root / (
        ".bn-2p9g-native-qualification-v54.json.protected-referee"
    )
    protected_fd = os.open(
        protected_path,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    try:
        protected_before = os.fstat(protected_fd)
        protected_entries = os.listdir(protected_fd)
        protected_after = os.fstat(protected_fd)
    finally:
        os.close(protected_fd)
    official = evidence_root / "bn-2p9g-native-qualification-v54.json"
    candidate = official.with_name(f".{official.name}.v54.candidate")
    current_trace = attempt_root / "control/bn-2p9g-native-v54.strace"
    current_cid = attempt_root / "control/worker.cid"
    current_monitor_key = attempt_root / "control/monitor.key"
    if (_fstat_row(protected_before) != _fstat_row(protected_after)
            or protected_entries
            or protected_before.st_dev != V54_PROTECTED_ROOT_DEVICE
            or protected_before.st_ino != V54_PROTECTED_ROOT_INODE
            or protected_before.st_uid != os.geteuid()
            or protected_before.st_gid != os.getegid()
            or stat.S_IMODE(protected_before.st_mode) != 0o700
            or protected_before.st_nlink != 2
            or official.exists() or official.is_symlink()
            or candidate.exists() or candidate.is_symlink()
            or any(path.exists() or path.is_symlink()
                   for path in (current_trace, current_cid, current_monitor_key))
            or current_attempt_trace_started(
                official, "v54", str(started_event.get("attempt_nonce"))
            )):
        raise RuntimeError("v54 pre-monitor failure topology changed")

    retained_specs = {
        "dispatcher": ("rejected-v54-dispatcher.sh", dispatcher_data, 0o500),
        "launcher": ("rejected-v54-launcher.log", launcher_data, 0o600),
        "build_receipt": ("rejected-v54-scourge-build.json", build_data, 0o600),
        "trace": ("rejected-v54-build-exec.strace", trace_data, 0o600),
        "stdout": ("rejected-v54-build.stdout", stdout_data, 0o600),
        "stderr": ("rejected-v54-build.stderr", stderr_data, 0o600),
        "started": ("rejected-v54-attempt-started.json", started_data, 0o600),
        "finished": ("rejected-v54-attempt-finished.json", finished_data, 0o600),
    }
    retained_rows = {}
    for key, (name, data, mode) in retained_specs.items():
        destination = control / name
        _write_private(destination, data, mode)
        retained_rows[key] = {
            "path": f"control/{name}", "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "mode": f"{mode:04o}",
        }
    return {
        "schema": "scourge.skeleton-external-native-rejection.v1",
        "attempt": "v54", "disposition": "rejected",
        "reason": "launcher-log-fd-occupied-reserved-protected-root-fd",
        "launcher": {
            "dispatcher": retained_rows["dispatcher"],
            "log": retained_rows["launcher"],
            "manual_termination_exit": 143,
            "future_rule": "launcher-log-fd-must-not-inherit-as-fd9",
        },
        "attempt_history": {
            "prefix_events": 32,
            "prefix_manifest_sha256": V54_HISTORY_PREFIX_MANIFEST_SHA256,
            "later_append_only_events": len(history_rows) - 32,
            "current_events": current_history["events"],
            "current_manifest_sha256":
                current_history["event_manifest_sha256"],
            "current_last_event_sha256": current_history["last_event_sha256"],
            "producer_revision": V54_PRODUCER_REVISION,
            "producer_tree": V54_PRODUCER_TREE,
            "producer_manifest_sha256": V54_PRODUCER_MANIFEST_SHA256,
            "reason": V54_REJECTION_REASON,
            "immutable_trace_started": True,
            "immutable_trace_started_is_known_inaccurate": True,
            "corrected_exact_current_attempt_trace_started": False,
            "started": retained_rows["started"],
            "finished": retained_rows["finished"],
        },
        "accepted_build_observation": {
            "receipt": retained_rows["build_receipt"],
            "schema": "scourge.skeleton-scourge-build.v4",
            "accepted_collection_attempt_index": 1,
            "collection_attempt_count": 1,
            "trace": retained_rows["trace"],
            "stdout": retained_rows["stdout"],
            "stderr": retained_rows["stderr"],
            "binary": {
                "path": "tools/scourge", "bytes": len(binary_data),
                "sha256": V54_BUILD_SHA256, "fstat": _fstat_row(binary_info),
            },
            "source_archive": receipt["source_archive"],
        },
        "protected_root": {
            "empty": True,
            "opened_for_transport": False,
            "identity": _fstat_row(protected_before),
        },
        "monitor": {
            "exact_current_trace_absent": True,
            "cidfile_absent": True,
            "monitor_key_absent": True,
            "relay_threads_required_manual_process_termination": True,
        },
        "publication": {
            "official_output_absent": True,
            "publication_candidate_absent": True,
        },
        "container_absence": "unknown_in_immutable_attempt_event",
        "independent_absence_corroboration":
            "lead_observed_after-attempt-not-promoted-to-immutable-event",
    }


def _stable_empty_private_directory(
    path: Path, *, device: int, inode: int, label: str,
) -> os.stat_result:
    """Hold and authenticate one exact empty 0700 evaluator directory."""

    descriptor = os.open(
        path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    try:
        before = os.fstat(descriptor)
        entries = os.listdir(descriptor)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (_fstat_row(before) != _fstat_row(after) or entries
            or before.st_dev != device or before.st_ino != inode
            or before.st_uid != os.geteuid()
            or before.st_gid != os.getegid()
            or stat.S_IMODE(before.st_mode) != 0o700
            or before.st_nlink != 2):
        raise RuntimeError(f"{label} changed")
    return before


def _v55_process_quiescence(attempt_root: Path) -> dict[str, int]:
    patterns = {
        "dispatcher_matching_processes": b"/tmp/bn2p9g-dispatch-v55.sh",
        "qualifier_matching_processes": os.fsencode(attempt_root / (
            "control/runtime-source/evals/scripts/"
            "qualify-skeleton-process-monitor-native.py"
        )),
    }
    matches = {name: 0 for name in patterns}
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal():
            continue
        try:
            if process.stat(follow_symlinks=False).st_uid != os.geteuid():
                continue
            cmdline = (process / "cmdline").read_bytes()
        except FileNotFoundError:
            continue
        except OSError as error:
            raise RuntimeError("cannot prove v55 process quiescence") from error
        for name, pattern in patterns.items():
            if pattern in cmdline:
                matches[name] += 1
    if any(matches.values()):
        raise RuntimeError("v55 dispatcher or qualifier is still running")
    return matches


def retain_v55_native_rejection(
    evidence_root: Path, control: Path
) -> dict[str, object]:
    """Retain the exact v55 pre-monitor gateway-order rejection only."""

    attempt_root = evidence_root / "bn-2p9g-native-qualification-v55.json.artifacts"
    history_root = evidence_root / "bn-6zcm-attempt-history.jsonl.v2"
    specs = {
        "dispatcher": (Path("/tmp/bn2p9g-dispatch-v55.sh"), None,
                       V55_DISPATCHER_SHA256, 0o500),
        "launcher": (evidence_root / "bn-2p9g-native-qualification-v55.launcher.log",
                     V55_LAUNCHER_LOG_BYTES, V55_LAUNCHER_LOG_SHA256, 0o600),
        "build_receipt": (attempt_root / "control/scourge-build.json", None,
                          V55_BUILD_RECEIPT_SHA256, 0o600),
        "trace": (attempt_root / "build-attempts/attempt-1/trace/scourge-build.execve",
                  V55_BUILD_TRACE_BYTES, V55_BUILD_TRACE_SHA256, 0o600),
        "stdout": (attempt_root / "build-attempts/attempt-1/stdout/scourge-build.stdout",
                   0, V55_BUILD_STDOUT_SHA256, 0o600),
        "stderr": (attempt_root / "build-attempts/attempt-1/stderr/scourge-build.stderr",
                   V55_BUILD_STDERR_BYTES, V55_BUILD_STDERR_SHA256, 0o600),
        "bootstrap": (attempt_root / "control/bootstrap.json", None,
                      V55_BOOTSTRAP_SHA256, 0o600),
        "fd9": (attempt_root / "control/launcher-fd9.json", None,
                V55_LAUNCHER_FD9_SHA256, 0o400),
        "started": (history_root / "00000000000000000033.json", None,
                    V55_STARTED_EVENT_SHA256, 0o600),
        "finished": (history_root / "00000000000000000034.json", None,
                     V55_FINISHED_EVENT_SHA256, 0o600),
        "staged": (attempt_root / "tools/scourge", V55_BUILD_BYTES,
                   V55_BUILD_SHA256, 0o500),
        "accepted": (attempt_root / "build-attempts/attempt-1/target/debug/scourge",
                     V55_BUILD_BYTES, V55_BUILD_SHA256, 0o500),
    }
    held = {}
    for name, (path, size, sha256, mode) in specs.items():
        data, info = _held_bytes(path)
        if ((size is not None and len(data) != size)
                or hashlib.sha256(data).hexdigest() != sha256
                or info.st_uid != os.geteuid()
                or info.st_gid != os.getegid()
                or stat.S_IMODE(info.st_mode) != mode
                or info.st_nlink != 1):
            raise RuntimeError(f"v55 {name} evidence changed")
        held[name] = (data, info)
    if (len(held["trace"][0].splitlines()) != V55_BUILD_TRACE_LINES
            or not held["launcher"][0].endswith(b"launcher_exit=1\n")
            or b"BoundaryError: gateway-socket-set-not-exact"
            not in held["launcher"][0]
            or held["staged"][0] != held["accepted"][0]
            or (held["staged"][1].st_dev, held["staged"][1].st_ino)
            == (held["accepted"][1].st_dev, held["accepted"][1].st_ino)):
        raise RuntimeError("v55 build or launcher evidence changed")
    try:
        receipt = json.loads(held["build_receipt"][0])
        bootstrap = json.loads(held["bootstrap"][0])
        fd9 = json.loads(held["fd9"][0])
        started = json.loads(held["started"][0])
        finished = json.loads(held["finished"][0])
        started_event = started["event"]
        finished_event = finished["event"]
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise RuntimeError("v55 rejected attempt evidence is malformed") from error
    runtime_expected = [
        {"path": path, "bytes": size, "sha256": sha256}
        for path, size, sha256 in V55_RUNTIME_SOURCES
    ]
    runtime_rows = bootstrap.get("runtime_sources")
    trusted_fd9 = bootstrap.get("bootstrap", {}).get(
        "trusted_launcher", {}
    ).get("fd9")
    if (bootstrap.get("git_commit") != V55_PRODUCER_REVISION
            or bootstrap.get("git_tree") != V55_PRODUCER_TREE
            or not isinstance(runtime_rows, list)
            or [{key: row.get(key) for key in ("path", "bytes", "sha256")}
                for row in runtime_rows] != runtime_expected
            or fd9 != {
                "fd": 9, "present_before_exec": False,
                "closed_for_qualifier": True, "target_redacted": True,
            }
            or not isinstance(trusted_fd9, dict)
            or {key: trusted_fd9.get(key) for key in (
                "fd", "present_before_exec", "closed_for_qualifier",
                "target_redacted",
            )} != fd9):
        raise RuntimeError("v55 bootstrap or FD9 observation changed")
    attempts = receipt.get("collection_attempts")
    if (receipt.get("schema") != "scourge.skeleton-scourge-build.v4"
            or receipt.get("accepted_collection_attempt_index") != 1
            or receipt.get("maximum_collection_attempts") != 2
            or not isinstance(attempts, list) or len(attempts) != 1
            or attempts[0].get("index") != 1
            or attempts[0].get("eligible_for_staging") is not True
            or receipt.get("output", {}).get("collection_attempt_index") != 1
            or receipt.get("output", {}).get("source_path")
            != "build-attempts/attempt-1/target/debug/scourge"
            or receipt.get("output", {}).get("staged_path") != "tools/scourge"
            or receipt.get("output", {}).get("sha256") != V55_BUILD_SHA256
            or receipt.get("output", {}).get("bytes") != V55_BUILD_BYTES
            or not verify_scourge_build(
                attempt_root, receipt, V55_BUILD_RECEIPT_DOMAIN_SHA256
            )):
        raise RuntimeError("v55 accepted v4 build receipt changed")
    history_rows = read_history_v2(history_root)
    current_history = _v55_append_only_history_snapshot(history_rows)
    if (current_history is None
            or started.get("schema") != HISTORY_V2_SCHEMA
            or started.get("sequence") != 33
            or started.get("previous_event_sha256") != V54_FINISHED_EVENT_SHA256
            or started_event.get("attempt") != "v55"
            or started_event.get("event") != "attempt_started"
            or started_event.get("receipt_contract") != PROTECTED_RECEIPT_CONTRACT
            or started_event.get("producer_revision") != V55_PRODUCER_REVISION
            or started_event.get("producer_manifest_sha256")
            != V55_PRODUCER_MANIFEST_SHA256
            or finished.get("schema") != HISTORY_V2_SCHEMA
            or finished.get("sequence") != 34
            or finished.get("previous_event_sha256") != V55_STARTED_EVENT_SHA256
            or finished_event.get("attempt") != "v55"
            or finished_event.get("event") != "attempt_finished"
            or finished_event.get("attempt_nonce") != started_event.get("attempt_nonce")
            or finished_event.get("disposition") != "rejected"
            or finished_event.get("reason") != V55_REJECTION_REASON
            or finished_event.get("trace_started") is not False
            or finished_event.get("teardown") != {"container_absent": None}):
        raise RuntimeError("v55 rejected attempt history changed")

    gateway_info = _stable_empty_private_directory(
        attempt_root / "gateway", device=V55_GATEWAY_DEVICE,
        inode=V55_GATEWAY_INODE, label="v55 gateway",
    )
    protected_info = _stable_empty_private_directory(
        evidence_root / ".bn-2p9g-native-qualification-v55.json.protected-referee",
        device=V55_PROTECTED_ROOT_DEVICE, inode=V55_PROTECTED_ROOT_INODE,
        label="v55 protected root",
    )
    official = evidence_root / "bn-2p9g-native-qualification-v55.json"
    candidate = official.with_name(f".{official.name}.v55.candidate")
    current_artifacts = (
        attempt_root / "control/bn-2p9g-native-v55.strace",
        attempt_root / "control/bn-2p9g-native-v55.start.json",
        attempt_root / "control/worker.cid",
        attempt_root / "control/monitor.key",
    )
    if (official.exists() or official.is_symlink()
            or candidate.exists() or candidate.is_symlink()
            or any(path.exists() or path.is_symlink() for path in current_artifacts)
            or current_attempt_trace_started(
                official, "v55", str(started_event.get("attempt_nonce"))
            )):
        raise RuntimeError("v55 pre-monitor publication topology changed")
    process_quiescence = _v55_process_quiescence(attempt_root)

    retained_names = {
        "dispatcher": ("rejected-v55-dispatcher.sh", 0o500),
        "launcher": ("rejected-v55-launcher.log", 0o600),
        "build_receipt": ("rejected-v55-scourge-build.json", 0o600),
        "trace": ("rejected-v55-build-exec.strace", 0o600),
        "stdout": ("rejected-v55-build.stdout", 0o600),
        "stderr": ("rejected-v55-build.stderr", 0o600),
        "bootstrap": ("rejected-v55-bootstrap.json", 0o600),
        "fd9": ("rejected-v55-launcher-fd9.json", 0o400),
        "started": ("rejected-v55-attempt-started.json", 0o600),
        "finished": ("rejected-v55-attempt-finished.json", 0o600),
    }
    retained_rows = {}
    for key, (name, mode) in retained_names.items():
        data = held[key][0]
        destination = control / name
        _write_private(destination, data, mode)
        retained_rows[key] = {
            "path": f"control/{name}", "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "mode": f"{mode:04o}",
        }
    runtime_observations = _retain_rejected_runtime_sources(
        attempt_root, control, "v55", V55_RUNTIME_SOURCES
    )
    return {
        "schema": "scourge.skeleton-external-native-rejection.v1",
        "attempt": "v55", "disposition": "rejected",
        "reason": "gateway-boundary-constructed-before-relay-readiness",
        "launcher": {
            "dispatcher": retained_rows["dispatcher"],
            "log": retained_rows["launcher"], "exit_code": 1,
        },
        "attempt_history": {
            "prefix_events": 34,
            "prefix_manifest_sha256": V55_HISTORY_PREFIX_MANIFEST_SHA256,
            "later_append_only_events": len(history_rows) - 34,
            "current_events": current_history["events"],
            "current_manifest_sha256": current_history["event_manifest_sha256"],
            "current_last_event_sha256": current_history["last_event_sha256"],
            "producer_revision": V55_PRODUCER_REVISION,
            "producer_tree": V55_PRODUCER_TREE,
            "producer_manifest_sha256": V55_PRODUCER_MANIFEST_SHA256,
            "reason": V55_REJECTION_REASON, "trace_started": False,
            "container_absent": None,
            "started": retained_rows["started"],
            "finished": retained_rows["finished"],
        },
        "accepted_build_observation": {
            "receipt": retained_rows["build_receipt"],
            "schema": "scourge.skeleton-scourge-build.v4",
            "accepted_collection_attempt_index": 1,
            "collection_attempt_count": 1,
            "trace": retained_rows["trace"],
            "stdout": retained_rows["stdout"],
            "stderr": retained_rows["stderr"],
            "accepted_binary": {
                "path": "build-attempts/attempt-1/target/debug/scourge",
                "bytes": V55_BUILD_BYTES, "sha256": V55_BUILD_SHA256,
                "fstat": _fstat_row(held["accepted"][1]),
            },
            "staged_binary": {
                "path": "tools/scourge", "bytes": V55_BUILD_BYTES,
                "sha256": V55_BUILD_SHA256,
                "fstat": _fstat_row(held["staged"][1]),
            },
        },
        "bootstrap": retained_rows["bootstrap"],
        "launcher_fd9": retained_rows["fd9"],
        "runtime_sources": runtime_observations,
        "gateway": {"empty": True, "identity": _fstat_row(gateway_info)},
        "protected_root": {
            "empty": True, "opened_for_transport": True,
            "identity": _fstat_row(protected_info),
        },
        "monitor": {
            "exact_current_trace_absent": True,
            "start_marker_absent": True, "cidfile_absent": True,
            "monitor_key_absent": True,
        },
        "publication": {
            "official_output_absent": True,
            "publication_candidate_absent": True,
        },
        "container_absence": "unknown_in_immutable_attempt_event",
        "independent_host_observation": {
            "scope": "post-attempt-corroboration-not-promoted-to-history",
            **process_quiescence,
        },
    }


def _stable_opaque_private_directory(
    path: Path, *, device: int, inode: int, label: str,
) -> os.stat_result:
    """Prove one protected directory identity without enumerating its entries."""

    descriptor = os.open(
        path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    try:
        before = os.fstat(descriptor)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (_fstat_row(before) != _fstat_row(after)
            or before.st_dev != device or before.st_ino != inode
            or before.st_uid != os.geteuid()
            or before.st_gid != os.getegid()
            or stat.S_IMODE(before.st_mode) != 0o700
            or before.st_nlink < 2):
        raise RuntimeError(f"{label} changed")
    return before


def _v56_process_quiescence(attempt_root: Path) -> dict[str, int]:
    patterns = {
        "dispatcher_matching_processes": b"/tmp/bn2p9g-dispatch-v56.sh",
        "qualifier_matching_processes": os.fsencode(attempt_root / (
            "control/runtime-source/evals/scripts/"
            "qualify-skeleton-process-monitor-native.py"
        )),
        "trace_matching_processes": os.fsencode(
            attempt_root / "control/bn-2p9g-native-v56.strace"
        ),
        "container_name_matching_processes": b"scourge-bn2p9g-native",
    }
    matches = {name: 0 for name in patterns}
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal():
            continue
        try:
            if process.stat(follow_symlinks=False).st_uid != os.geteuid():
                continue
            cmdline = (process / "cmdline").read_bytes()
        except FileNotFoundError:
            continue
        except OSError as error:
            raise RuntimeError("cannot prove v56 process quiescence") from error
        for name, pattern in patterns.items():
            if pattern in cmdline:
                matches[name] += 1
    if any(matches.values()):
        raise RuntimeError("v56 dispatcher, qualifier, trace, or container is still running")
    return matches


def retain_v56_native_rejection(
    evidence_root: Path, control: Path
) -> dict[str, object]:
    """Retain the exact v56 relay-FD and terminal-status rejection only."""

    attempt_root = evidence_root / "bn-2p9g-native-qualification-v56.json.artifacts"
    history_root = evidence_root / "bn-6zcm-attempt-history.jsonl.v2"
    specs = {
        "dispatcher": (Path("/tmp/bn2p9g-dispatch-v56.sh"), 20_100,
                       V56_DISPATCHER_SHA256, 0o500),
        "launcher": (evidence_root / "bn-2p9g-native-qualification-v56.launcher.log",
                     V56_LAUNCHER_LOG_BYTES, V56_LAUNCHER_LOG_SHA256, 0o600),
        "build_receipt": (attempt_root / "control/scourge-build.json", 252_137,
                          V56_BUILD_RECEIPT_SHA256, 0o600),
        "build_trace": (
            attempt_root / "build-attempts/attempt-1/trace/scourge-build.execve",
            V56_BUILD_TRACE_BYTES, V56_BUILD_TRACE_SHA256, 0o600),
        "build_stdout": (
            attempt_root / "build-attempts/attempt-1/stdout/scourge-build.stdout",
            0, V56_BUILD_STDOUT_SHA256, 0o600),
        "build_stderr": (
            attempt_root / "build-attempts/attempt-1/stderr/scourge-build.stderr",
            V56_BUILD_STDERR_BYTES, V56_BUILD_STDERR_SHA256, 0o600),
        "bootstrap": (attempt_root / "control/bootstrap.json", 7_941,
                      V56_BOOTSTRAP_SHA256, 0o600),
        "fd9": (attempt_root / "control/launcher-fd9.json", 88,
                V56_LAUNCHER_FD9_SHA256, 0o400),
        "started": (history_root / "00000000000000000035.json", 559,
                    V56_STARTED_EVENT_SHA256, 0o600),
        "finished": (history_root / "00000000000000000036.json", 434,
                     V56_FINISHED_EVENT_SHA256, 0o600),
        "staged": (attempt_root / "tools/scourge", V56_BUILD_BYTES,
                   V56_BUILD_SHA256, 0o500),
        "accepted": (
            attempt_root / "build-attempts/attempt-1/target/debug/scourge",
            V56_BUILD_BYTES, V56_BUILD_SHA256, 0o500),
        "monitor_trace": (attempt_root / "control/bn-2p9g-native-v56.strace",
                          V56_MONITOR_TRACE_BYTES, V56_MONITOR_TRACE_SHA256, 0o600),
        "codex_jsonl": (attempt_root / "control/bn-2p9g-native-v56.jsonl", 275,
                       V56_CODEX_JSONL_SHA256, 0o600),
        "monitor_stderr": (attempt_root / "control/bn-2p9g-native-v56.stderr", 69,
                           V56_MONITOR_STDERR_SHA256, 0o600),
        "start_marker": (attempt_root / "control/bn-2p9g-native-v56.start.json", 302,
                         V56_START_MARKER_SHA256, 0o600),
        "monitor_key": (attempt_root / "control/monitor.key", 32,
                        V56_MONITOR_KEY_SHA256, 0o600),
        "supervisor": (
            attempt_root / "runtime/artifacts/native-codex-supervisor.json", 2_070,
            V56_SUPERVISOR_RECEIPT_SHA256, 0o600),
        "relay": (attempt_root / "relay-evidence/relay.json", 1_473,
                  V56_RELAY_RECEIPT_SHA256, 0o600),
        "start_stdout": (
            attempt_root / "runtime/artifacts/protected-demo-start.stdout", 534,
            V56_START_STDOUT_SHA256, 0o600),
        "stop_stdout": (
            attempt_root / "runtime/artifacts/protected-demo-stop.stdout", 279,
            V56_STOP_STDOUT_SHA256, 0o600),
        "worker_environ": (
            attempt_root / "runtime/artifacts/worker-environ.bin", 333,
            V56_WORKER_ENVIRON_SHA256, 0o600),
        "root_preflight": (attempt_root / "control/evidence-root-preflight.json", 395,
                           V56_ROOT_PREFLIGHT_SHA256, 0o600),
        "launcher_cmdline": (attempt_root / "control/launcher.cmdline", 2_412,
                             V56_LAUNCHER_CMDLINE_SHA256, 0o400),
    }
    held = {}
    for name, (path, size, sha256, mode) in specs.items():
        data, info = _held_bytes(path)
        if (len(data) != size or hashlib.sha256(data).hexdigest() != sha256
                or info.st_uid != os.geteuid() or info.st_gid != os.getegid()
                or stat.S_IMODE(info.st_mode) != mode or info.st_nlink != 1):
            raise RuntimeError(f"v56 {name} evidence changed")
        held[name] = (data, info)
    if (len(held["build_trace"][0].splitlines()) != V56_BUILD_TRACE_LINES
            or len(held["monitor_trace"][0].splitlines()) != V56_MONITOR_TRACE_LINES
            or not held["launcher"][0].endswith(b"launcher_exit=1\n")
            or b"MonitorError: unproved-strace-terminal-state"
            not in held["launcher"][0]
            or held["monitor_stderr"][0]
            != b"native Codex supervisor refused: supervised Codex run did not settle\n"
            or held["staged"][0] != held["accepted"][0]
            or (held["staged"][1].st_dev, held["staged"][1].st_ino)
            == (held["accepted"][1].st_dev, held["accepted"][1].st_ino)):
        raise RuntimeError("v56 build, monitor, or launcher evidence changed")
    try:
        receipt = json.loads(held["build_receipt"][0])
        bootstrap = json.loads(held["bootstrap"][0])
        fd9 = json.loads(held["fd9"][0])
        started = json.loads(held["started"][0])
        finished = json.loads(held["finished"][0])
        marker = json.loads(held["start_marker"][0])
        supervisor = json.loads(held["supervisor"][0])
        relay_receipt = json.loads(held["relay"][0])
        root_preflight = json.loads(held["root_preflight"][0])
        jsonl = [json.loads(line) for line in held["codex_jsonl"][0].splitlines()]
        started_event = started["event"]
        finished_event = finished["event"]
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise RuntimeError("v56 rejected attempt evidence is malformed") from error
    runtime_expected = [
        {"path": path, "bytes": size, "sha256": sha256}
        for path, size, sha256 in V56_RUNTIME_SOURCES
    ]
    runtime_rows = bootstrap.get("runtime_sources")
    trusted_fd9 = bootstrap.get("bootstrap", {}).get(
        "trusted_launcher", {}
    ).get("fd9")
    if (bootstrap.get("git_commit") != V56_PRODUCER_REVISION
            or bootstrap.get("git_tree") != V56_PRODUCER_TREE
            or not isinstance(runtime_rows, list)
            or [{key: row.get(key) for key in ("path", "bytes", "sha256")}
                for row in runtime_rows] != runtime_expected
            or fd9 != {
                "fd": 9, "present_before_exec": False,
                "closed_for_qualifier": True, "target_redacted": True,
            }
            or not isinstance(trusted_fd9, dict)
            or {key: trusted_fd9.get(key) for key in (
                "fd", "present_before_exec", "closed_for_qualifier",
                "target_redacted",
            )} != fd9):
        raise RuntimeError("v56 bootstrap or FD9 observation changed")
    attempts = receipt.get("collection_attempts")
    if (receipt.get("schema") != "scourge.skeleton-scourge-build.v4"
            or receipt.get("accepted_collection_attempt_index") != 1
            or receipt.get("maximum_collection_attempts") != 2
            or not isinstance(attempts, list) or len(attempts) != 1
            or attempts[0].get("index") != 1
            or attempts[0].get("eligible_for_staging") is not True
            or receipt.get("output", {}).get("collection_attempt_index") != 1
            or receipt.get("output", {}).get("source_path")
            != "build-attempts/attempt-1/target/debug/scourge"
            or receipt.get("output", {}).get("staged_path") != "tools/scourge"
            or receipt.get("output", {}).get("sha256") != V56_BUILD_SHA256
            or receipt.get("output", {}).get("bytes") != V56_BUILD_BYTES
            or not verify_scourge_build(
                attempt_root, receipt, V56_BUILD_RECEIPT_DOMAIN_SHA256
            )):
        raise RuntimeError("v56 accepted v4 build receipt changed")
    history_rows = read_history_v2(history_root)
    current_history = _v56_append_only_history_snapshot(history_rows)
    if (current_history is None
            or started.get("schema") != HISTORY_V2_SCHEMA
            or started.get("sequence") != 35
            or started.get("previous_event_sha256") != V55_FINISHED_EVENT_SHA256
            or started_event.get("attempt") != "v56"
            or started_event.get("event") != "attempt_started"
            or started_event.get("receipt_contract") != PROTECTED_RECEIPT_CONTRACT
            or started_event.get("producer_revision") != V56_PRODUCER_REVISION
            or started_event.get("producer_manifest_sha256")
            != V56_PRODUCER_MANIFEST_SHA256
            or finished.get("schema") != HISTORY_V2_SCHEMA
            or finished.get("sequence") != 36
            or finished.get("previous_event_sha256") != V56_STARTED_EVENT_SHA256
            or finished_event.get("attempt") != "v56"
            or finished_event.get("event") != "attempt_finished"
            or finished_event.get("attempt_nonce") != started_event.get("attempt_nonce")
            or finished_event.get("disposition") != "rejected"
            or finished_event.get("reason") != V56_REJECTION_REASON
            or finished_event.get("trace_started") is not True
            or finished_event.get("teardown") != {"container_absent": None}):
        raise RuntimeError("v56 rejected attempt history changed")
    trace_info = held["monitor_trace"][1]
    expected_trace = marker.get("trace")
    if (marker.get("schema") != "scourge.skeleton-monitor-start.v1"
            or marker.get("attempt_id") != "bn-2p9g-native-v56"
            or marker.get("attempt_nonce") != started_event.get("attempt_nonce")
            or expected_trace != {
                "name": "bn-2p9g-native-v56.strace",
                "device": trace_info.st_dev, "inode": trace_info.st_ino,
                "owner_uid": trace_info.st_uid, "owner_gid": trace_info.st_gid,
                "mode": 0o600, "link_count": 1,
            }):
        raise RuntimeError("v56 trace start marker changed")
    protected = supervisor.get("protected_demo")
    routes = supervisor.get("routes")
    codex = supervisor.get("codex")
    teardown = supervisor.get("teardown")
    if (supervisor.get("schema") != "scourge.native-codex-supervisor"
            or supervisor.get("schema_version") != 1
            or not isinstance(protected, dict) or not isinstance(routes, dict)
            or not isinstance(codex, dict) or not isinstance(teardown, dict)
            or codex != {
                "exit_code": 1, "signal": None, "timed_out": False,
                "interrupted_by_signal": None,
            }
            or protected.get("contract") != "evaluator-protected-demo-v1"
            or protected.get("order") != ["demo-start", "codex", "demo-stop"]
            or protected.get("worker_descendants_clean") is not True
            or protected.get("runtime_quiescent") is not True
            or protected.get("final_quiescence") is not True
            or protected.get("protected_root") != {
                "kind": "directory", "device": V56_PROTECTED_ROOT_DEVICE,
                "inode": V56_PROTECTED_ROOT_INODE, "uid": os.geteuid(),
                "gid": os.getegid(), "mode": 0o700,
            }
            or protected.get("start", {}).get("exit_code") != 0
            or protected.get("start", {}).get("stdout_sha256")
            != V56_START_STDOUT_SHA256
            or protected.get("stop", {}).get("exit_code") != 0
            or protected.get("stop", {}).get("stdout_sha256")
            != V56_STOP_STDOUT_SHA256
            or routes.get("model", {}).get("sessions") != 1
            or routes.get("model", {}).get("unix_to_client_bytes") != 141
            or routes.get("proxy", {}).get("sessions") != 0
            or teardown.get("complete") is not True
            or teardown.get("routes_inactive") is not True
            or teardown.get("process_group_quiescent") is not True):
        raise RuntimeError("v56 supervisor receipt changed")
    if (jsonl != [
            {"type": "thread.started", "thread_id": "01a21e3f-76d0-7262-986b-c4b98ada991c"},
            {"type": "turn.started"},
            {"type": "error", "message": "{\"error\":{\"code\":\"unsafe-evidence-root\"}}\n"},
            {"type": "turn.failed", "error": {
                "message": "{\"error\":{\"code\":\"unsafe-evidence-root\"}}\n"
            }},
        ]
            or relay_receipt.get("schema") != "scourge.responses-relay"
            or relay_receipt.get("status") != "pending"
            or relay_receipt.get("valid") is not False
            or relay_receipt.get("accounting", {}).get("inbound_requests") != 0
            or relay_receipt.get("listener") != {
                "accepting": True, "closed_reason": None, "poisoned": False,
            }
            or relay_receipt.get("requests") != []
            or relay_receipt.get("reasons") != []
            or root_preflight.get("ordinary_directory") is not True
            or root_preflight.get("mode") != "0700"
            or root_preflight.get("owner_uid") != os.geteuid()
            or root_preflight.get("owner_gid") != os.getegid()):
        raise RuntimeError("v56 relay or private-root evidence changed")
    gateway_info = _stable_empty_private_directory(
        attempt_root / "gateway", device=V56_GATEWAY_DEVICE,
        inode=V56_GATEWAY_INODE, label="v56 gateway",
    )
    requests_info = _stable_empty_private_directory(
        attempt_root / "relay-evidence/requests",
        device=V56_RELAY_REQUESTS_DEVICE,
        inode=V56_RELAY_REQUESTS_INODE,
        label="v56 relay requests",
    )
    relay_root_info = _stable_opaque_private_directory(
        attempt_root / "relay-evidence", device=V56_RELAY_ROOT_DEVICE,
        inode=V56_RELAY_ROOT_INODE, label="v56 relay root",
    )
    if set(os.listdir(attempt_root / "relay-evidence")) != {
        "requests", "relay.json",
    }:
        raise RuntimeError("v56 relay root entries changed")
    protected_info = _stable_opaque_private_directory(
        evidence_root / ".bn-2p9g-native-qualification-v56.json.protected-referee",
        device=V56_PROTECTED_ROOT_DEVICE, inode=V56_PROTECTED_ROOT_INODE,
        label="v56 protected root",
    )
    official = evidence_root / "bn-2p9g-native-qualification-v56.json"
    candidate = official.with_name(f".{official.name}.v56.candidate")
    if (official.exists() or official.is_symlink()
            or candidate.exists() or candidate.is_symlink()
            or (attempt_root / "control/worker.cid").exists()
            or (attempt_root / "control/worker.cid").is_symlink()
            or current_attempt_trace_started(
                official, "v56", str(started_event.get("attempt_nonce"))
            ) is not True):
        raise RuntimeError("v56 monitor or publication topology changed")
    process_quiescence = _v56_process_quiescence(attempt_root)
    retained_names = {
        "dispatcher": ("rejected-v56-dispatcher.sh", 0o500),
        "launcher": ("rejected-v56-launcher.log", 0o600),
        "build_receipt": ("rejected-v56-scourge-build.json", 0o600),
        "build_trace": ("rejected-v56-build-exec.strace", 0o600),
        "build_stdout": ("rejected-v56-build.stdout", 0o600),
        "build_stderr": ("rejected-v56-build.stderr", 0o600),
        "bootstrap": ("rejected-v56-bootstrap.json", 0o600),
        "fd9": ("rejected-v56-launcher-fd9.json", 0o400),
        "started": ("rejected-v56-attempt-started.json", 0o600),
        "finished": ("rejected-v56-attempt-finished.json", 0o600),
        "monitor_trace": ("rejected-v56-monitor.strace", 0o600),
        "codex_jsonl": ("rejected-v56-codex.jsonl", 0o600),
        "monitor_stderr": ("rejected-v56-monitor.stderr", 0o600),
        "start_marker": ("rejected-v56-monitor-start.json", 0o600),
        "supervisor": ("rejected-v56-supervisor.json", 0o600),
        "relay": ("rejected-v56-relay.json", 0o600),
        "start_stdout": ("rejected-v56-protected-start.stdout", 0o600),
        "stop_stdout": ("rejected-v56-protected-stop.stdout", 0o600),
        "worker_environ": ("rejected-v56-worker-environ.bin", 0o600),
        "root_preflight": ("rejected-v56-root-preflight.json", 0o600),
        "launcher_cmdline": ("rejected-v56-launcher.cmdline", 0o400),
    }
    retained_rows = {}
    for key, (name, mode) in retained_names.items():
        data = held[key][0]
        destination = control / name
        _write_private(destination, data, mode)
        retained_rows[key] = {
            "path": f"control/{name}", "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "mode": f"{mode:04o}",
        }
    runtime_observations = _retain_rejected_runtime_sources(
        attempt_root, control, "v56", V56_RUNTIME_SOURCES
    )
    return {
        "schema": "scourge.skeleton-external-native-rejection.v1",
        "attempt": "v56", "disposition": "rejected",
        "reason": "relay-credential-fd-double-close-masked-by-terminal-status",
        "launcher": {
            "dispatcher": retained_rows["dispatcher"],
            "log": retained_rows["launcher"], "exit_code": 1,
        },
        "attempt_history": {
            "prefix_events": 36,
            "prefix_manifest_sha256": V56_HISTORY_PREFIX_MANIFEST_SHA256,
            "later_append_only_events": len(history_rows) - 36,
            "current_events": current_history["events"],
            "current_manifest_sha256": current_history["event_manifest_sha256"],
            "current_last_event_sha256": current_history["last_event_sha256"],
            "producer_revision": V56_PRODUCER_REVISION,
            "producer_tree": V56_PRODUCER_TREE,
            "producer_manifest_sha256": V56_PRODUCER_MANIFEST_SHA256,
            "reason": V56_REJECTION_REASON, "trace_started": True,
            "container_absent": None,
            "started": retained_rows["started"],
            "finished": retained_rows["finished"],
        },
        "accepted_build_observation": {
            "receipt": retained_rows["build_receipt"],
            "schema": "scourge.skeleton-scourge-build.v4",
            "accepted_collection_attempt_index": 1,
            "collection_attempt_count": 1,
            "trace": retained_rows["build_trace"],
            "stdout": retained_rows["build_stdout"],
            "stderr": retained_rows["build_stderr"],
            "accepted_binary": {
                "path": "build-attempts/attempt-1/target/debug/scourge",
                "bytes": V56_BUILD_BYTES, "sha256": V56_BUILD_SHA256,
                "fstat": _fstat_row(held["accepted"][1]),
            },
            "staged_binary": {
                "path": "tools/scourge", "bytes": V56_BUILD_BYTES,
                "sha256": V56_BUILD_SHA256,
                "fstat": _fstat_row(held["staged"][1]),
            },
        },
        "bootstrap": retained_rows["bootstrap"],
        "launcher_fd9": retained_rows["fd9"],
        "launcher_cmdline": retained_rows["launcher_cmdline"],
        "runtime_sources": runtime_observations,
        "monitor": {
            "trace": retained_rows["monitor_trace"],
            "codex_jsonl": retained_rows["codex_jsonl"],
            "stderr": retained_rows["monitor_stderr"],
            "start_marker": retained_rows["start_marker"],
            "monitor_key": {
                "bytes": 32, "sha256": V56_MONITOR_KEY_SHA256,
                "content_retained": False,
            },
            "worker_cidfile_absent_after_cleanup": True,
            "actual_worker_exit_code": 70,
            "immutable_reported_reason": V56_REJECTION_REASON,
        },
        "protected_lifecycle": {
            "supervisor": retained_rows["supervisor"],
            "start_stdout": retained_rows["start_stdout"],
            "stop_stdout": retained_rows["stop_stdout"],
            "worker_environ": retained_rows["worker_environ"],
            "start_exit_code": 0, "codex_exit_code": 1,
            "stop_exit_code": 0, "supervisor_exit_code": 70,
            "quiescent": True,
        },
        "relay": {
            "receipt": retained_rows["relay"],
            "status": "pending", "inbound_requests": 0,
            "exact_worker_error": "unsafe-evidence-root",
            "root_fd_ownership_diagnosis": "consumed-auth-fd-stale-close",
            "root_identity": _fstat_row(relay_root_info),
            "requests_directory": {
                "empty": True, "identity": _fstat_row(requests_info),
            },
        },
        "private_evidence_root": retained_rows["root_preflight"],
        "gateway": {"empty": True, "identity": _fstat_row(gateway_info)},
        "protected_root": {
            "opaque": True, "opened_for_transport": True,
            "identity": _fstat_row(protected_info),
            "names_retained": False, "content_read": False,
            "live_retention_check": "identity-only-no-enumeration",
        },
        "publication": {
            "official_output_absent": True,
            "publication_candidate_absent": True,
        },
        "container_absence": "unknown_in_immutable_attempt_event",
        "independent_host_observation": {
            "scope": "post-attempt-corroboration-not-promoted-to-history",
            **process_quiescence,
        },
    }


def _fstat_row(info: os.stat_result) -> dict[str, object]:
    return {
        "device": info.st_dev, "inode": info.st_ino,
        "mode": f"{stat.S_IMODE(info.st_mode):04o}",
        "link_count": info.st_nlink, "owner_uid": info.st_uid,
        "owner_gid": info.st_gid, "bytes": info.st_size,
        "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns,
    }


def _tool_identity(path: str, version_arguments: list[str]) -> dict[str, object]:
    requested = Path(path)
    requested_info = requested.lstat()
    resolved = requested.resolve(strict=True)
    info = resolved.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) & 0o022):
        raise RuntimeError(f"unsafe build tool: {path}")
    version = subprocess.run(
        [path, *version_arguments], check=True, stdin=subprocess.DEVNULL,
        capture_output=True,
        env={"HOME": "/", "PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"},
    )
    return {
        "requested": path, "resolved": os.fspath(resolved),
        "requested_symlink": stat.S_ISLNK(requested_info.st_mode),
        "requested_target": os.readlink(requested) if stat.S_ISLNK(requested_info.st_mode) else None,
        "sha256": digest(resolved), "fstat": _fstat_row(info),
        "version_argv": [path, *version_arguments],
        "version_stdout": version.stdout.decode("utf-8", errors="strict"),
        "version_stderr": version.stderr.decode("utf-8", errors="strict"),
    }


def _held_bytes(path: Path) -> tuple[bytes, os.stat_result]:
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise RuntimeError(f"non-regular build input: {path}")
        blocks = []
        while True:
            block = os.read(fd, 1 << 20)
            if not block:
                break
            blocks.append(block)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    if _fstat_row(before) != _fstat_row(after):
        raise RuntimeError(f"build input changed while hashing: {path}")
    data = b"".join(blocks)
    if len(data) != before.st_size:
        raise RuntimeError(f"short build input read: {path}")
    return data, before


def _tree_manifest(root: Path) -> list[dict[str, object]]:
    """Return a complete no-symlink manifest rooted at one canonical directory."""

    if root.resolve(strict=True) != root or not root.is_dir():
        raise RuntimeError(f"non-canonical manifest root: {root}")
    rows: list[dict[str, object]] = []
    for directory, names, files in os.walk(root, topdown=True, followlinks=False):
        base = Path(directory)
        names.sort()
        files.sort()
        info = base.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise RuntimeError(f"unsafe build directory: {base}")
        relative = base.relative_to(root).as_posix() or "."
        rows.append({"path": relative, "kind": "directory",
                     "mode": f"{stat.S_IMODE(info.st_mode):04o}"})
        for name in names:
            candidate = base / name
            child = candidate.lstat()
            if not stat.S_ISDIR(child.st_mode) or stat.S_ISLNK(child.st_mode):
                raise RuntimeError(f"unsafe build tree child: {candidate}")
        for name in files:
            candidate = base / name
            data, child = _held_bytes(candidate)
            rows.append({
                "path": candidate.relative_to(root).as_posix(), "kind": "file",
                "mode": f"{stat.S_IMODE(child.st_mode):04o}", "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            })
    return rows


def _copy_toolchain(source: Path, destination: Path) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Copy one fully manifested toolchain into a private read-only tree."""

    source_before = _tree_manifest(source)
    source_files = {row["path"]: row for row in source_before if row["kind"] == "file"}
    for row in source_before:
        if row["path"] == ".":
            continue
        target = destination / str(row["path"])
        if row["kind"] == "directory":
            target.mkdir(mode=0o700)
            continue
        data, _info = _held_bytes(source / str(row["path"]))
        expected = source_files[str(row["path"])]
        if (len(data) != expected["bytes"]
                or hashlib.sha256(data).hexdigest() != expected["sha256"]):
            raise RuntimeError(f"toolchain changed during copy: {row['path']}")
        mode = 0o500 if int(str(row["mode"]), 8) & 0o111 else 0o400
        _write_private(target, data, mode)
    for directory, _names, _files in os.walk(destination, topdown=False):
        Path(directory).chmod(0o500)
    source_after = _tree_manifest(source)
    private_rows = _tree_manifest(destination)
    if source_before != source_after:
        raise RuntimeError("Rust toolchain changed while it was copied")
    expected_private = []
    for row in source_before:
        expected = dict(row)
        if row["kind"] == "directory":
            expected["mode"] = "0500"
        else:
            expected["mode"] = "0500" if int(str(row["mode"]), 8) & 0o111 else "0400"
        expected_private.append(expected)
    if private_rows != expected_private:
        raise RuntimeError("private Rust toolchain differs from held source manifest")
    return source_before, private_rows


def _safe_crate_members(data: bytes, package_root: str) -> list[tuple[str, int, bytes | None]]:
    rows: list[tuple[str, int, bytes | None]] = []
    seen: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as bundle:
        for member in bundle.getmembers():
            pure = Path(member.name)
            if (pure.is_absolute() or ".." in pure.parts or not pure.parts
                    or pure.parts[0] != package_root or member.name in seen
                    or not (member.isdir() or member.isfile())):
                raise RuntimeError(f"unsafe crate archive member: {member.name}")
            seen.add(member.name)
            relative = Path(*pure.parts[1:]).as_posix()
            if not relative or relative == ".":
                if not member.isdir():
                    raise RuntimeError("crate root must be a directory")
                continue
            stream = bundle.extractfile(member) if member.isfile() else None
            payload = stream.read() if stream is not None else None
            rows.append((relative, member.mode & 0o7777, payload))
    return rows


def _vendor_locked_archives(
    lock_path: Path, cache_root: Path, vendor_root: Path, archive_root: Path
) -> dict[str, object]:
    """Verify Cargo.lock archives and construct one private directory source."""

    lock_data, _lock_info = _held_bytes(lock_path)
    lock = tomllib.loads(lock_data.decode("utf-8"))
    packages = [row for row in lock.get("package", [])
                if str(row.get("source", "")).startswith("registry+")]
    if not packages:
        raise RuntimeError("Cargo.lock contains no registry packages")
    archives: list[dict[str, object]] = []
    files: list[dict[str, object]] = []
    identities: set[tuple[str, str]] = set()
    for package in sorted(packages, key=lambda row: (str(row["name"]), str(row["version"]))):
        name, version = str(package["name"]), str(package["version"])
        checksum = package.get("checksum")
        identity = (name, version)
        if (identity in identities or not isinstance(checksum, str)
                or re.fullmatch(r"[0-9a-f]{64}", checksum) is None
                or package.get("source") != "registry+https://github.com/rust-lang/crates.io-index"):
            raise RuntimeError(f"unsupported locked registry package: {identity!r}")
        identities.add(identity)
        candidates = sorted(cache_root.glob(f"*/{name}-{version}.crate"))
        if len(candidates) != 1:
            raise RuntimeError(f"expected one cached archive for {name}-{version}")
        archive = candidates[0]
        data, info = _held_bytes(archive)
        actual = hashlib.sha256(data).hexdigest()
        if actual != checksum:
            raise RuntimeError(f"cached crate checksum mismatch: {name}-{version}")
        package_name = f"{name}-{version}"
        retained_archive = archive_root / f"{package_name}.crate"
        _write_private(retained_archive, data, 0o400)
        destination = vendor_root / package_name
        destination.mkdir(mode=0o700)
        package_files: dict[str, str] = {}
        for relative, mode, payload in _safe_crate_members(data, package_name):
            target = destination / relative
            if payload is None:
                target.mkdir(parents=True, exist_ok=True, mode=0o700)
                continue
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if target.exists():
                raise RuntimeError(f"duplicate crate output: {package_name}/{relative}")
            _write_private(target, payload, 0o500 if mode & 0o111 else 0o400)
            package_files[relative] = hashlib.sha256(payload).hexdigest()
            files.append({"package": package_name, "path": relative,
                          "bytes": len(payload), "sha256": package_files[relative]})
        checksum_bytes = compact({"files": package_files, "package": checksum})
        _write_private(destination / ".cargo-checksum.json", checksum_bytes, 0o400)
        files.append({"package": package_name, "path": ".cargo-checksum.json",
                      "bytes": len(checksum_bytes),
                      "sha256": hashlib.sha256(checksum_bytes).hexdigest()})
        for directory, _names, _children in os.walk(destination, topdown=False):
            Path(directory).chmod(0o500)
        archives.append({
            "name": name, "version": version, "lock_checksum": checksum,
            "archive_name": archive.name, "archive_bytes": len(data),
            "archive_sha256": actual, "source_fstat": _fstat_row(info),
            "retained_path": f"build-crate-archives/{package_name}.crate",
        })
    files.sort(key=lambda row: (str(row["package"]), str(row["path"])))
    private_manifest = _tree_manifest(vendor_root)
    return {
        "archives": archives, "files": files,
        "files_sha256": hashlib.sha256(compact(files)).hexdigest(),
        "private_manifest": private_manifest,
        "private_manifest_sha256": hashlib.sha256(compact(private_manifest)).hexdigest(),
        "lock_sha256": hashlib.sha256(lock_data).hexdigest(),
    }


def _external_tool_candidates() -> dict[str, dict[str, object]]:
    requested = [Path(path) for path in (
        "/usr/bin/cc", "/usr/bin/gcc", "/usr/bin/ld", "/usr/bin/as",
        "/usr/bin/ar", "/usr/bin/strip", "/bin/sh", "/usr/bin/env",
        "/usr/bin/pkg-config", "/usr/bin/cmake", "/usr/bin/make",
        "/usr/bin/ninja", "/usr/bin/perl", "/usr/bin/python3",
    )]
    requested.extend(sorted(
        path for path in Path("/usr/lib/gcc").glob("*/*/*") if path.is_file()
    ))
    requested.extend(sorted(Path("/usr/bin").glob("x86_64-linux-gnu-*")))
    result: dict[str, dict[str, object]] = {}
    for path in requested:
        try:
            resolved = path.resolve(strict=True)
            info = resolved.stat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) & 0o022
                or not stat.S_IMODE(info.st_mode) & 0o111):
            continue
        row = {"requested": os.fspath(path), "resolved": os.fspath(resolved),
               "sha256": digest(resolved), "fstat": _fstat_row(info)}
        result[os.fspath(path)] = row
        result[os.fspath(resolved)] = row
    return result


def _open_directory_beneath(root_descriptor: int, components: list[str]) -> int:
    descriptor = os.dup(root_descriptor)
    try:
        for component in components:
            if (not component or component in {".", ".."}
                    or "/" in component or "\0" in component):
                raise RuntimeError("unsafe Cargo output path")
            before = os.stat(
                component, dir_fd=descriptor, follow_symlinks=False
            )
            child = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=descriptor,
            )
            if (not stat.S_ISDIR(before.st_mode)
                    or _fstat_row(before) != _fstat_row(os.fstat(child))):
                os.close(child)
                raise RuntimeError("Cargo output directory changed")
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _hold_directory_chain_beneath(
    root_descriptor: int, components: list[str]
) -> list[int]:
    descriptors: list[int] = []
    parent = root_descriptor
    try:
        for component in components:
            if (not component or component in {".", ".."}
                    or "/" in component or "\0" in component):
                raise RuntimeError("unsafe Cargo output path")
            before = os.stat(
                component, dir_fd=parent, follow_symlinks=False
            )
            child = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=parent,
            )
            if (not stat.S_ISDIR(before.st_mode)
                    or _fstat_row(before) != _fstat_row(os.fstat(child))):
                os.close(child)
                raise RuntimeError("Cargo output directory changed")
            descriptors.append(child)
            parent = child
        return descriptors
    except BaseException:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
        raise


def _directory_identity(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeError("Cargo output directory changed")
    return (
        info.st_dev,
        info.st_ino,
        info.st_uid,
        info.st_gid,
        stat.S_IMODE(info.st_mode),
        info.st_nlink,
    )


def _held_directory_chain_is_current(
    root_descriptor: int, components: list[str], held: list[int]
) -> bool:
    if len(components) != len(held):
        return False
    current = _hold_directory_chain_beneath(root_descriptor, components)
    try:
        return all(
            _directory_identity(os.fstat(expected))
            == _directory_identity(os.fstat(observed))
            for expected, observed in zip(held, current, strict=True)
        )
    finally:
        for descriptor in reversed(current):
            os.close(descriptor)


def _open_absolute_directory_target(
    target: Path,
) -> tuple[
    int,
    list[str],
    list[int],
    list[dict[str, object]],
    int,
    os.stat_result,
]:
    if (not target.is_absolute() or target.name in {"", ".", ".."}
            or "/" in target.name or "\0" in target.name):
        raise RuntimeError("unsafe Cargo target root")
    anchor = os.open(
        "/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    parents: list[int] = []
    descriptor = None
    try:
        components = list(target.parts[1:-1])
        parents = _hold_directory_chain_beneath(anchor, components)
        parent_snapshots = [
            _fstat_row(os.fstat(parent)) for parent in parents
        ]
        parent = parents[-1] if parents else anchor
        before = os.stat(target.name, dir_fd=parent, follow_symlinks=False)
        descriptor = os.open(
            target.name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent,
        )
        after = os.fstat(descriptor)
        if (not stat.S_ISDIR(before.st_mode)
                or _fstat_row(before) != _fstat_row(after)):
            raise RuntimeError("Cargo target root changed while opening")
        return anchor, components, parents, parent_snapshots, descriptor, after
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
        for parent in reversed(parents):
            os.close(parent)
        os.close(anchor)
        raise


def _held_absolute_parent_chain_is_current(
    anchor: int,
    components: list[str],
    held: list[int],
    snapshots: list[dict[str, object]],
) -> bool:
    if len(components) != len(held) or len(held) != len(snapshots):
        return False
    current: list[int] = []
    try:
        if any(
            _fstat_row(os.fstat(descriptor)) != snapshot
            for descriptor, snapshot in zip(held, snapshots, strict=True)
        ):
            return False
        current = _hold_directory_chain_beneath(anchor, components)
        if any(
            _fstat_row(os.fstat(descriptor)) != snapshot
            for descriptor, snapshot in zip(current, snapshots, strict=True)
        ):
            return False
        return all(
            _fstat_row(os.fstat(descriptor)) == snapshot
            for descriptor, snapshot in zip(held, snapshots, strict=True)
        )
    except (OSError, RuntimeError):
        return False
    finally:
        for descriptor in reversed(current):
            os.close(descriptor)


def _held_absolute_target_is_current(
    anchor: int,
    parent_components: list[str],
    held_parents: list[int],
    parent_snapshots: list[dict[str, object]],
    basename: str,
    target_descriptor: int,
    expected: os.stat_result,
) -> bool:
    def basename_matches() -> bool:
        current = None
        try:
            parent = held_parents[-1] if held_parents else anchor
            before = os.stat(basename, dir_fd=parent, follow_symlinks=False)
            current = os.open(
                basename,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=parent,
            )
            opened = os.fstat(current)
            after = os.stat(basename, dir_fd=parent, follow_symlinks=False)
            return bool(
                stat.S_ISDIR(before.st_mode)
                and _fstat_row(before) == _fstat_row(opened)
                and _fstat_row(after) == _fstat_row(opened)
                and _fstat_row(os.fstat(target_descriptor))
                == _fstat_row(expected)
                and _directory_identity(opened) == _directory_identity(expected)
            )
        except (OSError, RuntimeError):
            return False
        finally:
            if current is not None:
                os.close(current)

    try:
        if (not _held_absolute_parent_chain_is_current(
                    anchor, parent_components, held_parents, parent_snapshots,
                )
                or not basename_matches()
                or not _held_absolute_parent_chain_is_current(
                    anchor, parent_components, held_parents, parent_snapshots,
                )):
            return False
        # The second basename snapshot closes the named gap left by the
        # trailing parent-chain validation. Mutations after it returns are not
        # historical facts proved by this receipt.
        return basename_matches()
    except (OSError, RuntimeError):
        return False


def _open_file_beneath(
    root_descriptor: int, relative: str
) -> tuple[int, os.stat_result]:
    parts = relative.split("/")
    parent = _open_directory_beneath(root_descriptor, parts[:-1])
    try:
        before = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
        descriptor = os.open(
            parts[-1], os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent,
        )
        if (not stat.S_ISREG(before.st_mode)
                or _fstat_row(before) != _fstat_row(os.fstat(descriptor))):
            os.close(descriptor)
            raise RuntimeError("Cargo output file changed")
        return descriptor, before
    finally:
        os.close(parent)


def _hash_open_file(
    descriptor: int, expected: os.stat_result, *, retain: bool = False
) -> tuple[str, bytes | None, os.stat_result]:
    os.lseek(descriptor, 0, os.SEEK_SET)
    hasher = hashlib.sha256()
    blocks = [] if retain else None
    byte_count = 0
    while byte_count < expected.st_size:
        block = os.read(descriptor, min(1 << 20, expected.st_size - byte_count))
        if not block:
            break
        hasher.update(block)
        byte_count += len(block)
        if blocks is not None:
            blocks.append(block)
    after = os.fstat(descriptor)
    if (byte_count != expected.st_size
            or _fstat_row(expected) != _fstat_row(after)):
        raise RuntimeError("Cargo output changed while hashing")
    return hasher.hexdigest(), b"".join(blocks) if blocks is not None else None, after


def _target_inode_aliases(
    root_descriptor: int, device: int, inode: int
) -> list[str]:
    aliases: list[str] = []

    def walk(directory_descriptor: int, prefix: str) -> None:
        directory_before = os.fstat(directory_descriptor)
        for name in sorted(os.listdir(directory_descriptor)):
            if (not isinstance(name, str) or not name or name in {".", ".."}
                    or "/" in name or "\0" in name):
                raise RuntimeError("unsafe Cargo target path")
            relative = name if not prefix else f"{prefix}/{name}"
            before = os.stat(
                name, dir_fd=directory_descriptor, follow_symlinks=False
            )
            if stat.S_ISDIR(before.st_mode) and not stat.S_ISLNK(before.st_mode):
                child = os.open(
                    name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                    dir_fd=directory_descriptor,
                )
                try:
                    if _fstat_row(before) != _fstat_row(os.fstat(child)):
                        raise RuntimeError("Cargo target directory changed")
                    walk(child, relative)
                    if _fstat_row(before) != _fstat_row(os.fstat(child)):
                        raise RuntimeError("Cargo target directory changed")
                finally:
                    os.close(child)
            elif stat.S_ISREG(before.st_mode):
                if before.st_dev == device and before.st_ino == inode:
                    aliases.append(relative)
            else:
                raise RuntimeError("unsafe Cargo target entry")
        if _fstat_row(directory_before) != _fstat_row(os.fstat(directory_descriptor)):
            raise RuntimeError("Cargo target directory changed")

    walk(root_descriptor, "")
    return sorted(aliases)


def _cargo_output_alias_path(value: object) -> str | None:
    if (not isinstance(value, str)
            or CARGO_OUTPUT_ALIAS_PATTERN.fullmatch(value) is None):
        return None
    return value


def _dealias_receipt_transition_is_valid(
    pre: Mapping[str, object], post: Mapping[str, object], byte_count: object
) -> bool:
    """Check only history relations that the live surviving inode can prove."""

    pre_primary = pre.get("primary")
    pre_alias = pre.get("alias")
    post_primary = post.get("primary")
    post_alias = post.get("alias")
    if (not isinstance(pre_primary, dict) or pre_primary != pre_alias
            or not isinstance(post_primary, dict)
            or not isinstance(post_alias, dict)):
        return False
    integer_fields = (
        "device", "inode", "link_count", "owner_uid", "owner_gid",
        "bytes", "mtime_ns", "ctime_ns",
    )
    if not all(
        type(row.get(field)) is int and row[field] >= 0
        for row in (pre_primary, post_primary, post_alias)
        for field in integer_fields
    ):
        return False
    surviving_fields = (
        "device", "inode", "owner_uid", "owner_gid", "bytes", "mtime_ns",
    )
    if (pre_primary.get("mode") != "0700"
            or pre_primary.get("link_count") != 2
            or pre_primary.get("owner_uid") != os.geteuid()
            or pre_primary.get("owner_gid") != os.getegid()
            or pre_primary.get("bytes") != byte_count
            or post_alias.get("mode") != "0700"
            or post_alias.get("link_count") != 1
            or any(
                pre_primary[field] != post_alias[field]
                for field in surviving_fields
            )
            or post_alias["ctime_ns"] < pre_primary["ctime_ns"]
            or post_primary.get("mode") != "0500"
            or post_primary.get("link_count") != 1
            or post_primary.get("device") != pre_primary["device"]
            or post_primary.get("inode") == pre_primary["inode"]
            or post_primary.get("owner_uid") != pre_primary["owner_uid"]
            or post_primary.get("owner_gid") != pre_primary["owner_gid"]
            or post_primary.get("bytes") != pre_primary["bytes"]):
        return False
    return True


def _temporary_became_primary(
    temporary: os.stat_result, primary: os.stat_result
) -> bool:
    stable_fields = (
        "st_dev", "st_ino", "st_uid", "st_gid", "st_size", "st_mtime_ns",
    )
    return bool(
        all(getattr(temporary, field) == getattr(primary, field)
            for field in stable_fields)
        and stat.S_IMODE(temporary.st_mode) == 0o500
        and stat.S_IMODE(primary.st_mode) == 0o500
        and temporary.st_nlink == primary.st_nlink == 1
        and primary.st_ctime_ns >= temporary.st_ctime_ns
    )


def dealias_cargo_scourge_output(target: Path) -> dict[str, object]:
    """Discover and break only Cargo's structural two-name output hard link."""

    if not target.is_absolute() or target.resolve(strict=True) != target:
        raise RuntimeError("unsafe Cargo target root")
    (
        absolute_anchor,
        absolute_parent_components,
        absolute_parent_descriptors,
        absolute_parent_snapshots,
        root_descriptor,
        root_before,
    ) = _open_absolute_directory_target(target)
    if not _held_absolute_target_is_current(
        absolute_anchor,
        absolute_parent_components,
        absolute_parent_descriptors,
        absolute_parent_snapshots,
        target.name,
        root_descriptor,
        root_before,
    ):
        for descriptor in reversed(absolute_parent_descriptors):
            os.close(descriptor)
        os.close(root_descriptor)
        os.close(absolute_anchor)
        raise RuntimeError("Cargo output target namespace changed while opening")
    primary_descriptor = alias_descriptor = debug_descriptor = None
    temp_descriptor = None
    held_directories: list[int] = []
    temp_name = ".scourge.dealias.tmp"
    replaced = False
    try:
        primary_descriptor, primary_before = _open_file_beneath(
            root_descriptor, CARGO_OUTPUT_PATH
        )
        if (primary_before.st_nlink != 2
                or primary_before.st_uid != os.geteuid()
                or primary_before.st_gid != os.getegid()
                or stat.S_IMODE(primary_before.st_mode) != 0o700):
            raise RuntimeError("unexpected Cargo output hard-link identity")
        discovered = _target_inode_aliases(
            root_descriptor, primary_before.st_dev, primary_before.st_ino
        )
        candidates = [path for path in discovered if path != CARGO_OUTPUT_PATH]
        if (len(discovered) != 2 or CARGO_OUTPUT_PATH not in discovered
                or len(candidates) != 1):
            raise RuntimeError("unexpected Cargo output hard-link aliases")
        alias_path = _cargo_output_alias_path(candidates[0])
        if alias_path is None:
            raise RuntimeError("unexpected Cargo output hard-link aliases")
        expected_paths = sorted([CARGO_OUTPUT_PATH, alias_path])
        if discovered != expected_paths:
            raise RuntimeError("unexpected Cargo output hard-link aliases")
        alias_parent_components = alias_path.split("/")[:-1]
        held_directories = _hold_directory_chain_beneath(
            root_descriptor, alias_parent_components
        )
        debug_descriptor = held_directories[0]
        debug_before = os.fstat(debug_descriptor)
        alias_descriptor, alias_before = _open_file_beneath(
            root_descriptor, alias_path
        )
        if (primary_before.st_dev != alias_before.st_dev
                or primary_before.st_ino != alias_before.st_ino
                or alias_before.st_nlink != 2
                or _fstat_row(primary_before) != _fstat_row(alias_before)):
            raise RuntimeError("unexpected Cargo output hard-link identity")
        primary_sha256, binary, _primary_after = _hash_open_file(
            primary_descriptor, primary_before, retain=True
        )
        alias_sha256, _unused, _alias_after = _hash_open_file(
            alias_descriptor, alias_before
        )
        if binary is None or alias_sha256 != primary_sha256:
            raise RuntimeError("Cargo output hard-link digest mismatch")
        aliases_before = _target_inode_aliases(
            root_descriptor, primary_before.st_dev, primary_before.st_ino
        )
        if aliases_before != expected_paths:
            raise RuntimeError("unexpected Cargo output hard-link aliases")

        temp_descriptor = os.open(
            temp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o500,
            dir_fd=debug_descriptor,
        )
        offset = 0
        while offset < len(binary):
            written = os.write(temp_descriptor, binary[offset:offset + (1 << 20)])
            if written <= 0:
                raise RuntimeError("short Cargo output de-alias write")
            offset += written
        os.fchmod(temp_descriptor, 0o500)
        os.fsync(temp_descriptor)
        temp_info = os.fstat(temp_descriptor)
        if (not stat.S_ISREG(temp_info.st_mode)
                or temp_info.st_uid != os.geteuid()
                or temp_info.st_gid != os.getegid()
                or stat.S_IMODE(temp_info.st_mode) != 0o500
                or temp_info.st_nlink != 1 or temp_info.st_size != len(binary)):
            raise RuntimeError("unsafe Cargo output de-alias temporary")

        check_primary, check_primary_info = _open_file_beneath(
            debug_descriptor, "scourge"
        )
        check_alias, check_alias_info = _open_file_beneath(
            held_directories[-1], "scourge"
        )
        check_temp, check_temp_info = _open_file_beneath(
            debug_descriptor, temp_name
        )
        try:
            if (_fstat_row(root_before) != _fstat_row(os.fstat(root_descriptor))
                    or not _held_absolute_target_is_current(
                        absolute_anchor,
                        absolute_parent_components,
                        absolute_parent_descriptors,
                        absolute_parent_snapshots,
                        target.name,
                        root_descriptor,
                        root_before,
                    )
                    or _directory_identity(debug_before)
                    != _directory_identity(os.fstat(debug_descriptor))
                    or not _held_directory_chain_is_current(
                        root_descriptor, alias_parent_components,
                        held_directories,
                    )
                    or _fstat_row(check_primary_info)
                    != _fstat_row(primary_before)
                    or _fstat_row(check_alias_info) != _fstat_row(alias_before)
                    or _fstat_row(check_temp_info) != _fstat_row(temp_info)
                    or _fstat_row(os.fstat(temp_descriptor))
                    != _fstat_row(temp_info)
                    or _target_inode_aliases(
                        root_descriptor, primary_before.st_dev,
                        primary_before.st_ino,
                    ) != expected_paths):
                raise RuntimeError("Cargo output changed before de-alias replace")
        finally:
            os.close(check_primary)
            os.close(check_alias)
            os.close(check_temp)
        os.replace(
            temp_name, "scourge", src_dir_fd=debug_descriptor,
            dst_dir_fd=debug_descriptor,
        )
        replaced = True
        os.fsync(debug_descriptor)
        if not _held_absolute_target_is_current(
            absolute_anchor,
            absolute_parent_components,
            absolute_parent_descriptors,
            absolute_parent_snapshots,
            target.name,
            root_descriptor,
            root_before,
        ):
            raise RuntimeError("Cargo output target namespace changed during de-alias")
        if (_fstat_row(root_before) != _fstat_row(os.fstat(root_descriptor))
                or _directory_identity(debug_before)
                != _directory_identity(os.fstat(debug_descriptor))
                or not _held_directory_chain_is_current(
                    root_descriptor, alias_parent_components,
                    held_directories,
                )):
            raise RuntimeError("Cargo output namespace changed during de-alias")

        post_primary_descriptor, primary_post = _open_file_beneath(
            debug_descriptor, "scourge"
        )
        post_alias_descriptor, alias_post = _open_file_beneath(
            held_directories[-1], "scourge"
        )
        try:
            primary_post_sha256, _unused, _ = _hash_open_file(
                post_primary_descriptor, primary_post
            )
            alias_post_sha256, _unused, _ = _hash_open_file(
                post_alias_descriptor, alias_post
            )
        finally:
            os.close(post_primary_descriptor)
            os.close(post_alias_descriptor)
        pre_rows = {
            "primary": _fstat_row(primary_before),
            "alias": _fstat_row(alias_before),
        }
        post_rows = {
            "primary": _fstat_row(primary_post),
            "alias": _fstat_row(alias_post),
        }
        if (not _dealias_receipt_transition_is_valid(
                    pre_rows, post_rows, len(binary)
                )
                or not _temporary_became_primary(temp_info, primary_post)
                or _fstat_row(os.fstat(temp_descriptor))
                != _fstat_row(primary_post)
                or _fstat_row(root_before)
                != _fstat_row(os.fstat(root_descriptor))
                or not _held_absolute_target_is_current(
                    absolute_anchor,
                    absolute_parent_components,
                    absolute_parent_descriptors,
                    absolute_parent_snapshots,
                    target.name,
                    root_descriptor,
                    root_before,
                )
                or _directory_identity(debug_before)
                != _directory_identity(os.fstat(debug_descriptor))
                or not _held_directory_chain_is_current(
                    root_descriptor, alias_parent_components,
                    held_directories,
                )
                or primary_post.st_ino == alias_post.st_ino
                or primary_post.st_nlink != 1 or alias_post.st_nlink != 1
                or primary_post.st_uid != os.geteuid()
                or alias_post.st_uid != os.geteuid()
                or stat.S_IMODE(primary_post.st_mode) != 0o500
                or stat.S_IMODE(alias_post.st_mode) != 0o700
                or primary_post.st_size != alias_post.st_size
                or primary_post_sha256 != primary_sha256
                or alias_post_sha256 != primary_sha256
                or _target_inode_aliases(
                    root_descriptor, primary_post.st_dev, primary_post.st_ino
                ) != [CARGO_OUTPUT_PATH]
                or _target_inode_aliases(
                    root_descriptor, alias_post.st_dev, alias_post.st_ino
                ) != [alias_path]
                or _fstat_row(root_before)
                != _fstat_row(os.fstat(root_descriptor))
                or not _held_absolute_target_is_current(
                    absolute_anchor,
                    absolute_parent_components,
                    absolute_parent_descriptors,
                    absolute_parent_snapshots,
                    target.name,
                    root_descriptor,
                    root_before,
                )
                or _directory_identity(debug_before)
                != _directory_identity(os.fstat(debug_descriptor))
                or not _held_directory_chain_is_current(
                    root_descriptor, alias_parent_components,
                    held_directories,
                )):
            raise RuntimeError("Cargo output de-alias verification failed")
        row: dict[str, object] = {
            "schema": "scourge.skeleton-cargo-output-dealias.v1",
            "operation": "o_excl-copy-fsync-atomic-replace-primary-fsync-parent",
            "primary_path": f"build-target/{CARGO_OUTPUT_PATH}",
            "alias_path": f"build-target/{alias_path}",
            "sha256": primary_sha256, "bytes": len(binary),
            "aliases_before": [f"build-target/{path}" for path in aliases_before],
            "pre": pre_rows,
            "post": post_rows,
            "temporary_mode": "0500", "parent_directory_fsynced": True,
        }
        row["domain_sha256"] = hashlib.sha256(
            BUILD_DEALIAS_DOMAIN + compact(row)
        ).hexdigest()
        return row
    finally:
        if debug_descriptor is not None:
            if not replaced:
                try:
                    os.unlink(temp_name, dir_fd=debug_descriptor)
                except FileNotFoundError:
                    pass
        if temp_descriptor is not None:
            os.close(temp_descriptor)
        for descriptor in reversed(held_directories):
            os.close(descriptor)
        if primary_descriptor is not None:
            os.close(primary_descriptor)
        if alias_descriptor is not None:
            os.close(alias_descriptor)
        os.close(root_descriptor)
        for descriptor in reversed(absolute_parent_descriptors):
            os.close(descriptor)
        os.close(absolute_anchor)


def verify_cargo_output_dealias(
    target: Path, receipt: Mapping[str, object]
) -> bool:
    try:
        row = dict(receipt)
        domain_sha256 = row.pop("domain_sha256")
        expected_fields = {
            "schema", "operation", "primary_path", "alias_path", "sha256",
            "bytes", "aliases_before", "pre", "post", "temporary_mode",
            "parent_directory_fsynced",
        }
        fstat_fields = {
            "device", "inode", "mode", "link_count", "owner_uid",
            "owner_gid", "bytes", "mtime_ns", "ctime_ns",
        }
        pre = row["pre"]
        post = row["post"]
        alias_receipt_path = row.get("alias_path")
        alias_path = _cargo_output_alias_path(
            alias_receipt_path.removeprefix("build-target/")
            if isinstance(alias_receipt_path, str)
            and alias_receipt_path.startswith("build-target/")
            else None
        )
        if (set(row) != expected_fields
                or not isinstance(pre, dict) or set(pre) != {"primary", "alias"}
                or not isinstance(post, dict) or set(post) != {"primary", "alias"}
                or not all(
                    isinstance(value, dict) and set(value) == fstat_fields
                    for value in (*pre.values(), *post.values())
                )
                or type(row["bytes"]) is not int or row["bytes"] <= 0
                or not _dealias_receipt_transition_is_valid(
                    pre, post, row["bytes"]
                )
                or not isinstance(row["sha256"], str)
                or re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) is None
                or hashlib.sha256(BUILD_DEALIAS_DOMAIN + compact(row)).hexdigest()
                != domain_sha256
                or row["schema"] != "scourge.skeleton-cargo-output-dealias.v1"
                or row["operation"]
                != "o_excl-copy-fsync-atomic-replace-primary-fsync-parent"
                or row["primary_path"] != f"build-target/{CARGO_OUTPUT_PATH}"
                or alias_path is None
                or row["alias_path"] != f"build-target/{alias_path}"
                or row["aliases_before"] != [
                    f"build-target/{path}" for path in sorted(
                        [CARGO_OUTPUT_PATH, alias_path]
                    )
                ]
                or row["temporary_mode"] != "0500"
                or row["parent_directory_fsynced"] is not True):
            return False
        root_descriptor = os.open(
            target, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        )
        try:
            primary_descriptor, primary = _open_file_beneath(
                root_descriptor, CARGO_OUTPUT_PATH
            )
            alias_descriptor, alias = _open_file_beneath(
                root_descriptor, alias_path
            )
            try:
                primary_sha256, _unused, _ = _hash_open_file(
                    primary_descriptor, primary
                )
                alias_sha256, _unused, _ = _hash_open_file(alias_descriptor, alias)
            finally:
                os.close(primary_descriptor)
                os.close(alias_descriptor)
            return bool(
                _fstat_row(primary) == row["post"]["primary"]
                and _fstat_row(alias) == row["post"]["alias"]
                and primary.st_ino != alias.st_ino
                and primary.st_nlink == alias.st_nlink == 1
                and primary.st_uid == alias.st_uid == os.geteuid()
                and stat.S_IMODE(primary.st_mode) == 0o500
                and stat.S_IMODE(alias.st_mode) == 0o700
                and primary.st_size == alias.st_size == row["bytes"]
                and primary_sha256 == alias_sha256 == row["sha256"]
                and _target_inode_aliases(
                    root_descriptor, primary.st_dev, primary.st_ino
                ) == [CARGO_OUTPUT_PATH]
                and _target_inode_aliases(
                    root_descriptor, alias.st_dev, alias.st_ino
                ) == [alias_path]
            )
        finally:
            os.close(root_descriptor)
    except (KeyError, OSError, RuntimeError, TypeError, ValueError):
        return False


def _freeze_shared_build_tree(root: Path) -> None:
    """Remove owner write authority from an already private shared build tree."""

    for directory, names, files in os.walk(root, topdown=False, followlinks=False):
        base = Path(directory)
        for name in files:
            path = base / name
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise RuntimeError(f"unsafe shared build file: {path}")
            path.chmod(stat.S_IMODE(info.st_mode) & ~0o222)
        for name in names:
            path = base / name
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise RuntimeError(f"unsafe shared build directory: {path}")
            path.chmod(0o500)
        base.chmod(0o500)


def _manifest_commitment(root: Path) -> dict[str, object]:
    rows = _tree_manifest(root)
    return {
        "entries": len(rows),
        "sha256": hashlib.sha256(compact(rows)).hexdigest(),
    }


def _shared_build_input_state(
    source: Path, toolchain: Path, vendor: Path
) -> dict[str, object]:
    return {
        "source": _manifest_commitment(source),
        "toolchain": _manifest_commitment(toolchain),
        "vendor": _manifest_commitment(vendor),
    }


def _root_neutral_build_command() -> list[str]:
    return [
        "<private-toolchain>/bin/cargo", "build", "--manifest-path",
        "<private-source>/Cargo.toml", "--offline", "--locked",
        "-p", "scourge", "--bin", "scourge", "--jobs", "1",
    ]


def _root_neutral_traced_build_command() -> list[str]:
    return [
        STRACE, "-f", "-qq", "-ttt", "-s", "4096",
        f"--inject=execve:delay_exit={BUILD_TRACE_DELAY_EXIT_MILLISECONDS}ms",
        f"--inject=execveat:delay_exit={BUILD_TRACE_DELAY_EXIT_MILLISECONDS}ms",
        "-e", "trace=execve,execveat", "-e", f"signal={BUILD_TRACE_SIGNALS}",
        "-o", "<private-attempt-exec-trace>",
        *_root_neutral_build_command(),
    ]


def _root_neutral_build_environment() -> dict[str, str]:
    return {
        "AR": "/usr/bin/ar", "CC": "/usr/bin/cc",
        "CARGO_BUILD_JOBS": "1", "CARGO_HOME": "<private-attempt-cargo-home>",
        "CARGO_INCREMENTAL": "0", "CARGO_NET_OFFLINE": "true",
        "CARGO_TARGET_DIR": "<private-attempt-target>",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "/usr/bin/cc",
        "HOME": "<private-attempt-home>", "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8", "PATH": "<private-toolchain>/bin:/usr/bin:/bin",
        "RUSTC": "<private-toolchain>/bin/rustc",
        "RUSTDOC": "<private-toolchain>/bin/rustdoc",
        "SOURCE_DATE_EPOCH": "0", "TMPDIR": "<private-attempt-tmp>",
    }


def _collection_attempt_root_paths(
    artifacts: Path, index: int
) -> dict[str, Path]:
    root = artifacts / "build-attempts" / f"attempt-{index}"
    return {
        "root": root,
        "target": root / "target",
        "home": root / "home",
        "cargo_home": root / "cargo-home",
        "tmp": root / "tmp",
        "trace": root / "trace",
        "stdout": root / "stdout",
        "stderr": root / "stderr",
    }


def _select_accepted_collection_attempt(
    attempts: list[dict[str, object]],
) -> int:
    """Return the sole clean attempt while enforcing the exact retry grammar."""

    if not 1 <= len(attempts) <= MAX_ISOLATED_BUILD_ATTEMPTS:
        raise RuntimeError("invalid isolated build attempt count")
    if (any(type(row.get("index")) is not int for row in attempts)
            or [row.get("index") for row in attempts]
            != list(range(1, len(attempts) + 1))):
        raise RuntimeError("non-contiguous isolated build attempts")
    eligible = [
        row for row in attempts if row.get("eligible_for_staging") is True
    ]
    if len(eligible) != 1:
        raise RuntimeError("isolated build must have exactly one eligible attempt")
    accepted = eligible[0]["index"]
    assert type(accepted) is int
    for row in attempts:
        parser = row.get("parser")
        build_log = row.get("build_log")
        if (not isinstance(parser, dict) or not isinstance(build_log, dict)
                or not _build_exit_succeeded(build_log.get("exit_code"))):
            raise RuntimeError("invalid isolated build attempt outcome")
        if row["index"] == accepted:
            if (parser.get("outcome") != "accepted-exhaustive"
                    or parser.get("exhaustive") is not True
                    or type(parser.get("detached_record_count")) is not int
                    or parser.get("detached_record_count") != 0):
                raise RuntimeError("eligible build attempt was not exhaustive")
        elif (row["index"] != 1 or accepted != 2
                or parser.get("outcome") != "retryable-detached-loss"
                or parser.get("exhaustive") is not False
                or type(parser.get("detached_record_count")) is not int
                or parser["detached_record_count"] <= 0
                or row.get("eligible_for_staging") is not False):
            raise RuntimeError("invalid isolated build retry predecessor")
    if accepted == 1 and len(attempts) != 1:
        raise RuntimeError("retry occurred after a clean build trace")
    if accepted == 2 and len(attempts) != 2:
        raise RuntimeError("missing detached-loss retry attempt")
    return accepted


def _build_exit_succeeded(value: object) -> bool:
    return type(value) is int and value == 0


def _require_collection_identity_separation(
    attempts: list[dict[str, object]], accepted_index: int
) -> None:
    if len(attempts) != 2:
        return
    accepted = attempts[accepted_index - 1]
    rejected = attempts[0]
    accepted_root = accepted["roots_after"]["target"]["identity"]
    rejected_root = rejected["roots_after"]["target"]["identity"]
    accepted_binary = accepted["binary"]["fstat"]
    rejected_binary = rejected["binary"]["fstat"]
    if ((accepted_root["device"], accepted_root["inode"])
            == (rejected_root["device"], rejected_root["inode"])
            or (accepted_binary["device"], accepted_binary["inode"])
            == (rejected_binary["device"], rejected_binary["inode"])):
        raise RuntimeError("isolated build retry reused rejected identity")


def _stage_held_accepted_output(
    source: Path, expected: Mapping[str, object], staged: Path
) -> tuple[bytes, os.stat_result, os.stat_result]:
    """Stage only one held no-follow accepted output inode and re-hash it."""

    binary, before = _held_bytes(source)
    if _fstat_row(before) != expected:
        raise RuntimeError("accepted build output inode changed before staging")
    _write_private(staged, binary, 0o500)
    staged_data, staged_info = _held_bytes(staged)
    after = source.stat()
    if (_fstat_row(after) != _fstat_row(before)
            or staged_data != binary
            or stat.S_IMODE(staged_info.st_mode) != 0o500):
        raise RuntimeError("accepted build output changed while staging")
    return binary, before, staged_info


def _run_isolated_build_attempt(
    *, artifacts: Path, index: int, export_root: Path, vendor: Path,
    toolchain: Path, private_toolchain_rows: list[dict[str, object]],
    shared_expected: dict[str, object], cargo_config: bytes,
    external_before: dict[str, dict[str, object]],
    build_tracer: dict[str, object],
) -> tuple[
    dict[str, object], list[dict[str, object]] | None,
    list[dict[str, object]], Path,
]:
    """Run one private collection attempt and retain every raw observation."""

    roots = _collection_attempt_root_paths(artifacts, index)
    private_directory(artifacts / "build-attempts")
    for path in roots.values():
        private_directory(path)
    if any(any(path.iterdir()) for name, path in roots.items() if name != "root"):
        raise RuntimeError("isolated build attempt roots were not empty")
    _write_private(roots["cargo_home"] / "config.toml", cargo_config, 0o400)
    cargo_home_preflight = _tree_manifest(roots["cargo_home"])
    if [row["path"] for row in cargo_home_preflight] != [".", "config.toml"]:
        raise RuntimeError("private Cargo home preflight was not config-only")
    root_rows_before = {
        name: {
            "path": path.relative_to(artifacts).as_posix(),
            "identity": _fstat_row(path.stat()),
        }
        for name, path in roots.items()
    }
    shared_before = _shared_build_input_state(export_root, toolchain, vendor)
    if shared_before != shared_expected:
        raise RuntimeError("shared immutable build inputs changed before attempt")

    private_cargo = toolchain / "bin/cargo"
    private_rustc = toolchain / "bin/rustc"
    environment = {
        "HOME": os.fspath(roots["home"]),
        "PATH": f"{toolchain / 'bin'}:/usr/bin:/bin",
        "CARGO_HOME": os.fspath(roots["cargo_home"]),
        "CARGO_TARGET_DIR": os.fspath(roots["target"]),
        "CARGO_BUILD_JOBS": "1", "CARGO_NET_OFFLINE": "true",
        "CARGO_INCREMENTAL": "0", "RUSTC": os.fspath(private_rustc),
        "RUSTDOC": os.fspath(toolchain / "bin/rustdoc"),
        "CC": "/usr/bin/cc", "AR": "/usr/bin/ar",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "/usr/bin/cc",
        "TMPDIR": os.fspath(roots["tmp"]), "SOURCE_DATE_EPOCH": "0",
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
    }
    command = [
        os.fspath(private_cargo), "build", "--manifest-path",
        os.fspath(export_root / "Cargo.toml"), "--offline", "--locked",
        "-p", "scourge", "--bin", "scourge", "--jobs", "1",
    ]
    trace_path = roots["trace"] / "scourge-build.execve"
    traced_command = [
        STRACE, "-f", "-qq", "-ttt", "-s", "4096",
        f"--inject=execve:delay_exit={BUILD_TRACE_DELAY_EXIT_MILLISECONDS}ms",
        f"--inject=execveat:delay_exit={BUILD_TRACE_DELAY_EXIT_MILLISECONDS}ms",
        "-e", "trace=execve,execveat", "-e", f"signal={BUILD_TRACE_SIGNALS}",
        "-o", os.fspath(trace_path), *command,
    ]
    completed = subprocess.run(
        traced_command, cwd=Path("/"), env=environment,
        stdin=subprocess.DEVNULL, capture_output=True, timeout=1800,
    )
    stdout_path = roots["stdout"] / "scourge-build.stdout"
    stderr_path = roots["stderr"] / "scourge-build.stderr"
    _write_private(stdout_path, completed.stdout)
    _write_private(stderr_path, completed.stderr)
    if completed.returncode != 0:
        raise RuntimeError(
            f"isolated Scourge build attempt {index} failed "
            f"({completed.returncode}): "
            f"{completed.stderr[-4096:].decode(errors='replace')}"
        )
    if _tool_identity(STRACE, ["--version"]) != build_tracer:
        raise RuntimeError("build exec tracer changed during build")
    shared_after = _shared_build_input_state(export_root, toolchain, vendor)
    if shared_after != shared_before:
        raise RuntimeError("shared immutable build inputs changed during attempt")

    if ([path.name for path in roots["trace"].iterdir()]
            != ["scourge-build.execve"]
            or [path.name for path in roots["stdout"].iterdir()]
            != ["scourge-build.stdout"]
            or [path.name for path in roots["stderr"].iterdir()]
            != ["scourge-build.stderr"]):
        raise RuntimeError("isolated build attempt log roots changed")
    trace_data, trace_info = _held_bytes(trace_path)
    trace_bytes = len(trace_data)
    trace_lines = len(trace_data.splitlines())
    if (trace_bytes > MAX_BUILD_EXEC_TRACE_BYTES
            or trace_lines > MAX_BUILD_EXEC_TRACE_LINES):
        raise RuntimeError("build exec trace exceeded its frozen bound")
    parser, successful_records = classify_build_exec_trace(trace_data)

    binary_path = roots["target"] / CARGO_OUTPUT_PATH
    binary, binary_info = _held_bytes(binary_path)
    binary_row = {
        "path": binary_path.relative_to(artifacts).as_posix(),
        "bytes": len(binary), "sha256": hashlib.sha256(binary).hexdigest(),
        "fstat": _fstat_row(binary_info),
    }
    raw_trace = {
        "files": [{
            "path": trace_path.relative_to(artifacts).as_posix(),
            "bytes": trace_bytes, "sha256": hashlib.sha256(trace_data).hexdigest(),
            "fstat": _fstat_row(trace_info),
        }],
        "bytes": trace_bytes, "lines": trace_lines,
        "syscalls": ["execve", "execveat"], "signals": BUILD_TRACE_SIGNALS,
        "delay_exit_milliseconds": BUILD_TRACE_DELAY_EXIT_MILLISECONDS,
        "delay_exit_semantics": "timing-only-no-result-injection",
        "maximum_bytes": MAX_BUILD_EXEC_TRACE_BYTES,
        "maximum_lines": MAX_BUILD_EXEC_TRACE_LINES,
        "maximum_successful_execs": MAX_BUILD_SUCCESSFUL_EXECS,
    }
    build_log = {
        "stdout": {
            "path": stdout_path.relative_to(artifacts).as_posix(),
            "bytes": len(completed.stdout),
            "sha256": hashlib.sha256(completed.stdout).hexdigest(),
        },
        "stderr": {
            "path": stderr_path.relative_to(artifacts).as_posix(),
            "bytes": len(completed.stderr),
            "sha256": hashlib.sha256(completed.stderr).hexdigest(),
        },
        "exit_code": completed.returncode,
    }
    attempt: dict[str, object] = {
        "schema": "scourge.skeleton-build-collection-attempt.v1",
        "index": index,
        "roots_before": root_rows_before,
        "roots_after": {
            name: {
                "path": path.relative_to(artifacts).as_posix(),
                "identity": _fstat_row(path.stat()),
            }
            for name, path in roots.items()
        },
        "shared_inputs": {"pre": shared_before, "post": shared_after},
        "command": _root_neutral_build_command(),
        "traced_command": _root_neutral_traced_build_command(),
        "environment": _root_neutral_build_environment(),
        "raw_trace": raw_trace,
        "parser": parser,
        "build_log": build_log,
        "binary": binary_row,
        "cargo_home": {
            "preflight": cargo_home_preflight,
            "post_build_manifest": _tree_manifest(roots["cargo_home"]),
            "config_sha256": hashlib.sha256(cargo_config).hexdigest(),
        },
        "eligible_for_staging": successful_records is not None,
    }
    if successful_records is None:
        attempt["exec_trace"] = None
        attempt["external_executables"] = None
        return attempt, None, [], roots["target"]

    if len(successful_records) > MAX_BUILD_SUCCESSFUL_EXECS:
        raise RuntimeError("successful build exec count exceeded its frozen bound")
    successful_execs = [str(row["path"]) for row in successful_records]
    if (not successful_records
            or successful_execs[0] != os.fspath(private_cargo)
            or successful_records[0]["delayed"] is not False
            or any(row["delayed"] is not True for row in successful_records[1:])):
        raise RuntimeError("build exec trace did not begin with private Cargo")
    toolchain_files = {
        str(row["path"]): row for row in private_toolchain_rows
        if row["kind"] == "file"
    }
    actual_execs: list[dict[str, object]] = []
    for path in dict.fromkeys(successful_execs):
        candidate = Path(path)
        if candidate.is_relative_to(toolchain):
            relative = candidate.relative_to(toolchain).as_posix()
            row = toolchain_files.get(relative)
            if row is None:
                raise RuntimeError(f"unmanifested private toolchain executable: {path}")
            actual_execs.append({
                "path": f"build-toolchain/{relative}",
                "class": "private-toolchain", "identity": row,
            })
            continue
        if candidate.is_relative_to(roots["target"]):
            data, info = _held_bytes(candidate)
            actual_execs.append({
                "path": candidate.relative_to(artifacts).as_posix(),
                "class": "fresh-target-product",
                "sha256": hashlib.sha256(data).hexdigest(),
                "fstat": _fstat_row(info),
            })
            continue
        before_external = external_before.get(path)
        if before_external is None:
            raise RuntimeError(f"unapproved external build executable: {path}")
        resolved = Path(str(before_external["resolved"]))
        after_external = {
            "requested": before_external["requested"],
            "resolved": before_external["resolved"],
            "sha256": digest(resolved), "fstat": _fstat_row(resolved.stat()),
        }
        if after_external != before_external:
            raise RuntimeError(f"external build executable changed: {path}")
        actual_execs.append({
            "path": path, "class": "root-external",
            "identity_before": before_external,
            "identity_after": after_external,
        })
    exec_trace = {
        "schema": BUILD_EXEC_TRACE_SCHEMA,
        "files": raw_trace["files"], "bytes": trace_bytes,
        "lines": trace_lines, "successful_execs": len(successful_execs),
        "delayed_successful_execs": sum(
            bool(row["delayed"]) for row in successful_records
        ),
        "unique_execs": len(dict.fromkeys(successful_execs)),
        "events_sha256": hashlib.sha256(compact(successful_records)).hexdigest(),
        "syscalls": ["execve", "execveat"], "signals": BUILD_TRACE_SIGNALS,
        "delay_exit_milliseconds": BUILD_TRACE_DELAY_EXIT_MILLISECONDS,
        "delay_exit_semantics": "timing-only-no-result-injection",
        "detached_records": "refused",
        "successful_execveat": "refused",
        "maximum_bytes": MAX_BUILD_EXEC_TRACE_BYTES,
        "maximum_lines": MAX_BUILD_EXEC_TRACE_LINES,
        "maximum_successful_execs": MAX_BUILD_SUCCESSFUL_EXECS,
    }
    attempt["exec_trace"] = exec_trace
    attempt["external_executables"] = actual_execs
    return attempt, successful_records, actual_execs, roots["target"]


def isolated_scourge_build(
    args, artifacts: Path, tools: Path, bootstrap: dict[str, object]
) -> tuple[dict[str, object], str]:
    """Build from committed source, lock-checked archives and a private toolchain."""

    source_repo = Path(args.source_repo)
    commit = str(bootstrap["git_commit"])
    tree = str(bootstrap["git_tree"])
    control = artifacts / "control"
    export_root = artifacts / "build-source"
    vendor = artifacts / "build-vendor"
    archive_root = artifacts / "build-crate-archives"
    toolchain = artifacts / "build-toolchain"
    for path in (export_root, vendor, archive_root, toolchain):
        private_directory(path)
    if any(any(path.iterdir()) for path in (
        export_root, vendor, archive_root, toolchain,
    )):
        raise RuntimeError("isolated build roots were not empty")

    archive = _git(source_repo, "archive", "--format=tar", commit)
    archive_path = control / "scourge-source.tar"
    _write_private(archive_path, archive)
    export_rows: list[dict[str, object]] = []
    with tarfile.open(archive_path, "r:") as bundle:
        members = bundle.getmembers()
        for member in members:
            path = Path(member.name)
            if (path.is_absolute() or ".." in path.parts
                    or not (member.isdir() or member.isfile())):
                raise RuntimeError(f"unsafe committed archive member: {member.name}")
            destination = export_root / path
            if member.isdir():
                destination.mkdir(parents=True, exist_ok=True, mode=0o700)
                destination.chmod(0o700)
                continue
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            for parent in (destination.parent, *destination.parents):
                if parent == export_root.parent:
                    break
                if parent.is_relative_to(export_root):
                    parent.chmod(0o700)
            extracted = bundle.extractfile(member)
            if extracted is None:
                raise RuntimeError(f"missing committed archive data: {member.name}")
            data = extracted.read()
            _write_private(destination, data, 0o500 if member.mode & 0o111 else 0o400)
            export_rows.append({
                "path": path.as_posix(), "mode": f"{member.mode & 0o7777:04o}",
                "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            })
    export_rows.sort(key=lambda row: str(row["path"]))
    if not export_rows:
        raise RuntimeError("empty committed source export")
    cargo_inputs = [
        row for row in export_rows
        if row["path"] == "Cargo.lock" or str(row["path"]).endswith("Cargo.toml")
    ]
    if not cargo_inputs or cargo_inputs[0]["path"] != "Cargo.lock":
        raise RuntimeError("committed Cargo inputs missing")

    vendor_full = _vendor_locked_archives(
        export_root / "Cargo.lock", CARGO_REGISTRY_CACHE, vendor, archive_root
    )

    source_toolchain_rows, private_toolchain_rows = _copy_toolchain(
        RUST_TOOLCHAIN, toolchain
    )

    cargo_config = (
        "[source.crates-io]\nreplace-with = \"vendored-sources\"\n"
        "[source.vendored-sources]\ndirectory = "
        + json.dumps(os.fspath(vendor))
        + "\n[net]\noffline = true\n"
    ).encode("utf-8")
    for shared_root in (export_root, vendor, toolchain):
        _freeze_shared_build_tree(shared_root)
    # Capture executable identities only after the final chmod sweep.  chmod
    # changes ctime even when it reapplies the same mode; a pre-freeze fstat
    # would make the otherwise immutable v4 receipt unverifiable immediately.
    version_environment = {
        "HOME": "/", "CARGO_HOME": "/",
        "PATH": f"{toolchain / 'bin'}:/usr/bin:/bin", "LC_ALL": "C", "LANG": "C",
    }
    tool_versions = {}
    for name in ("cargo", "rustc"):
        executable = toolchain / f"bin/{name}"
        result = subprocess.run(
            [executable, "-Vv"], check=True, stdin=subprocess.DEVNULL,
            capture_output=True, env=version_environment,
        )
        tool_versions[name] = {
            "path": f"build-toolchain/bin/{name}",
            "sha256": digest(executable), "fstat": _fstat_row(executable.stat()),
            "argv": [f"<private-toolchain>/bin/{name}", "-Vv"],
            "stdout": result.stdout.decode("utf-8", errors="strict"),
            "stderr": result.stderr.decode("utf-8", errors="strict"),
        }
    vendor_private_rows = _tree_manifest(vendor)
    vendor_full["private_manifest"] = vendor_private_rows
    vendor_full["private_manifest_sha256"] = hashlib.sha256(
        compact(vendor_private_rows)
    ).hexdigest()
    private_toolchain_rows = _tree_manifest(toolchain)
    vendor_bytes = compact(vendor_full)
    vendor_manifest_path = control / "cargo-vendor-manifest.json"
    _write_private(vendor_manifest_path, vendor_bytes + b"\n")
    toolchain_full = {
        "source": source_toolchain_rows,
        "private": private_toolchain_rows,
    }
    toolchain_bytes = compact(toolchain_full)
    toolchain_manifest_path = control / "rust-toolchain-manifest.json"
    _write_private(toolchain_manifest_path, toolchain_bytes + b"\n")
    shared_expected = _shared_build_input_state(export_root, toolchain, vendor)
    external_before = _external_tool_candidates()
    build_tracer = _tool_identity(STRACE, ["--version"])
    if Path("/.cargo").exists():
        raise RuntimeError("root Cargo configuration search path is not empty")
    attempts: list[dict[str, object]] = []
    accepted_records = None
    actual_execs: list[dict[str, object]] = []
    accepted_target = None
    for index in range(1, MAX_ISOLATED_BUILD_ATTEMPTS + 1):
        attempt, records, attempt_execs, target = _run_isolated_build_attempt(
            artifacts=artifacts, index=index, export_root=export_root,
            vendor=vendor, toolchain=toolchain,
            private_toolchain_rows=private_toolchain_rows,
            shared_expected=shared_expected, cargo_config=cargo_config,
            external_before=external_before, build_tracer=build_tracer,
        )
        attempts.append(attempt)
        if attempt["eligible_for_staging"] is True:
            accepted_records = records
            actual_execs = attempt_execs
            accepted_target = target
            break
        if (index != 1
                or attempt["parser"]["outcome"] != "retryable-detached-loss"):
            raise RuntimeError("isolated build trace loss is not retryable")
    accepted_index = _select_accepted_collection_attempt(attempts)
    if accepted_records is None or accepted_target is None:
        raise RuntimeError("second isolated build trace was not exhaustive")
    accepted_attempt = attempts[accepted_index - 1]
    _require_collection_identity_separation(attempts, accepted_index)

    dealias_receipt = dealias_cargo_scourge_output(accepted_target)
    if (dealias_receipt["pre"]["primary"]
            != accepted_attempt["binary"]["fstat"]):
        raise RuntimeError("accepted build output changed before de-alias")
    output = accepted_target / CARGO_OUTPUT_PATH
    staged = tools / "scourge"
    binary, before, staged_info = _stage_held_accepted_output(
        output, dealias_receipt["post"]["primary"], staged
    )
    after = output.stat()
    binary_sha256 = hashlib.sha256(binary).hexdigest()
    if digest(staged) != binary_sha256:
        raise RuntimeError("isolated Scourge staged copy changed")

    receipt = {
        "schema": "scourge.skeleton-scourge-build.v4",
        "git_commit": commit, "git_tree": tree,
        "source_archive": {
            "path": "control/scourge-source.tar", "bytes": len(archive),
            "sha256": hashlib.sha256(archive).hexdigest(),
        },
        "export_manifest": {
            "files": export_rows,
            "sha256": hashlib.sha256(compact(export_rows)).hexdigest(),
        },
        "cargo_inputs": cargo_inputs,
        "vendor": {
            "manifest": {"path": "control/cargo-vendor-manifest.json",
                         "bytes": len(vendor_bytes) + 1,
                         "sha256": hashlib.sha256(vendor_bytes + b"\n").hexdigest()},
            "archive_count": len(vendor_full["archives"]),
            "file_count": len(vendor_full["files"]),
            "lock_sha256": vendor_full["lock_sha256"],
            "private_manifest_sha256": vendor_full["private_manifest_sha256"],
        },
        "toolchain": {
            "manifest": {"path": "control/rust-toolchain-manifest.json",
                         "bytes": len(toolchain_bytes) + 1,
                         "sha256": hashlib.sha256(toolchain_bytes + b"\n").hexdigest()},
            "source": "rustup-toolchain-1.100.0-x86_64-unknown-linux-gnu",
            "source_path": os.fspath(RUST_TOOLCHAIN),
            "source_file_count": sum(row["kind"] == "file" for row in source_toolchain_rows),
            "private_manifest_sha256": hashlib.sha256(
                compact(private_toolchain_rows)
            ).hexdigest(),
            "versions": tool_versions,
        },
        "shared_immutable_inputs": shared_expected,
        "maximum_collection_attempts": MAX_ISOLATED_BUILD_ATTEMPTS,
        "collection_attempts": attempts,
        "accepted_collection_attempt_index": accepted_index,
        "external_executables": actual_execs,
        "cargo_output_dealias": dealias_receipt,
        "build_tracer": build_tracer,
        "exec_trace": accepted_attempt["exec_trace"],
        "cargo_home": accepted_attempt["cargo_home"],
        "command": _root_neutral_build_command(),
        "traced_command": _root_neutral_traced_build_command(),
        "environment": _root_neutral_build_environment(),
        "offline": True, "locked": True, "incremental": False,
        "wrapper": None, "target_preflight_empty": True,
        "working_directory": "/", "root_cargo_config_absent": True,
        "build_log": accepted_attempt["build_log"],
        "output": {
            "collection_attempt_index": accepted_index,
            "source_path": output.relative_to(artifacts).as_posix(),
            "source_fstat_before": _fstat_row(before),
            "source_fstat_after": _fstat_row(after),
            "sha256": binary_sha256, "bytes": len(binary),
            "staged_path": "tools/scourge",
            "staged_fstat": _fstat_row(staged_info),
        },
    }
    receipt_sha256 = build_receipt_sha256(receipt)
    _write_private(control / "scourge-build.json", compact(receipt) + b"\n")
    return receipt, receipt_sha256


def verify_build_exec_trace(
    artifacts: Path, trace_receipt: Mapping[str, object],
    *, expected_delay_exit_milliseconds: int = BUILD_TRACE_DELAY_EXIT_MILLISECONDS,
) -> list[dict[str, object]] | None:
    """Reparse raw trace bytes and reject any receipt projection drift."""

    try:
        files = trace_receipt["files"]
        if not isinstance(files, list) or len(files) != 1:
            return None
        records: list[dict[str, object]] = []
        byte_count = 0
        line_count = 0
        for row in files:
            if not isinstance(row, dict):
                return None
            data = (artifacts / str(row["path"])).read_bytes()
            if (len(data) != row["bytes"]
                    or hashlib.sha256(data).hexdigest() != row["sha256"]):
                return None
            byte_count += len(data)
            line_count += len(data.splitlines())
            records.extend(parse_build_exec_trace(data))
        paths = [str(row["path"]) for row in records]
        integer_fields = (
            "bytes", "lines", "successful_execs", "delayed_successful_execs",
            "unique_execs", "delay_exit_milliseconds", "maximum_bytes",
            "maximum_lines", "maximum_successful_execs",
        )
        if (any(type(trace_receipt.get(field)) is not int
                for field in integer_fields)
                or trace_receipt.get("schema") != BUILD_EXEC_TRACE_SCHEMA
                or byte_count != trace_receipt["bytes"]
                or line_count != trace_receipt["lines"]
                or len(paths) != trace_receipt["successful_execs"]
                or sum(bool(row["delayed"]) for row in records)
                != trace_receipt["delayed_successful_execs"]
                or not records or records[0]["delayed"] is not False
                or any(row["delayed"] is not True for row in records[1:])
                or len(dict.fromkeys(paths)) != trace_receipt["unique_execs"]
                or hashlib.sha256(compact(records)).hexdigest()
                != trace_receipt["events_sha256"]
                or trace_receipt["syscalls"] != ["execve", "execveat"]
                or trace_receipt["signals"] != BUILD_TRACE_SIGNALS
                or trace_receipt["delay_exit_milliseconds"]
                != expected_delay_exit_milliseconds
                or trace_receipt["delay_exit_semantics"]
                != "timing-only-no-result-injection"
                or trace_receipt["detached_records"] != "refused"
                or trace_receipt["successful_execveat"] != "refused"
                or trace_receipt["maximum_bytes"] != MAX_BUILD_EXEC_TRACE_BYTES
                or trace_receipt["maximum_lines"] != MAX_BUILD_EXEC_TRACE_LINES
                or trace_receipt["maximum_successful_execs"]
                != MAX_BUILD_SUCCESSFUL_EXECS
                or byte_count > MAX_BUILD_EXEC_TRACE_BYTES
                or line_count > MAX_BUILD_EXEC_TRACE_LINES
                or len(paths) > MAX_BUILD_SUCCESSFUL_EXECS):
            return None
        return records
    except (KeyError, OSError, RuntimeError, TypeError, ValueError):
        return None


def _directory_stable_identity(row: Mapping[str, object]) -> tuple[object, ...]:
    return tuple(row.get(field) for field in (
        "device", "inode", "mode", "owner_uid", "owner_gid",
    ))


def verify_build_collection_attempts(
    artifacts: Path, receipt: Mapping[str, object]
) -> tuple[dict[str, object], list[dict[str, object]], Path] | None:
    """Reparse every raw attempt and reject any accepted/rejected mixing."""

    try:
        attempts = receipt["collection_attempts"]
        if (not isinstance(attempts, list)
                or type(receipt.get("maximum_collection_attempts")) is not int
                or receipt.get("maximum_collection_attempts")
                != MAX_ISOLATED_BUILD_ATTEMPTS):
            return None
        accepted_index = _select_accepted_collection_attempt(attempts)
        if (type(receipt.get("accepted_collection_attempt_index")) is not int
                or receipt.get("accepted_collection_attempt_index")
                != accepted_index):
            return None
        expected_attempt_fields = {
            "schema", "index", "roots_before", "roots_after", "shared_inputs",
            "command", "traced_command", "environment", "raw_trace", "parser",
            "build_log", "binary", "cargo_home", "eligible_for_staging",
            "exec_trace", "external_executables",
        }
        expected_root_names = {
            "root", "target", "home", "cargo_home", "tmp", "trace",
            "stdout", "stderr",
        }
        shared_expected = receipt["shared_immutable_inputs"]
        if (not isinstance(shared_expected, dict)
                or set(shared_expected) != {"source", "toolchain", "vendor"}
                or _shared_build_input_state(
                    artifacts / "build-source",
                    artifacts / "build-toolchain",
                    artifacts / "build-vendor",
                ) != shared_expected):
            return None
        all_root_identities: set[tuple[object, object]] = set()
        accepted_records = None
        accepted_target = None
        accepted_attempt = None
        dealias = receipt["cargo_output_dealias"]
        for attempt in attempts:
            if (not isinstance(attempt, dict)
                    or set(attempt) != expected_attempt_fields
                    or attempt.get("schema")
                    != "scourge.skeleton-build-collection-attempt.v1"):
                return None
            index = attempt["index"]
            if type(index) is not int:
                return None
            expected_roots = _collection_attempt_root_paths(artifacts, index)
            roots_before = attempt["roots_before"]
            roots_after = attempt["roots_after"]
            if (not isinstance(roots_before, dict)
                    or not isinstance(roots_after, dict)
                    or set(roots_before) != expected_root_names
                    or set(roots_after) != expected_root_names):
                return None
            for name in sorted(expected_root_names):
                expected_path = expected_roots[name]
                relative = expected_path.relative_to(artifacts).as_posix()
                before = roots_before[name]
                after = roots_after[name]
                actual = expected_path.stat()
                identity = (actual.st_dev, actual.st_ino)
                if (not isinstance(before, dict) or not isinstance(after, dict)
                        or before.get("path") != relative
                        or after.get("path") != relative
                        or not isinstance(before.get("identity"), dict)
                        or not isinstance(after.get("identity"), dict)
                        or _directory_stable_identity(before["identity"])
                        != _directory_stable_identity(after["identity"])
                        or _fstat_row(actual) != after["identity"]
                        or not stat.S_ISDIR(actual.st_mode)
                        or stat.S_IMODE(actual.st_mode) != 0o700
                        or actual.st_uid != os.geteuid()
                        or actual.st_gid != os.getegid()
                        or expected_path.resolve(strict=True) != expected_path
                        or identity in all_root_identities):
                    return None
                all_root_identities.add(identity)
            if (attempt.get("shared_inputs")
                    != {"pre": shared_expected, "post": shared_expected}
                    or attempt.get("command") != _root_neutral_build_command()
                    or attempt.get("traced_command")
                    != _root_neutral_traced_build_command()
                    or attempt.get("environment")
                    != _root_neutral_build_environment()):
                return None
            raw_trace = attempt["raw_trace"]
            files = raw_trace.get("files") if isinstance(raw_trace, dict) else None
            if not isinstance(files, list) or len(files) != 1:
                return None
            raw_row = files[0]
            if not isinstance(raw_row, dict) or set(raw_row) != {
                "path", "bytes", "sha256", "fstat",
            }:
                return None
            expected_trace_path = (
                expected_roots["trace"] / "scourge-build.execve"
            ).relative_to(artifacts).as_posix()
            if (raw_row.get("path") != expected_trace_path
                    or type(raw_row.get("bytes")) is not int):
                return None
            trace_path = artifacts / str(raw_row["path"])
            trace_data, trace_info = _held_bytes(trace_path)
            if (len(trace_data) != raw_row["bytes"]
                    or hashlib.sha256(trace_data).hexdigest() != raw_row["sha256"]
                    or _fstat_row(trace_info) != raw_row["fstat"]
                    or type(raw_trace.get("bytes")) is not int
                    or raw_trace.get("bytes") != len(trace_data)
                    or type(raw_trace.get("lines")) is not int
                    or raw_trace.get("lines") != len(trace_data.splitlines())
                    or len(trace_data) > MAX_BUILD_EXEC_TRACE_BYTES
                    or len(trace_data.splitlines()) > MAX_BUILD_EXEC_TRACE_LINES
                    or raw_trace.get("syscalls") != ["execve", "execveat"]
                    or raw_trace.get("signals") != BUILD_TRACE_SIGNALS
                    or type(raw_trace.get("delay_exit_milliseconds")) is not int
                    or raw_trace.get("delay_exit_milliseconds")
                    != BUILD_TRACE_DELAY_EXIT_MILLISECONDS
                    or raw_trace.get("delay_exit_semantics")
                    != "timing-only-no-result-injection"
                    or raw_trace.get("maximum_bytes") != MAX_BUILD_EXEC_TRACE_BYTES
                    or raw_trace.get("maximum_lines") != MAX_BUILD_EXEC_TRACE_LINES
                    or raw_trace.get("maximum_successful_execs")
                    != MAX_BUILD_SUCCESSFUL_EXECS):
                return None
            classification, records = classify_build_exec_trace(trace_data)
            if classification != attempt["parser"]:
                return None
            for stream in ("stdout", "stderr"):
                row = attempt["build_log"][stream]
                expected_log_path = (
                    expected_roots[stream] / f"scourge-build.{stream}"
                ).relative_to(artifacts).as_posix()
                if (not isinstance(row, dict)
                        or row.get("path") != expected_log_path
                        or type(row.get("bytes")) is not int):
                    return None
                data, info = _held_bytes(artifacts / str(row["path"]))
                if (len(data) != row["bytes"]
                        or hashlib.sha256(data).hexdigest() != row["sha256"]
                        or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600
                        or info.st_nlink != 1):
                    return None
            if not _build_exit_succeeded(
                attempt["build_log"].get("exit_code")
            ):
                return None
            binary = attempt["binary"]
            expected_binary_path = (
                expected_roots["target"] / CARGO_OUTPUT_PATH
            ).relative_to(artifacts).as_posix()
            if (not isinstance(binary, dict)
                    or set(binary) != {"path", "bytes", "sha256", "fstat"}
                    or binary.get("path") != expected_binary_path
                    or type(binary.get("bytes")) is not int):
                return None
            if index == accepted_index:
                if (records is None or attempt["eligible_for_staging"] is not True
                        or not isinstance(attempt["exec_trace"], dict)
                        or attempt["exec_trace"].get("files")
                        != raw_trace["files"]
                        or verify_build_exec_trace(
                            artifacts, attempt["exec_trace"]
                        ) != records
                        or binary["fstat"] != dealias["pre"]["primary"]
                        or binary["bytes"] != dealias["bytes"]
                        or binary["sha256"] != dealias["sha256"]):
                    return None
                accepted_attempt = attempt
                accepted_records = records
                accepted_target = expected_roots["target"]
            else:
                binary_data, binary_info = _held_bytes(
                    artifacts / str(binary["path"])
                )
                if (records is not None
                        or attempt["eligible_for_staging"] is not False
                        or attempt["exec_trace"] is not None
                        or attempt["external_executables"] is not None
                        or len(binary_data) != binary["bytes"]
                        or hashlib.sha256(binary_data).hexdigest()
                        != binary["sha256"]
                        or _fstat_row(binary_info) != binary["fstat"]):
                    return None
            cargo_home = attempt["cargo_home"]
            config = expected_roots["cargo_home"] / "config.toml"
            expected_config = (
                "[source.crates-io]\nreplace-with = \"vendored-sources\"\n"
                "[source.vendored-sources]\ndirectory = "
                + json.dumps(os.fspath(artifacts / "build-vendor"))
                + "\n[net]\noffline = true\n"
            ).encode("utf-8")
            expected_preflight = [
                {"path": ".", "kind": "directory", "mode": "0700"},
                {
                    "path": "config.toml", "kind": "file", "mode": "0400",
                    "bytes": len(expected_config),
                    "sha256": hashlib.sha256(expected_config).hexdigest(),
                },
            ]
            if (cargo_home.get("preflight") != expected_preflight
                    or cargo_home.get("config_sha256")
                    != hashlib.sha256(expected_config).hexdigest()
                    or config.read_bytes() != expected_config
                    or cargo_home.get("post_build_manifest")
                    != _tree_manifest(expected_roots["cargo_home"])):
                return None
        if accepted_attempt is None or accepted_records is None or accepted_target is None:
            return None
        if (receipt.get("exec_trace") != accepted_attempt["exec_trace"]
                or receipt.get("external_executables")
                != accepted_attempt["external_executables"]
                or receipt.get("build_log") != accepted_attempt["build_log"]
                or receipt.get("cargo_home") != accepted_attempt["cargo_home"]
                or receipt.get("command") != accepted_attempt["command"]
                or receipt.get("traced_command") != accepted_attempt["traced_command"]
                or receipt.get("environment") != accepted_attempt["environment"]
                or receipt.get("output", {}).get("collection_attempt_index")
                != accepted_index
                or type(receipt.get("output", {}).get(
                    "collection_attempt_index"
                )) is not int
                or receipt.get("output", {}).get("source_path")
                != (accepted_target / CARGO_OUTPUT_PATH).relative_to(
                    artifacts
                ).as_posix()
                or receipt.get("output", {}).get("staged_path")
                != "tools/scourge"):
            return None
        _require_collection_identity_separation(attempts, accepted_index)
        return accepted_attempt, accepted_records, accepted_target
    except (KeyError, OSError, RuntimeError, TypeError, ValueError):
        return None


def _verify_retained_toolchain_contract(
    artifacts: Path,
    receipt: Mapping[str, object],
    manifest: Mapping[str, object],
    private_rows: list[dict[str, object]],
    *,
    exact_v54_prefreeze_versions: bool = False,
) -> bool:
    """Authenticate the source-to-private transform and retained version rows."""

    try:
        source_rows = manifest["source"]
        manifested_private = manifest["private"]
        if (not isinstance(source_rows, list)
                or not isinstance(manifested_private, list)
                or manifested_private != private_rows
                or receipt.get("source")
                != "rustup-toolchain-1.100.0-x86_64-unknown-linux-gnu"
                or receipt.get("source_path") != os.fspath(RUST_TOOLCHAIN)
                or type(receipt.get("source_file_count")) is not int
                or receipt.get("source_file_count")
                != sum(row.get("kind") == "file" for row in source_rows)):
            return False
        transformed = []
        for row in source_rows:
            if not isinstance(row, dict):
                return False
            kind = row.get("kind")
            if kind == "directory":
                if set(row) != {"path", "kind", "mode"}:
                    return False
                transformed.append({
                    "path": row["path"], "kind": "directory", "mode": "0500",
                })
            elif kind == "file":
                if set(row) != {"path", "kind", "mode", "bytes", "sha256"}:
                    return False
                source_mode = int(str(row["mode"]), 8)
                transformed.append({
                    "path": row["path"], "kind": "file",
                    "mode": "0500" if source_mode & 0o111 else "0400",
                    "bytes": row["bytes"], "sha256": row["sha256"],
                })
            else:
                return False
        if transformed != manifested_private:
            return False

        versions = receipt.get("versions")
        if not isinstance(versions, dict) or set(versions) != {"cargo", "rustc"}:
            return False
        environment = {
            "HOME": "/", "CARGO_HOME": "/",
            "PATH": f"{artifacts / 'build-toolchain/bin'}:/usr/bin:/bin",
            "LC_ALL": "C", "LANG": "C",
        }
        actual_versions = {}
        for name in ("cargo", "rustc"):
            executable = artifacts / f"build-toolchain/bin/{name}"
            data, info = _held_bytes(executable)
            completed = subprocess.run(
                [executable, "-Vv"], check=True, stdin=subprocess.DEVNULL,
                capture_output=True, env=environment, timeout=30,
            )
            actual_versions[name] = {
                "path": f"build-toolchain/bin/{name}",
                "sha256": hashlib.sha256(data).hexdigest(),
                "fstat": _fstat_row(info),
                "argv": [f"<private-toolchain>/bin/{name}", "-Vv"],
                "stdout": completed.stdout.decode("utf-8", errors="strict"),
                "stderr": completed.stderr.decode("utf-8", errors="strict"),
            }
        if versions == actual_versions:
            return True
        if not exact_v54_prefreeze_versions:
            return False
        # v54 captured the version fstats immediately before the final shared
        # tree chmod sweep.  That sweep re-applied mode 0500 and changed only
        # ctime.  Admit this one immutable receipt by pinning both sides of the
        # transition while independently authenticating every stable field and
        # the exact version command output above.
        for name in ("cargo", "rustc"):
            expected = versions.get(name)
            actual = actual_versions[name]
            if not isinstance(expected, dict):
                return False
            expected_fstat = expected.get("fstat")
            actual_fstat = actual.get("fstat")
            if (not isinstance(expected_fstat, dict)
                    or not isinstance(actual_fstat, dict)):
                return False
            before_ctime, after_ctime = V54_TOOLCHAIN_VERSION_CTIMES[name]
            if (expected_fstat.get("ctime_ns") != before_ctime
                    or actual_fstat.get("ctime_ns") != after_ctime
                    or not before_ctime < after_ctime):
                return False
            expected_stable = dict(expected_fstat)
            actual_stable = dict(actual_fstat)
            expected_stable.pop("ctime_ns", None)
            actual_stable.pop("ctime_ns", None)
            expected_row = dict(expected)
            actual_row = dict(actual)
            expected_row.pop("fstat", None)
            actual_row.pop("fstat", None)
            if (expected_stable != actual_stable
                    or expected_row != actual_row
                    or actual_fstat.get("mode") != "0500"
                    or actual_fstat.get("owner_uid") != os.geteuid()
                    or actual_fstat.get("owner_gid") != os.getegid()
                    or actual_fstat.get("link_count") != 1):
                return False
        return True
    except (KeyError, OSError, subprocess.SubprocessError, TypeError, ValueError,
            UnicodeDecodeError):
        return False


def verify_scourge_build(
    artifacts: Path, receipt: dict[str, object], expected_sha256: str,
    *,
    allow_exact_v54_prefreeze_versions: bool = False,
) -> bool:
    """Independently reopen and recompute every retained build authority."""

    try:
        if build_receipt_sha256(receipt) != expected_sha256:
            return False
        if (allow_exact_v54_prefreeze_versions
                and expected_sha256 != V54_BUILD_RECEIPT_DOMAIN_SHA256):
            return False
        stored = json.loads((artifacts / "control/scourge-build.json").read_bytes())
        if stored != receipt:
            return False
        receipt_schema = receipt.get("schema")
        archive_row = receipt["source_archive"]
        archive_path = artifacts / str(archive_row["path"])
        archive = archive_path.read_bytes()
        if (len(archive) != archive_row["bytes"]
                or hashlib.sha256(archive).hexdigest() != archive_row["sha256"]):
            return False
        rows: list[dict[str, object]] = []
        private_source_directories = {"."}
        private_source_files: list[dict[str, object]] = []
        lock_payload = None
        with tarfile.open(archive_path, "r:") as bundle:
            for member in bundle.getmembers():
                if member.isdir():
                    private_source_directories.add(Path(member.name).as_posix())
                    continue
                if not member.isfile():
                    return False
                stream = bundle.extractfile(member)
                if stream is None:
                    return False
                data = stream.read()
                if member.name == "Cargo.lock":
                    lock_payload = data
                rows.append({
                    "path": member.name, "mode": f"{member.mode & 0o7777:04o}",
                    "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                })
                path = Path(member.name)
                private_source_directories.update(
                    parent.as_posix() for parent in path.parents
                    if parent.as_posix() not in {"", "."}
                )
                private_source_files.append({
                    "path": member.name, "kind": "file",
                    "mode": "0500" if member.mode & 0o111 else "0400",
                    "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                })
        rows.sort(key=lambda row: str(row["path"]))
        export = receipt["export_manifest"]
        if (rows != export["files"]
                or hashlib.sha256(compact(rows)).hexdigest() != export["sha256"]):
            return False
        cargo_inputs = [
            row for row in rows
            if row["path"] == "Cargo.lock" or str(row["path"]).endswith("Cargo.toml")
        ]
        if cargo_inputs != receipt["cargo_inputs"]:
            return False
        if receipt_schema == "scourge.skeleton-scourge-build.v4":
            expected_private_source = {
                row["path"]: row for row in [
                    *(
                        {"path": path, "kind": "directory", "mode": "0500"}
                        for path in private_source_directories
                    ),
                    *private_source_files,
                ]
            }
            actual_private_source_rows = _tree_manifest(
                artifacts / "build-source"
            )
            actual_private_source = {
                row["path"]: row for row in actual_private_source_rows
            }
            if (len(actual_private_source) != len(actual_private_source_rows)
                    or actual_private_source != expected_private_source):
                return False
        vendor_ref = receipt["vendor"]["manifest"]
        vendor_data = (artifacts / str(vendor_ref["path"])).read_bytes()
        if (len(vendor_data) != vendor_ref["bytes"]
                or hashlib.sha256(vendor_data).hexdigest() != vendor_ref["sha256"]):
            return False
        vendor_full = json.loads(vendor_data)
        if (len(vendor_full["archives"]) != receipt["vendor"]["archive_count"]
                or len(vendor_full["files"]) != receipt["vendor"]["file_count"]
                or vendor_full["lock_sha256"] != receipt["vendor"]["lock_sha256"]
                or vendor_full["private_manifest_sha256"]
                != receipt["vendor"]["private_manifest_sha256"]
                or _tree_manifest(artifacts / "build-vendor")
                != vendor_full["private_manifest"]):
            return False
        if lock_payload is None:
            return False
        locked_registry = {
            (str(row["name"]), str(row["version"])): str(row["checksum"])
            for row in tomllib.loads(lock_payload.decode("utf-8")).get("package", [])
            if str(row.get("source", "")).startswith("registry+")
        }
        manifested_registry = {
            (str(row["name"]), str(row["version"])): str(row["lock_checksum"])
            for row in vendor_full["archives"]
        }
        if (manifested_registry != locked_registry
                or hashlib.sha256(compact(vendor_full["files"])).hexdigest()
                != vendor_full["files_sha256"]):
            return False
        for archive in vendor_full["archives"]:
            retained_archive = artifacts / str(archive["retained_path"])
            data, retained_info = _held_bytes(retained_archive)
            if (len(data) != archive["archive_bytes"]
                    or hashlib.sha256(data).hexdigest() != archive["lock_checksum"]
                    or archive["archive_sha256"] != archive["lock_checksum"]
                    or retained_info.st_uid != os.geteuid()
                    or stat.S_IMODE(retained_info.st_mode) != 0o400
                    or retained_info.st_nlink != 1):
                return False

        toolchain_ref = receipt["toolchain"]["manifest"]
        toolchain_data = (artifacts / str(toolchain_ref["path"])).read_bytes()
        if (len(toolchain_data) != toolchain_ref["bytes"]
                or hashlib.sha256(toolchain_data).hexdigest() != toolchain_ref["sha256"]):
            return False
        toolchain_full = json.loads(toolchain_data)
        private_toolchain = _tree_manifest(artifacts / "build-toolchain")
        if (private_toolchain != toolchain_full["private"]
                or hashlib.sha256(compact(private_toolchain)).hexdigest()
                != receipt["toolchain"]["private_manifest_sha256"]
                or not _verify_retained_toolchain_contract(
                    artifacts, receipt["toolchain"], toolchain_full,
                    private_toolchain,
                    exact_v54_prefreeze_versions=(
                        allow_exact_v54_prefreeze_versions
                        and expected_sha256 == V54_BUILD_RECEIPT_DOMAIN_SHA256
                        and receipt_schema == "scourge.skeleton-scourge-build.v4"
                    ),
                )):
            return False
        if (_tool_identity(STRACE, ["--version"]) != receipt["build_tracer"]
                or receipt["toolchain"]["source_path"] != os.fspath(RUST_TOOLCHAIN)):
            return False

        schema = receipt.get("schema")
        v3_delay_exit_milliseconds = None
        if schema == "scourge.skeleton-scourge-build.v4":
            collection = verify_build_collection_attempts(artifacts, receipt)
            if collection is None:
                return False
            _accepted_attempt, traced_records, accepted_target = collection
            if not verify_cargo_output_dealias(
                accepted_target, receipt["cargo_output_dealias"]
            ):
                return False
        elif schema == "scourge.skeleton-scourge-build.v3":
            v3_delay_exit_milliseconds = _v3_build_trace_delay_milliseconds(
                receipt, expected_sha256
            )
            if v3_delay_exit_milliseconds is None:
                return False
            cargo_config = (
                "[source.crates-io]\nreplace-with = \"vendored-sources\"\n"
                "[source.vendored-sources]\ndirectory = "
                + json.dumps(os.fspath(artifacts / "build-vendor"))
                + "\n[net]\noffline = true\n"
            ).encode("utf-8")
            if (hashlib.sha256(cargo_config).hexdigest()
                    != receipt["cargo_home"]["config_sha256"]
                    or (artifacts / "build-cargo-home/config.toml").read_bytes()
                    != cargo_config
                    or not verify_cargo_output_dealias(
                        artifacts / "build-target",
                        receipt["cargo_output_dealias"],
                    )):
                return False
            traced_records = verify_build_exec_trace(
                artifacts, receipt["exec_trace"],
                expected_delay_exit_milliseconds=v3_delay_exit_milliseconds,
            )
            accepted_target = artifacts / "build-target"
            if traced_records is None:
                return False
        else:
            return False
        traced_paths = [str(row["path"]) for row in traced_records]
        private_files = {str(row["path"]): row for row in private_toolchain
                         if row["kind"] == "file"}
        for row in receipt["external_executables"]:
            path = str(row["path"])
            if row["class"] == "private-toolchain":
                relative = path.removeprefix("build-toolchain/")
                if private_files.get(relative) != row["identity"]:
                    return False
            elif row["class"] == "fresh-target-product":
                executable = artifacts / path
                data, info = _held_bytes(executable)
                if (hashlib.sha256(data).hexdigest() != row["sha256"]
                        or _fstat_row(info) != row["fstat"]):
                    return False
            elif row["class"] == "root-external":
                before = row["identity_before"]
                resolved = Path(str(before["resolved"]))
                actual = {"requested": before["requested"], "resolved": before["resolved"],
                          "sha256": digest(resolved), "fstat": _fstat_row(resolved.stat())}
                if actual != before or row["identity_after"] != before:
                    return False
            else:
                return False
        normalized_paths = []
        for path in dict.fromkeys(traced_paths):
            candidate = Path(path)
            if candidate.is_relative_to(artifacts / "build-toolchain"):
                normalized_paths.append(
                    "build-toolchain/"
                    + candidate.relative_to(artifacts / "build-toolchain").as_posix()
                )
            elif candidate.is_relative_to(accepted_target):
                normalized_paths.append(
                    (candidate.relative_to(artifacts).as_posix()
                     if schema == "scourge.skeleton-scourge-build.v4"
                     else "build-target/"
                     + candidate.relative_to(accepted_target).as_posix())
                )
            else:
                normalized_paths.append(path)
        if normalized_paths != [str(row["path"]) for row in receipt["external_executables"]]:
            return False
        for stream in ("stdout", "stderr"):
            row = receipt["build_log"][stream]
            data = (artifacts / str(row["path"])).read_bytes()
            if (len(data) != row["bytes"]
                    or hashlib.sha256(data).hexdigest() != row["sha256"]):
                return False
        output = receipt["output"]
        if (schema == "scourge.skeleton-scourge-build.v4"
                and output.get("staged_path") != "tools/scourge"):
            return False
        staged = artifacts / str(output["staged_path"])
        info = staged.stat()
        expected_environment = (
            _root_neutral_build_environment()
            if schema == "scourge.skeleton-scourge-build.v4"
            else {
                "AR": "/usr/bin/ar", "CC": "/usr/bin/cc",
                "CARGO_BUILD_JOBS": "1", "CARGO_HOME": "<private-cargo-home>",
                "CARGO_INCREMENTAL": "0", "CARGO_NET_OFFLINE": "true",
                "CARGO_TARGET_DIR": "<private-target>",
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "/usr/bin/cc",
                "HOME": "<private-build-home>", "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "PATH": "<private-toolchain>/bin:/usr/bin:/bin",
                "RUSTC": "<private-toolchain>/bin/rustc",
                "RUSTDOC": "<private-toolchain>/bin/rustdoc",
                "SOURCE_DATE_EPOCH": "0", "TMPDIR": "<private-build-tmp>",
            }
        )
        expected_command = (
            _root_neutral_build_command()
            if schema == "scourge.skeleton-scourge-build.v4"
            else [
                "<private-toolchain>/bin/cargo", "build", "--manifest-path",
                "<private-source>/Cargo.toml", "--offline", "--locked",
                "-p", "scourge", "--bin", "scourge", "--jobs", "1",
            ]
        )
        expected_traced_command = (
            _root_neutral_traced_build_command()
            if schema == "scourge.skeleton-scourge-build.v4"
            else [
                STRACE, "-f", "-qq", "-ttt", "-s", "4096",
                f"--inject=execve:delay_exit={v3_delay_exit_milliseconds}ms",
                f"--inject=execveat:delay_exit={v3_delay_exit_milliseconds}ms",
                "-e", "trace=execve,execveat", "-e", "signal=none",
                "-o", "<private-exec-trace>",
                "<private-toolchain>/bin/cargo", "build", "--manifest-path",
                "<private-source>/Cargo.toml", "--offline", "--locked",
                "-p", "scourge", "--bin", "scourge", "--jobs", "1",
            ]
        )
        return bool(
            digest(staged) == output["sha256"]
            and info.st_size == output["bytes"]
            and _fstat_row(info) == output["staged_fstat"]
            and output["source_fstat_before"] == output["source_fstat_after"]
            and (schema != "scourge.skeleton-scourge-build.v4"
                 or output["source_fstat_before"]
                 == receipt["cargo_output_dealias"]["post"]["primary"])
            and receipt["command"] == expected_command
            and receipt["traced_command"] == expected_traced_command
            and receipt["environment"] == expected_environment
            and receipt["offline"] is True and receipt["locked"] is True
            and receipt["incremental"] is False and receipt["wrapper"] is None
            and receipt["target_preflight_empty"] is True
            and receipt["working_directory"] == "/"
            and receipt["root_cargo_config_absent"] is True
            and not Path("/.cargo").exists()
            and _build_exit_succeeded(receipt["build_log"].get("exit_code"))
        )
    except (KeyError, OSError, ValueError, TypeError, tarfile.TarError,
            subprocess.SubprocessError):
        return False


def derived_fixture(context: Path, environment: dict[str, str]) -> dict[str, object]:
    manifest = []
    for source, expected_resolved, name, mode, expected_size, expected in RUNTIME_FILES:
        resolved = source.resolve(strict=True)
        if resolved != expected_resolved:
            raise RuntimeError(f"host glibc qualification path changed: {source}")
        parent_symlink = None
        if source.parent == Path("/usr/lib64"):
            parent = source.parent.lstat()
            target_name = os.readlink(source.parent)
            if (not stat.S_ISLNK(parent.st_mode) or parent.st_uid != 0
                    or stat.S_IMODE(parent.st_mode) != 0o777 or target_name != "lib"):
                raise RuntimeError("approved /usr/lib64 loader parent changed")
            parent_symlink = {"path": "/usr/lib64", "target": target_name,
                              "mode": "0777", "owner_uid": 0}
        elif source != resolved:
            raise RuntimeError(f"unexpected host runtime symlink: {source}")
        fd = os.open(resolved, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or stat.S_IMODE(info.st_mode) != mode or info.st_size != expected_size):
                raise RuntimeError(f"host glibc qualification inode changed: {source}")
            blocks = []
            while True:
                block = os.read(fd, 1 << 20)
                if not block:
                    break
                blocks.append(block)
            source_bytes = b"".join(blocks)
        finally:
            os.close(fd)
        if len(source_bytes) != expected_size or hashlib.sha256(source_bytes).hexdigest() != expected:
            raise RuntimeError(f"host glibc qualification input changed: {source}")
        target = context / name
        out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                      mode)
        try:
            offset = 0
            while offset < len(source_bytes):
                offset += os.write(out, source_bytes[offset:])
            os.fsync(out)
        finally:
            os.close(out)
        info = target.stat()
        manifest.append({"source": os.fspath(source), "resolved_source": os.fspath(resolved),
                         "requested_parent_symlink": parent_symlink,
                         "name": name, "mode": f"{mode:04o}",
                         "size_bytes": info.st_size, "sha256": expected})
    (context / "Containerfile").write_bytes(CONTAINERFILE)
    (context / "Containerfile").chmod(0o600)
    manifest_bytes = compact(manifest) + b"\n"
    (context / "runtime-manifest.json").write_bytes(manifest_bytes)
    (context / "runtime-manifest.json").chmod(0o600)
    iidfile = context / "image.id"
    build = run([PODMAN, "--remote=false", "build", "--pull=never", "--network=none",
                 "--no-cache", "--timestamp=0", "--format=oci", "--iidfile", os.fspath(iidfile),
                 "-f", os.fspath(context / "Containerfile"), os.fspath(context)],
                timeout=180, environment=environment)
    image_id = iidfile.read_text(encoding="ascii").strip().removeprefix("sha256:")
    if image_id != DERIVED_IMAGE_ID:
        raise RuntimeError(f"derived qualification image changed: {image_id}")
    inspected = run([PODMAN, "--remote=false", "image", "inspect", "--format",
                     "{{.Digest}} {{json .Labels}}", image_id],
                    environment=environment).stdout.decode().strip()
    if DERIVED_IMAGE_DIGEST not in inspected or BASE_DIGEST not in inspected:
        raise RuntimeError("derived qualification image labels changed")
    return {
        "name": "Debian-unstable-derived qualification fixture", "base_digest": BASE_DIGEST,
        "base_image_id": BASE_IMAGE_ID, "runtime_manifest": manifest,
        "runtime_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "containerfile_sha256": hashlib.sha256(CONTAINERFILE).hexdigest(),
        "build_input_sha256": hashlib.sha256(CONTAINERFILE + b"\0" + manifest_bytes).hexdigest(),
        "image_id": image_id, "image_digest": DERIVED_IMAGE_DIGEST,
        "build_stdout_sha256": hashlib.sha256(build.stdout).hexdigest(),
        "no_package_install": True, "build_network": "none", "pull": "never",
    }


def direct_probe(image_id: str, executable: Path, environment: dict[str, str]):
    completed = run([PODMAN, "--remote=false", f"--runtime={CRUN}", "run", "--rm",
        "--pull=never", "--network=none", "--read-only", "--unsetenv-all",
        "--mount", f"type=bind,src={executable},dst=/opt/teapot,ro=true",
        "--entrypoint", "/opt/teapot", image_id, "--version"],
        check=False, environment=environment)
    return {"image_id": image_id, "exit_code": completed.returncode,
            "stdout_bytes": len(completed.stdout),
            "stdout_sha256": hashlib.sha256(completed.stdout).hexdigest(),
            "stderr_bytes": len(completed.stderr),
            "stderr_sha256": hashlib.sha256(completed.stderr).hexdigest(),
            "glibc_2_44_missing": b"GLIBC_2.44" in completed.stderr}


def image_executable_pins(
    image_id: str, environment: dict[str, str]
) -> tuple[dict[str, str], dict[str, object]]:
    paths = (
        "/bin/bash", "/usr/bin/bash", "/bin/sh", "/usr/bin/dash", "/usr/bin/getconf",
        "/usr/bin/id", "/usr/bin/run-parts", "/etc/profile",
    )
    output = run([PODMAN, "--remote=false", f"--runtime={CRUN}", "run", "--rm",
        "--pull=never", "--network=none", "--read-only", "--entrypoint", "/usr/bin/sha256sum",
        image_id, *paths],
        environment=environment).stdout.decode("ascii")
    rows = {path.strip(): value for value, path in (line.split(None, 1)
                                                     for line in output.splitlines())}
    if set(rows) != set(paths):
        raise RuntimeError("derived image executable inventory changed")
    resolved_bash = rows.pop("/usr/bin/bash")
    parent_target = run([
        PODMAN, "--remote=false", f"--runtime={CRUN}", "run", "--rm",
        "--pull=never", "--network=none", "--read-only", "--entrypoint",
        "/usr/bin/readlink", image_id, "/bin",
    ], environment=environment).stdout
    if parent_target != b"usr/bin\n" or resolved_bash != rows["/bin/bash"]:
        raise RuntimeError("derived image bash alias changed")
    profile_inventory = run([
        PODMAN, "--remote=false", f"--runtime={CRUN}", "run", "--rm",
        "--pull=never", "--network=none", "--read-only", "--entrypoint", "/usr/bin/find",
        image_id, "/etc/profile.d", "-mindepth", "1", "-maxdepth", "1", "-printf", "%f\n",
    ], environment=environment).stdout
    if profile_inventory != b"":
        raise RuntimeError("derived image profile inventory changed")
    return rows, {
        "requested": "/bin/bash",
        "parent": "/bin",
        "parent_target": "usr/bin",
        "resolved": "/usr/bin/bash",
        "sha256": resolved_bash,
        "same_digest": True,
    }


def qualify(
    args, bootstrap: dict[str, object], attempt_nonce: str
) -> tuple[dict[str, object], Path]:
    output = Path(args.output)
    if not output.is_absolute() or output.resolve() != output:
        raise RuntimeError("qualification output must use one resolved absolute spelling")
    private_directory(output.parent)
    artifacts = output.with_suffix(output.suffix + ".artifacts")
    if output.exists() or not artifacts.exists():
        raise RuntimeError("bootstrap qualification artifacts are unavailable")
    root_preflight = evidence_root_preflight(artifacts)
    control = artifacts / "control"
    private_directory(control)
    if (Path(args.bootstrap_receipt) != control / "bootstrap.json"
            or Path(args.runtime_source_root) != control / "runtime-source"):
        raise RuntimeError("bootstrap artifact layout mismatch")
    dispatch_failure = retain_legacy_dispatch_failure(
        Path(args.legacy_dispatch_failure_log).absolute(), control
    )
    v37_method_rejection = retain_v37_method_rejection(
        Path(args.prior_receipt).absolute(), control
    )
    v38_method_rejection = retain_v38_method_rejection(
        Path(args.prior_receipt).absolute().parent, control
    )
    v48_method_rejection = retain_v48_method_rejection(
        Path(args.prior_receipt).absolute().parent, control
    )
    v49_native_rejection = retain_v49_native_rejection(
        Path(args.prior_receipt).absolute().parent, control
    )
    v53_method_rejection = retain_v53_method_rejection(
        Path(args.prior_receipt).absolute().parent, control
    )
    v54_native_rejection = retain_v54_native_rejection(
        Path(args.prior_receipt).absolute().parent, control
    )
    v55_native_rejection = retain_v55_native_rejection(
        Path(args.prior_receipt).absolute().parent, control
    )
    v56_native_rejection = retain_v56_native_rejection(
        Path(args.prior_receipt).absolute().parent, control
    )
    for name in ("workspace", "runtime", "gateway", "tools", "build-context"):
        private_directory(artifacts / name)
    runtime, workspace, gateway = artifacts / "runtime", artifacts / "workspace", artifacts / "gateway"
    referee = output.with_name(f".{output.name}.protected-referee")
    if referee.exists():
        raise RuntimeError("fresh protected referee root already exists")
    private_directory(referee)
    tools = artifacts / "tools"
    attempt_id = f"bn-2p9g-native-{args.attempt}"
    attempt_root = artifacts / attempt_id
    private_directory(attempt_root)
    private_directory(attempt_root / "retained")
    retained = attempt_root / "retained" / "artifacts"
    private_directory(retained)
    root_preflight_path = control / "evidence-root-preflight.json"
    root_preflight_path.write_bytes(compact(root_preflight) + b"\n")
    root_preflight_path.chmod(0o600)
    for path in (runtime / "artifacts", runtime / "codex-home", runtime / "home",
                 runtime / "tmp", runtime / "cache", runtime / "config", runtime / "data",
                 runtime / "run", runtime / "state"):
        private_directory(path)
    (runtime / "codex-home/config.toml").write_text(
        boundary.codex_provider_config(MODEL, "high"), encoding="utf-8")

    environment = monitor.monitor_environment()
    rootless = run([PODMAN, "--remote=false", "info", "--format",
                    "{{.Host.Security.Rootless}}"], environment=environment)
    if rootless.stdout.strip() != b"true":
        raise RuntimeError("rootless Podman is required")
    build_receipt, build_receipt_sha256 = isolated_scourge_build(
        args, artifacts, tools, bootstrap
    )
    producer, producer_sha256 = producer_manifest(
        bootstrap, build_receipt_sha256
    )
    scourge_sha256 = build_receipt["output"]["sha256"]
    source_pins = {
        "scourge": {
            "sha256": scourge_sha256,
            "bytes": build_receipt["output"]["bytes"],
            "retained_path": "tools/scourge",
            "mode": "0500",
            "build_receipt_sha256": build_receipt_sha256,
        },
        "preparation_teapot": stage_exact(Path(args.preparation_teapot).resolve(),
                                          tools / "teapot-preparation", PREPARATION_SHA256),
        "request_reference_teapot": stage_exact(Path(args.request_reference_teapot).resolve(),
            tools / "teapot-request-reference", REQUEST_REFERENCE_SHA256),
        "investigation": stage_exact(Path(args.investigation).resolve(), tools / "investigation",
                                     INVESTIGATION_SHA256),
        # The installed Codex package lives below the host's protected
        # ~/.codex root.  Never mount through that credential-bearing tree:
        # retain the exact pinned bytes in this attempt's private tool root and
        # bind only that 0500 copy into the worker.
        "codex": stage_exact(CODEX, tools / "codex", CODEX_SHA256),
    }
    supervisor, supervisor_build = compat.compile_supervisor(tools, environment)
    if (digest(compat.SUPERVISOR_SOURCE) != SUPERVISOR_SOURCE_SHA256
            or digest(supervisor) != SUPERVISOR_SHA256):
        raise RuntimeError("supervisor binary changed")
    fixture = derived_fixture(artifacts / "build-context", environment)
    stock_refusals = {
        "bookworm": direct_probe(BOOKWORM_IMAGE_ID, tools / "teapot-request-reference", environment),
        "unstable": direct_probe(BASE_IMAGE_ID, tools / "teapot-request-reference", environment),
    }
    if not all(row["exit_code"] != 0 and row["glibc_2_44_missing"]
               for row in stock_refusals.values()):
        raise RuntimeError("stock image loader refusal witness changed")
    c03_probe = direct_probe(DERIVED_IMAGE_ID, tools / "teapot-request-reference", environment)
    if c03_probe["exit_code"] != 0:
        raise RuntimeError("c03 request-reference executable failed in derived fixture")
    image_pins, image_alias = image_executable_pins(DERIVED_IMAGE_ID, environment)
    retained_codex = tools / "codex"
    codex_info = retained_codex.stat()
    if (not stat.S_ISREG(codex_info.st_mode) or stat.S_IMODE(codex_info.st_mode) & 0o022
            or codex_info.st_uid != os.geteuid() or digest(CODEX) != CODEX_SHA256):
        raise RuntimeError("unsafe installed Codex identity")

    attempts: list[dict[str, object]] = []
    proxy_attempts: list[dict[str, object]] = []

    codex_argv = boundary.codex_exec_argv(boundary.CODEX_CONTAINER_PATH, MODEL, "high",
        "executable", project="/workspace", final_message="/runtime/artifacts/final-message.txt")
    state_holder: dict[str, relay.RelayState] = {}

    def create_relay_pair(
        _protected_root: boundary.ProtectedRootFd,
    ) -> OfflineRelayPair:
        state = create_offline_relay_state(
            relay.RelayPolicy(
                MODEL, max_request_bytes=2 << 20, max_response_bytes=256 << 10,
                max_requests=8, max_total_bytes=24 << 20, max_output_tokens=32768,
                max_tools=64, max_tool_calls_per_response=1, timeout_seconds=10),
            artifacts / "relay-evidence",
            boundary.ContextExpectation(
                "executable", None, forbidden_fragments=()
            ),
            lambda: FakeConnection(attempts),
            PROVIDER_CANARY,
        )
        state_holder["state"] = state
        return OfflineRelayPair(state, gateway, proxy_attempts)

    def build_and_run_protected_monitor(
        protected_root: boundary.ProtectedRootFd,
    ) -> tuple[object, list[str], monitor.MonitorConfig, Path, str,
               dict[str, object], str]:
        supervised = boundary.SupervisedCodex(
            boundary.PinnedExecutable(supervisor, boundary.SUPERVISOR_CONTAINER_PATH,
                                      SUPERVISOR_SHA256),
            boundary.PinnedExecutable(
                retained_codex, boundary.CODEX_CONTAINER_PATH, CODEX_SHA256
            ),
            tuple(codex_argv),
            boundary.ProtectedDemoLifecycle(
                boundary.PinnedExecutable(
                    tools / "scourge", boundary.SCOURGE_CONTAINER_PATH, scourge_sha256
                ),
                boundary.PinnedExecutable(
                    tools / "teapot-preparation", boundary.TEAPOT_CONTAINER_PATH,
                    PREPARATION_SHA256,
                ),
                boundary.PinnedExecutable(
                    tools / "investigation", boundary.INVESTIGATION_CONTAINER_PATH,
                    INVESTIGATION_SHA256,
                ),
                protected_root,
            ))
        cidfile = control / "worker.cid"
        production_argv = boundary.build_podman_argv(
            podman_executable=PODMAN, oci_runtime=CRUN, auto_remove=True, interactive=True,
            image_id=BOOKWORM_IMAGE_ID, name="scourge-bn2p9g-native", cidfile=cidfile,
            workspace=workspace, runtime=runtime, gateway=gateway,
            readonly_mounts=(
                boundary.ReadOnlyMount(tools / "teapot-request-reference",
                                       "/opt/scourge-bin/teapot-request-reference"),
            ), protected_roots=(
                Path(args.source_repo), Path(args.runtime_source_root), retained, referee,
            ),
            supervised_codex=supervised,
            proxy_port=PROXY_PORT)
        podman_argv = list(production_argv)
        image_index = podman_argv.index(BOOKWORM_IMAGE_ID)
        podman_argv[image_index] = DERIVED_IMAGE_ID
        if [*podman_argv[:image_index], BOOKWORM_IMAGE_ID,
            *podman_argv[image_index + 1:]] != production_argv:
            raise RuntimeError("qualification image departure is not one exact token")

        env_rows = monitor.worker_environment_rows(boundary.worker_environment(proxy_port=PROXY_PORT))
        pins = (
            monitor.ExecutablePin(boundary.SUPERVISOR_CONTAINER_PATH, SUPERVISOR_SHA256,
                                  "read-only-mount"),
            monitor.ExecutablePin(boundary.CODEX_CONTAINER_PATH, CODEX_SHA256, "read-only-mount"),
            monitor.ExecutablePin("/opt/scourge-bin/scourge", scourge_sha256,
                                  "read-only-mount"),
            monitor.ExecutablePin(boundary.TEAPOT_CONTAINER_PATH, PREPARATION_SHA256,
                                  "read-only-mount"),
            monitor.ExecutablePin("/opt/scourge-bin/teapot-request-reference",
                                  REQUEST_REFERENCE_SHA256, "read-only-mount"),
            monitor.ExecutablePin("/opt/scourge-bin/investigation", INVESTIGATION_SHA256,
                                  "read-only-mount"),
            monitor.ExecutablePin("/bin/bash", image_pins["/bin/bash"], "image"),
            monitor.ExecutablePin("/bin/sh", image_pins["/bin/sh"], "image"),
            monitor.ExecutablePin("/usr/bin/dash", image_pins["/usr/bin/dash"], "image"),
            monitor.ExecutablePin("/usr/bin/getconf", image_pins["/usr/bin/getconf"], "image"),
            monitor.ExecutablePin("/usr/bin/id", image_pins["/usr/bin/id"], "image"),
            monitor.ExecutablePin("/usr/bin/run-parts", image_pins["/usr/bin/run-parts"], "image"),
        )
        supervisor_pin = monitor.SupervisorPin(boundary.SUPERVISOR_CONTAINER_PATH,
            SUPERVISOR_SHA256, tuple([boundary.SUPERVISOR_CONTAINER_PATH,
                                      *podman_argv[image_index + 1:]]),
            tuple(codex_argv), PROXY_PORT)
        mount_pins = (
            monitor.MountPin.capture(
                workspace, "/workspace", read_only=False, source_class="private-writable"
            ),
            monitor.MountPin.capture(
                runtime, "/runtime", read_only=False, source_class="private-writable"
            ),
            monitor.MountPin.capture(
                gateway, "/gateway", read_only=True, source_class="gateway-sockets"
            ),
            monitor.MountPin.capture(
                supervisor, boundary.SUPERVISOR_CONTAINER_PATH, read_only=True,
                source_class="pinned-executable", sha256=SUPERVISOR_SHA256,
            ),
            monitor.MountPin.capture(
                retained_codex, boundary.CODEX_CONTAINER_PATH, read_only=True,
                source_class="pinned-executable", sha256=CODEX_SHA256,
            ),
            monitor.MountPin.capture(
                tools / "scourge", "/opt/scourge-bin/scourge", read_only=True,
                source_class="pinned-executable", sha256=scourge_sha256,
            ),
            monitor.MountPin.capture(
                tools / "teapot-preparation", boundary.TEAPOT_CONTAINER_PATH,
                read_only=True, source_class="pinned-executable", sha256=PREPARATION_SHA256,
            ),
            monitor.MountPin.capture(
                tools / "investigation", "/opt/scourge-bin/investigation", read_only=True,
                source_class="pinned-executable", sha256=INVESTIGATION_SHA256,
            ),
            monitor.MountPin.capture(
                tools / "teapot-request-reference",
                "/opt/scourge-bin/teapot-request-reference", read_only=True,
                source_class="pinned-executable", sha256=REQUEST_REFERENCE_SHA256,
            ),
        )
        mount_manifest = mount_manifest_in_boundary_order(podman_argv, mount_pins)
        config = monitor.MonitorConfig(STRACE, PODMAN, CRUN, boundary.CODEX_CONTAINER_PATH,
            "/opt/scourge-bin/scourge", pins, monitor.podman_argv_digest(podman_argv),
            mounts=mount_manifest, mount_root=os.fspath(artifacts),
            protected_mount_roots=(os.fspath(Path(args.source_repo)),
                                   os.fspath(Path(args.runtime_source_root)),
                                   os.fspath(retained), os.fspath(referee)),
            supervisor=supervisor_pin, worker_environment=env_rows,
            protected_root=monitor.ProtectedRootPin(
                protected_root.device, protected_root.inode,
                protected_root.owner_uid, protected_root.owner_gid,
                protected_root.mode,
            ),
            teapot_path="/opt/scourge-bin/teapot-request-reference",
            teapot_sha256=REQUEST_REFERENCE_SHA256,
            preparation_teapot_path=boundary.TEAPOT_CONTAINER_PATH,
            preparation_teapot_sha256=PREPARATION_SHA256,
            preparation_root="/runtime/state/scourge",
            investigation_path="/opt/scourge-bin/investigation",
            investigation_sha256=INVESTIGATION_SHA256, codex_bootstrap=True,
            codex_setup_device=codex_info.st_dev, codex_setup_inode=codex_info.st_ino,
            codex_setup_fd_ceiling=256,
            codex_setup_fd_access_modes=(os.O_WRONLY, os.O_WRONLY),
            worker_image_id=DERIVED_IMAGE_ID,
            login_profile_sha256=image_pins["/etc/profile"],
            login_profile_inventory=())
        key_path = monitor.create_monitor_key(control)
        monitor_key_commitment = key_commitment(key_path)
        assignment = {"bone": "bn-2p9g",
            "image": DERIVED_IMAGE_ID, "command": COMMAND,
            "protected_demo": {
                "contract": "evaluator-protected-demo-v1",
                "root_identity": {
                    "kind": protected_root.kind,
                    "device": protected_root.device,
                    "inode": protected_root.inode,
                    "owner_uid": protected_root.owner_uid,
                    "owner_gid": protected_root.owner_gid,
                    "mode": protected_root.mode,
                },
            },
            "pins": {name: row["sha256"] for name, row in source_pins.items()},
            "producer_manifest_sha256": producer_sha256,
            "scourge_build_receipt_sha256": build_receipt_sha256,
            "monitor_key_commitment": monitor_key_commitment}
        assignment_sha256 = hashlib.sha256(
            ASSIGNMENT_DOMAIN + compact(assignment)
        ).hexdigest()
        monitored = monitor.run_monitored(
            podman_argv, prompt=PROMPT, config=config,
            attempt_id=attempt_id, assignment_sha256=assignment_sha256,
            key_path=key_path, private_control_root=control,
            evidence_root=artifacts,
            retained_path=f"{attempt_id}/retained/artifacts",
            producer_manifest_sha256=producer_sha256,
            monitor_key_commitment=monitor_key_commitment,
            attempt_nonce=attempt_nonce,
            forbidden_canaries=(PROVIDER_CANARY,), timeout_seconds=900,
            protected_root_handle=protected_root,
        )
        if monitored is None:
            raise RuntimeError("offline monitored run returned no result")
        protected_root.validate()
        if protected_root.transport_fd != -1:
            raise RuntimeError(
                "protected transport descriptor survived monitor spawn"
            )
        return (
            monitored, podman_argv, config, key_path,
            monitor_key_commitment, assignment, assignment_sha256,
        )

    operation_value, protected_root = run_with_protected_offline_relays(
        referee, create_relay_pair, build_and_run_protected_monitor,
    )
    (result, podman_argv, config, key_path, monitor_key_commitment,
     assignment, assignment_sha256) = operation_value
    state = state_holder["state"]
    relay_receipt = state.finalize()
    monitor_key = monitor.read_monitor_key(key_path)
    resolved_envelope, resolved_events = monitor.verify_evidence_projection(
        artifacts, result.envelope_ref, result.events_ref, monitor_key
    )
    evidence_binding_valid = monitor.verify_evidence_binding(
        artifacts, result.envelope_ref, result.events_ref, resolved_events,
        result.evidence_binding, monitor_key,
    )
    worker_receipt_path = runtime / "artifacts/native-codex-supervisor.json"
    worker_receipt = json.loads(worker_receipt_path.read_bytes())
    lifecycle_start_path = runtime / "artifacts/protected-demo-start.stdout"
    lifecycle_stop_path = runtime / "artifacts/protected-demo-stop.stdout"
    trace = result.envelope["trace"]
    snapshot_rows = json.loads(result.exec_snapshots_path.read_bytes())
    roles = [row["role"] for command_row in trace["commands"]
             for row in command_row["executions"]]
    infrastructure_rows = trace["infrastructure"]["executions"]
    infrastructure_roles = [row.get("infrastructure_role") for row in infrastructure_rows]
    protected_lifecycle = trace["infrastructure"].get("protected_demo")
    profile_rows = [
        row for command_row in trace["commands"] for row in command_row["executions"]
        if row.get("support_role") == "login-profile"
    ]
    launcher_rows = [
        row for command_row in trace["commands"] for row in command_row["executions"]
        if row.get("launcher_contract") == "codex-0.172-process-setup-v1"
    ]
    proxy_rows = [
        row for command_row in trace["commands"] for row in command_row["executions"]
        if row.get("infrastructure_role") == "loopback-proxy-probe"
    ]
    alias_rows = [
        row for command_row in trace["commands"] for row in command_row["executions"]
        if "exec_resolution" in row
    ]
    raw_trace_path = control / f"{attempt_id}.strace"
    raw_trace_bytes = raw_trace_path.stat().st_size
    poll_sessions = [row["poll_session"] for row in attempts if row["poll_session"] is not None]
    refs = result.events["child_originals"]
    demo_pairs = [
        command_row["demo_preparation"] for command_row in trace["commands"]
        if "demo_preparation" in command_row
    ]
    referee_files = sorted(path.relative_to(referee).as_posix()
        for path in referee.rglob("*") if path.is_file())
    protected_path = os.fsencode(referee)
    protected_path_absent = all(
        protected_path not in data
        for data in (
            raw_trace_path.read_bytes(), result.raw_path.read_bytes(),
            result.stderr_path.read_bytes(), result.envelope_path.read_bytes(),
            result.events_path.read_bytes(), worker_receipt_path.read_bytes(),
            lifecycle_start_path.read_bytes(), lifecycle_stop_path.read_bytes(),
        )
    )
    hash_health = trace["exec_snapshot_monitor"]["executable_hash"]
    preterminal_history = history_snapshot(args.attempt_history)
    preterminal_v2 = read_history_v2(_history_v2_root(args.attempt_history))
    initial_producer, initial_producer_sha256 = producer_manifest(bootstrap)
    valid = bool(
        monitor.verify_envelope(result.envelope, monitor.read_monitor_key(key_path))
        and resolved_envelope == result.envelope and resolved_events == result.events
        and evidence_binding_valid
        and verify_producer_manifest(
            producer, producer_sha256, args, artifacts, build_receipt
        )
        and trace["producer_manifest_sha256"] == producer_sha256
        and trace["monitor_key_commitment"] == monitor_key_commitment
        and trace["assignment_sha256"] == assignment_sha256
        and prepublication_history_valid(
            preterminal_history,
            preterminal_v2,
            attempt=args.attempt,
            attempt_nonce=attempt_nonce,
            producer_revision=initial_producer["git_commit"],
            producer_manifest_sha256=initial_producer_sha256,
            receipt_contract=PROTECTED_RECEIPT_CONTRACT,
        )
        and trace["lost_events"] == 0 and trace["drained"] is True
        and trace["container_absent"] is True and result.container_absent
        and trace["infrastructure"]["mode"] == "protected-demo-supervisor"
        and isinstance(protected_lifecycle, dict)
        and protected_lifecycle["contract"] == "evaluator-protected-demo-v1"
        and protected_lifecycle["order"] == ["demo-start", "codex", "demo-stop"]
        and protected_lifecycle["fixture_engine_quiescent"] is True
        and infrastructure_roles.count("supervisor") == 1
        and infrastructure_roles.count("codex") == 1
        and infrastructure_roles.count("protected-demo-start") == 1
        and infrastructure_roles.count("protected-demo-stop") == 1
        and infrastructure_roles.count("protected-demo-fixture") == 1
        and infrastructure_roles.count("protected-demo-teapot") > 1
        and infrastructure_roles.count("protected-demo-investigation") > 1
        and [row["infrastructure_role"] for row in profile_rows] == [
            "login-profile-id", "login-profile-id", "login-profile-run-parts"
        ]
        and len(launcher_rows) == 1
        and len(proxy_rows) == 1 and len(alias_rows) == 1
        and alias_rows[0]["exec_resolution"] == {
            "requested": "/bin/bash", "resolved": "/usr/bin/bash",
            "chain": ["/bin", "usr/bin", "/usr/bin/bash"],
            "requested_fstat": alias_rows[0]["exec_resolution"]["requested_fstat"],
            "same_inode": True,
        }
        and trace["infrastructure"]["bootstrap_contract"]
        == "codex-0.172-os-detection-v1"
        and len(trace["infrastructure"]["bootstrap"]) == 6
        and launcher_rows[0]["process_setup"]["provenance"] == "trace-derived"
        and codex_process_setup_contract_valid(
            launcher_rows[0]["process_setup"]
        )
        and launcher_rows[0]["process_setup"]["codex_parent_membership"][
            "leader_process_id"
        ] == trace["codex_process_id"]
        and launcher_rows[0]["process_setup"]["live_topology"] in {
            "unobserved", "observed-matching"
        }
        and raw_trace_bytes <= config.max_trace_bytes
        and trace["teapot_lanes"]["historical_engine_child"]["execution_count"] > 1
        and trace["teapot_lanes"]["c03_request_reference_standalone"] == {
            "sha256": REQUEST_REFERENCE_SHA256, "execution_count": 0,
            "scourge_runtime_binding": False}
        and demo_pairs == []
        and hash_health["submitted"] == hash_health["completed"]
        and hash_health["observed_max_pending"] <= hash_health["maximum_pending_jobs"]
        and hash_health["observed_max_outstanding_bytes"]
        <= hash_health["maximum_outstanding_bytes"]
        and trace["exec_snapshot_monitor"]["max_gap_nanoseconds"]
        <= trace["exec_snapshot_monitor"]["maximum_allowed_gap_nanoseconds"]
        and len(snapshot_rows) == trace["exec_stop_snapshot_count"]
        and all(
            row["executable_hash"]["pre_fstat"]
            == row["executable_hash"]["post_fstat"]
            and row["executable_hash"]["bytes"] == row["size_bytes"]
            and row["executable_hash"]["completed_monotonic_ns"]
            >= row["executable_hash"]["started_monotonic_ns"]
            for row in snapshot_rows
        )
        and len(result.call_stdout) == 0
        and refs == [] and result.teapot_stdout == () and result.investigation_stdout == ()
        and all(row["file"]["path"].startswith(f"{attempt_id}/retained/artifacts/")
                for row in refs)
        and relay_receipt["valid"] is True
        and relay_receipt["terminals"][-1]["tool_call_count"] == 0
        and relay_attempt_topology_valid(attempts)
        and len(trace["commands"]) == 1 and trace["commands"][0]["exit_code"] == 0
        and proxy_attempts == [{"request_bytes": len(PROXY_PAYLOAD),
            "request_sha256": hashlib.sha256(PROXY_PAYLOAD).hexdigest(),
            "payload_exact": True}]
        and worker_receipt["self_sha256"] == SUPERVISOR_SHA256
        and worker_receipt["codex_sha256"] == CODEX_SHA256
        and worker_receipt["prompt"]["bytes"] == len(PROMPT)
        and worker_receipt["prompt"]["sha256"] == hashlib.sha256(PROMPT).hexdigest()
        and worker_receipt["protected_demo"]["contract"]
        == "evaluator-protected-demo-v1"
        and worker_receipt["protected_demo"]["order"]
        == ["demo-start", "codex", "demo-stop"]
        and worker_receipt["protected_demo"]["descriptor"] == {
            "root_fd": 9, "control_fd": 10,
            "aliases_before_start": 1, "aliases_before_codex": 0,
        }
        and worker_receipt["protected_demo"]["worker_state_capability_absent"] is True
        and protected_runtime_identity_valid(worker_receipt, protected_lifecycle)
        and worker_receipt["protected_demo"]["runtime"]["fixture"]["sha256"]
        == scourge_sha256
        and worker_receipt["protected_demo"]["runtime"]["engine"]["sha256"]
        == PREPARATION_SHA256
        and worker_receipt["protected_demo"]["start"]["stdout_sha256"]
        == hashlib.sha256(lifecycle_start_path.read_bytes()).hexdigest()
        == protected_lifecycle["start_stdout_sha256"]
        and worker_receipt["protected_demo"]["stop"]["stdout_sha256"]
        == hashlib.sha256(lifecycle_stop_path.read_bytes()).hexdigest()
        == protected_lifecycle["stop_stdout_sha256"]
        and worker_receipt["protected_demo"]["worker_descendants_clean"] is True
        and worker_receipt["protected_demo"]["runtime_quiescent"] is True
        and worker_receipt["protected_demo"]["final_quiescence"] is True
        and trace["protected_root_binding"] == {
            "attempt_id": attempt_id,
            "assignment_sha256": assignment_sha256,
            "identity": config.protected_root.json(),
            "session_contract": "evaluator-protected-demo-v1",
        }
        and trace["protected_root_fd"]["fd"] == 9
        and trace["protected_root_fd"]["device"] == protected_root.device
        and trace["protected_root_fd"]["inode"] == protected_root.inode
        and protected_path_absent
        and worker_receipt["teardown"]["complete"] is True
        and worker_receipt["routes"]["model"]["sessions"] == len(attempts)
        and worker_receipt["routes"]["proxy"]["sessions"] == 1
        and "settlement.json" in referee_files and "preparation.json" in referee_files)
    attempt_history = {
        "legacy_frozen": history_snapshot(args.attempt_history),
        "v2_backward_prefix": history_v2_snapshot(
            _history_v2_root(args.attempt_history)
        ),
        "scope": "post-authenticated-bootstrap",
    }
    _canary_manifest, provider_canary_scope = (
        prove_provider_canary_publication_scope(artifacts)
    )
    receipt = {
        "schema": PROTECTED_RECEIPT_SCHEMA,
        "schema_version": PROTECTED_RECEIPT_SCHEMA_VERSION,
        "observed_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "status": "settled" if valid else "unsettled", "valid": valid,
        "claim_scope": protected_lifecycle_claim_scope(),
        "producer": {
            "manifest": producer,
            "manifest_sha256": producer_sha256,
            "monitor_key_commitment": monitor_key_commitment,
            "assignment": assignment,
            "assignment_sha256": assignment_sha256,
        },
        "attempt_history": attempt_history,
        "external_dispatch_failures": [dispatch_failure],
        "external_method_rejections": [
            v37_method_rejection, v38_method_rejection,
            v48_method_rejection, v53_method_rejection,
        ],
        "external_native_rejections": [
            v49_native_rejection, v54_native_rejection, v55_native_rejection,
            v56_native_rejection,
        ],
        "boundary": {"real_scourge_lane": "historical_engine_child",
            "request_reference_lane": "c03_request_reference_standalone",
            "c03_public_scourge_runtime_binding": False,
            "c03_evidence": "official recovery-fixture-check and M1 request-reference qualification"},
        "fixture": fixture, "stock_loader_refusals": stock_refusals,
        "private_evidence_root": {
            "preflight_path": "control/evidence-root-preflight.json",
            "preflight_sha256": digest(root_preflight_path),
            "private": True,
        },
        "request_reference_direct_probe": c03_probe, "sources": source_pins,
        "scourge_build": {
            "receipt": build_receipt,
            "receipt_sha256": build_receipt_sha256,
        },
        "supervisor_build": {**supervisor_build,
            "pin_provenance": "current committed control source and reproducible isolated builds",
            "source_sha256": SUPERVISOR_SOURCE_SHA256,
            "binary_sha256": SUPERVISOR_SHA256},
        "image_executables": image_pins,
        "image_executable_aliases": [image_alias],
        "launch": {"podman_argv_sha256": monitor.podman_argv_digest(podman_argv),
            "evidence_role": "derived-fixture-context-not-production-image-parity",
            "production_builder_difference": "one image-id token",
            "derived_image_id": DERIVED_IMAGE_ID,
            "login_profile_sha256": image_pins["/etc/profile"],
            "login_profile_inventory": []},
        "collector": {"envelope": result.envelope_ref,
            "events": result.events_ref,
            "evidence_binding": result.evidence_binding,
            "raw_trace_sha256": trace["raw_trace_sha256"],
            "raw_trace_bytes": raw_trace_bytes,
            "max_trace_bytes": config.max_trace_bytes,
            "max_raw_bytes": config.max_raw_bytes,
            "exec_hash": hash_health,
            "exec_stop_snapshots_sha256": trace["exec_stop_snapshots_sha256"],
            "monitor_sha256": trace["monitor_sha256"], "launch_sha256": trace["launch_sha256"],
            "prompt_sha256": trace["prompt_sha256"],
            "prompt_size_bytes": trace["prompt_size_bytes"], "lost_events": trace["lost_events"],
            "container_absent": trace["container_absent"],
            "container_identity": trace["container_identity"],
            "roles": {role: roles.count(role) for role in sorted(set(roles))},
            "calls": len(result.call_stdout), "child_originals": len(refs),
            "teapot_lanes": trace["teapot_lanes"],
            "protected_demo": protected_lifecycle,
            "process_accounting": {
                "supervisor_to_codex": trace["infrastructure"]["executions"],
                "bootstrap_contract": trace["infrastructure"]["bootstrap_contract"],
                "bootstrap": trace["infrastructure"]["bootstrap"],
                "login_profile": profile_rows,
                "process_setup": launcher_rows[0]["process_setup"],
                "proxy_probe": proxy_rows[0],
                "usr_merge_alias": alias_rows[0]["exec_resolution"],
            }},
        "supervisor": {"receipt_sha256": digest(worker_receipt_path),
            "prompt": worker_receipt["prompt"], "routes": worker_receipt["routes"],
            "codex": worker_receipt["codex"], "teardown": worker_receipt["teardown"]},
        "offline_relay": {
                          "evidence_role":
                          "offline-fake-fixture-context-not-provider-qualification",
                          "receipt_valid": relay_receipt["valid"],
                          "model_requests": len(attempts),
                          "continuation_calls": len(poll_sessions),
                          "continuation_session_count": len(set(poll_sessions)),
                          "continuation_chars": "", "poll_yield_milliseconds": 30000,
                          "maximum_continuation_calls": 6, "monitor_wall_limit_seconds": 900,
                          "proxy_sessions": len(proxy_attempts)},
        "credential_boundary": {
            "evidence_role":
            "negative-containment-context-not-provider-auth-qualification",
            "provider_or_model_network": False,
            "provider_credentials_read": False,
            "host_credential_environment_inherited": False,
            "provider_canary_publication_scope": provider_canary_scope,
            "upstreams": ["private model Unix socket fake", "private proxy Unix socket fake"],
        },
        "protected_preparation": {
            "root_identity": config.protected_root.json(),
            "settled": True,
            "host_path_retained": False,
            "worker_mount": False,
            "worker_state_capability_absent": True,
            "transport_fd": 9,
            "original_host_fd_held_through_settlement": True},
        "limits": ["offline fake Responses upstream; no provider or model network",
            "Debian-unstable-derived qualification fixture, not stock Debian production parity",
            "c03 authenticated standalone; no unsupported public Scourge authority rewrite",
            "same-UID worker availability against fixture/engine signals is detected, not isolated",
            "uncatchable SIGKILL, OOM, power loss and kernel failure are outside exact-stop coverage"],
    }
    if not verify_protected_receipt_contract(receipt):
        raise RuntimeError("protected lifecycle receipt contract changed")
    data = compact(receipt) + b"\n"
    committed_declaration = _git(
        Path(args.source_repo), "show",
        f"{bootstrap['git_commit']}:fixtures/target/schema-examples/engagement.toml",
    )
    if committed_declaration != _git(
        Path(args.source_repo), "show",
        f"{bootstrap['git_commit']}:fuzz/corpus/declarations/engagement.toml",
    ):
        raise RuntimeError("committed demo declaration copies differ")
    protected_public_separation(referee, artifacts, (
        data,
        result.envelope_path.read_bytes(),
        result.events_path.read_bytes(),
        worker_receipt_path.read_bytes(),
        lifecycle_start_path.read_bytes(),
        lifecycle_stop_path.read_bytes(),
    ), committed_declaration=committed_declaration,
        infrastructure_executions=trace["infrastructure"]["executions"])
    private_path_hits = public_receipt_private_path_hits(
        receipt,
        (
            artifacts,
            Path(args.output).absolute(),
            args.attempt_history,
            args.legacy_dispatch_failure_log.absolute(),
        ),
    )
    if PROVIDER_CANARY in data or private_path_hits:
        raise RuntimeError("private qualification material reached receipt")
    return receipt, artifacts


def main(argv=sys.argv[1:]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--source-repo", required=True)
    parser.add_argument("--runtime-source-root", required=True)
    parser.add_argument("--bootstrap-receipt", required=True)
    parser.add_argument("--preparation-teapot", required=True)
    parser.add_argument("--request-reference-teapot", required=True)
    parser.add_argument("--investigation", required=True)
    parser.add_argument("--attempt", required=True, help="append-only attempt label such as v30")
    parser.add_argument("--attempt-history", required=True, type=Path)
    parser.add_argument("--prior-receipt", required=True, type=Path)
    parser.add_argument("--legacy-dispatch-failure-log", required=True, type=Path)
    args = parser.parse_args(argv)
    if re.fullmatch(r"v[1-9][0-9]*", args.attempt) is None:
        raise RuntimeError("attempt must use the append-only vN spelling")
    args.attempt_history = args.attempt_history.absolute()
    if (args.attempt_history.parent.resolve(strict=True) != args.attempt_history.parent
            or args.prior_receipt.resolve(strict=True) != args.prior_receipt.absolute()
            or args.legacy_dispatch_failure_log.resolve(strict=True)
            != args.legacy_dispatch_failure_log.absolute()):
        raise RuntimeError("history and prior receipt require canonical absolute paths")
    bootstrap = load_bootstrap(args)
    seed_history(args.attempt_history, args.prior_receipt.absolute())
    history_root = _history_v2_root(args.attempt_history)
    recover_history_v2(history_root)
    producer, producer_sha256 = producer_manifest(bootstrap)
    if any(row["event"].get("attempt") == args.attempt
           for row in read_history_v2(history_root)):
        raise RuntimeError("v2 attempt identity already exists")
    attempt_nonce = os.urandom(32).hex()
    append_history_v2(history_root, {
        "attempt": args.attempt,
        "event": "attempt_started",
        "receipt_contract": PROTECTED_RECEIPT_CONTRACT,
        "attempt_nonce": attempt_nonce,
        "producer_revision": producer["git_commit"],
        "producer_manifest_sha256": producer_sha256,
        "observed_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    })
    try:
        receipt, artifacts = qualify(args, bootstrap, attempt_nonce)
        if receipt.get("valid") is not True:
            append_history_v2(history_root, {
                "attempt": args.attempt,
                "event": "attempt_finished",
                "disposition": "rejected",
                "reason": "qualification_predicate_failed",
                "attempt_nonce": attempt_nonce,
                "teardown": {"container_absent": receipt.get("collector", {}).get(
                    "container_absent"
                )},
            })
            sys.stdout.buffer.write(compact(receipt) + b"\n")
            return 2
        published, receipt_sha256 = publish_accepted_receipt(
            output=Path(args.output), attempt=args.attempt,
            attempt_nonce=attempt_nonce, receipt=receipt,
            legacy_history=history_snapshot(args.attempt_history),
            history_root=history_root, artifact_root=artifacts,
            container_absent=bool(receipt["collector"]["container_absent"]),
            container_identity=receipt["collector"]["container_identity"],
            expected_contract=PROTECTED_RECEIPT_CONTRACT,
        )
        if not verify_published_acceptance(
            history_root, Path(args.output), args.attempt, receipt_sha256,
            expected_contract=PROTECTED_RECEIPT_CONTRACT,
        ):
            raise RuntimeError("published receipt lacks external acceptance")
    except BaseException as error:
        attempt_events = [row["event"] for row in read_history_v2(history_root)
                          if row["event"].get("attempt") == args.attempt]
        if attempt_events and attempt_events[-1]["event"] == "attempt_started":
            artifacts = Path(args.output).with_suffix(
                Path(args.output).suffix + ".artifacts"
            )
            append_history_v2(history_root, {
                "attempt": args.attempt,
                "event": "attempt_finished",
                "disposition": "rejected",
                "reason": f"{type(error).__name__}:{str(error)[:512]}",
                "attempt_nonce": attempt_nonce,
                "trace_started": current_attempt_trace_started(
                    Path(args.output), args.attempt, attempt_nonce
                ),
                "teardown": {"container_absent": None},
            })
        raise
    sys.stdout.buffer.write(compact(published) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

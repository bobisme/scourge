#!/usr/bin/env python3
"""Adversarial offline checks for the authenticated process collector."""

from __future__ import annotations

import copy
from dataclasses import replace
import contextlib
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
import skeleton_process_monitor as monitor  # noqa: E402


def hx(value: bytes | str) -> str:
    if isinstance(value, str):
        value = value.encode()
    return '"' + "".join(f"\\x{byte:02x}" for byte in value) + '"'


def line(pid: int, stamp: float, body: str) -> str:
    return f"{pid} {stamp:.6f} {body}\n"


def execve(pid: int, stamp: float, path: str, argv: list[str], syscall: str = "execve") -> str:
    args = ", ".join(hx(value) for value in argv)
    if syscall == "execveat":
        return line(pid, stamp, f"execveat(3, {hx('')}, [{args}], 0x0 /* 0 vars */, AT_EMPTY_PATH) = 0")
    return line(pid, stamp, f"execve({hx(path)}, [{args}], 0x0 /* 0 vars */) = 0")


def failed_execve(pid: int, stamp: float, path: str, argv: list[str]) -> str:
    args = ", ".join(hx(value) for value in argv)
    return line(pid, stamp, f"execve({hx(path)}, [{args}], 0x0 /* 0 vars */) = -1 ENOENT")


def clone(pid: int, stamp: float, child: int, flags: str = "SIGCHLD") -> str:
    return line(pid, stamp, f"clone(child_stack=NULL, flags={flags}) = {child}")


def clone_namespaced(
    pid: int, stamp: float, namespace_child: int, host_child: int,
    flags: str = "SIGCHLD",
) -> str:
    return line(
        pid, stamp,
        f"clone(child_stack=NULL, flags={flags}) = {namespace_child} "
        f"/* {host_child} in strace's PID NS */",
    )


def write(pid: int, stamp: float, data: bytes, *, fd: int = 1, returned: int | None = None) -> str:
    returned = len(data) if returned is None else returned
    return line(pid, stamp, f"write({fd}, {hx(data)}, {len(data)}) = {returned}")


def writev(pid: int, stamp: float, parts: list[bytes], *, fd: int = 1) -> str:
    rows = ", ".join(
        f"{{iov_base={hx(part)}, iov_len={len(part)}}}" for part in parts
    )
    return line(pid, stamp, f"writev({fd}, [{rows}], {len(parts)}) = {sum(map(len, parts))}")


def exited(pid: int, stamp: float, code: int) -> str:
    return line(pid, stamp, f"+++ exited with {code} +++")


def exit_group(pid: int, stamp: float, code: int) -> str:
    return line(pid, stamp, f"exit_group({code})  = ?")


def delivered_signal(
    pid: int,
    stamp: float,
    signal_name: str,
    *,
    code: str,
    sender: int,
    status: int | None = None,
) -> str:
    fields = (
        f"si_signo={signal_name}, si_code={code}, si_pid={sender}, si_uid={os.geteuid()}"
    )
    if status is not None:
        fields += f", si_status={status}, si_utime=0, si_stime=0"
    return line(pid, stamp, f"--- {signal_name} {{{fields}}} ---")


def native(session: str, items: list[dict]) -> bytes:
    events = [{"type": "thread.started", "thread_id": session}]
    events.extend({"type": "item.completed", "item": item} for item in items)
    return b"".join(json.dumps(row, separators=(",", ":")).encode() + b"\n" for row in events)


def command(item_id: str, text: str, output: str, code: int = 0) -> dict:
    return {
        "id": item_id,
        "type": "command_execution",
        "command": text,
        "aggregated_output": output,
        "exit_code": code,
        "status": "completed" if code == 0 else "failed",
    }


def native_boundary_environment(*, proxy_port: int | None = None) -> dict[str, str]:
    """Exact bn-3plk worker_environment production fixture at e75d5a8."""
    value = {
        "CODEX_HOME": "/runtime/codex-home",
        "HOME": "/runtime/home",
        "HOSTNAME": "scourge-worker",
        "LANG": "C.UTF-8",
        "NO_COLOR": "1",
        "PATH": "/opt/scourge-bin:/usr/bin:/bin",
        "TERM": "dumb",
        "TMPDIR": "/runtime/tmp",
        "XDG_CACHE_HOME": "/runtime/cache",
        "XDG_CONFIG_HOME": "/runtime/config",
        "XDG_DATA_HOME": "/runtime/data",
        "XDG_RUNTIME_DIR": "/runtime/run",
        "XDG_STATE_HOME": "/runtime/state",
    }
    if proxy_port is not None:
        value["M0_PROXY_PORT"] = str(proxy_port)
    return value


class Fixture:
    CODEX = "/opt/codex"
    SCOURGE = "/opt/scourge-bin/scourge"
    SHELL = "/bin/sh"
    BASH = "/bin/bash"
    HELPER = "/opt/helper"
    TEAPOT = "/opt/teapot/bin/teapot"
    INVESTIGATION = "/opt/investigation/bin/investigation"
    PREPARATION_TEAPOT = "/opt/scourge-bin/teapot-preparation"
    PREPARATION_ROOT = "/runtime/state/scourge"
    STAGED_TEAPOT = "/runtime/state/scourge/demo-private/teapot"

    def __init__(self):
        self.pins = tuple(
            monitor.ExecutablePin(path, hashlib.sha256(path.encode()).hexdigest(), "read-only-mount")
            for path in (
                self.CODEX, self.SCOURGE, self.SHELL, self.BASH, self.HELPER,
                self.TEAPOT, self.INVESTIGATION,
            )
        )
        self.environment = monitor.worker_environment_rows(native_boundary_environment())
        self.podman_argv = [
            "/usr/bin/podman", "--remote=false", "--runtime=/usr/bin/crun", "run", "--rm",
            "--unsetenv-all", "--interactive", "--pull=never", "--network=none",
            "--read-only", "--http-proxy=false", "--cap-drop=all",
            "--security-opt=no-new-privileges", "--pids-limit=128", "--userns=keep-id",
            "--hostname=scourge-worker", "--name", "trial",
            "--cidfile", "/tmp/scourge-control/trial.cid",
            "--mount", "type=bind,src=/srv/workspace,dst=/workspace",
        ]
        for name, value in self.environment:
            self.podman_argv.extend(("--env", f"{name}={value}"))
        self.podman_argv.extend((
            "--entrypoint", self.CODEX, "a" * 64, "exec", "--json",
            "--disable", "code_mode", "--disable", "code_mode_host",
            "--disable", "shell_snapshot", "-",
        ))
        self.config = monitor.MonitorConfig(
            "/usr/bin/strace",
            "/usr/bin/podman",
            "/usr/bin/crun",
            self.CODEX,
            self.SCOURGE,
            self.pins,
            monitor.podman_argv_digest(self.podman_argv),
            worker_environment=self.environment,
            teapot_path=self.TEAPOT,
            teapot_sha256=hashlib.sha256(self.TEAPOT.encode()).hexdigest(),
            investigation_path=self.INVESTIGATION,
            investigation_sha256=hashlib.sha256(self.INVESTIGATION.encode()).hexdigest(),
            qualification_child_pins=True,
        )
        self.items = [command("item-1", f"{self.SCOURGE} direct", "direct\n")]
        self.raw = native("session-1", self.items)
        self.trace = "".join([
            execve(100, 1.0, "/usr/bin/podman", ["podman"]),
            clone(100, 1.1, 200),
            execve(200, 1.2, self.CODEX, [self.CODEX]),
            clone(200, 2.0, 300),
            execve(300, 2.05, self.SHELL, [self.SHELL, "-c", self.items[0]["command"]]),
            execve(300, 2.1, self.SCOURGE, [self.SCOURGE, "direct"]),
            write(300, 2.2, b"direct\n"),
            exited(300, 2.3, 0),
            writev(200, 2.4, [self.raw[:20], self.raw[20:]]),
            exited(200, 2.5, 0),
            exited(100, 2.6, 0),
        ]).encode()

    def project(self, trace: bytes | None = None, raw: bytes | None = None, snapshots=()):
        trace = trace or self.trace
        return monitor.project_trace(
            monitor.parse_trace(trace),
            raw or self.raw,
            self.config,
            attempt_id="attempt-1",
            assignment_sha256="a" * 64,
            monitor_sha256="b" * 64,
            launch_sha256="c" * 64,
            prompt_sha256="d" * 64,
            prompt_size_bytes=1,
            raw_trace_sha256=hashlib.sha256(trace).hexdigest(),
            exec_snapshots=snapshots,
        )

    def child_trace(self, exec_path: str, argv: list[str], output: bytes):
        raw = native("session-1", [command("item-1", "approved child", "done\n", 0)])
        trace = "".join([
            execve(100, 1.0, "/usr/bin/podman", ["podman"]),
            clone(100, 1.1, 200), execve(200, 1.2, self.CODEX, [self.CODEX]),
            clone(200, 2.0, 300),
            execve(300, 2.05, self.SHELL, [self.SHELL, "-c", "approved child"]),
            execve(300, 2.1, self.SCOURGE, [self.SCOURGE, "child"]),
            clone(300, 2.2, 301), execve(301, 2.3, exec_path, argv),
            write(301, 2.4, output), exited(301, 2.5, 0),
            write(300, 2.6, b"done\n"), exited(300, 2.7, 0),
            write(200, 2.8, raw), exited(200, 2.9, 0), exited(100, 3.0, 0),
        ]).encode()
        return trace, raw

    def snapshot(self, pid: int, sha256: str, **changes):
        values = {
            "process_id": pid, "process_start_ticks": 10, "sequence": 2,
            "target": "/tmp/scourge-private/child", "sha256": sha256,
            "device": 11, "inode": 12, "mode": 0o500, "owner_uid": os.geteuid(),
            "size_bytes": 42, "regular": True, "parent_device": 11, "parent_inode": 13,
            "parent_mode": 0o700, "parent_owner_uid": os.geteuid(),
            "observed_monotonic_ns": 100,
        }
        values.update(changes)
        return monitor.ExecSnapshot(**values)


class ProcessMonitorTest(unittest.TestCase):
    def test_run_monitored_reports_nonzero_worker_after_terminal_and_container_settlement(self):
        class FakeProcess:
            pid = 987_654_321

            def __init__(self):
                self.stdin = io.BytesIO()
                self.stdout = io.BytesIO()
                self.stderr = io.BytesIO()

            def wait(self, timeout=None):
                return 70

            def poll(self):
                return 70

        with tempfile.TemporaryDirectory(
            prefix="run-monitored-nonzero-", dir=Path.cwd()
        ) as directory:
            root = Path(directory)
            control = root / "control"
            evidence = root / "evidence"
            retained = evidence / "nonzero" / "retained" / "artifacts"
            for path in (
                control, evidence, evidence / "nonzero",
                evidence / "nonzero" / "retained", retained,
            ):
                path.mkdir(mode=0o700)
            key_path = monitor.create_monitor_key(control)
            launch = monitor.PodmanLaunch(
                "nonzero-test", control / "nonzero.cid", "image", "entrypoint", (), (),
            )

            def watch_exec(
                _pid, _stop, _snapshots, _errors, _trace_path, _maximum,
                health, _config,
            ):
                health.update({
                    "loop_count": 2, "tracer_scan_count": 1,
                    "exec_hash_submitted": 0, "exec_hash_completed": 0,
                    "max_gap_ns": 0, "strace_terminal_vanished": 1,
                })

            def watch_cid(_private, _launch, _stop, observed, _errors):
                observed.append("1" * 64)

            remove = mock.Mock(return_value=True)
            with (
                mock.patch.object(monitor, "validate_podman_argv", return_value=launch),
                mock.patch.object(monitor, "freeze_monitor", return_value={
                    "monitor_sha256": "2" * 64
                }),
                mock.patch.object(monitor, "freeze_launch", return_value={
                    "launch_sha256": "3" * 64,
                    "prompt_sha256": "4" * 64,
                    "prompt_size_bytes": 1,
                }),
                mock.patch.object(monitor, "_podman_control", return_value=1),
                mock.patch.object(monitor, "_watch_exec_snapshots", side_effect=watch_exec),
                mock.patch.object(monitor, "_watch_owned_cid", side_effect=watch_cid),
                mock.patch.object(monitor, "_read_owned_cid", return_value="1" * 64),
                mock.patch.object(monitor, "_remove_owned_container", remove),
                mock.patch.object(monitor.subprocess, "Popen", return_value=FakeProcess()),
                mock.patch.object(monitor, "project_trace") as project,
                self.assertRaisesRegex(
                    monitor.MonitorError, "worker-or-monitor-failed: 70"
                ),
            ):
                monitor.run_monitored(
                    self.fixture.podman_argv,
                    prompt=b"x",
                    config=self.fixture.config,
                    attempt_id="nonzero",
                    assignment_sha256="5" * 64,
                    key_path=key_path,
                    private_control_root=control,
                    evidence_root=evidence,
                    retained_path="nonzero/retained/artifacts",
                )
            remove.assert_called_once()
            project.assert_not_called()

    def test_run_monitored_binds_and_projects_protected_attempt_nonce(self):
        """Exercise the production call boundary through the projection step."""

        class ProjectionReached(Exception):
            pass

        class FakeProcess:
            pid = 43210

            def __init__(self, raw: bytes):
                self.stdin = io.BytesIO()
                self.stdout = io.BytesIO(raw)
                self.stderr = io.BytesIO()

            def wait(self, timeout=None):
                return 0

            def poll(self):
                return 0

        class FakeProtectedRoot:
            def __init__(self):
                self.close_transport_calls = 0

            def close_transport(self):
                self.close_transport_calls += 1

        def exercise(config, attempt_nonce, protected_handle):
            with tempfile.TemporaryDirectory(
                prefix="run-monitored-attempt-nonce-", dir=Path.cwd()
            ) as directory:
                root = Path(directory)
                control = root / "control"
                evidence = root / "evidence"
                retained = evidence / "attempt-nonce" / "retained" / "artifacts"
                for path in (control, evidence, evidence / "attempt-nonce",
                             evidence / "attempt-nonce" / "retained", retained):
                    path.mkdir(mode=0o700)
                key_path = monitor.create_monitor_key(control)
                launch = monitor.PodmanLaunch(
                    "nonce-test", control / "nonce-test.cid", "image", "entrypoint", (), (),
                )
                watcher_health = {
                    "loop_count": 2,
                    "tracer_scan_count": 1,
                    "exec_hash_submitted": 0,
                    "exec_hash_completed": 0,
                    "max_gap_ns": 0,
                }

                def watch_exec(
                    _pid, _stop, _snapshots, _errors, trace_path, _maximum,
                    health, _config,
                ):
                    trace_path.write_bytes(self.fixture.trace)
                    health.update(watcher_health)

                def watch_cid(_private, _launch, _stop, observed, _errors):
                    observed.append("1" * 64)

                projected = mock.Mock(side_effect=ProjectionReached)
                with (
                    mock.patch.object(monitor, "validate_podman_argv", return_value=launch),
                    mock.patch.object(monitor, "_protected_fd_observation", return_value={
                        "schema": "scourge.protected-root-fd-observation.v1"
                    }),
                    mock.patch.object(monitor, "freeze_monitor", return_value={
                        "monitor_sha256": "2" * 64
                    }),
                    mock.patch.object(monitor, "freeze_launch", return_value={
                        "launch_sha256": "3" * 64,
                        "prompt_sha256": "4" * 64,
                        "prompt_size_bytes": 1,
                    }),
                    mock.patch.object(monitor, "_podman_control", return_value=1),
                    mock.patch.object(monitor, "_watch_exec_snapshots", side_effect=watch_exec),
                    mock.patch.object(monitor, "_watch_owned_cid", side_effect=watch_cid),
                    mock.patch.object(monitor, "_verify_terminal_vanish"),
                    mock.patch.object(monitor, "_read_owned_cid", return_value="1" * 64),
                    mock.patch.object(monitor, "_remove_owned_container", return_value=True),
                    mock.patch.object(
                        monitor.subprocess, "Popen",
                        side_effect=lambda *_args, **_kwargs: FakeProcess(self.fixture.raw),
                    ),
                    mock.patch.object(monitor, "project_trace", projected),
                    self.assertRaises(ProjectionReached),
                ):
                    monitor.run_monitored(
                        self.fixture.podman_argv,
                        prompt=b"x",
                        config=config,
                        attempt_id="attempt-nonce",
                        assignment_sha256="5" * 64,
                        key_path=key_path,
                        private_control_root=control,
                        evidence_root=evidence,
                        retained_path="attempt-nonce/retained/artifacts",
                        attempt_nonce=attempt_nonce,
                        protected_root_handle=protected_handle,
                    )
                self.assertEqual(projected.call_count, 1)
                return projected.call_args.kwargs

        unprotected = exercise(self.fixture.config, None, None)
        self.assertIsNone(unprotected["attempt_nonce"])

        protected_config = copy.copy(self.fixture.config)
        object.__setattr__(protected_config, "protected_root", monitor.ProtectedRootPin(
            11, 12, os.geteuid(), os.getegid(), 0o700,
        ))
        handle = FakeProtectedRoot()
        protected = exercise(protected_config, "6" * 64, handle)
        self.assertEqual(protected["attempt_nonce"], "6" * 64)
        self.assertEqual(handle.close_transport_calls, 1)

        with mock.patch.object(
            monitor, "validate_podman_argv",
            return_value=monitor.PodmanLaunch(
                "nonce-test", Path("/tmp/unused.cid"), "image", "entrypoint", (), (),
            ),
        ):
            with self.assertRaisesRegex(
                monitor.MonitorError, "missing-protected-attempt-nonce"
            ):
                monitor.run_monitored(
                    self.fixture.podman_argv,
                    prompt=b"x",
                    config=protected_config,
                    attempt_id="attempt-nonce",
                    assignment_sha256="5" * 64,
                    key_path="unused",
                    private_control_root="unused",
                    evidence_root="unused",
                    retained_path="attempt-nonce/retained/artifacts",
                    protected_root_handle=handle,
                )

    def protected_receipt_fixture(self, driver, identity=None):
        receipt = {
            "schema": driver.PROTECTED_RECEIPT_SCHEMA,
            "schema_version": driver.PROTECTED_RECEIPT_SCHEMA_VERSION,
            "valid": True,
            "status": "settled",
            "claim_scope": driver.protected_lifecycle_claim_scope(),
            "offline_relay": {
                "evidence_role":
                "offline-fake-fixture-context-not-provider-qualification",
                "receipt_valid": True,
                "model_requests": 2,
                "continuation_calls": 0,
                "continuation_session_count": 0,
                "continuation_chars": "",
                "poll_yield_milliseconds": 30000,
                "maximum_continuation_calls": 6,
                "monitor_wall_limit_seconds": 900,
                "proxy_sessions": 1,
            },
            "credential_boundary": {
                "evidence_role":
                "negative-containment-context-not-provider-auth-qualification",
                "provider_canary_publication_scope":
                driver.provider_canary_publication_scope(),
            },
            "launch": {
                "evidence_role":
                "derived-fixture-context-not-production-image-parity",
            },
            "collector": {
                "container_absent": True,
                "process_accounting": {
                    "process_setup": {
                        "provenance": "trace-derived",
                        "first_fd": {"literal": "40", "number": 40},
                        "second_fd": {"literal": "134", "number": 134},
                        "signal": {
                            "descriptor": 40, "syscall": "write",
                            "returned": 1, "declared": 1,
                            "nul_signal": True, "exec_epoch": 1,
                        },
                        "fd_ceiling": 256,
                        "fd_access_modes": [os.O_WRONLY, os.O_WRONLY],
                        "topology_observations": [{
                            "process_setup_observations": 57,
                            "process_setup_topology_status":
                            "unavailable-fd-134",
                            "process_setup_fds": [],
                        }],
                        "live_topology": "unobserved",
                        "exec_stop": None,
                        "codex_parent_membership": {
                            "leader_process_id": 13,
                            "leader_start_ticks": 130,
                            "leader_exec_path":
                            driver.boundary.CODEX_CONTAINER_PATH,
                            "leader_binary_sha256": driver.CODEX_SHA256,
                            "leader_device": 41,
                            "leader_inode": 42,
                            "direct_parent_thread_id": 13,
                            "child_clone_flags":
                            monitor.CODEX_PROCESS_SETUP_CLONE_FLAGS,
                            "thread_chain": [],
                        },
                    },
                },
                "protected_demo": {
                    "contract": "evaluator-protected-demo-v1",
                    "start_process_id": 11,
                    "fixture_process_id": 12,
                    "codex_process_id": 13,
                    "stop_process_id": 14,
                    "start_stdout_sha256": "a" * 64,
                    "stop_stdout_sha256": "b" * 64,
                    "start_response": {
                        "result": "demo-ready", "stop_argv_exact": True,
                    },
                    "stop_response": {"result": "demo-stopped"},
                    "fixture_identity": {
                        "host_process_id": 12,
                        "container_namespace_process_id": 9,
                        "process_start_ticks": 120,
                    },
                    "engine": {
                        "contract": "historical-teapot-proxy-start-stop-v1",
                        "start_process_id": 21,
                        "stop_process_id": 22,
                        "external_stop_process_id": 23,
                        "start_stdout_sha256": "c" * 64,
                        "stop_stdout_sha256": "d" * 64,
                        "start_identity": {
                            "host_process_id": 21,
                            "container_namespace_process_id": 66,
                            "process_start_ticks": 210,
                        },
                    },
                    "termination_causality": {
                        "engine_start_final_timestamp": 7.0,
                        "engine_stop_final_timestamp": 7.1,
                        "fixture_exit_group": {
                            "timestamp": 8.0, "code": 0, "exec_epoch": 1,
                        },
                        "stop_success_stdout_first_timestamp": 8.1,
                        "stop_exit_group": {
                            "timestamp": 8.2, "code": 0, "exec_epoch": 1,
                        },
                        "fixture_final_timestamp": 8.3,
                        "fixture_final_exit_code": 0,
                        "stop_final_timestamp": 8.4,
                        "stop_final_exit_code": 0,
                        "supervisor_final_timestamp": 9.0,
                        "final_marker_notification_order": ["fixture", "stop"],
                        "final_marker_notification_inversion": False,
                    },
                    "order": ["demo-start", "codex", "demo-stop"],
                    "fixture_engine_quiescent": True,
                },
            },
            "protected_preparation": {
                "root_identity": {
                    "kind": "directory", "device": 31, "inode": 32,
                    "owner_uid": 1000, "owner_gid": 1000, "mode": 0o700,
                    "transport_fd": 9,
                },
                "settled": True,
                "host_path_retained": False,
                "worker_mount": False,
                "worker_state_capability_absent": True,
                "transport_fd": 9,
                "original_host_fd_held_through_settlement": True,
            },
            "supervisor": {
                "routes": {
                    "model": {"sessions": 2},
                    "proxy": {"sessions": 1},
                },
                "teardown": {"complete": True},
            },
        }
        if identity is not None:
            build_receipt = {"fixture": "isolated-protected-build"}
            build_sha = hashlib.sha256(
                driver.BUILD_RECEIPT_DOMAIN + driver.compact(build_receipt)
            ).hexdigest()
            manifest = {
                "git_commit": "a" * 40,
                "scourge_build_receipt_sha256": build_sha,
            }
            manifest_sha = hashlib.sha256(
                driver.PRODUCER_MANIFEST_DOMAIN + driver.compact(manifest)
            ).hexdigest()
            assignment = {
                "producer_manifest_sha256": manifest_sha,
                "scourge_build_receipt_sha256": build_sha,
            }
            receipt["collector"]["container_identity"] = identity
            receipt["producer"] = {
                "manifest": manifest,
                "manifest_sha256": manifest_sha,
                "assignment": assignment,
                "assignment_sha256": hashlib.sha256(
                    driver.ASSIGNMENT_DOMAIN + driver.compact(assignment)
                ).hexdigest(),
            }
            receipt["scourge_build"] = {
                "receipt": build_receipt, "receipt_sha256": build_sha,
            }
        return receipt

    def setUp(self):
        self.fixture = Fixture()

    def test_held_fd_hash_is_bounded_async_ready_and_rejects_mutation_or_failure(self):
        with tempfile.TemporaryDirectory(
            prefix="scourge-exec-hash-", dir=Path.cwd()
        ) as directory:
            executable = Path(directory) / "large-executable"
            payload = b"0123456789abcdef" * (512 << 10)
            executable.write_bytes(payload)
            executable.chmod(0o500)
            expected = hashlib.sha256(payload).hexdigest()
            real_pread = os.pread

            def slow_pread(fd, size, offset):
                time.sleep(0.001)
                return real_pread(fd, size, offset)

            fd = os.open(executable, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            with mock.patch.object(monitor.os, "pread", side_effect=slow_pread):
                hashed = monitor._hash_held_executable(fd, expected)
            self.assertEqual(hashed.sha256, expected)
            self.assertEqual(hashed.bytes, len(payload))
            self.assertEqual(hashed.pre_fstat, hashed.post_fstat)
            self.assertGreater(hashed.completed_monotonic_ns, hashed.started_monotonic_ns)

            mutated = False

            def mutating_pread(fd, size, offset):
                nonlocal mutated
                data = real_pread(fd, size, offset)
                if not mutated:
                    os.fchmod(fd, 0o400)
                    mutated = True
                return data

            fd = os.open(executable, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            with (mock.patch.object(monitor.os, "pread", side_effect=mutating_pread),
                  self.assertRaisesRegex(monitor.MonitorError, "exec-hash-identity-changed")):
                monitor._hash_held_executable(fd, expected)
            executable.chmod(0o500)
            fd = os.open(executable, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            with self.assertRaisesRegex(monitor.MonitorError, "exec-hash-digest-mismatch"):
                monitor._hash_held_executable(fd, "f" * 64)

            exact_limit = Path(directory) / "exact-limit"
            with exact_limit.open("wb") as output:
                output.truncate(monitor.MAX_EXEC_HASH_BYTES)
            zero_block = b"\0" * monitor.EXEC_HASH_CHUNK_BYTES
            zero_digest = hashlib.sha256()
            for _ in range(monitor.MAX_EXEC_HASH_BYTES // len(zero_block)):
                zero_digest.update(zero_block)
            fd = os.open(exact_limit, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            exact = monitor._hash_held_executable(fd, zero_digest.hexdigest())
            self.assertEqual(exact.bytes, monitor.MAX_EXEC_HASH_BYTES)

            over_limit = Path(directory) / "over-limit"
            with over_limit.open("wb") as output:
                output.truncate(monitor.MAX_EXEC_HASH_BYTES + 1)
            fd = os.open(over_limit, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            with self.assertRaisesRegex(monitor.MonitorError, "exec-hash-unsafe-file"):
                monitor._hash_held_executable(fd, "0" * 64)

            monitor._check_exec_hash_queue(1, 384 << 20, 128 << 20)
            with self.assertRaisesRegex(monitor.MonitorError, "exec-hash-queue-limit"):
                monitor._check_exec_hash_queue(1, 384 << 20, (128 << 20) + 1)

            self.assertEqual(
                monitor._expected_exec_digest("/usr/bin/bash", self.fixture.config),
                self.fixture.config.pins[Fixture.BASH].sha256,
            )
            with self.assertRaisesRegex(monitor.MonitorError, "unqualified-exec-hash-target"):
                monitor._expected_exec_digest("/usr/local/bin/bash", self.fixture.config)

            bash_process = monitor.parse_trace(
                (execve(901, 1.0, Fixture.BASH, [Fixture.BASH, "-c", "true"])
                 + exited(901, 1.1, 0)).encode()
            ).processes[901]
            alias_fstat = (11, 12, stat.S_IFREG | 0o755, 1, 42, 13, 14)
            alias_snapshot = self.fixture.snapshot(
                901,
                self.fixture.config.pins[Fixture.BASH].sha256,
                target="/usr/bin/bash",
                mode=0o755,
                hash_pre_fstat=alias_fstat,
                hash_post_fstat=alias_fstat,
                requested_exec_path=Fixture.BASH,
                resolution_chain=("/bin", "usr/bin", "/usr/bin/bash"),
                alias_requested_fstat=alias_fstat,
            )
            alias_config = replace(self.fixture.config, worker_image_id="1" * 64)
            monitor._validate_image(
                bash_process, alias_config.pins, alias_config, [alias_snapshot]
            )
            with self.assertRaisesRegex(monitor.MonitorError, "exec-hash-alias-identity"):
                monitor._validate_image(
                    bash_process, alias_config.pins, alias_config,
                    [replace(alias_snapshot, resolution_chain=("/bin", "other"))],
                )

    def test_tracer_task_admission_rejects_zero_foreign_and_stale_ids(self):
        current = {4100, 4101}
        self.assertTrue(monitor._admit_tracer_id(4100, current))
        self.assertTrue(monitor._admit_tracer_id(4101, current))
        self.assertFalse(monitor._admit_tracer_id(0, current))
        self.assertFalse(monitor._admit_tracer_id(4099, current))
        self.assertFalse(monitor._admit_tracer_id(4101, {4100}))

    def test_terminal_strace_vanish_distinguishes_original_from_reused_pid(self):
        health = {
            "loop_count": 9,
            "last_healthy_identity_ns": 100,
            "strace_start_ticks": 77,
            "strace_terminal_vanished": 1,
        }
        with mock.patch.object(Path, "exists", return_value=False):
            self.assertTrue(monitor._terminal_vanish_candidate(123, health))
            monitor._verify_terminal_vanish(123, health)
            monitor._verify_terminal_vanish(123, {})
        with (mock.patch.object(Path, "exists", return_value=True),
              mock.patch.object(monitor, "_proc_parent_and_start", return_value=(1, 77))):
            self.assertFalse(monitor._terminal_vanish_candidate(123, health))
            for observed_health in (health, {}):
                with self.assertRaisesRegex(
                    monitor.MonitorError, "unproved-strace-terminal"
                ):
                    monitor._verify_terminal_vanish(123, observed_health)
        with (mock.patch.object(Path, "exists", return_value=True),
              mock.patch.object(monitor, "_proc_parent_and_start", return_value=(1, 88))):
            monitor._verify_terminal_vanish(123, health)
            with self.assertRaisesRegex(monitor.MonitorError, "unproved-strace-terminal"):
                monitor._verify_terminal_vanish(123, {})
        with (mock.patch.object(Path, "exists", return_value=True),
              mock.patch.object(monitor, "_proc_parent_and_start", side_effect=FileNotFoundError)):
            monitor._verify_terminal_vanish(123, health)

        task = mock.Mock()
        task.name = "123"
        with (mock.patch.object(Path, "exists", side_effect=[False, True]),
              mock.patch.object(Path, "read_text", return_value="State:\tZ (zombie)\n"),
              mock.patch.object(Path, "iterdir", return_value=[task]),
              mock.patch.object(monitor, "_proc_parent_and_start", return_value=(1, 77))):
            self.assertTrue(monitor._terminal_vanish_candidate(123, health))
        with (mock.patch.object(Path, "exists", side_effect=[False, True]),
              mock.patch.object(Path, "read_text", return_value="State:\tS (sleeping)\n"),
              mock.patch.object(Path, "iterdir", return_value=[task]),
              mock.patch.object(monitor, "_proc_parent_and_start", return_value=(1, 77))):
            self.assertFalse(monitor._terminal_vanish_candidate(123, health))

    def test_direct_trace_reconstructs_codex_and_scourge_stdout(self):
        trace, outputs = self.fixture.project()
        self.assertEqual(trace["session_id"], "session-1")
        self.assertEqual(trace["raw_sha256"], hashlib.sha256(self.fixture.raw).hexdigest())
        self.assertEqual(len(trace["commands"]), 1)
        execution = trace["commands"][0]["executions"][0]
        self.assertEqual(execution["exec_path"], Fixture.SCOURGE)
        self.assertEqual(execution["argv"], [Fixture.SCOURGE, "direct"])
        self.assertEqual(execution["exit_code"], 0)
        self.assertEqual(outputs.scourge, {300: b"direct\n"})
        self.assertEqual(trace["raw_trace_sha256"], hashlib.sha256(self.fixture.trace).hexdigest())

    def test_partial_writes_and_writev_use_successful_byte_count(self):
        raw = self.fixture.raw
        trace = self.fixture.trace.decode().replace(
            write(300, 2.2, b"direct\n"),
            write(300, 2.2, b"direct\nTRAIL", returned=7),
        ).encode()
        value, outputs = self.fixture.project(trace)
        self.assertEqual(outputs.scourge[300], b"direct\n")
        self.assertEqual(value["commands"][0]["executions"][0]["stdout_bytes"], 7)
        self.assertEqual(monitor._native_commands(raw)[0], "session-1")
        self.assertEqual(
            monitor._parse_write('write(1, "\\x78", 1) = ? ERESTARTSYS (To be restarted)'),
            (1, b""),
        )
        self.assertEqual(
            monitor._parse_write('write(6, "\\x7f\\x45"..., 10485760) = 10485760'),
            (6, b""),
        )

    def test_unfinished_clone_is_reassembled(self):
        trace = self.fixture.trace.decode().replace(
            clone(200, 2.0, 300),
            line(200, 2.0, "clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>")
            + line(200, 2.01, "<... clone resumed>) = 300"),
        ).encode()
        value, _ = self.fixture.project(trace)
        self.assertEqual(value["commands"][0]["executions"][0]["process_id"], 300)
        trace = self.fixture.trace.decode().replace(
            write(300, 2.2, b"direct\n"),
            line(300, 2.2, f"write(1, {hx(b'direct\n')}, 7 <unfinished ...>")
            + line(300, 2.21, "<... write resumed>) = 7"),
        ).encode()
        _value, outputs = self.fixture.project(trace)
        self.assertEqual(outputs.scourge[300], b"direct\n")

    def test_spoofed_argv0_and_unknown_or_writable_executables_fail(self):
        spoof = self.fixture.trace.decode().replace(
            execve(300, 2.1, Fixture.SCOURGE, [Fixture.SCOURGE, "direct"]),
            execve(300, 2.1, Fixture.HELPER, ["scourge", "direct"]),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "unqualified-scourge"):
            self.fixture.project(spoof)

        unknown = self.fixture.trace.decode().replace(hx(Fixture.SCOURGE), hx("/workspace/scourge"))
        with self.assertRaisesRegex(monitor.MonitorError, "unresolved-executable"):
            self.fixture.project(unknown.encode())
        with self.assertRaisesRegex(monitor.MonitorError, "writable-executable"):
            monitor.ExecutablePin("/workspace/tool", "a" * 64, "read-only-mount", False)

    def test_execveat_relative_deleted_memfd_and_truncated_exec_fail(self):
        base = execve(300, 2.1, Fixture.SCOURGE, [Fixture.SCOURGE, "direct"])
        substitutions = [
            execve(300, 2.1, Fixture.SCOURGE, [Fixture.SCOURGE, "direct"], "execveat"),
            execve(300, 2.1, "scourge", ["scourge", "direct"]),
            execve(300, 2.1, "/memfd:scourge", ["scourge", "direct"]),
            execve(300, 2.1, "/opt/scourge (deleted)", ["scourge", "direct"]),
            line(300, 2.1, f"execve({hx(Fixture.SCOURGE)}, [{hx(Fixture.SCOURGE)}, ...], 0x0) = 0"),
        ]
        for replacement in substitutions:
            with self.subTest(replacement=replacement):
                with self.assertRaises(monitor.MonitorError):
                    self.fixture.project(self.fixture.trace.decode().replace(base, replacement).encode())

    def test_child_failure_hidden_by_shell_success_is_refused(self):
        raw = native("session-1", [command("item-1", "wrapped", "", 0)])
        trace = "".join([
            execve(100, 1.0, "/usr/bin/podman", ["podman"]),
            clone(100, 1.1, 200), execve(200, 1.2, Fixture.CODEX, [Fixture.CODEX]),
            clone(200, 2.0, 300), execve(300, 2.1, Fixture.SHELL, [Fixture.SHELL, "-c", "wrapped"]),
            clone(300, 2.2, 301), execve(301, 2.3, Fixture.SCOURGE, [Fixture.SCOURGE, "fail"]),
            exited(301, 2.4, 7), exited(300, 2.5, 0),
            write(200, 2.6, raw), exited(200, 2.7, 0), exited(100, 2.8, 0),
        ]).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "hidden-scourge-failure"):
            self.fixture.project(trace, raw)

    def test_scourge_child_signal_unsupported_stdout_and_unclosed_tree_fail(self):
        child = self.fixture.trace.decode().replace(
            write(300, 2.2, b"direct\n"),
            clone(300, 2.15, 301) + execve(301, 2.16, Fixture.HELPER, [Fixture.HELPER])
            + exited(301, 2.17, 0) + write(300, 2.2, b"direct\n"),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "scourge-child-process"):
            self.fixture.project(child)

        signalled = self.fixture.trace.decode().replace(exited(300, 2.3, 0), line(300, 2.3, "+++ killed by SIGKILL +++")).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "signalled-process"):
            self.fixture.project(signalled)

        unsupported = self.fixture.trace.decode().replace(
            write(300, 2.2, b"direct\n"),
            line(300, 2.2, "sendfile(1, 3, NULL, 7) = 7"),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "unsupported-stdout"):
            self.fixture.project(unsupported)

        unclosed = self.fixture.trace.decode().replace(exited(300, 2.3, 0), "").encode()
        with self.assertRaisesRegex(monitor.MonitorError, "unclosed-process"):
            self.fixture.project(unclosed)

    def test_signal_deliveries_are_parsed_reconciled_and_fail_closed(self):
        sigchld = self.fixture.trace.decode().replace(
            writev(200, 2.4, [self.fixture.raw[:20], self.fixture.raw[20:]]),
            delivered_signal(
                200, 2.35, "SIGCHLD", code="CLD_EXITED", sender=300, status=0
            ) + writev(200, 2.4, [self.fixture.raw[:20], self.fixture.raw[20:]]),
        ).encode()
        parsed = monitor.parse_trace(sigchld)
        self.assertEqual(parsed.processes[200].signal_events[0].signal, "SIGCHLD")
        self.fixture.project(sigchld)

        mutations = (
            delivered_signal(300, 2.25, "SIGUSR1", code="SI_USER", sender=300),
            delivered_signal(300, 2.25, "SIGUSR1", code="SI_TKILL", sender=300),
            delivered_signal(200, 2.35, "SIGCHLD", code="CLD_EXITED", sender=999, status=0),
            delivered_signal(200, 2.35, "SIGCHLD", code="CLD_EXITED", sender=300, status=7),
        )
        for signal_row in mutations:
            with self.subTest(signal=signal_row):
                changed = self.fixture.trace.decode().replace(
                    exited(300, 2.3, 0), signal_row + exited(300, 2.3, 0)
                ).encode()
                with self.assertRaisesRegex(monitor.MonitorError, "unreconciled-signal"):
                    self.fixture.project(changed)

        malformed = self.fixture.trace.decode().replace(
            exited(300, 2.3, 0),
            line(300, 2.25, "--- SIGUSR1 {si_signo=SIGUSR1, malformed} ---")
            + exited(300, 2.3, 0),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "malformed-signal-delivery"):
            self.fixture.project(malformed)

    def test_pid_reuse_and_post_terminal_events_fail_closed(self):
        reused = self.fixture.trace.decode().replace(
            writev(200, 2.4, [self.fixture.raw[:20], self.fixture.raw[20:]]),
            clone(200, 2.35, 300)
            + execve(300, 2.36, Fixture.SCOURGE, [Fixture.SCOURGE, "second"])
            + exited(300, 2.37, 0)
            + writev(200, 2.4, [self.fixture.raw[:20], self.fixture.raw[20:]]),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "reused-process-id"):
            monitor.parse_trace(reused)
        after_exit = self.fixture.trace.decode().replace(
            exited(300, 2.3, 0),
            exited(300, 2.3, 0) + write(300, 2.31, b"late"),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "reused-process-id"):
            monitor.parse_trace(after_exit)

    def test_exit_group_is_exact_epoch_bound_and_terminal(self):
        complete = (
            execve(901, 1.0, Fixture.SCOURGE, [Fixture.SCOURGE, "direct"])
            + exit_group(901, 1.1, 0)
            + exited(901, 1.2, 0)
        ).encode()
        process = monitor.parse_trace(complete).processes[901]
        self.assertEqual(
            process.exit_group,
            monitor.ExitGroupEvent(1.1, 0, 1),
        )
        for status in (-1, -2147483648, 2147483647, 1):
            with self.subTest(status=status):
                signed = (
                    execve(901, 1.0, Fixture.SCOURGE, [Fixture.SCOURGE, "direct"])
                    + exit_group(901, 1.1, status)
                    + exited(901, 1.2, status & 0xff)
                ).encode()
                parsed = monitor.parse_trace(signed).processes[901]
                self.assertEqual(parsed.exit_group, monitor.ExitGroupEvent(1.1, status, 1))
                self.assertEqual(parsed.exit_code, status & 0xff)
        plus = complete.replace(b"exit_group(0)", b"exit_group(+1)").replace(
            b"exited with 0", b"exited with 1"
        )
        self.assertEqual(monitor.parse_trace(plus).processes[901].exit_code, 1)
        wrong_kernel_status = (
            execve(901, 1.0, Fixture.SCOURGE, [Fixture.SCOURGE, "direct"])
            + exit_group(901, 1.1, -1)
            + exited(901, 1.2, 254)
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "exit-group-final-status"):
            monitor.parse_trace(wrong_kernel_status)
        unfinished = "".join((
            execve(902, 2.0, Fixture.SCOURGE, [Fixture.SCOURGE, "direct"]),
            line(902, 2.1, "exit_group(0 <unfinished ...>"),
            execve(903, 2.15, Fixture.SCOURGE, [Fixture.SCOURGE, "other"]),
            write(903, 2.16, b"other"),
            exited(903, 2.17, 0),
            line(902, 2.2, "<... exit_group resumed>) = ?"),
            exited(902, 2.3, 0),
        )).encode()
        resumed = monitor.parse_trace(unfinished).processes[902]
        self.assertEqual(
            resumed.exit_group,
            monitor.ExitGroupEvent(2.1, 0, 1),
        )
        resumed.exit_group = replace(resumed.exit_group, exec_epoch=0)
        with self.assertRaisesRegex(
            monitor.MonitorError, "protected-exit-group: fixture"
        ):
            monitor._required_exit_group(resumed, "fixture")
        adversarial = {
            "duplicate": complete.replace(
                exit_group(901, 1.1, 0).encode(),
                (exit_group(901, 1.1, 0) + exit_group(901, 1.11, 0)).encode(),
            ),
            "post-request": complete.replace(
                exit_group(901, 1.1, 0).encode(),
                (exit_group(901, 1.1, 0) + write(901, 1.11, b"late")).encode(),
            ),
            "final-status": complete.replace(
                exited(901, 1.2, 0).encode(), exited(901, 1.2, 1).encode(),
            ),
        }
        for label, changed in adversarial.items():
            with self.subTest(label=label), self.assertRaises(monitor.MonitorError):
                monitor.parse_trace(changed)

        for body in (
            "exit_group() = ?", "exit_group(abc) = ?",
            "exit_group(2147483648) = ?", "exit_group(-2147483649) = ?",
            "exit_group(-1) = ? trailing", "exit_group(1.0) = ?",
            f"exit_group({'9' * 5000}) = ?",
        ):
            with self.subTest(body=body[:40]), self.assertRaisesRegex(
                monitor.MonitorError, "malformed-exit-group"
            ):
                monitor.parse_trace((
                    execve(901, 1.0, Fixture.SCOURGE, [Fixture.SCOURGE, "direct"])
                    + line(901, 1.1, body) + exited(901, 1.2, 0)
                ).encode())

        pending_prefix = "".join((
            execve(904, 3.0, Fixture.SCOURGE, [Fixture.SCOURGE, "direct"]),
            line(904, 3.1, "exit_group(0 <unfinished ...>"),
        ))
        pending_suffix = "".join((
            line(904, 3.2, "<... exit_group resumed>) = ?"),
            exited(904, 3.3, 0),
        ))
        pending_adversarial = {
            "write": write(904, 3.15, b"late"),
            "clone": clone(904, 3.15, 905),
            "exec": execve(
                904, 3.15, Fixture.SCOURGE, [Fixture.SCOURGE, "late"]
            ),
            "signal": delivered_signal(
                904, 3.15, "SIGCHLD", code="CLD_EXITED", sender=905,
                status=0,
            ),
            "terminal": exited(904, 3.15, 0),
        }
        for label, activity in pending_adversarial.items():
            with self.subTest(pending=label), self.assertRaisesRegex(
                monitor.MonitorError, "pending-exit-group-activity"
            ):
                monitor.parse_trace(
                    (pending_prefix + activity + pending_suffix).encode()
                )

    def test_retained_v51_v52_traces_replay_exit_and_dynamic_setup(self):
        evidence = Path("/home/bob/src/scourge/.maw/evidence")
        expected = {
            51: {
                "setup": (40, 133, 54),
                "fixture": (159429, 9, 392630429),
                "engine": (159535, 66, 392631849),
                "stop": 159871,
            },
            52: {
                "setup": (40, 134, 57),
                "fixture": (184764, 9, 392865029),
                "engine": (184861, 66, 392866480),
                "stop": 185205,
            },
        }
        for version, values in expected.items():
            with self.subTest(version=version):
                control = evidence / (
                    f"bn-2p9g-native-qualification-v{version}.json.artifacts/"
                    f"control"
                )
                trace = monitor.parse_trace(
                    (control / f"bn-2p9g-native-v{version}.strace").read_bytes()
                )
                snapshots = json.loads(
                    (control / (
                        f"bn-2p9g-native-v{version}.exec-snapshots.json"
                    )).read_bytes()
                )
                setup = [
                    process for process in trace.processes.values()
                    if (len(process.execs) == 2
                        and len(process.execs[0].argv) >= 4
                        and process.execs[0].argv[1:2]
                        == ["--codex-run-as-process-setup"])
                ]
                self.assertEqual(len(setup), 1)
                first_fd, second_fd, observations = values["setup"]
                self.assertEqual(
                    setup[0].execs[0].argv[2:4],
                    [str(first_fd), str(second_fd)],
                )
                setup_snapshots = [
                    row for row in snapshots
                    if row["process_id"] == setup[0].pid
                    and row["process_setup_topology_status"] != "not-applicable"
                ]
                self.assertTrue(setup_snapshots)
                self.assertEqual(
                    setup_snapshots[0]["process_setup_topology_status"],
                    f"unavailable-fd-{second_fd}",
                )
                self.assertEqual(
                    setup_snapshots[0]["process_setup_observations"], observations
                )

                fixture_pid, fixture_namespace, fixture_ticks = values["fixture"]
                engine_pid, engine_namespace, engine_ticks = values["engine"]
                fixture = trace.processes[fixture_pid]
                engine = trace.processes[engine_pid]
                stop = trace.processes[values["stop"]]
                self.assertEqual(fixture.namespace_pid, fixture_namespace)
                self.assertEqual(engine.namespace_pid, engine_namespace)
                self.assertEqual(fixture.exit_group.code, 0)
                self.assertEqual(stop.exit_group.code, 0)
                self.assertEqual(fixture.exit_group.exec_epoch, len(fixture.execs))
                self.assertEqual(stop.exit_group.exec_epoch, len(stop.execs))
                by_process = {
                    row["process_id"]: row["process_start_ticks"]
                    for row in snapshots
                }
                self.assertEqual(by_process[fixture_pid], fixture_ticks)
                self.assertEqual(by_process[engine_pid], engine_ticks)

    def test_only_exact_reparented_demo_fixture_sigchld_is_reconciled(self):
        preparation_pin = monitor.ExecutablePin(
            self.fixture.PREPARATION_TEAPOT,
            monitor.PREPARATION_TEAPOT_SHA256,
            "read-only-mount",
        )
        environment = monitor.worker_environment_rows(
            native_boundary_environment(proxy_port=19080)
        )
        supervisor = monitor.SupervisorPin(
            self.fixture.HELPER,
            self.fixture.config.pins[self.fixture.HELPER].sha256,
            (
                self.fixture.HELPER,
                "--self-sha256", self.fixture.config.pins[self.fixture.HELPER].sha256,
                "--codex-sha256", self.fixture.config.pins[self.fixture.CODEX].sha256,
                "--", self.fixture.CODEX,
            ),
            (self.fixture.CODEX,),
            19080,
        )
        config = replace(
            self.fixture.config,
            executables=(*self.fixture.config.executables, preparation_pin),
            worker_environment=environment,
            supervisor=supervisor,
            preparation_teapot_path=self.fixture.PREPARATION_TEAPOT,
            preparation_teapot_sha256=monitor.PREPARATION_TEAPOT_SHA256,
            preparation_root=self.fixture.PREPARATION_ROOT,
        )
        supervisor_process = monitor.Process(
            150, started=0.5, ended=9.0, exit_code=0,
            execs=[monitor.ExecImage(
                0.5, self.fixture.HELPER, list(supervisor.argv), "execve"
            )],
        )
        recipient = monitor.Process(
            151, parent=150, thread=True, clone_flags=monitor.CODEX_THREAD_CLONE_FLAGS,
            started=0.6, ended=8.9, exit_code=0,
        )
        codex = monitor.Process(
            200, parent=150, started=1.0, ended=8.0, exit_code=0,
            execs=[monitor.ExecImage(1.0, self.fixture.CODEX, [self.fixture.CODEX], "execve")],
        )
        codex_thread = monitor.Process(
            201, parent=200, thread=True, clone_flags=monitor.CODEX_THREAD_CLONE_FLAGS,
            started=1.1, ended=8.0, exit_code=0,
        )
        shell = monitor.Process(
            300, parent=201, started=2.0, ended=7.0, exit_code=0,
            execs=[monitor.ExecImage(2.0, self.fixture.SHELL,
                                     [self.fixture.SHELL, "-c", "demo"], "execve")],
        )
        demo_argv = [
            self.fixture.SCOURGE, "--format", "json", "demo", "/workspace/demo",
            "--teapot", self.fixture.PREPARATION_TEAPOT,
            "--investigation", self.fixture.INVESTIGATION,
            "--managed-guide", "false", "--referee-root", "/runtime/referee",
        ]
        demo = monitor.Process(
            400, parent=300, started=2.1, ended=4.0, exit_code=0,
            execs=[monitor.ExecImage(2.1, self.fixture.SCOURGE, demo_argv, "execve")],
        )
        fixture = monitor.Process(
            401, namespace_pid=17, parent=400, started=2.2, ended=5.0, exit_code=0,
            execs=[monitor.ExecImage(
                2.2, self.fixture.SCOURGE,
                [self.fixture.SCOURGE, "--_scourge-demo-fixture"], "execve",
            )],
        )
        recipient.signal_events.append(monitor.SignalEvent(
            5.1, "SIGCHLD", "CLD_EXITED", 17, 401, os.geteuid(), 0, 0, "a" * 64,
        ))
        trace = monitor.ParsedTrace(
            {row.pid: row for row in (
                supervisor_process, recipient, codex, codex_thread, shell, demo, fixture,
            )},
            0.5,
            9.0,
        )
        codex_snapshot = self.fixture.snapshot(
            200, config.pins[self.fixture.CODEX].sha256,
            target=self.fixture.CODEX, mode=0o755,
        )
        supervisor_snapshot = self.fixture.snapshot(
            150, config.pins[self.fixture.HELPER].sha256,
            target=self.fixture.HELPER, mode=0o755,
        )
        fixture_snapshot = self.fixture.snapshot(
            401, config.pins[self.fixture.SCOURGE].sha256,
            target=self.fixture.SCOURGE, mode=0o755,
        )
        snapshots = (supervisor_snapshot, codex_snapshot, fixture_snapshot)
        monitor._reconcile_signals(
            trace, {150, 151}, config.pins, config, snapshots,
        )

        for label, mutate in (
            ("duplicate", lambda: recipient.signal_events.append(recipient.signal_events[0])),
            ("late-parent", lambda: setattr(demo, "ended", 5.0)),
            ("wrong-role", lambda: fixture.execs[0].argv.__setitem__(1, "--version")),
            ("wrong-supervisor", lambda: supervisor_process.execs[0].argv.__setitem__(0, "/bad")),
            ("wrong-codex-origin", lambda: setattr(shell, "parent", 150)),
            ("codex-before-supervisor", lambda: setattr(codex, "started", 0.4)),
        ):
            with self.subTest(label=label):
                recipient.signal_events[:] = recipient.signal_events[:1]
                demo.ended = 4.0
                fixture.execs[0].argv[1] = "--_scourge-demo-fixture"
                supervisor_process.execs[0].argv[0] = self.fixture.HELPER
                shell.parent = 201
                codex.started = 1.0
                mutate()
                with self.assertRaisesRegex(monitor.MonitorError, "unreconciled-signal"):
                    monitor._reconcile_signals(
                        trace, {150, 151}, config.pins, config, snapshots,
                    )
        recipient.signal_events[:] = recipient.signal_events[:1]
        demo.ended = 4.0
        fixture.execs[0].argv[1] = "--_scourge-demo-fixture"
        supervisor_process.execs[0].argv[0] = self.fixture.HELPER
        shell.parent = 201
        codex.started = 1.0
        with self.assertRaisesRegex(monitor.MonitorError, "unreconciled-signal"):
            monitor._reconcile_signals(
                trace, {150, 151}, config.pins, config,
                (supervisor_snapshot, replace(codex_snapshot, sha256="f" * 64),
                 fixture_snapshot),
            )
        with self.assertRaisesRegex(monitor.MonitorError, "unreconciled-signal"):
            monitor._reconcile_signals(
                trace, {150, 151}, config.pins, config,
                (replace(supervisor_snapshot, sha256="f" * 64), codex_snapshot,
                 fixture_snapshot),
            )

    def test_only_exact_protected_reparented_demo_fixture_sigchld_is_reconciled(self):
        preparation_pin = monitor.ExecutablePin(
            self.fixture.PREPARATION_TEAPOT,
            monitor.PREPARATION_TEAPOT_SHA256,
            "read-only-mount",
        )
        environment = monitor.worker_environment_rows(
            native_boundary_environment(proxy_port=19080)
        )
        supervisor = monitor.SupervisorPin(
            self.fixture.HELPER,
            self.fixture.config.pins[self.fixture.HELPER].sha256,
            (
                self.fixture.HELPER,
                "--self-sha256", self.fixture.config.pins[self.fixture.HELPER].sha256,
                "--codex-sha256", self.fixture.config.pins[self.fixture.CODEX].sha256,
                "--protected-demo",
                "--scourge-sha256", self.fixture.config.pins[self.fixture.SCOURGE].sha256,
                "--teapot-sha256", monitor.PREPARATION_TEAPOT_SHA256,
                "--investigation-sha256",
                self.fixture.config.pins[self.fixture.INVESTIGATION].sha256,
                "--", self.fixture.CODEX,
            ),
            (self.fixture.CODEX,),
            19080,
        )
        config = replace(
            self.fixture.config,
            executables=(*self.fixture.config.executables, preparation_pin),
            worker_environment=environment,
            supervisor=supervisor,
            protected_root=monitor.ProtectedRootPin(
                71, 72, os.geteuid(), os.getegid(), 0o700
            ),
            preparation_teapot_path=self.fixture.PREPARATION_TEAPOT,
            preparation_teapot_sha256=monitor.PREPARATION_TEAPOT_SHA256,
            preparation_root=self.fixture.PREPARATION_ROOT,
        )
        start_argv = [
            self.fixture.SCOURGE, "--format", "json", "demo", "/workspace/demo",
            "--teapot", self.fixture.PREPARATION_TEAPOT,
            "--investigation", self.fixture.INVESTIGATION,
            "--managed-guide", "false", "--evaluator-owned",
        ]

        def scenario():
            supervisor_process = monitor.Process(
                150, started=0.5, ended=9.0, exit_code=0,
                execs=[monitor.ExecImage(
                    0.5, self.fixture.HELPER, list(supervisor.argv), "execve"
                )],
            )
            recipient = monitor.Process(
                151, parent=150, thread=True,
                clone_flags=monitor.CODEX_THREAD_CLONE_FLAGS,
                started=0.6, ended=8.9, exit_code=0,
            )
            start = monitor.Process(
                400, parent=150, started=1.0, ended=2.0, exit_code=0,
                execs=[monitor.ExecImage(
                    1.0, self.fixture.SCOURGE, list(start_argv), "execve"
                )],
            )
            fixture = monitor.Process(
                401, namespace_pid=17, parent=400, started=1.1, ended=8.0,
                exit_code=0, execs=[monitor.ExecImage(
                    1.1, self.fixture.SCOURGE,
                    [self.fixture.SCOURGE, "--_scourge-demo-fixture"], "execve",
                )],
            )
            codex = monitor.Process(
                200, parent=150, started=3.0, ended=7.0, exit_code=0,
                execs=[monitor.ExecImage(
                    3.0, self.fixture.CODEX, [self.fixture.CODEX], "execve"
                )],
            )
            codex_thread = monitor.Process(
                201, parent=200, thread=True,
                clone_flags=monitor.CODEX_THREAD_CLONE_FLAGS,
                started=3.1, ended=6.9, exit_code=0,
            )
            recipient.signal_events.append(monitor.SignalEvent(
                8.1, "SIGCHLD", "CLD_EXITED", 17, 401, os.geteuid(),
                0, 0, "a" * 64,
            ))
            trace = monitor.ParsedTrace(
                {row.pid: row for row in (
                    supervisor_process, recipient, start, fixture, codex, codex_thread,
                )},
                0.5,
                9.0,
            )
            snapshots = [
                self.fixture.snapshot(
                    150, config.pins[self.fixture.HELPER].sha256,
                    target=self.fixture.HELPER, mode=0o755,
                ),
                self.fixture.snapshot(
                    400, config.pins[self.fixture.SCOURGE].sha256,
                    target=self.fixture.SCOURGE, mode=0o755,
                ),
                self.fixture.snapshot(
                    401, config.pins[self.fixture.SCOURGE].sha256,
                    target=self.fixture.SCOURGE, mode=0o755,
                ),
                self.fixture.snapshot(
                    200, config.pins[self.fixture.CODEX].sha256,
                    target=self.fixture.CODEX, mode=0o755,
                ),
            ]
            return trace, snapshots

        trace, snapshots = scenario()
        monitor._reconcile_signals(
            trace, {150, 151}, config.pins, config, snapshots,
        )

        def duplicate(trace, snapshots):
            trace.processes[151].signal_events.append(
                trace.processes[151].signal_events[0]
            )

        def wrong_parent(trace, snapshots):
            trace.processes[400].parent = 200

        def wrong_start_argv(trace, snapshots):
            trace.processes[400].execs[0].argv[-1] = "--referee-root"

        def wrong_fixture_argv(trace, snapshots):
            trace.processes[401].execs[0].argv[-1] = "--version"

        def wrong_snapshot(process_id):
            def mutate(trace, snapshots):
                index = next(
                    index for index, row in enumerate(snapshots)
                    if row.process_id == process_id
                )
                snapshots[index] = replace(snapshots[index], sha256="f" * 64)
            return mutate

        def missing_codex(trace, snapshots):
            del trace.processes[200]
            del trace.processes[201]

        def ambiguous_codex(trace, snapshots):
            trace.processes[202] = monitor.Process(
                202, parent=150, started=3.2, ended=6.8, exit_code=0,
                execs=[monitor.ExecImage(
                    3.2, self.fixture.CODEX, [self.fixture.CODEX], "execve"
                )],
            )
            snapshots.append(self.fixture.snapshot(
                202, config.pins[self.fixture.CODEX].sha256,
                target=self.fixture.CODEX, mode=0o755,
            ))

        def no_overlap(trace, snapshots):
            trace.processes[200].started = 8.1
            trace.processes[200].execs[0].stamp = 8.1
            trace.processes[200].ended = 8.8
            trace.processes[201].started = 8.2
            trace.processes[201].ended = 8.7

        def start_overlaps_codex(trace, snapshots):
            trace.processes[400].ended = 3.5

        def early_fixture_exit(trace, snapshots):
            trace.processes[401].ended = 6.0

        def failed_start(trace, snapshots):
            trace.processes[400].exit_code = 1

        def replace_signal(trace, **changes):
            events = trace.processes[151].signal_events
            events[0] = replace(events[0], **changes)

        def failed_fixture(trace, snapshots):
            trace.processes[401].exit_code = 1
            replace_signal(trace, status=1)

        def wrong_sender(trace, snapshots):
            replace_signal(trace, sender_pid=18, sender_host_pid=402)

        def wrong_status(trace, snapshots):
            replace_signal(trace, status=1)

        def early_signal(trace, snapshots):
            replace_signal(trace, stamp=7.9)

        def late_signal(trace, snapshots):
            replace_signal(trace, stamp=9.1)

        mutations = {
            "duplicate-signal": duplicate,
            "wrong-start-parent": wrong_parent,
            "wrong-start-argv": wrong_start_argv,
            "wrong-fixture-argv": wrong_fixture_argv,
            "wrong-supervisor-snapshot": wrong_snapshot(150),
            "wrong-start-snapshot": wrong_snapshot(400),
            "wrong-fixture-snapshot": wrong_snapshot(401),
            "wrong-codex-snapshot": wrong_snapshot(200),
            "missing-codex": missing_codex,
            "ambiguous-codex": ambiguous_codex,
            "no-overlap": no_overlap,
            "start-overlaps-codex": start_overlaps_codex,
            "early-fixture-exit": early_fixture_exit,
            "failed-start": failed_start,
            "failed-fixture": failed_fixture,
            "wrong-sender": wrong_sender,
            "wrong-status": wrong_status,
            "early-signal": early_signal,
            "late-signal": late_signal,
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                trace, snapshots = scenario()
                mutate(trace, snapshots)
                with self.assertRaisesRegex(monitor.MonitorError, "unreconciled-signal"):
                    monitor._reconcile_signals(
                        trace, {150, 151}, config.pins, config, snapshots,
                    )

    def test_exact_teapot_child_is_retained_but_mismatch_and_grandchild_fail(self):
        argv = [Fixture.TEAPOT, "--json", "rules", "list"]
        trace, raw = self.fixture.child_trace(Fixture.TEAPOT, argv, b'{"ok":true}\n')
        value, outputs = self.fixture.project(trace, raw)
        child = value["commands"][0]["executions"][1]
        self.assertEqual((child["role"], child["parent_process_id"], child["exit_code"]), ("teapot", 300, 0))
        self.assertEqual(outputs.teapot, {301: b'{"ok":true}\n'})

        mismatch = trace.decode().replace(hx(Fixture.TEAPOT), hx(Fixture.HELPER)).encode()
        with self.assertRaises(monitor.MonitorError):
            self.fixture.project(mismatch, raw)
        grandchild = trace.decode().replace(
            write(301, 2.4, b'{"ok":true}\n'),
            clone(301, 2.35, 302) + execve(302, 2.36, Fixture.HELPER, [Fixture.HELPER])
            + exited(302, 2.37, 0) + write(301, 2.4, b'{"ok":true}\n'),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "approved-child-process"):
            self.fixture.project(grandchild, raw)
        laundered = trace.decode().replace(
            execve(301, 2.3, Fixture.TEAPOT, argv),
            execve(301, 2.21, Fixture.SHELL, [Fixture.SHELL, "-c", "true"])
            + write(301, 2.22, b"forged", fd=3)
            + execve(301, 2.3, Fixture.TEAPOT, argv),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "approved-child-role-prefix"):
            self.fixture.project(laundered, raw)

    def test_bound_teapot_requires_exact_live_snapshot(self):
        path = "/proc/self/fd/7"
        trace, raw = self.fixture.child_trace(
            path, [Fixture.TEAPOT, "--json", "proxy", "status"], b'{"ok":true}\n'
        )
        sha = self.fixture.config.teapot_sha256
        snapshot = self.fixture.snapshot(301, sha)
        value, outputs = self.fixture.project(trace, raw, [snapshot])
        child = value["commands"][0]["executions"][1]
        self.assertEqual(child["role"], "teapot")
        self.assertEqual(child["resolved_executable"]["sha256"], sha)
        self.assertEqual(outputs.teapot[301], b'{"ok":true}\n')
        for bad in (
            [], [self.fixture.snapshot(301, "f" * 64)],
            [self.fixture.snapshot(301, sha, mode=0o700)],
            [self.fixture.snapshot(301, sha, target="/tmp/child (deleted)")],
            [self.fixture.snapshot(301, sha, regular=False)],
            [self.fixture.snapshot(301, sha, parent_mode=0o755)],
        ):
            with self.subTest(snapshot=bad):
                with self.assertRaises(monitor.MonitorError):
                    self.fixture.project(trace, raw, bad)

    def test_bound_investigation_has_fd_argv0_and_recognized_grammar(self):
        path = "/proc/self/fd/9"
        argv = [path, "--format", "json", "--actor", "agent:scourge", "--workspace", "/case/work",
                "capture", "begin", "--input", "-"]
        trace, raw = self.fixture.child_trace(path, argv, b'{"capture":"ok"}\n')
        snapshot = self.fixture.snapshot(301, self.fixture.config.investigation_sha256)
        value, outputs = self.fixture.project(trace, raw, [snapshot])
        self.assertEqual(value["commands"][0]["executions"][1]["role"], "investigation")
        self.assertEqual(outputs.investigation[301], b'{"capture":"ok"}\n')

        bad_argv = [path, "--format", "json", "--actor", "agent:scourge", "shell", "-c", "id"]
        bad_trace, bad_raw = self.fixture.child_trace(path, bad_argv, b"bad\n")
        with self.assertRaisesRegex(monitor.MonitorError, "unqualified-bound"):
            self.fixture.project(bad_trace, bad_raw, [snapshot])

        laundered = trace.decode().replace(
            execve(301, 2.3, path, argv),
            execve(301, 2.21, Fixture.SHELL, [Fixture.SHELL, "-c", "true"])
            + write(301, 2.22, b"forged", fd=3)
            + execve(301, 2.3, path, argv),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "approved-child-role-prefix"):
            self.fixture.project(laundered, raw, [snapshot])
        base = [
            path, "--format", "json", "--actor", "agent:scourge", "--workspace", "/case/work",
        ]
        self.assertTrue(monitor._investigation_argv(
            base + ["--case", "case-1", "show", "record-1", "--depth", "full"], path
        ))
        self.assertTrue(monitor._investigation_argv(
            base + ["--case", "case-1", "evidence", "read", "artifact-1", "--selector-file", "-"], path
        ))
        for near_miss in (
            [path, "--format", "json", "--actor", "scourge", *base[5:]],
            base + ["--case", "case-1", "show", "record-1", "--depth", "shallow"],
            base + ["--case", "case-1", "evidence", "read", "artifact-1", "--selector", "-"],
            [Fixture.INVESTIGATION, *base[1:], "--case", "case-1", "show", "record-1", "--depth", "full"],
        ):
            self.assertFalse(monitor._investigation_argv(near_miss, path))

    def test_investigation_parser_matches_every_native_transport_form(self):
        path = "/proc/self/fd/19"
        actor = [path, "--format", "json", "--actor", "agent:scourge"]
        workspace = [*actor, "--workspace", "/runtime/investigation"]
        digest = "a" * 64
        accepted = [
            [path, "--version"],
            [*actor, "init", "/runtime/investigation", "--no-vault", "--import-root", "/workspace"],
            [*workspace, "config", "get", "import_roots"],
            [*workspace, "ingest", "--input", "/workspace/manifest.json"],
            [*workspace, "capture", "begin", "--input", "-"],
            [*workspace, "capture", "attach", "--input", "-"],
            [*workspace, "capture", "finalize", "--input", "-"],
            [*workspace, "capture", "recover", "--handle", "capture-1"],
            [*workspace, "receipt", "scourge/evidence/case-v1"],
            [*workspace, "receipt", f"scourge/record/{digest}"],
            [*workspace, "receipt", f"scourge/verification-publication/{digest}"],
            [*workspace, "case", "new", "Scourge evidence", "--mode", "record",
             "--command-id", "scourge/evidence/case-v1"],
            [*workspace, "--case", "case-1", "show", "record-1", "--depth", "full"],
            [*workspace, "--case", "case-1", "evidence", "read", "artifact-1",
             "--selector-file", "-"],
        ]
        for argv in accepted:
            with self.subTest(argv=argv):
                self.assertTrue(monitor._investigation_argv(argv, path))
        rejected = [
            [path, "init", "/runtime/investigation", "--no-vault", "--import-root", "/workspace"],
            [path, "--format", "json", "--actor", "scourge", *workspace[5:]],
            [*workspace, "receipt", "scourge/evidence/case-v2"],
            [*workspace, "receipt", f"scourge/record/{digest}", "--extra"],
            [*workspace, "case", "new", "Scourge evidence", "--mode", "record",
             "--command-id", "other"],
            [*workspace, "--case", "case-1", "show", "record-1", "--depth", "summary"],
            [*workspace, "--case", "case-1", "evidence", "read", "artifact-1",
             "--selector-file", "/tmp/selector"],
        ]
        for argv in rejected:
            with self.subTest(argv=argv):
                self.assertFalse(monitor._investigation_argv(argv, path))

    def test_historical_demo_teapot_and_fixture_are_exact_and_quiescent(self):
        preparation_pin = monitor.ExecutablePin(
            Fixture.PREPARATION_TEAPOT,
            monitor.PREPARATION_TEAPOT_SHA256,
            "read-only-mount",
        )
        config = replace(
            self.fixture.config,
            executables=(*self.fixture.config.executables, preparation_pin),
            worker_environment=monitor.worker_environment_rows(
                native_boundary_environment(proxy_port=19080)
            ),
            preparation_teapot_path=Fixture.PREPARATION_TEAPOT,
            preparation_teapot_sha256=monitor.PREPARATION_TEAPOT_SHA256,
            preparation_root=Fixture.PREPARATION_ROOT,
        )
        start_argv = [
            Fixture.SCOURGE, "--format", "json", "demo", "/workspace/demo",
            "--teapot", Fixture.PREPARATION_TEAPOT,
            "--investigation", Fixture.INVESTIGATION,
            "--managed-guide", "false", "--referee-root", "/runtime/referee",
        ]
        stop_argv = [
            Fixture.SCOURGE, "--format", "json", "demo", "--stop", "/workspace/demo",
        ]
        project = "/runtime/state/scourge/demo-private/project"
        configure_argv = [
            Fixture.STAGED_TEAPOT, "--project", project, "--json", "projects", "init",
        ]
        engine_argv = [
            Fixture.STAGED_TEAPOT, "--project", project, "--json", "proxy", "start",
            "--listen", "127.0.0.1:0", "--lock-policy", "--pass",
            "/runtime/state/scourge/demo-private/demo.pass.toml",
        ]
        engine_stop_argv = [
            Fixture.STAGED_TEAPOT, "--project", project, "--json", "proxy", "stop",
        ]
        engine = {
            "build": "0.1.0",
            "control_socket": (
                "/tmp/scourge-demo-Ab12z9/teapot/"
                "0123456789abcdef0123456789abcdef/control.sock"
            ),
            "enforced": False,
            "instance": "fedcba9876543210fedcba9876543210",
            "listener": "127.0.0.1:19001",
            "mode": "regular",
            "pass": "/runtime/state/scourge/demo-private/demo.pass.toml",
            "pid": 91,
            "policy_locked": True,
            "project": project,
            "project_id": "0123456789abcdef0123456789abcdef",
            "started_at": "2026-11-26T12:34:56.123456789Z",
        }
        engine_started = json.dumps(engine, separators=(",", ":")).encode() + b"\n"
        engine_settled = json.dumps({
            "advice": [],
            "proxy": {
                "engine": engine,
                "state": "stopped",
                "stopped": {
                    "capture_error": None,
                    "control_error": None,
                    "lines": [],
                    "quiescent": True,
                    "self_stop": None,
                },
            },
        }, separators=(",", ":")).encode() + b"\n"
        engine_stopped = json.dumps({
            "advice": [],
            "proxy": {
                "instance": engine["instance"],
                "pid": engine["pid"],
                "stopped": True,
                "was_running": True,
            },
        }, separators=(",", ":")).encode() + b"\n"
        item = command("item-demo", "protected demo", "start\nstop\n")
        raw = native("session-demo", [item])
        trace = "".join([
            execve(100, 1.0, "/usr/bin/podman", ["podman"]),
            clone(100, 1.1, 200), execve(200, 1.2, Fixture.CODEX, [Fixture.CODEX]),
            clone(200, 2.0, 300),
            execve(300, 2.01, Fixture.SHELL, [Fixture.SHELL, "-c", "protected demo"]),
            clone(300, 2.04, 305),
            execve(305, 2.05, Fixture.BASH, [
                Fixture.BASH, "-c",
                "printf '%s\\n' 'offline supervisor proxy probe' > /dev/tcp/127.0.0.1/19080",
            ]),
            write(305, 2.055, monitor.PROXY_PROBE_OUTPUT), exited(305, 2.06, 0),
            clone(300, 2.1, 310), execve(310, 2.11, Fixture.SCOURGE, start_argv),
            clone(310, 2.2, 320),
            execve(320, 2.21, Fixture.SCOURGE, [Fixture.SCOURGE, "--_scourge-demo-fixture"]),
            clone(320, 2.3, 340), execve(340, 2.31, Fixture.STAGED_TEAPOT, engine_argv),
            write(340, 2.32, engine_started),
            clone(310, 2.4, 330), execve(330, 2.41, Fixture.STAGED_TEAPOT, configure_argv),
            write(330, 2.42, b'{"configured":true}\n'), exited(330, 2.43, 0),
            write(310, 2.5, b"start\n"), exited(310, 2.51, 0),
            clone(300, 2.6, 350), execve(350, 2.61, Fixture.SCOURGE, stop_argv),
            clone(320, 2.62, 345), execve(345, 2.63, Fixture.STAGED_TEAPOT, engine_stop_argv),
            write(340, 2.64, engine_settled), write(345, 2.65, engine_stopped),
            exited(340, 2.66, 0), exited(345, 2.67, 0), exited(320, 2.68, 0),
            write(350, 2.69, b"stop\n"), exited(350, 2.70, 0), exited(300, 2.71, 0),
            write(200, 2.8, raw), exited(200, 2.9, 0), exited(100, 3.0, 0),
        ]).encode()
        snapshots = [
            self.fixture.snapshot(
                pid, monitor.PREPARATION_TEAPOT_SHA256,
                target=Fixture.STAGED_TEAPOT,
            )
            for pid in (330, 340, 345)
        ]
        value, outputs = monitor.project_trace(
            monitor.parse_trace(trace), raw, config,
            attempt_id="attempt-demo", assignment_sha256="a" * 64,
            monitor_sha256="b" * 64, launch_sha256="c" * 64,
            prompt_sha256="d" * 64, prompt_size_bytes=1,
            raw_trace_sha256=hashlib.sha256(trace).hexdigest(),
            exec_snapshots=snapshots,
        )
        roles = [row["role"] for row in value["commands"][0]["executions"]]
        self.assertEqual(roles.count("scourge-demo-fixture"), 1)
        self.assertEqual(roles.count("teapot-preparation"), 3)
        self.assertEqual(value["teapot_lanes"]["historical_engine_child"]["execution_count"], 3)
        self.assertEqual(outputs.teapot[330], b'{"configured":true}\n')
        self.assertEqual(outputs.teapot[340], engine_started + engine_settled)
        self.assertEqual(outputs.teapot[345], engine_stopped)
        pair = value["commands"][0]["demo_preparation"]
        self.assertEqual(pair["contract"], "historical-teapot-proxy-start-stop-v1")
        self.assertEqual(pair["start_process_id"], 340)
        self.assertEqual(pair["stop_process_id"], 345)
        self.assertEqual(pair["start_stdout_sha256"], hashlib.sha256(
            engine_started + engine_settled
        ).hexdigest())
        self.assertEqual(pair["stop_stdout_sha256"], hashlib.sha256(engine_stopped).hexdigest())
        self.assertEqual(pair["completion_write_order"], ["start-settled", "stop-ack"])

        raced_completion = trace.decode().replace(
            write(340, 2.64, engine_settled) + write(345, 2.65, engine_stopped),
            write(345, 2.64, engine_stopped) + write(340, 2.65, engine_settled),
        ).encode()
        raced_value, _raced_outputs = monitor.project_trace(
            monitor.parse_trace(raced_completion), raw, config,
            attempt_id="attempt-demo", assignment_sha256="a" * 64,
            monitor_sha256="b" * 64, launch_sha256="c" * 64,
            prompt_sha256="d" * 64, prompt_size_bytes=1,
            raw_trace_sha256=hashlib.sha256(raced_completion).hexdigest(),
            exec_snapshots=snapshots,
        )
        self.assertEqual(
            raced_value["commands"][0]["demo_preparation"]["completion_write_order"],
            ["stop-ack", "start-settled"],
        )

        early_completion = trace.decode().replace(
            write(340, 2.64, engine_settled), write(340, 2.625, engine_settled)
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "demo-engine-output-order"):
            monitor.project_trace(
                monitor.parse_trace(early_completion), raw, config,
                attempt_id="attempt-demo", assignment_sha256="a" * 64,
                monitor_sha256="b" * 64, launch_sha256="c" * 64,
                prompt_sha256="d" * 64, prompt_size_bytes=1,
                raw_trace_sha256=hashlib.sha256(early_completion).hexdigest(),
                exec_snapshots=snapshots,
            )

        missing_engine_stop_text = trace.decode()
        for event in (
            clone(320, 2.62, 345),
            execve(345, 2.63, Fixture.STAGED_TEAPOT, engine_stop_argv),
            write(345, 2.65, engine_stopped),
            exited(345, 2.67, 0),
        ):
            missing_engine_stop_text = missing_engine_stop_text.replace(event, "")
        missing_engine_stop = missing_engine_stop_text.encode()
        with self.assertRaisesRegex(monitor.MonitorError, "demo-fixture-child-mismatch"):
            monitor.project_trace(
                monitor.parse_trace(missing_engine_stop), raw, config,
                attempt_id="attempt-demo", assignment_sha256="a" * 64,
                monitor_sha256="b" * 64, launch_sha256="c" * 64,
                prompt_sha256="d" * 64, prompt_size_bytes=1,
                raw_trace_sha256=hashlib.sha256(missing_engine_stop).hexdigest(),
                exec_snapshots=snapshots,
            )
        extra_engine_stop = trace.decode().replace(
            clone(320, 2.62, 345),
            clone(320, 2.615, 346) + clone(320, 2.62, 345)
            + execve(346, 2.625, Fixture.STAGED_TEAPOT, engine_stop_argv)
            + exited(346, 2.626, 0),
        ).encode()
        extra_snapshots = [
            *snapshots,
            self.fixture.snapshot(
                346, monitor.PREPARATION_TEAPOT_SHA256,
                target=Fixture.STAGED_TEAPOT,
            ),
        ]
        with self.assertRaisesRegex(monitor.MonitorError, "demo-fixture-child-mismatch"):
            monitor.project_trace(
                monitor.parse_trace(extra_engine_stop), raw, config,
                attempt_id="attempt-demo", assignment_sha256="a" * 64,
                monitor_sha256="b" * 64, launch_sha256="c" * 64,
                prompt_sha256="d" * 64, prompt_size_bytes=1,
                raw_trace_sha256=hashlib.sha256(extra_engine_stop).hexdigest(),
                exec_snapshots=extra_snapshots,
            )
        reordered_engine_stop = trace.decode().replace(
            clone(320, 2.62, 345), clone(320, 2.25, 345)
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "demo-engine-mismatch"):
            monitor.project_trace(
                monitor.parse_trace(reordered_engine_stop), raw, config,
                attempt_id="attempt-demo", assignment_sha256="a" * 64,
                monitor_sha256="b" * 64, launch_sha256="c" * 64,
                prompt_sha256="d" * 64, prompt_size_bytes=1,
                raw_trace_sha256=hashlib.sha256(reordered_engine_stop).hexdigest(),
                exec_snapshots=snapshots,
            )
        wrong_binary_snapshots = [
            replace(snapshot, sha256="f" * 64) if snapshot.process_id == 345 else snapshot
            for snapshot in snapshots
        ]
        with self.assertRaisesRegex(monitor.MonitorError, "unsafe-preparation-teapot"):
            monitor.project_trace(
                monitor.parse_trace(trace), raw, config,
                attempt_id="attempt-demo", assignment_sha256="a" * 64,
                monitor_sha256="b" * 64, launch_sha256="c" * 64,
                prompt_sha256="d" * 64, prompt_size_bytes=1,
                raw_trace_sha256=hashlib.sha256(trace).hexdigest(),
                exec_snapshots=wrong_binary_snapshots,
            )
        tampered_output = trace.replace(b'\\x74\\x72\\x75\\x65', b'\\x6e\\x75\\x6c\\x6c', 1)
        with self.assertRaisesRegex(monitor.MonitorError, "demo-engine-output"):
            monitor.project_trace(
                monitor.parse_trace(tampered_output), raw, config,
                attempt_id="attempt-demo", assignment_sha256="a" * 64,
                monitor_sha256="b" * 64, launch_sha256="c" * 64,
                prompt_sha256="d" * 64, prompt_size_bytes=1,
                raw_trace_sha256=hashlib.sha256(tampered_output).hexdigest(),
                exec_snapshots=snapshots,
            )
        split_probe = trace.decode().replace(
            write(305, 2.055, monitor.PROXY_PROBE_OUTPUT),
            write(305, 2.054, monitor.PROXY_PROBE_OUTPUT[:10])
            + write(305, 2.055, monitor.PROXY_PROBE_OUTPUT[10:]),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "unqualified-shell-helper"):
            monitor.project_trace(
                monitor.parse_trace(split_probe), raw, config,
                attempt_id="attempt-demo", assignment_sha256="a" * 64,
                monitor_sha256="b" * 64, launch_sha256="c" * 64,
                prompt_sha256="d" * 64, prompt_size_bytes=1,
                raw_trace_sha256=hashlib.sha256(split_probe).hexdigest(),
                exec_snapshots=snapshots,
            )
        probe_command = (
            "printf '%s\\n' 'offline supervisor proxy probe' > /dev/tcp/127.0.0.1/19080"
        )
        wrong_destination = trace.decode().replace(
            hx(probe_command), hx(probe_command.replace("19080", "19081"))
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "unqualified-shell-helper"):
            monitor.project_trace(
                monitor.parse_trace(wrong_destination), raw, config,
                attempt_id="attempt-demo", assignment_sha256="a" * 64,
                monitor_sha256="b" * 64, launch_sha256="c" * 64,
                prompt_sha256="d" * 64, prompt_size_bytes=1,
                raw_trace_sha256=hashlib.sha256(wrong_destination).hexdigest(),
                exec_snapshots=snapshots,
            )
        self.assertFalse(monitor._historical_teapot_argv(
            [Fixture.STAGED_TEAPOT, "--project", project, "--json", "shell", "-c", "id"],
            Fixture.STAGED_TEAPOT,
            Fixture.PREPARATION_ROOT,
        ))

    def test_codex_bootstrap_helpers_are_exact_pretool_infrastructure(self):
        getconf = "/usr/bin/getconf"
        config = replace(
            self.fixture.config,
            executables=(*self.fixture.config.executables, monitor.ExecutablePin(
                getconf, "e" * 64, "image"
            )),
            codex_bootstrap=True,
        )
        base = "/runtime/codex-home/tmp/arg0-linux/codex-arg0abc123"
        rows = []
        stamp = 1.3
        for cycle in range(3):
            lsb = 210 + cycle * 2
            get = lsb + 1
            rows.extend([
                clone(200, stamp, lsb),
                failed_execve(lsb, stamp + .01, f"{base}/lsb_release", ["lsb_release", "-a"]),
                failed_execve(lsb, stamp + .02, "/opt/scourge-bin/lsb_release", ["lsb_release", "-a"]),
                failed_execve(lsb, stamp + .03, "/usr/bin/lsb_release", ["lsb_release", "-a"]),
                failed_execve(lsb, stamp + .04, "/bin/lsb_release", ["lsb_release", "-a"]),
                exited(lsb, stamp + .05, 127),
                clone(200, stamp + .06, get),
                failed_execve(get, stamp + .07, f"{base}/getconf", ["getconf", "LONG_BIT"]),
                failed_execve(get, stamp + .08, "/opt/scourge-bin/getconf", ["getconf", "LONG_BIT"]),
                execve(get, stamp + .09, getconf, ["getconf", "LONG_BIT"]),
                write(get, stamp + .10, b"64\n"),
                exited(get, stamp + .11, 0),
            ])
            stamp += .2
        trace = self.fixture.trace.decode().replace(
            clone(200, 2.0, 300), "".join(rows) + clone(200, 2.0, 300)
        ).encode()
        value, _outputs = monitor.project_trace(
            monitor.parse_trace(trace), self.fixture.raw, config,
            attempt_id="attempt-bootstrap", assignment_sha256="a" * 64,
            monitor_sha256="b" * 64, launch_sha256="c" * 64,
            prompt_sha256="d" * 64, prompt_size_bytes=1,
            raw_trace_sha256=hashlib.sha256(trace).hexdigest(),
        )
        bootstrap = value["infrastructure"]["bootstrap"]
        self.assertEqual(len(bootstrap), 6)
        self.assertEqual(
            [row["infrastructure_role"] for row in bootstrap],
            ["codex-os-detection-lsb_release", "codex-os-detection-getconf"] * 3,
        )
        self.assertEqual(value["infrastructure"]["bootstrap_contract"],
                         "codex-0.172-os-detection-v1")

        wrong = trace.decode().replace(write(211, 1.4, b"64\n"), write(211, 1.4, b"32\n")).encode()
        with self.assertRaises(monitor.MonitorError):
            monitor.project_trace(
                monitor.parse_trace(wrong), self.fixture.raw, config,
                attempt_id="attempt-bootstrap", assignment_sha256="a" * 64,
                monitor_sha256="b" * 64, launch_sha256="c" * 64,
                prompt_sha256="d" * 64, prompt_size_bytes=1,
                raw_trace_sha256=hashlib.sha256(wrong).hexdigest(),
            )

    def test_codex_process_setup_is_one_exact_pinned_tool_launcher(self):
        config = replace(
            self.fixture.config, codex_bootstrap=True,
            codex_setup_device=20, codex_setup_inode=21,
            codex_setup_fd_ceiling=256,
            codex_setup_fd_access_modes=(os.O_WRONLY, os.O_WRONLY),
        )
        command_text = self.fixture.items[0]["command"]
        setup_argv = [
            "/proc/self/exe", "--codex-run-as-process-setup", "40", "134", "pipe", "",
            "/workspace", Fixture.SHELL, Fixture.SHELL, "-lc", command_text,
        ]
        trace = "".join([
            execve(200, 1.0, Fixture.CODEX, [Fixture.CODEX]),
            clone(200, 1.1, 300, monitor.CODEX_PROCESS_SETUP_CLONE_FLAGS),
            execve(300, 1.2, "/proc/self/exe", setup_argv),
            write(300, 1.25, b"\0", fd=40),
            execve(300, 1.3, Fixture.SHELL, [Fixture.SHELL, "-lc", command_text]),
            exited(300, 1.4, 0), exited(200, 1.5, 0),
        ]).encode()
        codex_sha = config.pins[Fixture.CODEX].sha256
        shell_sha = config.pins[Fixture.SHELL].sha256
        snapshots = [
            self.fixture.snapshot(
                200, codex_sha, sequence=1, target=Fixture.CODEX,
                device=20, inode=21, mode=0o755,
            ),
            self.fixture.snapshot(
                300, codex_sha, sequence=1, target=Fixture.CODEX,
                device=20, inode=21, mode=0o755, observed_monotonic_ns=101,
                process_setup_fds=(
                    monitor.ExecFdSnapshot(40, "pipe:[401]", 50, 401,
                                           stat.S_IFIFO | 0o600, os.O_WRONLY),
                    monitor.ExecFdSnapshot(134, "pipe:[402]", 50, 402,
                                           stat.S_IFIFO | 0o600, os.O_WRONLY),
                ),
                process_setup_observations=3,
                process_setup_topology_status="observed",
            ),
            self.fixture.snapshot(
                300, shell_sha, sequence=2, target="/usr/bin/dash",
                device=30, inode=31, mode=0o755, observed_monotonic_ns=102,
            ),
        ]
        parsed = monitor.parse_trace(trace)
        process = parsed.processes[300]
        pin, role, snapshot = monitor._validate_image(
            process, config.pins, config, snapshots
        )
        self.assertEqual(role, "codex-tool-launcher")
        self.assertEqual(pin.sha256, shell_sha)
        self.assertEqual(snapshot.target, "/usr/bin/dash")
        process.signal_events.append(monitor.SignalEvent(
            1.26, "SIGURG", "SI_TKILL", 300, 300, os.geteuid(), None, 1,
            "a" * 64,
        ))
        monitor._reconcile_signals(parsed, {300}, config.pins, config, snapshots)
        for stamp, epoch in ((1.19, 0), (1.31, 2), (1.6, 2)):
            with self.subTest(sigurg_stamp=stamp, sigurg_epoch=epoch):
                process.signal_events[0] = replace(
                    process.signal_events[0], stamp=stamp, exec_epoch=epoch
                )
                with self.assertRaisesRegex(monitor.MonitorError, "unreconciled-signal"):
                    monitor._reconcile_signals(
                        parsed, {300}, config.pins, config, snapshots
                    )
        process.signal_events[0] = replace(
            process.signal_events[0], stamp=1.26, exec_epoch=1
        )
        monitor._bind_command_root(process, self.fixture.items[0], config, {200}, snapshots)
        membership = monitor._codex_parent_membership(
            parsed, process, 200, {200}, config.pins, config, snapshots
        )
        self.assertEqual(membership["direct_parent_thread_id"], 200)
        self.assertEqual(membership["thread_chain"], [])
        row = monitor._execution(
            parsed, process, pin, {300}, config.pins, role, snapshot, snapshots
        )
        self.assertEqual(
            [entry["binary_sha256"] for entry in row["exec_chain"]],
            [codex_sha, shell_sha],
        )
        with self.assertRaisesRegex(monitor.MonitorError, "codex-process-setup-fd"):
            monitor._validate_image(
                process, config.pins, config,
                [snapshots[0], replace(snapshots[2], sequence=1)],
            )
        unavailable = replace(
            snapshots[1], process_setup_fds=(),
            process_setup_topology_status="unavailable-fd-134",
        )
        unavailable_pin, unavailable_role, _ = monitor._validate_image(
            process, config.pins, config, [snapshots[0], unavailable, snapshots[2]]
        )
        self.assertEqual((unavailable_pin.sha256, unavailable_role),
                         (shell_sha, "codex-tool-launcher"))
        for label, marker in (
            ("wrong-unavailable-fd", "unavailable-fd-7"),
            ("wrong-unavailable-prefix", "unavailable-fd-drift"),
        ):
            with self.subTest(label=label), self.assertRaisesRegex(
                monitor.MonitorError, "codex-process-setup-fd"
            ):
                monitor._validate_image(
                    process, config.pins, config,
                    [snapshots[0], replace(
                        unavailable, process_setup_topology_status=marker,
                    ), snapshots[2]],
                )

        mutations = {
            "fd": [*setup_argv[:2], "41", *setup_argv[3:]],
            "mode": [*setup_argv[:4], "socketpair", *setup_argv[5:]],
            "workspace": [*setup_argv[:6], "/tmp", *setup_argv[7:]],
            "shell": [*setup_argv[:-1], "other"],
        }
        for label, argv in mutations.items():
            with self.subTest(label=label):
                changed = trace.decode().replace(
                    execve(300, 1.2, "/proc/self/exe", setup_argv),
                    execve(300, 1.2, "/proc/self/exe", argv),
                ).encode()
                expected_error = (
                    "codex-process-setup-signal" if label == "fd" else "unresolved-exec-chain"
                )
                with self.assertRaisesRegex(monitor.MonitorError, expected_error):
                    monitor._validate_image(
                        monitor.parse_trace(changed).processes[300],
                        config.pins, config, snapshots,
                    )
        descriptor_mutations = {
            "equal": [*setup_argv[:3], "40", *setup_argv[4:]],
            "reserved": [*setup_argv[:3], "4", *setup_argv[4:]],
            "above-ceiling": [*setup_argv[:3], "257", *setup_argv[4:]],
            "nondecimal": [*setup_argv[:3], "fd", *setup_argv[4:]],
            "noncanonical": [*setup_argv[:3], "0134", *setup_argv[4:]],
        }
        for label, argv in descriptor_mutations.items():
            changed = trace.decode().replace(
                execve(300, 1.2, "/proc/self/exe", setup_argv),
                execve(300, 1.2, "/proc/self/exe", argv),
            ).encode()
            with self.subTest(descriptor_pair=label), self.assertRaises(
                monitor.MonitorError
            ):
                monitor._validate_image(
                    monitor.parse_trace(changed).processes[300],
                    config.pins, config, snapshots,
                )
        with self.assertRaisesRegex(monitor.MonitorError, "codex-process-setup-parent"):
            monitor._bind_command_root(process, self.fixture.items[0], config, {201}, snapshots)
        wrong_signal = trace.decode().replace(
            write(300, 1.25, b"\0", fd=40), write(300, 1.25, b"x", fd=40)
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "codex-process-setup-signal"):
            monitor._validate_image(
                monitor.parse_trace(wrong_signal).processes[300],
                config.pins, config, snapshots,
            )
        extra_signal = trace.decode().replace(
            write(300, 1.25, b"\0", fd=40),
            write(300, 1.24, b"x", fd=41) + write(300, 1.25, b"\0", fd=40),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "codex-process-setup-fd"):
            monitor._validate_image(
                monitor.parse_trace(extra_signal).processes[300],
                config.pins, config, snapshots,
            )
        replaced_snapshot = replace(snapshots[1], inode=999)
        with self.assertRaisesRegex(monitor.MonitorError, "codex-process-setup-snapshot"):
            monitor._validate_image(
                process, config.pins, config,
                [snapshots[0], replaced_snapshot, snapshots[2]],
            )
        replaced_digest = replace(snapshots[1], sha256="9" * 64)
        with self.assertRaisesRegex(monitor.MonitorError, "codex-process-setup-snapshot"):
            monitor._validate_image(
                process, config.pins, config,
                [snapshots[0], replaced_digest, snapshots[2]],
            )
        aliased_fds = replace(
            snapshots[1],
            process_setup_fds=(
                snapshots[1].process_setup_fds[0],
                replace(snapshots[1].process_setup_fds[1], inode=401, target="pipe:[401]"),
            ),
        )
        with self.assertRaisesRegex(monitor.MonitorError, "codex-process-setup-fd"):
            monitor._validate_image(
                process, config.pins, config, [snapshots[0], aliased_fds, snapshots[2]]
            )
        non_pipe = replace(
            snapshots[1],
            process_setup_fds=(
                replace(snapshots[1].process_setup_fds[0], mode=stat.S_IFREG | 0o600),
                snapshots[1].process_setup_fds[1],
            ),
        )
        with self.assertRaisesRegex(monitor.MonitorError, "codex-process-setup-fd"):
            monitor._validate_image(
                process, config.pins, config, [snapshots[0], non_pipe, snapshots[2]]
            )
        wrong_access = replace(
            snapshots[1],
            process_setup_fds=(
                snapshots[1].process_setup_fds[0],
                replace(
                    snapshots[1].process_setup_fds[1], flags=os.O_RDONLY,
                ),
            ),
        )
        with self.assertRaisesRegex(monitor.MonitorError, "codex-process-setup-fd"):
            monitor._validate_image(
                process, config.pins, config,
                [snapshots[0], wrong_access, snapshots[2]],
            )
        reversed_fds = replace(
            snapshots[1],
            process_setup_fds=tuple(reversed(snapshots[1].process_setup_fds)),
        )
        with self.assertRaisesRegex(monitor.MonitorError, "codex-process-setup-fd"):
            monitor._validate_image(
                process, config.pins, config,
                [snapshots[0], reversed_fds, snapshots[2]],
            )
        wrong_parent_pin = replace(
            config,
            executables=tuple(
                replace(pin, sha256="8" * 64) if pin.path == Fixture.CODEX else pin
                for pin in config.executables
            ),
        )
        with self.assertRaisesRegex(monitor.MonitorError, "codex-process-setup-snapshot"):
            monitor._validate_image(
                process, wrong_parent_pin.pins, wrong_parent_pin, snapshots[1:]
            )

    def test_login_profile_helpers_are_exact_precommand_support(self):
        id_path = "/usr/bin/id"
        run_parts = "/usr/bin/run-parts"
        extra_pins = (
            monitor.ExecutablePin(id_path, "1" * 64, "image"),
            monitor.ExecutablePin(run_parts, "2" * 64, "image"),
        )
        config = replace(
            self.fixture.config,
            executables=(*self.fixture.config.executables, *extra_pins),
            codex_bootstrap=True,
            codex_setup_device=20,
            codex_setup_inode=21,
            codex_setup_fd_ceiling=256,
            codex_setup_fd_access_modes=(os.O_WRONLY, os.O_WRONLY),
            worker_image_id="3" * 64,
            login_profile_sha256="4" * 64,
            login_profile_inventory=(),
        )
        command_text = self.fixture.items[0]["command"]
        setup_argv = [
            "/proc/self/exe", "--codex-run-as-process-setup", "40", "134", "pipe", "",
            "/workspace", Fixture.SHELL, Fixture.SHELL, "-lc", command_text,
        ]
        run_parts_argv = [
            "run-parts", "--list", "--regex",
            r"^[a-zA-Z0-9_][a-zA-Z0-9._-]*\.sh$", "/etc/profile.d",
        ]
        trace = "".join([
            execve(200, 1.0, Fixture.CODEX, [Fixture.CODEX]),
            clone(200, 1.1, 300, monitor.CODEX_PROCESS_SETUP_CLONE_FLAGS),
            execve(300, 1.2, "/proc/self/exe", setup_argv),
            write(300, 1.25, b"\0", fd=40),
            execve(300, 1.3, Fixture.SHELL, [Fixture.SHELL, "-lc", command_text]),
            clone(300, 1.4, 301), execve(301, 1.41, id_path, ["id", "-u"]),
            write(301, 1.42, b"1000\n"), exited(301, 1.43, 0),
            clone(300, 1.5, 302), execve(302, 1.51, id_path, ["id", "-u"]),
            write(302, 1.52, b"1000\n"), exited(302, 1.53, 0),
            clone(300, 1.6, 303), execve(303, 1.61, run_parts, run_parts_argv),
            exited(303, 1.63, 0),
            clone(300, 1.7, 304), execve(304, 1.71, Fixture.BASH, [Fixture.BASH, "-c", "next"]),
            exited(304, 1.72, 0), exited(300, 1.8, 0), exited(200, 1.9, 0),
        ]).encode()
        codex_sha = config.pins[Fixture.CODEX].sha256
        shell_sha = config.pins[Fixture.SHELL].sha256
        snapshots = [
            self.fixture.snapshot(200, codex_sha, sequence=1, target=Fixture.CODEX,
                                  device=20, inode=21, mode=0o755),
            self.fixture.snapshot(300, codex_sha, sequence=1, target=Fixture.CODEX,
                                  device=20, inode=21, mode=0o755,
                                  observed_monotonic_ns=101,
                                  process_setup_fds=(
                                      monitor.ExecFdSnapshot(
                                          40, "pipe:[401]", 50, 401,
                                          stat.S_IFIFO | 0o600, os.O_WRONLY),
                                      monitor.ExecFdSnapshot(
                                          134, "pipe:[402]", 50, 402,
                                          stat.S_IFIFO | 0o600, os.O_WRONLY),
                                  ), process_setup_observations=3,
                                  process_setup_topology_status="observed"),
            self.fixture.snapshot(300, shell_sha, sequence=2, target="/usr/bin/dash",
                                  mode=0o755, observed_monotonic_ns=102),
            self.fixture.snapshot(301, "1" * 64, sequence=1, target=id_path, mode=0o755),
            self.fixture.snapshot(302, "1" * 64, sequence=1, target=id_path, mode=0o755),
            self.fixture.snapshot(303, "2" * 64, sequence=1, target=run_parts, mode=0o755),
        ]
        parsed = monitor.parse_trace(trace)
        children = monitor._children(parsed)
        self.assertEqual(
            monitor._login_profile_helpers(
                parsed, children, 300, config.pins, config, snapshots
            ),
            {301: "login-profile-id", 302: "login-profile-id",
             303: "login-profile-run-parts"},
        )
        wrong_argv = trace.decode().replace(
            execve(302, 1.51, id_path, ["id", "-u"]),
            execve(302, 1.51, id_path, ["id", "-g"]),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "login-profile-helper"):
            wrong = monitor.parse_trace(wrong_argv)
            monitor._login_profile_helpers(
                wrong, monitor._children(wrong), 300, config.pins, config, snapshots
            )
        wrong_output = trace.decode().replace(write(301, 1.42, b"1000\n"),
                                               write(301, 1.42, b"0\n")).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "login-profile-helper"):
            wrong = monitor.parse_trace(wrong_output)
            monitor._login_profile_helpers(
                wrong, monitor._children(wrong), 300, config.pins, config, snapshots
            )
        with self.assertRaisesRegex(monitor.MonitorError, "nonempty-login-profile-inventory"):
            replace(config, login_profile_inventory=("unexpected.sh",))

    def test_command_root_epoch_exit_and_bare_scourge_argv0_are_bound(self):
        bare = self.fixture.trace.decode().replace(
            execve(300, 2.1, Fixture.SCOURGE, [Fixture.SCOURGE, "direct"]),
            write(300, 2.075, b"shell-before\n")
            + execve(300, 2.1, Fixture.SCOURGE, ["scourge", "direct"]),
        ).encode()
        value, outputs = self.fixture.project(bare)
        execution = value["commands"][0]["executions"][0]
        self.assertEqual(execution["argv"][0], "scourge")
        self.assertEqual(outputs.scourge[300], b"direct\n")

        wrong_command = bare.decode().replace(hx(self.fixture.items[0]["command"]), hx("other"), 1).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "command-root-argv"):
            self.fixture.project(wrong_command)
        wrong_exit = bare.decode().replace(exited(300, 2.3, 0), exited(300, 2.3, 9)).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "command-root-exit"):
            self.fixture.project(wrong_exit)
        nonfinal = bare.decode().replace(
            write(300, 2.2, b"direct\n"),
            execve(300, 2.15, Fixture.HELPER, [Fixture.HELPER]) + write(300, 2.2, b"direct\n"),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "nonfinal-scourge"):
            self.fixture.project(nonfinal)

    def test_overlapping_or_missing_command_trees_and_raw_drift_fail(self):
        raw = native("session-1", [
            command("item-1", "one", "one\n"), command("item-2", "two", "two\n")
        ])
        trace = "".join([
            execve(100, 1, "/usr/bin/podman", ["podman"]), clone(100, 1.1, 200),
            execve(200, 1.2, Fixture.CODEX, [Fixture.CODEX]),
            clone(200, 2.0, 300), execve(300, 2.01, Fixture.SHELL, [Fixture.SHELL, "-c", "one"]),
            execve(300, 2.1, Fixture.SCOURGE, [Fixture.SCOURGE, "one"]),
            clone(200, 2.2, 301), execve(301, 2.21, Fixture.SHELL, [Fixture.SHELL, "-c", "two"]),
            execve(301, 2.3, Fixture.SCOURGE, [Fixture.SCOURGE, "two"]),
            write(300, 2.4, b"one\n"), exited(300, 2.6, 0),
            write(301, 2.5, b"two\n"), exited(301, 2.7, 0),
            write(200, 2.8, raw), exited(200, 2.9, 0), exited(100, 3, 0),
        ]).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "overlapping-command"):
            self.fixture.project(trace, raw)
        with self.assertRaisesRegex(monitor.MonitorError, "codex-stdout-mismatch"):
            self.fixture.project(raw=self.fixture.raw + b"{}\n")
        fewer = native("session-1", [])
        changed = self.fixture.trace.decode().replace(
            writev(200, 2.4, [self.fixture.raw[:20], self.fixture.raw[20:]]),
            write(200, 2.4, fewer),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "command-tree-count"):
            self.fixture.project(changed, fewer)

    def test_hmac_is_domain_separated_and_tamper_evident(self):
        trace, _ = self.fixture.project()
        key = bytes(range(32))
        envelope = monitor.authenticate_trace(trace, key)
        self.assertTrue(monitor.verify_envelope(envelope, key))
        envelope["trace"]["lost_events"] = 1
        self.assertFalse(monitor.verify_envelope(envelope, key))
        self.assertFalse(monitor.verify_envelope(monitor.authenticate_trace(trace, key), b"x" * 32))

    def test_key_and_private_directory_contract(self):
        with tempfile.TemporaryDirectory(prefix="scourge-monitor-test-") as directory:
            root = Path(directory)
            os.chmod(root, 0o700)
            path = monitor.create_monitor_key(root)
            self.assertEqual(stat_mode(path), 0o600)
            self.assertEqual(len(monitor.read_monitor_key(path)), 32)
            os.chmod(path, 0o644)
            with self.assertRaisesRegex(monitor.MonitorError, "unsafe-monitor-key"):
                monitor.read_monitor_key(path)
            path.unlink()
            target = root / "other"
            target.write_bytes(b"x" * 32)
            os.chmod(target, 0o600)
            path.symlink_to(target)
            with self.assertRaisesRegex(monitor.MonitorError, "unsafe-monitor-key"):
                monitor.read_monitor_key(path)

    def test_monitor_environment_does_not_inherit_credentials(self):
        environment = monitor.monitor_environment({
            "HOME": "/home/test", "XDG_RUNTIME_DIR": "/run/user/1",
            "OPENAI_API_KEY": "secret", "AWS_SECRET_ACCESS_KEY": "secret",
            "SCOURGE_MONITOR_CREDENTIAL_CANARY": "secret", "PATH": "/host/bin",
        })
        self.assertEqual(environment["PATH"], "/usr/bin:/bin")
        self.assertNotIn("OPENAI_API_KEY", environment)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", environment)
        self.assertNotIn("SCOURGE_MONITOR_CREDENTIAL_CANARY", environment)

    def test_fixed_strace_and_podman_policy_are_fail_closed(self):
        rendered = " ".join(monitor.FIXED_STRACE_ARGS)
        self.assertNotIn(" -v", " " + rendered)
        self.assertNotIn("--abbrev=none", rendered)
        self.assertNotIn("-E", monitor.FIXED_STRACE_ARGS)
        good = self.fixture.podman_argv
        monitor.validate_podman_argv(good, self.fixture.config)
        with self.assertRaisesRegex(monitor.MonitorError, "podman-argv-mismatch"):
            monitor.validate_podman_argv(good + ["--label=unbound"], self.fixture.config)
        unsafe = (
            good + ["--network=bridge"],
            good + ["--network", "slirp4netns"],
            good + ["--privileged=true"],
            good + ["--cap-add=NET_ADMIN"],
            good + ["--device=/dev/null"],
            good + ["--name", "other"],
            good + ["run"],
            good + ["--read-only=false"],
            good + ["--security-opt=label=disable"],
        )
        for bad in unsafe:
            bound = replace(
                self.fixture.config,
                podman_argv_sha256=monitor.podman_argv_digest(bad),
            )
            with self.assertRaises(monitor.MonitorError):
                monitor.validate_podman_argv(bad, bound)
        with self.assertRaisesRegex(monitor.MonitorError, "unqualified-teapot-digest"):
            monitor.MonitorConfig(
                "/usr/bin/strace", "/usr/bin/podman", "/usr/bin/crun",
                Fixture.CODEX, Fixture.SCOURGE, self.fixture.pins,
                monitor.podman_argv_digest(good),
                mounts=(monitor.MountPin(
                    "/srv/workspace", "/workspace", False, "private-writable",
                    1, 1, 0o700, os.geteuid(),
                ),),
                mount_root="/srv",
                teapot_path=Fixture.TEAPOT,
                teapot_sha256=hashlib.sha256(Fixture.TEAPOT.encode()).hexdigest(),
            )

    def test_native_boundary_production_argv_composes_with_exact_worker_environment(self):
        environment = monitor.worker_environment_rows(
            native_boundary_environment(proxy_port=19080)
        )
        argv = [
            "/usr/bin/podman", "--remote=false", "--runtime=/usr/bin/crun", "run",
            "--rm", "--unsetenv-all", "--interactive", "--pull=never", "--network=none", "--read-only",
            "--http-proxy=false", "--cap-drop=all",
            "--security-opt=no-new-privileges", "--pids-limit=128",
            "--userns=keep-id", "--hostname=scourge-worker", "--name", "scourge-production",
            "--cidfile", "/runtime/worker.cid",
            "--mount", "type=bind,src=/srv/workspace,dst=/workspace",
            "--mount", "type=bind,src=/srv/runtime,dst=/runtime",
            "--mount", "type=bind,src=/srv/gateway,dst=/gateway,ro=true",
        ]
        for name, value in environment:
            argv.extend(("--env", f"{name}={value}"))
        argv.extend((
            "--entrypoint", Fixture.CODEX, "a" * 64, "exec", "--json",
            "--disable", "code_mode", "--disable", "code_mode_host",
            "--disable", "shell_snapshot", "-",
        ))
        config = replace(
            self.fixture.config,
            podman_argv_sha256=monitor.podman_argv_digest(argv),
            worker_environment=environment,
        )
        monitor.validate_podman_argv(argv, config)

        # Production composition must select these three explicit builder
        # parameters. The bn-3plk inspection-only qualifier may use
        # auto_remove=false outside this collector.
        relative_podman = list(argv)
        relative_podman[0] = "podman"
        incompatible = (
            relative_podman,
            [word for word in argv if word != "--runtime=/usr/bin/crun"],
            [word for word in argv if word != "--rm"],
        )
        for bad in incompatible:
            rebound = replace(config, podman_argv_sha256=monitor.podman_argv_digest(bad))
            with self.assertRaises(monitor.MonitorError):
                monitor.validate_podman_argv(bad, rebound)

        injected_rows = (
            ("HOME", "/runtime/home"),
            ("UNKNOWN", "value"),
            ("OPENAI_API_KEY", "secret"),
        )
        for name, value in injected_rows:
            bad = [*argv, "--env", f"{name}={value}"]
            rebound = replace(config, podman_argv_sha256=monitor.podman_argv_digest(bad))
            with self.assertRaises(monitor.MonitorError):
                monitor.validate_podman_argv(bad, rebound)
        equals_form = [
            "--env=HOME=/runtime/home" if word == "--env" else word for word in argv
        ]
        rebound = replace(config, podman_argv_sha256=monitor.podman_argv_digest(equals_form))
        with self.assertRaises(monitor.MonitorError):
            monitor.validate_podman_argv(equals_form, rebound)

        with self.assertRaisesRegex(monitor.MonitorError, "unexpected-worker-environment"):
            monitor.worker_environment_rows({**native_boundary_environment(), "UNKNOWN": "x"})
        with self.assertRaisesRegex(monitor.MonitorError, "unsafe-worker-environment"):
            monitor.worker_environment_rows({
                **native_boundary_environment(), "OPENAI_API_KEY": "secret",
            })
        with self.assertRaisesRegex(monitor.MonitorError, "unsafe-worker-environment"):
            replace(config, worker_environment=environment + (("HOME", "/runtime/home"),))

    def test_mount_manifest_binds_sources_destinations_modes_and_protected_roots(self):
        with tempfile.TemporaryDirectory(prefix="scourge-mounts-", dir=Path.cwd()) as directory:
            root = Path(directory)
            root.chmod(0o700)
            workspace, runtime, gateway = (
                root / "workspace", root / "runtime", root / "gateway"
            )
            for path in (workspace, runtime, gateway):
                path.mkdir(mode=0o700)
            codex, scourge = root / "codex", root / "scourge"
            codex.write_bytes(b"codex")
            scourge.write_bytes(b"scourge")
            codex.chmod(0o500)
            scourge.chmod(0o500)
            codex_sha = hashlib.sha256(b"codex").hexdigest()
            scourge_sha = hashlib.sha256(b"scourge").hexdigest()
            pins = (
                monitor.ExecutablePin(Fixture.CODEX, codex_sha, "read-only-mount"),
                monitor.ExecutablePin(Fixture.SCOURGE, scourge_sha, "read-only-mount"),
            )
            mounts = (
                monitor.MountPin.capture(
                    workspace, "/workspace", read_only=False,
                    source_class="private-writable",
                ),
                monitor.MountPin.capture(
                    runtime, "/runtime", read_only=False,
                    source_class="private-writable",
                ),
                monitor.MountPin.capture(
                    gateway, "/gateway", read_only=True,
                    source_class="gateway-sockets",
                ),
                monitor.MountPin.capture(
                    codex, Fixture.CODEX, read_only=True,
                    source_class="pinned-executable", sha256=codex_sha,
                ),
                monitor.MountPin.capture(
                    scourge, Fixture.SCOURGE, read_only=True,
                    source_class="pinned-executable", sha256=scourge_sha,
                ),
            )
            environment = monitor.worker_environment_rows(native_boundary_environment())
            argv = [
                "/usr/bin/podman", "--remote=false", "--runtime=/usr/bin/crun", "run",
                "--rm", "--unsetenv-all", "--interactive", "--pull=never",
                "--network=none", "--read-only", "--http-proxy=false", "--cap-drop=all",
                "--security-opt=no-new-privileges", "--pids-limit=128", "--userns=keep-id",
                "--hostname=scourge-worker", "--name", "mount-test", "--cidfile",
                os.fspath(root / "worker.cid"),
            ]
            for row in mounts:
                value = f"type=bind,src={row.source},dst={row.destination}"
                if row.read_only:
                    value += ",ro=true"
                argv.extend(("--mount", value))
            for name, value in environment:
                argv.extend(("--env", f"{name}={value}"))
            argv.extend((
                "--entrypoint", Fixture.CODEX, "a" * 64, "exec", "--json",
                "--disable", "code_mode", "--disable", "code_mode_host",
                "--disable", "shell_snapshot", "-",
            ))
            config = monitor.MonitorConfig(
                "/usr/bin/strace", "/usr/bin/podman", "/usr/bin/crun",
                Fixture.CODEX, Fixture.SCOURGE, pins, monitor.podman_argv_digest(argv),
                mounts=mounts, mount_root=os.fspath(root),
                protected_mount_roots=(os.fspath(Path.home() / ".ssh"),),
                worker_environment=environment, qualification_child_pins=True,
            )
            monitor.validate_podman_argv(argv, config)

            for source in (Path("/etc"), Path.home() / ".ssh"):
                bad_mount = monitor.MountPin.capture(
                    source, "/workspace", read_only=False,
                    source_class="private-writable",
                )
                bad_mounts = (bad_mount, *mounts[1:])
                bad_argv = list(argv)
                mount_index = bad_argv.index("--mount") + 1
                bad_argv[mount_index] = (
                    f"type=bind,src={source},dst=/workspace"
                )
                bad_config = replace(
                    config, mounts=bad_mounts,
                    podman_argv_sha256=monitor.podman_argv_digest(bad_argv),
                )
                with self.subTest(source=source):
                    with self.assertRaisesRegex(monitor.MonitorError, "unsafe-mount-source"):
                        monitor.validate_podman_argv(bad_argv, bad_config)

            writable_shadow = list(argv)
            scourge_mount = next(
                index for index, value in enumerate(writable_shadow)
                if value.startswith("type=bind") and "dst=/opt/scourge-bin/scourge" in value
            )
            writable_shadow[scourge_mount] = writable_shadow[scourge_mount].removesuffix(
                ",ro=true"
            )
            shadow_config = replace(
                config, podman_argv_sha256=monitor.podman_argv_digest(writable_shadow)
            )
            with self.assertRaises(monitor.MonitorError):
                monitor.validate_podman_argv(writable_shadow, shadow_config)

    def test_evidence_refs_resolve_without_following_or_rewriting_paths(self):
        with tempfile.TemporaryDirectory(prefix="scourge-evidence-", dir=Path.cwd()) as directory:
            root = Path(directory)
            root.chmod(0o700)
            retained = root / "attempt-1" / "retained" / "artifacts"
            retained.mkdir(parents=True, mode=0o700)
            for parent in (root / "attempt-1", root / "attempt-1" / "retained"):
                parent.chmod(0o700)

            output = b"native output\n"
            output_path = retained / "call-001.stdout"
            output_path.write_bytes(output)
            output_path.chmod(0o600)
            output_ref = {
                "path": "attempt-1/retained/artifacts/call-001.stdout",
                "sha256": hashlib.sha256(output).hexdigest(),
            }
            trace = {"session_id": "session-1", "raw_sha256": "a" * 64, "commands": []}
            key = b"k" * 32
            envelope = monitor.authenticate_trace(trace, key)
            events = {
                "schema": monitor.EVENTS_SCHEMA, "source": "process-monitor",
                "session_id": "session-1", "raw_sha256": "a" * 64,
                "complete": True, "commands": [],
                "calls": [{"stdout": output_ref}], "child_originals": [],
            }
            envelope_data = monitor.canonical(envelope) + b"\n"
            events_data = monitor.canonical(events) + b"\n"
            envelope_path = retained / "host-trace.json"
            events_path = retained / "events.json"
            envelope_path.write_bytes(envelope_data)
            events_path.write_bytes(events_data)
            envelope_path.chmod(0o600)
            events_path.chmod(0o600)
            envelope_ref = {
                "path": "attempt-1/retained/artifacts/host-trace.json",
                "sha256": hashlib.sha256(envelope_data).hexdigest(),
            }
            events_ref = {
                "path": "attempt-1/retained/artifacts/events.json",
                "sha256": hashlib.sha256(events_data).hexdigest(),
            }
            self.assertEqual(
                monitor.verify_evidence_projection(root, envelope_ref, events_ref, key),
                (envelope, events),
            )
            binding = monitor.evidence_binding(
                root, envelope_ref, events_ref, events, key
            )
            self.assertTrue(monitor.verify_evidence_binding(
                root, envelope_ref, events_ref, events, binding, key
            ))
            changed_binding = json.loads(json.dumps(binding))
            changed_binding["manifest"]["nested"][0]["bytes"] += 1
            self.assertFalse(monitor.verify_evidence_binding(
                root, envelope_ref, events_ref, events, changed_binding, key
            ))
            self.assertFalse(monitor.verify_evidence_binding(
                root, envelope_ref, events_ref, events, binding, b"x" * 32
            ))

            bad = dict(output_ref, path="attempt-1/retained/call-001.stdout")
            with self.assertRaisesRegex(monitor.MonitorError, "unresolved-evidence-reference"):
                monitor.resolve_evidence_ref(root, bad)
            with self.assertRaisesRegex(monitor.MonitorError, "evidence-digest-mismatch"):
                monitor.resolve_evidence_ref(root, dict(output_ref, sha256="0" * 64))
            output_path.unlink()
            output_path.symlink_to("/etc/passwd")
            with self.assertRaisesRegex(monitor.MonitorError, "unresolved-evidence-reference"):
                monitor.resolve_evidence_ref(root, output_ref)

    def test_attempt_history_is_private_append_only_and_crash_honest(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_history_driver", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        with tempfile.TemporaryDirectory(prefix="scourge-history-", dir=Path.cwd()) as directory:
            root = Path(directory)
            root.chmod(0o700)
            path = root / "attempt-history.jsonl"
            started = {
                "schema": "scourge.skeleton-attempt-history-row.v1",
                "attempt": "v1", "event": "attempt_started",
                "producer_revision": "a" * 40, "producer_manifest_sha256": "b" * 64,
            }
            driver.append_history(path, started)
            snapshot = driver.history_snapshot(path)
            self.assertEqual(
                (snapshot["events"], snapshot["attempts"], snapshot["incomplete_attempts"]),
                (1, 1, ["v1"]),
            )
            with self.assertRaisesRegex(RuntimeError, "invalid attempt-history transition"):
                driver.append_history(path, started)
            finished = {
                **started, "event": "attempt_finished", "disposition": "rejected",
                "reason": "test", "trace_started": False,
                "artifact_retention": {"state": "hash_only", "root": None, "files": []},
                "teardown": {"container_absent": None},
            }
            driver.append_history(path, finished)
            snapshot = driver.history_snapshot(path)
            self.assertEqual(snapshot["incomplete_attempts"], [])
            self.assertEqual(snapshot["event_log_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            with self.assertRaisesRegex(RuntimeError, "invalid attempt-history transition"):
                driver.append_history(path, finished)
            path.chmod(0o644)
            with self.assertRaisesRegex(RuntimeError, "unsafe attempt-history file"):
                driver.history_snapshot(path)

    def test_history_seed_resumes_every_partial_migration_without_rewriting(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_seed_driver", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        with tempfile.TemporaryDirectory(prefix="scourge-history-seed-", dir=Path.cwd()) as directory:
            root = Path(directory)
            root.chmod(0o700)
            prior = root / "prior.json"
            prior.write_text(json.dumps({"rejected_attempts": [
                {"attempt": "v1", "reason": "one", "container_absent": True},
                {"attempt": "v2", "reason": "two", "container_absent": False},
            ]}), encoding="utf-8")
            expected = driver._seed_history_rows(prior)
            for cut in range(len(expected) + 1):
                path = root / f"history-{cut}.jsonl"
                for row in expected[:cut]:
                    driver.append_history(path, row)
                prefix = path.read_bytes() if path.exists() else b""
                driver.seed_history(path, prior)
                self.assertEqual(driver._history_rows(path), expected)
                self.assertTrue(path.read_bytes().startswith(prefix))
                complete = path.read_bytes()
                driver.seed_history(path, prior)
                self.assertEqual(path.read_bytes(), complete)

            live = root / "live.jsonl"
            driver.seed_history(live, prior)
            driver.append_history(live, {
                "schema": "scourge.skeleton-attempt-history-row.v1",
                "attempt": "v99", "event": "attempt_started",
                "producer_revision": "f" * 40,
                "producer_manifest_sha256": "e" * 64,
            })
            driver.seed_history(live, prior)
            snapshot = driver.history_snapshot(live)
            self.assertEqual(snapshot["incomplete_migration_attempts"], [])
            self.assertEqual(snapshot["incomplete_live_attempts"], ["v99"])

    def test_prepublication_history_uses_started_only_v2_after_frozen_v1(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_prepublication", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        legacy = {
            "incomplete_attempts": [],
            "incomplete_migration_attempts": [],
            "incomplete_live_attempts": [],
        }
        prior_start = {
            "attempt": "v38", "event": "attempt_started",
            "attempt_nonce": "8" * 64,
        }
        prior_finish = {
            "attempt": "v38", "event": "attempt_finished",
            "attempt_nonce": "8" * 64, "disposition": "rejected",
        }
        current = {
            "attempt": "v41", "event": "attempt_started",
            "attempt_nonce": "a" * 64,
            "receipt_contract": driver.PROTECTED_RECEIPT_CONTRACT,
            "observed_at": "2026-11-26T22:30:00+00:00",
            "producer_revision": "b" * 40,
            "producer_manifest_sha256": "c" * 64,
        }
        rows = [
            {"event": prior_start}, {"event": prior_finish}, {"event": current},
        ]
        arguments = {
            "attempt": "v41", "attempt_nonce": "a" * 64,
            "producer_revision": "b" * 40,
            "producer_manifest_sha256": "c" * 64,
            "receipt_contract": driver.PROTECTED_RECEIPT_CONTRACT,
        }
        self.assertTrue(driver.prepublication_history_valid(
            legacy, rows, **arguments
        ))
        old_legacy_expectation = dict(
            legacy, incomplete_live_attempts=["v41"]
        )
        self.assertFalse(driver.prepublication_history_valid(
            old_legacy_expectation, rows, **arguments
        ))
        self.assertFalse(driver.prepublication_history_valid(
            legacy, [{"event": prior_start}, {"event": current}], **arguments
        ))
        self.assertFalse(driver.prepublication_history_valid(
            legacy,
            [*rows, {"event": {
                "attempt": "v41", "event": "publication_prepared",
                "attempt_nonce": "a" * 64,
            }}],
            **arguments,
        ))
        self.assertFalse(driver.prepublication_history_valid(
            legacy, rows, **{**arguments, "attempt_nonce": "d" * 64}
        ))
        missing_contract = json.loads(json.dumps(rows))
        missing_contract[-1]["event"].pop("receipt_contract")
        self.assertFalse(driver.prepublication_history_valid(
            legacy, missing_contract, **arguments
        ))
        self.assertFalse(driver.prepublication_history_valid(
            legacy, rows, **{
                **arguments,
                "receipt_contract": driver.LEGACY_RECEIPT_CONTRACT,
            }
        ))

    def test_v2_publication_is_crash_honest_and_externally_accepted(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_publication_driver", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)

        def receipt(identity):
            build_receipt = {"fixture": "isolated-build"}
            build_sha256 = hashlib.sha256(
                driver.BUILD_RECEIPT_DOMAIN + driver.compact(build_receipt)
            ).hexdigest()
            manifest = {"git_commit": "a" * 40,
                        "scourge_build_receipt_sha256": build_sha256}
            manifest_sha256 = hashlib.sha256(
                driver.PRODUCER_MANIFEST_DOMAIN + driver.compact(manifest)
            ).hexdigest()
            assignment = {
                "producer_manifest_sha256": manifest_sha256,
                "scourge_build_receipt_sha256": build_sha256,
            }
            return {
                "schema": driver.LEGACY_RECEIPT_SCHEMA,
                "schema_version": driver.LEGACY_RECEIPT_SCHEMA_VERSION,
                "valid": True,
                "collector": {
                    "container_absent": True,
                    "container_identity": identity,
                },
                "producer": {
                    "manifest": manifest,
                    "manifest_sha256": manifest_sha256,
                    "assignment": assignment,
                    "assignment_sha256": hashlib.sha256(
                        driver.ASSIGNMENT_DOMAIN + driver.compact(assignment)
                    ).hexdigest(),
                },
                "scourge_build": {
                    "receipt": build_receipt, "receipt_sha256": build_sha256,
                },
            }

        def initial_manifest_sha256():
            value = receipt({
                "id": "0" * 64, "name": "scourge-bn6zcm-native"
            })
            manifest = dict(value["producer"]["manifest"])
            manifest["scourge_build_receipt_sha256"] = None
            return hashlib.sha256(
                driver.PRODUCER_MANIFEST_DOMAIN + driver.compact(manifest)
            ).hexdigest()

        phases = (
            "after_candidate_dir_fsync", "after_publication_prepared",
            "after_output_link_before_dir_fsync", "after_output_dir_fsync",
            "after_accepted_event",
        )
        with tempfile.TemporaryDirectory(
            prefix="scourge-publication-", dir=Path.cwd()
        ) as directory:
            parent = Path(directory)
            parent.chmod(0o700)
            for number, phase in enumerate(phases, start=1):
                case = parent / f"case-{number}"
                case.mkdir(mode=0o700)
                artifacts = case / "artifacts"
                artifacts.mkdir(mode=0o700)
                retained = artifacts / "evidence.bin"
                retained.write_bytes(b"durable evidence")
                retained.chmod(0o600)
                root = case / "history.v2"
                attempt = f"v{100 + number}"
                nonce = f"{number:064x}"
                driver.append_history_v2(root, {
                    "attempt": attempt, "event": "attempt_started",
                    "receipt_contract": driver.LEGACY_RECEIPT_CONTRACT,
                    "attempt_nonce": nonce,
                    "producer_revision": "a" * 40,
                    "producer_manifest_sha256": initial_manifest_sha256(),
                })
                output = case / "receipt.json"

                def crash(boundary, expected=phase):
                    if boundary == expected:
                        raise RuntimeError(f"crash:{boundary}")

                with self.assertRaisesRegex(RuntimeError, f"crash:{phase}"):
                    identity = {"id": "d" * 64,
                                "name": "scourge-bn6zcm-native"}
                    driver.publish_accepted_receipt(
                        output=output, attempt=attempt, attempt_nonce=nonce,
                        receipt=receipt(identity),
                        legacy_history={"event_log_sha256": "0" * 64},
                        history_root=root, artifact_root=artifacts,
                        container_absent=True,
                        container_identity=identity,
                        expected_contract=driver.LEGACY_RECEIPT_CONTRACT,
                        absence_check=lambda _identity: True, fault=crash,
                    )
                driver.recover_history_v2(root, absence_check=lambda _identity: True)
                rows = [row["event"] for row in driver.read_history_v2(root)]
                terminal = rows[-1]
                if phase == "after_candidate_dir_fsync":
                    self.assertEqual(terminal["disposition"], "rejected")
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(terminal["disposition"], "accepted")
                    self.assertTrue(driver.verify_published_acceptance(
                        root, output, attempt, terminal["receipt_sha256"],
                        absence_check=lambda _identity: True,
                    ))
                    before = [path.read_bytes() for path in sorted(root.glob("*.json"))]
                    driver.recover_history_v2(
                        root, absence_check=lambda _identity: True
                    )
                    self.assertEqual(
                        before,
                        [path.read_bytes() for path in sorted(root.glob("*.json"))],
                    )

            # A linked event left before temp unlink is an exact recoverable
            # transaction; a temp without a final link is an anomaly.
            linked_root = parent / "linked.v2"
            with self.assertRaisesRegex(RuntimeError, "crash-after-link"):
                driver.append_history_v2(
                    linked_root,
                    {"attempt": "v200", "event": "attempt_started",
                     "attempt_nonce": "a" * 64},
                    fault=lambda phase: (_ for _ in ()).throw(
                        RuntimeError("crash-after-link")
                    ) if phase == "after_no_replace_link" else None,
                )
            self.assertEqual(len(driver.read_history_v2(linked_root)), 1)
            orphan_root = parent / "orphan.v2"
            with self.assertRaisesRegex(RuntimeError, "crash-before-link"):
                driver.append_history_v2(
                    orphan_root,
                    {"attempt": "v201", "event": "attempt_started",
                     "attempt_nonce": "b" * 64},
                    fault=lambda phase: (_ for _ in ()).throw(
                        RuntimeError("crash-before-link")
                    ) if phase == "after_temp_fsync" else None,
                )
            with self.assertRaisesRegex(RuntimeError, "orphan or conflicting"):
                driver.read_history_v2(orphan_root)

            tamper = parent / "tamper"
            tamper.mkdir(mode=0o700)
            artifacts = tamper / "artifacts"
            artifacts.mkdir(mode=0o700)
            evidence = artifacts / "evidence.bin"
            evidence.write_bytes(b"before")
            evidence.chmod(0o600)
            root = tamper / "history.v2"
            driver.append_history_v2(root, {
                "attempt": "v300", "event": "attempt_started",
                "receipt_contract": driver.LEGACY_RECEIPT_CONTRACT,
                "attempt_nonce": "c" * 64,
                "producer_revision": "a" * 40,
                "producer_manifest_sha256": initial_manifest_sha256(),
            })
            with self.assertRaisesRegex(RuntimeError, "stop-after-prepared"):
                identity = {"id": "e" * 64,
                            "name": "scourge-bn6zcm-native"}
                driver.publish_accepted_receipt(
                    output=tamper / "receipt.json", attempt="v300",
                    attempt_nonce="c" * 64, receipt=receipt(identity),
                    legacy_history={}, history_root=root, artifact_root=artifacts,
                    container_absent=True,
                    container_identity=identity,
                    expected_contract=driver.LEGACY_RECEIPT_CONTRACT,
                    absence_check=lambda _identity: True,
                    fault=lambda phase: (_ for _ in ()).throw(
                        RuntimeError("stop-after-prepared")
                    ) if phase == "after_publication_prepared" else None,
                )
            evidence.write_bytes(b"after")
            with self.assertRaises(RuntimeError):
                driver.recover_history_v2(root, absence_check=lambda _identity: True)
            self.assertEqual(
                driver.read_history_v2(root)[-1]["event"]["disposition"], "rejected"
            )

            conflict = parent / "conflict"
            conflict.mkdir(mode=0o700)
            artifacts = conflict / "artifacts"
            artifacts.mkdir(mode=0o700)
            root = conflict / "history.v2"
            driver.append_history_v2(root, {
                "attempt": "v301", "event": "attempt_started",
                "receipt_contract": driver.LEGACY_RECEIPT_CONTRACT,
                "attempt_nonce": "d" * 64,
                "producer_revision": "a" * 40,
                "producer_manifest_sha256": initial_manifest_sha256(),
            })
            output = conflict / "receipt.json"
            with self.assertRaisesRegex(RuntimeError, "stop-after-prepared"):
                identity = {"id": "f" * 64,
                            "name": "scourge-bn6zcm-native"}
                driver.publish_accepted_receipt(
                    output=output, attempt="v301", attempt_nonce="d" * 64,
                    receipt=receipt(identity), legacy_history={},
                    history_root=root, artifact_root=artifacts,
                    container_absent=True,
                    container_identity=identity,
                    expected_contract=driver.LEGACY_RECEIPT_CONTRACT,
                    absence_check=lambda _identity: True,
                    fault=lambda phase: (_ for _ in ()).throw(
                        RuntimeError("stop-after-prepared")
                    ) if phase == "after_publication_prepared" else None,
                )
            candidate = driver._publication_candidate_path(output, "v301")
            output.write_bytes(candidate.read_bytes())
            output.chmod(0o600)
            with self.assertRaises(RuntimeError):
                driver.recover_history_v2(
                    root, absence_check=lambda _identity: True
                )
            self.assertEqual(
                driver.read_history_v2(root)[-1]["event"]["disposition"], "rejected"
            )

    def test_publication_manifest_holds_private_tree_and_rejects_unsafe_modes(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_publication_manifest", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        with tempfile.TemporaryDirectory(
            prefix="scourge-publication-manifest-", dir=Path.cwd()
        ) as directory:
            parent = Path(directory)
            parent.chmod(0o700)
            root = parent / "artifacts"
            root.mkdir(mode=0o700)
            immutable = root / "immutable"
            private = root / "private"
            executable = root / "executable"
            for path in (immutable, private, executable):
                path.mkdir(mode=0o700)
                payload = path / "payload"
                payload.write_bytes(path.name.encode("ascii"))
                payload.chmod(0o600)
            immutable.chmod(0o500)
            executable.chmod(0o755)
            try:
                rows = driver.publication_artifact_manifest(root)
                modes = {
                    row["path"]: row["fstat"]["mode"]
                    for row in rows if row["kind"] in {"root", "directory"}
                }
                self.assertEqual(modes, {
                    ".": "0700", "executable": "0755",
                    "immutable": "0500", "private": "0700",
                })
                self.assertEqual(
                    {row["path"] for row in rows if row["kind"] == "file"},
                    {"executable/payload", "immutable/payload", "private/payload"},
                )

                for unsafe_mode in (0o775, 0o730):
                    private.chmod(unsafe_mode)
                    with self.assertRaisesRegex(
                        RuntimeError, "unsafe publication artifact directory"
                    ):
                        driver.publication_artifact_manifest(root)
                private.chmod(0o700)

                private_info = private.stat()
                with mock.patch.object(
                    driver.os, "geteuid", return_value=private_info.st_uid + 1
                ), self.assertRaisesRegex(RuntimeError, "unsafe publication artifact"):
                    driver.publication_artifact_manifest(root)

                escaped = root / "escaped"
                escaped.symlink_to(Path("/tmp"), target_is_directory=True)
                with self.assertRaisesRegex(
                    RuntimeError, "unsafe publication artifact file"
                ):
                    driver.publication_artifact_manifest(root)
                escaped.unlink()

                replacement = root / "replacement"
                replacement.mkdir(mode=0o700)
                (replacement / "new").write_bytes(b"new")
                victim = root / "victim"
                victim.mkdir(mode=0o700)
                (victim / "old").write_bytes(b"old")
                real_open = driver.os.open
                replaced = False

                def replace_before_open(path, flags, mode=0o777, *, dir_fd=None):
                    nonlocal replaced
                    if path == "victim" and dir_fd is not None and not replaced:
                        replaced = True
                        os.rename("victim", "victim-old", src_dir_fd=dir_fd,
                                  dst_dir_fd=dir_fd)
                        os.rename("replacement", "victim", src_dir_fd=dir_fd,
                                  dst_dir_fd=dir_fd)
                    return real_open(path, flags, mode, dir_fd=dir_fd)

                with mock.patch.object(
                    driver.os, "open", side_effect=replace_before_open
                ), self.assertRaisesRegex(
                    RuntimeError, "publication artifact directory changed"
                ):
                    driver.publication_artifact_manifest(root)
                self.assertTrue(replaced)
            finally:
                for path in root.rglob("*"):
                    if path.is_dir() and not path.is_symlink():
                        path.chmod(0o700)

    def test_provider_canary_scope_is_exact_and_artifact_wide(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_canary_scope", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        with tempfile.TemporaryDirectory(
            prefix="provider-canary-scope-", dir=Path.cwd()
        ) as directory:
            root = Path(directory) / "artifacts"
            root.mkdir(mode=0o700)
            for index, allowed_relative in enumerate(
                driver.PROVIDER_CANARY_SOURCE_MATERIAL_PATHS
            ):
                allowed = root / allowed_relative
                allowed.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                prefix = b"source material\n"
                if index == 0:
                    split_at = (1 << 20) - (len(driver.PROVIDER_CANARY) // 2)
                    prefix = b"x" * split_at
                allowed.write_bytes(prefix + driver.PROVIDER_CANARY)
                allowed.chmod(0o600)
            ordinary = root / "ordinary.bin"
            ordinary.write_bytes(b"ordinary execution evidence")
            ordinary.chmod(0o600)

            rows, scope = driver.prove_provider_canary_publication_scope(root)
            self.assertTrue(
                set(driver.PROVIDER_CANARY_SOURCE_MATERIAL_PATHS).issubset(
                    {row["path"] for row in rows if row["kind"] == "file"}
                )
            )
            self.assertEqual(
                scope,
                driver.provider_canary_publication_scope(
                    driver.PROVIDER_CANARY_SOURCE_MATERIAL_PATHS
                ),
            )
            self.assertTrue(driver.provider_canary_publication_scope_valid(scope))

            leak = root / "runtime-output.bin"
            leak.write_bytes(driver.PROVIDER_CANARY)
            leak.chmod(0o600)
            with self.assertRaisesRegex(
                RuntimeError, "provider canary escaped exact source materials"
            ):
                driver.prove_provider_canary_publication_scope(root)

            changed = json.loads(json.dumps(scope))
            changed["observed_source_material_paths"].append("runtime-output.bin")
            self.assertFalse(
                driver.provider_canary_publication_scope_valid(changed)
            )

    def test_protected_referee_is_excluded_from_public_manifest_refs_and_sessions(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_protected_public", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        with tempfile.TemporaryDirectory(
            prefix="scourge-protected-public-", dir=Path.cwd()
        ) as directory:
            parent = Path(directory)
            parent.chmod(0o700)
            artifacts = parent / "attempt.json.artifacts"
            referee = parent / ".attempt.json.protected-referee"
            artifacts.mkdir(mode=0o700)
            referee.mkdir(mode=0o700)
            public = artifacts / "public.json"
            public.write_bytes(b'{"public":true}\n')
            public.chmod(0o600)
            cookie_digest = "1" * 64
            subject_digest = "2" * 64
            sessions = referee / "session-access.json"
            sessions.write_text(json.dumps({
                "sessions": [{
                    "cookie_sha256": cookie_digest,
                    "subject_sha256": subject_digest,
                }],
            }), encoding="ascii")
            sessions.chmod(0o600)
            protected = referee / "settlement.json"
            protected.write_bytes(b'{"settled":true}\n')
            protected.chmod(0o600)

            rows = driver.protected_public_separation(
                referee, artifacts, (b'{"root_identity":"redacted"}\n',)
            )
            self.assertEqual(
                {row["path"] for row in rows if row["kind"] == "file"},
                {"public.json"},
            )
            for leaked in (os.fsencode(referee), cookie_digest.encode(), subject_digest.encode()):
                with self.subTest(leaked=leaked), self.assertRaisesRegex(
                    RuntimeError, "protected path or session"
                ):
                    driver.protected_public_separation(referee, artifacts, (leaked,))

            copied = artifacts / "copied-protected.json"
            copied.write_bytes(protected.read_bytes())
            copied.chmod(0o600)
            with self.assertRaisesRegex(RuntimeError, "publication manifest"):
                driver.protected_public_separation(referee, artifacts, (b"public",))

    def test_protected_demo_public_origins_are_exact(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_demo_public_origins", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        source = (Path(__file__).resolve().parents[2]
            / "fixtures/target/schema-examples/engagement.toml").read_bytes()
        source_sha = hashlib.sha256(source).hexdigest()
        pass_bytes = b'''format = 1
id = "pass.development-fixture"
name = "Scourge local tutorial"

[approval]
owner = "Scourge demo"
reference = "owned-loopback-fixture"
operator = "Scourge demo"
valid_from = "2026-11-27T12:00:00Z"
valid_until = "2026-11-27T13:00:00Z"
revoked = false

[[destination]]
label = "owned-loopback"
address = "127.0.0.1"
protocol = "tcp"
ports = [32123]

[ceilings]
requests = 2000
'''
        pass_sha = hashlib.sha256(pass_bytes).hexdigest()
        manifest_bytes = driver.compact({
            "declaration": driver.tomllib.loads(source.decode("utf-8")),
            "pass_digest": pass_sha, "revision": 1,
            "source_digest": source_sha,
        })
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        with tempfile.TemporaryDirectory(
            prefix="scourge-demo-public-origins-", dir=Path.cwd()
        ) as directory:
            parent = Path(directory)
            parent.chmod(0o700)
            artifacts = parent / "attempt.json.artifacts"
            referee = parent / ".attempt.json.protected-referee"
            artifacts.mkdir(mode=0o700)
            referee.mkdir(mode=0o700)

            def write(root: Path, relative: str, data: bytes) -> Path:
                path = root / relative
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                path.write_bytes(data)
                path.chmod(0o600)
                return path

            for name, data in (
                ("engagement.toml", source), ("pass.toml", pass_bytes),
                ("manifest-r1.json", manifest_bytes),
            ):
                write(referee, name, data)
            secret = write(referee, "settlement.json", b"private settlement\n")
            write(referee, "target.json", driver.compact({
                "origin": "http://127.0.0.1:32123",
                "address": "127.0.0.1:32123",
            }))
            write(referee, "accounting.json", driver.compact({
                "pass_sha256": pass_sha,
            }))
            write(referee, "preparation.json", driver.compact({
                "files": {
                    role: {"path": name, "sha256": hashlib.sha256(data).hexdigest(),
                           "size_bytes": len(data)}
                    for role, name, data in (
                        ("engagement_source", "engagement.toml", source),
                        ("pass", "pass.toml", pass_bytes),
                        ("manifest", "manifest-r1.json", manifest_bytes),
                    )
                },
                "manifest_revision": 1, "manifest_sha256": manifest_sha,
                "manifest_artifact_sha256": manifest_sha,
            }))
            write(referee, "session-access.json", driver.compact({
                "sessions": [{"cookie_sha256": "1" * 64,
                              "subject_sha256": "2" * 64}],
            }))
            source_paths = (
                "build-source/fixtures/target/schema-examples/engagement.toml",
                "build-source/fuzz/corpus/declarations/engagement.toml",
            )
            for path in source_paths:
                write(artifacts, path, source)
            home = "runtime/state/scourge/demo-runtime-12345678-1234-4234-8234-123456789abc"
            pass_path = f"{home}/demo.pass.toml"
            write(artifacts, pass_path, pass_bytes)
            state = f"{home}/evidence-root/workspace/state"
            run = "run_12345678-1234-4234-8234-123456789abc"
            staged = f"{state}/staging/{run}/blobs/{manifest_sha}"
            sealed = f"{state}/blobs/sha256/{manifest_sha[:2]}/{manifest_sha}"
            write(artifacts, staged, manifest_bytes)
            write(artifacts, sealed, manifest_bytes)
            item_path = write(
                artifacts, f"{state}/staging/{run}/items/000000000001.json",
                driver.compact({
                    "schema_version": "inv.capture-item.v1",
                    "operation": "capture.attach", "key": "engagement",
                    "position": 1, "run_id": run, "handle": "capture-demo",
                    "request": {
                        "handle": "capture-demo", "key": "engagement", "position": 1,
                        "role": "original-output",
                        "expected_digest": f"sha256:{manifest_sha}",
                        "expected_size_bytes": len(manifest_bytes),
                        "source": {"kind": "file", "path": "scourge-" + "0" * 64},
                    },
                    "outcome": {"digest": f"sha256:{manifest_sha}",
                                "size_bytes": len(manifest_bytes),
                                "blob": f"blobs/{manifest_sha}"},
                }))
            executable = f"/{home}/teapot"
            executions = [{
                "infrastructure_role": "protected-demo-teapot",
                "argv": [executable, "--project", f"/{home}/project", "--json",
                         "proxy", "start", "--listen", "127.0.0.1:0",
                         "--lock-policy", "--pass", f"/{pass_path}"],
            }]

            def separated() -> list[dict[str, object]]:
                return driver.protected_public_separation(
                    referee, artifacts, (b"public contract",),
                    committed_declaration=source,
                    infrastructure_executions=executions,
                )

            rows = separated()
            self.assertEqual(
                sum(row["kind"] == "file" and row["sha256"] in
                    {source_sha, pass_sha, manifest_sha} for row in rows), 5,
            )
            for name, data in (
                ("extra-public-copy", source),
                ("private-settlement-copy", secret.read_bytes()),
                (f"{home}/extra-demo.pass.toml", pass_bytes),
                (f"{state}/staging/run_00000000-1234-4234-8234-123456789abc/blobs/{manifest_sha}",
                 manifest_bytes),
            ):
                with self.subTest(name=name):
                    extra = write(artifacts, name, data)
                    with self.assertRaisesRegex(RuntimeError, "publication manifest"):
                        separated()
                    extra.unlink()
            original_secret = secret.read_bytes()
            secret.write_bytes(source)
            with self.assertRaisesRegex(RuntimeError, "publication manifest"):
                separated()
            secret.write_bytes(original_secret)
            source_copy = artifacts / source_paths[0]
            source_copy.write_bytes(b"tampered committed source")
            with self.assertRaisesRegex(RuntimeError, "provenance"):
                separated()
            source_copy.write_bytes(source)
            item_bytes = item_path.read_bytes()
            item = json.loads(item_bytes)
            item["request"]["role"] = "unrelated"
            item_path.write_bytes(driver.compact(item))
            with self.assertRaisesRegex(RuntimeError, "provenance"):
                separated()
            item_path.write_bytes(item_bytes)
            self.assertTrue(separated())

    def test_protected_native_receipt_claim_scope_excludes_broad_context_claims(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_claim_scope", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        receipt = {
            "valid": True,
            "status": "settled",
            "claim_scope": driver.protected_lifecycle_claim_scope(),
            "offline_relay": {
                "evidence_role":
                "offline-fake-fixture-context-not-provider-qualification",
            },
            "credential_boundary": {
                "evidence_role":
                "negative-containment-context-not-provider-auth-qualification",
                "provider_canary_publication_scope":
                driver.provider_canary_publication_scope(),
            },
            "launch": {
                "evidence_role":
                "derived-fixture-context-not-production-image-parity",
                "production_builder_difference": "one image-id token",
            },
        }
        self.assertTrue(driver.verify_protected_claim_scope(receipt))
        self.assertEqual(
            receipt["claim_scope"]["host_namespace_assumption"],
            {
                "evidence_root_absolute_parents": "trusted-host-owned",
                "mount_namespace_during_build_dealias":
                "trusted-no-concurrent-mount-replacement",
                "worker_container_start": "after-build-dealias",
                "worker_container_host_mount_authority": "none",
            },
        )
        excluded = receipt["claim_scope"]["excluded"]
        self.assertTrue(any("provider authentication" in row for row in excluded))
        self.assertTrue(any("rate limits" in row for row in excluded))
        self.assertTrue(any("production image parity" in row for row in excluded))
        self.assertTrue(any("bind-mount ABA" in row for row in excluded))
        self.assertTrue(any(
            "final successful build/dealias namespace snapshot" in row
            for row in excluded
        ))

        for path, value in (
            (("claim_scope", "valid_semantics"), "all-native-boundary-claims"),
            (("claim_scope", "host_namespace_assumption",
              "evidence_root_absolute_parents"), "untrusted"),
            (("claim_scope", "host_namespace_assumption",
              "mount_namespace_during_build_dealias"),
             "concurrent-replacement-allowed"),
            (("claim_scope", "host_namespace_assumption",
              "worker_container_start"), "before-build-dealias"),
            (("claim_scope", "host_namespace_assumption",
              "worker_container_host_mount_authority"), "privileged"),
            (("offline_relay", "evidence_role"), "qualified-provider"),
            (("credential_boundary", "evidence_role"), "qualified-auth"),
            (("credential_boundary", "provider_canary_publication_scope",
              "claim"), "raw-bytes-absent-everywhere"),
            (("launch", "evidence_role"), "production-parity"),
            (("status",), "unsettled"),
        ):
            changed = json.loads(json.dumps(receipt))
            target = changed
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path):
                self.assertFalse(driver.verify_protected_claim_scope(changed))

        missing_assumption = json.loads(json.dumps(receipt))
        del missing_assumption["claim_scope"]["host_namespace_assumption"]
        self.assertFalse(driver.verify_protected_claim_scope(missing_assumption))

    def test_protected_receipt_contract_is_distinct_versioned_and_structural(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_receipt_contract", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)

        receipt = self.protected_receipt_fixture(driver)
        self.assertTrue(driver.verify_protected_receipt_contract(receipt))
        self.assertEqual(
            driver.receipt_contract(receipt), driver.PROTECTED_RECEIPT_CONTRACT
        )

        # The fixture acknowledges the stop after joining its serving thread,
        # then its leader requests exit. The stop command may print first.
        acknowledged_before_fixture_exit = copy.deepcopy(receipt)
        causality = acknowledged_before_fixture_exit["collector"][
            "protected_demo"
        ]["termination_causality"]
        causality["stop_success_stdout_first_timestamp"] = 7.9
        self.assertTrue(driver.verify_protected_receipt_contract(
            acknowledged_before_fixture_exit
        ))
        self.assertEqual(
            driver.receipt_contract(acknowledged_before_fixture_exit),
            driver.PROTECTED_RECEIPT_CONTRACT,
        )

        legacy = {
            "schema": driver.LEGACY_RECEIPT_SCHEMA,
            "schema_version": driver.LEGACY_RECEIPT_SCHEMA_VERSION,
            "valid": True,
            "collector": {"container_absent": True},
        }
        self.assertEqual(
            driver.receipt_contract(legacy), driver.LEGACY_RECEIPT_CONTRACT
        )
        for path, value in (
            (("schema",), driver.LEGACY_RECEIPT_SCHEMA),
            (("schema_version",), driver.LEGACY_RECEIPT_SCHEMA_VERSION),
            (("claim_scope", "valid_semantics"), "inherited-v1"),
            (("collector", "protected_demo", "order"), ["codex"]),
            (("collector", "protected_demo", "fixture_engine_quiescent"), False),
            (("collector", "protected_demo", "termination_causality",
              "fixture_exit_group", "code"), 1),
            (("collector", "protected_demo", "termination_causality",
              "stop_success_stdout_first_timestamp"), 7.05),
            (("collector", "protected_demo", "engine", "start_identity",
              "container_namespace_process_id"), 9),
            (("protected_preparation", "worker_state_capability_absent"), False),
            (("supervisor", "teardown", "complete"), False),
        ):
            changed = json.loads(json.dumps(receipt))
            target = changed
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path):
                self.assertFalse(driver.verify_protected_receipt_contract(changed))
                with self.assertRaises(RuntimeError):
                    driver.receipt_contract(changed)

        for changed in ({"valid": True}, dict(legacy, claim_scope={})):
            with self.assertRaises(RuntimeError):
                driver.receipt_contract(changed)

    def test_protected_receipt_requires_setup_and_exact_offline_topology(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_receipt_topology", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        receipt = self.protected_receipt_fixture(driver)
        self.assertTrue(driver.verify_protected_receipt_contract(receipt))
        self.assertTrue(
            driver.protected_offline_relay_valid(receipt["offline_relay"])
        )

        for path in (
            ("collector", "process_accounting"),
            ("collector", "process_accounting", "process_setup"),
        ):
            changed = json.loads(json.dumps(receipt))
            target = changed
            for key in path[:-1]:
                target = target[key]
            del target[path[-1]]
            with self.subTest(missing=path):
                self.assertFalse(driver.verify_protected_receipt_contract(changed))

        changed = json.loads(json.dumps(receipt))
        changed["collector"]["process_accounting"]["process_setup"][
            "second_fd"
        ]["number"] = 40
        self.assertFalse(driver.verify_protected_receipt_contract(changed))
        changed = json.loads(json.dumps(receipt))
        changed["collector"]["process_accounting"]["process_setup"][
            "topology_observations"
        ] = [None]
        self.assertFalse(driver.verify_protected_receipt_contract(changed))

        setup_path = receipt["collector"]["process_accounting"]["process_setup"]
        membership = setup_path["codex_parent_membership"]
        self.assertTrue(driver.codex_parent_membership_valid(membership, 13))
        for missing in (
            "provenance", "fd_ceiling", "codex_parent_membership",
        ):
            changed = json.loads(json.dumps(receipt))
            del changed["collector"]["process_accounting"]["process_setup"][
                missing
            ]
            with self.subTest(missing_setup=missing):
                self.assertFalse(driver.verify_protected_receipt_contract(changed))
        setup_mutations = (
            (("provenance",), "synthetic"),
            (("fd_ceiling",), 255),
            (("fd_ceiling",), 257),
            (("codex_parent_membership", "leader_process_id"), 14),
            (("codex_parent_membership", "leader_start_ticks"), 0),
            (("codex_parent_membership", "leader_exec_path"), "/tmp/codex"),
            (("codex_parent_membership", "leader_binary_sha256"), "0" * 64),
            (("codex_parent_membership", "leader_device"), 0),
            (("codex_parent_membership", "leader_inode"), 0),
            (("codex_parent_membership", "direct_parent_thread_id"), 14),
            (("codex_parent_membership", "child_clone_flags"), "SIGCHLD"),
            (("codex_parent_membership", "thread_chain"), {}),
        )
        for path, value in setup_mutations:
            changed = json.loads(json.dumps(receipt))
            target = changed["collector"]["process_accounting"]["process_setup"]
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(setup_contract_path=path):
                self.assertFalse(driver.verify_protected_receipt_contract(changed))

        threaded = json.loads(json.dumps(receipt))
        threaded_membership = threaded["collector"]["process_accounting"][
            "process_setup"
        ]["codex_parent_membership"]
        threaded_membership["direct_parent_thread_id"] = 77
        threaded_membership["thread_chain"] = [{
            "thread_id": 77,
            "created_by": 13,
            "clone_flags": monitor.CODEX_THREAD_CLONE_FLAGS,
            "started": 1.0,
            "ended": 2.0,
            "exit_code": 0,
        }]
        self.assertTrue(driver.verify_protected_receipt_contract(threaded))
        for field, value in (
            ("thread_id", 78),
            ("created_by", 14),
            ("clone_flags", "SIGCHLD"),
            ("started", True),
            ("ended", 0.5),
            ("exit_code", 1),
        ):
            changed = json.loads(json.dumps(threaded))
            changed["collector"]["process_accounting"]["process_setup"][
                "codex_parent_membership"
            ]["thread_chain"][0][field] = value
            with self.subTest(thread_field=field):
                self.assertFalse(driver.verify_protected_receipt_contract(changed))
        changed = json.loads(json.dumps(threaded))
        del changed["collector"]["process_accounting"]["process_setup"][
            "codex_parent_membership"
        ]["thread_chain"][0]["created_by"]
        self.assertFalse(driver.verify_protected_receipt_contract(changed))
        leader_as_thread = json.loads(json.dumps(threaded))
        leader_membership = leader_as_thread["collector"][
            "process_accounting"
        ]["process_setup"]["codex_parent_membership"]
        leader_membership["direct_parent_thread_id"] = 13
        leader_membership["thread_chain"][0].update({
            "thread_id": 13,
            "created_by": 13,
        })
        self.assertFalse(
            driver.verify_protected_receipt_contract(leader_as_thread)
        )

        valid_poll = json.loads(json.dumps(receipt))
        valid_poll["offline_relay"].update({
            "model_requests": 3,
            "continuation_calls": 1,
            "continuation_session_count": 1,
        })
        valid_poll["supervisor"]["routes"]["model"]["sessions"] = 3
        self.assertTrue(driver.verify_protected_receipt_contract(valid_poll))
        valid_maximum = json.loads(json.dumps(receipt))
        valid_maximum["offline_relay"].update({
            "model_requests": 8,
            "continuation_calls": 6,
            "continuation_session_count": 1,
        })
        valid_maximum["supervisor"]["routes"]["model"]["sessions"] = 8
        self.assertTrue(driver.verify_protected_receipt_contract(valid_maximum))

        numeric_fields = (
            "model_requests", "continuation_calls",
            "continuation_session_count", "poll_yield_milliseconds",
            "maximum_continuation_calls", "monitor_wall_limit_seconds",
            "proxy_sessions",
        )
        for field in numeric_fields:
            changed = json.loads(json.dumps(receipt))
            changed["offline_relay"][field] = True
            with self.subTest(non_integer=field):
                self.assertFalse(driver.verify_protected_receipt_contract(changed))

        for field in receipt["offline_relay"]:
            changed = json.loads(json.dumps(receipt))
            del changed["offline_relay"][field]
            with self.subTest(missing_offline=field):
                self.assertFalse(driver.verify_protected_receipt_contract(changed))
        changed = json.loads(json.dumps(receipt))
        changed["offline_relay"]["unexpected"] = 1
        self.assertFalse(driver.verify_protected_receipt_contract(changed))

        mutations = (
            ("evidence_role", "provider-qualified"),
            ("receipt_valid", False),
            ("receipt_valid", 1),
            ("model_requests", 1),
            ("model_requests", 9),
            ("model_requests", 3),
            ("continuation_calls", -1),
            ("continuation_calls", 7),
            ("continuation_session_count", 1),
            ("continuation_session_count", 2),
            ("continuation_chars", "continue"),
            ("continuation_chars", []),
            ("poll_yield_milliseconds", 29999),
            ("maximum_continuation_calls", 5),
            ("monitor_wall_limit_seconds", 899),
            ("proxy_sessions", 0),
        )
        for field, value in mutations:
            changed = json.loads(json.dumps(receipt))
            changed["offline_relay"][field] = value
            with self.subTest(field=field, value=value):
                self.assertFalse(driver.verify_protected_receipt_contract(changed))

        wrong_zero_session = json.loads(json.dumps(valid_poll))
        wrong_zero_session["offline_relay"]["continuation_session_count"] = 0
        self.assertFalse(
            driver.verify_protected_receipt_contract(wrong_zero_session)
        )

        route_mutations = (
            (("model", "sessions"), 3),
            (("model", "sessions"), True),
            (("model", "sessions"), "2"),
            (("proxy", "sessions"), 2),
            (("proxy", "sessions"), True),
            (("proxy", "sessions"), "1"),
        )
        for path, value in route_mutations:
            changed = json.loads(json.dumps(receipt))
            changed["supervisor"]["routes"][path[0]][path[1]] = value
            with self.subTest(route_path=path, value=value):
                self.assertFalse(driver.verify_protected_receipt_contract(changed))
        for path in (
            ("routes",), ("routes", "model"), ("routes", "proxy"),
            ("routes", "model", "sessions"),
            ("routes", "proxy", "sessions"),
        ):
            changed = json.loads(json.dumps(receipt))
            target = changed["supervisor"]
            for key in path[:-1]:
                target = target[key]
            del target[path[-1]]
            with self.subTest(missing_route=path):
                self.assertFalse(driver.verify_protected_receipt_contract(changed))

    def test_protected_runtime_identity_and_relay_topology_are_exact(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_runtime_identity", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        lifecycle = self.protected_receipt_fixture(driver)["collector"]["protected_demo"]
        worker = {
            "protected_demo": {"runtime": {
                "fixture": {"pid": 9, "start_ticks": 120},
                "engine": {"pid": 66, "start_ticks": 210},
            }},
        }
        self.assertTrue(driver.protected_runtime_identity_valid(worker, lifecycle))
        for path, value in (
            (("fixture_identity", "container_namespace_process_id"), 8),
            (("fixture_identity", "process_start_ticks"), 121),
            (("fixture_identity", "host_process_id"), 21),
            (("engine", "start_identity", "container_namespace_process_id"), 9),
            (("engine", "start_identity", "process_start_ticks"), 120),
            (("engine", "start_identity", "host_process_id"), 12),
        ):
            changed = json.loads(json.dumps(lifecycle))
            target = changed
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(identity_path=path):
                self.assertFalse(
                    driver.protected_runtime_identity_valid(worker, changed)
                )

        self.assertTrue(driver.relay_attempt_topology_valid([
            {"poll_session": None}, {"poll_session": None},
        ]))
        self.assertTrue(driver.relay_attempt_topology_valid([
            {"poll_session": None}, {"poll_session": 41},
            {"poll_session": None},
        ]))
        rejected = (
            [{"poll_session": None}],
            [{"poll_session": None}] * 9,
            [{"poll_session": None}] * 3,
            [
                {"poll_session": None}, {"poll_session": 41},
                {"poll_session": 42}, {"poll_session": None},
            ],
            [
                {"poll_session": None}, {"poll_session": "41"},
                {"poll_session": None},
            ],
            [
                {"poll_session": None},
                *({"poll_session": 41} for _ in range(7)),
                {"poll_session": None},
            ],
        )
        for attempts in rejected:
            with self.subTest(attempts=attempts):
                self.assertFalse(driver.relay_attempt_topology_valid(attempts))

        observed = {
            "process_setup_observations": 3,
            "process_setup_topology_status": "observed",
            "process_setup_fds": [
                {"number": 40, "device": 5, "inode": 401,
                 "flags": os.O_WRONLY},
                {"number": 134, "device": 5, "inode": 402,
                 "flags": os.O_WRONLY},
            ],
        }
        setup = {
            "provenance": "trace-derived",
            "first_fd": {"literal": "40", "number": 40},
            "second_fd": {"literal": "134", "number": 134},
            "signal": {
                "descriptor": 40, "syscall": "write", "returned": 1,
                "declared": 1, "nul_signal": True, "exec_epoch": 1,
            },
            "fd_ceiling": 256,
            "fd_access_modes": [os.O_WRONLY, os.O_WRONLY],
            "topology_observations": [observed],
            "live_topology": "observed-matching",
            "exec_stop": observed,
        }
        self.assertTrue(driver.codex_process_setup_contract_valid(setup))
        unavailable = json.loads(json.dumps(setup))
        unavailable["topology_observations"] = [{
            "process_setup_observations": 57,
            "process_setup_topology_status": "unavailable-fd-134",
            "process_setup_fds": [],
        }]
        unavailable["live_topology"] = "unobserved"
        unavailable["exec_stop"] = None
        self.assertTrue(driver.codex_process_setup_contract_valid(unavailable))
        for path, value in (
            (("provenance",), "synthetic"),
            (("fd_ceiling",), 255),
            (("fd_ceiling",), 257),
            (("second_fd", "number"), 40),
            (("second_fd", "number"), 4),
            (("second_fd", "number"), 257),
            (("second_fd", "literal"), "fd"),
            (("signal", "descriptor"), 134),
            (("signal", "nul_signal"), False),
            (("topology_observations", 0, "process_setup_topology_status"),
             "unavailable-fd-7"),
            (("topology_observations", 0, "process_setup_fds", 1, "inode"),
             401),
            (("topology_observations", 0, "process_setup_fds", 1, "flags"),
             os.O_RDONLY),
        ):
            changed = json.loads(json.dumps(setup))
            target = changed
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(setup_path=path):
                self.assertFalse(
                    driver.codex_process_setup_contract_valid(changed)
                )

    def test_only_exact_frozen_legacy_chains_admit_contractless_preparation(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_frozen_contracts", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        fixtures = {}
        for attempt in ("v43", "v45"):
            fixture = json.loads(
                (Path(__file__).resolve().parent / "fixtures"
                 / f"{attempt}-legacy-publication-contract.json").read_bytes()
            )
            fixtures[attempt] = fixture
            frozen = driver.EXACT_FROZEN_LEGACY_ACCEPTANCES[attempt]
            self.assertEqual(fixture["receipt_sha256"], frozen["receipt_sha256"])
            self.assertEqual(
                driver._exact_frozen_legacy_chain_attempt(
                    fixture["history_rows"]
                ),
                attempt,
            )
            self.assertEqual(
                driver.receipt_contract(
                    fixture["receipt"], receipt_sha256=fixture["receipt_sha256"]
                ),
                driver.LEGACY_RECEIPT_CONTRACT,
            )
            with self.assertRaises(RuntimeError):
                driver.receipt_contract(fixture["receipt"])

            for path, value in (
                (("protected_preparation", "settlement_sha256"), "0" * 64),
                (("producer", "manifest_sha256"), "0" * 64),
                (("producer", "assignment_sha256"), "0" * 64),
                (("producer", "manifest", "git_commit"), "0" * 40),
                (("producer", "manifest", "git_tree"), "0" * 40),
                (("producer", "manifest", "scourge_build_receipt_sha256"),
                 "0" * 64),
                (("sources", "scourge", "sha256"), "0" * 64),
                (("sources", "scourge", "build_receipt_sha256"), "0" * 64),
                (("scourge_build", "receipt_sha256"), "0" * 64),
                (("publication", "journal_prefix_sha256"), "0" * 64),
                (("publication", "receipt_core_sha256"), "0" * 64),
                (("publication", "artifact_manifest_sha256"), "0" * 64),
                (("publication", "container_identity", "id"), "0" * 64),
                (("publication", "receipt_contract"),
                 driver.LEGACY_RECEIPT_CONTRACT),
            ):
                changed = json.loads(json.dumps(fixture["receipt"]))
                target = changed
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                with self.subTest(attempt=attempt, receipt_path=path), \
                        self.assertRaises(RuntimeError):
                    driver.receipt_contract(
                        changed, receipt_sha256=fixture["receipt_sha256"]
                    )
            for index in range(3):
                changed = json.loads(json.dumps(fixture["history_rows"]))
                changed[index]["event"]["unexpected"] = True
                with self.subTest(attempt=attempt, history_index=index):
                    self.assertIsNone(
                        driver._exact_frozen_legacy_chain_attempt(changed)
                    )

        # On the qualification host, read back both retained 29.9 MB receipts,
        # their exact hard-link topology and the combined immutable journal.
        evidence = Path("/home/bob/src/scourge/.maw/evidence")
        real_history = evidence / "bn-6zcm-attempt-history.jsonl.v2"
        real_receipts = {
            attempt: evidence / f"bn-6zcm-native-qualification-{attempt}.json"
            for attempt in fixtures
        }
        if real_history.is_dir() and all(
            path.is_file() for path in real_receipts.values()
        ):
            rows = driver.read_history_v2(real_history)
            for attempt, real_receipt in real_receipts.items():
                frozen = driver.EXACT_FROZEN_LEGACY_ACCEPTANCES[attempt]
                data = real_receipt.read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(),
                                 frozen["receipt_sha256"])
                actual = json.loads(data)
                self.assertEqual(
                    driver._exact_frozen_legacy_receipt_attempt(
                        actual, frozen["receipt_sha256"]
                    ),
                    attempt,
                )
                actual_rows = [
                    row for row in rows if row["event"].get("attempt") == attempt
                ]
                self.assertEqual(
                    driver._exact_frozen_legacy_chain_attempt(actual_rows), attempt
                )
                self.assertTrue(driver.verify_published_acceptance(
                    real_history, real_receipt, attempt,
                    frozen["receipt_sha256"],
                ))

    def test_container_absence_admits_only_current_or_frozen_identity(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_container_absence", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        absent = subprocess.CompletedProcess([], 1, stdout=b"", stderr=b"")
        with mock.patch.object(driver.subprocess, "run", return_value=absent) as probe:
            self.assertTrue(driver.prove_publication_container_absence({
                "name": "scourge-bn2p9g-native", "id": "a" * 64,
            }))
            self.assertEqual(probe.call_count, 2)
            probe.reset_mock()

            for name, cid in sorted(
                driver.EXACT_FROZEN_LEGACY_CONTAINER_IDENTITIES
            ):
                with self.subTest(frozen_name=name, frozen_id=cid):
                    self.assertTrue(driver.prove_publication_container_absence({
                        "name": name, "id": cid,
                    }))
                    self.assertEqual(probe.call_count, 2)
                    probe.reset_mock()

            frozen_name, frozen_id = sorted(
                driver.EXACT_FROZEN_LEGACY_CONTAINER_IDENTITIES
            )[0]
            changed_id = ("0" if frozen_id[0] != "0" else "1") + frozen_id[1:]
            refusals = {
                "changed-frozen-name": {
                    "name": f"{frozen_name}-changed", "id": frozen_id,
                },
                "changed-frozen-id": {
                    "name": frozen_name, "id": changed_id,
                },
                "non-frozen-id-under-legacy-name": {
                    "name": frozen_name, "id": "f" * 64,
                },
            }
            for case, identity in refusals.items():
                with self.subTest(case=case):
                    self.assertFalse(
                        driver.prove_publication_container_absence(identity)
                    )
                    probe.assert_not_called()

    def test_actual_v43_v45_history_recovers_before_fresh_protected_start(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_combined_recovery", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        evidence = Path("/home/bob/src/scourge/.maw/evidence")
        real_history = evidence / "bn-6zcm-attempt-history.jsonl.v2"
        legacy_history = evidence / "bn-6zcm-attempt-history.jsonl"
        receipts = [
            evidence / f"bn-6zcm-native-qualification-{attempt}.json"
            for attempt in ("v43", "v45")
        ]
        # v45's accepted event is sequence 18. Pin this completed prefix so
        # later starts in the shared append-only journal are never recovered.
        frozen_prefix = [
            real_history / f"{sequence:020d}.json"
            for sequence in range(1, 19)
        ]
        if (not real_history.is_dir() or not legacy_history.is_file()
                or not all(path.is_file() for path in receipts + frozen_prefix)):
            self.skipTest("retained combined v43/v45 qualification evidence absent")

        with tempfile.TemporaryDirectory(
            prefix="scourge-combined-legacy-recovery-", dir=Path.cwd()
        ) as directory:
            root = Path(directory) / "history.v2"
            root.mkdir(mode=0o700)
            (root / ".lock").write_bytes(b"")
            (root / ".lock").chmod(0o600)
            for source in frozen_prefix:
                destination = root / source.name
                destination.write_bytes(source.read_bytes())
                destination.chmod(0o600)
            before = [path.read_bytes() for path in sorted(root.glob("*.json"))]
            driver.recover_history_v2(root)
            self.assertEqual(
                before,
                [path.read_bytes() for path in sorted(root.glob("*.json"))],
            )
            rows = driver.read_history_v2(root)
            for attempt, receipt in zip(("v43", "v45"), receipts):
                with self.subTest(frozen_attempt=attempt):
                    matching = [
                        row for row in rows
                        if row["event"]["attempt"] == attempt
                    ]
                    self.assertEqual(
                        driver._exact_frozen_legacy_chain_attempt(matching),
                        attempt,
                    )
                    self.assertTrue(driver.verify_published_acceptance(
                        root, receipt, attempt,
                        driver.EXACT_FROZEN_LEGACY_ACCEPTANCES[attempt][
                            "receipt_sha256"
                        ],
                    ))
            attempt = "v900"
            nonce = "9" * 64
            revision = "a" * 40
            manifest = "b" * 64
            driver.append_history_v2(root, {
                "attempt": attempt,
                "event": "attempt_started",
                "receipt_contract": driver.PROTECTED_RECEIPT_CONTRACT,
                "attempt_nonce": nonce,
                "producer_revision": revision,
                "producer_manifest_sha256": manifest,
                "observed_at": "2026-11-27T12:00:00+00:00",
            })
            self.assertTrue(driver.prepublication_history_valid(
                driver.history_snapshot(legacy_history),
                driver.read_history_v2(root),
                attempt=attempt,
                attempt_nonce=nonce,
                producer_revision=revision,
                producer_manifest_sha256=manifest,
                receipt_contract=driver.PROTECTED_RECEIPT_CONTRACT,
            ))

    def test_history_recovery_keeps_active_source_start_unchanged(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn20pb_active_source", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        with tempfile.TemporaryDirectory(
            prefix="scourge-active-source-recovery-", dir=Path.cwd()
        ) as directory:
            parent = Path(directory)
            source = parent / "source.v2"
            copy = parent / "copy.v2"
            driver.append_history_v2(source, {
                "attempt": "v901",
                "event": "attempt_started",
                "receipt_contract": driver.PROTECTED_RECEIPT_CONTRACT,
                "attempt_nonce": "9" * 64,
                "producer_revision": "a" * 40,
                "producer_manifest_sha256": "b" * 64,
            })
            source_before = {
                path.name: path.read_bytes() for path in source.iterdir()
            }
            copy.mkdir(mode=0o700)
            for name, data in source_before.items():
                destination = copy / name
                destination.write_bytes(data)
                destination.chmod(0o600)

            driver.recover_history_v2(copy)

            self.assertEqual(
                source_before,
                {path.name: path.read_bytes() for path in source.iterdir()},
            )
            self.assertEqual(
                [row["event"]["event"] for row in driver.read_history_v2(copy)],
                ["attempt_started", "attempt_finished"],
            )
            self.assertEqual(
                driver.read_history_v2(copy)[-1]["event"]["disposition"],
                "rejected",
            )

    def test_protected_contract_is_bound_through_prepare_recovery_and_readback(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_protected_publication", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        with tempfile.TemporaryDirectory(
            prefix="scourge-protected-publication-", dir=Path.cwd()
        ) as directory:
            parent = Path(directory)
            parent.chmod(0o700)
            artifacts = parent / "artifacts"
            artifacts.mkdir(mode=0o700)
            evidence = artifacts / "evidence.bin"
            evidence.write_bytes(b"protected contract evidence")
            evidence.chmod(0o600)
            identity = {"id": "e" * 64, "name": "scourge-bn2p9g-native"}
            receipt = self.protected_receipt_fixture(driver, identity)
            manifest = dict(receipt["producer"]["manifest"])
            manifest["scourge_build_receipt_sha256"] = None
            initial_manifest_sha256 = hashlib.sha256(
                driver.PRODUCER_MANIFEST_DOMAIN + driver.compact(manifest)
            ).hexdigest()
            root = parent / "history.v2"
            attempt = "v501"
            nonce = "5" * 64
            driver.append_history_v2(root, {
                "attempt": attempt,
                "event": "attempt_started",
                "receipt_contract": driver.PROTECTED_RECEIPT_CONTRACT,
                "attempt_nonce": nonce,
                "producer_revision": "a" * 40,
                "producer_manifest_sha256": initial_manifest_sha256,
            })
            output = parent / "receipt.json"
            with self.assertRaisesRegex(RuntimeError, "stop-after-prepared"):
                driver.publish_accepted_receipt(
                    output=output,
                    attempt=attempt,
                    attempt_nonce=nonce,
                    receipt=receipt,
                    legacy_history={},
                    history_root=root,
                    artifact_root=artifacts,
                    container_absent=True,
                    container_identity=identity,
                    expected_contract=driver.PROTECTED_RECEIPT_CONTRACT,
                    absence_check=lambda _identity: True,
                    fault=lambda phase: (_ for _ in ()).throw(
                        RuntimeError("stop-after-prepared")
                    ) if phase == "after_publication_prepared" else None,
                )
            prepared = driver.read_history_v2(root)[-1]["event"]
            driver._verify_prepared_publication(
                prepared, expected_contract=driver.PROTECTED_RECEIPT_CONTRACT
            )
            missing = dict(prepared)
            missing.pop("receipt_contract")
            with self.assertRaisesRegex(RuntimeError, "contract changed"):
                driver._verify_prepared_publication(missing)
            with self.assertRaisesRegex(RuntimeError, "contract changed"):
                driver._verify_prepared_publication(
                    prepared, expected_contract=driver.LEGACY_RECEIPT_CONTRACT
                )

            driver.recover_history_v2(root, absence_check=lambda _identity: True)
            terminal = driver.read_history_v2(root)[-1]["event"]
            self.assertTrue(driver.verify_published_acceptance(
                root, output, attempt, terminal["receipt_sha256"],
                expected_contract=driver.PROTECTED_RECEIPT_CONTRACT,
                absence_check=lambda _identity: True,
            ))
            self.assertFalse(driver.verify_published_acceptance(
                root, output, attempt, terminal["receipt_sha256"],
                expected_contract=driver.LEGACY_RECEIPT_CONTRACT,
                absence_check=lambda _identity: True,
            ))

            legacy = json.loads(json.dumps(receipt))
            legacy["schema"] = driver.LEGACY_RECEIPT_SCHEMA
            legacy["schema_version"] = driver.LEGACY_RECEIPT_SCHEMA_VERSION
            legacy.pop("claim_scope")
            legacy.pop("protected_preparation")
            legacy["collector"].pop("protected_demo")
            self.assertEqual(
                driver.receipt_contract(legacy), driver.LEGACY_RECEIPT_CONTRACT
            )
            substitute_root = parent / "substitute-history.v2"
            driver.append_history_v2(substitute_root, {
                "attempt": "v502",
                "event": "attempt_started",
                "receipt_contract": driver.PROTECTED_RECEIPT_CONTRACT,
                "attempt_nonce": "6" * 64,
                "producer_revision": "a" * 40,
                "producer_manifest_sha256": initial_manifest_sha256,
            })
            with self.assertRaisesRegex(RuntimeError, "contract changed"):
                driver.publish_accepted_receipt(
                    output=parent / "substitute.json",
                    attempt="v502",
                    attempt_nonce="6" * 64,
                    receipt=legacy,
                    legacy_history={},
                    history_root=substitute_root,
                    artifact_root=artifacts,
                    container_absent=True,
                    container_identity=identity,
                    expected_contract=driver.PROTECTED_RECEIPT_CONTRACT,
                    absence_check=lambda _identity: True,
                )

    def test_publication_recovery_requires_exact_link_topology_and_readback(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_publication_topology", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)

        def receipt(identity):
            build_receipt = {"fixture": "isolated-build"}
            build_sha = hashlib.sha256(
                driver.BUILD_RECEIPT_DOMAIN + driver.compact(build_receipt)
            ).hexdigest()
            manifest = {"git_commit": "a" * 40,
                        "scourge_build_receipt_sha256": build_sha}
            manifest_sha = hashlib.sha256(
                driver.PRODUCER_MANIFEST_DOMAIN + driver.compact(manifest)
            ).hexdigest()
            assignment = {
                "producer_manifest_sha256": manifest_sha,
                "scourge_build_receipt_sha256": build_sha,
            }
            return {
                "schema": driver.LEGACY_RECEIPT_SCHEMA,
                "schema_version": driver.LEGACY_RECEIPT_SCHEMA_VERSION,
                "valid": True,
                "collector": {"container_absent": True,
                              "container_identity": identity},
                "producer": {
                    "manifest": manifest, "manifest_sha256": manifest_sha,
                    "assignment": assignment,
                    "assignment_sha256": hashlib.sha256(
                        driver.ASSIGNMENT_DOMAIN + driver.compact(assignment)
                    ).hexdigest(),
                },
                "scourge_build": {"receipt": build_receipt,
                                  "receipt_sha256": build_sha},
            }

        def initial_manifest_sha256():
            value = receipt({
                "id": "0" * 64, "name": "scourge-bn6zcm-native"
            })
            manifest = dict(value["producer"]["manifest"])
            manifest["scourge_build_receipt_sha256"] = None
            return hashlib.sha256(
                driver.PRODUCER_MANIFEST_DOMAIN + driver.compact(manifest)
            ).hexdigest()

        with tempfile.TemporaryDirectory(
            prefix="scourge-publication-topology-", dir=Path.cwd()
        ) as directory:
            parent = Path(directory)
            parent.chmod(0o700)
            serial = 0

            def prepared(name, phase):
                nonlocal serial
                serial += 1
                case = parent / name
                case.mkdir(mode=0o700)
                artifacts = case / "artifacts"
                artifacts.mkdir(mode=0o700)
                evidence = artifacts / "evidence.bin"
                evidence.write_bytes(b"bound evidence")
                evidence.chmod(0o600)
                root = case / "history.v2"
                attempt = f"v{400 + serial}"
                nonce = f"{400 + serial:064x}"
                identity = {"id": f"{serial:x}" * 64,
                            "name": "scourge-bn6zcm-native"}
                identity["id"] = identity["id"][:64]
                driver.append_history_v2(root, {
                    "attempt": attempt, "event": "attempt_started",
                    "receipt_contract": driver.LEGACY_RECEIPT_CONTRACT,
                    "attempt_nonce": nonce,
                    "producer_revision": "a" * 40,
                    "producer_manifest_sha256": initial_manifest_sha256(),
                })
                output = case / "receipt.json"
                with self.assertRaisesRegex(RuntimeError, f"stop:{phase}"):
                    driver.publish_accepted_receipt(
                        output=output, attempt=attempt, attempt_nonce=nonce,
                        receipt=receipt(identity), legacy_history={},
                        history_root=root, artifact_root=artifacts,
                        container_absent=True, container_identity=identity,
                        expected_contract=driver.LEGACY_RECEIPT_CONTRACT,
                        absence_check=lambda _identity: True,
                        fault=lambda boundary: (_ for _ in ()).throw(
                            RuntimeError(f"stop:{phase}")
                        ) if boundary == phase else None,
                    )
                candidate = driver._publication_candidate_path(output, attempt)
                return root, artifacts, output, candidate, attempt, identity

            # Recovery after the link but before the original directory fsync
            # must fsync that parent before it can append accepted.
            root, _artifacts, output, _candidate, attempt, _identity = prepared(
                "order", "after_output_link_before_dir_fsync"
            )
            operations = []
            real_fsync = driver._fsync_directory
            real_append = driver.append_history_v2

            def observed_fsync(path):
                if path == output.parent:
                    operations.append("output-parent-fsync")
                return real_fsync(path)

            def observed_append(path, event, **kwargs):
                if (event.get("event") == "attempt_finished"
                        and event.get("disposition") == "accepted"):
                    operations.append("accepted-event")
                return real_append(path, event, **kwargs)

            with mock.patch.object(driver, "_fsync_directory", side_effect=observed_fsync), \
                    mock.patch.object(driver, "append_history_v2", side_effect=observed_append):
                driver.recover_history_v2(root, absence_check=lambda _identity: True)
            self.assertLess(
                operations.index("output-parent-fsync"),
                operations.index("accepted-event"),
            )

            # Equal bytes in a distinct inode are a conflict, never a
            # recoverable publication.
            root, _artifacts, output, candidate, _attempt, _identity = prepared(
                "distinct", "after_publication_prepared"
            )
            output.write_bytes(candidate.read_bytes())
            output.chmod(0o600)
            with self.assertRaises(RuntimeError):
                driver.recover_history_v2(root, absence_check=lambda _identity: True)
            self.assertNotEqual(candidate.stat().st_ino, output.stat().st_ino)
            self.assertEqual(
                driver.read_history_v2(root)[-1]["event"]["disposition"], "rejected"
            )

            mutations = {}
            root, _artifacts, output, candidate, _attempt, _identity = prepared(
                "third-link", "after_output_link_before_dir_fsync"
            )
            extra = output.parent / "third-link"
            os.link(candidate, extra)
            mutations["third-link"] = (root, None)

            root, _artifacts, output, candidate, _attempt, _identity = prepared(
                "wrong-mode", "after_output_link_before_dir_fsync"
            )
            candidate.chmod(0o640)
            mutations["wrong-mode"] = (root, None)

            root, _artifacts, output, candidate, _attempt, _identity = prepared(
                "symlink", "after_publication_prepared"
            )
            output.symlink_to(candidate)
            mutations["symlink"] = (root, None)

            for name, (root, patcher) in mutations.items():
                with self.subTest(name=name):
                    context = patcher if patcher is not None else contextlib.nullcontext()
                    with context, self.assertRaises((OSError, RuntimeError)):
                        driver.recover_history_v2(
                            root, absence_check=lambda _identity: True
                        )
                    self.assertEqual(
                        driver.read_history_v2(root)[-1]["event"]["disposition"],
                        "rejected",
                    )

            root, _artifacts, output, candidate, _attempt, _identity = prepared(
                "wrong-owner", "after_output_link_before_dir_fsync"
            )
            real_read = driver._read_publication_at
            candidate_reads = 0

            class WrongOwner:
                def __init__(self, info):
                    self.info = info
                    self.st_uid = info.st_uid + 1

                def __getattr__(self, name):
                    return getattr(self.info, name)

            def wrong_owner_during_pair(parent_fd, name):
                nonlocal candidate_reads
                data, info = real_read(parent_fd, name)
                if name == candidate.name:
                    candidate_reads += 1
                    if candidate_reads == 2:
                        info = WrongOwner(info)
                return data, info

            with mock.patch.object(
                driver, "_read_publication_at", side_effect=wrong_owner_during_pair
            ), self.assertRaises(RuntimeError):
                driver.recover_history_v2(root, absence_check=lambda _identity: True)
            self.assertEqual(
                driver.read_history_v2(root)[-1]["event"]["disposition"], "rejected"
            )

            # A name replacement during the held-dirfd proof cannot pass.
            root, _artifacts, output, candidate, _attempt, _identity = prepared(
                "replacement", "after_output_link_before_dir_fsync"
            )
            real_read = driver._read_publication_at
            candidate_reads = 0

            def replace_during_pair(parent_fd, name):
                nonlocal candidate_reads
                result = real_read(parent_fd, name)
                if name == candidate.name:
                    candidate_reads += 1
                    if candidate_reads == 2:
                        output.unlink()
                        output.write_bytes(result[0])
                        output.chmod(0o600)
                return result

            with mock.patch.object(
                driver, "_read_publication_at", side_effect=replace_during_pair
            ), self.assertRaises(RuntimeError):
                driver.recover_history_v2(root, absence_check=lambda _identity: True)
            self.assertEqual(
                driver.read_history_v2(root)[-1]["event"]["disposition"], "rejected"
            )

            # A settled readback revalidates current artifacts and the current
            # container-absence predicate, rather than trusting prior booleans.
            root, artifacts, output, _candidate, attempt, _identity = prepared(
                "readback", "after_accepted_event"
            )
            terminal = driver.read_history_v2(root)[-1]["event"]
            self.assertTrue(driver.verify_published_acceptance(
                root, output, attempt, terminal["receipt_sha256"],
                absence_check=lambda _identity: True,
            ))
            self.assertFalse(driver.verify_published_acceptance(
                root, output, attempt, terminal["receipt_sha256"],
                absence_check=lambda _identity: False,
            ))
            evidence = artifacts / "evidence.bin"
            evidence.write_bytes(b"tampered evidence")
            self.assertFalse(driver.verify_published_acceptance(
                root, output, attempt, terminal["receipt_sha256"],
                absence_check=lambda _identity: True,
            ))

            root, _artifacts, output, _candidate, attempt, _identity = prepared(
                "missing-pair", "after_accepted_event"
            )
            event_path = sorted(root.glob("*.json"))[-1]
            row = json.loads(event_path.read_bytes())
            row["event"].pop("publication_pair")
            event_path.write_bytes(driver.compact(row) + b"\n")
            event_path.chmod(0o600)
            self.assertFalse(driver.verify_published_acceptance(
                root, output, attempt, row["event"]["receipt_sha256"],
                absence_check=lambda _identity: True,
            ))

    def test_history_refuses_torn_records_and_durable_write_faults(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_history_fault_driver", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        with tempfile.TemporaryDirectory(
            prefix="scourge-history-fault-", dir=Path.cwd()
        ) as directory:
            root = Path(directory)
            root.chmod(0o700)
            torn = root / "legacy.jsonl"
            torn.write_bytes(b'{"event":"attempt_started"')
            torn.chmod(0o600)
            with self.assertRaisesRegex(RuntimeError, "torn legacy"):
                driver._history_rows(torn)
            with mock.patch.object(
                driver.os, "write", return_value=0
            ), self.assertRaises(RuntimeError):
                driver._write_exclusive_durable(root / "short.json", b"x\n")
            with mock.patch.object(
                driver.os, "write", side_effect=OSError(28, "no space")
            ), self.assertRaises(OSError):
                driver._write_exclusive_durable(root / "enospc.json", b"x\n")
            with mock.patch.object(
                driver.os, "fsync", side_effect=OSError(5, "I/O error")
            ), self.assertRaises(OSError):
                driver._write_exclusive_durable(root / "eio.json", b"x\n")
            with mock.patch.object(
                driver, "_fsync_directory", side_effect=OSError(5, "dir I/O error")
            ), self.assertRaises(OSError):
                driver._write_exclusive_durable(root / "dir-eio.json", b"x\n")

            concurrent = root / "concurrent.v2"
            event = {"attempt": "v400", "event": "attempt_started",
                     "attempt_nonce": "f" * 64}
            failures = []
            def append_concurrently():
                try:
                    driver.append_history_v2(concurrent, event)
                except BaseException as error:
                    failures.append(repr(error))
            threads = [threading.Thread(
                target=append_concurrently,
                name=f"history-append-{index}",
            ) for index in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
                if thread.is_alive():
                    failures.append(thread.name)
            self.assertEqual(failures, [])
            self.assertEqual(len(driver.read_history_v2(concurrent)), 1)

    def test_native_bootstrap_rejects_import_shadows_and_postcheck_changes(self):
        script = Path(__file__).resolve().parent / "bootstrap-skeleton-process-monitor-native.py"
        source = script.read_text(encoding="utf-8")
        self.assertNotIn("sys.path.insert", source)
        self.assertNotIn("importlib", source)
        spec = importlib.util.spec_from_file_location("bn6_native_bootstrap", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        bootstrap = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bootstrap)
        committed = b"committed bootstrap\n"
        committed_sha = hashlib.sha256(committed).hexdigest()
        identity = {"sha256": committed_sha}
        bootstrap.validate_private_bootstrap_bytes(
            requested_oid="a" * 40, requested_sha256=committed_sha,
            committed_oid="a" * 40, committed=committed,
            staged_identity=identity, staged=committed,
        )
        for changed in (
            {"requested_oid": "b" * 40},
            {"requested_sha256": "0" * 64},
            {"staged": b"changed"},
            {"staged_identity": {"sha256": "1" * 64}},
        ):
            arguments = {
                "requested_oid": "a" * 40, "requested_sha256": committed_sha,
                "committed_oid": "a" * 40, "committed": committed,
                "staged_identity": identity, "staged": committed,
            }
            arguments.update(changed)
            with self.assertRaisesRegex(RuntimeError, "exact committed blob"):
                bootstrap.validate_private_bootstrap_bytes(**arguments)
        self.assertEqual(
            bootstrap.validate_exact_argv(b"/usr/bin/python3\0-I\0", [
                "/usr/bin/python3", "-I"
            ], "test"),
            ["/usr/bin/python3", "-I"],
        )
        with self.assertRaisesRegex(RuntimeError, "argv mismatch"):
            bootstrap.validate_exact_argv(
                b"/usr/bin/python3\0-S\0", ["/usr/bin/python3", "-I"], "test"
            )
        with mock.patch.object(
            bootstrap, "run_git", return_value=b"b" * 40 + b"\n"
        ), self.assertRaisesRegex(RuntimeError, "does not resolve exactly"):
            bootstrap.validate_expected_commit(Path("/unused"), "a" * 40)
        with self.assertRaisesRegex(RuntimeError, "exact lowercase"):
            bootstrap.validate_expected_commit(Path("/unused"), "A" * 40)
        with mock.patch.object(
            bootstrap, "run_git",
            return_value=(
                b"evals/scripts/lib/shadow.py\0"
                b"evals/scripts/lib/__pycache__/responses_relay.cpython-314.pyc\0"
            ),
        ):
            self.assertEqual(
                bootstrap.ignored_import_shadows(Path("/unused")),
                [
                    "evals/scripts/lib/__pycache__/responses_relay.cpython-314.pyc",
                    "evals/scripts/lib/shadow.py",
                ],
            )
        with tempfile.TemporaryDirectory(prefix="scourge-bootstrap-race-") as directory:
            repo = Path(directory)
            relative = "evals/scripts/lib/control.py"
            path = repo / relative
            path.parent.mkdir(parents=True)
            path.write_bytes(b"committed\n")

            def git_bytes(_repo, command, argument):
                self.assertEqual(_repo, repo)
                if command == "show":
                    return b"committed\n"
                self.assertEqual(command, "rev-parse")
                return b"a" * 40 + b"\n"

            with mock.patch.object(bootstrap, "run_git", side_effect=git_bytes):
                rows = bootstrap.verified_control_blobs(
                    repo, "f" * 40, (relative,)
                )
                self.assertEqual(rows[0][1], b"committed\n")
                path.write_bytes(b"restored-after-check-but-modified-in-memory\n")
                with self.assertRaisesRegex(RuntimeError, "changed after clean check"):
                    bootstrap.verified_control_blobs(repo, "f" * 40, (relative,))

    def test_native_producer_seal_log_policy_matches_git_and_filesystem(self):
        scripts = Path(__file__).resolve().parent
        modules = []
        for role in ("bootstrap", "qualify"):
            script = scripts / f"{role}-skeleton-process-monitor-native.py"
            spec = importlib.util.spec_from_file_location(f"seal_policy_{role}", script)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            modules.append(module)
        bootstrap, driver = modules
        with tempfile.TemporaryDirectory(prefix="scourge-seal-status-") as directory:
            root = Path(directory)
            repo = root / "repo"
            repo.mkdir()
            git = bootstrap.run_git
            git(repo, "init", "-q")
            tracked = repo / ".seal/reviews/cr-old123/events.jsonl"
            tracked.parent.mkdir(parents=True)
            tracked.write_bytes(b"tracked\n")
            git(repo, "add", ".seal")
            git(repo, "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "initial")
            first = repo / ".seal/reviews/cr-1z52og/events.jsonl"
            second = repo / ".seal/reviews/cr-3374j4/events.jsonl"
            for log in (first, second):
                log.parent.mkdir()
                log.write_bytes(b"untracked\n")
            snapshot = bootstrap.producer_seal_logs(repo)
            self.assertEqual(set(snapshot), {"cr-1z52og", "cr-3374j4"})
            self.assertEqual(driver.producer_seal_logs(repo), snapshot)

            # A top-level entry changes the repository directory timestamps,
            # but neither the review directory nor either log's identity.
            for module in modules:
                before = module._seal_review_snapshot(
                    repo, {"cr-old123"}, {"cr-1z52og", "cr-3374j4"}
                )
                unrelated = repo / "unrelated-top-level-entry"
                unrelated.mkdir()
                self.assertEqual(
                    module._seal_review_snapshot(
                        repo, {"cr-old123"}, {"cr-1z52og", "cr-3374j4"}
                    ), before,
                )
                unrelated.rmdir()
                first.write_bytes(b"edited review log\n")
                self.assertNotEqual(
                    module._seal_review_snapshot(
                        repo, {"cr-old123"}, {"cr-1z52og", "cr-3374j4"}
                    ), before,
                )
                first.unlink()
                first.write_bytes(b"untracked\n")
                self.assertNotEqual(
                    module._seal_review_snapshot(
                        repo, {"cr-old123"}, {"cr-1z52og", "cr-3374j4"}
                    ), before,
                )

            def refuse(message):
                for module in modules:
                    with self.subTest(module=module.__name__), self.assertRaisesRegex(
                        RuntimeError, message
                    ):
                        module.producer_seal_logs(repo)

            for relative in ("extra", ".seal/reviews/cr_bad/events.jsonl",
                             ".seal/reviews/cr-nest12/nested/events.jsonl",
                             ".seal/reviews/cr-3374j4/extra"):
                extra = repo / relative
                extra.parent.mkdir(parents=True, exist_ok=True)
                extra.write_bytes(b"unexpected\n")
                refuse("unexpected producer worktree status")
                extra.unlink()
                if relative.startswith(".seal/reviews/cr_bad/"):
                    extra.parent.rmdir()
                if relative.startswith(".seal/reviews/cr-nest12/"):
                    extra.parent.rmdir()
                    extra.parent.parent.rmdir()

            tracked.write_bytes(b"modified\n")
            refuse("unexpected producer worktree status")
            git(repo, "add", os.fspath(tracked))
            refuse("unexpected producer worktree status")
            git(repo, "restore", "--source=HEAD", "--staged", "--worktree", os.fspath(tracked))
            git(repo, "mv", os.fspath(tracked), os.fspath(tracked.with_name("renamed")))
            refuse("unexpected producer worktree status")
            git(repo, "mv", os.fspath(tracked.with_name("renamed")), os.fspath(tracked))

            outside = root / "outside.jsonl"
            outside.write_bytes(b"private test data\n")
            first.unlink()
            first.symlink_to(outside)
            refuse("unsafe Seal review log")
            first.unlink()
            os.mkfifo(first)
            refuse("unexpected Seal review directory inventory")
            first.unlink()
            outside_review = root / "outside-review"
            outside_review.mkdir()
            (outside_review / "events.jsonl").write_bytes(b"private test data\n")
            first.parent.rmdir()
            first.parent.symlink_to(outside_review, target_is_directory=True)
            refuse("unexpected producer worktree status")
            first.parent.unlink()
            first.parent.mkdir()
            first.write_bytes(b"untracked\n")

            for module, git_name in ((bootstrap, "run_git"), (driver, "_git")):
                def mutate_on_recheck(path, *arguments):
                    result = git(path, *arguments)
                    if arguments[0] == "status":
                        with first.open("ab") as log:
                            log.write(b"changed\n")
                    return result

                with mock.patch.object(module, git_name, side_effect=mutate_on_recheck):
                    with self.assertRaisesRegex(RuntimeError, "changed during Seal review check"):
                        module.producer_seal_logs(repo)

    def test_native_launcher_binds_seal_log_identity_across_source_checks(self):
        scripts = Path(__file__).resolve().parent
        script = scripts / "bootstrap-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("seal_status_launcher", script)
        bootstrap = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bootstrap)
        with tempfile.TemporaryDirectory(prefix="scourge-seal-bootstrap-") as directory:
            root = Path(directory)
            repo = root / "repo"
            repo.mkdir()
            git = bootstrap.run_git
            git(repo, "init", "-q")
            for relative in bootstrap.CONTROL_SOURCES:
                path = repo / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                source = (scripts.parents[1] / relative).read_bytes()
                if path.name == script.name:
                    source = source.split(b'if __name__ == "__main__":')[0] + b'''
original = verified_control_blobs
def stage(repo, commit):
    rows = original(repo, commit)
    if "v102" in sys.argv:
        (repo / ".seal/reviews/cr-3374j4/events.jsonl").write_bytes(b"new event\\n")
    return rows
verified_control_blobs = stage
raise SystemExit(main(sys.argv[1:]))
'''
                elif path.name == "qualify-skeleton-process-monitor-native.py":
                    source = source.split(b'if __name__ == "__main__":')[0] + b'''
parser = argparse.ArgumentParser()
for option in ("source-repo", "runtime-source-root", "bootstrap-receipt", "attempt"):
    parser.add_argument("--" + option, required=True)
args, _ = parser.parse_known_args()
if args.attempt == "v103":
    (Path(args.source_repo) / ".seal/reviews/cr-3374j4/events.jsonl").write_bytes(b"new event\\n")
load_bootstrap(args)
print("source checks passed")
'''
                path.write_bytes(source)
            (repo / ".gitignore").write_text("evals/scripts/lib/shadow.py\n", encoding="ascii")
            git(repo, "add", "--all")
            git(repo, "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
            commit = git(repo, "rev-parse", "HEAD").decode("ascii").strip()
            for review in ("cr-1z52og", "cr-3374j4"):
                log = repo / ".seal" / "reviews" / review / "events.jsonl"
                log.parent.mkdir(parents=True)
                log.write_bytes(b"event\n")

            def launch(attempt):
                return subprocess.run([
                    "/bin/bash", "-eu", "-o", "pipefail", "-c",
                    bootstrap.TRUSTED_LAUNCHER_SCRIPT, "--", os.fspath(repo), commit,
                    os.fspath(root / f"{attempt}.json"), "prep", "reference",
                    "investigation", attempt, "history", "prior", "dispatch",
                ], capture_output=True)

            accepted = launch("v101")
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertEqual(accepted.stdout, b"source checks passed\n")
            staging = launch("v102")
            self.assertNotEqual(staging.returncode, 0)
            self.assertIn(b"producer Seal logs changed while private sources were staged", staging.stderr)
            log.write_bytes(b"event\n")
            after = launch("v103")
            self.assertNotEqual(after.returncode, 0)
            self.assertIn(b"producer Seal logs changed after bootstrap", after.stderr)
            (repo / "evals/scripts/lib/shadow.py").write_bytes(b"ignored\n")
            ignored = launch("v104")
            self.assertNotEqual(ignored.returncode, 0)
            self.assertIn(b"ignored import shadow refused", ignored.stderr)

    def test_native_launcher_executes_committed_bootstrap_blob_not_checkout_bytes(self):
        script = Path(__file__).resolve().parent / "bootstrap-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_trusted_launcher", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        bootstrap = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bootstrap)
        with tempfile.TemporaryDirectory(prefix="scourge-bootstrap-blob-") as directory:
            repo = Path(directory)
            subprocess.run(["/usr/bin/git", "init", "-q", repo], check=True)
            relative = Path("evals/scripts/bootstrap-skeleton-process-monitor-native.py")
            checkout = repo / relative
            checkout.parent.mkdir(parents=True)
            marker = repo / "committed-ran"
            committed = (
                "from pathlib import Path\nimport os,sys\n"
                "try:\n os.fstat(9)\nexcept OSError:\n pass\n"
                "else:\n raise SystemExit(91)\n"
                "sys.stderr.write('fd9-closed-before-bootstrap\\n')\n"
                "Path(sys.argv[-1]).write_bytes(Path(__file__).read_bytes())\n"
                "raise SystemExit(23)\n"
            ).encode("ascii")
            checkout.write_bytes(committed)
            subprocess.run(["/usr/bin/git", "-C", repo, "add", os.fspath(relative)], check=True)
            subprocess.run([
                "/usr/bin/git", "-C", repo, "-c", "user.name=test",
                "-c", "user.email=test@example.invalid", "commit", "-qm", "bootstrap",
            ], check=True)
            commit = subprocess.run(
                ["/usr/bin/git", "-C", repo, "rev-parse", "HEAD"], check=True,
                capture_output=True, text=True,
            ).stdout.strip()
            checkout.write_bytes(
                b"from pathlib import Path\nPath('modified-ran').touch()\n"
            )
            output = repo / "qualification.json"
            arguments = [
                os.fspath(repo), commit, os.fspath(output), "prep", "reference",
                "investigation", "v999", "history", "prior", os.fspath(marker),
            ]
            inherited = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
            saved_nine = None
            try:
                try:
                    saved_nine = fcntl.fcntl(
                        9, fcntl.F_DUPFD_CLOEXEC, 64
                    )
                except OSError:
                    pass
                os.dup2(inherited, 9, inheritable=True)
                result = subprocess.run([
                    "/bin/bash", "-eu", "-o", "pipefail", "-c",
                    bootstrap.TRUSTED_LAUNCHER_SCRIPT, "--", *arguments,
                ], capture_output=True, pass_fds=(9,))
            finally:
                if inherited != 9:
                    os.close(inherited)
                if saved_nine is None:
                    try:
                        os.close(9)
                    except OSError:
                        pass
                else:
                    os.dup2(saved_nine, 9, inheritable=False)
                    os.close(saved_nine)
            self.assertEqual(result.returncode, 23)
            self.assertIn(b"fd9-closed-before-bootstrap\n", result.stderr)
            self.assertEqual(marker.read_bytes(), committed)
            self.assertFalse((repo / "modified-ran").exists())
            staged = output.with_suffix(
                output.suffix + ".artifacts"
            ) / "control/bootstrap-stage/bootstrap-skeleton-process-monitor-native.py"
            self.assertEqual(staged.read_bytes(), committed)
            absent_output = repo / "qualification-no-fd9.json"
            absent_marker = repo / "committed-ran-no-fd9"
            absent_arguments = [
                os.fspath(repo), commit, os.fspath(absent_output),
                "prep", "reference", "investigation", "v998", "history",
                "prior", os.fspath(absent_marker),
            ]
            absent = subprocess.run([
                "/bin/bash", "-eu", "-o", "pipefail", "-c",
                bootstrap.TRUSTED_LAUNCHER_SCRIPT, "--", *absent_arguments,
            ], capture_output=True)
            self.assertEqual(absent.returncode, 23)
            self.assertIn(b"fd9-closed-before-bootstrap\n", absent.stderr)
            self.assertEqual(absent_marker.read_bytes(), committed)
            wrong = subprocess.run([
                "/bin/bash", "-eu", "-o", "pipefail", "-c",
                bootstrap.TRUSTED_LAUNCHER_SCRIPT, "--", os.fspath(repo),
                "0" * 40, os.fspath(repo / "wrong.json"), *arguments[3:],
            ], capture_output=True)
            self.assertNotEqual(wrong.returncode, 0)
            self.assertFalse((repo / "wrong.json.artifacts").exists())

    def test_producer_manifest_redacts_every_private_launcher_path(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_public_producer", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        root = Path("/private/evidence/attempt.json.artifacts")
        output = Path("/private/evidence/attempt.json")
        history = Path("/private/evidence/history.jsonl")
        dispatch = Path("/tmp/private-dispatch.log")
        launcher_argv = [
            "/bin/bash", "-c", "trusted literal", "--", os.fspath(output),
            os.fspath(history), os.fspath(dispatch),
        ]
        bootstrap = {
            "git_commit": "a" * 40,
            "git_tree": "b" * 40,
            "runtime_sources": [],
            "bootstrap": {
                "private_stage": {
                    "path": os.fspath(
                        root / "control/bootstrap-stage/bootstrap.py"
                    ),
                    "sha256": "c" * 64,
                },
                "argv": [
                    "/usr/bin/python3", "-I", "-S", "-B",
                    os.fspath(root / "control/bootstrap-stage/bootstrap.py"),
                    "--output", os.fspath(output),
                    "--attempt-history", os.fspath(history),
                    "--legacy-dispatch-failure-log", os.fspath(dispatch),
                ],
                "trusted_launcher": {
                    "argv": launcher_argv,
                    "argv_sha256": hashlib.sha256(
                        b"\0".join(part.encode() for part in launcher_argv) + b"\0"
                    ).hexdigest(),
                    "cmdline": {
                        "path": os.fspath(root / "control/launcher.cmdline"),
                        "sha256": "d" * 64,
                    },
                    "fd9": {
                        "fd": 9,
                        "present_before_exec": True,
                        "closed_for_qualifier": True,
                        "target_redacted": True,
                        "observation": {
                            "path": os.fspath(
                                root / "control/launcher-fd9.json"
                            ),
                            "sha256": "f" * 64,
                        },
                    },
                    "root_owned_tools_only_before_bootstrap": True,
                },
                "python": {"requested": "/usr/bin/python3"},
                "git": {"requested": "/usr/bin/git"},
            },
        }
        manifest, manifest_sha256 = driver.producer_manifest(
            bootstrap, "e" * 64
        )
        self.assertRegex(manifest_sha256, r"^[0-9a-f]{64}$")
        execution = manifest["bootstrap_execution"]
        self.assertNotIn("argv", execution)
        self.assertNotIn("argv", execution["trusted_launcher"])
        self.assertEqual(
            execution["private_stage"]["path"],
            "control/bootstrap-stage/bootstrap.py",
        )
        self.assertEqual(
            execution["trusted_launcher"]["cmdline"]["path"],
            "control/launcher.cmdline",
        )
        self.assertEqual(
            execution["trusted_launcher"]["fd9"]["observation"]["path"],
            "control/launcher-fd9.json",
        )
        for reference in (
            execution["private_stage"]["path"],
            execution["trusted_launcher"]["cmdline"]["path"],
            execution["trusted_launcher"]["fd9"]["observation"]["path"],
        ):
            self.assertFalse(Path(reference).is_absolute())
            self.assertEqual((root / reference).relative_to(root), Path(reference))
        unsafe_references = (
            (Path("relative-root"), root / "control/launcher.cmdline",
             "control/launcher.cmdline"),
            (root, root / "control/launcher.cmdline", "../launcher.cmdline"),
            (root, root / "control/launcher.cmdline", "/control/launcher.cmdline"),
            (root, Path("/other/control/launcher.cmdline"),
             "control/launcher.cmdline"),
        )
        for evidence_root, source, reference in unsafe_references:
            with self.subTest(reference=reference, source=source), self.assertRaisesRegex(
                RuntimeError, "unsafe public private-evidence reference"
            ):
                driver.private_evidence_ref(evidence_root, source, reference)
        receipt = {"producer": {"manifest": manifest}}
        forbidden = (root, output, history, dispatch)
        self.assertEqual(
            driver.public_receipt_private_path_hits(receipt, forbidden), []
        )
        fd9_leak = json.loads(json.dumps(receipt))
        fd9_leak["producer"]["manifest"]["bootstrap_execution"][
            "trusted_launcher"
        ]["fd9"]["observation"]["path"] = os.fspath(
            root / "control/launcher-fd9.json"
        )
        self.assertEqual(
            driver.public_receipt_private_path_hits(fd9_leak, forbidden),
            [(
                "/producer/manifest/bootstrap_execution/trusted_launcher/"
                "fd9/observation/path",
                os.fspath(root / "control/launcher-fd9.json"),
            )],
        )
        receipt["leak"] = {
            "nested": [{"path": os.fspath(root / "control/private.key")}]
        }
        self.assertEqual(
            driver.public_receipt_private_path_hits(receipt, forbidden),
            [("/leak/nested/0/path", os.fspath(root / "control/private.key"))],
        )

    def test_launcher_fd9_observation_is_reopened_exactly_and_fail_closed(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_fd9_readback", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)

        with tempfile.TemporaryDirectory(
            prefix="launcher-fd9-readback-", dir=Path.cwd()
        ) as directory:
            root = Path(directory).resolve()

            def fixture(name, payload=None):
                control = root / name
                control.mkdir(mode=0o700)
                value = payload or {
                    "fd": 9,
                    "present_before_exec": True,
                    "closed_for_qualifier": True,
                    "target_redacted": True,
                }
                data = json.dumps(
                    value, separators=(",", ":"), ensure_ascii=True
                ).encode("ascii") + b"\n"
                path = control / "launcher-fd9.json"
                path.write_bytes(data)
                path.chmod(0o400)
                info = path.stat()
                observation = {
                    "path": os.fspath(path), "device": info.st_dev,
                    "inode": info.st_ino,
                    "mode": f"{stat.S_IMODE(info.st_mode):04o}",
                    "link_count": info.st_nlink, "owner_uid": info.st_uid,
                    "owner_gid": info.st_gid, "bytes": info.st_size,
                    "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns,
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
                return control, path, {
                    "fd9": {**value, "observation": observation}
                }

            saved_nine = None
            try:
                try:
                    saved_nine = fcntl.fcntl(9, fcntl.F_DUPFD_CLOEXEC, 64)
                    os.close(9)
                except OSError:
                    pass
                control, path, launcher = fixture("valid")
                self.assertEqual(
                    driver.validate_launcher_fd9_observation(control, launcher),
                    {key: value for key, value in launcher["fd9"].items()
                     if key != "observation"},
                )

                removed_control, removed, removed_launcher = fixture("removed")
                removed.unlink()
                with self.assertRaisesRegex(RuntimeError, "unavailable"):
                    driver.validate_launcher_fd9_observation(
                        removed_control, removed_launcher
                    )

                replaced_control, replaced, replaced_launcher = fixture("replaced")
                replacement = replaced_control / "replacement"
                replacement.write_bytes(replaced.read_bytes())
                replacement.chmod(0o400)
                os.replace(replacement, replaced)
                with self.assertRaisesRegex(RuntimeError, "identity changed"):
                    driver.validate_launcher_fd9_observation(
                        replaced_control, replaced_launcher
                    )

                for name, payload in (
                    ("bool-fd", {
                        "fd": True, "present_before_exec": True,
                        "closed_for_qualifier": True, "target_redacted": True,
                    }),
                    ("extra", {
                        "fd": 9, "present_before_exec": True,
                        "closed_for_qualifier": True, "target_redacted": True,
                        "extra": False,
                    }),
                    ("unredacted", {
                        "fd": 9, "present_before_exec": True,
                        "closed_for_qualifier": True, "target_redacted": False,
                    }),
                ):
                    changed_control, _changed, changed_launcher = fixture(
                        name, payload
                    )
                    with self.subTest(shape=name), self.assertRaisesRegex(
                        RuntimeError, "trusted launcher FD9 observation"
                    ):
                        driver.validate_launcher_fd9_observation(
                            changed_control, changed_launcher
                        )

                path_control, _path, path_launcher = fixture("path")
                path_launcher["fd9"]["observation"]["path"] = (
                    "/private/leak/fd9"
                )
                with self.assertRaisesRegex(RuntimeError, "identity changed"):
                    driver.validate_launcher_fd9_observation(
                        path_control, path_launcher
                    )

                occupied_control, _occupied_path, occupied_launcher = fixture(
                    "occupied"
                )
                occupied = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
                try:
                    os.dup2(occupied, 9, inheritable=False)
                    with self.assertRaisesRegex(RuntimeError, "FD9 survived"):
                        driver.validate_launcher_fd9_observation(
                            occupied_control, occupied_launcher
                        )
                finally:
                    if occupied != 9:
                        os.close(occupied)
                    try:
                        os.close(9)
                    except OSError:
                        pass
            finally:
                if saved_nine is not None:
                    os.dup2(saved_nine, 9, inheritable=False)
                    os.close(saved_nine)

    def test_native_just_target_is_explicitly_non_authoritative(self):
        repo = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory(prefix="scourge-native-just-") as directory:
            root = Path(directory)
            output = root / "launcher-witness.json"
            result = subprocess.run(
                [
                    "just", "--justfile", os.fspath(repo / "justfile"),
                    "qualify-skeleton-process-monitor-native",
                    os.fspath(output), os.fspath(root / "missing-preparation"),
                    os.fspath(root / "missing-request-reference"),
                    os.fspath(root / "missing-investigation"), "v999999",
                    os.fspath(root / "history.jsonl"),
                    os.fspath(root / "missing-prior.json"),
                ],
                cwd=repo,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("non-authoritative", result.stderr)
            self.assertFalse(output.with_suffix(output.suffix + ".artifacts").exists())

    def test_private_vendor_uses_lock_checked_archives_not_registry_sources(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_vendor_driver", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        self.assertNotIn(".cargo/registry/src", script.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="scourge-vendor-") as directory:
            root = Path(directory)
            cache = root / "cache/index"
            cache.mkdir(parents=True)
            crate_buffer = io.BytesIO()
            with tarfile.open(fileobj=crate_buffer, mode="w:gz") as bundle:
                package = tarfile.TarInfo("itoa-1.0.19")
                package.type = tarfile.DIRTYPE
                package.mode = 0o755
                bundle.addfile(package)
                payload = b"pub fn trusted() {}\n"
                member = tarfile.TarInfo("itoa-1.0.19/src/lib.rs")
                member.size = len(payload)
                member.mode = 0o644
                bundle.addfile(member, io.BytesIO(payload))
            crate = crate_buffer.getvalue()
            archive = cache / "itoa-1.0.19.crate"
            archive.write_bytes(crate)
            checksum = hashlib.sha256(crate).hexdigest()
            lock = root / "Cargo.lock"
            lock.write_text(
                'version = 4\n\n[[package]]\nname = "itoa"\nversion = "1.0.19"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{checksum}"\n', encoding="utf-8",
            )
            registry_source = root / "registry-src/itoa-1.0.19/src/lib.rs"
            registry_source.parent.mkdir(parents=True)
            registry_source.write_bytes(b"attacker controlled source\n")

            manifests = []
            roots = []
            try:
                for suffix in ("first", "after-source-mutation"):
                    vendor = root / f"vendor-{suffix}"
                    retained = root / f"archives-{suffix}"
                    vendor.mkdir(mode=0o700)
                    retained.mkdir(mode=0o700)
                    roots.extend((vendor, retained))
                    manifests.append(driver._vendor_locked_archives(
                        lock, root / "cache", vendor, retained
                    ))
                    registry_source.write_bytes(b"different attacker bytes\n")
                self.assertEqual(
                    manifests[0]["private_manifest_sha256"],
                    manifests[1]["private_manifest_sha256"],
                )
                archive.chmod(0o600)
                archive.write_bytes(crate + b"tamper")
                refused_vendor = root / "vendor-refused"
                refused_archives = root / "archives-refused"
                refused_vendor.mkdir(mode=0o700)
                refused_archives.mkdir(mode=0o700)
                roots.extend((refused_vendor, refused_archives))
                with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                    driver._vendor_locked_archives(
                        lock, root / "cache", refused_vendor, refused_archives
                    )
                unsafe = io.BytesIO()
                with tarfile.open(fileobj=unsafe, mode="w:gz") as bundle:
                    package = tarfile.TarInfo("itoa-1.0.19")
                    package.type = tarfile.DIRTYPE
                    bundle.addfile(package)
                    link = tarfile.TarInfo("itoa-1.0.19/src/lib.rs")
                    link.type = tarfile.SYMTYPE
                    link.linkname = "/etc/passwd"
                    bundle.addfile(link)
                with self.assertRaisesRegex(RuntimeError, "unsafe crate archive member"):
                    driver._safe_crate_members(unsafe.getvalue(), "itoa-1.0.19")
            finally:
                for tree in roots:
                    for path, names, _files in os.walk(tree, topdown=False):
                        Path(path).chmod(0o700)

    def test_build_exec_trace_exhaustively_reassembles_v37_split_records(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_build_trace_driver", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        self.assertEqual(driver.BUILD_TRACE_DELAY_EXIT_MILLISECONDS, 1)
        same_paths = [f"/private/toolchain/bin/tool-{index:02d}" for index in range(18)]
        split_paths = [
            f"/private/target/debug/build/package-{index:02d}/build-script-build"
            for index in range(7)
        ]
        rows = []
        for index in range(230):
            pid = 1000 + index
            path = same_paths[index % len(same_paths)]
            rows.append(
                f'{pid} {1 + index / 1000:.6f} '
                f'execve("{path}", ["{path}"], 0x0 /* 0 vars */) = 0'
            )
        for index in range(39):
            pid = 2000 + index
            path = split_paths[index % len(split_paths)]
            rows.extend([
                f'{pid} {2 + index / 1000:.6f} '
                f'execve("{path}", ["{path}"], 0x0 /* 0 vars */ <unfinished ...>',
                f'{pid} {3 + index / 1000:.6f} <... execve resumed>) = 0',
            ])
        payload = ("\n".join(rows) + "\n").encode("utf-8")
        old = []
        for row in payload.decode().splitlines():
            match = re.search(
                r'execve\(("(?:\\.|[^"\\])*")\s*,.*\)\s*=\s*0$', row
            )
            if match:
                old.append(match.group(1))
        self.assertEqual((len(old), len(set(old))), (230, 18))
        parsed = driver.parse_build_exec_trace(payload)
        paths = [row["path"] for row in parsed]
        self.assertEqual((len(parsed), len(set(paths))), (269, 25))
        self.assertEqual(sum(bool(row["split"]) for row in parsed), 39)
        self.assertEqual(set(split_paths), set(paths) - set(same_paths))
        production_lines = payload.decode().splitlines()
        successes = 0
        for index, line in enumerate(production_lines):
            if line.endswith(") = 0") or line.endswith("resumed>) = 0"):
                if successes:
                    production_lines[index] += " (DELAYED)"
                successes += 1
        production_payload = ("\n".join(production_lines) + "\n").encode()
        production_parsed = driver.parse_build_exec_trace(production_payload)
        self.assertEqual(sum(bool(row["delayed"]) for row in production_parsed), 268)
        with tempfile.TemporaryDirectory(
            prefix="build-trace-verifier-", dir=Path.cwd()
        ) as directory:
            artifacts = Path(directory)
            trace = artifacts / "build.strace"
            trace.write_bytes(production_payload)
            receipt = {
                "schema": driver.BUILD_EXEC_TRACE_SCHEMA,
                "files": [{"path": "build.strace", "bytes": len(production_payload),
                           "sha256": hashlib.sha256(production_payload).hexdigest()}],
                "bytes": len(production_payload),
                "lines": len(production_payload.splitlines()),
                "successful_execs": 269, "unique_execs": 25,
                "delayed_successful_execs": 268,
                "events_sha256": hashlib.sha256(
                    driver.compact(production_parsed)
                ).hexdigest(),
                "syscalls": ["execve", "execveat"],
                "signals": driver.BUILD_TRACE_SIGNALS,
                "delay_exit_milliseconds": driver.BUILD_TRACE_DELAY_EXIT_MILLISECONDS,
                "delay_exit_semantics": "timing-only-no-result-injection",
                "detached_records": "refused",
                "successful_execveat": "refused",
                "maximum_bytes": driver.MAX_BUILD_EXEC_TRACE_BYTES,
                "maximum_lines": driver.MAX_BUILD_EXEC_TRACE_LINES,
                "maximum_successful_execs": driver.MAX_BUILD_SUCCESSFUL_EXECS,
            }
            self.assertEqual(
                driver.verify_build_exec_trace(artifacts, receipt), production_parsed
            )
            receipt["delay_exit_milliseconds"] = 250
            self.assertIsNone(driver.verify_build_exec_trace(artifacts, receipt))
            receipt["delay_exit_milliseconds"] = 1
            receipt["delayed_successful_execs"] = 267
            self.assertIsNone(driver.verify_build_exec_trace(artifacts, receipt))
            receipt["delayed_successful_execs"] = 268
            wrong_pattern = list(production_lines)
            wrong_pattern[0] += " (DELAYED)"
            later = next(
                index for index, line in enumerate(wrong_pattern[1:], 1)
                if line.endswith(" (DELAYED)")
            )
            wrong_pattern[later] = wrong_pattern[later].removesuffix(" (DELAYED)")
            wrong_payload = ("\n".join(wrong_pattern) + "\n").encode()
            wrong_parsed = driver.parse_build_exec_trace(wrong_payload)
            trace.write_bytes(wrong_payload)
            receipt["files"] = [{"path": "build.strace", "bytes": len(wrong_payload),
                                 "sha256": hashlib.sha256(wrong_payload).hexdigest()}]
            receipt["bytes"] = len(wrong_payload)
            receipt["events_sha256"] = hashlib.sha256(
                driver.compact(wrong_parsed)
            ).hexdigest()
            self.assertIsNone(driver.verify_build_exec_trace(artifacts, receipt))
            trace.write_bytes(production_payload)
            receipt["files"] = [{"path": "build.strace",
                                 "bytes": len(production_payload),
                                 "sha256": hashlib.sha256(production_payload).hexdigest()}]
            receipt["bytes"] = len(production_payload)
            receipt["events_sha256"] = hashlib.sha256(
                driver.compact(production_parsed)
            ).hexdigest()
            receipt["successful_execs"] = 230
            receipt["unique_execs"] = 18
            self.assertIsNone(driver.verify_build_exec_trace(artifacts, receipt))

    def test_build_exec_trace_rejects_loss_ambiguity_and_execveat(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_build_trace_refusal", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        failures = {
            "unmatched": '10 1.000000 <... execve resumed>) = 0\n',
            "unfinished": (
                '10 1.000000 execve("/bin/a", ["/bin/a"], 0x0 '
                '/* 0 vars */ <unfinished ...>\n'
            ),
            "duplicate": (
                '10 1.000000 execve("/bin/a", ["/bin/a"], 0x0 '
                '/* 0 vars */ <unfinished ...>\n'
                '10 1.100000 execve("/bin/b", ["/bin/b"], 0x0 '
                '/* 0 vars */ <unfinished ...>\n'
            ),
            "malformed": '10 1.000000 unexpected() = 0\n',
            "execveat": (
                '10 1.000000 execveat(3, "tool", ["tool"], 0x0, '
                'AT_EMPTY_PATH) = 0\n'
            ),
            "sigchld": (
                '10 1.000000 --- SIGCHLD {si_signo=SIGCHLD, '
                'si_code=CLD_EXITED, si_pid=11, si_status=0} ---\n'
            ),
            "sigusr1": (
                '10 1.000000 --- SIGUSR1 {si_signo=SIGUSR1, '
                'si_code=SI_TKILL, si_pid=11} ---\n'
            ),
        }
        for name, payload in failures.items():
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                driver.parse_build_exec_trace(payload.encode())
        failed_execveat = (
            '10 1.000000 execveat(3, "missing", ["missing"], 0x0, 0) '
            '= -1 ENOENT (No such file or directory)\n'
        )
        self.assertEqual(driver.parse_build_exec_trace(failed_execveat.encode()), [])
        delayed = (
            '10 1.000000 execve("/bin/a", ["/bin/a"], 0x0) = 0\n'
            '11 1.100000 execve("/bin/b", ["/bin/b"], 0x0) = 0 (DELAYED)\n'
            '12 1.200000 execve("/missing", ["/missing"], 0x0) '
            '= -1 ENOENT (No such file or directory) (DELAYED)\n'
        )
        delayed_rows = driver.parse_build_exec_trace(delayed.encode())
        self.assertEqual([row["delayed"] for row in delayed_rows], [False, True])
        with self.assertRaisesRegex(RuntimeError, "delay marker"):
            driver.parse_build_exec_trace(delayed.replace(
                " (DELAYED)\n", " (DELAYED) extra\n", 1
            ).encode())

    def test_exact_v75_build_trace_pid_padding_is_exhaustive(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("build_trace_v75", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        trace = Path(
            "/home/bob/src/scourge/.maw/evidence/"
            "bn-1r9u-native-qualification-v75.json.artifacts/build-attempts/"
            "attempt-1/trace/scourge-build.execve"
        )
        data = trace.read_bytes()
        self.assertEqual(
            hashlib.sha256(data).hexdigest(),
            "1e6a7801eda021bac7703b6c64c41022546fec17f3b1758ea3c57f54b1217503",
        )
        lines = data.splitlines()
        self.assertEqual(len(lines), 271)
        self.assertEqual(
            [(number, row.split(b" ", 1)[0]) for number, row in
             enumerate(lines, 1) if re.match(rb"[0-9]+  ", row)],
            [(219, b"3952"), (220, b"9812")],
        )
        for number, pid in ((219, 3952), (220, 9812)):
            with self.subTest(line=number):
                parsed = driver.parse_build_exec_trace(lines[number - 1] + b"\n")
                self.assertEqual(len(parsed), 1)
                self.assertEqual(parsed[0]["pid"], pid)
                self.assertEqual(parsed[0]["syscall"], "execve")
                self.assertTrue(parsed[0]["delayed"])
        classification, records = driver.classify_build_exec_trace(data)
        self.assertEqual(classification["outcome"], "accepted-exhaustive")
        self.assertTrue(classification["exhaustive"])
        self.assertIsNotNone(records)
        self.assertEqual(len(records), 269)
        self.assertEqual(len({row["path"] for row in records}), 25)
        self.assertEqual(sum(bool(row["delayed"]) for row in records), 268)

        exact = lines[218] + b"\n"
        for name, replacement in (
            ("excess-padding", b"3952   "),
            ("tab", b"3952\t"),
            ("mixed-whitespace", b"3952 \t"),
            ("five-digit-padding", b"13952  "),
        ):
            with self.subTest(malformed=name), self.assertRaisesRegex(
                RuntimeError, "malformed build exec trace line 1"
            ):
                driver.parse_build_exec_trace(exact.replace(b"3952  ", replacement, 1))
        with self.assertRaisesRegex(RuntimeError, "unexpected build exec trace record"):
            driver.parse_build_exec_trace(exact.replace(b"execve(", b"clone(", 1))

        padded_detached = exact + b"3952  1.000000 ???( <detached ...>\n"
        lost, lost_records = driver.classify_build_exec_trace(padded_detached)
        self.assertEqual(lost["outcome"], "retryable-detached-loss")
        self.assertIsNone(lost_records)
        with self.assertRaisesRegex(RuntimeError, "malformed build exec trace line 2"):
            driver.classify_build_exec_trace(padded_detached.replace(
                b"3952  1.000000", b"3952   1.000000"
            ))

    def test_build_exec_trace_command_suppresses_signal_records(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        source = script.read_text(encoding="utf-8")
        self.assertIn("BUILD_TRACE_DELAY_EXIT_MILLISECONDS = 1", source)
        self.assertIn('"trace=execve,execveat", "-e", f"signal={BUILD_TRACE_SIGNALS}"', source)
        self.assertIn('f"--inject=execve:delay_exit={BUILD_TRACE_DELAY_EXIT_MILLISECONDS}ms"', source)
        self.assertIn('f"--inject=execveat:delay_exit={BUILD_TRACE_DELAY_EXIT_MILLISECONDS}ms"', source)
        self.assertEqual(source.count('"--inject=execve:delay_exit=1ms"'), 0)
        self.assertEqual(source.count('"--inject=execveat:delay_exit=1ms"'), 0)
        self.assertEqual(source.count('"--inject=execve:delay_exit=250ms"'), 0)
        self.assertEqual(source.count('"--inject=execveat:delay_exit=250ms"'), 0)
        self.assertIn(
            'f"--inject=execve:delay_exit={v3_delay_exit_milliseconds}ms"',
            source,
        )
        self.assertIn(
            'f"--inject=execveat:delay_exit={v3_delay_exit_milliseconds}ms"',
            source,
        )
        self.assertIn('"CARGO_BUILD_JOBS": "1"', source)
        self.assertIn('"--jobs", "1"', source)
        self.assertIn("MAX_ISOLATED_BUILD_ATTEMPTS = 2", source)
        self.assertIn('"-o", "<private-attempt-exec-trace>"', source)
        self.assertIn('"signals": BUILD_TRACE_SIGNALS', source)
        self.assertIn('trace_receipt["signals"] != BUILD_TRACE_SIGNALS', source)

    def test_exact_v38_detached_build_trace_remains_refused(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_build_trace_v38", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        trace = Path(
            "/home/bob/src/scourge/.maw/evidence/"
            "bn-6zcm-native-qualification-v38.json.artifacts/control/"
            "scourge-build.execve"
        )
        data = trace.read_bytes()
        self.assertEqual(len(data), driver.V38_BUILD_TRACE_BYTES)
        self.assertEqual(hashlib.sha256(data).hexdigest(), driver.V38_BUILD_TRACE_SHA256)
        with self.assertRaisesRegex(RuntimeError, "unexpected build exec trace record"):
            driver.parse_build_exec_trace(data)

    def test_exact_v48_detached_build_trace_and_history_are_retained(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_build_trace_v48", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        evidence = Path("/home/bob/src/scourge/.maw/evidence")
        trace = evidence / (
            "bn-2p9g-native-qualification-v48.json.artifacts/control/"
            "scourge-build.execve"
        )
        data = trace.read_bytes()
        self.assertEqual(len(data), driver.V48_BUILD_TRACE_BYTES)
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         driver.V48_BUILD_TRACE_SHA256)
        self.assertEqual([
            line for line in data.decode().splitlines()
            if line.endswith("???( <detached ...>")
        ], [driver.V48_BUILD_TRACE_DETACHED_RECORD])
        with self.assertRaisesRegex(RuntimeError, "unexpected build exec trace record"):
            driver.parse_build_exec_trace(data)

        with tempfile.TemporaryDirectory(
            prefix="retain-v48-method-rejection-", dir=Path.cwd()
        ) as directory:
            control = Path(directory) / "control"
            control.mkdir(mode=0o700)
            rejection = driver.retain_v48_method_rejection(evidence, control)
            self.assertEqual(rejection["attempt"], "v48")
            self.assertEqual(rejection["disposition"], "rejected")
            self.assertEqual(
                rejection["reason"],
                "strace_detached_record_is_unresolved_trace_loss",
            )
            self.assertEqual(
                rejection["parser_rejection"],
                "unexpected build exec trace record",
            )
            self.assertEqual(
                rejection["trace_method"]["delay_exit_milliseconds"], 250
            )
            history = rejection["attempt_history"]
            self.assertEqual(history["producer_revision"],
                             driver.V48_PRODUCER_REVISION)
            self.assertEqual(history["producer_manifest_sha256"],
                             driver.V48_PRODUCER_MANIFEST_SHA256)
            self.assertEqual(history["reason"], driver.V48_REJECTION_REASON)
            self.assertIs(history["trace_started"], True)
            self.assertIsNone(history["container_absent"])
            self.assertEqual(
                rejection["container_absence"],
                "unknown_in_immutable_attempt_event",
            )
            for key, expected in (
                ("retained_raw_trace", driver.V48_BUILD_TRACE_SHA256),
                ("started", driver.V48_STARTED_EVENT_SHA256),
                ("finished", driver.V48_FINISHED_EVENT_SHA256),
            ):
                row = rejection[key] if key == "retained_raw_trace" else history[key]
                retained = Path(directory) / row["path"]
                self.assertEqual(hashlib.sha256(retained.read_bytes()).hexdigest(),
                                 expected)
                self.assertEqual(stat_mode(retained), 0o600)
                self.assertEqual(retained.stat().st_nlink, 1)

    def test_v53_detached_only_retry_stages_only_distinct_clean_attempt(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_build_retry_v53", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        evidence = Path("/home/bob/src/scourge/.maw/evidence")
        trace = evidence / (
            "bn-2p9g-native-qualification-v53.json.artifacts/control/"
            "scourge-build.execve"
        )
        lossy_data = trace.read_bytes()
        lossy, lossy_records = driver.classify_build_exec_trace(lossy_data)
        self.assertEqual(lossy["outcome"], "retryable-detached-loss")
        self.assertEqual(lossy["detached_record_count"], 1)
        self.assertIs(lossy["filtered_diagnostic_is_evidence"], False)
        self.assertIsNone(lossy_records)
        clean_data = (
            '10 1.000000 execve("/private/toolchain/bin/cargo", '
            '["cargo"], 0x0 /* 0 vars */) = 0\n'
            '11 1.100000 execve("/private/toolchain/bin/rustc", '
            '["rustc"], 0x0 /* 0 vars */) = 0 (DELAYED)\n'
        ).encode()
        clean, clean_records = driver.classify_build_exec_trace(clean_data)
        self.assertEqual(clean["outcome"], "accepted-exhaustive")
        self.assertEqual(len(clean_records), 2)

        def row(index, parser, eligible, target, binary):
            return {
                "index": index, "parser": parser,
                "eligible_for_staging": eligible,
                "build_log": {"exit_code": 0},
                "roots_after": {"target": {
                    "identity": driver._fstat_row(target.stat()),
                }},
                "binary": {"fstat": driver._fstat_row(binary.stat())},
            }

        with tempfile.TemporaryDirectory(
            prefix="scourge-build-retry-v53-", dir=Path.cwd()
        ) as directory:
            root = Path(directory)
            rejected_target = root / "attempt-1-target"
            accepted_target = root / "attempt-2-target"
            rejected_target.mkdir(mode=0o700)
            accepted_target.mkdir(mode=0o700)
            rejected_binary = rejected_target / "scourge"
            accepted_binary = accepted_target / "scourge"
            rejected_binary.write_bytes(b"same reproducible output\n")
            accepted_binary.write_bytes(b"same reproducible output\n")
            rejected_binary.chmod(0o500)
            accepted_binary.chmod(0o500)
            attempts = [
                row(1, lossy, False, rejected_target, rejected_binary),
                row(2, clean, True, accepted_target, accepted_binary),
            ]
            self.assertEqual(
                driver._select_accepted_collection_attempt(attempts), 2
            )
            driver._require_collection_identity_separation(attempts, 2)
            staged = root / "staged-scourge"
            staged_data, source_info, _staged_info = (
                driver._stage_held_accepted_output(
                    accepted_binary,
                    driver._fstat_row(accepted_binary.stat()),
                    staged,
                )
            )
            self.assertEqual(staged_data, accepted_binary.read_bytes())
            self.assertEqual(source_info.st_ino, accepted_binary.stat().st_ino)
            self.assertNotEqual(source_info.st_ino, rejected_binary.stat().st_ino)
            with self.assertRaisesRegex(RuntimeError, "inode changed"):
                driver._stage_held_accepted_output(
                    rejected_binary,
                    driver._fstat_row(accepted_binary.stat()),
                    root / "wrong-stage",
                )

            reused_root = json.loads(json.dumps(attempts))
            reused_root[1]["roots_after"]["target"]["identity"] = (
                reused_root[0]["roots_after"]["target"]["identity"]
            )
            with self.assertRaisesRegex(RuntimeError, "reused rejected identity"):
                driver._require_collection_identity_separation(reused_root, 2)
            reused_binary = json.loads(json.dumps(attempts))
            reused_binary[1]["binary"]["fstat"] = (
                reused_binary[0]["binary"]["fstat"]
            )
            with self.assertRaisesRegex(RuntimeError, "reused rejected identity"):
                driver._require_collection_identity_separation(reused_binary, 2)
            hard_link = accepted_target / "same-inode"
            os.link(rejected_binary, hard_link)
            equal_inode = [attempts[0], row(
                2, clean, True, accepted_target, hard_link
            )]
            with self.assertRaisesRegex(RuntimeError, "reused rejected identity"):
                driver._require_collection_identity_separation(equal_inode, 2)

            real_write = driver._write_private

            def mutate_source(path, data, mode=0o600):
                real_write(path, data, mode)
                accepted_binary.chmod(0o600)
                accepted_binary.write_bytes(b"mutated accepted output\n")
                accepted_binary.chmod(0o500)

            accepted_binary.chmod(0o600)
            accepted_binary.write_bytes(b"same reproducible output\n")
            accepted_binary.chmod(0o500)
            expected = driver._fstat_row(accepted_binary.stat())
            with mock.patch.object(
                driver, "_write_private", side_effect=mutate_source
            ), self.assertRaisesRegex(RuntimeError, "changed while staging"):
                driver._stage_held_accepted_output(
                    accepted_binary, expected, root / "raced-stage"
                )

            shared = root / "shared"
            shared.mkdir(mode=0o700)
            shared_file = shared / "input"
            shared_file.write_bytes(b"before")
            shared_file.chmod(0o400)
            before = driver._manifest_commitment(shared)
            shared_file.chmod(0o600)
            shared_file.write_bytes(b"after!")
            shared_file.chmod(0o400)
            self.assertNotEqual(before, driver._manifest_commitment(shared))

        missing = [attempts[1]]
        reordered = [attempts[1], attempts[0]]
        third = [*attempts, {**attempts[1], "index": 3}]
        clean_then_retry = [
            {**attempts[1], "index": 1},
            {**attempts[0], "index": 2},
        ]
        both_lossy = [attempts[0], {**attempts[0], "index": 2}]
        for name, changed in (
            ("missing", missing), ("reordered", reordered),
            ("third", third), ("retry-after-clean", clean_then_retry),
            ("both-lossy", both_lossy),
        ):
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                driver._select_accepted_collection_attempt(changed)

        detached_plus_other = lossy_data + (
            b'99 9.000000 unexpected() = 0\n'
        )
        with self.assertRaisesRegex(RuntimeError, "not solely detached"):
            driver.classify_build_exec_trace(detached_plus_other)
        with self.assertRaisesRegex(RuntimeError, "unexpected build exec"):
            driver.classify_build_exec_trace(
                b'99 9.000000 unexpected() = 0\n'
            )
        with self.assertRaisesRegex(RuntimeError, "execveat refused"):
            driver.classify_build_exec_trace(
                b'10 1.000000 execveat(3, "tool", ["tool"], 0x0, '
                b'AT_EMPTY_PATH) = 0\n'
            )

    def test_offline_relay_pair_settles_partial_wait_run_and_success_paths(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_relay_lifecycle", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)

        class FakeThread:
            daemon = False

            def __init__(self, name, *, start_error=None):
                self.name = name
                self.start_error = start_error
                self.started = False
                self.joined = []

            def start(self):
                if self.start_error is not None:
                    raise self.start_error
                self.started = True

            def join(self, timeout=None):
                self.joined.append(timeout)
                self.started = False

            def is_alive(self):
                return self.started

        def exercise(*, proxy_start_error=None, wait_error=None, run_error=None):
            threads = []

            def factory(*, name, **_kwargs):
                error = proxy_start_error if name == "bn6zcm-proxy-relay" else None
                thread = FakeThread(name, start_error=error)
                threads.append(thread)
                return thread

            waits = []

            def wait_for(path, _errors, _thread):
                waits.append(path.name)
                if wait_error is not None:
                    raise wait_error

            with tempfile.TemporaryDirectory(
                prefix="relay-lifecycle-", dir=Path.cwd()
            ) as directory:
                pair = driver.OfflineRelayPair(
                    object(), Path(directory), [], thread_factory=factory,
                    wait_for=wait_for, model_server=lambda *_args: None,
                    proxy_server=lambda *_args: None, join_timeout=0.01,
                )

                def operation():
                    if run_error is not None:
                        raise run_error
                    return "settled"

                failure_cleanup = []
                if proxy_start_error is not None:
                    with self.assertRaisesRegex(RuntimeError, "proxy-start"):
                        pair.run(
                            operation,
                            failure_cleanup=lambda: failure_cleanup.append(True),
                        )
                elif wait_error is not None:
                    with self.assertRaisesRegex(RuntimeError, "wait-failed"):
                        pair.run(
                            operation,
                            failure_cleanup=lambda: failure_cleanup.append(True),
                        )
                elif run_error is not None:
                    with self.assertRaisesRegex(RuntimeError, "run-failed"):
                        pair.run(
                            operation,
                            failure_cleanup=lambda: failure_cleanup.append(True),
                        )
                else:
                    self.assertEqual(pair.run(
                        operation,
                        failure_cleanup=lambda: failure_cleanup.append(True),
                    ), "settled")
                self.assertTrue(pair.stop.is_set())
                return threads, waits, pair.started_threads, failure_cleanup

        threads, waits, started, cleanup = exercise()
        self.assertEqual(waits, ["model.sock", "proxy.sock"])
        self.assertEqual(tuple(threads), started)
        self.assertTrue(all(thread.joined == [0.01] for thread in threads))
        self.assertEqual(cleanup, [True])

        threads, waits, started, cleanup = exercise(
            proxy_start_error=RuntimeError("proxy-start")
        )
        self.assertEqual(waits, ["model.sock"])
        self.assertEqual(started, (threads[0],))
        self.assertEqual(threads[0].joined, [0.01])
        self.assertEqual(threads[1].joined, [])
        self.assertEqual(cleanup, [True])

        threads, waits, started, cleanup = exercise(
            wait_error=RuntimeError("wait-failed")
        )
        self.assertEqual(waits, ["model.sock"])
        self.assertEqual(started, (threads[0],))
        self.assertEqual(threads[0].joined, [0.01])
        self.assertFalse(threads[1].started)
        self.assertEqual(cleanup, [True])

        threads, waits, started, cleanup = exercise(
            run_error=RuntimeError("run-failed")
        )
        self.assertEqual(waits, ["model.sock", "proxy.sock"])
        self.assertEqual(tuple(threads), started)
        self.assertTrue(all(thread.joined == [0.01] for thread in threads))
        self.assertEqual(cleanup, [True])

    def test_offline_relay_pair_preserves_start_wait_server_join_and_cleanup_errors(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_relay_errors", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)

        class FakeThread:
            daemon = False

            def __init__(
                self, name, *, remain_alive=False, join_error=None,
                alive_error=None,
            ):
                self.name = name
                self.remain_alive = remain_alive
                self.join_error = join_error
                self.alive_error = alive_error
                self.started = False
                self.joined = []
                self.alive_checks = 0

            def start(self):
                self.started = True

            def join(self, timeout=None):
                self.joined.append(timeout)
                if self.join_error is not None:
                    raise self.join_error
                if not self.remain_alive:
                    self.started = False

            def is_alive(self):
                self.alive_checks += 1
                if self.alive_error is not None:
                    raise self.alive_error
                return self.started

        def make_pair(
            *, wait_for=lambda *_args: None, alive=False,
            first_join_error=None,
        ):
            threads = []

            def factory(*, name, **_kwargs):
                thread = FakeThread(
                    name,
                    remain_alive=(alive or first_join_error is not None),
                    join_error=(
                        first_join_error
                        if name == "bn6zcm-model-relay" else None
                    ),
                )
                threads.append(thread)
                return thread

            directory = tempfile.TemporaryDirectory(
                prefix="relay-error-precedence-", dir=Path.cwd()
            )
            self.addCleanup(directory.cleanup)
            return driver.OfflineRelayPair(
                object(), Path(directory.name), [], thread_factory=factory,
                wait_for=wait_for, model_server=lambda *_args: None,
                proxy_server=lambda *_args: None, join_timeout=0.01,
            ), threads

        waits = []

        def second_wait_fails(path, _errors, _thread):
            waits.append(path.name)
            if path.name == "proxy.sock":
                raise RuntimeError("second-wait")

        pair, threads = make_pair(wait_for=second_wait_fails)
        with self.assertRaisesRegex(RuntimeError, "second-wait"):
            pair.run(lambda: "unreached", failure_cleanup=lambda: None)
        self.assertEqual(waits, ["model.sock", "proxy.sock"])
        self.assertEqual(pair.started_threads, tuple(threads))
        self.assertTrue(all(thread.joined == [0.01] for thread in threads))

        pair, _threads = make_pair()
        pair.errors.append(RuntimeError("server-failed"))
        with self.assertRaisesRegex(RuntimeError, "server-failed"):
            pair.run(lambda: "completed", failure_cleanup=lambda: None)

        pair, _threads = make_pair(alive=True)
        with self.assertRaisesRegex(RuntimeError, "offline relay did not settle"):
            pair.run(lambda: "completed", failure_cleanup=lambda: None)

        with self.assertRaisesRegex(RuntimeError, "cleanup-only"):
            driver.OfflineRelayPair._raise_ordered_failures([
                RuntimeError("cleanup-only")
            ])

        pair, _threads = make_pair()
        def cleanup_only_fails():
            raise RuntimeError("cleanup-only")

        with self.assertRaisesRegex(RuntimeError, "cleanup-only"):
            pair.run(
                lambda: "completed",
                failure_cleanup=cleanup_only_fails,
            )

        pair, _threads = make_pair()

        def primary_fails():
            raise RuntimeError("primary-failed")

        def protected_cleanup_fails():
            raise RuntimeError("protected-close-failed")

        with self.assertRaisesRegex(RuntimeError, "primary-failed") as raised:
            pair.run(primary_fails, failure_cleanup=protected_cleanup_fails)
        self.assertIsInstance(raised.exception.__cause__, BaseExceptionGroup)
        self.assertEqual(
            [str(error) for error in raised.exception.__cause__.exceptions],
            ["protected-close-failed"],
        )

        pair, _threads = make_pair(alive=True)
        with self.assertRaisesRegex(
            RuntimeError, "offline relay did not settle"
        ) as raised:
            pair.run(primary_fails, failure_cleanup=protected_cleanup_fails)
        self.assertIsInstance(raised.exception.__cause__, BaseExceptionGroup)
        self.assertEqual(
            [str(error) for error in raised.exception.__cause__.exceptions],
            ["primary-failed", "protected-close-failed"],
        )

        pair, threads = make_pair(
            first_join_error=RuntimeError("first-join-failed")
        )
        pair.errors.append(RuntimeError("server-failed"))
        with self.assertRaisesRegex(
            RuntimeError, "first-join-failed"
        ) as raised:
            pair.run(primary_fails, failure_cleanup=protected_cleanup_fails)
        self.assertEqual(threads[0].joined, [0.01])
        self.assertEqual(threads[1].joined, [0.01])
        self.assertEqual([thread.alive_checks for thread in threads], [1, 1])
        self.assertIsInstance(raised.exception.__cause__, BaseExceptionGroup)
        self.assertEqual(
            [str(error) for error in raised.exception.__cause__.exceptions],
            [
                "offline relay did not settle: "
                "bn6zcm-model-relay,bn6zcm-proxy-relay",
                "primary-failed", "server-failed", "protected-close-failed",
            ],
        )

    def test_offline_relay_credential_descriptor_has_one_owner(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_relay_auth_owner", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)

        with tempfile.TemporaryDirectory(
            prefix="relay-auth-owner-", dir=Path.cwd()
        ) as directory:
            root = Path(directory)
            evidence = root / "evidence"
            state = driver.create_offline_relay_state(
                driver.relay.RelayPolicy(
                    driver.MODEL,
                    max_request_bytes=4096,
                    max_response_bytes=4096,
                    max_requests=2,
                    max_total_bytes=8192,
                    max_output_tokens=128,
                    max_tools=1,
                    max_tool_calls_per_response=1,
                    timeout_seconds=1,
                ),
                evidence,
                driver.boundary.ContextExpectation(
                    "executable", None, forbidden_fragments=()
                ),
                lambda: object(),
                driver.PROVIDER_CANARY,
            )
            self.assertTrue(stat.S_ISDIR(os.fstat(state.store._root_fd).st_mode))
            status, _headers, response = state.handle(
                "GET", "/v1/responses", "HTTP/1.1",
                (("Host", "127.0.0.1"),), b"{}",
            )
            self.assertEqual(status, 405)
            self.assertIn(b'"code":"unexpected-method"', response)
            self.assertNotIn(b"unsafe-evidence-root", response)
            receipt = json.loads((evidence / "relay.json").read_bytes())
            self.assertEqual(receipt["accounting"]["inbound_requests"], 1)
            self.assertEqual(receipt["listener"]["closed_reason"], "unexpected-method")
            os.close(state.store._requests_fd)
            os.close(state.store._root_fd)

        reused = []

        def consume_then_fail(*_args, auth_fd, **_kwargs):
            self.assertEqual(
                driver.boundary.read_provider_credential(auth_fd),
                driver.PROVIDER_CANARY,
            )
            reused.append(os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC))
            raise RuntimeError("relay-create-failed")

        with mock.patch.object(
            driver.relay.RelayState, "create", side_effect=consume_then_fail
        ), self.assertRaisesRegex(RuntimeError, "relay-create-failed"):
            driver.create_offline_relay_state(
                mock.Mock(), Path("/unused"), mock.Mock(),
                lambda: object(), driver.PROVIDER_CANARY,
            )
        try:
            self.assertTrue(stat.S_ISCHR(os.fstat(reused[0]).st_mode))
        finally:
            os.close(reused[0])

    def test_occupied_fd9_refuses_before_offline_relay_start_without_hang(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_fd9_relay_order", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        with tempfile.TemporaryDirectory(
            prefix="occupied-fd9-relay-order-", dir=Path.cwd()
        ) as directory:
            protected = Path(directory) / "protected"
            protected.mkdir(mode=0o700)
            occupied = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
            saved_nine = None
            try:
                try:
                    saved_nine = fcntl.fcntl(
                        9, fcntl.F_DUPFD_CLOEXEC, 64
                    )
                except OSError:
                    pass
                os.dup2(occupied, 9, inheritable=False)
                started = []
                before = time.monotonic()
                with mock.patch.object(
                    driver.threading.Thread, "start",
                    side_effect=lambda: started.append(True),
                ), self.assertRaisesRegex(
                    driver.boundary.BoundaryError,
                    "protected-root-fd-occupied",
                ):
                    driver.acquire_protected_root_before_offline_relays(protected)
                self.assertLess(time.monotonic() - before, 1.0)
                self.assertEqual(started, [])
            finally:
                if occupied != 9:
                    os.close(occupied)
                if saved_nine is None:
                    try:
                        os.close(9)
                    except OSError:
                        pass
                else:
                    os.dup2(saved_nine, 9, inheritable=False)
                    os.close(saved_nine)

    def test_protected_relay_operation_has_exact_live_order(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_live_relay_order", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        events = []

        class Protected:
            closed = False

            def close(self):
                if not self.closed:
                    events.append("protected-close")
                    self.closed = True

        class Pair:
            def run(self, operation, *, failure_cleanup):
                events.extend(("model-ready", "proxy-ready"))
                try:
                    return operation()
                finally:
                    events.append("relays-settled")
                    failure_cleanup()

        protected = Protected()

        def acquire(_path):
            events.append("protected-acquired")
            return protected

        def pair_factory(handle):
            self.assertIs(handle, protected)
            events.append("relay-owner-created")
            return Pair()

        def operation(handle):
            self.assertIs(handle, protected)
            events.extend(("boundary", "monitor-popen"))
            return "monitored"

        with mock.patch.object(
            driver, "acquire_protected_root_before_offline_relays",
            side_effect=acquire,
        ):
            value, returned = driver.run_with_protected_offline_relays(
                Path("/protected"), pair_factory, operation
            )
        self.assertEqual(value, "monitored")
        self.assertIs(returned, protected)
        self.assertEqual(events, [
            "protected-acquired", "relay-owner-created", "model-ready",
            "proxy-ready", "boundary", "monitor-popen", "relays-settled",
            "protected-close",
        ])

    def test_gateway_departures_settle_relays_before_monitor(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_gateway_relay_cleanup", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)

        class Thread:
            daemon = False

            def __init__(self, name):
                self.name = name
                self.alive = False
                self.joined = []

            def start(self):
                self.alive = True

            def join(self, timeout=None):
                self.joined.append(timeout)
                self.alive = False

            def is_alive(self):
                return self.alive

        with tempfile.TemporaryDirectory(
            prefix="gateway-relay-cleanup-", dir=Path.cwd()
        ) as directory:
            root = Path(directory)
            workspace, runtime, gateway, tools, protected_path = (
                root / name for name in
                ("workspace", "runtime", "gateway", "tools", "protected")
            )
            for path in (workspace, runtime, gateway, tools, protected_path):
                path.mkdir(mode=0o700)
            podman, crun, worker = (
                tools / name for name in ("podman", "crun", "worker")
            )
            for path in (podman, crun, worker):
                path.write_bytes(path.name.encode())
                path.chmod(0o700)
            actual_lstat = Path.lstat

            def exercise(topology):
                for path in gateway.iterdir():
                    path.unlink()
                threads = []
                monitor_calls = []

                class Protected:
                    closed = False

                    def close(self):
                        self.closed = True

                handle = Protected()

                def thread_factory(*, name, **_kwargs):
                    thread = Thread(name)
                    threads.append(thread)
                    return thread

                def wait_for(path, _errors, _thread):
                    if topology == "missing" and path.name == "proxy.sock":
                        return
                    if topology == "symlink" and path.name == "proxy.sock":
                        path.symlink_to("model.sock")
                    else:
                        path.touch()
                        path.chmod(0o600)
                    if topology == "extra" and path.name == "proxy.sock":
                        (gateway / "extra.sock").touch(mode=0o600)

                def socket_lstat(path):
                    info = actual_lstat(path)
                    if (path.parent == gateway
                            and path.name in {"model.sock", "proxy.sock", "extra.sock"}
                            and not stat.S_ISLNK(info.st_mode)
                            and not (topology == "regular"
                                     and path.name == "model.sock")):
                        values = list(info)
                        mode = (0o644 if topology == "wrong-mode"
                                and path.name == "model.sock" else 0o600)
                        values[0] = stat.S_IFSOCK | mode
                        return os.stat_result(values)
                    return info

                def pair_factory(_handle):
                    return driver.OfflineRelayPair(
                        object(), gateway, [], thread_factory=thread_factory,
                        wait_for=wait_for, model_server=lambda *_args: None,
                        proxy_server=lambda *_args: None, join_timeout=0.01,
                    )

                def operation(_handle):
                    with mock.patch.object(Path, "lstat", socket_lstat):
                        argv = driver.boundary.build_podman_argv(
                            podman_executable=podman, oci_runtime=crun,
                            auto_remove=True, interactive=True,
                            image_id="a" * 64, name="relay-gateway-test",
                            cidfile=root / "worker.cid", workspace=workspace,
                            runtime=runtime, gateway=gateway,
                            readonly_mounts=(driver.boundary.ReadOnlyMount(
                                worker, "/opt/worker"
                            ),), protected_roots=(protected_path,),
                            entrypoint="/opt/worker", command=("--version",),
                            proxy_port=19080,
                        )
                    monitor_calls.append(True)
                    return argv

                with mock.patch.object(
                    driver, "acquire_protected_root_before_offline_relays",
                    return_value=handle,
                ):
                    if topology == "valid":
                        value, _returned = driver.run_with_protected_offline_relays(
                            protected_path, pair_factory, operation
                        )
                        self.assertTrue(value)
                    else:
                        with self.assertRaisesRegex(
                            driver.boundary.BoundaryError,
                            "gateway-socket-set-not-exact",
                        ):
                            driver.run_with_protected_offline_relays(
                                protected_path, pair_factory, operation
                            )
                self.assertTrue(handle.closed)
                self.assertEqual(len(threads), 2)
                self.assertTrue(all(thread.joined == [0.01] for thread in threads))
                self.assertEqual(monitor_calls, [True] if topology == "valid" else [])

            exercise("valid")
            for topology in ("missing", "extra", "regular", "symlink", "wrong-mode"):
                with self.subTest(topology=topology):
                    exercise(topology)

    def test_current_attempt_trace_started_ignores_historical_traces(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_exact_trace_started", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        with tempfile.TemporaryDirectory(
            prefix="exact-current-trace-", dir=Path.cwd()
        ) as directory:
            root = Path(directory).resolve()
            output = root / "attempt.json"
            control = output.with_suffix(".json.artifacts") / "control"
            control.mkdir(parents=True, mode=0o700)
            nonce = "a" * 64

            def write_marker(
                target_control, trace, *, marker_nonce=nonce, attempt="v55"
            ):
                info = trace.stat()
                expected_name = f"bn-2p9g-native-{attempt}.strace"
                if trace.name == expected_name and info.st_nlink == 1:
                    private = driver.monitor.PrivateRoot.open(target_control)
                    try:
                        return driver.monitor._write_monitor_start_marker(
                            private, f"bn-2p9g-native-{attempt}",
                            marker_nonce, expected_name,
                        )
                    finally:
                        private.close()
                marker = {
                    "schema": "scourge.skeleton-monitor-start.v1",
                    "attempt_id": f"bn-2p9g-native-{attempt}",
                    "attempt_nonce": marker_nonce,
                    "trace": {
                        "name": expected_name,
                        "device": info.st_dev,
                        "inode": info.st_ino,
                        "mode": stat.S_IMODE(info.st_mode),
                        "link_count": info.st_nlink,
                        "owner_uid": info.st_uid,
                        "owner_gid": info.st_gid,
                    },
                }
                path = target_control / f"bn-2p9g-native-{attempt}.start.json"
                path.write_bytes(driver.compact(marker) + b"\n")
                path.chmod(0o600)
                return path

            historical = control / "rejected-v53-build-exec.strace"
            historical.write_bytes(b"historical\n")
            historical.chmod(0o600)
            self.assertFalse(
                driver.current_attempt_trace_started(output, "v55", nonce)
            )
            exact = control / "bn-2p9g-native-v55.strace"
            exact.write_bytes(historical.read_bytes())
            exact.chmod(0o600)
            # A copied historical trace under the expected basename is not
            # current-attempt provenance without the nonce-bound marker.
            self.assertFalse(
                driver.current_attempt_trace_started(output, "v55", nonce)
            )
            marker = write_marker(control, exact, marker_nonce="b" * 64)
            self.assertFalse(
                driver.current_attempt_trace_started(output, "v55", nonce)
            )
            marker.unlink()
            write_marker(control, exact)
            self.assertTrue(
                driver.current_attempt_trace_started(output, "v55", nonce)
            )
            exact.chmod(0o644)
            self.assertFalse(
                driver.current_attempt_trace_started(output, "v55", nonce)
            )
            exact.chmod(0o600)

            hard_output = root / "hard.json"
            hard_control = hard_output.with_suffix(".json.artifacts") / "control"
            hard_control.mkdir(parents=True, mode=0o700)
            hard_source = hard_control / "old.strace"
            hard_source.write_bytes(b"old\n")
            hard_source.chmod(0o600)
            hard_trace = hard_control / "bn-2p9g-native-v55.strace"
            os.link(hard_source, hard_trace)
            write_marker(hard_control, hard_trace)
            self.assertFalse(
                driver.current_attempt_trace_started(hard_output, "v55", nonce)
            )

            link_output = root / "link.json"
            link_control = link_output.with_suffix(".json.artifacts") / "control"
            link_control.mkdir(parents=True, mode=0o700)
            link_source = link_control / "old.strace"
            link_source.write_bytes(b"old\n")
            link_source.chmod(0o600)
            (link_control / "bn-2p9g-native-v55.strace").symlink_to(
                link_source.name
            )
            write_marker(link_control, link_source)
            self.assertFalse(
                driver.current_attempt_trace_started(link_output, "v55", nonce)
            )

            parent_output = root / "parent-link.json"
            parent_artifacts = parent_output.with_suffix(".json.artifacts")
            parent_artifacts.mkdir(mode=0o700)
            real_control = root / "real-control"
            real_control.mkdir(mode=0o700)
            parent_trace = real_control / "bn-2p9g-native-v55.strace"
            parent_trace.write_bytes(b"")
            parent_trace.chmod(0o600)
            write_marker(real_control, parent_trace)
            (parent_artifacts / "control").symlink_to(real_control)
            self.assertFalse(
                driver.current_attempt_trace_started(
                    parent_output, "v55", nonce
                )
            )

            (root / "spelling").mkdir()
            noncanonical = Path(
                os.fspath(root / "spelling") + "/../attempt.json"
            )
            self.assertFalse(
                driver.current_attempt_trace_started(
                    noncanonical, "v55", nonce
                )
            )
            self.assertFalse(
                driver.current_attempt_trace_started(
                    Path("relative.json"), "v55", nonce
                )
            )

    def test_exact_v54_fd9_rejection_and_clean_v4_build_are_retained(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_retain_v54", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        evidence = Path("/home/bob/src/scourge/.maw/evidence")
        retained_artifacts = evidence / (
            "bn-2p9g-native-qualification-v54.json.artifacts"
        )
        retained_build = json.loads(
            (retained_artifacts / "control/scourge-build.json").read_bytes()
        )
        original_fstat_row = driver._fstat_row
        external_fstats = {
            (row["identity_before"]["fstat"]["device"],
             row["identity_before"]["fstat"]["inode"]):
                row["identity_before"]["fstat"]
            for row in retained_build["external_executables"]
            if row["class"] == "root-external"
        }

        def host_fstat(info):
            return external_fstats.get(
                (info.st_dev, info.st_ino), original_fstat_row(info)
            )

        with tempfile.TemporaryDirectory(
            prefix="retain-v54-native-rejection-", dir=Path.cwd()
        ) as directory:
            control = Path(directory) / "control"
            control.mkdir(mode=0o700)
            with mock.patch.object(
                driver, "_tool_identity",
                return_value=retained_build["build_tracer"],
            ), mock.patch.object(
                driver, "_fstat_row", side_effect=host_fstat,
            ):
                rejection = driver.retain_v54_native_rejection(
                    evidence, control
                )
            self.assertEqual(rejection["attempt"], "v54")
            self.assertEqual(
                rejection["reason"],
                "launcher-log-fd-occupied-reserved-protected-root-fd",
            )
            self.assertEqual(
                rejection["launcher"]["manual_termination_exit"], 143
            )
            build = rejection["accepted_build_observation"]
            self.assertEqual(
                build["schema"], "scourge.skeleton-scourge-build.v4"
            )
            self.assertEqual(build["accepted_collection_attempt_index"], 1)
            self.assertEqual(build["collection_attempt_count"], 1)
            self.assertEqual(build["binary"]["sha256"], driver.V54_BUILD_SHA256)
            history = rejection["attempt_history"]
            self.assertIs(history["immutable_trace_started"], True)
            self.assertIs(
                history["immutable_trace_started_is_known_inaccurate"], True
            )
            self.assertIs(
                history["corrected_exact_current_attempt_trace_started"], False
            )
            current_rows = driver.read_history_v2(
                evidence / "bn-6zcm-attempt-history.jsonl.v2"
            )
            self.assertEqual(
                history["later_append_only_events"], len(current_rows) - 32
            )
            self.assertEqual(history["current_events"], len(current_rows))
            self.assertTrue(rejection["protected_root"]["empty"])
            self.assertTrue(rejection["monitor"]["exact_current_trace_absent"])
            attempt_root = retained_artifacts
            build_receipt = json.loads(
                (attempt_root / "control/scourge-build.json").read_bytes()
            )
            with mock.patch.object(
                driver, "_tool_identity",
                return_value=retained_build["build_tracer"],
            ), mock.patch.object(
                driver, "_fstat_row", side_effect=host_fstat,
            ):
                self.assertFalse(driver.verify_scourge_build(
                    attempt_root, build_receipt,
                    driver.V54_BUILD_RECEIPT_DOMAIN_SHA256
                ))
                self.assertTrue(driver.verify_scourge_build(
                    attempt_root, build_receipt,
                    driver.V54_BUILD_RECEIPT_DOMAIN_SHA256,
                    allow_exact_v54_prefreeze_versions=True,
                ))
            toolchain_manifest = json.loads(
                (attempt_root / build_receipt["toolchain"]["manifest"]["path"])
                .read_bytes()
            )
            private_rows = driver._tree_manifest(
                attempt_root / "build-toolchain"
            )
            self.assertTrue(driver._verify_retained_toolchain_contract(
                attempt_root, build_receipt["toolchain"], toolchain_manifest,
                private_rows, exact_v54_prefreeze_versions=True,
            ))
            post_freeze = json.loads(json.dumps(build_receipt["toolchain"]))
            for name in ("cargo", "rustc"):
                post_freeze["versions"][name]["fstat"] = driver._fstat_row(
                    (attempt_root / f"build-toolchain/bin/{name}").stat()
                )
            self.assertTrue(driver._verify_retained_toolchain_contract(
                attempt_root, post_freeze, toolchain_manifest, private_rows,
            ))
            for field, value in (
                ("ctime_ns", 1), ("inode", 1), ("mode", "0700"),
            ):
                changed = json.loads(json.dumps(build_receipt["toolchain"]))
                changed["versions"]["cargo"]["fstat"][field] = value
                with self.subTest(v54_toolchain_mutation=field):
                    self.assertFalse(
                        driver._verify_retained_toolchain_contract(
                            attempt_root, changed, toolchain_manifest,
                            private_rows, exact_v54_prefreeze_versions=True,
                        )
                    )
            changed_receipt = json.loads(json.dumps(build_receipt))
            changed_receipt["unrecognized"] = "not-v54"
            self.assertFalse(driver.verify_scourge_build(
                attempt_root, changed_receipt,
                driver.build_receipt_sha256(changed_receipt),
                allow_exact_v54_prefreeze_versions=True,
            ))
            source = script.read_text(encoding="utf-8")
            freeze = source.index(
                "for shared_root in (export_root, vendor, toolchain):"
            )
            version_capture = source.index("tool_versions = {}", freeze)
            self.assertLess(freeze, version_capture)
            for row in (
                rejection["launcher"]["dispatcher"],
                rejection["launcher"]["log"],
                build["receipt"], build["trace"], build["stdout"],
                build["stderr"], history["started"], history["finished"],
            ):
                path = Path(directory) / row["path"]
                self.assertEqual(
                    hashlib.sha256(path.read_bytes()).hexdigest(), row["sha256"]
                )
                self.assertEqual(stat_mode(path), int(row["mode"], 8))
                self.assertEqual(path.stat().st_nlink, 1)

    def test_exact_v55_gateway_order_rejection_is_retained_and_mutation_bound(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_retain_v55", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        evidence = Path("/home/bob/src/scourge/.maw/evidence")
        attempt = evidence / "bn-2p9g-native-qualification-v55.json.artifacts"
        retained_build = json.loads(
            (attempt / "control/scourge-build.json").read_bytes()
        )
        original_fstat_row = driver._fstat_row
        external_fstats = {
            (row["identity_before"]["fstat"]["device"],
             row["identity_before"]["fstat"]["inode"]):
                row["identity_before"]["fstat"]
            for row in retained_build["external_executables"]
            if row["class"] == "root-external"
        }

        def host_fstat(info):
            return external_fstats.get(
                (info.st_dev, info.st_ino), original_fstat_row(info)
            )

        def retain(control):
            with mock.patch.object(
                driver, "_tool_identity",
                return_value=retained_build["build_tracer"],
            ), mock.patch.object(
                driver, "_fstat_row", side_effect=host_fstat,
            ):
                return driver.retain_v55_native_rejection(evidence, control)

        with tempfile.TemporaryDirectory(
            prefix="retain-v55-native-rejection-", dir=Path.cwd()
        ) as directory:
            root = Path(directory)
            control = root / "control"
            control.mkdir(mode=0o700)
            rejection = retain(control)
            self.assertEqual(rejection["attempt"], "v55")
            self.assertEqual(
                rejection["reason"],
                "gateway-boundary-constructed-before-relay-readiness",
            )
            self.assertEqual(rejection["attempt_history"]["prefix_events"], 34)
            self.assertEqual(
                rejection["attempt_history"]["prefix_manifest_sha256"],
                driver.V55_HISTORY_PREFIX_MANIFEST_SHA256,
            )
            self.assertIs(rejection["attempt_history"]["trace_started"], False)
            self.assertIsNone(rejection["attempt_history"]["container_absent"])
            self.assertTrue(rejection["gateway"]["empty"])
            self.assertTrue(rejection["protected_root"]["empty"])
            self.assertTrue(rejection["protected_root"]["opened_for_transport"])
            self.assertEqual(
                rejection["accepted_build_observation"]["schema"],
                "scourge.skeleton-scourge-build.v4",
            )
            self.assertNotEqual(
                rejection["accepted_build_observation"]["accepted_binary"][
                    "fstat"
                ]["inode"],
                rejection["accepted_build_observation"]["staged_binary"][
                    "fstat"
                ]["inode"],
            )
            self.assertEqual(len(rejection["runtime_sources"]), 7)
            self.assertEqual(rejection["independent_host_observation"], {
                "scope": "post-attempt-corroboration-not-promoted-to-history",
                "dispatcher_matching_processes": 0,
                "qualifier_matching_processes": 0,
            })
            for row in rejection["runtime_sources"]:
                retained = root / row["path"]
                self.assertEqual(
                    hashlib.sha256(retained.read_bytes()).hexdigest(),
                    row["sha256"],
                )
                self.assertEqual(stat_mode(retained), int(row["mode"], 8))
                self.assertEqual(retained.stat().st_nlink, 1)
            for row in (
                rejection["launcher"]["dispatcher"],
                rejection["launcher"]["log"],
                rejection["attempt_history"]["started"],
                rejection["attempt_history"]["finished"],
                rejection["bootstrap"], rejection["launcher_fd9"],
            ):
                retained = root / row["path"]
                self.assertEqual(
                    hashlib.sha256(retained.read_bytes()).hexdigest(),
                    row["sha256"],
                )
                self.assertEqual(stat_mode(retained), int(row["mode"], 8))
                self.assertEqual(retained.stat().st_nlink, 1)

            rows = driver.read_history_v2(
                evidence / "bn-6zcm-attempt-history.jsonl.v2"
            )
            next_row = {
                "schema": driver.HISTORY_V2_SCHEMA,
                "sequence": len(rows) + 1,
                "previous_event_sha256": hashlib.sha256(
                    driver.compact(rows[-1]) + b"\n"
                ).hexdigest(),
                "event": {
                    "attempt": "v57", "attempt_nonce": "1" * 64,
                    "event": "attempt_started",
                    "observed_at": "2026-11-27T18:00:00+00:00",
                    "producer_manifest_sha256": "2" * 64,
                    "producer_revision": "3" * 40,
                    "receipt_contract": driver.PROTECTED_RECEIPT_CONTRACT,
                },
            }
            later_control = root / "later-control"
            later_control.mkdir(mode=0o700)
            with mock.patch.object(
                driver, "read_history_v2", return_value=[*rows, next_row]
            ):
                later = retain(later_control)
            self.assertEqual(
                later["attempt_history"]["later_append_only_events"],
                len(rows) + 1 - 34,
            )
            self.assertEqual(
                later["attempt_history"]["current_events"], len(rows) + 1
            )
            self.assertEqual(
                later["attempt_history"]["current_last_event_sha256"],
                hashlib.sha256(driver.compact(next_row) + b"\n").hexdigest(),
            )

            mutations = (
                ("V55_LAUNCHER_LOG_SHA256", "0" * 64),
                ("V55_HISTORY_PREFIX_MANIFEST_SHA256", "0" * 64),
                ("V55_GATEWAY_INODE", driver.V55_GATEWAY_INODE + 1),
            )
            for index, (name, value) in enumerate(mutations, start=1):
                changed_control = root / f"changed-{index}"
                changed_control.mkdir(mode=0o700)
                with self.subTest(mutation=name), mock.patch.object(
                    driver, name, value
                ), self.assertRaises(RuntimeError):
                    retain(changed_control)
            changed_sources = list(driver.V55_RUNTIME_SOURCES)
            path, size, _sha256 = changed_sources[0]
            changed_sources[0] = (path, size, "0" * 64)
            changed_control = root / "changed-runtime"
            changed_control.mkdir(mode=0o700)
            with mock.patch.object(
                driver, "V55_RUNTIME_SOURCES", tuple(changed_sources)
            ), self.assertRaises(RuntimeError):
                retain(changed_control)

        source = script.read_text(encoding="utf-8")
        self.assertIn("v55_native_rejection = retain_v55_native_rejection(", source)
        self.assertIn(
            "v49_native_rejection, v54_native_rejection, v55_native_rejection,",
            source,
        )

    def test_exact_v56_relay_fd_rejection_is_retained_and_mutation_bound(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_retain_v56", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        evidence = Path("/home/bob/src/scourge/.maw/evidence")
        attempt = evidence / "bn-2p9g-native-qualification-v56.json.artifacts"
        retained_build = json.loads(
            (attempt / "control/scourge-build.json").read_bytes()
        )
        original_fstat_row = driver._fstat_row
        external_fstats = {
            (row["identity_before"]["fstat"]["device"],
             row["identity_before"]["fstat"]["inode"]):
                row["identity_before"]["fstat"]
            for row in retained_build["external_executables"]
            if row["class"] == "root-external"
        }

        def host_fstat(info):
            return external_fstats.get(
                (info.st_dev, info.st_ino), original_fstat_row(info)
            )

        def retain(control):
            with mock.patch.object(
                driver, "_tool_identity",
                return_value=retained_build["build_tracer"],
            ), mock.patch.object(
                driver, "_fstat_row", side_effect=host_fstat,
            ):
                return driver.retain_v56_native_rejection(evidence, control)

        with tempfile.TemporaryDirectory(
            prefix="retain-v56-native-rejection-", dir=Path.cwd()
        ) as directory:
            root = Path(directory)
            control = root / "control"
            control.mkdir(mode=0o700)
            rejection = retain(control)
            self.assertEqual(rejection["attempt"], "v56")
            self.assertEqual(
                rejection["reason"],
                "relay-credential-fd-double-close-masked-by-terminal-status",
            )
            self.assertEqual(rejection["attempt_history"]["prefix_events"], 36)
            self.assertEqual(
                rejection["attempt_history"]["prefix_manifest_sha256"],
                driver.V56_HISTORY_PREFIX_MANIFEST_SHA256,
            )
            self.assertIs(rejection["attempt_history"]["trace_started"], True)
            self.assertIsNone(rejection["attempt_history"]["container_absent"])
            self.assertEqual(rejection["monitor"]["actual_worker_exit_code"], 70)
            self.assertEqual(
                rejection["monitor"]["immutable_reported_reason"],
                driver.V56_REJECTION_REASON,
            )
            self.assertIs(rejection["monitor"]["monitor_key"]["content_retained"], False)
            self.assertEqual(
                rejection["relay"]["exact_worker_error"], "unsafe-evidence-root"
            )
            self.assertEqual(
                rejection["relay"]["root_fd_ownership_diagnosis"],
                "consumed-auth-fd-stale-close",
            )
            self.assertTrue(rejection["relay"]["requests_directory"]["empty"])
            self.assertTrue(rejection["gateway"]["empty"])
            self.assertTrue(rejection["protected_root"]["opaque"])
            self.assertEqual(
                rejection["protected_root"]["live_retention_check"],
                "identity-only-no-enumeration",
            )
            self.assertEqual(
                {key: rejection["protected_lifecycle"][key] for key in (
                    "start_exit_code", "codex_exit_code", "stop_exit_code",
                    "supervisor_exit_code", "quiescent",
                )},
                {
                    "start_exit_code": 0, "codex_exit_code": 1,
                    "stop_exit_code": 0, "supervisor_exit_code": 70,
                    "quiescent": True,
                },
            )
            self.assertEqual(
                rejection["independent_host_observation"],
                {
                    "scope": "post-attempt-corroboration-not-promoted-to-history",
                    "dispatcher_matching_processes": 0,
                    "qualifier_matching_processes": 0,
                    "trace_matching_processes": 0,
                    "container_name_matching_processes": 0,
                },
            )
            copied_rows = (
                rejection["launcher"]["dispatcher"],
                rejection["launcher"]["log"],
                rejection["attempt_history"]["started"],
                rejection["attempt_history"]["finished"],
                rejection["monitor"]["trace"],
                rejection["monitor"]["codex_jsonl"],
                rejection["monitor"]["stderr"],
                rejection["monitor"]["start_marker"],
                rejection["relay"]["receipt"],
                rejection["protected_lifecycle"]["supervisor"],
            )
            for row in copied_rows:
                retained = root / row["path"]
                self.assertEqual(
                    hashlib.sha256(retained.read_bytes()).hexdigest(),
                    row["sha256"],
                )
                self.assertEqual(stat_mode(retained), int(row["mode"], 8))
                self.assertEqual(retained.stat().st_nlink, 1)
            self.assertFalse((control / "rejected-v56-monitor.key").exists())
            for row in rejection["runtime_sources"]:
                retained = root / row["path"]
                self.assertEqual(
                    hashlib.sha256(retained.read_bytes()).hexdigest(),
                    row["sha256"],
                )
                self.assertEqual(stat_mode(retained), int(row["mode"], 8))
                self.assertEqual(retained.stat().st_nlink, 1)

            mutations = (
                ("V56_MONITOR_TRACE_SHA256", "0" * 64),
                ("V56_HISTORY_PREFIX_MANIFEST_SHA256", "0" * 64),
                ("V56_PROTECTED_ROOT_INODE", driver.V56_PROTECTED_ROOT_INODE + 1),
            )
            for index, (name, value) in enumerate(mutations, start=1):
                changed_control = root / f"changed-{index}"
                changed_control.mkdir(mode=0o700)
                with self.subTest(mutation=name), mock.patch.object(
                    driver, name, value
                ), self.assertRaises(RuntimeError):
                    retain(changed_control)
            changed_sources = list(driver.V56_RUNTIME_SOURCES)
            path, size, _sha256 = changed_sources[0]
            changed_sources[0] = (path, size, "0" * 64)
            changed_control = root / "changed-runtime"
            changed_control.mkdir(mode=0o700)
            with mock.patch.object(
                driver, "V56_RUNTIME_SOURCES", tuple(changed_sources)
            ), self.assertRaises(RuntimeError):
                retain(changed_control)

        source = script.read_text(encoding="utf-8")
        self.assertIn("v56_native_rejection = retain_v56_native_rejection(", source)
        self.assertIn(
            "v56_native_rejection,\n        ]", source,
        )

    def test_exact_v53_detached_rejection_is_retained_without_promotion(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_retain_v53", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        evidence = Path("/home/bob/src/scourge/.maw/evidence")
        with tempfile.TemporaryDirectory(
            prefix="retain-v53-method-rejection-", dir=Path.cwd()
        ) as directory:
            control = Path(directory) / "control"
            control.mkdir(mode=0o700)
            rejection = driver.retain_v53_method_rejection(evidence, control)
            self.assertEqual(rejection["attempt"], "v53")
            self.assertEqual(
                rejection["parser_classification"]["outcome"],
                "retryable-detached-loss",
            )
            self.assertEqual(rejection["detached_record"], {
                "line": 24, "count": 1,
                "text": driver.V53_BUILD_TRACE_DETACHED_RECORD,
            })
            self.assertIs(
                rejection["partial_build_observation"]["accepted_build_receipt"],
                False,
            )
            self.assertIs(
                rejection["partial_build_observation"]["staged_tool_absent"],
                True,
            )
            self.assertEqual(
                rejection["partial_build_observation"]["binary"]["sha256"],
                driver.V53_BUILD_SHA256,
            )
            self.assertEqual(
                rejection["attempt_history"]["prefix_manifest_sha256"],
                driver.V53_HISTORY_PREFIX_MANIFEST_SHA256,
            )
            self.assertIs(
                rejection["attempt_history"]["next_row_absent_at_v53_failure"],
                True,
            )
            current_rows = driver.read_history_v2(
                evidence / "bn-6zcm-attempt-history.jsonl.v2"
            )
            self.assertEqual(
                rejection["attempt_history"]["later_append_only_events"],
                len(current_rows) - 30,
            )
            self.assertEqual(
                rejection["attempt_history"]["current_events"],
                len(current_rows),
            )
            for key in (
                "retained_launcher_log", "retained_raw_trace",
            ):
                path = Path(directory) / rejection[key]["path"]
                self.assertEqual(stat_mode(path), 0o600)
                self.assertEqual(path.stat().st_nlink, 1)

            history_root = evidence / "bn-6zcm-attempt-history.jsonl.v2"
            rows = driver.read_history_v2(history_root)
            next_row = {
                "schema": driver.HISTORY_V2_SCHEMA,
                "sequence": len(rows) + 1,
                "previous_event_sha256": hashlib.sha256(
                    driver.compact(rows[-1]) + b"\n"
                ).hexdigest(),
                "event": {
                    "attempt": "v57",
                    "attempt_nonce": "1" * 64,
                    "event": "attempt_started",
                    "observed_at": "2026-11-27T12:00:00+00:00",
                    "producer_manifest_sha256": "2" * 64,
                    "producer_revision": "3" * 40,
                    "receipt_contract": driver.PROTECTED_RECEIPT_CONTRACT,
                },
            }
            appended = [*rows, next_row]
            with mock.patch.object(
                driver, "read_history_v2", return_value=appended
            ):
                later_control = Path(directory) / "later-control"
                later_control.mkdir(mode=0o700)
                later = driver.retain_v53_method_rejection(
                    evidence, later_control
                )
            self.assertEqual(
                later["attempt_history"]["later_append_only_events"],
                len(rows) + 1 - 30,
            )
            self.assertEqual(
                later["attempt_history"]["current_events"], len(rows) + 1
            )
            self.assertEqual(
                later["attempt_history"]["current_last_event_sha256"],
                hashlib.sha256(driver.compact(next_row) + b"\n").hexdigest(),
            )

            for name, mutate in (
                ("wrong-previous", lambda row: row.update(
                    previous_event_sha256="0" * 64
                )),
                ("wrong-sequence", lambda row: row.update(sequence=34)),
                ("duplicate-frozen-attempt", lambda row: row["event"].update(
                    attempt="v53"
                )),
                ("prepared-current", lambda row: row["event"].update(
                    event="publication_prepared"
                )),
            ):
                changed = json.loads(json.dumps(next_row))
                mutate(changed)
                with self.subTest(history_extension=name):
                    self.assertIsNone(
                        driver._v53_append_only_history_snapshot([*rows, changed])
                    )

    def test_build_collection_verifier_reparses_and_refuses_attempt_mixing(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_build_v4_verify", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        lossy_trace = (
            '10 1.000000 execve("/private/toolchain/bin/cargo", '
            '["cargo"], 0x0 /* 0 vars */) = 0\n'
            '11 1.050000 ???( <detached ...>\n'
            '12 1.100000 execve("/private/toolchain/bin/rustc", '
            '["rustc"], 0x0 /* 0 vars */) = 0 (DELAYED)\n'
        ).encode()
        clean_trace = lossy_trace.replace(b"11 1.050000 ???( <detached ...>\n", b"")

        with tempfile.TemporaryDirectory(
            prefix="scourge-build-v4-verify-", dir=Path.cwd()
        ) as directory:
            artifacts = Path(directory)
            artifacts.chmod(0o700)
            for name in ("build-source", "build-toolchain", "build-vendor"):
                (artifacts / name).mkdir(mode=0o700)
            shared = driver._shared_build_input_state(
                artifacts / "build-source",
                artifacts / "build-toolchain",
                artifacts / "build-vendor",
            )
            cargo_config = (
                "[source.crates-io]\nreplace-with = \"vendored-sources\"\n"
                "[source.vendored-sources]\ndirectory = "
                + json.dumps(os.fspath(artifacts / "build-vendor"))
                + "\n[net]\noffline = true\n"
            ).encode()

            def attempt(index, trace_data, eligible):
                roots = driver._collection_attempt_root_paths(artifacts, index)
                driver.private_directory(artifacts / "build-attempts")
                for path in roots.values():
                    driver.private_directory(path)
                config = roots["cargo_home"] / "config.toml"
                config.write_bytes(cargo_config)
                config.chmod(0o400)
                trace_path = roots["trace"] / "scourge-build.execve"
                trace_path.write_bytes(trace_data)
                trace_path.chmod(0o600)
                stdout = roots["stdout"] / "scourge-build.stdout"
                stderr = roots["stderr"] / "scourge-build.stderr"
                stdout.write_bytes(b"")
                stderr.write_bytes(b"finished\n")
                stdout.chmod(0o600)
                stderr.chmod(0o600)
                binary = roots["target"] / driver.CARGO_OUTPUT_PATH
                binary.parent.mkdir(mode=0o700)
                binary.write_bytes(f"attempt-{index}\n".encode())
                binary.chmod(0o700)
                parser, records = driver.classify_build_exec_trace(trace_data)
                trace_row = {
                    "path": trace_path.relative_to(artifacts).as_posix(),
                    "bytes": len(trace_data),
                    "sha256": hashlib.sha256(trace_data).hexdigest(),
                    "fstat": driver._fstat_row(trace_path.stat()),
                }
                raw = {
                    "files": [trace_row], "bytes": len(trace_data),
                    "lines": len(trace_data.splitlines()),
                    "syscalls": ["execve", "execveat"],
                    "signals": driver.BUILD_TRACE_SIGNALS,
                    "delay_exit_milliseconds":
                        driver.BUILD_TRACE_DELAY_EXIT_MILLISECONDS,
                    "delay_exit_semantics": "timing-only-no-result-injection",
                    "maximum_bytes": driver.MAX_BUILD_EXEC_TRACE_BYTES,
                    "maximum_lines": driver.MAX_BUILD_EXEC_TRACE_LINES,
                    "maximum_successful_execs":
                        driver.MAX_BUILD_SUCCESSFUL_EXECS,
                }
                exec_trace = None
                if records is not None:
                    paths = [row["path"] for row in records]
                    exec_trace = {
                        "schema": driver.BUILD_EXEC_TRACE_SCHEMA,
                        "files": [trace_row], "bytes": len(trace_data),
                        "lines": len(trace_data.splitlines()),
                        "successful_execs": len(paths),
                        "delayed_successful_execs": sum(
                            bool(row["delayed"]) for row in records
                        ),
                        "unique_execs": len(dict.fromkeys(paths)),
                        "events_sha256": hashlib.sha256(
                            driver.compact(records)
                        ).hexdigest(),
                        "syscalls": ["execve", "execveat"],
                        "signals": driver.BUILD_TRACE_SIGNALS,
                        "delay_exit_milliseconds":
                            driver.BUILD_TRACE_DELAY_EXIT_MILLISECONDS,
                        "delay_exit_semantics":
                            "timing-only-no-result-injection",
                        "detached_records": "refused",
                        "successful_execveat": "refused",
                        "maximum_bytes": driver.MAX_BUILD_EXEC_TRACE_BYTES,
                        "maximum_lines": driver.MAX_BUILD_EXEC_TRACE_LINES,
                        "maximum_successful_execs":
                            driver.MAX_BUILD_SUCCESSFUL_EXECS,
                    }
                roots_rows = {
                    name: {
                        "path": path.relative_to(artifacts).as_posix(),
                        "identity": driver._fstat_row(path.stat()),
                    }
                    for name, path in roots.items()
                }
                log = {
                    "stdout": {
                        "path": stdout.relative_to(artifacts).as_posix(),
                        "bytes": 0, "sha256": hashlib.sha256(b"").hexdigest(),
                    },
                    "stderr": {
                        "path": stderr.relative_to(artifacts).as_posix(),
                        "bytes": 9,
                        "sha256": hashlib.sha256(b"finished\n").hexdigest(),
                    },
                    "exit_code": 0,
                }
                return {
                    "schema": "scourge.skeleton-build-collection-attempt.v1",
                    "index": index, "roots_before": roots_rows,
                    "roots_after": roots_rows,
                    "shared_inputs": {"pre": shared, "post": shared},
                    "command": driver._root_neutral_build_command(),
                    "traced_command": driver._root_neutral_traced_build_command(),
                    "environment": driver._root_neutral_build_environment(),
                    "raw_trace": raw, "parser": parser,
                    "build_log": log,
                    "binary": {
                        "path": binary.relative_to(artifacts).as_posix(),
                        "bytes": binary.stat().st_size,
                        "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                        "fstat": driver._fstat_row(binary.stat()),
                    },
                    "cargo_home": {
                        "preflight": driver._tree_manifest(roots["cargo_home"]),
                        "post_build_manifest":
                            driver._tree_manifest(roots["cargo_home"]),
                        "config_sha256": hashlib.sha256(cargo_config).hexdigest(),
                    },
                    "eligible_for_staging": eligible,
                    "exec_trace": exec_trace,
                    "external_executables": [] if eligible else None,
                }

            attempts = [
                attempt(1, lossy_trace, False),
                attempt(2, clean_trace, True),
            ]
            accepted = attempts[1]
            receipt = {
                "maximum_collection_attempts": 2,
                "collection_attempts": attempts,
                "accepted_collection_attempt_index": 2,
                "shared_immutable_inputs": shared,
                "cargo_output_dealias": {
                    "pre": {"primary": accepted["binary"]["fstat"]},
                    "bytes": accepted["binary"]["bytes"],
                    "sha256": accepted["binary"]["sha256"],
                },
                "exec_trace": accepted["exec_trace"],
                "external_executables": accepted["external_executables"],
                "build_log": accepted["build_log"],
                "cargo_home": accepted["cargo_home"],
                "command": accepted["command"],
                "traced_command": accepted["traced_command"],
                "environment": accepted["environment"],
                "output": {
                    "collection_attempt_index": 2,
                    "source_path": accepted["binary"]["path"],
                    "staged_path": "tools/scourge",
                },
            }
            self.assertIsNotNone(
                driver.verify_build_collection_attempts(artifacts, receipt)
            )
            mutations = []
            for path, value in (
                (("accepted_collection_attempt_index",), 1),
                (("accepted_collection_attempt_index",), True),
                (("output", "collection_attempt_index"), 1),
                (("output", "collection_attempt_index"), True),
                (("output", "source_path"), attempts[0]["binary"]["path"]),
                (("output", "staged_path"), "tools/not-scourge"),
                (("collection_attempts", 0, "index"), False),
                (("collection_attempts", 1, "build_log", "exit_code"), False),
                (("collection_attempts", 1, "parser", "detached_record_count"),
                 False),
                (("collection_attempts", 0, "raw_trace",
                  "delay_exit_milliseconds"), True),
                (("collection_attempts", 0, "parser", "detached_record_count"), 2),
                (("collection_attempts", 1, "raw_trace", "files", 0, "sha256"),
                 "0" * 64),
                (("collection_attempts", 1, "shared_inputs", "post"), {}),
            ):
                changed = json.loads(json.dumps(receipt))
                current = changed
                for part in path[:-1]:
                    current = current[part]
                current[path[-1]] = value
                mutations.append((path, changed))
            changed = json.loads(json.dumps(receipt))
            changed["collection_attempts"][0]["cargo_home"]["preflight"].append({
                "path": "extra", "kind": "file", "mode": "0400",
                "bytes": 0, "sha256": hashlib.sha256(b"").hexdigest(),
            })
            mutations.append((("collection_attempts", 0, "cargo_home",
                               "preflight", "extra"), changed))

            dummy_binary = artifacts / "dummy-rejected-binary"
            dummy_binary.write_bytes(attempts[0]["binary"]["path"].encode())
            dummy_binary.chmod(0o700)
            changed = json.loads(json.dumps(receipt))
            changed_binary = changed["collection_attempts"][0]["binary"]
            changed_binary.update({
                "path": dummy_binary.relative_to(artifacts).as_posix(),
                "bytes": dummy_binary.stat().st_size,
                "sha256": hashlib.sha256(dummy_binary.read_bytes()).hexdigest(),
                "fstat": driver._fstat_row(dummy_binary.stat()),
            })
            mutations.append((("collection_attempts", 0, "binary", "path"),
                              changed))

            dummy_trace = artifacts / "dummy-rejected-trace"
            dummy_trace.write_bytes(lossy_trace)
            dummy_trace.chmod(0o600)
            changed = json.loads(json.dumps(receipt))
            changed_trace = changed["collection_attempts"][0]["raw_trace"][
                "files"
            ][0]
            changed_trace.update({
                "path": dummy_trace.relative_to(artifacts).as_posix(),
                "bytes": len(lossy_trace),
                "sha256": hashlib.sha256(lossy_trace).hexdigest(),
                "fstat": driver._fstat_row(dummy_trace.stat()),
            })
            mutations.append((("collection_attempts", 0, "raw_trace", "path"),
                              changed))

            changed = json.loads(json.dumps(receipt))
            changed["collection_attempts"][0]["build_log"]["stdout"] = dict(
                changed["collection_attempts"][1]["build_log"]["stdout"]
            )
            mutations.append((("collection_attempts", 0, "build_log",
                               "stdout", "cross-attempt"), changed))
            changed = json.loads(json.dumps(receipt))
            changed["collection_attempts"][0]["build_log"]["stderr"] = dict(
                changed["collection_attempts"][1]["build_log"]["stderr"]
            )
            mutations.append((("collection_attempts", 0, "build_log",
                               "stderr", "cross-attempt"), changed))

            alternate_trace = artifacts / "alternate-attempt/scourge-build.execve"
            alternate_trace.parent.mkdir(mode=0o700)
            alternate_trace.write_bytes(clean_trace)
            alternate_trace.chmod(0o600)
            accepted_trace = artifacts / accepted["raw_trace"]["files"][0]["path"]

            def rebind_exec_trace(path):
                changed_receipt = json.loads(json.dumps(receipt))
                row = changed_receipt["collection_attempts"][1]["exec_trace"][
                    "files"
                ][0]
                row["path"] = path
                changed_receipt["exec_trace"] = json.loads(json.dumps(
                    changed_receipt["collection_attempts"][1]["exec_trace"]
                ))
                return changed_receipt

            mutations.extend((
                (("collection_attempts", 1, "exec_trace", "files",
                  "alternate-attempt"), rebind_exec_trace(
                    alternate_trace.relative_to(artifacts).as_posix()
                )),
                (("collection_attempts", 1, "exec_trace", "files", "absolute"),
                 rebind_exec_trace(os.fspath(accepted_trace))),
                (("collection_attempts", 1, "exec_trace", "files", "dot-dot"),
                 rebind_exec_trace(
                    "build-attempts/attempt-2/trace/../trace/"
                    "scourge-build.execve"
                )),
            ))
            changed = json.loads(json.dumps(receipt))
            changed["collection_attempts"].reverse()
            mutations.append((("collection_attempts", "reordered"), changed))
            changed = json.loads(json.dumps(receipt))
            changed["collection_attempts"].append(
                {**changed["collection_attempts"][1], "index": 3}
            )
            mutations.append((("collection_attempts", "third"), changed))
            for path, changed in mutations:
                with self.subTest(path=path):
                    self.assertIsNone(
                        driver.verify_build_collection_attempts(
                            artifacts, changed
                        )
                    )

            changed = json.loads(json.dumps(receipt))
            reduced_cap = len(clean_trace)
            for row in changed["collection_attempts"]:
                row["raw_trace"]["maximum_bytes"] = reduced_cap
            changed["collection_attempts"][1]["exec_trace"][
                "maximum_bytes"
            ] = reduced_cap
            changed["exec_trace"]["maximum_bytes"] = reduced_cap
            with mock.patch.object(
                driver, "MAX_BUILD_EXEC_TRACE_BYTES", reduced_cap
            ):
                self.assertIsNone(
                    driver.verify_build_collection_attempts(artifacts, changed)
                )

    def test_exact_v49_alias_rejection_is_retained_without_build_promotion(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn2_build_alias_v49", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        source = script.read_text(encoding="utf-8")
        self.assertIn(
            "v49_native_rejection = retain_v49_native_rejection(", source
        )
        self.assertIn(
            '"external_native_rejections": [', source
        )
        self.assertIn(
            "v49_native_rejection, v54_native_rejection,", source
        )
        evidence = Path("/home/bob/src/scourge/.maw/evidence")
        log = evidence / "bn-2p9g-native-qualification-v49.launcher.log"
        self.assertEqual(log.stat().st_size, driver.V49_LAUNCHER_LOG_BYTES)
        self.assertEqual(
            hashlib.sha256(log.read_bytes()).hexdigest(),
            driver.V49_LAUNCHER_LOG_SHA256,
        )

        with tempfile.TemporaryDirectory(
            prefix="retain-v49-native-rejection-", dir=Path.cwd()
        ) as directory:
            control = Path(directory) / "control"
            control.mkdir(mode=0o700)
            rejection = driver.retain_v49_native_rejection(evidence, control)
            self.assertEqual(
                rejection["schema"],
                "scourge.skeleton-external-native-rejection.v1",
            )
            self.assertEqual(rejection["attempt"], "v49")
            self.assertEqual(rejection["disposition"], "rejected")
            history = rejection["attempt_history"]
            self.assertEqual(history["prefix_events"], 22)
            self.assertEqual(
                history["prefix_manifest_sha256"],
                driver.V49_HISTORY_PREFIX_MANIFEST_SHA256,
            )
            self.assertEqual(
                history["producer_revision"], driver.V49_PRODUCER_REVISION
            )
            self.assertEqual(history["producer_tree"], driver.V49_PRODUCER_TREE)
            self.assertEqual(
                history["producer_manifest_sha256"],
                driver.V49_PRODUCER_MANIFEST_SHA256,
            )
            self.assertEqual(history["reason"], driver.V49_REJECTION_REASON)
            self.assertIs(history["trace_started"], True)
            self.assertIsNone(history["container_absent"])
            build = rejection["partial_build_observation"]
            self.assertIs(build["accepted_build_receipt"], False)
            self.assertEqual(build["state"], "pre-dealias-partial-build-output")
            self.assertEqual(build["aliases"], [
                f"build-target/{driver.V49_BUILD_ALIAS_PATH}",
                f"build-target/{driver.V49_BUILD_PRIMARY_PATH}",
            ])
            self.assertEqual(build["shared_sha256"], driver.V49_BUILD_SHA256)
            self.assertEqual(build["shared_bytes"], driver.V49_BUILD_BYTES)
            self.assertEqual(build["shared_fstat"]["link_count"], 2)
            self.assertEqual(build["shared_fstat"]["mode"], "0700")
            protected = rejection["protected_root"]
            self.assertIs(protected["empty"], True)
            self.assertIs(protected["opened_for_transport"], False)
            self.assertEqual(protected["identity"]["mode"], "0700")
            self.assertEqual(
                protected["identity"]["device"],
                driver.V49_PROTECTED_ROOT_DEVICE,
            )
            self.assertEqual(
                protected["identity"]["inode"],
                driver.V49_PROTECTED_ROOT_INODE,
            )
            self.assertEqual(
                rejection["container_absence"],
                "unknown_in_immutable_attempt_event",
            )
            self.assertEqual(rejection["publication"], {
                "official_output_absent": True,
                "publication_candidate_absent": True,
            })
            for key, expected in (
                ("retained_launcher_log", driver.V49_LAUNCHER_LOG_SHA256),
                ("started", driver.V49_STARTED_EVENT_SHA256),
                ("finished", driver.V49_FINISHED_EVENT_SHA256),
            ):
                row = rejection[key] if key == "retained_launcher_log" else history[key]
                retained = Path(directory) / row["path"]
                self.assertEqual(
                    hashlib.sha256(retained.read_bytes()).hexdigest(), expected
                )
                self.assertEqual(stat_mode(retained), 0o600)
                self.assertEqual(retained.stat().st_nlink, 1)

    def test_isolated_scourge_build_refuses_shared_or_nonempty_target(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        source = script.read_text(encoding="utf-8")
        self.assertNotIn('parser.add_argument("--scourge"', source)
        self.assertNotIn('parser.add_argument("--scourge-sha256"', source)
        spec = importlib.util.spec_from_file_location("bn6_build_driver", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        with tempfile.TemporaryDirectory(prefix="scourge-build-target-", dir=Path.cwd()) as directory:
            artifacts = Path(directory)
            artifacts.chmod(0o700)
            for name in ("control", "tools", "build-attempts"):
                driver.private_directory(artifacts / name)
            roots = driver._collection_attempt_root_paths(artifacts, 1)
            for path in roots.values():
                driver.private_directory(path)
            marker = roots["target"] / "shared-incremental-state"
            marker.write_bytes(b"refused\n")
            marker.chmod(0o600)
            with self.assertRaisesRegex(
                RuntimeError, "attempt roots were not empty"
            ):
                driver._run_isolated_build_attempt(
                    artifacts=artifacts, index=1,
                    export_root=artifacts / "unused-source",
                    vendor=artifacts / "unused-vendor",
                    toolchain=artifacts / "unused-toolchain",
                    private_toolchain_rows=[], shared_expected={},
                    cargo_config=b"", external_before={}, build_tracer={},
                )

    def test_cargo_output_dealias_is_exact_and_domain_bound(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_build_dealias", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        valid_alias_paths = (
            "debug/build/scourge/d2b4a4cdecdcb55f/out/scourge",
            "debug/build/scourge/5c3cdde7b22d8916/out/scourge",
        )

        def fixture(parent: Path, name: str, *, alias_path=None, mode=0o700):
            target = parent / name / "build-target"
            primary = target / driver.CARGO_OUTPUT_PATH
            alias = target / (alias_path or valid_alias_paths[0])
            primary.parent.mkdir(parents=True, mode=0o700)
            alias.parent.mkdir(parents=True, mode=0o700)
            primary.write_bytes(b"exact isolated Scourge output\n")
            primary.chmod(mode)
            os.link(primary, alias)
            return target, primary, alias

        def resign(row):
            value = dict(row)
            value.pop("domain_sha256", None)
            value["domain_sha256"] = hashlib.sha256(
                driver.BUILD_DEALIAS_DOMAIN + driver.compact(value)
            ).hexdigest()
            return value

        with tempfile.TemporaryDirectory(
            prefix="scourge-build-dealias-", dir=Path.cwd()
        ) as directory:
            parent = Path(directory)
            parent.chmod(0o700)
            accepted = []
            for index, alias_path in enumerate(valid_alias_paths):
                target, primary, alias = fixture(
                    parent, f"accepted-{index}", alias_path=alias_path
                )
                receipt = driver.dealias_cargo_scourge_output(target)
                self.assertTrue(
                    driver.verify_cargo_output_dealias(target, receipt)
                )
                self.assertEqual(
                    receipt["alias_path"], f"build-target/{alias_path}"
                )
                self.assertNotEqual(primary.stat().st_ino, alias.stat().st_ino)
                self.assertEqual(
                    (primary.stat().st_nlink, alias.stat().st_nlink), (1, 1)
                )
                self.assertEqual(
                    (stat_mode(primary), stat_mode(alias)), (0o500, 0o700)
                )
                accepted.append((target, primary, alias, receipt))
            target, primary, alias, receipt = accepted[0]

            wrong_digest = dict(receipt)
            wrong_digest["sha256"] = "0" * 64
            self.assertFalse(
                driver.verify_cargo_output_dealias(target, resign(wrong_digest))
            )
            wrong_reference = dict(receipt)
            wrong_reference["alias_path"] = "build-target/debug/other"
            self.assertFalse(
                driver.verify_cargo_output_dealias(target, resign(wrong_reference))
            )
            for mutated_alias in (
                "build-target/debug/build/scourge/1111111111111111/out/scourge",
                "build-target/debug/build/scourge/D2B4A4CDECDCB55F/out/scourge",
                "build-target/debug/build/scourge/0123456789abcde/out/scourge",
                "build-target/debug/build/scourge/0123456789abcdef0/out/scourge",
                "build-target/debug/build/scourge/0123456789abcdef/out/../scourge",
            ):
                changed = dict(receipt)
                changed["alias_path"] = mutated_alias
                if mutated_alias.endswith(
                    "/1111111111111111/out/scourge"
                ):
                    changed["aliases_before"] = sorted([
                        f"build-target/{driver.CARGO_OUTPUT_PATH}",
                        mutated_alias,
                    ])
                with self.subTest(receipt_alias=mutated_alias):
                    self.assertFalse(
                        driver.verify_cargo_output_dealias(target, resign(changed))
                    )
            missing_pre = dict(receipt)
            missing_pre.pop("pre")
            self.assertFalse(
                driver.verify_cargo_output_dealias(target, resign(missing_pre))
            )
            for field, invented in (
                ("device", receipt["pre"]["primary"]["device"] + 1),
                ("inode", receipt["pre"]["primary"]["inode"] + 1),
                ("owner_uid", receipt["pre"]["primary"]["owner_uid"] + 1),
                ("owner_gid", receipt["pre"]["primary"]["owner_gid"] + 1),
                ("bytes", receipt["pre"]["primary"]["bytes"] + 1),
                ("mtime_ns", receipt["pre"]["primary"]["mtime_ns"] + 1),
            ):
                invented_preimage = json.loads(json.dumps(receipt))
                invented_preimage["pre"]["primary"][field] = invented
                invented_preimage["pre"]["alias"][field] = invented
                with self.subTest(invented_pre_field=field):
                    self.assertFalse(driver.verify_cargo_output_dealias(
                        target, resign(invented_preimage)
                    ))
            invented_ctime = json.loads(json.dumps(receipt))
            invented_ctime["pre"]["primary"]["ctime_ns"] = (
                receipt["post"]["alias"]["ctime_ns"] + 1
            )
            invented_ctime["pre"]["alias"]["ctime_ns"] = (
                invented_ctime["pre"]["primary"]["ctime_ns"]
            )
            self.assertFalse(
                driver.verify_cargo_output_dealias(target, resign(invented_ctime))
            )
            malformed_ctime = json.loads(json.dumps(receipt))
            malformed_ctime["pre"]["primary"]["ctime_ns"] = "0"
            malformed_ctime["pre"]["alias"]["ctime_ns"] = "0"
            self.assertFalse(
                driver.verify_cargo_output_dealias(target, resign(malformed_ctime))
            )
            cross_row = json.loads(json.dumps(receipt))
            cross_row["pre"] = json.loads(json.dumps(accepted[1][3]["pre"]))
            self.assertFalse(
                driver.verify_cargo_output_dealias(target, resign(cross_row))
            )

            target, primary, alias = fixture(parent, "third-link")
            third = target / "debug/third"
            os.link(primary, third)
            with self.assertRaisesRegex(
                RuntimeError, "unexpected Cargo output hard-link identity"
            ):
                driver.dealias_cargo_scourge_output(target)

            target, primary, alias = fixture(parent, "outside-link")
            outside = parent / "external-hardlink"
            os.link(primary, outside)
            with self.assertRaisesRegex(
                RuntimeError, "unexpected Cargo output hard-link identity"
            ):
                driver.dealias_cargo_scourge_output(target)

            for index, alias_path in enumerate((
                "debug/build/scourge/gggggggggggggggg/out/scourge",
                "debug/build/scourge/D2B4A4CDECDCB55F/out/scourge",
                "debug/build/scourge/0123456789abcde/out/scourge",
                "debug/build/scourge/0123456789abcdef0/out/scourge",
                "debug/deps/scourge",
            )):
                target, primary, alias = fixture(
                    parent, f"wrong-path-{index}", alias_path=alias_path,
                )
                with self.subTest(alias_path=alias_path), self.assertRaisesRegex(
                    RuntimeError, "unexpected Cargo output hard-link aliases"
                ):
                    driver.dealias_cargo_scourge_output(target)

            target, primary, alias = fixture(parent, "wrong-mode", mode=0o600)
            with self.assertRaisesRegex(
                RuntimeError, "unexpected Cargo output hard-link identity"
            ):
                driver.dealias_cargo_scourge_output(target)

            target, primary, alias = fixture(parent, "replacement-race")
            real_replace = driver.os.replace

            def replace_after_alias_change(src, dst, *, src_dir_fd, dst_dir_fd):
                alias.unlink()
                alias.write_bytes(b"raced alias\n")
                alias.chmod(0o700)
                return real_replace(
                    src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd
                )

            with mock.patch.object(
                driver.os, "replace", side_effect=replace_after_alias_change
            ), self.assertRaisesRegex(
                RuntimeError, "Cargo output de-alias verification failed"
            ):
                driver.dealias_cargo_scourge_output(target)

            target, primary, alias = fixture(parent, "namespace-swap")
            real_replace = driver.os.replace

            def replace_after_debug_swap(src, dst, *, src_dir_fd, dst_dir_fd):
                moved = target / "debug-raced-away"
                os.rename(target / "debug", moved)
                forged_primary = target / "debug/scourge"
                forged_alias = target / valid_alias_paths[0]
                forged_primary.parent.mkdir(parents=True, mode=0o700)
                forged_alias.parent.mkdir(parents=True, mode=0o700)
                payload = (moved / "scourge").read_bytes()
                forged_primary.write_bytes(payload)
                forged_primary.chmod(0o500)
                forged_alias.write_bytes(payload)
                forged_alias.chmod(0o700)
                return real_replace(
                    src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd
                )

            with mock.patch.object(
                driver.os, "replace", side_effect=replace_after_debug_swap
            ), self.assertRaisesRegex(
                RuntimeError, "namespace changed"
            ):
                driver.dealias_cargo_scourge_output(target)

            target, primary, alias = fixture(parent, "alias-parent-swap")
            real_replace = driver.os.replace

            def replace_after_alias_parent_swap(
                src, dst, *, src_dir_fd, dst_dir_fd
            ):
                moved = alias.parent.with_name("out-raced-away")
                os.rename(alias.parent, moved)
                alias.parent.mkdir(mode=0o700)
                os.rename(moved / "scourge", alias)
                return real_replace(
                    src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd
                )

            with mock.patch.object(
                driver.os, "replace", side_effect=replace_after_alias_parent_swap
            ), self.assertRaisesRegex(
                RuntimeError, "namespace changed"
            ):
                driver.dealias_cargo_scourge_output(target)

            target, primary, alias = fixture(parent, "temporary-substitution")
            real_replace = driver.os.replace

            def replace_after_temporary_substitution(
                src, dst, *, src_dir_fd, dst_dir_fd
            ):
                debug = target / "debug"
                temporary = debug / src
                os.rename(temporary, debug / ".scourge.dealias.displaced")
                temporary.write_bytes(primary.read_bytes())
                temporary.chmod(0o500)
                return real_replace(
                    src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd
                )

            with mock.patch.object(
                driver.os,
                "replace",
                side_effect=replace_after_temporary_substitution,
            ), self.assertRaisesRegex(
                RuntimeError, "Cargo output de-alias verification failed"
            ):
                driver.dealias_cargo_scourge_output(target)

            target, primary, alias = fixture(parent, "target-open-swap")
            real_open = driver.os.open
            opened_target = False

            def open_then_swap_target(
                path, flags, mode=0o777, *, dir_fd=None
            ):
                nonlocal opened_target
                descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
                if (not opened_target and path == target.name
                        and flags & os.O_DIRECTORY and dir_fd is not None):
                    opened_target = True
                    os.rename(
                        target,
                        target.with_name("build-target-opened-away"),
                    )
                    target.mkdir(mode=0o700)
                return descriptor

            with mock.patch.object(
                driver.os, "open", side_effect=open_then_swap_target
            ), self.assertRaisesRegex(
                RuntimeError, "target root changed while opening"
            ):
                driver.dealias_cargo_scourge_output(target)

            target, primary, alias = fixture(parent, "target-ancestor-swap")
            real_replace = driver.os.replace

            def replace_after_target_ancestor_swap(
                src, dst, *, src_dir_fd, dst_dir_fd
            ):
                ancestor = target.parent
                moved = ancestor.with_name(f"{ancestor.name}-raced-away")
                os.rename(ancestor, moved)
                target.mkdir(parents=True, mode=0o700)
                return real_replace(
                    src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd
                )

            with mock.patch.object(
                driver.os,
                "replace",
                side_effect=replace_after_target_ancestor_swap,
            ), self.assertRaisesRegex(
                RuntimeError, "namespace changed"
            ):
                driver.dealias_cargo_scourge_output(target)

            target, primary, alias = fixture(parent, "target-ancestor-aba-replace")
            real_replace = driver.os.replace

            def replace_during_target_ancestor_aba(
                src, dst, *, src_dir_fd, dst_dir_fd
            ):
                ancestor = target.parent
                moved = ancestor.with_name(f"{ancestor.name}-aba-away")
                os.rename(ancestor, moved)
                result = real_replace(
                    src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd
                )
                os.rename(moved, ancestor)
                return result

            with mock.patch.object(
                driver.os,
                "replace",
                side_effect=replace_during_target_ancestor_aba,
            ), self.assertRaisesRegex(
                RuntimeError, "namespace changed"
            ):
                driver.dealias_cargo_scourge_output(target)

            target, primary, alias = fixture(parent, "target-ancestor-aba-fsync")
            real_fsync = driver.os.fsync
            fsync_calls = 0

            def fsync_during_target_ancestor_aba(descriptor):
                nonlocal fsync_calls
                fsync_calls += 1
                if fsync_calls != 2:
                    return real_fsync(descriptor)
                ancestor = target.parent
                moved = ancestor.with_name(f"{ancestor.name}-aba-away")
                os.rename(ancestor, moved)
                result = real_fsync(descriptor)
                os.rename(moved, ancestor)
                return result

            with mock.patch.object(
                driver.os, "fsync", side_effect=fsync_during_target_ancestor_aba
            ), self.assertRaisesRegex(
                RuntimeError, "namespace changed"
            ):
                driver.dealias_cargo_scourge_output(target)
            self.assertEqual(fsync_calls, 2)

            target, primary, alias = fixture(
                parent, "final-checkpoint-basename-swap"
            )
            real_chain_check = driver._held_absolute_parent_chain_is_current
            absolute_chain_checks = 0

            def swap_after_final_parent_chain(
                root_descriptor, components, held, snapshots
            ):
                nonlocal absolute_chain_checks
                result = real_chain_check(
                    root_descriptor, components, held, snapshots
                )
                if components == list(target.parts[1:-1]):
                    absolute_chain_checks += 1
                    if absolute_chain_checks == 10 and result:
                        os.rename(
                            target,
                            target.with_name("build-target-final-checkpoint-away"),
                        )
                        target.mkdir(mode=0o700)
                return result

            with mock.patch.object(
                driver,
                "_held_absolute_parent_chain_is_current",
                side_effect=swap_after_final_parent_chain,
            ), self.assertRaisesRegex(
                RuntimeError, "de-alias verification failed"
            ):
                driver.dealias_cargo_scourge_output(target)
            self.assertEqual(absolute_chain_checks, 10)

    def test_retained_v3_build_receipts_use_exact_historical_delays(self):
        script = Path(__file__).resolve().parent / "qualify-skeleton-process-monitor-native.py"
        spec = importlib.util.spec_from_file_location("bn6_frozen_dealias", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        self.assertTrue(driver._build_exit_succeeded(0))
        self.assertFalse(driver._build_exit_succeeded(False))
        evidence = Path("/home/bob/src/scourge/.maw/evidence")
        cases = (
            ("bn-6zcm", "v43", 250),
            ("bn-6zcm", "v45", 250),
            ("bn-2p9g", "v50", 1),
            ("bn-2p9g", "v51", 1),
            ("bn-2p9g", "v52", 1),
        )
        for bone, attempt, expected_delay in cases:
            artifacts = evidence / (
                f"{bone}-native-qualification-{attempt}.json.artifacts"
            )
            build_path = artifacts / "control/scourge-build.json"
            if not build_path.is_file() or not artifacts.is_dir():
                self.skipTest(f"exact retained {attempt} build is unavailable")
            receipt = json.loads(build_path.read_bytes())
            receipt_sha256 = driver.build_receipt_sha256(receipt)
            with self.subTest(attempt=attempt):
                self.assertEqual(receipt["schema"],
                                 "scourge.skeleton-scourge-build.v3")
                self.assertEqual(
                    driver._v3_build_trace_delay_milliseconds(
                        receipt, receipt_sha256
                    ),
                    expected_delay,
                )
                self.assertEqual(
                    receipt["exec_trace"]["delay_exit_milliseconds"],
                    expected_delay,
                )
                self.assertTrue(driver.verify_cargo_output_dealias(
                    artifacts / "build-target", receipt["cargo_output_dealias"]
                ))
                original_fstat_row = driver._fstat_row
                external_fstats = {
                    (row["identity_before"]["fstat"]["device"],
                     row["identity_before"]["fstat"]["inode"]):
                        row["identity_before"]["fstat"]
                    for row in receipt["external_executables"]
                    if row["class"] == "root-external"
                }

                def host_fstat(info):
                    return external_fstats.get(
                        (info.st_dev, info.st_ino), original_fstat_row(info)
                    )

                with mock.patch.object(
                    driver, "_tool_identity",
                    return_value=receipt["build_tracer"],
                ), mock.patch.object(driver, "_fstat_row", side_effect=host_fstat):
                    self.assertTrue(driver.verify_scourge_build(
                        artifacts, receipt, receipt_sha256
                    ))

                changed = json.loads(json.dumps(receipt))
                changed["exec_trace"]["delay_exit_milliseconds"] = (
                    1 if expected_delay == 250 else 250
                )
                self.assertIsNone(
                    driver._v3_build_trace_delay_milliseconds(
                        changed, receipt_sha256
                    )
                )
                changed = json.loads(json.dumps(receipt))
                changed["schema"] = "scourge.skeleton-scourge-build.v4"
                self.assertIsNone(
                    driver._v3_build_trace_delay_milliseconds(
                        changed, driver.build_receipt_sha256(changed)
                    )
                )
                wrong_identity = (
                    next(iter(driver.EXACT_RETAINED_V3_BUILD_TRACE_DELAYS))
                    if receipt_sha256
                    not in driver.EXACT_RETAINED_V3_BUILD_TRACE_DELAYS
                    else "0" * 64
                )
                self.assertIsNone(
                    driver._v3_build_trace_delay_milliseconds(
                        receipt, wrong_identity
                    )
                )
                changed = json.loads(json.dumps(receipt))
                changed["unrecognized_extra_field"] = "not-a-retained-receipt"
                changed_sha256 = driver.build_receipt_sha256(changed)
                self.assertIsNone(
                    driver._v3_build_trace_delay_milliseconds(
                        changed, changed_sha256
                    )
                )
                changed = json.loads(json.dumps(receipt))
                changed["build_log"]["exit_code"] = False
                changed_sha256 = driver.build_receipt_sha256(changed)
                self.assertIsNone(
                    driver._v3_build_trace_delay_milliseconds(
                        changed, changed_sha256
                    )
                )

                toolchain_manifest = json.loads(
                    (artifacts / receipt["toolchain"]["manifest"]["path"])
                    .read_bytes()
                )
                private_rows = driver._tree_manifest(
                    artifacts / "build-toolchain"
                )
                self.assertTrue(driver._verify_retained_toolchain_contract(
                    artifacts, receipt["toolchain"], toolchain_manifest,
                    private_rows,
                ))
                if attempt == "v52":
                    mutations = []
                    changed_toolchain = json.loads(json.dumps(receipt["toolchain"]))
                    changed_toolchain["source"] = "another-toolchain"
                    mutations.append(("source", changed_toolchain,
                                      toolchain_manifest))
                    changed_toolchain = json.loads(json.dumps(receipt["toolchain"]))
                    changed_toolchain["source_file_count"] = True
                    mutations.append(("source-file-count", changed_toolchain,
                                      toolchain_manifest))
                    changed_toolchain = json.loads(json.dumps(receipt["toolchain"]))
                    changed_toolchain["versions"]["cargo"]["stdout"] += "drift"
                    mutations.append(("version", changed_toolchain,
                                      toolchain_manifest))
                    changed_manifest = json.loads(json.dumps(toolchain_manifest))
                    first_file = next(
                        row for row in changed_manifest["source"]
                        if row["kind"] == "file"
                    )
                    first_file["mode"] = (
                        "0644" if first_file["mode"] != "0644" else "0755"
                    )
                    mutations.append(("source-transform", receipt["toolchain"],
                                      changed_manifest))
                    for name, toolchain, manifest in mutations:
                        with self.subTest(toolchain_mutation=name):
                            self.assertFalse(
                                driver._verify_retained_toolchain_contract(
                                    artifacts, toolchain, manifest, private_rows
                                )
                            )

    def test_stable_monitor_pin_excludes_per_attempt_launch_values(self):
        first = self.fixture.config
        second_argv = list(self.fixture.podman_argv)
        second_argv[second_argv.index("trial")] = "trial-two"
        second = replace(
            first,
            podman_argv_sha256=monitor.podman_argv_digest(second_argv),
            worker_environment=monitor.worker_environment_rows(
                native_boundary_environment(proxy_port=19080)
            ),
        )
        self.assertEqual(first.stable(), second.stable())
        first_launch = monitor.freeze_launch(first, "a" * 64, b"first prompt\n")
        second_launch = monitor.freeze_launch(second, "a" * 64, b"second prompt\n")
        self.assertNotEqual(first_launch["launch_sha256"], second_launch["launch_sha256"])
        self.assertNotEqual(first_launch["podman_argv_sha256"], second_launch["podman_argv_sha256"])
        self.assertNotEqual(first_launch["prompt_sha256"], second_launch["prompt_sha256"])

    def test_two_socket_supervisor_lineage_is_exact_and_separate(self):
        environment = monitor.worker_environment_rows(
            native_boundary_environment(proxy_port=19080)
        )
        supervisor = monitor.SupervisorPin(
            Fixture.HELPER,
            self.fixture.config.pins[Fixture.HELPER].sha256,
            (
                Fixture.HELPER,
                "--self-sha256", self.fixture.config.pins[Fixture.HELPER].sha256,
                "--codex-sha256", self.fixture.config.pins[Fixture.CODEX].sha256,
                "--", Fixture.CODEX,
            ),
            (Fixture.CODEX,),
            19080,
        )
        config = replace(
            self.fixture.config,
            worker_environment=environment,
            supervisor=supervisor,
        )
        trace = self.fixture.trace.decode().replace(
            clone(100, 1.1, 200) + execve(200, 1.2, Fixture.CODEX, [Fixture.CODEX]),
            clone(100, 1.05, 150)
            + execve(150, 1.1, Fixture.HELPER, list(supervisor.argv))
            + clone(150, 1.15, 200)
            + execve(200, 1.2, Fixture.CODEX, [Fixture.CODEX]),
        ).replace(
            exited(100, 2.6, 0),
            exited(150, 2.55, 0) + exited(100, 2.6, 0),
        ).encode()
        value, _outputs = monitor.project_trace(
            monitor.parse_trace(trace), self.fixture.raw, config,
            attempt_id="attempt-1", assignment_sha256="a" * 64,
            monitor_sha256="b" * 64, launch_sha256="c" * 64,
            prompt_sha256="d" * 64, prompt_size_bytes=1,
            raw_trace_sha256=hashlib.sha256(trace).hexdigest(),
        )
        self.assertEqual(value["infrastructure"]["mode"], "two-socket-supervisor")
        rows = value["infrastructure"]["executions"]
        self.assertEqual(
            [(row["infrastructure_role"], row["process_id"], row["parent_process_id"])
             for row in rows],
            [("supervisor", 150, 100), ("codex", 200, 150)],
        )
        self.assertEqual(value["infrastructure"]["forwarding"]["proxy"], {
            "port": 19080, "socket": "/gateway/proxy.sock",
        })
        extra = trace.decode().replace(
            execve(200, 1.2, Fixture.CODEX, [Fixture.CODEX]),
            clone(150, 1.16, 151) + execve(151, 1.17, Fixture.HELPER, [Fixture.HELPER, "extra"])
            + exited(151, 1.18, 0) + execve(200, 1.2, Fixture.CODEX, [Fixture.CODEX]),
        ).encode()
        with self.assertRaisesRegex(monitor.MonitorError, "supervisor-child"):
            monitor.project_trace(
                monitor.parse_trace(extra), self.fixture.raw, config,
                attempt_id="attempt-1", assignment_sha256="a" * 64,
                monitor_sha256="b" * 64, launch_sha256="c" * 64,
                prompt_sha256="d" * 64, prompt_size_bytes=1,
                raw_trace_sha256=hashlib.sha256(extra).hexdigest(),
            )

    def test_protected_supervisor_lifecycle_is_exact_ordered_and_fail_closed(self):
        preparation_pin = monitor.ExecutablePin(
            Fixture.PREPARATION_TEAPOT,
            monitor.PREPARATION_TEAPOT_SHA256,
            "read-only-mount",
        )
        environment = monitor.worker_environment_rows(
            native_boundary_environment(proxy_port=19080)
        )
        base_entrypoint = self.fixture.podman_argv.index("--entrypoint")
        base_image = base_entrypoint + 2
        codex_argv = (
            Fixture.CODEX, *self.fixture.podman_argv[base_image + 1:]
        )
        supervisor = monitor.SupervisorPin(
            Fixture.HELPER,
            self.fixture.config.pins[Fixture.HELPER].sha256,
            (
                Fixture.HELPER,
                "--self-sha256", self.fixture.config.pins[Fixture.HELPER].sha256,
                "--codex-sha256", self.fixture.config.pins[Fixture.CODEX].sha256,
                "--protected-demo",
                "--scourge-sha256", self.fixture.config.pins[Fixture.SCOURGE].sha256,
                "--teapot-sha256", monitor.PREPARATION_TEAPOT_SHA256,
                "--investigation-sha256",
                self.fixture.config.pins[Fixture.INVESTIGATION].sha256,
                "--", *codex_argv,
            ),
            codex_argv,
            19080,
        )
        protected_argv = list(self.fixture.podman_argv)
        environment_start = protected_argv.index("--env")
        entrypoint_index = protected_argv.index("--entrypoint")
        environment_words = []
        for name, value in environment:
            environment_words.extend(("--env", f"{name}={value}"))
        protected_argv[environment_start:entrypoint_index] = environment_words
        entrypoint_index = protected_argv.index("--entrypoint")
        protected_argv[entrypoint_index + 1] = Fixture.HELPER
        image_index = entrypoint_index + 2
        protected_argv[image_index + 1:] = list(supervisor.argv[1:])
        hostname_index = protected_argv.index("--hostname=scourge-worker")
        protected_argv.insert(hostname_index + 1, "--preserve-fd=9")
        config = replace(
            self.fixture.config,
            executables=(*self.fixture.config.executables, preparation_pin),
            podman_argv_sha256=monitor.podman_argv_digest(protected_argv),
            worker_environment=environment,
            supervisor=supervisor,
            protected_root=monitor.ProtectedRootPin(
                71, 72, os.geteuid(), os.getegid(), 0o700
            ),
            preparation_teapot_path=Fixture.PREPARATION_TEAPOT,
            preparation_teapot_sha256=monitor.PREPARATION_TEAPOT_SHA256,
            preparation_root=Fixture.PREPARATION_ROOT,
        )
        monitor.validate_podman_argv(protected_argv, config)
        launch = monitor.freeze_launch(
            config, "b" * 64, b"protected prompt\n",
            attempt_id="attempt-protected", assignment_sha256="a" * 64,
        )
        self.assertEqual(
            launch["protected_root_binding"]["identity"],
            config.protected_root.json(),
        )
        self.assertNotIn("path", launch["protected_root_binding"]["identity"])
        with self.assertRaisesRegex(monitor.MonitorError, "unbound-protected-root-launch"):
            monitor.freeze_launch(config, "b" * 64, b"protected prompt\n")
        start_argv = [
            Fixture.SCOURGE, "--format", "json", "demo", "/workspace/demo",
            "--teapot", Fixture.PREPARATION_TEAPOT,
            "--investigation", Fixture.INVESTIGATION,
            "--managed-guide", "false", "--evaluator-owned",
        ]
        stop_argv = [
            Fixture.SCOURGE, "--format", "json", "demo", "--stop",
            "--evaluator-owned", "--", "/workspace/demo",
        ]
        project = "/runtime/state/scourge/demo-private/project"
        pass_path = "/runtime/state/scourge/demo-private/demo.pass.toml"
        engine_argv = [
            Fixture.STAGED_TEAPOT, "--project", project, "--json", "proxy", "start",
            "--listen", "127.0.0.1:0", "--lock-policy", "--pass", pass_path,
        ]
        engine_stop_argv = [
            Fixture.STAGED_TEAPOT, "--project", project, "--json", "proxy", "stop",
        ]
        engine = {
            "build": "0.1.0",
            "control_socket": (
                "/tmp/scourge-demo-Ab12z9/teapot/"
                "0123456789abcdef0123456789abcdef/control.sock"
            ),
            "enforced": False,
            "instance": "fedcba9876543210fedcba9876543210",
            "listener": "127.0.0.1:19001",
            "mode": "regular",
            "pass": pass_path,
            "pid": 91,
            "policy_locked": True,
            "project": project,
            "project_id": "0123456789abcdef0123456789abcdef",
            "started_at": "2026-11-26T12:34:56.123456789Z",
        }
        engine_started = json.dumps(engine, separators=(",", ":")).encode() + b"\n"
        engine_settled = json.dumps({
            "advice": [],
            "proxy": {
                "engine": engine,
                "state": "stopped",
                "stopped": {
                    "capture_error": None,
                    "control_error": None,
                    "lines": [],
                    "quiescent": True,
                    "self_stop": None,
                },
            },
        }, separators=(",", ":")).encode() + b"\n"
        engine_stopped = json.dumps({
            "advice": [],
            "proxy": {
                "instance": engine["instance"],
                "pid": engine["pid"],
                "stopped": True,
                "was_running": True,
            },
        }, separators=(",", ":")).encode() + b"\n"
        start_output = json.dumps({
            "result": "demo-ready",
            "error": None,
            "demo": {"stop_argv": [
                "scourge", "--format", "json", "demo", "--stop",
                "--evaluator-owned", "--", "/workspace/demo",
            ]},
        }, separators=(",", ":")).encode() + b"\n"
        stop_output = json.dumps({
            "result": "demo-stopped", "error": None,
        }, separators=(",", ":")).encode() + b"\n"
        raw = native("session-protected", [])
        trace_text = "".join([
            execve(100, 1.0, "/usr/bin/podman", ["podman"]),
            clone(100, 1.01, 150), execve(150, 1.02, Fixture.HELPER, list(supervisor.argv)),
            clone(150, 1.1, 160), execve(160, 1.11, Fixture.SCOURGE, start_argv),
            clone_namespaced(160, 1.2, 9, 170),
            execve(170, 1.21, Fixture.SCOURGE, [Fixture.SCOURGE, "--_scourge-demo-fixture"]),
            clone_namespaced(170, 1.3, 66, 180),
            execve(180, 1.31, Fixture.STAGED_TEAPOT, engine_argv),
            write(180, 1.32, engine_started),
            write(160, 1.5, start_output), exited(160, 1.51, 0),
            delivered_signal(
                150, 1.52, "SIGCHLD", code="CLD_EXITED", sender=160, status=0
            ),
            clone(150, 2.0, 200), execve(200, 2.01, Fixture.CODEX, list(codex_argv)),
            write(200, 2.2, raw), exited(200, 2.3, 0),
            delivered_signal(
                150, 2.31, "SIGCHLD", code="CLD_EXITED", sender=200, status=0
            ),
            clone(150, 2.4, 161), execve(161, 2.41, Fixture.SCOURGE, stop_argv),
            clone(170, 2.5, 190), execve(190, 2.51, Fixture.STAGED_TEAPOT, engine_stop_argv),
            write(180, 2.55, engine_settled), write(190, 2.56, engine_stopped),
            exited(180, 2.57, 0), exited(190, 2.58, 0),
            exit_group(170, 2.59, 0), exited(170, 2.6, 0),
            delivered_signal(
                150, 2.61, "SIGCHLD", code="CLD_EXITED", sender=170, status=0
            ),
            write(161, 2.65, stop_output), exit_group(161, 2.655, 0),
            exited(161, 2.66, 0),
            delivered_signal(
                150, 2.67, "SIGCHLD", code="CLD_EXITED", sender=161, status=0
            ),
            exited(150, 2.7, 0), exited(100, 2.8, 0),
        ])
        snapshots = [
            self.fixture.snapshot(
                pid, monitor.PREPARATION_TEAPOT_SHA256,
                target=Fixture.STAGED_TEAPOT,
                process_start_ticks=pid * 10,
            )
            for pid in (180, 190)
        ]
        snapshots.extend((
            self.fixture.snapshot(
                150, config.pins[Fixture.HELPER].sha256,
                target=Fixture.HELPER, mode=0o755,
            ),
            self.fixture.snapshot(
                160, config.pins[Fixture.SCOURGE].sha256,
                target=Fixture.SCOURGE, mode=0o755,
            ),
            self.fixture.snapshot(
                170, config.pins[Fixture.SCOURGE].sha256,
                target=Fixture.SCOURGE, mode=0o755,
                process_start_ticks=1700,
            ),
            self.fixture.snapshot(
                200, config.pins[Fixture.CODEX].sha256,
                target=Fixture.CODEX, mode=0o755,
            ),
        ))

        def project(candidate):
            encoded = candidate.encode()
            return monitor.project_trace(
                monitor.parse_trace(encoded), raw, config,
                attempt_id="attempt-protected", assignment_sha256="a" * 64,
                monitor_sha256="b" * 64, launch_sha256="c" * 64,
                prompt_sha256="d" * 64, prompt_size_bytes=1,
                raw_trace_sha256=hashlib.sha256(encoded).hexdigest(),
                exec_snapshots=snapshots,
            )

        value, outputs = project(trace_text)
        lifecycle = value["infrastructure"]["protected_demo"]
        self.assertEqual(value["infrastructure"]["mode"], "protected-demo-supervisor")
        self.assertEqual(lifecycle["order"], ["demo-start", "codex", "demo-stop"])
        self.assertEqual(
            (lifecycle["start_process_id"], lifecycle["fixture_process_id"],
             lifecycle["codex_process_id"], lifecycle["stop_process_id"]),
            (160, 170, 200, 161),
        )
        self.assertTrue(lifecycle["fixture_engine_quiescent"])
        self.assertEqual(lifecycle["fixture_identity"], {
            "host_process_id": 170,
            "container_namespace_process_id": 9,
            "process_start_ticks": 1700,
        })
        self.assertEqual(lifecycle["engine"]["start_identity"], {
            "host_process_id": 180,
            "container_namespace_process_id": 66,
            "process_start_ticks": 1800,
        })
        self.assertEqual(
            lifecycle["termination_causality"]["fixture_exit_group"],
            {"timestamp": 2.59, "code": 0, "exec_epoch": 1},
        )
        self.assertEqual(
            lifecycle["termination_causality"]["stop_exit_group"],
            {"timestamp": 2.655, "code": 0, "exec_epoch": 1},
        )
        self.assertFalse(
            lifecycle["termination_causality"][
                "final_marker_notification_inversion"
            ]
        )
        self.assertEqual(outputs.scourge, {160: start_output, 161: stop_output})

        original_settlement = "".join((
            exited(180, 2.57, 0), exited(190, 2.58, 0),
            exit_group(170, 2.59, 0), exited(170, 2.6, 0),
            delivered_signal(
                150, 2.61, "SIGCHLD", code="CLD_EXITED", sender=170, status=0
            ),
            write(161, 2.65, stop_output), exit_group(161, 2.655, 0),
            exited(161, 2.66, 0),
            delivered_signal(
                150, 2.67, "SIGCHLD", code="CLD_EXITED", sender=161, status=0
            ),
        ))

        def stop_before_fixture_request(success_stamp: float) -> str:
            # The native v63 order: the acknowledged stop is printed, then
            # both leaders request exit. Their final markers may also invert.
            events = [
                (2.57, exited(180, 2.57, 0)),
                (2.58, exited(190, 2.58, 0)),
                (success_stamp, write(161, success_stamp, stop_output)),
                (2.586, exit_group(161, 2.586, 0)),
                (2.59, exit_group(170, 2.59, 0)),
                (2.6, exited(161, 2.6, 0)),
                (2.601, delivered_signal(
                    150, 2.601, "SIGCHLD", code="CLD_EXITED",
                    sender=161, status=0,
                )),
                (2.665, exited(170, 2.665, 0)),
                (2.666, delivered_signal(
                    150, 2.666, "SIGCHLD", code="CLD_EXITED",
                    sender=170, status=0,
                )),
            ]
            return trace_text.replace(
                original_settlement,
                "".join(event for _stamp, event in sorted(events)),
            )

        self.assertEqual(trace_text.count(original_settlement), 1)
        v63_order = stop_before_fixture_request(2.585)
        v63_value, _ = project(v63_order)
        v63_causality = v63_value["infrastructure"]["protected_demo"][
            "termination_causality"
        ]
        self.assertLess(
            v63_causality["stop_success_stdout_first_timestamp"],
            v63_causality["fixture_exit_group"]["timestamp"],
        )
        self.assertTrue(v63_causality["final_marker_notification_inversion"])

        # Success before the stop engine's final marker still refuses.
        with self.assertRaisesRegex(
            monitor.MonitorError, "protected-stop-success-causality"
        ):
            project(stop_before_fixture_request(2.575))

        inverted = trace_text.replace(
            exited(170, 2.6, 0), exited(170, 2.665, 0)
        ).replace(
            delivered_signal(
                150, 2.61, "SIGCHLD", code="CLD_EXITED", sender=170,
                status=0,
            ),
            delivered_signal(
                150, 2.666, "SIGCHLD", code="CLD_EXITED", sender=170,
                status=0,
            ),
        )
        inverted_value, _ = project(inverted)
        inverted_causality = inverted_value["infrastructure"][
            "protected_demo"
        ]["termination_causality"]
        self.assertTrue(inverted_causality["final_marker_notification_inversion"])
        self.assertEqual(
            inverted_causality["final_marker_notification_order"],
            ["stop", "fixture"],
        )

        wrong_start = list(start_argv)
        wrong_start[wrong_start.index("false")] = "true"
        missing_stop = trace_text
        for event in (
            clone(150, 2.4, 161),
            execve(161, 2.41, Fixture.SCOURGE, stop_argv),
            write(161, 2.65, stop_output),
            exited(161, 2.66, 0),
        ):
            missing_stop = missing_stop.replace(event, "")
        fake_stop = trace_text
        for event in (
            write(180, 2.55, engine_settled),
            write(190, 2.56, engine_stopped),
            exited(180, 2.57, 0),
            exited(190, 2.58, 0),
            exited(170, 2.6, 0),
        ):
            fake_stop = fake_stop.replace(event, "")
        wrong_receipt_argv = json.loads(start_output)
        wrong_receipt_argv["demo"]["stop_argv"].remove("--format")
        wrong_receipt_output = json.dumps(
            wrong_receipt_argv, separators=(",", ":")
        ).encode() + b"\n"
        adversarial = {
            "wrong-start-argv": trace_text.replace(
                execve(160, 1.11, Fixture.SCOURGE, start_argv),
                execve(160, 1.11, Fixture.SCOURGE, wrong_start),
            ),
            "missing-stop": missing_stop,
            "early-stop": trace_text.replace(
                clone(150, 2.4, 161), clone(150, 2.2, 161)
            ),
            "fake-stop-original-live": fake_stop,
            "extra-supervisor-child": trace_text.replace(
                clone(150, 2.4, 161),
                clone(150, 2.35, 162)
                + execve(162, 2.36, Fixture.HELPER, [Fixture.HELPER, "extra"])
                + exited(162, 2.37, 0)
                + clone(150, 2.4, 161),
            ),
            "missing-fixture-exit-group": trace_text.replace(
                exit_group(170, 2.59, 0), ""
            ),
            "missing-stop-exit-group": trace_text.replace(
                exit_group(161, 2.655, 0), ""
            ),
            "duplicate-fixture-exit-group": trace_text.replace(
                exit_group(170, 2.59, 0),
                exit_group(170, 2.59, 0) + exit_group(170, 2.591, 0),
            ),
            "nonzero-fixture-exit-group": trace_text.replace(
                exit_group(170, 2.59, 0), exit_group(170, 2.59, 1)
            ).replace(exited(170, 2.6, 0), exited(170, 2.6, 1)),
            "wrong-epoch-fixture-exit-group": trace_text.replace(
                execve(
                    170, 1.21, Fixture.SCOURGE,
                    [Fixture.SCOURGE, "--_scourge-demo-fixture"],
                ),
                execve(170, 1.205, Fixture.SHELL, [Fixture.SHELL, "-c", "true"])
                + execve(
                    170, 1.21, Fixture.SCOURGE,
                    [Fixture.SCOURGE, "--_scourge-demo-fixture"],
                ),
            ),
            "stop-success-after-stop-request": trace_text.replace(
                write(161, 2.65, stop_output), write(161, 2.656, stop_output)
            ),
            "engine-final-after-fixture-request": trace_text.replace(
                exited(180, 2.57, 0), exited(180, 2.595, 0)
            ),
            "fixture-post-request-activity": trace_text.replace(
                exit_group(170, 2.59, 0),
                exit_group(170, 2.59, 0) + write(170, 2.595, b"late", fd=7),
            ),
            "fixture-final-after-supervisor": trace_text.replace(
                exited(150, 2.7, 0), exited(150, 2.595, 0)
            ),
            "mutated-start-stop-argv-receipt": trace_text.replace(
                write(160, 1.5, start_output),
                write(160, 1.5, wrong_receipt_output),
            ),
            "namespace-pid-collision": trace_text.replace(
                clone_namespaced(170, 1.3, 66, 180),
                clone_namespaced(170, 1.3, 9, 180),
            ),
        }
        for label, candidate in adversarial.items():
            with self.subTest(label=label), self.assertRaises(monitor.MonitorError):
                project(candidate)

    def test_pwritev_resource_limits_and_hex_canaries_fail_closed(self):
        for syscall in ("pwritev", "pwritev2"):
            trace = self.fixture.trace.decode().replace(
                write(300, 2.2, b"direct\n"),
                line(300, 2.2, f'{syscall}(1, [{{iov_base={hx(b"direct\\n")}, iov_len=7}}], 1, 0) = 7'),
            ).encode()
            with self.subTest(syscall=syscall):
                with self.assertRaisesRegex(monitor.MonitorError, "unsupported-stdout"):
                    self.fixture.project(trace)
        canary = b"secret-canary"
        monitor.assert_canaries_absent(b"ordinary", [canary], "test")
        for exposed in (canary, b"".join(f"\\x{byte:02x}".encode() for byte in canary)):
            with self.assertRaisesRegex(monitor.MonitorError, "canary-exposure"):
                monitor.assert_canaries_absent(b"prefix" + exposed + b"suffix", [canary], "test")
        with tempfile.TemporaryFile() as output:
            errors = []
            with mock.patch.object(monitor.os, "killpg") as kill:
                monitor._capture_stream(io.BytesIO(b"abcdefgh"), output.fileno(), 4, 123, "raw", errors)
            self.assertEqual(errors, ["raw-size-limit"])
            output.seek(0)
            self.assertEqual(output.read(), b"abcd")
            kill.assert_called_once_with(123, monitor.signal.SIGKILL)
        stop = threading.Event()
        oversized = mock.Mock()
        oversized.stat.return_value.st_size = monitor.MAX_TRACE_OVERSHOOT + 100
        errors = []
        with mock.patch.object(monitor.os, "killpg") as kill:
            monitor._watch_exec_snapshots(321, stop, [], errors, oversized, 1)
        self.assertEqual(errors, ["trace-size-limit"])
        kill.assert_called_once_with(321, monitor.signal.SIGKILL)

    def test_cleanup_never_removes_unowned_or_mismatched_container(self):
        launch = monitor.PodmanLaunch(
            "trial", Path("/tmp/control/trial.cid"), "a" * 64,
            Fixture.CODEX, (), ("-",),
        )
        environment = monitor.monitor_environment({})
        with mock.patch.object(monitor, "_container_absent", return_value=False), \
                mock.patch.object(monitor, "_podman_control") as control:
            self.assertFalse(monitor._remove_owned_container(
                self.fixture.config, launch, None, environment
            ))
            control.assert_not_called()
        cid = "b" * 64
        with mock.patch.object(monitor, "_container_absent", return_value=False), \
                mock.patch.object(monitor, "_podman_query", return_value=(0, f"{cid}\nother\n".encode())), \
                mock.patch.object(monitor, "_podman_control") as control:
            with self.assertRaisesRegex(monitor.MonitorError, "container-identity"):
                monitor._remove_owned_container(self.fixture.config, launch, cid, environment)
            control.assert_not_called()
        with mock.patch.object(monitor, "_container_absent", side_effect=[False, True, True]), \
                mock.patch.object(monitor, "_podman_query", return_value=(0, f"{cid}\ntrial\n".encode())), \
                mock.patch.object(monitor, "_podman_control", return_value=0) as control:
            self.assertTrue(monitor._remove_owned_container(
                self.fixture.config, launch, cid, environment
            ))
            control.assert_called_once_with(
                self.fixture.config, ["rm", "--force", cid], environment
            )

    def test_outer_monitor_cleanup_gives_supervisor_term_grace_before_kill(self):
        graceful = mock.Mock(pid=4100)
        graceful.poll.return_value = None
        graceful.wait.return_value = 0
        with mock.patch.object(monitor.os, "killpg") as kill:
            self.assertFalse(monitor._terminate_monitored_process(graceful))
        kill.assert_called_once_with(4100, monitor.signal.SIGTERM)
        graceful.wait.assert_called_once_with(timeout=45)

        stubborn = mock.Mock(pid=4200)
        stubborn.poll.return_value = None
        stubborn.wait.side_effect = [
            subprocess.TimeoutExpired("monitor", 45),
            0,
        ]
        with mock.patch.object(monitor.os, "killpg") as kill:
            self.assertTrue(monitor._terminate_monitored_process(stubborn))
        self.assertEqual(
            kill.call_args_list,
            [
                mock.call(4200, monitor.signal.SIGTERM),
                mock.call(4200, monitor.signal.SIGKILL),
            ],
        )
        self.assertEqual(
            stubborn.wait.call_args_list,
            [mock.call(timeout=45), mock.call()],
        )


def stat_mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


if __name__ == "__main__":
    unittest.main()

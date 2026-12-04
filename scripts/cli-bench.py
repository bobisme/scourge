#!/usr/bin/env python3
"""CLI latency and write-ahead-log benchmark (M2.9.2, plan §9.1, evaluation §12).

Evaluation §12 sets the budgets: warm `scourge`, `show` and `next` under
300 ms p95 with 10,000 leads and 50,000 evidence links, and a local mutation
through durable commit under 200 ms p95 including all flushes, on the named
storage profile. It then asks for the same benchmark with a slow snapshot
export and concurrent metadata writes, recording p95 and worst latency, peak
memory, the WAL high-water mark and recovery after the reader exits.

The run:

  1. `scourge init` binds a workspace to the development fixture's engagement
     in the given directory, which must not be tmpfs.
  2. `cli_bench_driver seed` adds the leads through the store calls of
     `lead add`, `lead set` and `lead defer` (see that file for the shapes).
  3. For each repeat, three phases, every operation a fresh release-build
     process timed from spawn to exit:
       quiet   entry (bare `scourge`), `show` (summary and full), `next`,
               and a mutation (`lead add` or `lead set`, alternating).
       pinned  the same, while `cli_bench_driver hold` keeps one read
               snapshot open for --hold-seconds and a second writer commits
               `lead add`/`lead set` in a loop; it continues for
               --recovery-seconds after the reader exits.
       export  the same with `cli_bench_driver export`: the rows are copied in
               one short snapshot and the slow part runs after it (§9.1).
     A sampler reads the size of `state.sqlite3-wal` and the frame counters in
     the `-shm` wal-index header every 10 ms. `--phases contention` (not run
     by default) is a diagnosis: mutations alone, then beside a back-to-back
     loop of `next`, `show` or another writer.
  4. One JSON result holds the manifest (workload, reader and writer counts,
     input sizes, budgets, machine, storage profile, load) and the results.

Usage:
  scripts/cli-bench.py --scourge BIN --driver BIN --dir DIR --out FILE.json
  scripts/cli-bench.py --self-test
"""

import argparse
import hashlib
import json
import math
import os
import platform
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGAGEMENT = ROOT / "fixtures/target/schema-examples/engagement.toml"
SCHEMA = "scourge.cli-bench.v1"
BUDGETS_MS = {"entry": 300, "show": 300, "next": 300, "mutation": 200}
OPERATIONS = ("entry", "show", "show_full", "next", "mutation")
PHASES = ("quiet", "pinned", "export", "contention")
DEFAULT_PHASES = ("quiet", "pinned", "export")


class BenchError(Exception):
    pass


# ---------------------------------------------------------------- statistics

def percentile(values, fraction):
    """Nearest-rank percentile: the smallest value with at least `fraction`
    of the samples at or below it."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(fraction * len(ordered) - 1e-9))
    return ordered[min(rank, len(ordered)) - 1]


def summarize(samples):
    """Latency summary in milliseconds for a list of sample dicts."""
    ok = [s["ms"] for s in samples if s["ok"]]
    every = [s["ms"] for s in samples]
    return {
        # Time to a response whatever its outcome, refusals included.
        "p95_all_ms": round(percentile(every, 0.95), 1) if every else None,
        "worst_all_ms": round(max(every), 1) if every else None,
        "n": len(samples),
        "failures": sum(1 for s in samples if not s["ok"]),
        "p50_ms": round(percentile(ok, 0.50), 1) if ok else None,
        "p95_ms": round(percentile(ok, 0.95), 1) if ok else None,
        "worst_ms": round(max(ok), 1) if ok else None,
        "mean_ms": round(sum(ok) / len(ok), 1) if ok else None,
        "peak_rss_kib": max((s["rss_kib"] for s in samples if s["rss_kib"]), default=None),
    }


def verdict(summary, budget):
    if summary["p95_ms"] is None or summary["failures"]:
        return False
    return summary["p95_ms"] < budget


# ---------------------------------------------------------------- the WAL

def wal_index(shm_bytes):
    """(mxFrame, nBackfill) from a SQLite wal-index header, or None.

    The header is two 48-byte copies of WalIndexHdr (mxFrame at offset 16)
    followed by WalCkptInfo (nBackfill at offset 96), in native byte order.
    """
    if len(shm_bytes) < 100:
        return None
    first, second = shm_bytes[0:48], shm_bytes[48:96]
    if first != second:
        return None  # a writer is mid-update; the sample is skipped
    (mx_frame,) = struct.unpack_from("=I", shm_bytes, 16)
    (backfill,) = struct.unpack_from("=I", shm_bytes, 96)
    return mx_frame, backfill


class WalSampler(threading.Thread):
    def __init__(self, store, interval=0.01):
        super().__init__(daemon=True)
        self.wal = Path(str(store) + "-wal")
        self.shm = Path(str(store) + "-shm")
        self.interval = interval
        self.samples = []
        self.halt = threading.Event()

    def run(self):
        while not self.halt.is_set():
            self.samples.append(self.sample())
            self.halt.wait(self.interval)

    def sample(self):
        now = time.monotonic()
        try:
            size = self.wal.stat().st_size
        except FileNotFoundError:
            size = 0
        try:
            with self.shm.open("rb") as handle:
                index = wal_index(handle.read(136))
        except FileNotFoundError:
            index = None
        return {"t": now, "bytes": size,
                "frames": index[0] if index else None,
                "backfill": index[1] if index else None}

    def stop(self):
        self.halt.set()
        self.join()


def wal_report(samples, start, released=None):
    """High-water marks over the phase and, if a reader released, recovery."""
    frames = [s["frames"] for s in samples if s["frames"] is not None]
    report = {
        "high_water_bytes": max((s["bytes"] for s in samples), default=0),
        "high_water_frames": max(frames, default=0),
        "start_bytes": samples[0]["bytes"] if samples else 0,
        "end_bytes": samples[-1]["bytes"] if samples else 0,
        "end_frames": frames[-1] if frames else None,
        "samples": len(samples),
    }
    if released is not None:
        before = [s for s in samples if s["t"] <= released]
        after = [s for s in samples if s["t"] > released and s["frames"] is not None]
        at_release = next((s for s in reversed(before) if s["frames"] is not None), None)
        report["frames_at_release"] = at_release["frames"] if at_release else None
        report["bytes_at_release"] = before[-1]["bytes"] if before else None
        # Recovered: the log was fully copied back into the database (every
        # frame backfilled) or restarted from its beginning (fewer frames than
        # the reader pinned).
        recovered = next(
            (s for s in after
             if (s["backfill"] == s["frames"] and s["frames"] is not None)
             or (at_release and s["frames"] < at_release["frames"])),
            None,
        )
        report["recovered_after_s"] = (
            round(recovered["t"] - released, 3) if recovered else None)
        report["max_frames_after_recovery"] = max(
            (s["frames"] for s in after if recovered and s["t"] >= recovered["t"]),
            default=None)
    # A coarse timeline for the record: one point per half second.
    timeline, last = [], None
    for s in samples:
        if last is None or s["t"] - last >= 0.5:
            timeline.append([round(s["t"] - start, 2), s["bytes"], s["frames"], s["backfill"]])
            last = s["t"]
    report["timeline"] = {"columns": ["t_s", "wal_bytes", "frames", "backfilled"],
                          "points": timeline}
    return report


# ---------------------------------------------------------------- processes

TIME = Path("/usr/bin/time")


def peak_rss_command(argv, rss_file):
    """Wrap argv in GNU time so the child's peak RSS is its own. A child
    forked from this Python process inherits the parent's RSS high-water mark
    in ru_maxrss across exec, which would hide the CLI's real figure."""
    return [str(TIME), "-f", "%M", "-o", str(rss_file), *argv]


def read_rss(rss_file):
    try:
        return int(Path(rss_file).read_text().split()[-1])
    except (OSError, ValueError, IndexError):
        return None


class Cli:
    def __init__(self, binary, workspace, state):
        self.binary = str(binary)
        self.workspace = workspace
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("SCOURGE_", "XDG_", "FORMAT"))}
        self.env.update({"XDG_STATE_HOME": str(state), "FORMAT": "json",
                         "AGENT": "cli-bench", "NO_COLOR": "1"})

    def timed(self, argv):
        """Run one command from the workspace directory. Returns the sample
        and the parsed response."""
        with tempfile.TemporaryFile() as out, tempfile.NamedTemporaryFile() as rss:
            started = time.perf_counter()
            proc = subprocess.Popen(peak_rss_command([self.binary, *argv], rss.name),
                                    cwd=self.workspace, env=self.env,
                                    stdout=out, stderr=subprocess.DEVNULL,
                                    stdin=subprocess.DEVNULL)
            _, status, _ = os.wait4(proc.pid, 0)
            elapsed = (time.perf_counter() - started) * 1000
            proc.returncode = os.waitstatus_to_exitcode(status)
            out.seek(0)
            body = out.read()
            rss_kib = read_rss(rss.name)
        try:
            response = json.loads(body)
        except ValueError:
            response = None
        ok = proc.returncode == 0 and bool(response and response.get("ok"))
        code = None
        if not ok:
            code = ((response or {}).get("error") or {}).get("code") or f"exit {proc.returncode}"
        return {"ms": elapsed, "ok": ok, "rss_kib": rss_kib, "code": code}, response


class Workload:
    def __init__(self, cli, leads):
        self.cli = cli
        self.leads = leads
        self.turn = 0

    def argv(self, operation):
        self.turn += 1
        lead = self.leads[self.turn % len(self.leads)]
        if operation == "entry":
            return []
        if operation == "show":
            return ["show", lead]
        if operation == "show_full":
            return ["show", lead, "--depth", "full"]
        if operation == "next":
            return ["next"]
        if operation == "mutation":
            if self.turn % 2:
                return ["lead", "add", f"benchmark mutation {self.turn}"]
            return ["lead", "set", lead, "--text", f"benchmark revision {self.turn}",
                    "--reason", "benchmark"]
        raise BenchError(operation)

    def run(self, operation):
        argv = self.argv(operation)
        sample, _ = self.cli.timed(argv)
        sample["op"] = operation
        sample["kind"] = argv[1] if operation == "mutation" else operation
        sample["t"] = time.monotonic()
        return sample


def drive_reader(driver, mode, workspace, state, seconds, rss_file):
    proc = subprocess.Popen(peak_rss_command([str(driver), mode, str(workspace), str(state),
                                              "engagement", str(seconds)], rss_file),
                            stdout=subprocess.PIPE, text=True)
    first = json.loads(proc.stdout.readline())
    if not first.get("reading"):
        raise BenchError(f"reader did not start: {first}")
    return proc


# ---------------------------------------------------------------- phases

def measure_round(workload, samples):
    for operation in OPERATIONS:
        samples.append(workload.run(operation))


def phase_quiet(workload, store, iterations):
    sampler = WalSampler(store)
    start = time.monotonic()
    sampler.start()
    load = os.getloadavg()
    samples = []
    for _ in range(iterations):
        measure_round(workload, samples)
    sampler.stop()
    return {"samples": samples, "wal": wal_report(sampler.samples, start),
            "load_start": load, "load_end": os.getloadavg(),
            "seconds": round(time.monotonic() - start, 2)}


def phase_reader(workload, writer_workload, store, driver, mode, ws, state, hold, recovery):
    sampler = WalSampler(store)
    start = time.monotonic()
    sampler.start()
    load = os.getloadavg()
    rss_file = tempfile.NamedTemporaryFile()
    reader = drive_reader(driver, mode, ws, state, hold, rss_file.name)
    exited = {}

    def reap():
        # The reader's exit time and peak memory; reaped here only.
        _, status, usage = os.wait4(reader.pid, 0)
        exited.update(t=time.monotonic(), status=status, usage=usage)

    reaper = threading.Thread(target=reap, daemon=True)
    reaper.start()
    # The concurrent metadata writer: commits back to back until stopped.
    writer = Loop(writer_workload, "mutation")
    writer.start()
    during, after = [], []
    released = None
    deadline = None
    while True:
        bucket = during if released is None else after
        measure_round(workload, bucket)
        if released is None and not reaper.is_alive():
            released = exited["t"]
            deadline = released + recovery
        if deadline is not None and time.monotonic() >= deadline:
            break
    reader.returncode = os.waitstatus_to_exitcode(exited["status"])
    reader_rss = read_rss(rss_file.name)
    rss_file.close()
    lines = [json.loads(line) for line in reader.stdout.read().splitlines() if line.strip()]
    writer.stop()
    sampler.stop()
    if reader.returncode != 0 or not lines or not lines[-1].get("released"):
        raise BenchError(f"reader failed: {reader.returncode} {lines}")
    concurrent = writer.samples
    return {
        "samples": during, "after_reader": after,
        "concurrent_writes": [s for s in concurrent if s["t"] <= released],
        "concurrent_writes_after_reader": [s for s in concurrent if s["t"] > released],
        "reader": {"mode": mode, "peak_rss_kib": reader_rss, **lines[-1]},
        "wal": wal_report(sampler.samples, start, released),
        "load_start": load, "load_end": os.getloadavg(),
        "seconds": round(time.monotonic() - start, 2),
    }


class Loop(threading.Thread):
    """Run one operation back to back until stopped."""

    def __init__(self, workload, operation):
        super().__init__(daemon=True)
        self.workload, self.operation = workload, operation
        self.samples = []
        self.halt = threading.Event()

    def run(self):
        while not self.halt.is_set():
            self.samples.append(self.workload.run(self.operation))

    def stop(self):
        self.halt.set()
        self.join()


def phase_contention(workload, writer_workload, iterations):
    """Diagnosis: foreground mutations alone, then beside a back-to-back loop
    of one other operation. A mutation that waits on a reader shows here."""
    result = {}
    for background in (None, "next", "show", "mutation", None):
        label = f"with_{background}_loop" if background else "alone"
        if label in result:
            label += "_again"
        loop = Loop(writer_workload, background) if background else None
        if loop:
            loop.start()
        load = os.getloadavg()
        samples = [workload.run("mutation") for _ in range(iterations)]
        if loop:
            loop.stop()
        result[label] = {"mutation": summarize(samples), "load_start": load,
                         "background": summarize(loop.samples) if loop else None}
    return result


def by_operation(samples, *, mutation_kinds=True):
    out = {}
    for operation in OPERATIONS:
        chosen = [s for s in samples if s["op"] == operation]
        if chosen:
            out[operation] = summarize(chosen)
            if operation == "mutation" and mutation_kinds:
                for kind in ("add", "set"):
                    out[f"mutation_lead_{kind}"] = summarize(
                        [s for s in chosen if s["kind"] == kind])
            codes = sorted({s["code"] for s in chosen if not s["ok"] and s["code"]})
            if codes:
                out[operation]["failure_codes"] = codes
    return out


def judge(table):
    checks = {}
    for operation, budget in BUDGETS_MS.items():
        if operation in table:
            checks[operation] = {"budget_p95_ms": budget,
                                 "p95_ms": table[operation]["p95_ms"],
                                 "met": verdict(table[operation], budget)}
    return checks


def condense(phase):
    result = {"operations": by_operation(phase["samples"])}
    result["budgets"] = judge(result["operations"])
    for key in ("after_reader", "concurrent_writes", "concurrent_writes_after_reader"):
        if key in phase:
            table = by_operation(phase[key]) if key == "after_reader" else {
                "mutation": summarize(phase[key])}
            result[key] = table
    for key in ("wal", "reader", "load_start", "load_end", "seconds"):
        if key in phase:
            result[key] = phase[key]
    rss = [s["rss_kib"] for k in ("samples", "after_reader", "concurrent_writes",
                                  "concurrent_writes_after_reader")
           for s in phase.get(k, []) if s["rss_kib"]]
    result["peak_cli_rss_kib"] = max(rss, default=None)
    return result


# ---------------------------------------------------------------- the manifest

def run_text(*argv):
    try:
        return subprocess.run(argv, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def machine():
    model = None
    for line in Path("/proc/cpuinfo").read_text().splitlines():
        if line.startswith("model name"):
            model = line.split(":", 1)[1].strip()
            break
    mem = next(int(line.split()[1]) for line in Path("/proc/meminfo").read_text().splitlines()
               if line.startswith("MemTotal:"))
    return {"cpu": model, "logical_cpus": os.cpu_count(), "ram_kib": mem,
            "kernel": platform.release(), "os": platform.platform(),
            "python": platform.python_version()}


def storage(directory):
    found = run_text("findmnt", "-n", "-o", "SOURCE,FSTYPE,OPTIONS", "-T", str(directory))
    if not found:
        raise BenchError(f"cannot name the file system of {directory}")
    source, fstype, options = found.split(None, 2)
    if fstype in {"tmpfs", "ramfs"}:
        raise BenchError(f"{directory} is on {fstype}; the storage profile must persist")
    profile = {"directory": str(directory), "source": source, "filesystem": fstype,
               "mount_options": options}
    parent = run_text("lsblk", "-no", "PKNAME", source) or None
    disk = f"/dev/{parent}" if parent else source
    detail = run_text("lsblk", "-dno", "MODEL,TRAN,ROTA", disk)
    if detail:
        parts = detail.rsplit(None, 2)
        if len(parts) == 3:
            profile.update({"device_model": parts[0], "transport": parts[1],
                            "rotational": parts[2] == "1"})
    return profile


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def sample_leads(cli):
    leads = []
    for offset in (0, 2500, 5000, 7500):
        sample, response = cli.timed(["list", "leads", "--limit", "100", "--offset", str(offset)])
        if not sample["ok"]:
            raise BenchError(f"list leads failed: {response}")
        leads.extend(view["id"] for view in response["leads"])
    if not leads:
        raise BenchError("the seeded store lists no leads")
    return leads


# ---------------------------------------------------------------- main

def bench(args):
    if not TIME.exists():
        raise BenchError(f"{TIME} (GNU time) is needed to read each process's peak RSS")
    base = Path(tempfile.mkdtemp(prefix="cli-bench.", dir=args.dir))
    profile = storage(base)
    ws, state = base / "ws", base / "st"
    cli = Cli(args.scourge, base, state)
    init, response = cli.timed(["init", str(ws), "--engagement", str(ENGAGEMENT)])
    if not init["ok"]:
        raise BenchError(f"init failed: {response}")
    cli.workspace = ws
    seeded = subprocess.run([str(args.driver), "seed", str(ws), str(state), "engagement",
                             str(args.leads), str(args.links_per_lead)],
                            capture_output=True, text=True, check=True)
    seed = json.loads(seeded.stdout)
    store = ws / ".scourge/state.sqlite3"
    leads = sample_leads(cli)
    workload = Workload(cli, leads)
    writer_workload = Workload(cli, list(reversed(leads)))
    for _ in range(3):  # warm the page cache and the binary
        measure_round(workload, [])
    repeats = []
    for number in range(1, args.repeats + 1):
        phases = {}
        for phase in args.phases:
            print(f"repeat {number} phase {phase}", file=sys.stderr, flush=True)
            if phase == "contention":
                phases[phase] = phase_contention(workload, writer_workload, args.iterations)
                continue
            if phase == "quiet":
                raw = phase_quiet(workload, store, args.iterations)
            else:
                mode = "hold" if phase == "pinned" else "export"
                raw = phase_reader(workload, writer_workload, store, args.driver, mode, ws,
                                   state, args.hold_seconds, args.recovery_seconds)
            phases[phase] = condense(raw)
        repeats.append({"repeat": number, "phases": phases})
    final = {"store_bytes": store.stat().st_size,
             "wal_bytes": Path(str(store) + "-wal").stat().st_size}
    integrity = run_text("sqlite3", "-readonly", str(store), "PRAGMA integrity_check;")
    final["integrity_check"] = integrity
    revision = run_text("git", "-C", str(ROOT), "rev-parse", "HEAD")
    dirty = bool(run_text("git", "-C", str(ROOT), "status", "--porcelain"))
    return {
        "schema": SCHEMA,
        "label": args.label,
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "manifest": {
            "workload": (
                "Seeded through the store calls of lead add, lead set and lead defer, "
                "then each operation run as a fresh release-build process from the "
                "workspace directory, timed from spawn to exit. Phases: quiet; pinned "
                "(one reader holds a read snapshot for hold_seconds while a second writer "
                "commits back to back); export (the same reader copies its rows in one "
                "short snapshot, then writes slowly outside it)."),
            "operations": {
                "entry": "scourge (bare, FORMAT=json)",
                "show": "scourge show LEAD (summary depth)",
                "show_full": "scourge show LEAD --depth full",
                "next": "scourge next",
                "mutation": "scourge lead add TEXT / scourge lead set LEAD --text TEXT, alternating",
            },
            "inputs": {"leads": seed["leads"], "evidence_links": seed["evidence_links"],
                       "evidence_link_kind": "Teapot flow references held by lead revisions "
                                             "(lead add --flow)",
                       "links_per_lead": args.links_per_lead,
                       "lead_revisions": seed["lead_revisions"],
                       "lead_events": seed["lead_events"], "lead_set": seed["lead_set"],
                       "deferred": seed["deferred"], "runs": 0, "verification_records": 0,
                       "seed_seconds": round(seed["seconds"], 1),
                       "store_revision_after_seed": seed["store_revision"],
                       "sampled_show_leads": len(leads)},
            "budgets_p95_ms": BUDGETS_MS,
            "readers": {"pinned": 1, "export": 1, "quiet": 0},
            "writers": {"foreground": 1, "concurrent_during_reader": 1},
            "iterations_per_operation_quiet": args.iterations,
            "hold_seconds": args.hold_seconds,
            "recovery_seconds": args.recovery_seconds,
            "repeats": args.repeats,
            "phases": list(args.phases),
            "machine": machine(),
            "storage": profile,
            "sqlite": {"journal_mode": "wal", "synchronous": "FULL",
                       "wal_autocheckpoint_pages": 1000, "persist_wal": True,
                       "journal_size_limit_bytes": 8388608},
            "build": {"profile": "release", "revision": revision, "tree": "dirty" if dirty else "clean",
                      "scourge_sha256": sha256(args.scourge),
                      "driver_sha256": sha256(args.driver)},
            "note": args.note,
        },
        "repeats": repeats,
        "final": final,
    }


# ---------------------------------------------------------------- self-test

def validate(result):
    """Problems with a result document's manifest and tables."""
    problems = []
    if result.get("schema") != SCHEMA:
        problems.append("schema")
    manifest = result.get("manifest", {})
    for key in ("workload", "inputs", "budgets_p95_ms", "readers", "writers", "machine",
                "storage", "build"):
        if key not in manifest:
            problems.append(f"manifest.{key}")
    if manifest.get("storage", {}).get("filesystem") in {"tmpfs", "ramfs"}:
        problems.append("storage on tmpfs")
    if manifest.get("build", {}).get("profile") != "release":
        problems.append("not a release build")
    for key in ("cpu", "ram_kib", "kernel"):
        if not manifest.get("machine", {}).get(key):
            problems.append(f"machine.{key}")
    for repeat in result.get("repeats", []):
        for name, phase in repeat.get("phases", {}).items():
            if name == "contention":
                if "alone" not in phase or "with_next_loop" not in phase:
                    problems.append(f"repeat {repeat.get('repeat')} contention")
                continue
            for operation in ("entry", "show", "next", "mutation"):
                row = phase.get("operations", {}).get(operation)
                if not row or row.get("p95_ms") is None or row.get("worst_ms") is None:
                    problems.append(f"repeat {repeat.get('repeat')} {name} {operation}")
            if "high_water_bytes" not in phase.get("wal", {}):
                problems.append(f"repeat {repeat.get('repeat')} {name} wal")
            if name != "quiet" and "recovered_after_s" not in phase.get("wal", {}):
                problems.append(f"repeat {repeat.get('repeat')} {name} recovery")
    if not result.get("repeats"):
        problems.append("no repeats")
    return problems


def self_test():
    assert percentile([5], 0.95) == 5
    assert percentile(list(range(1, 101)), 0.95) == 95
    assert percentile(list(range(1, 21)), 0.95) == 19
    assert percentile(list(range(1, 21)), 0.50) == 10
    assert percentile([], 0.5) is None
    samples = [{"ms": float(v), "ok": True, "rss_kib": v} for v in range(1, 21)]
    samples.append({"ms": 1e9, "ok": False, "rss_kib": 99})
    row = summarize(samples)
    assert (row["p95_ms"], row["worst_ms"], row["failures"], row["peak_rss_kib"]) == (19.0, 20.0, 1, 99)
    assert row["worst_all_ms"] == 1e9, "a refusal counts in the failure-inclusive figures"
    assert not verdict(row, 300), "a failed command fails the budget"
    assert verdict(summarize(samples[:-1]), 20) and not verdict(summarize(samples[:-1]), 19)
    header = bytearray(136)
    struct.pack_into("=I", header, 16, 1234)
    header[48:96] = header[0:48]
    struct.pack_into("=I", header, 96, 1000)
    assert wal_index(bytes(header)) == (1234, 1000)
    torn = bytearray(header)
    torn[60] = 1
    assert wal_index(bytes(torn)) is None, "a torn header is skipped"
    assert wal_index(b"") is None
    t0 = 100.0
    wal = [{"t": t0 + i, "bytes": 1000 * i, "frames": f, "backfill": b}
           for i, (f, b) in enumerate([(10, 0), (500, 0), (900, 0), (900, 0), (950, 950), (3, 0)])]
    report = wal_report(wal, t0, released=t0 + 2.5)
    assert report["high_water_frames"] == 950 and report["frames_at_release"] == 900
    assert report["recovered_after_s"] == 1.5, report
    never = wal_report(wal[:4], t0, released=t0 + 2.5)
    assert never["recovered_after_s"] is None
    results = sorted((ROOT / "evals/performance").glob("*-result.json"))
    assert results, "no committed benchmark result"
    for path in results:
        problems = validate(json.loads(path.read_text()))
        assert not problems, f"{path}: {problems}"
    assert validate({"schema": SCHEMA}) != []
    print(f"cli-bench self-test ok ({len(results)} result files)")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--scourge", type=Path)
    parser.add_argument("--driver", type=Path)
    parser.add_argument("--dir", type=Path, help="parent directory for the run (not tmpfs)")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--label", default="cli-latency")
    parser.add_argument("--note", default=None)
    parser.add_argument("--leads", type=int, default=10000)
    parser.add_argument("--links-per-lead", type=int, default=5)
    parser.add_argument("--iterations", type=int, default=40)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--hold-seconds", type=float, default=30.0)
    parser.add_argument("--recovery-seconds", type=float, default=10.0)
    parser.add_argument("--phases", nargs="+", choices=PHASES, default=list(DEFAULT_PHASES))
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    for name in ("scourge", "driver", "dir", "out"):
        if getattr(args, name) is None:
            parser.error(f"--{name.replace('_', '-')} is required")
    args.dir.mkdir(parents=True, exist_ok=True)
    args.scourge, args.driver, args.dir = (
        args.scourge.resolve(), args.driver.resolve(), args.dir.resolve())
    try:
        result = bench(args)
    except BenchError as error:
        print(f"cli-bench: {error}", file=sys.stderr)
        return 2
    problems = validate(result)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    for repeat in result["repeats"]:
        for name, phase in repeat["phases"].items():
            if name == "contention":
                for label, row in phase.items():
                    m = row["mutation"]
                    print(f"repeat {repeat['repeat']} contention mutation {label:22} "
                          f"p50={m['p50_ms']} p95={m['p95_ms']} worst={m['worst_ms']} "
                          f"fail={m['failures']}")
                continue
            for operation, row in phase["operations"].items():
                print(f"repeat {repeat['repeat']} {name:6} {operation:18} n={row['n']:3} "
                      f"p50={row['p50_ms']} p95={row['p95_ms']} worst={row['worst_ms']} "
                      f"fail={row['failures']} rss={row['peak_rss_kib']}KiB")
            wal = phase["wal"]
            print(f"repeat {repeat['repeat']} {name:6} wal high-water {wal['high_water_bytes']} B "
                  f"{wal['high_water_frames']} frames recovered_after_s="
                  f"{wal.get('recovered_after_s')}")
    print(f"result: {args.out}")
    if problems:
        print(f"cli-bench: incomplete result: {problems}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

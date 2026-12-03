#!/usr/bin/env python3
"""Run several operator bindings at once under CPU load and a small /tmp (bn-7bam).

Each worker is one full `scripts/operator-runtime-check.py` run (init --runtime,
lead add, verify --plan, verify, show --depth full) on the native pins. Under
load or disk pressure a worker used to fail with DEPENDENCY_UNAVAILABLE and a
generic message ("finding's records could not be read", "coherent badge could
not be read", "Evidence workspace unavailable"). The script prints, per failed
worker, the error code and message, so the cause is visible.

    scripts/stress-bindings.py --scourge target/debug/scourge \
        --fixture target/debug/scourge-fixture --teapot T --investigation I \
        --hallpass H --parallel 8 --load 96 --tmp-mb 48 --repeat 3

--load N     start N busy-loop processes for the duration (no `stress` needed)
--tmp-mb M   run the workers in a private mount namespace (unshare -rm, no root)
             where /tmp is a tmpfs of M MiB, shared by all workers
--repeat R   run R consecutive batches; exit 0 only if every worker in every
             batch passes
Temp dirs live under $TMPDIR (default /home/bob/.ct) and use short names.
"""

import argparse
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECK = HERE / "operator-runtime-check.py"
MARKERS = re.compile(
    r"DEPENDENCY_UNAVAILABLE|EFFECT_UNKNOWN|INTEGRITY_FAILURE|could not be read|"
    r"unavailable|Could not stage|No space left|Traceback|FAIL", re.I)


def start_load(count):
    return [subprocess.Popen(["yes"], stdout=subprocess.DEVNULL, start_new_session=True)
            for _ in range(count)]


def stop_load(procs):
    for proc in procs:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()


def batch(args, index):
    cmd = [sys.executable, "-B", str(CHECK), "--scourge", args.scourge, "--fixture",
           args.fixture, "--teapot", args.teapot, "--investigation", args.investigation,
           "--hallpass", args.hallpass]
    workers = []
    for n in range(args.parallel):
        log = tempfile.NamedTemporaryFile("w+", prefix=f"w{index}{n}-", dir=args.logdir,
                                          delete=False)
        workers.append((subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT), log))
    failed = 0
    for n, (proc, log) in enumerate(workers):
        code = proc.wait()
        log.seek(0)
        text = log.read()
        log.close()
        if code == 0:
            os.unlink(log.name)
            continue
        failed += 1
        lines = [line for line in text.splitlines() if MARKERS.search(line)]
        print(f"batch {index} worker {n}: exit {code}; log {log.name}")
        for line in (lines or text.splitlines())[-6:]:
            print(f"    {line[:400]}")
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("scourge", "fixture", "teapot", "investigation", "hallpass"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--parallel", type=int, default=6)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--load", type=int, default=0)
    parser.add_argument("--tmp-mb", type=int, default=0)
    parser.add_argument("--logdir", default=os.environ.get("TMPDIR", "/home/bob/.ct"))
    parser.add_argument("--inner", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    for name in ("scourge", "fixture", "teapot", "investigation", "hallpass"):
        setattr(args, name, str(Path(getattr(args, name)).resolve()))

    if args.tmp_mb and not args.inner:
        inner = [sys.executable, "-B", str(Path(__file__).resolve()), *sys.argv[1:],
                 "--inner"]
        script = (f"mount -t tmpfs -o size={args.tmp_mb}m tmpfs /tmp && "
                  f"exec {shlex.join(inner)}")
        sys.exit(subprocess.run(["unshare", "-rm", "sh", "-c", script]).returncode)

    load = start_load(args.load)
    failed = 0
    try:
        for index in range(args.repeat):
            failed += batch(args, index)
            print(f"batch {index}: {args.parallel - 0} workers, failed so far {failed}",
                  flush=True)
    finally:
        stop_load(load)
    total = args.parallel * args.repeat
    print(f"stress-bindings: {total - failed}/{total} workers passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

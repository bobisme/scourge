"""Host scratch directories for the native lanes (bn-hvg0).

Lanes stage under tempfile.gettempdir(), which honours TMPDIR, never a literal
/tmp: the per-user /tmp quota fills and a lane then fails with os error 122.
Teapot's Unix control sockets live under the scratch directory and a socket
path must stay under 107 bytes, so keep TMPDIR short (for example /home/bob/.ct).
"""
import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

SOCKET_LIMIT = 107
# Longest path below a lane root that holds a socket, with a case directory.
SOCKET_TAIL = 60


def make_scratch(prefix: str, parent: Path | None = None, tail: int = SOCKET_TAIL,
                 keep: bool = False) -> Path:
    """A fresh 0700 directory under parent (default: the TMPDIR-aware temp dir).

    It is removed at interpreter exit, on success, failure and uncaught errors,
    unless keep is true or SCOURGE_KEEP_SCRATCH is set."""
    root = Path(tempfile.mkdtemp(prefix=prefix, dir=parent))
    if len(str(root)) + tail >= SOCKET_LIMIT:
        root.rmdir()
        raise SystemExit(
            f"scratch {root} is too long for Teapot's Unix socket limit of {SOCKET_LIMIT} "
            f"bytes (need {tail} spare); set TMPDIR to a shorter directory")
    atexit.register(release, root, keep)
    return root


def add_keep_argument(parser) -> None:
    parser.add_argument("--keep", action="store_true",
                        help="keep the scratch directory (also: SCOURGE_KEEP_SCRATCH=1)")


def release(root: Path, keep: bool = False) -> None:
    """Remove the scratch directory unless asked to keep it."""
    if keep or os.environ.get("SCOURGE_KEEP_SCRATCH"):
        print(f"scratch kept at {root}", file=sys.stderr)
    else:
        shutil.rmtree(root, ignore_errors=True)

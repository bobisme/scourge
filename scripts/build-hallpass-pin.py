#!/usr/bin/env python3
"""Build the pinned Hallpass reproducibly and install it in the pin cache."""

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_COMMIT = "44f749ac158e8378705bab80d855ed0a1f634a54"
DEFAULT_REPO = Path.home() / "src/hallpass"
CACHE = Path.home() / ".cache/scourge-pins"
# The one reproducible build of SOURCE_COMMIT: debug profile, rustc below, the
# remaps below. The digest also depends on the toolchain, so a different rustc
# is refused with a clear message instead of a bare digest mismatch.
RUSTC = "rustc 1.100.0 (0ef1bc386 2026-11-09)"
FIXED_SOURCE = "/build/hallpass"
FIXED_CARGO_HOME = "/build/cargo"


def pin() -> str:
    """The enforced Hallpass digest: `PINNED_SHA256` in the hallpass module is its one owner."""
    text = (ROOT / "crates/scourge-core/src/hallpass.rs").read_text()
    return re.search(r'^pub const PINNED_SHA256: &str = "([0-9a-f]{64})";$', text, re.M)[1]


def cached_path() -> Path:
    return CACHE / f"hallpass-{pin()[:12]}"


def build_command() -> str:
    return f"python3 -B scripts/build-hallpass-pin.py --repo {DEFAULT_REPO}"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(repo: Path, work: Path) -> Path:
    """Export SOURCE_COMMIT under `work` and build it; return the binary."""
    source = work / "src"
    source.mkdir()
    archive = subprocess.run(["git", "-C", str(repo), "archive", SOURCE_COMMIT],
                             check=True, capture_output=True).stdout
    subprocess.run(["tar", "-x", "-C", str(source)], input=archive, check=True)
    cargo_home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("CARGO_", "RUSTFLAGS", "RUSTC_"))}
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_INCREMENTAL"] = "0"
    env["RUSTFLAGS"] = (f"--remap-path-prefix={source}={FIXED_SOURCE} "
                        f"--remap-path-prefix={cargo_home}={FIXED_CARGO_HOME}")
    subprocess.run(["cargo", "build", "--offline", "--locked", "--bin", "hallpass"],
                   cwd=source, env=env, check=True)
    return source / "target/debug/hallpass"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=DEFAULT_REPO,
                        help="a git repository holding the Hallpass source commit")
    args = parser.parse_args(argv)
    target = cached_path()
    version = subprocess.run(["rustc", "--version"], capture_output=True, text=True).stdout.strip()
    if version != RUSTC:
        print(f"build-hallpass-pin: the pin needs `{RUSTC}`, found `{version}`", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory(prefix="hallpass-pin-") as tmp:
        binary = build(args.repo, Path(tmp))
        actual = digest(binary)
        print(f"built {SOURCE_COMMIT} -> sha256 {actual}")
        if actual != pin():
            print(f"build-hallpass-pin: expected {pin()}; nothing installed", file=sys.stderr)
            return 1
        CACHE.mkdir(parents=True, exist_ok=True)
        staged = target.with_name(target.name + f".tmp{os.getpid()}")
        shutil.copyfile(binary, staged)
        staged.chmod(0o755)
        staged.rename(target)
    print(f"installed {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

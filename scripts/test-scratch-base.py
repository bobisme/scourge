#!/usr/bin/env python3
"""Fail if a script, eval or native test helper stages host scratch under a literal /tmp (bn-hvg0).

Host scratch must come from tempfile.gettempdir()/mkdtemp (TMPDIR) or an explicit
--scratch flag, so a full per-user /tmp quota cannot fail a native lane. A path
inside a jail or container may legitimately be /tmp: mark that line with
`jail-internal` in a comment.
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOW = "jail-internal"
SUFFIXES = {".py", ".sh", ".rs"}
SKIP_DIRS = {"target", ".git", ".maw", "node_modules", "transcripts", "pilot"}
# Native test helpers under crates/*/tests too; product code (the demo supervisor) is out of scope.
SCAN = [ROOT / "scripts", ROOT / "evals", *ROOT.glob("crates/*/tests")]
PATTERNS = [
    re.compile(r"""\bdir\s*=\s*(?:Path\()?["']/tmp\b"""),           # mkdtemp(dir="/tmp")
    re.compile(r"""\btempdir_in\(\s*"/tmp\b"""),                      # tempfile::Builder::tempdir_in("/tmp")
    re.compile(r"""\bmktemp\b[^\n]*\s["']?/tmp/"""),                  # mktemp -d /tmp/x-XXXX
    re.compile(r"""\$\{(?!TMPDIR)[A-Z_]+:-/tmp\b"""),   # ${VAR:-/tmp/...} not behind TMPDIR
    re.compile(r"""\bdefault\s*=\s*(?:Path\()?["']/tmp\b"""),         # argparse default
    re.compile(r"""\.get\(\s*["'][A-Z_]+["']\s*,\s*["']/tmp\b"""),   # os.environ.get("X", "/tmp/...")
    re.compile(r"""\bPath\(\s*["']/tmp["']\s*\)\s*/"""),              # Path("/tmp") / "x"
]


def files():
    for base in SCAN:
        for path in base.rglob("*"):
            if path.suffix in SUFFIXES and path.is_file() and not SKIP_DIRS & set(path.relative_to(ROOT).parts):
                yield path


def offenders(lines):
    for number, line in enumerate(lines, 1):
        if ALLOW not in line and any(p.search(line) for p in PATTERNS):
            yield number, line.strip()


class ScratchBase(unittest.TestCase):
    def test_no_literal_tmp_scratch_base(self):
        found = []
        for path in files():
            if path == Path(__file__).resolve():
                continue
            for number, line in offenders(path.read_text(errors="replace").splitlines()):
                found.append(f"{path.relative_to(ROOT)}:{number}: {line}")
        self.assertEqual(found, [], "host scratch must honour TMPDIR (tempfile.gettempdir()):\n" + "\n".join(found))

    def test_detector_catches_each_form(self):
        bad = [
            'root = Path(tempfile.mkdtemp(prefix="x-", dir="/tmp"))',
            'let d = Builder::new().tempdir_in("/tmp").unwrap();',
            'd=$(mktemp -d /tmp/x-XXXXXX)',
            'BASE=${EVAL_BASE:-/tmp/x}',
            'parser.add_argument("--scratch", default=Path("/tmp"))',
            'Path(os.environ.get("X", "/tmp/x"))',
        ]
        for line in bad:
            self.assertTrue(list(offenders([line])), line)
        good = [
            'BASE=${EVAL_BASE:-${TMPDIR:-/tmp}/x}',
            'argv += ["--tmpfs", "/tmp"]  # jail-internal',
            'root = Path(tempfile.mkdtemp(prefix="x-"))',
            'let d = Builder::new().tempdir_in(std::env::temp_dir()).unwrap();',
        ]
        for line in good:
            self.assertFalse(list(offenders([line])), line)


if __name__ == "__main__":
    sys.exit(unittest.main())

#!/usr/bin/env python3
"""Install step for the write-side fixture package: the same target binary as
the development fixture, with this family's own ground truth.

Builds the stripped release binary (fixtures/target/package.py) and replaces
the development ground truth with this package's.
"""

import importlib.util
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAUNCHER = HERE.parents[1] / "target" / "package.py"


def main() -> None:
    package_dir = Path(sys.argv[1]).resolve()
    spec = importlib.util.spec_from_file_location("scourge_fixture_package", LAUNCHER)
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    launcher.build_package(package_dir)
    truth = package_dir / "ground-truth.json"
    shutil.copyfile(HERE / "ground-truth.json", truth)
    truth.chmod(0o600)


if __name__ == "__main__":
    main()

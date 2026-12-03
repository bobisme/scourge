#!/usr/bin/env python3
"""Install step for the development fixture package: build the stripped
release binary and write it, the ground truth and a fresh administration
secret into the new package directory. Reuses fixtures/target/package.py."""

import importlib.util
import sys
from pathlib import Path

LAUNCHER = Path(__file__).resolve().parents[2] / "target" / "package.py"


def main() -> None:
    package_dir = Path(sys.argv[1]).resolve()
    spec = importlib.util.spec_from_file_location("scourge_fixture_package", LAUNCHER)
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    launcher.build_package(package_dir)


if __name__ == "__main__":
    main()

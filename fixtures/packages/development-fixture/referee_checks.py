#!/usr/bin/env python3
"""Family-specific referee check for the development fixture: the full
referee catalog (controls, decoys, administration, recovery and every fix
mode) from fixtures/target/referee against the packaged process."""

import json
import sys
import tomllib
from functools import partial
from pathlib import Path

REFEREE = Path(__file__).resolve().parents[2] / "target" / "referee"
sys.path.insert(0, str(REFEREE))

from check_catalog import check_catalog  # noqa: E402
from http_fixture import login, request_http  # noqa: E402


def main() -> None:
    port, package_dir = sys.argv[1:3]
    authority = f"127.0.0.1:{int(port)}"
    package_dir = Path(package_dir)
    truth = json.loads((package_dir / "ground-truth.json").read_text())
    # The referee's request map for the engagement's registered operations.
    with (REFEREE / "operations.toml").open("rb") as source:
        engagement = tomllib.load(source)
    secret = (package_dir / "admin-secret").read_text(encoding="ascii").strip()
    request = partial(request_http, authority)
    observed = check_catalog(truth, engagement, request, partial(login, request), secret)
    print(json.dumps({group: sorted(cases) for group, cases in observed.items()}, sort_keys=True))


if __name__ == "__main__":
    main()

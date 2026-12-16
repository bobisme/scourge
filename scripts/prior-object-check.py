#!/usr/bin/env python3
"""Qualify engagement close and prior objects on the development fixture (bn-18gy).

INV-40 and F-27 with the real pinned Teapot and Investigation: an object the
owner created before the run survives byte for byte through (a) a run whose
plant response is lost, so cleanup is refused and stays owed, with the
engagement close refusing by name until each item is accepted, and (b) a run
whose cleanup completes. The prior object is read through the bound engine
outside Scourge before and after every step. Reuses the crash-matrix
fixture (scripts/crash-matrix.py), including its instrumented build. Not part
of `just check`; see docs/m2-checks.md.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scratch import add_keep_argument, make_scratch  # noqa: E402

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("crash_matrix", HERE / "crash-matrix.py")
cm = importlib.util.module_from_spec(_spec)
sys.modules["crash_matrix"] = cm
_spec.loader.exec_module(cm)

PRIOR = {"note": "prior-object", "detail": "created by the owner before any run"}
FAULT = "intent-persisted-response-unavailable@round.1.P"


def send(ctx, method: str, path: str, body: dict | None = None) -> dict:
    origin = ctx.start["demo"]["target"].rstrip("/")
    words = ["requests", "send", method, f"{origin}{path}", "--session", "alice_verify"]
    if body is not None:
        words += ["-H", "Content-Type: application/json", "--body", json.dumps(body)]
    return ctx.teapot(*words)["sent"]


def flow_body(ctx, flow: int) -> str:
    shown = ctx.teapot("flows", "show", str(flow), "--part", "body")
    info = shown["flow"]["response_body_info"]
    cm.require(info["whole"] and info["capture"] == "complete", f"partial body {info}")
    return shown["flow"]["response_body"]


def create_prior(ctx) -> str:
    sent = send(ctx, "POST", "/app/api/orders", PRIOR)
    cm.require(sent["status"] == 201, f"prior object not created: {sent['status']}")
    return json.loads(flow_body(ctx, sent["flow"]))["id"]


def read_prior(ctx, object_id: str) -> tuple[int, str]:
    sent = send(ctx, "GET", f"/app/api/orders/{object_id}")
    return sent["status"], flow_body(ctx, sent["flow"])


def refused_close(ctx, accept: list[str] | None = None) -> dict:
    words = ["engagement", "close"]
    for name in accept or []:
        words += ["--accept", name]
    code, reply = ctx.call(ctx.cli(*words))
    cm.require(code == 7 and reply["error"]["code"] == "EFFECT_UNKNOWN",
               f"close was not refused: {code} {reply.get('error')}")
    cm.require(reply["error"]["commit_status"] == "not_committed", "a refused close committed")
    cm.require(reply["close"]["closed"] is False and reply["close"]["target_requests"] == 0,
               f"refusal {reply['close']}")
    return reply


def refused_path(ctx) -> str:
    """The plant's response is lost: nothing is deleted, cleanup stays owed and
    the engagement cannot close until each item is accepted by name."""
    prior_id = create_prior(ctx)
    before = read_prior(ctx, prior_id)
    cm.require(before[0] == 200 and PRIOR["detail"] in before[1], f"prior object read {before}")
    verify = cm.prepare_verify(ctx)
    cm.kill(ctx, verify, FAULT)
    run, shown = cm.only_run(ctx, "declared")
    owed = cm.owed_cleanup(shown)
    cm.reconcile_unknown(ctx, run)
    cm.require(read_prior(ctx, prior_id) == before, "the prior object changed after the lost plant")
    sent = cm.instruments(ctx)

    refusal = refused_close(ctx)
    listed = {item["name"]: item for item in refusal["close"]["unresolved"]}
    effects = f"{run}/effects"
    cm.require(set(listed) == {*owed, effects}, f"refusal names {sorted(listed)} not {owed} + effects")
    cm.require(listed[effects]["kind"] == "unknown_effects", "effects item kind")
    for name in owed:
        cm.require(listed[name]["kind"] == "cleanup" and listed[name]["object_id"] is None
                   and listed[name]["outcome"] == "owed",
                   f"a lost plant response names an object: {listed[name]}")

    # Accepting only some items still refuses; a name that is no item closes nothing.
    still = refused_close(ctx, accept=owed)
    cm.require([item["name"] for item in still["close"]["unresolved"]] == [effects],
               f"partial acceptance {still['close']}")
    code, wrong = ctx.call(ctx.cli("engagement", "close", "--accept", f"{run}/round.9.primary"))
    cm.require(code == 3 and wrong["error"]["code"] == "OBJECT_NOT_FOUND", f"wrong name {wrong.get('error')}")

    closed = ctx.ok(ctx.cli("engagement", "close", *[w for n in [*owed, effects] for w in ("--accept", n)]))
    cm.require(closed["result"] == "engagement-closed" and closed["close"]["target_requests"] == 0,
               f"close {closed.get('close')}")
    cm.require(sorted(i["name"] for i in closed["close"]["accepted"]) == sorted([*owed, effects]),
               "the close did not record each accepted name")
    cm.require(cm.instruments(ctx) == sent, "refusing or closing sent or spent")
    cm.require(read_prior(ctx, prior_id) == before, "the prior object changed after the close")
    return f"killed at {FAULT}; close refused {len(listed)} items by name, closed on acceptance; prior object identical"


def completed_path(ctx) -> str:
    """A completed run removes only the objects it created."""
    prior_id = create_prior(ctx)
    before = read_prior(ctx, prior_id)
    verify = cm.prepare_verify(ctx)
    done = ctx.ok(verify)
    # A verified lead's final round holds its primary object for the
    # reproduction (bn-23m6), so cleanup is partial until `run release`.
    cm.require(done["run"]["cleanup"] == "partial", f"cleanup {done['run']['cleanup']}")
    cm.require(read_prior(ctx, prior_id) == before, "cleanup changed the prior object")
    ctx.ok(ctx.cli("run", "release", done["run"]["id"]))
    cm.require(read_prior(ctx, prior_id) == before, "the release changed the prior object")
    shown = ctx.ok(ctx.cli("run", "show", done["run"]["id"]))
    removed = [item for item in shown["cleanup"] if item["outcome"] == "complete"]
    cm.require(len(removed) == 4 and all(item["object_id"] != prior_id for item in removed),
               f"cleanup removed {removed}")
    closed = ctx.ok(ctx.cli("engagement", "close"))
    cm.require(closed["close"]["accepted"] == [], f"accepted {closed['close']['accepted']}")
    cm.require(read_prior(ctx, prior_id) == before, "the prior object changed after the close")
    return ("cleanup complete for the run's 4 objects, the held one by run release; "
            "prior object identical; close needs no acceptance")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--teapot", type=Path)
    parser.add_argument("--hallpass", type=Path)
    parser.add_argument("--investigation", type=Path)
    add_keep_argument(parser)
    args = parser.parse_args(argv)
    paths = {"teapot": args.teapot, "hallpass": args.hallpass, "investigation": args.investigation}
    root = make_scratch("sg-prior-", keep=args.keep)
    try:
        row = cm.ROWS[0]
        admitted = cm.preflight([row], paths, root)
        scourge = cm.build()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"prior-object check unavailable; nothing was run\n{error}", file=sys.stderr)
        shutil.rmtree(root, ignore_errors=True)
        return 1
    failed = False
    for name, check in (("refused-cleanup", refused_path), ("completed-cleanup", completed_path)):
        scratch = root / name
        scratch.mkdir(mode=0o700)
        try:
            with cm.Context(scourge, admitted, scratch) as ctx:
                print(f"prior-object {name}: passed ({check(ctx)})", flush=True)
        except cm.RowFailure as error:
            failed = True
            print(f"prior-object {name}: FAILED ({error})", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

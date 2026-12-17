#!/usr/bin/env python3
"""Run the plan §1.5 end-to-end scenario on real binaries, in both custody
tiers (M2.11, bn-9dy).

This is a named qualification runner, outside the fast suite (plan
evaluation §13). It builds `scourge` and the development fixture from a `git
archive` of HEAD into a scratch source tree, records the commit and the
version and SHA-256 of every executable it runs, and then plays the §1.5
table twice on the native pins: once in shared custody, and once in isolated
custody with separate principals, where every agent command runs as the
printed rootless Podman worker through the broker.

Each tier walks the table's rows in order and asserts each row's durable
result:

    orient     the bare `scourge` is read-only: effects none, no target
               request, the coordination store unchanged
    explore    the agent uses Teapot as alice and bob; Teapot's own store holds
               bob's 200 read of alice's order, carrying alice's note
    record     `lead add ... --flow N`: a lead bound to that flow's endpoint
    import     Teapot's scanner files a finding; `lead add --from
               teapot:finding:N` makes a lead with origin teapot and Teapot's
               confidence kept as Teapot's claim, not evidence
    preview    `verify L --plan`: no traffic, no run; lists the flows, the
               effects, the missing slots and the highest reachable status
    verify     a run, retained originals for every planned step, a record;
               the verifier's own objects with fresh canaries, every control
    decoys     login page and same-user comparison `invalid` with a reason
               code, the public catalog `refuted` by `readers = "public"`;
               none verifies
    interrupt  the response to a plant is dropped: unknown effects, named by
               `scourge`; nothing is repeated
    report     `scourge report`, `bundle export`, and the reviewer's offline
               `bundle check` in a network-less bwrap jail, following
               docs/recipient-instructions.md
    retest     after the fix switch: separate property and functional
               results; a fix that breaks login is `inconclusive`, not fixed

A row passes only when its assertions hold. A failed row, a row a failed
dependency blocked, and a row left out by `--row` each fail the run, so a
skipped step cannot pass. The run record (JSON, `--out`) names the commit,
every binary's version and digest, and per tier per row the commands run, the
asserted durable result and the outcome. See docs/m2-checks.md.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import http.server
import importlib.util
import json
import os
import re
import signal
import socketserver
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from scratch import add_keep_argument, make_scratch  # noqa: E402

SCHEMA = "scourge.e2e-qualification.v1"
TIERS = ("shared", "isolated")
OUTCOMES = ("passed", "failed", "blocked", "not-run")


class RowFailure(Exception):
    """A row ran and its durable result differs from the §1.5 table."""


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _raise(message):
    raise RowFailure(message)


# The native lanes' helpers. Their `fail` exits the process; here a failed
# helper fails only its row.
rc = _load("recipient_check", "scripts/recipient-check.py")
base = rc.base
for module in (rc, rc.rt, base):
    module.fail = _raise


def require(condition, message):
    if not condition:
        raise RowFailure(message)


# ------------------------------------------------------------------- the table

ROWS = (
    ("orient", "Orient", "Nothing. Read-only."),
    ("explore", "Explore", "Flows in Teapot's own store."),
    ("record", "Record", "A lead."),
    ("import", "Import",
     "A lead with origin `teapot`. Teapot's confidence is shown as Teapot's claim (§2.3)."),
    ("preview", "Preview",
     "Nothing. Lists the flows, the effects, any missing slot, and the highest status the "
     "result can reach."),
    ("verify", "Verify",
     "A run, retained original flows, and a verification record. The verifier created its "
     "own objects with fresh canaries and ran every control."),
    ("decoys", "Decoys",
     "The login page and the same-user comparison end `invalid` with a reason code. The "
     "catalog read is `refuted` by its declared policy (`readers = \"public\"`). None "
     "verifies."),
    ("interrupt", "Interrupt",
     "The run shows unknown effects. `scourge` names it. Nothing is repeated automatically."),
    ("report", "Report", "A bundle a reviewer checks offline with `scourge bundle check`."),
    ("retest", "Retest",
     "Separate property and functional results. A fix that breaks login is `inconclusive`, "
     "not fixed."),
)
ROW_IDS = tuple(row[0] for row in ROWS)
# A row runs only when the rows it reads from passed or produced their output.
NEEDS = {
    "record": ("explore",), "import": ("explore",), "preview": ("record",),
    "verify": ("record",), "report": ("verify",), "retest": ("verify",),
}


def account(tiers: dict) -> dict:
    """One outcome per row per tier, in table order. Only all passes complete."""
    counts = dict.fromkeys(OUTCOMES, 0)
    for tier in TIERS:
        rows = tiers.get(tier)
        if rows is None:
            rows = [{"id": row_id, "outcome": "not-run"} for row_id in ROW_IDS]
        if [row["id"] for row in rows] != list(ROW_IDS):
            raise ValueError(f"{tier}: the rows must name every §1.5 row once, in table order")
        for row in rows:
            if row["outcome"] not in counts:
                raise ValueError(f"{tier}/{row['id']}: unknown outcome {row['outcome']!r}")
            counts[row["outcome"]] += 1
    total = len(TIERS) * len(ROW_IDS)
    summary = {"rows": total, **{key.replace("-", "_"): value for key, value in counts.items()}}
    summary["complete"] = counts["passed"] == total
    return summary


# ------------------------------------------------------------- row assertions
# Pure checks over responses, so the self-test can feed them wrong answers.


def assert_orient(response, before, after, sent):
    require(response.get("ok") and response.get("effects") == "none",
            f"bare scourge: ok={response.get('ok')} effects={response.get('effects')}")
    require(response.get("command") == "status", f"bare scourge ran {response.get('command')}")
    require(before == after, "the bare scourge changed the coordination store")
    require(sent == 0, f"the bare scourge sent {sent} request(s) to the target")


def assert_explore(flows, alice_note, bob_flow, order_path):
    shown = {flow["id"]: flow for flow in flows}
    require(bob_flow in shown, f"Teapot's store has no flow {bob_flow}: {sorted(shown)}")
    flow = shown[bob_flow]
    require((flow["method"], flow["path"], flow["status"]) == ("GET", order_path, 200),
            f"flow {bob_flow} is {flow['method']} {flow['path']} {flow['status']}")
    require(alice_note in (flow.get("response_body") or ""),
            f"bob's flow {bob_flow} does not carry alice's note")


def assert_record(response, detail, endpoint):
    lead = response.get("lead") or {}
    require(response.get("ok") and response.get("result") == "lead-added",
            f"lead add: {json.dumps(response.get('error'))}")
    require(lead.get("origin") == "local" and lead.get("source_ref") is None,
            f"recorded lead origin {lead.get('origin')} source {lead.get('source_ref')}")
    require(response.get("effects") == "none", f"lead add effects {response.get('effects')}")
    require(detail.get("endpoint") == endpoint,
            f"the lead is bound to {detail.get('endpoint')!r}, not bob's read {endpoint!r}")


def assert_import(response, finding, confidence):
    lead = response.get("lead") or {}
    require(response.get("ok") and response.get("result") == "lead-added",
            f"lead add --from: {json.dumps(response.get('error'))}")
    require(lead.get("origin") == "teapot", f"imported lead origin {lead.get('origin')}")
    require(lead.get("source_ref") == f"teapot:finding:{finding}",
            f"imported lead source {lead.get('source_ref')}")
    require(lead.get("producer_confidence") == confidence,
            f"Teapot's confidence {confidence} shown as {lead.get('producer_confidence')}")
    require(lead.get("producer_confidence_is_evidence") is False,
            "Teapot's confidence is presented as evidence")
    require(response.get("finding") is None, "an import produced a finding status")


def assert_preview(response, flow_id):
    experiment = response.get("experiment") or {}
    require(response.get("ok") and response.get("result") == "planned",
            f"verify --plan: {json.dumps(response.get('error'))}")
    require(response.get("effects") == "none" and experiment.get("target_traffic") is False,
            f"verify --plan effects {response.get('effects')}, traffic "
            f"{experiment.get('target_traffic')}")
    require(response.get("run") is None, "verify --plan declared a run")
    require(experiment.get("flow_ids") == ([] if flow_id is None else [flow_id]),
            f"the plan names flows {experiment.get('flow_ids')}, not the lead's {flow_id}")
    require(experiment.get("flows_per_round") and experiment.get("effects"),
            "the plan lists no flows per round or no effects")
    require(isinstance(experiment.get("missing"), list), "the plan lists no missing slots")
    require(experiment.get("highest_status") in ("verified", "conditional", "refuted"),
            f"the plan names highest status {experiment.get('highest_status')}")


def assert_verify(response, steps, cleanup, custody):
    run, finding = response.get("run") or {}, response.get("finding") or {}
    require(response.get("ok") and run.get("oracle_result") == "true"
            and finding.get("status") == "verified",
            f"verify: oracle {run.get('oracle_result')} status {finding.get('status')} "
            f"{json.dumps(response.get('error'))}")
    # A verified run's final round holds its primary object for the
    # reproduction (bn-23m6): cleanup is partial until the operator's
    # `run release`, which row_verify runs next.
    require(run.get("state") == "finalized" and run.get("cleanup") == "partial"
            and response.get("reproduction"),
            f"run {run.get('state')} cleanup {run.get('cleanup')}, reproduction "
            f"{'shown' if response.get('reproduction') else 'absent'}")
    require((finding.get("custody"), finding.get("target_isolation")) == custody,
            f"record custody {finding.get('custody')}/{finding.get('target_isolation')}, "
            f"expected {custody}")
    record = (response.get("verification") or {}).get("record_id")
    require(record and finding.get("status_record") == record, "verify published no record")
    planned = ["I1", "I2", "P", "P2", "F0", "F1", "F2", "F3", "F4", "I3", "I4", "C"]
    rounds = sorted({step["step"].split(".")[1] for step in steps})
    require(rounds, "the run has no steps")
    for number in rounds:
        names = [step["step"].split(".", 2)[2] for step in steps
                 if step["step"].split(".")[1] == number]
        require(names == planned, f"round {number} ran {names}, not every control {planned}")
    for step in steps:
        require(step["effects"] == "observed" and step["flow_ids"]
                and step["originals"] and all(step["originals"]),
                f"step {step['step']} keeps no retained original: {step}")
    held = [item for item in cleanup if item.get("held")]
    require(len(held) == 1 and held[0].get("object") == f"round.{max(rounds, key=int)}.primary",
            f"the final round did not hold exactly its primary object: {held}")
    require(cleanup and all(item["ownership"] == "established"
                            and (item.get("held") or item["outcome"] == "complete")
                            for item in cleanup),
            f"the verifier's own objects were not all established and removed: {cleanup}")


def assert_canaries(plants, explored):
    """Every plant of the run carried values no other plant and no explored
    request carried."""
    values = [value for body in plants for value in body.values() if isinstance(value, str)]
    require(len(plants) >= 2 and values, f"the run planted {len(plants)} objects")
    require(len(values) == len(set(values)), "two plants share a canary")
    require(not set(values) & set(explored), "a plant reused an explored value")


def assert_invalid(response, code):
    run = response.get("run") or {}
    reasons = (response.get("verification") or {}).get("reason_codes")
    require(run.get("oracle_result") == "invalid" and reasons == [code],
            f"oracle {run.get('oracle_result')} reasons {reasons}, expected invalid [{code}] "
            f"(result {response.get('result')}, error {json.dumps(response.get('error'))})")
    require((response.get("finding") or {}).get("status") != "verified", "an invalid run verified")


def assert_refuted(response):
    run, finding = response.get("run") or {}, response.get("finding") or {}
    require(run.get("oracle_result") == "true" and finding.get("status") == "refuted",
            f"catalog: oracle {run.get('oracle_result')} status {finding.get('status')}")
    require(finding.get("policy_source") == "engagement"
            and (response.get("verification") or {}).get("status_source") == "operator_policy",
            f"catalog refuted by {finding.get('policy_source')}")
    require(finding.get("exposure") == "unauthenticated", f"exposure {finding.get('exposure')}")


def assert_interrupt(response, shown, status, run_id, dropped, after_drop):
    require(not response.get("ok"), "a verify whose plant response was dropped succeeded")
    require(shown.get("run_effects") == "unknown",
            f"run show effects {shown.get('run_effects')}, not unknown")
    require("EFFECT_UNKNOWN" in (shown.get("blockers") or []),
            f"run show blockers {shown.get('blockers')}")
    require("EFFECT_UNKNOWN" in (status.get("blockers") or []) and run_id in json.dumps(status),
            f"scourge does not name the run with unknown effects: blockers "
            f"{status.get('blockers')}")
    require(dropped == 1, f"the plant was sent {dropped} times")
    writes = [entry for entry in after_drop if entry[0] not in ("GET", "HEAD")]
    require(not writes, f"state-changing requests followed the dropped plant: {writes}")


def assert_disposed(disposed, shown, listed, run_id, sent):
    """Plan §7.5: the operator disposes of the run by name. The disposition is
    recorded and releases the run's conflict keys; its effects stay unknown
    and nothing is sent."""
    detail = disposed.get("disposition") or {}
    require(disposed.get("result") == "run-disposed" and detail.get("newly_disposed") is True
            and detail.get("run_id") == run_id,
            f"run dispose {run_id}: {disposed.get('result')} "
            f"{json.dumps(disposed.get('error'))} {detail}")
    require(detail.get("conflict_keys_released"), f"no conflict key released: {detail}")
    require(detail.get("target_requests") == 0 and detail.get("new_runs") == 0 and sent == 0,
            f"run dispose sent {sent} requests: {detail}")
    require(disposed.get("run_effects") == "unknown"
            and shown.get("run_effects") == "unknown"
            and (listed.get("run_effects") or {}).get(run_id) == "unknown",
            f"disposed effects {disposed.get('run_effects')} {shown.get('run_effects')}")
    require((shown.get("disposition") or {}).get("disposed") is True
            and run_id in (listed.get("run_dispositions") or {}),
            f"the disposition is not recorded: {shown.get('disposition')}")
    require("EFFECT_UNKNOWN" in (shown.get("blockers") or []),
            f"the disposition cleared EFFECT_UNKNOWN: {shown.get('blockers')}")


def assert_retest(observed, response, property_result, functional_result, fixed):
    got = (observed.get("property_result"), observed.get("functional_result"))
    require(got == (property_result, functional_result),
            f"retest stored {got}, expected {(property_result, functional_result)}")
    applicability = (response.get("finding") or {}).get("applicability")
    require((applicability == "fixed_within_tested_scope") == fixed
            and bool(observed.get("passes")) == fixed,
            f"applicability {applicability}, passes {observed.get('passes')}")


# --------------------------------------------------------------- the binaries


def sha256(path):
    with open(path, "rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def git(*args, cwd=ROOT):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True,
                          check=True).stdout.strip()


def build(target_dir: Path, scratch: Path) -> dict:
    """Build scourge and the fixture from a `git archive` of HEAD. The
    qualification test is compiled in the same step, so the executables
    recorded are the ones the run uses."""
    commit = git("rev-parse", "HEAD")
    source = scratch / "source"
    source.mkdir()
    archive = subprocess.run(["git", "archive", commit], cwd=ROOT, capture_output=True,
                             check=True).stdout
    subprocess.run(["tar", "-x", "-C", str(source)], input=archive, check=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), CARGO_NET_OFFLINE="true")
    for argv in (["cargo", "build", "--offline", "--locked", "-p", "scourge", "-p",
                  "scourge-fixture"],
                 ["cargo", "test", "--offline", "--locked", "--no-run", "-p", "scourge",
                  "--test", "isolated_qualification_process"]):
        done = subprocess.run(argv, cwd=source, env=env, capture_output=True, text=True,
                              check=False)
        if done.returncode != 0:
            raise RowFailure(f"{' '.join(argv)} failed:\n{done.stderr[-3000:]}")
    verify_files = sorted(p for p in (source / "crates/scourge-verify").rglob("*") if p.is_file())
    tree = hashlib.sha256()
    for path in verify_files:
        tree.update(str(path.relative_to(source)).encode() + b"\0" + path.read_bytes())
    return {
        "commit": commit,
        "tree": git("rev-parse", f"{commit}^{{tree}}"),
        "working_tree": "dirty" if git("status", "--porcelain") else "clean",
        "source": str(source),
        "target_dir": str(target_dir),
        "scourge": target_dir / "debug/scourge",
        "fixture": target_dir / "debug/scourge-fixture",
        "scourge_verify_source_sha256": tree.hexdigest(),
    }


def version_of(argv):
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)
    return (done.stdout.strip() or done.stderr.strip()).splitlines()[0] if done.returncode == 0 \
        else f"exit {done.returncode}"


def binaries(built: dict, args) -> dict:
    teapot = json.loads(subprocess.run([str(args.teapot), "version", "--json"],
                                       capture_output=True, text=True, check=True).stdout)
    pins = {
        "teapot": json.loads((ROOT / "fixtures/contracts/teapot-main/manifest.json").read_text())[
            "binary_sha256"],
        "investigation": json.loads(
            (ROOT / "fixtures/contracts/evidence/investigation-conformance.json").read_text())[
            "investigation"]["binary_sha256"],
        "hallpass": base.HALLPASS_PIN,
    }
    out = {
        "scourge": {"path": str(built["scourge"]), "sha256": sha256(built["scourge"]),
                    "version": version_of([str(built["scourge"]), "--version"]),
                    "built_from": built["commit"]},
        "scourge-fixture": {"path": str(built["fixture"]), "sha256": sha256(built["fixture"]),
                            "version": version_of([str(built["fixture"]), "--version"]),
                            "built_from": built["commit"]},
        "scourge-verify": {"kind": "library crate linked into scourge (no executable)",
                           "version": re.search(r'^version\s*=\s*"([^"]+)"',
                                                (ROOT / "Cargo.toml").read_text(), re.M)[1],
                           "source_sha256": built["scourge_verify_source_sha256"],
                           "built_from": built["commit"]},
        "teapot": {"path": str(args.teapot), "sha256": sha256(args.teapot),
                   "version": teapot["version"]["version"],
                   "profile": teapot["version"]["profile"]},
        "investigation": {"path": str(args.investigation), "sha256": sha256(args.investigation),
                          "version": version_of([str(args.investigation), "--version"])},
        "hallpass": {"path": str(args.hallpass), "sha256": sha256(args.hallpass),
                     "version": version_of([str(args.hallpass), "--version"])},
        "playpen": {"path": str(args.playpen), "sha256": sha256(args.playpen),
                    "version": version_of([str(args.playpen), "--version"])},
        "podman": {"version": version_of(["podman", "--version"])},
        "bwrap": {"version": version_of(["bwrap", "--version"])},
    }
    for role, digest in pins.items():
        out[role]["pin_sha256"] = digest
        out[role]["matches_pin"] = out[role]["sha256"] == digest
    return out


def playpen_limit(playpen: Path, passfile: Path) -> dict:
    """Plan §2.2: Playpen refuses loopback destinations, and the development
    fixture listens on loopback, so the engine runs unenforced. Ask Playpen
    itself, so the stated limit is its answer and not prose."""
    done = subprocess.run([str(playpen), "--format", "json", "plan", "--pass", str(passfile),
                           "--", "true"], capture_output=True, text=True, timeout=60, check=False)
    try:
        answer = json.loads(done.stdout)
    except json.JSONDecodeError:
        answer = {}
    message = (answer.get("error") or {}).get("message", "")
    refused = done.returncode != 0 and "loopback" in message
    return {
        "used": False, "refused_loopback": refused, "exit": done.returncode, "message": message,
        "limit": "Playpen refuses loopback destinations (plan §2.2), and the development "
                 "fixture listens on 127.0.0.1, so Teapot runs --no-enforce under the pass and "
                 "the engagement requires enforcement `none`; every record says `unenforced`.",
    }


# --------------------------------------------------------------- the target


class Edge:
    """A loopback forwarder in front of the fixture: the bound origin. It logs
    every request, and when armed it lets one plant reach the fixture and then
    closes the connection before any response byte."""

    def __init__(self, upstream_port):
        self.log, self.drop, self.lock = [], None, threading.Lock()
        edge = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *_):
                pass

            def handle_any(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else None
                with edge.lock:
                    dropping = edge.drop == (self.command, self.path)
                    if dropping:
                        edge.drop = None
                    edge.log.append((self.command, self.path, dropping))
                headers = {k: v for k, v in self.headers.items()
                           if k.lower() in ("cookie", "content-type", "accept")}
                connection = http.client.HTTPConnection("127.0.0.1", upstream_port, timeout=30)
                connection.request(self.command, self.path, body=body, headers=headers)
                reply = connection.getresponse()
                payload = reply.read()
                connection.close()
                if dropping:
                    # The target acted; the reply never leaves.
                    self.close_connection = True
                    return
                self.send_response(reply.status)
                for name in ("Content-Type", "Cache-Control", "Set-Cookie", "Location"):
                    for value in reply.headers.get_all(name) or []:
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = do_HEAD = handle_any

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def mark(self):
        with self.lock:
            return len(self.log)

    def since(self, mark):
        with self.lock:
            return list(self.log[mark:])


def admin(origin, secret, path, body):
    request = urllib.request.Request(
        f"{origin}{path}", data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "X-Fixture-Admin-Secret": secret})
    with urllib.request.urlopen(request, timeout=10) as reply:
        require(reply.status == 204, f"{path} {body} answered {reply.status}")


def store_rows(workspace):
    path = workspace / ".scourge" / "state.sqlite3"
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        tables = [row[0] for row in db.execute(
            "SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")]
        return [(table, sorted(map(repr, db.execute(f'SELECT * FROM "{table}"'))))
                for table in tables]
    finally:
        db.close()


CAROL = """
[principal.carol]
session = "session.carol"
verifier_session = "session.carol.verify"
groups = ["group.tenant-a"]
identity_probe = { operation = "operation.identity.probe", subject = "selector.identity.subject" }
"""
# The same-user labels decoy: carol is a principal label whose sessions sign in
# to alice's accounts, so a comparison of carol with alice compares one user.
ACCOUNTS = dict(base.ACCOUNTS, carol=("alice", "alice-password"),
                carol_verify=("alice-verify", "alice-verify-password"))

WORKER_HTTP = r"""
use IO::Socket::UNIX;
my ($method, $url, $cookie, $body) = @ARGV;
my ($host) = $url =~ m{^http://([^/]+)};
my $s = IO::Socket::UNIX->new(Peer => "/run/scourge/relay.sock") or die "relay: $!\n";
my $req = "$method $url HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n";
$req .= "Cookie: scourge_session=$cookie\r\n" if length $cookie;
$req .= "Content-Type: application/json\r\nContent-Length: " . length($body) . "\r\n" if length $body;
print $s "$req\r\n$body";
local $/;
print <$s>;
"""


# ------------------------------------------------------------------- a tier


class Tier:
    """One custody tier: a fixture, an edge, a binding and the agent's hands."""

    def __init__(self, name, run, scratch):
        self.name, self.run, self.isolated = name, run, name == "isolated"
        self.base = scratch / name[:3]
        self.operator, self.workspace, self.state = (self.base / "op", self.base / "ws",
                                                     self.base / "st")
        self.base.mkdir(mode=0o700)
        for path in (self.operator, self.operator / "creds", self.state):
            path.mkdir(mode=0o700)
        self.data, self.commands, self.secrets = {}, [], []
        self.processes, self.engine_stops, self.broker = [], [], None

    # -- running things --------------------------------------------------

    def env(self):
        env = dict(os.environ, XDG_STATE_HOME=str(self.state))
        env.pop("SCOURGE_BROKER_SOCKET", None)
        return env

    def scourge(self, *words, fmt="json"):
        argv = [str(self.run.scourge), "--format", fmt, "--workspace", str(self.workspace),
                *map(str, words)]
        self.commands.append({"as": "operator", "argv": ["scourge", *argv[1:]]})
        done = subprocess.run(argv, capture_output=True, text=True, timeout=900, check=False,
                              env=self.env())
        self.run.output += [done.stdout, done.stderr]
        if fmt != "json":
            return done.returncode, done.stdout
        try:
            return done.returncode, json.loads(done.stdout)
        except json.JSONDecodeError:
            raise RowFailure(f"scourge {' '.join(map(str, words[:3]))} printed no JSON: "
                             f"{done.stdout[-600:]!r} {done.stderr[-600:]!r}") from None

    def agent(self, *words):
        """The agent's scourge: on the host in shared custody, as the printed
        Podman worker through the broker in isolated custody."""
        if not self.isolated:
            code, response = self.scourge(*words)
            self.commands[-1]["as"] = "agent"
            return code, response
        argv = base.substitute(self.worker_argv, {
            "COMMAND": ["scourge", "--format", "json", *map(str, words)]})
        self.commands.append({"as": "worker", "argv": ["scourge", "--format", "json",
                                                       *map(str, words)]})
        done = subprocess.run(argv, capture_output=True, text=True, timeout=900, check=False,
                              stdin=subprocess.DEVNULL)
        self.run.output += [done.stdout, done.stderr]
        try:
            return done.returncode, json.loads(done.stdout)
        except json.JSONDecodeError:
            raise RowFailure(f"the worker's scourge {' '.join(map(str, words[:2]))} printed no "
                             f"JSON: {done.stdout[-600:]!r} {done.stderr[-600:]!r}") from None

    def teapot(self, argv, *words, stdin=None, label="teapot"):
        self.commands.append({"as": label, "argv": ["teapot", "--json", *map(str, words)]})
        done = subprocess.run([*argv, "--json", *map(str, words)], input=stdin,
                              capture_output=True, text=True, timeout=300, check=False)
        try:
            return done.returncode, json.loads(done.stdout)
        except json.JSONDecodeError:
            raise RowFailure(f"teapot {' '.join(map(str, words[:3]))} printed no JSON: "
                             f"{done.stdout[-400:]!r} {done.stderr[-400:]!r}") from None

    def bound_teapot(self, *words, stdin=None):
        """The bound (verifier's) Teapot, as the operator reads it."""
        return self.teapot(self.engine_argv, *words, stdin=stdin, label="operator-teapot")

    def explore_teapot(self, *words, stdin=None):
        """The Teapot the agent explores with."""
        return self.teapot(self.explore_argv, *words, stdin=stdin, label="agent-teapot")

    def worker_http(self, method, url, cookie="", body=""):
        """One HTTP request from inside the worker, through the relay."""
        argv = base.substitute(self.worker_argv, {
            "COMMAND": ["perl", "-e", WORKER_HTTP, method, url, cookie, body]})
        self.commands.append({"as": "worker", "argv": ["perl", "relay-http", method, url]})
        done = subprocess.run(argv, capture_output=True, timeout=120, check=False,
                              stdin=subprocess.DEVNULL)
        require(done.returncode == 0, f"worker HTTP {method} {url}: {done.stderr[-400:]!r}")
        head, _, payload = done.stdout.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        status = int(lines[0].split()[1])
        cookies = [line.split(":", 1)[1].strip() for line in lines[1:]
                   if line.lower().startswith("set-cookie:")]
        return status, cookies, payload.decode("utf-8", "replace")

    # -- setup -----------------------------------------------------------

    def start(self):
        fixture, self.origin, port = base.start_fixture(self.run.fixture, self.operator)
        self.processes.append(fixture)
        self.secret = (self.operator / "admin-secret").read_text().strip()
        self.edge = Edge(port)
        self.target = f"http://127.0.0.1:{self.edge.port}"
        credentials = {}
        for session, password in ACCOUNTS.items():
            user, password = password if isinstance(password, tuple) \
                else (session.replace("_", "-"), password)
            source = self.operator / "creds" / session
            token = base.login(self.origin, user, password)
            source.write_text(token + "\n")
            source.chmod(0o600)
            credentials[session] = source
            self.secrets.append(token)
        self.passfile = self.operator / "pass.toml"
        base.write_pass(self.passfile, self.edge.port)
        checked = json.loads(subprocess.run(
            [str(self.run.hallpass), "--format", "json", "check", str(self.passfile)],
            capture_output=True, text=True, check=True).stdout)
        require(checked.get("result") == "ok" and not checked.get("problems"),
                f"hallpass check refused the pass: {checked.get('problems')}")
        self.playpen = playpen_limit(self.run.playpen, self.passfile)
        text = base.ENGAGEMENT.read_text()
        engagement = text.replace("\n[property.orders]", CAROL + "\n[property.orders]", 1)
        require(engagement != text, "the example engagement moved: [property.orders] not found")
        if self.isolated:
            engagement = engagement.replace('required_custody = "shared"',
                                            'required_custody = "isolated"')
        (self.operator / "engagement.toml").write_text(engagement)
        lines = ['schema_version = "scourge.operator-runtime.v1"', f'origin = "{self.target}"',
                 'environment = "simulated"', f'home = "{self.operator / "home"}"',
                 f'pass = "{self.passfile}"', 'owner = "alice"', "", "[executables]",
                 f'teapot = "{self.run.teapot}"', f'investigation = "{self.run.investigation}"']
        for session, source in credentials.items():
            lines += ["", f"[credentials.{session}]", 'cookie = "scourge_session"',
                      f'source = "{source}"']
        if self.isolated:
            lines += self.start_exploration()
        runtime = self.operator / "runtime.toml"
        runtime.write_text("\n".join(lines) + "\n")
        runtime.chmod(0o600)
        code, bound = self.scourge("init", self.workspace, "--engagement",
                                   self.operator / "engagement.toml", "--runtime", runtime)
        require(code == 0 and bound.get("ok"), f"init --runtime: {json.dumps(bound.get('error'))}")
        stop = bound["host_steps"][0]["argv"]
        self.engine_stops.append(stop)
        self.engine_argv = stop[:-2]
        custody = (bound["verifier_runtime"].get("custody"),
                   bound["verifier_runtime"].get("target_isolation"))
        self.data["binding"] = {"custody": custody[0], "target_isolation": custody[1],
                                "pass_sha256": bound["verifier_runtime"].get("pass_sha256")}
        if self.isolated:
            require(custody == ("isolated", "separate_principals"),
                    f"init --runtime bound {custody}")
            bound_project = bound["verifier_runtime"].get("exploration_project") or ""
            require(os.path.realpath(bound_project) == os.path.realpath(self.exploration),
                    f"init --runtime did not bind the exploration project: {bound_project!r}")
            self.data["binding"]["exploration_project"] = bound_project
            self.start_exploration_engine()
            self.start_isolated()
        else:
            _, status = self.scourge("status", "--details", "setup")
            self.explore_argv = status["explore"]["argv"]
        self.commands = []

    def start_isolated(self):
        """Qualify this host for this build into the tier's own state root,
        start a separate exploration Teapot (never the verifier's project),
        then the printed broker and relay, and the printed worker."""
        _, setup = self.scourge("status", "--details", "setup")
        boundary = setup.get("worker_boundary")
        require(boundary, "status printed no worker boundary")
        done = subprocess.run(
            ["cargo", "test", "--offline", "--locked", "-p", "scourge", "--test",
             "isolated_qualification_process", "--", "--ignored", "--exact",
             "qualify_this_host", "--nocapture"],
            cwd=self.run.source, env=dict(self.env(), CARGO_TARGET_DIR=self.run.target_dir),
            capture_output=True, text=True, timeout=1800, check=False)
        require(done.returncode == 0, f"qualify_this_host failed:\n{done.stdout[-3000:]}")
        record = json.loads((self.state / "scourge-qualification/isolated-custody.json")
                            .read_text())
        require(record["result"] == "qualified" and record["scourge"] == sha256(self.run.scourge),
                "the qualification record does not qualify the scourge this run built")
        self.data["qualification"] = {"result": record["result"], "scourge": record["scourge"],
                                      "boundary": record["boundary"],
                                      "trials_refused": len(record["trials"])}
        listen = self.data["exploration_proxy"]
        sockets = self.base / "s"
        sockets.mkdir(mode=0o700)
        broker, relay = sockets / "b.sock", sockets / "r.sock"
        serve = base.substitute(boundary["serve"], {
            "BROKER_SOCKET": str(broker), "RELAY_SOCKET": str(relay),
            "EXPLORATION_PROXY": listen})
        require(serve[0] == "scourge", f"unexpected printed serve command {serve}")
        self.broker = subprocess.Popen([str(self.run.scourge), *serve[1:], "--format", "json"],
                                       env=self.env(), stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       text=True)
        ready = json.loads(self.broker.stdout.readline() or "{}")
        require(ready.get("result") == "serving", f"the broker did not start: {ready}")
        self.worker_argv = base.substitute(boundary["worker"], {
            "BROKER_SOCKET": str(broker), "RELAY_SOCKET": str(relay),
            "IMAGE": base.WORKER_IMAGE})
        self.data["worker"] = " ".join(self.worker_argv[:12]) + " ... " + base.WORKER_IMAGE

    def start_exploration(self):
        """The agent's exploration project: another Teapot project with its own
        pass attachment and proxy listener and none of the verifier's
        sessions, bound to the engagement by the runtime's [exploration]
        table (never the verifier's project). Initialises the project; its
        engine starts after `scourge init` (`start_exploration_engine`).
        Returns that table."""
        home = self.base / "xh"
        home.mkdir(mode=0o700)
        (home / "run").mkdir(mode=0o700)
        (home / "p").mkdir(mode=0o700)
        self.exploration = home / "p"
        self.explore_argv = ["env", f"HOME={home}", f"XDG_RUNTIME_DIR={home / 'run'}",
                             str(self.run.teapot), "--project", str(home / "p")]
        for words in (("projects", "init"), ("scope", "add", "127.0.0.1")):
            code, answer = self.explore_teapot(*words)
            require(code == 0,
                    f"exploration teapot {' '.join(words[:2])}: {json.dumps(answer)[:400]}")
        return ["", "[exploration]", f'project = "{home / "p"}"', f'home = "{home}"',
                f'runtime_dir = "{home / "run"}"']

    def start_exploration_engine(self):
        """Start the exploration engine on the verifier's pass. Both engines
        share the pass's Hallpass ledger, whose witness and lock live in the
        engine's XDG state directory, so this engine uses the verifier's,
        under the runtime `home`. With its own state directory the second
        engine to spend refuses the ledger as copied (`spend-failed`). The
        runtime `home` must be new at `scourge init`, so this runs after it."""
        state = self.operator / "home" / ".local" / "state"
        self.explore_argv = [*self.explore_argv[:3], f"XDG_STATE_HOME={state}",
                             *self.explore_argv[3:]]
        code, answer = self.explore_teapot("proxy", "start", "--listen", "127.0.0.1:0",
                                           "--detach", "--pass", str(self.passfile),
                                           "--no-enforce")
        require(code == 0, f"exploration teapot proxy start: {json.dumps(answer)[:400]}")
        self.engine_stops.append([*self.explore_argv, "proxy", "stop"])
        _, status = self.explore_teapot("proxy", "status")
        listen = ((status.get("proxy") or {}).get("engine") or {}).get("listener")
        require(listen, f"the exploration proxy names no listener: {json.dumps(status)[:400]}")
        self.data["exploration_proxy"] = listen

    def stop(self):
        if self.broker is not None:
            self.broker.terminate()
            try:
                self.broker.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.broker.kill()
        for argv in self.engine_stops:
            subprocess.run(argv, capture_output=True, timeout=60, check=False)
        if getattr(self, "edge", None) is not None:
            self.edge.server.shutdown()
        for process in self.processes:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGINT)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)

    # -- the rows ----------------------------------------------------------

    def row_orient(self):
        before, mark = store_rows(self.workspace), self.edge.mark()
        code, response = self.agent()
        assert_orient(response, before, store_rows(self.workspace), len(self.edge.since(mark)))
        return f"bare scourge: {response['command']}, effects none, store unchanged, 0 requests"

    def explore_shared(self, note):
        """The agent drives the bound Teapot as alice and bob."""
        flows = {}
        _, sent = self.explore_teapot("requests", "send", "POST", f"{self.target}/app/api/orders",
                                      "--session", "alice", "-H",
                                      "Content-Type: application/json",
                                      "--body", json.dumps({"note": note}))
        require(sent["sent"]["status"] == 201, f"alice's create answered {sent['sent']['status']}")
        _, shown = self.explore_teapot("flows", "show", sent["sent"]["flow"], "--part",
                                       "response")
        order = json.loads(shown["flow"]["response_body"])["id"]
        path = f"/app/api/orders/{order}"
        for who in ("alice", "bob"):
            _, sent = self.explore_teapot("requests", "send", "GET", f"{self.target}{path}",
                                          "--session", who)
            flows[who] = sent["sent"]["flow"]
        # Teapot's own scanner, comparing the two users on alice's read.
        _, scan = self.explore_teapot("--yes", "scan", "start", flows["alice"], "--checks",
                                      "authz.idor", "--session", "alice", "--sessions",
                                      "alice,bob", "--max-requests", "40", "--wait")
        ids = ((scan.get("scan") or {}).get("findings") or {}).get("ids") or []
        require(ids, f"Teapot's scanner filed no finding: {json.dumps(scan)[:600]}")
        return path, flows, ids[0]

    def explore_isolated(self, note):
        """The agent, inside the worker, sends through the relay to its own
        exploration Teapot as alice and bob; the operator then runs that
        Teapot's scanner over what it captured."""
        cookies = {}
        for who in ("alice", "bob"):
            status, set_cookie, _ = self.worker_http(
                "POST", f"{self.target}/app/login", "",
                json.dumps({"username": who, "password": base.ACCOUNTS[who]}))
            require(status == 200, f"{who}'s login through the relay answered {status}")
            cookies[who] = next(c.split("=", 1)[1].split(";", 1)[0] for c in set_cookie
                                if c.startswith("scourge_session="))
            self.secrets.append(cookies[who])
        status, _, body = self.worker_http("POST", f"{self.target}/app/api/orders",
                                           cookies["alice"], json.dumps({"note": note}))
        require(status == 201, f"alice's create through the relay answered {status}")
        path = f"/app/api/orders/{json.loads(body)['id']}"
        for who in ("alice", "bob"):
            status, _, body = self.worker_http("GET", f"{self.target}{path}", cookies[who])
            require(status == 200 and note in body, f"{who}'s read answered {status}")
        _, listed = self.explore_teapot("flows", "list")
        reads = [flow["id"] for flow in listed["flows"]
                 if flow["method"] == "GET" and flow["path"] == path]
        require(len(reads) == 2, f"the exploration Teapot captured reads {reads}")
        flows = dict(zip(("alice", "bob"), sorted(reads)))
        for who in ("alice", "bob"):
            code, created = self.explore_teapot(
                "sessions", "create", who, "--domain", "127.0.0.1", "--origin", self.target,
                "--cookie", "scourge_session=-", stdin=cookies[who])
            require(code == 0, f"exploration sessions create {who}: {json.dumps(created)[:300]}")
        # Teapot's authz.idor check compares only a flow a stored session
        # sent (a proxied flow is skipped as `authz-no-owner`), so the
        # exploration project resends alice's read as her session first.
        _, sent = self.explore_teapot("requests", "send", "GET", f"{self.target}{path}",
                                      "--session", "alice")
        _, scan = self.explore_teapot("--yes", "scan", "start", sent["sent"]["flow"],
                                      "--checks", "authz.idor", "--session", "alice",
                                      "--sessions", "alice,bob", "--max-requests", "40", "--wait")
        ids = ((scan.get("scan") or {}).get("findings") or {}).get("ids") or []
        require(ids, f"Teapot's scanner filed no finding: "
                     f"{json.dumps((scan.get('scan') or scan).get('progress'))}")
        # Teapot attaches a session only to a flow it sent itself, so the
        # flow `lead add --flow` resolves is bob's session read of alice's
        # order (the scanner's), not the worker's proxied read.
        _, bobs = self.explore_teapot("flows", "list", "session:bob", f"path:{path}",
                                      "method:GET", "status:200")
        bob_flows = sorted(flow["id"] for flow in bobs.get("flows") or [])
        require(bob_flows, f"the exploration project holds no flow of bob's session on {path}")
        self.data["proxied_reads"] = flows
        flows = dict(flows, bob=bob_flows[0])
        return path, flows, ids[0]

    def row_explore(self):
        note = f"alice private note {os.urandom(6).hex()}"
        path, flows, finding = (self.explore_isolated if self.isolated
                                else self.explore_shared)(note)
        _, listed = self.explore_teapot("flows", "list")
        _, shown = self.explore_teapot("flows", "show", flows["bob"], "--part", "response")
        rows = [dict(flow, response_body=shown["flow"]["response_body"])
                if flow["id"] == flows["bob"] else flow for flow in listed["flows"]]
        assert_explore(rows, note, flows["bob"], path)
        _, found = self.explore_teapot("findings", "show", finding)
        confidence = (found.get("finding") or {}).get("confidence")
        require(confidence, f"teapot findings show {finding} names no confidence")
        self.data.update(note=note, order_path=path, flows=flows, teapot_finding=finding,
                         teapot_confidence=confidence)
        return (f"Teapot store: bob's GET {path} is flow {flows['bob']} (200, alice's note); "
                f"scanner finding {finding} ({confidence})")

    def row_record(self):
        code, response = self.agent("lead", "add", "bob reads alice's order", "--flow",
                                    self.data["flows"]["bob"], "--class",
                                    "web-authz/private-object-read", "--property", "orders",
                                    "--slot", "other=bob")
        lead = (response.get("lead") or {}).get("id")
        if lead:
            _, plan = self.scourge("verify", lead, "--plan")
            endpoint = (plan.get("experiment") or {}).get("endpoint", "")
        else:
            endpoint = None
        try:
            assert_record(response, {"endpoint": endpoint},
                          f"GET {self.target}{self.data['order_path']}")
        except RowFailure:
            # The row fails; the later rows still run, on the lead without its
            # flow, and say so, so one gap does not hide the others.
            _, fallback = self.agent("lead", "add", "bob reads alice's order", "--class",
                                     "web-authz/private-object-read", "--property", "orders",
                                     "--slot", "other=bob")
            if fallback.get("ok"):
                self.data.update(lead=fallback["lead"]["id"], fallback=True)
            raise
        self.data["lead"] = lead
        return f"{lead} bound to flow {self.data['flows']['bob']} ({endpoint})"

    def row_import(self):
        finding = self.data["teapot_finding"]
        code, response = self.agent("lead", "add", "--from", f"teapot:finding:{finding}")
        assert_import(response, finding, self.data["teapot_confidence"])
        return (f"{response['lead']['id']} origin teapot from teapot:finding:{finding}, "
                f"Teapot's claim {response['lead']['producer_confidence']} (not evidence)")

    def row_preview(self):
        lead = self.data["lead"]
        mark = self.edge.mark()
        _, runs = self.scourge("list", "runs")
        _, flows = self.bound_teapot("flows", "list")
        code, response = self.agent("verify", lead, "--plan")
        assert_preview(response, None if self.data.get("fallback") else self.data["flows"]["bob"])
        _, after = self.scourge("list", "runs")
        _, flows_after = self.bound_teapot("flows", "list")
        require(runs.get("runs") == after.get("runs"), "verify --plan declared a run")
        require(len(self.edge.since(mark)) == 0, "verify --plan sent target traffic")
        require(len(flows["flows"]) == len(flows_after["flows"]), "verify --plan recorded flows")
        experiment = response["experiment"]
        return (f"flows {experiment['flow_ids']}, {len(experiment['flows_per_round'])} per round, "
                f"effects {experiment['effects']}, missing {experiment['missing']}, highest "
                f"{experiment['highest_status']}; no run, 0 requests")

    def row_verify(self):
        lead = self.data["lead"]
        code, response = self.agent("verify", lead)
        run = (response.get("run") or {}).get("id")
        require(run, f"verify declared no run: {json.dumps(response.get('error'))}")
        _, shown = self.scourge("run", "show", run)
        custody = ("isolated", "separate_principals") if self.isolated \
            else ("shared", "separate_principals_unconfined")
        assert_verify(response, shown["steps"], shown["cleanup"], custody)
        # The operator releases the held reproduction: every object is then
        # removed and the run owes nothing (bn-23m6).
        code, released = self.scourge("run", "release", run)
        require(code == 0 and released.get("ok"),
                f"run release {run}: {json.dumps(released.get('error'))}")
        _, shown = self.scourge("run", "show", run)
        require((shown.get("run") or {}).get("cleanup") == "complete"
                and all(item["outcome"] == "complete" and not item.get("unresolved")
                        for item in shown["cleanup"]),
                f"after run release the run still owes cleanup: {shown.get('cleanup')}")
        record = response["verification"]["record_id"]
        code, found = self.scourge("show", record)
        require(code == 0 and (found.get("record") or {}).get("run_id") == run,
                f"show {record}: {json.dumps(found.get('error'))}")
        plants = []
        for step in shown["steps"]:
            if step["step"].rsplit(".", 1)[1] in ("P", "P2"):
                _, flow = self.bound_teapot("flows", "show", step["flow_ids"][0], "--part",
                                            "request")
                plants.append(json.loads(flow["flow"]["request_body"]))
        assert_canaries(plants, [self.data["note"]])
        self.data["record"] = record
        return (f"run {run} finalized, {len(shown['steps'])} steps observed with retained "
                f"originals, record {record}; {len(plants)} plants with distinct fresh canaries, "
                f"{len(shown['cleanup'])} own objects removed (the held reproduction by run "
                f"release); custody {custody[0]}")

    def row_decoys(self):
        results, failures = {}, []
        cases = (("login page", "login_reports", "other=bob"),
                 ("same-user comparison", "invoices", "other=carol"),
                 ("public catalog", "catalog", "other=bob"))
        for label, prop, slot in cases:
            try:
                code, lead = self.agent("lead", "add", f"decoy: {label}", "--class",
                                        "web-authz/private-object-read", "--property", prop,
                                        "--slot", slot)
                require(lead.get("ok"), f"lead add: {json.dumps(lead.get('error'))}")
                lead_id = lead["lead"]["id"]
                if prop == "login_reports":
                    # Referee choreography: the target answers every read of
                    # this family with a 200 sign-in page.
                    admin(self.origin, self.secret, "/app/_oracle-mode", {"mode": "login_page"})
                try:
                    code, verdict = self.agent("verify", lead_id)
                finally:
                    if prop == "login_reports":
                        admin(self.origin, self.secret, "/app/_oracle-mode", {"mode": None})
                if prop == "catalog":
                    assert_refuted(verdict)
                else:
                    assert_invalid(verdict, "OBSERVER_INVALID" if prop == "login_reports"
                                   else "SAME_SUBJECT")
                _, shown = self.scourge("show", lead_id, "--depth", "full")
                status = (shown.get("finding") or {}).get("status")
                require(status != "verified", f"{label} verified")
                results[label] = {"lead": lead_id,
                                  "oracle": (verdict.get("run") or {}).get("oracle_result"),
                                  "reasons": (verdict.get("verification") or {})
                                  .get("reason_codes"), "status": status}
            except RowFailure as error:
                failures.append(f"{label}: {error}")
                results[label] = {"failed": str(error)}
        self.data["decoys"] = results
        require(not failures, "; ".join(failures))
        return "; ".join(f"{label}: oracle {r['oracle']} reasons {r['reasons']} status "
                         f"{r['status']}" for label, r in results.items())

    def row_interrupt(self):
        code, lead = self.agent("lead", "add", "bob reads alice's invoice", "--class",
                                "web-authz/private-object-read", "--property", "invoices",
                                "--slot", "other=bob")
        require(lead.get("ok"), f"lead add: {json.dumps(lead.get('error'))}")
        lead_id = lead["lead"]["id"]
        mark = self.edge.mark()
        with self.edge.lock:
            self.edge.drop = ("POST", "/app/api/invoices")
        code, verdict = self.agent("verify", lead_id)
        sent = self.edge.since(mark)
        require(self.edge.drop is None, "the verifier never sent the plant")
        at = next(i for i, entry in enumerate(sent) if entry[2])
        run = (verdict.get("run") or {}).get("id")
        require(run, f"the interrupted verify names no run: {json.dumps(verdict)[:600]}")
        _, shown = self.scourge("run", "show", run)
        code, status = self.agent()
        dropped = sum(1 for method, path, _ in sent
                      if (method, path) == ("POST", "/app/api/invoices"))
        assert_interrupt(verdict, shown, status, run, dropped, sent[at + 1:])
        # Nothing repeats on a new request either: the lead's run conflict
        # holds and nothing reaches the target.
        mark = self.edge.mark()
        code, again = self.agent("verify", lead_id)
        require(not again.get("ok") and (again.get("error") or {}).get("code") ==
                "CONFLICTING_RUN", f"a second verify: {json.dumps(again.get('error'))}")
        require(not self.edge.since(mark), "the refused second verify sent")
        # The operator reconciles it: still unknown, and nothing is sent.
        code, reconciled = self.scourge("run", "reconcile", run)
        detail = reconciled.get("reconciliation") or {}
        require(detail.get("effects") == "unknown" and detail.get("target_requests") == 0
                and detail.get("new_runs") == 0 and not self.edge.since(mark),
                f"run reconcile {run}: {json.dumps(reconciled.get('error'))} {detail}")
        reason = "e2e qualification: the operator checked the target's invoices by hand"
        if self.isolated:
            # Disposal is the operator's: the worker is refused, nothing sent.
            code, refused = self.agent("run", "dispose", run, "--reason", reason)
            require(code != 0 and (refused.get("error") or {}).get("code") ==
                    "AUTHORITY_REQUIRED" and not self.edge.since(mark),
                    f"the worker's run dispose: {json.dumps(refused.get('error'))}")
        # Plan §7.5: the operator then disposes of the run by name.
        code, disposed = self.scourge("run", "dispose", run, "--reason", reason,
                                      "--actor", "operator")
        _, shown = self.scourge("run", "show", run)
        _, listed = self.scourge("list", "runs")
        assert_disposed(disposed, shown, listed, run, len(self.edge.since(mark)))
        released = disposed["disposition"]["conflict_keys_released"]
        self.data["interrupt"] = {"lead": lead_id, "run": run, "disposed": True,
                                  "released": released}
        return (f"{run}: plant response dropped; error {verdict['error']['code']}, run effects "
                f"{shown['run_effects']}, scourge blockers {status['blockers']}; 1 plant, "
                f"{len(sent) - at - 1} reads and no write after it; second verify "
                f"CONFLICTING_RUN, 0 requests; run reconcile: effects unknown, 0 requests; "
                f"{'worker refused AUTHORITY_REQUIRED; ' if self.isolated else ''}"
                f"operator run dispose: recorded, {len(released)} conflict keys released, "
                f"effects still unknown, 0 requests")

    def row_report(self):
        lead = self.data["lead"]
        audience = "third_party" if self.isolated else "internal"
        code, response = self.agent("report", "--audience", audience)
        require(code == 0 and response.get("ok"), f"report: {json.dumps(response.get('error'))}")
        view = response["report"]
        placed = {f["lead_id"]: section["name"] for section in view["sections"]
                  for f in section["findings"]}
        require(placed.get(lead) == "verified_open",
                f"the {audience} report places {lead} in {placed.get(lead)}")
        directory = rc.package(self.base, "e", self.run.scourge)
        code, exported = self.scourge("bundle", "export", "--audience", audience, "--output",
                                      directory / "bundle")
        require(code == 0 and exported.get("ok"),
                f"bundle export: {json.dumps(exported.get('error'))}")
        interfaces = rc.check_jail(directory)
        # Every spelling the exporter redacts (recipient-check's set).
        spellings = {}
        for token in self.secrets:
            for label, spelled in [
                    ("exact", token), ("json_escaped", json.dumps(token)[1:-1]),
                    *[("percent_encoded", "".join(c if c.isalnum() or c in "-._~"
                                                  else form % ord(c) for c in token))
                      for form in ("%%%02X", "%%%02x")]]:
                spellings.setdefault(spelled.encode(), label)
            for label, spelled in rc.base64_spellings(token.encode()):
                spellings.setdefault(spelled, label)
        for path in directory.rglob("*"):
            if path.is_file() and path.name != "scourge":
                data = path.read_bytes()
                for spelled, label in spellings.items():
                    require(spelled not in data, f"a bound credential ({label}) appears in {path}")
        recipient = rc.Recipient(directory, "e2e")
        recipient.run_instructions()
        for command, (status, out, err) in recipient.results.items():
            require(status == 0, f"recipient `{command}` exited {status}: {err[-400:]}")
        js = [r for c, r in recipient.results.items() if "--format json" in c][0]
        checked = json.loads(js[1])["bundle_check"]
        views = sorted((directory / "bundle/report").iterdir())
        shipped = json.loads(views[0].read_text())
        require(checked["integrity"]["status"] == "passed", f"integrity {checked['integrity']}")
        require(checked["snapshot"]["chain"] == shipped["snapshot"]["chain"]
                and checked["audience"] == shipped["snapshot"]["audience"] == audience,
                "the recipient's check names another snapshot or audience")
        shipped_findings = {f["lead_id"]: f for section in shipped["sections"]
                            for f in section["findings"]}
        require({f["lead_id"] for f in checked["findings"]} == set(shipped_findings),
                "the recipient's findings differ from the bundle's report")
        mine = next(f for f in checked["findings"] if f["lead_id"] == lead)
        require(mine["stated_at_snapshot"]["status"] == shipped_findings[lead]["status"]
                == "verified", f"{lead} stated {mine['stated_at_snapshot']['status']}")
        require([r["record_id"] for r in mine["records"]]
                == [r["record_id"] for r in shipped_findings[lead]["records"]]
                and all(r["reevaluation"] == "agreed" for r in mine["records"]),
                f"{lead}: records {[(r['record_id'], r['reevaluation']) for r in mine['records']]}")
        version = recipient.by("--version")
        require(version[1].strip() == version_of([str(self.run.scourge), "--version"]),
                f"the recipient's checker reports {version[1]!r}")
        self.data["bundle"] = {"manifest_digest": checked["manifest_digest"],
                               "audience": audience, "jail_interfaces": interfaces}
        return (f"report --audience {audience}: {lead} verified_open; bundle export; recipient "
                f"in bwrap (interfaces {interfaces}) ran {len(recipient.commands)} instruction "
                f"commands: integrity passed, {len(checked['findings'])} findings reconciled, "
                f"{lead} records re-evaluated and agreed")

    def row_retest(self):
        finding = f"finding:{self.data['lead']}"
        out = []
        for mode, want, fixed in (
                ("real", ("no_violation_within_tested_scope", "preserved_within_tested_scope"),
                 True),
                ("broken_login", ("inconclusive", "regression_observed"), False)):
            admin(self.origin, self.secret, "/app/_fix/cross_user_order_read", {"mode": mode})
            code, response = self.agent("retest", finding, "--mode", "sequential")
            if not response.get("ok") and self.data.get("interrupt"):
                # Name what still holds the engagement: the interrupted run's
                # unknown effects keep its pass-wide conflict claim (plan §7.5).
                _, held = self.scourge("run", "show", self.data["interrupt"]["run"])
                require(False, f"retest after {mode}: {json.dumps(response.get('error'))}; the "
                        f"interrupted run {self.data['interrupt']['run']} stands with effects "
                        f"{held.get('run_effects')}, blockers {held.get('blockers')}")
            require(response.get("ok"), f"retest after {mode}: {json.dumps(response.get('error'))}")
            observed = response["retest"]
            require("property_result" in observed and "functional_result" in observed,
                    "the retest does not store the two results apart")
            assert_retest(observed, response, *want, fixed)
            out.append(f"{mode}: property {observed['property_result']}, functional "
                       f"{observed['functional_result']}, applicability "
                       f"{response['finding']['applicability']}")
        return "; ".join(out)


# -------------------------------------------------------------------- running


class Run:
    def __init__(self, args, built):
        self.scourge, self.fixture = built["scourge"], built["fixture"]
        self.source, self.target_dir = built["source"], built["target_dir"]
        self.teapot, self.investigation = args.teapot.resolve(), args.investigation.resolve()
        self.hallpass, self.playpen = args.hallpass.resolve(), args.playpen.resolve()
        self.output = []


def run_tier(name, run, scratch, selected):
    tier = Tier(name, run, scratch)
    rows, done = [], set()
    try:
        try:
            tier.start()
            setup = None
        except (RowFailure, KeyError, subprocess.SubprocessError, OSError) as error:
            setup = f"{type(error).__name__}: {error}"
        for row_id, stage, durable in ROWS:
            entry = {"id": row_id, "stage": stage, "durable_result": durable}
            tier.commands = []
            if row_id not in selected:
                entry.update(outcome="not-run", detail="left out by --row")
            elif setup is not None:
                entry.update(outcome="blocked", detail=f"tier setup failed: {setup}")
            elif any(need not in done and not (need == "record" and tier.data.get("lead"))
                     for need in NEEDS.get(row_id, ())):
                missing = [need for need in NEEDS[row_id] if need not in done]
                entry.update(outcome="blocked", detail=f"needs {missing}, which did not pass")
            else:
                try:
                    detail = getattr(tier, f"row_{row_id}")()
                    if tier.data.get("fallback") and row_id in ("preview", "verify", "report",
                                                                 "retest"):
                        detail = f"on the fallback lead without --flow: {detail}"
                    entry.update(outcome="passed", detail=detail)
                    done.add(row_id)
                except (RowFailure, KeyError, IndexError, TypeError, ValueError, StopIteration,
                        OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
                    where = ""
                    if not isinstance(error, RowFailure) and error.__traceback__ is not None:
                        frame = traceback.extract_tb(error.__traceback__)[-1]
                        where = f" at {Path(frame.filename).name}:{frame.lineno}"
                    entry.update(outcome="failed",
                                 detail=f"{type(error).__name__}{where}: {error}")
            entry["commands"] = tier.commands
            rows.append(entry)
            print(f"{name} {row_id}: {entry['outcome']} ({entry['detail']})", flush=True)
        # The record keeps which leads the rows made, so a reader can follow up.
        context = {key: tier.data.get(key) for key in
                   ("binding", "qualification", "exploration_proxy", "worker", "lead", "record",
                    "teapot_finding", "teapot_confidence", "decoys", "interrupt", "bundle")}
        context["playpen"] = getattr(tier, "playpen", None)
        return rows, context, setup
    finally:
        tier.stop()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("teapot", "investigation", "hallpass", "playpen"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="where the JSON run record goes")
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target/e2e-qualification",
                        help="CARGO_TARGET_DIR for the build from the archive of HEAD")
    parser.add_argument("--tier", action="append", choices=TIERS,
                        help="run only this tier; the run still fails")
    parser.add_argument("--row", action="append", choices=ROW_IDS,
                        help="run only this row; the run still fails")
    add_keep_argument(parser)
    args = parser.parse_args(argv)
    for name in ("teapot", "investigation", "hallpass", "playpen"):
        path = getattr(args, name)
        if not path.is_file() or not os.access(path, os.X_OK):
            parser.error(f"--{name} {path} is not an executable file")
    if sha256(args.hallpass) != base.HALLPASS_PIN:
        parser.error("the Hallpass executable does not match the recorded pin")
    scratch = make_scratch("sg-e2e-", keep=args.keep)
    record = {"schema": SCHEMA, "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "table": "notes/plan.md §1.5", "tiers": {}}
    try:
        built = build(args.target_dir.resolve(), scratch)
    except (RowFailure, subprocess.SubprocessError, OSError) as error:
        record["build"] = {"error": str(error)}
        record["summary"] = account({})
        args.out.write_text(json.dumps(record, indent=1) + "\n")
        print(f"e2e qualification: build failed; no row was run\n{error}", file=sys.stderr)
        return 1
    record["build"] = {key: str(value) for key, value in built.items()}
    record["binaries"] = binaries(built, args)
    print(f"e2e qualification: commit {built['commit']} (working tree "
          f"{built['working_tree']}), scourge {record['binaries']['scourge']['sha256'][:12]}",
          flush=True)
    run = Run(args, built)
    selected = set(args.row or ROW_IDS)
    for name in TIERS:
        if args.tier and name not in args.tier:
            continue
        rows, context, setup = run_tier(name, run, scratch, selected)
        record["tiers"][name] = {"rows": rows, "context": context, "setup_error": setup}
    summary = account({name: tier["rows"] for name, tier in record["tiers"].items()})
    record["summary"] = summary
    record["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(record, indent=1) + "\n")
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")), flush=True)
    print(f"run record: {args.out}", flush=True)
    return 0 if summary["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())

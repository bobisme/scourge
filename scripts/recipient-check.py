#!/usr/bin/env python3
"""Check an exported report and bundle on a clean recipient machine (bn-1td,
bn-3d3o).

The producer half plays the operator, as `retest-fixture-check.py` does: it
runs the development fixture as an ordinary process, takes one lead to a
verified finding on the native Teapot and Investigation, retests it against
the real fix, and writes the report and the bundle with `scourge report` and
`scourge bundle export`. The recipient half is a fresh bubblewrap jail with no
network, an empty home and no source tree, holding only the export directory:
the report views, the bundle, the checker binary and
`docs/recipient-instructions.md`. It runs only the commands that file shows,
in order, and reconciles what they print with the producer's report.

The bound session cookies ride on every flow of the development fixture. The
redacted export ships those flows redacted in place, so the recipient must
re-evaluate capability, causality, observation, oracle and reproduction and
agree, while no bound credential byte appears in any exported file.

Records the producer's and the recipient's `scourge --version` and the SHA-256
of the checker binary in `recipient-check.json` under --output.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTRUCTIONS = ROOT / "docs/recipient-instructions.md"
ISSUE = "cross_user_order_read"

import importlib.util

sys.path.insert(0, str(ROOT / "scripts"))
from scratch import make_scratch  # noqa: E402

spec = importlib.util.spec_from_file_location("retest_fixture_check", ROOT / "scripts/retest-fixture-check.py")
rt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rt)
base = rt.base


def fail(message):
    sys.exit(f"recipient-check: FAIL: {message}")


rt.fail = fail
base.fail = fail


def base64_spellings(value):
    """The base64 characters that carry `value` alone at each of the three
    byte alignments, in both alphabets, as (label, bytes): the characters
    that mix in a neighbouring byte are trimmed, so each occurs wherever the
    value sits in a longer encoded body, padded or not (bn-1tbf)."""
    found = {}
    for offset in range(3):
        encoded = base64.b64encode(bytes(offset) + value).rstrip(b"=")
        inner = encoded[(8 * offset + 5) // 6:8 * (offset + len(value)) // 6]
        found.setdefault(inner, f"base64_standard(offset={offset})")
        found.setdefault(inner.translate(bytes.maketrans(b"+/", b"-_")), f"base64_url_safe(offset={offset})")
    return [(label, inner) for inner, label in found.items()]


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def instruction_commands(text):
    """The commands a recipient runs: one per line of each ```sh block."""
    commands = []
    for block in re.findall(r"```sh\n(.*?)```", text, re.S):
        commands += [line.strip() for line in block.splitlines()
                     if line.strip() and not line.strip().startswith("#")]
    return commands


def jail(export, command, stdin=None):
    """Run one recipient command in a fresh jail: no network, no source
    tree, a tmpfs home, the export mounted read-only as the working directory."""
    argv = ["bwrap", "--unshare-all", "--die-with-parent", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home/recipient",
            "--ro-bind", str(export), "/export", "--chdir", "/export",
            "--setenv", "HOME", "/home/recipient", "--setenv", "PATH", "/usr/bin",
            "--setenv", "LANG", "C.UTF-8", "/bin/sh", "-c", command]
    result = subprocess.run(argv, capture_output=True, text=True, timeout=300, check=False)
    return result.returncode, result.stdout, result.stderr


def produce(args, root):
    """Producer: verify, retest against the real fix, report and export.
    Returns (workspace, ws argv, lead id, secrets files)."""
    scourge_bin, fixture_bin = args.scourge.resolve(), args.fixture.resolve()
    hallpass = args.hallpass.resolve()
    if base.sha256(hallpass) != base.HALLPASS_PIN:
        fail("the Hallpass executable does not match the recorded pin")
    operator, workspace = root / "operator", root / "workspace"
    operator.mkdir(mode=0o700)
    (operator / "creds").mkdir(mode=0o700)
    a_proc, a_origin, a_port, a_secret = rt.start_instance(fixture_bin, operator / "build-under-test")
    state = {"processes": [a_proc]}
    credentials = {}
    for session, password in base.ACCOUNTS.items():
        user = session.replace("_", "-")
        source = operator / "creds" / session
        source.write_text(base.login(a_origin, user, password) + "\n")
        source.chmod(0o600)
        credentials[session] = source
    passfile = operator / "pass.toml"
    base.write_pass(passfile, a_port)
    runtime = operator / "runtime.toml"
    lines = ['schema_version = "scourge.operator-runtime.v1"', f'origin = "{a_origin}"',
             'environment = "simulated"', f'home = "{operator / "home"}"', f'pass = "{passfile}"',
             'owner = "alice"', "", "[executables]", f'teapot = "{args.teapot.resolve()}"',
             f'investigation = "{args.investigation.resolve()}"', f'hallpass = "{hallpass}"']
    for session, source in credentials.items():
        lines += ["", f"[credentials.{session}]", 'cookie = "scourge_session"', f'source = "{source}"']
    runtime.write_text("\n".join(lines) + "\n")
    runtime.chmod(0o600)
    _, bound = base.scourge(scourge_bin, "init", workspace, "--engagement", base.ENGAGEMENT, "--runtime", runtime)
    state["engine_stop"] = bound["host_steps"][0]["argv"]
    state["a_origin"], state["a_secret"] = a_origin, a_secret
    state["credentials"] = credentials
    return scourge_bin, workspace, state


def stop(state):
    if state.get("engine_stop"):
        subprocess.run(state["engine_stop"], capture_output=True, timeout=60, check=False)
    for process in state["processes"]:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGINT)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=10)


def need(condition, message):
    if not condition:
        fail(message)


def parse_json(text, what):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        fail(f"{what} printed no JSON: {text[:300]!r}")


def report_findings(view):
    return {f["lead_id"]: f for section in view["sections"] for f in section["findings"]}


class Recipient:
    """One export package and the commands its instructions show."""

    def __init__(self, directory, name):
        self.directory, self.name = directory, name
        self.commands = instruction_commands((directory / "RECIPIENT-INSTRUCTIONS.md").read_text())
        need(len(self.commands) == 4, f"{name}: the instructions show {len(self.commands)} commands, not 4")
        self.results = {}

    def run_instructions(self):
        for command in self.commands:
            code, out, err = jail(self.directory, command)
            self.results[command] = (code, out, err)
        return self.results

    def by(self, fragment):
        found = [(c, r) for c, r in self.results.items() if fragment in c]
        need(len(found) == 1, f"{self.name}: no unique instruction command with {fragment!r}")
        return found[0][1]


def package(root, name, scourge_bin):
    """Assemble what a recipient is sent: the checker binary and the
    instructions file. The bundle, with the report views inside it, goes
    beside them."""
    directory = root / f"export-{name}"
    (directory / "checker").mkdir(parents=True)
    shutil.copy(scourge_bin, directory / "checker/scourge")
    (directory / "checker/scourge").chmod(0o755)
    shutil.copy(INSTRUCTIONS, directory / "RECIPIENT-INSTRUCTIONS.md")
    return directory


def check_jail(directory):
    """The jail is clean: no network interface but loopback, no home of the
    producer, no source tree, no store, and the export is read-only."""
    code, out, err = jail(directory, "ls /home; echo ---; cat /proc/net/dev; echo ---; ls /export; "
                          "echo ---; touch /export/x 2>&1; echo ---; ls /opt /srv /mnt 2>&1; echo ---; env")
    need(code == 0, f"jail probe failed: {err}")
    homes, net, listing, write, _, env = out.split("---\n")
    need(homes.split() == ["recipient"], f"jail home listing: {homes!r}")
    interfaces = [line.split(":")[0].strip() for line in net.splitlines()[2:] if ":" in line]
    need(interfaces in ([], ["lo"]), f"jail network interfaces: {interfaces}")
    need("Read-only" in write or "denied" in write, f"the export is writable in the jail: {write!r}")
    need(sorted(listing.split()) == sorted(["RECIPIENT-INSTRUCTIONS.md", "bundle", "checker"]),
         f"jail export listing: {listing!r}")
    need("SCOURGE" not in env and "/home/bob" not in env, "producer environment leaked into the jail")
    return interfaces


def reconcile(recipient, report_view, report_md, lead_id, scenario):
    """Report Markdown, report JSON and the recipient's `bundle check` agree."""
    plain = [r for c, r in recipient.results.items()
             if c.endswith("bundle check bundle") and "--format" not in c]
    need(len(plain) == 1, "no plain bundle check command")
    code, text, err = plain[0]
    js = [r for c, r in recipient.results.items() if "--format json" in c][0]
    checked = parse_json(js[1], "bundle check --format json")["bundle_check"]
    need(js[0] == 0 and code == 0, f"{scenario}: bundle check exit {code}/{js[0]}: {err} {js[2]}")
    need(checked["integrity"]["status"] == "passed", f"{scenario}: integrity {checked['integrity']}")
    need(checked["provenance"] == {"status": "unestablished", "reason": "unsigned"}, f"{scenario}: provenance")
    snap, view = checked["snapshot"], report_view["snapshot"]
    need(snap["coordination_revision"] == view["coordination_revision"], f"{scenario}: coordination revision")
    need(snap["chain"] == view["chain"], f"{scenario}: chain checkpoint")
    need(snap["evidence"] == view["evidence"], f"{scenario}: evidence checkpoint")
    need(snap["registry_version"] == view["registry_version"], f"{scenario}: registry version")
    need(checked["audience"] == view["audience"], f"{scenario}: audience")
    reported = report_findings(report_view)
    need(set(reported) == {f["lead_id"] for f in checked["findings"]} == {lead_id}, f"{scenario}: lead IDs")
    finding, shown = checked["findings"][0], reported[lead_id]
    stated = finding["stated_at_snapshot"]
    need(stated["status"] == shown["status"] and stated["applicability"] == shown["applicability"]
         and stated["qualified"] == shown["qualified_for_audience"]
         and stated["status_record"] == shown["status_record"]
         and stated["deciding_record"] == shown["deciding_record"], f"{scenario}: stated status {stated} vs {shown['status']}")
    need(stated.get("caveat") == shown["caveat"], f"{scenario}: manifest caveat {stated.get('caveat')} vs report {shown['caveat']}")
    shipped_views = sorted(f"report/{v.name}" for v in (recipient.directory / "bundle/report").iterdir())
    need(sorted(checked["views"]) == shipped_views,
         f"{scenario}: vouched views {checked['views']} vs {shipped_views}")
    for listed in shipped_views:
        need(f"view  {listed}  vouched" in text, f"{scenario}: the checker's text does not vouch for {listed}")
    need([r["record_id"] for r in finding["records"]] == [r["record_id"] for r in shown["records"]],
         f"{scenario}: record IDs")
    need(finding["claim"]["property"]["id"] == shown["claim"]["property"]["id"]
         and finding["claim"]["template"] == shown["claim"]["template"], f"{scenario}: claim")
    need(f"- Claim: property `{shown['claim']['property']['id']}`" in report_md, f"{scenario}: Markdown claim line")
    need(f"Snapshot `{view['id']}`" in report_md, f"{scenario}: Markdown snapshot")
    need(f"`{shown['caveat']['code']}` {shown['caveat']['text']}" in report_md, f"{scenario}: Markdown caveat")
    for rec, theirs in zip(shown["records"], finding["records"]):
        need(rec["record_id"] in report_md and rec["record_id"] in text, f"{scenario}: {rec['record_id']} not in both")
        need(theirs["custody"] == {"custody": rec["custody"], "qualifies_for_audience": rec["qualifies_for_audience"],
                                   "target_isolation": rec["target_isolation"]}, f"{scenario}: custody label")
        need(theirs["effects"] == {"effects": rec["effects"], "cleanup": rec["cleanup"]}, f"{scenario}: effects")
        flows = {(l["artifact_id"], l["digest"]) for l in theirs["evidence"] if l["channel"] == "flow"}
        originals = {(a["artifact_id"], a["digest"]) for a in rec["evidence"]["originals"]}
        need(flows == originals and originals, f"{scenario}: report originals differ from the checker's flow evidence")
        for line in (f"custody  {rec['custody']}  qualifies for audience {'yes' if rec['qualifies_for_audience'] else 'no'}",
                     f"effects  {rec['effects']}  cleanup  {rec['cleanup']}"):
            need(line in text, f"{scenario}: the checker's text lacks {line!r}")
    return checked, finding


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("scourge", "fixture", "teapot", "investigation", "hallpass"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=None, help="where recipient-check.json is written")
    args = parser.parse_args()
    root = make_scratch("scg-rc-", keep=bool(os.environ.get("RECIPIENT_KEEP")))
    state = {"processes": []}
    try:
        scourge_bin, workspace, state = produce(args, root)
        ws = ["--workspace", workspace]
        run = lambda *a, **k: base.scourge(scourge_bin, *ws, *a, **k)
        _, lead = run("lead", "add", "bob reads alice's order", "--class", "web-authz/private-object-read",
                      "--property", "orders", "--slot", "other=bob")
        lead_id = lead["lead"]["id"]
        _, verdict = run("verify", lead_id)
        if (verdict["run"]["oracle_result"], verdict["finding"]["status"]) != ("true", "verified"):
            fail("verify did not confirm the known cross-user order read")
        rt.set_mode(state["a_origin"], state["a_secret"], "real")
        _, fixed = run("retest", f"finding:{lead_id}", "--mode", "sequential")
        if not fixed["retest"]["passes"]:
            fail("the retest of the real fix did not pass")
        print(f"producer: {lead_id} verified, retest of the real fix passed")
        # Neither command may need the network: `report` runs again in a
        # network namespace with no interface but a downed loopback and must
        # name the same snapshot (INV-15).
        _, before = run("report", "--audience", "third_party")
        third = before["report"]
        offline = subprocess.run(
            ["bwrap", "--unshare-net", "--dev-bind", "/", "/", str(scourge_bin), "--format", "json", *ws,
             "report", "--audience", "third_party"], capture_output=True, text=True, timeout=600, check=False)
        again = parse_json(offline.stdout, "report without network")
        need(again.get("ok") and again["report"]["snapshot"]["id"] == third["snapshot"]["id"],
             f"report without a network: {offline.stdout[:300]} {offline.stderr[:300]}")
        print("report: identical snapshot with no network namespace access")

        # The producer's exports. No --secret-file: every bound credential is
        # redacted on its own. Redaction records derivatives in the evidence
        # store, which moves its checkpoint (INV-27); the report views inside
        # each bundle are those of the snapshot the bundle exports.
        plans = [("redacted", []), ("omitted", ["--omit", "flow"])]
        packages, exports = {}, {}
        for name, flags in plans:
            directory = package(root, name, scourge_bin)
            _, exports[name] = run("bundle", "export", "--audience", "third_party", *flags,
                                   "--output", directory / "bundle")
            packages[name] = directory
        need(exports["redacted"]["bundle_export"]["report_snapshot_id"] == third["snapshot"]["id"],
             "the first export names another snapshot than the report taken just before it")
        _, after = run("report", "--audience", "third_party")
        need(after["report"]["snapshot"]["id"] != third["snapshot"]["id"],
             "redaction did not move the snapshot, so this lane would not exercise the drift")
        print("export: the report taken after a redacting export names another snapshot; the views inside the bundle do not drift")
        _, refused = run("bundle", "export", "--audience", "third_party", "--output",
                         packages["redacted"] / "bundle", expect_ok=False)
        need(not refused.get("ok"), "an export replaced an existing bundle")

        token_values = [p.read_text().strip() for p in state["credentials"].values()]
        need(token_values and all(len(t) >= 8 for t in token_values), "no bound credential to look for")
        # Every spelling the exporter redacts, so a miss in any is caught,
        # labelled so a hit names the spelling that leaked.
        spellings = {}
        for token in token_values:
            for label, spelled in [
                    ("exact", token), ("json_escaped", json.dumps(token)[1:-1]),
                    ("percent_encoded", "".join(c if c.isalnum() or c in "-._~" else f"%{ord(c):02X}" for c in token)),
                    ("percent_encoded", "".join(c if c.isalnum() or c in "-._~" else f"%{ord(c):02x}" for c in token))]:
                spellings.setdefault(spelled.encode(), label)
            for label, spelled in base64_spellings(token.encode()):
                spellings.setdefault(spelled, label)
        # Positive control: the grep finds each bound credential inside a
        # base64 body at every alignment and in both alphabets, so a clean
        # scan below is not vacuous.
        for token in token_values:
            for offset in range(3):
                for encode in (base64.b64encode, base64.urlsafe_b64encode):
                    body = encode(b"x" * offset + token.encode() + b'"}')
                    need(any(spelled in body for spelled, label in spellings.items() if label.startswith("base64")),
                         f"the credential grep misses a base64 body at offset {offset}")
        for name, export in exports.items():
            matched = sorted({s["spelling"] for r in export["bundle_export"]["redacted_spellings"]
                              for s in r["spellings"]})
            print(f"export {name}: redacted originals held {matched}")
        results = {"scenarios": {}}
        interfaces = check_jail(packages["redacted"])
        checker_sha = sha256(scourge_bin)
        producer_version = subprocess.run([str(scourge_bin), "--version"], capture_output=True, text=True).stdout.strip()
        scanned = {}
        for name, directory in packages.items():
            # INV-23: no bound credential anywhere in what is sent.
            scanned[name] = 0
            for path in directory.rglob("*"):
                if path.is_file() and path.name != "scourge":
                    data = path.read_bytes()
                    scanned[name] += 1
                    for spelled, label in spellings.items():
                        need(spelled not in data, f"{name}: a bound credential ({label}) appears in {path}")
            recipient = Recipient(directory, name)
            recipient.run_instructions()
            version = recipient.by("--version")
            need(version[0] == 0, f"{name}: --version exit {version[0]}: {version[2]}")
            need(version[1].strip() == producer_version, f"{name}: recipient version {version[1]!r}")
            views = sorted((directory / "bundle/report").iterdir())
            need([v.suffix for v in views] == [".json", ".md"], f"{name}: report views {views}")
            view = json.loads(views[0].read_text())
            md = views[1].read_text()
            need(views[0].stem == view["snapshot"]["id"] == views[1].stem, f"{name}: view names")
            checked, finding = reconcile(recipient, view, md, lead_id, name)
            text = [r for c, r in recipient.results.items()
                    if c.endswith("bundle check bundle") and "--format" not in c][0][1]
            without = [r for c, r in recipient.results.items() if "--without-oracle" in c][0]
            need(without[0] == 0, f"{name}: without the oracle: exit {without[0]}")
            if name == "redacted":
                # bn-3d3o: the flows carrying the bound cookies ship redacted
                # in place; the recipient re-evaluates over them and agrees.
                manifest = json.loads((directory / "bundle/manifest.json").read_text())
                need(manifest["schema"] == "scourge.bundle-manifest.v2", f"redacted: schema {manifest['schema']}")
                need(manifest["omissions"] == [], f"redacted: omissions {manifest['omissions']}")
                in_place = [f for f in manifest["files"] if f["form"] == "redacted_in_place"]
                need(in_place, "redacted: no file redacted in place, so the lane does not exercise it")
                for f in in_place:
                    shipped = (directory / "bundle" / f["path"]).read_bytes()
                    for sub in f["derived_from"]["substitutions"]:
                        need(shipped.count(f"[REDACTED:{sub['tag']}]".encode()) == sub["count"],
                             f"redacted: {f['path']} placeholder count")
                for r in finding["records"]:
                    states = {l["channel"]: l["availability"] for l in r["evidence"]
                              if l["channel"] in ("flow", "identity_probe")}
                    need(states and all(a == {"state": "redacted_in_place"} for a in states.values()),
                         f"redacted: {states}")
                    need(r["reevaluation"] == "agreed" and r.get("over_redacted_originals") is True,
                         f"redacted: {r['record_id']} reevaluation {r['reevaluation']}")
                    need(all(o["inspectability"] == "checkable" for o in r["obligations"]),
                         f"redacted: uncheckable {[o for o in r['obligations'] if o['inspectability'] != 'checkable']}")
                    need(f"record  {r['record_id']}  reevaluation agreed  over redacted originals" in text,
                         f"redacted: the text does not show {r['record_id']} re-evaluated over redacted originals")
                need("evidence  flow  redacted in place" in text, "redacted: the text does not show it")
                print(f"recipient redacted: {len(in_place)} flow and identity-probe originals redacted in place; "
                      "capability, causality, observation, oracle, reproduction re-evaluated and agreed for "
                      f"{len(finding['records'])} records; no bound credential (exact, percent, JSON or base64, both alphabets, 3 alignments) in {scanned[name]} exported files")
            else:
                for r in finding["records"]:
                    flows = [l for l in r["evidence"] if l["channel"] == "flow"]
                    need(flows and all(l["availability"] == {"state": "omitted", "cause": "excluded"} for l in flows),
                         "omitted: flows not declared omitted")
                need("evidence  flow  omitted (excluded)" in text, "omitted: the text does not show the omission")
                for r in finding["records"]:
                    state_of = {o["obligation"]: o for o in r["obligations"]}
                    for o in ("capability", "observation", "causality", "oracle", "reproduction"):
                        need(state_of[o]["inspectability"] == "uncheckable", f"{name}: {o} checkable")
            results["scenarios"][name] = {
                "integrity": checked["integrity"]["status"], "provenance": checked["provenance"],
                "manifest_digest": checked["manifest_digest"],
                "uncheckable": sorted({o["obligation"] for r in finding["records"] for o in r["obligations"]
                                       if o["inspectability"] == "uncheckable"}),
                "commands": [{"command": c, "exit": r[0]} for c, r in recipient.results.items()],
            }
            print(f"recipient {name}: integrity passed, reconciled with the bundle's report; "
                  f"uncheckable {results['scenarios'][name]['uncheckable']}")

        # The checked-in v1 bundle, exported from a genuine record before
        # bn-3d3o, still re-checks fully by the same instructions.
        directory = package(root, "fixture", scourge_bin)
        shutil.copytree(ROOT / "fixtures/contracts/bundle/complete", directory / "bundle")
        recipient = Recipient(directory, "fixture")
        recipient.run_instructions()
        fixture_json = parse_json([r for c, r in recipient.results.items() if "--format json" in c][0][1],
                                  "fixture bundle check")["bundle_check"]
        for r in fixture_json["findings"][0]["records"]:
            need(r["reevaluation"] == "agreed" and all(o["inspectability"] == "checkable" for o in r["obligations"]),
                 "fixture: the complete bundle is not fully re-checkable")
        without = [r for c, r in recipient.results.items() if "--without-oracle" in c][0]
        need(without[0] == 0 and "recorded oracle version not installed" in without[1],
             f"fixture: a recipient without the oracle did not say so: {without[1][:300]}")
        for r in parse_json(jail(directory, "./checker/scourge --format json bundle check bundle --without-oracle")[1],
                            "fixture without oracle")["bundle_check"]["findings"][0]["records"]:
            state_of = {o["obligation"]: o for o in r["obligations"]}
            need(r["reevaluation"] == "not_run" and all(
                state_of[o]["inspectability"] == "uncheckable" and {"reason": "oracle_unavailable"} in state_of[o]["reasons"]
                for o in ("capability", "observation", "causality", "oracle", "reproduction")), "fixture: no oracle")
            need(all(state_of[o]["inspectability"] == "checkable"
                     for o in ("claim", "target", "policy", "setup", "freshness", "disclosure")), "fixture: no oracle lost more")
        results["scenarios"]["fixture"] = {"reevaluation": "agreed", "without_oracle": "uncheckable"}
        print("recipient fixture: complete bundle re-evaluated and agreed; without the oracle it says what it could not check")
        results.update({
            "producer_version": producer_version, "recipient_version": producer_version,
            "checker_sha256": checker_sha, "jail": "bwrap --unshare-all, tmpfs home, export read-only",
            "bwrap": subprocess.run(["bwrap", "--version"], capture_output=True, text=True).stdout.strip(),
            "jail_network_interfaces": interfaces,
            "pins": {"teapot": sha256(args.teapot), "investigation": sha256(args.investigation),
                     "hallpass": sha256(args.hallpass)},
            "report_snapshot": third["snapshot"]["id"],
        })
        if args.output:
            args.output.mkdir(parents=True, exist_ok=True)
            (args.output / "recipient-check.json").write_text(json.dumps(results, indent=1) + "\n")
        print(f"producer {producer_version}; recipient {producer_version} in the jail; "
              f"checker sha256 {checker_sha}")
        print(f"recipient-check: OK: {lead_id}")
    finally:
        stop(state)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Storage-fault harness for the coordination store and the operator binding.

Plan §9.1 and INV-26 promise that an acknowledged commit survives process kill
and loss of unflushed writes on storage that honors flushes, and that durable
files outside SQLite are replaced atomically. `just crash-matrix` covers kills.
This harness covers the storage loss.

It runs a fixed scenario through the real `scourge` CLI, each step under
`strace -f`, and turns the system calls into a trace of file operations:
open, write, truncate, fsync and fdatasync, rename, unlink, mkdir. A small
file-system model replays the trace. The model keeps two states: the current
state (what a reader sees) and the durable state (what a flush has made
survive). At every cut point of the trace it builds two recovered images:

  kill  the current state: the process died and the page cache survived.
  loss  the durable state: every unflushed write and unflushed directory
        change is gone.

Each distinct image is materialized at the original paths and `scourge` is
restarted from it. The harness then checks, against what the live run
acknowledged before the cut:

  * every acknowledged lead has its lead row, its audit event and a store
    revision at least that of the event, together, and the audit log is a
    prefix of the final log with the store revision at its head;
  * the operator binding file is absent before init was acknowledged, and
    otherwise holds exactly one complete version the live run published
    (old or new, same workspace identity), the new one once the replacement
    was acknowledged;
  * `scourge` restarts and commits again.

A failing image writes a fault trace: the cut, the operations before it, the
acknowledgements, the image listing and a replay command. The whole run is
archived so `--replay` rebuilds the same image without strace.

Storage profile (INV-26), stated so the evidence is read against it:
  1. write(2) data reaches storage only after fsync or fdatasync of that file.
  2. fsync of a file also persists the link it was created under. Renames,
     unlinks and links created by other means persist only after fsync of the
     parent directory. `--profile strict` drops the first sentence.
  3. Flushes are honored: a completed fsync means the data is on storage.
  4. A cut is between two system calls. Single system calls are not torn.
  5. SQLite's `-shm` is mapped into memory, so the trace holds its size but not
     its contents. Images carry it zero-filled at its recorded size; SQLite
     rebuilds the index from the log when it opens.
"""

import argparse
import base64
import gzip
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGAGEMENT = ROOT / "fixtures/target/schema-examples/engagement.toml"
SCHEMA = "scourge.storage-fault.v1"
TRACED = (
    "openat,open,creat,close,dup,dup2,dup3,fcntl,write,pwrite64,writev,pwritev,"
    "pwritev2,lseek,ftruncate,truncate,fallocate,fsync,fdatasync,sync,syncfs,"
    "sync_file_range,rename,renameat,renameat2,unlink,unlinkat,rmdir,mkdir,"
    "mkdirat,link,linkat,symlink,symlinkat,sendfile,copy_file_range,clone,"
    "clone3,fork,vfork,execve,exit_group"
)
UNMODELED = {
    "writev", "pwritev", "pwritev2", "fallocate", "sync", "syncfs", "sync_file_range",
    "link", "linkat", "symlink", "symlinkat", "sendfile", "copy_file_range",
    "fork", "vfork", "clone3",
}
MUTANTS = {
    "drop-wal-fsync": "the commit never flushes the write-ahead log",
    "drop-binding-dir-fsync": "the binding's parent directory is never flushed",
    "drop-binding-file-fsync": "the binding's temporary file is renamed before it is flushed",
}


class HarnessError(Exception):
    pass


# ---------------------------------------------------------------- trace parsing

ESCAPES = {"n": 10, "t": 9, "r": 13, "\\": 92, '"': 34, "0": 0, "a": 7, "b": 8, "f": 12, "v": 11}


def decode_bytes(text):
    """The bytes of a strace string. Reads `\\xNN` and the short escapes."""
    out, i = bytearray(), 0
    while i < len(text):
        ch = text[i]
        if ch != "\\":
            out += ch.encode()
            i += 1
        elif text[i + 1] == "x":
            out.append(int(text[i + 2: i + 4], 16))
            i += 4
        elif text[i + 1] in ESCAPES:
            out.append(ESCAPES[text[i + 1]])
            i += 2
        else:
            raise HarnessError(f"unknown escape in {text[i:i + 8]!r}")
    return bytes(out)


def decode(text):
    return decode_bytes(text).decode("utf-8", "surrogateescape")


def split_args(text):
    args, depth, quote, current = [], 0, False, []
    for ch in text:
        if quote:
            current.append(ch)
            quote = ch != '"'
        elif ch == '"':
            quote = True
            current.append(ch)
        elif ch in "<{[(":
            depth += 1
            current.append(ch)
        elif ch in ">}])":
            depth -= 1
            current.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    if current:
        args.append("".join(current).strip())
    return args


def fd_token(token):
    match = re.fullmatch(r"(-?\d+|AT_FDCWD)(?:<(.*)>)?(?:\s*\(deleted\))?", token)
    if not match:
        raise HarnessError(f"unreadable descriptor {token!r}")
    number = -100 if match.group(1) == "AT_FDCWD" else int(match.group(1))
    return number, decode(match.group(2)) if match.group(2) is not None else None


def string_token(token):
    if not (token.startswith('"') and token.endswith('"')):
        raise HarnessError(f"unreadable string {token[:40]!r}")
    return decode_bytes(token[1:-1])


def logical_lines(lines):
    pending = {}
    for raw in lines:
        raw = raw.rstrip("\n")
        match = re.match(r"(\d+)\s+(.*)", raw)
        if not match:
            continue
        pid, rest = match.groups()
        if rest.endswith("<unfinished ...>"):
            pending[pid] = rest[: -len("<unfinished ...>")]
        elif rest.startswith("<..."):
            head = pending.pop(pid, None)
            if head is None:
                raise HarnessError("a resumed call has no start")
            yield pid, head + rest.split("resumed>", 1)[1]
        else:
            yield pid, rest


class Converter:
    """Strace lines to path-resolved operations, relative to the base."""

    def __init__(self, base, cwd):
        self.base = os.path.realpath(base)
        self.cwd = cwd

    def rel(self, path):
        path = os.path.normpath(path)
        if path == self.base:
            return ""
        if path.startswith(self.base + "/"):
            return path[len(self.base) + 1:]
        return None

    def resolve(self, dirfd, name):
        text = name.decode("utf-8", "surrogateescape")
        if text.startswith("/"):
            return self.rel(text)
        directory = dirfd[1] if dirfd[0] != -100 else self.cwd
        if directory is None:
            raise HarnessError("relative path without a directory annotation")
        return self.rel(os.path.join(directory, text))

    def convert(self, lines):
        ops = []
        for _pid, rest in logical_lines(lines):
            if rest.startswith(("---", "+++")):
                if "exited" in rest or "killed" in rest:
                    ops.append({"op": "exit"})
                continue
            head, sep, tail = rest.rpartition(" = ")
            if not sep:
                continue
            ret_match = re.match(r"(-?\d+|\?)(<.*?>)?(?:\s|$)", tail)
            if not ret_match or ret_match.group(1) == "?":
                continue
            ret = int(ret_match.group(1))
            ret_path = decode(ret_match.group(2)[1:-1]) if ret_match.group(2) else None
            call = re.match(r"(\w+)\((.*)\)\s*$", head, re.S)
            if not call:
                continue
            name, argtext = call.groups()
            if ret < 0:
                if name in ("exit_group",):
                    ops.append({"op": "exit"})
                continue
            args = split_args(argtext)
            op = self.one(name, args, ret, ret_path)
            if op is not None:
                ops.append(op)
        ops.append({"op": "exit"})
        return ops

    def one(self, name, args, ret, ret_path):
        if name in UNMODELED:
            raise HarnessError(f"the trace uses {name}, which the model does not cover")
        if name == "execve":
            return None
        if name in ("clone", "fork", "vfork"):
            if "CLONE_THREAD" not in args[0] if name == "clone" and args else True:
                raise HarnessError("the scenario started a child process; fd tables are not modeled")
            return None
        if name == "exit_group":
            return {"op": "exit"}
        if name == "fcntl":
            if len(args) > 1 and args[1].startswith("F_DUPFD"):
                return {"op": "dup", "old": fd_token(args[0])[0], "new": ret}
            return None
        if name in ("openat", "open", "creat"):
            if name == "openat":
                dirfd, path, flags = fd_token(args[0]), string_token(args[1]), args[2]
            elif name == "open":
                dirfd, path, flags = (-100, None), string_token(args[0]), args[1]
            else:
                dirfd, path, flags = (-100, None), string_token(args[0]), "O_CREAT|O_WRONLY|O_TRUNC"
            return {"op": "open", "fd": ret, "path": self.resolve(dirfd, path),
                    "flags": flags.split("|")}
        if name == "close":
            return {"op": "close", "fd": fd_token(args[0])[0]}
        if name in ("dup", "dup2", "dup3"):
            return {"op": "dup", "old": fd_token(args[0])[0], "new": ret}
        if name == "write":
            fd, fpath = fd_token(args[0])
            data = string_token(args[1])[:ret]
            if fd == 1:
                return {"op": "stdout", "data": data.decode("utf-8", "replace")}
            return {"op": "write", "fd": fd, "off": None, "data": data, "path": fpath}
        if name == "pwrite64":
            fd, fpath = fd_token(args[0])
            data = string_token(args[1])[:ret]
            return {"op": "write", "fd": fd, "off": int(args[3]), "data": data, "path": fpath}
        if name == "lseek":
            return {"op": "seek", "fd": fd_token(args[0])[0], "off": ret}
        if name == "ftruncate":
            fd, fpath = fd_token(args[0])
            return {"op": "trunc", "fd": fd, "len": int(args[1]), "path": fpath}
        if name == "truncate":
            return {"op": "truncp", "path": self.resolve((-100, None), string_token(args[0])),
                    "len": int(args[1])}
        if name in ("fsync", "fdatasync"):
            fd, fpath = fd_token(args[0])
            return {"op": "fsync", "fd": fd, "path": fpath, "data_only": name == "fdatasync"}
        if name in ("rename", "renameat", "renameat2"):
            if name == "rename":
                old = self.resolve((-100, None), string_token(args[0]))
                new = self.resolve((-100, None), string_token(args[1]))
            else:
                old = self.resolve(fd_token(args[0]), string_token(args[1]))
                new = self.resolve(fd_token(args[2]), string_token(args[3]))
            return {"op": "rename", "old": old, "new": new}
        if name in ("unlink", "unlinkat", "rmdir"):
            if name == "unlinkat":
                path = self.resolve(fd_token(args[0]), string_token(args[1]))
                is_dir = "AT_REMOVEDIR" in args[2]
            else:
                path = self.resolve((-100, None), string_token(args[0]))
                is_dir = name == "rmdir"
            return {"op": "unlink", "path": path, "dir": is_dir}
        if name in ("mkdir", "mkdirat"):
            if name == "mkdirat":
                path = self.resolve(fd_token(args[0]), string_token(args[1]))
            else:
                path = self.resolve((-100, None), string_token(args[0]))
            return {"op": "mkdir", "path": path}
        return None


# ------------------------------------------------------------------ file model

class Node:
    def __init__(self, kind, born):
        self.kind = kind
        self.born = born  # (parent Node, name) of the link it was created under
        self.cur = bytearray() if kind == "f" else {}
        self.dur = b"" if kind == "f" else {}


class Handle:
    def __init__(self, node, append):
        self.node, self.offset, self.append = node, 0, append


class Model:
    """Current and durable file-system state under one base directory."""

    def __init__(self, profile="honoring", initial_dirs=()):
        if profile not in ("honoring", "strict"):
            raise HarnessError(f"unknown profile {profile}")
        self.profile = profile
        self.root = Node("d", None)
        self.fds = {}
        for path in initial_dirs:
            node = self.root
            for part in Path(path).parts:
                child = node.cur.get(part)
                if child is None:
                    child = Node("d", (node, part))
                    node.cur[part] = node.dur[part] = child
                node = child

    def lookup(self, rel, parent=False):
        parts = Path(rel).parts if rel else ()
        node = self.root
        for number, part in enumerate(parts[: -1 if parent else None]):
            if node.kind != "d":
                return None
            node = node.cur.get(part)
            if node is None:
                return None
        if parent:
            return (node, parts[-1]) if node.kind == "d" else None
        return node

    def apply(self, op):
        kind = op["op"]
        if kind == "open":
            self.open(op)
        elif kind == "close":
            self.fds.pop(op["fd"], None)
        elif kind == "dup":
            self.fds[op["new"]] = self.fds.get(op["old"])
        elif kind == "write":
            handle = self.fds.get(op["fd"])
            if handle is not None:
                self.write(handle, op["data"], op["off"])
        elif kind == "seek":
            handle = self.fds.get(op["fd"])
            if handle is not None:
                handle.offset = op["off"]
        elif kind == "trunc":
            handle = self.fds.get(op["fd"])
            if handle is not None:
                self.resize(handle.node, op["len"])
        elif kind == "truncp":
            node = self.lookup(op["path"]) if op["path"] is not None else None
            if node is not None:
                self.resize(node, op["len"])
        elif kind == "fsync":
            handle = self.fds.get(op["fd"])
            if handle is not None:
                self.flush(handle.node)
        elif kind == "rename":
            self.rename(op["old"], op["new"])
        elif kind == "unlink":
            found = self.lookup(op["path"], parent=True) if op["path"] else None
            if found and found[0].cur.get(found[1]) is not None:
                del found[0].cur[found[1]]
        elif kind == "mkdir":
            found = self.lookup(op["path"], parent=True) if op["path"] else None
            if found and found[1] not in found[0].cur:
                found[0].cur[found[1]] = Node("d", found)
        elif kind == "exit":
            self.fds.clear()

    def open(self, op):
        if op["path"] is None:
            self.fds[op["fd"]] = None
            return
        node = self.lookup(op["path"])
        flags = set(op["flags"])
        if node is None and "O_CREAT" in flags:
            found = self.lookup(op["path"], parent=True)
            if found is None:
                raise HarnessError(f"create under a missing directory: {op['path']}")
            node = Node("f", found)
            found[0].cur[found[1]] = node
        if node is None:
            raise HarnessError(f"open of a missing path succeeded: {op['path']}")
        if node.kind == "f" and "O_TRUNC" in flags:
            node.cur = bytearray()
        self.fds[op["fd"]] = Handle(node, "O_APPEND" in flags)

    def write(self, handle, data, offset):
        node = handle.node
        if node.kind != "f":
            return
        if offset is None:
            offset = len(node.cur) if handle.append else handle.offset
            handle.offset = offset + len(data)
        if offset > len(node.cur):
            node.cur.extend(b"\0" * (offset - len(node.cur)))
        node.cur[offset: offset + len(data)] = data

    def resize(self, node, length):
        if node.kind != "f":
            return
        if length < len(node.cur):
            del node.cur[length:]
        else:
            node.cur.extend(b"\0" * (length - len(node.cur)))

    def flush(self, node):
        if node.kind == "f":
            node.dur = bytes(node.cur)
        else:
            node.dur = dict(node.cur)
        if self.profile == "honoring" and node.born is not None:
            parent, name = node.born
            if parent.cur.get(name) is node:
                parent.dur[name] = node

    def rename(self, old, new):
        source = self.lookup(old, parent=True) if old else None
        target = self.lookup(new, parent=True) if new else None
        if source is None or target is None:
            raise HarnessError(f"rename outside the model: {old} -> {new}")
        node = source[0].cur.pop(source[1])
        target[0].cur[target[1]] = node
        # A renamed node keeps its content but is linked under a new name that
        # only a flush of the new parent makes durable.
        node.born = None

    def image(self, variant):
        files = {}
        dirs = []

        def walk(node, prefix):
            entries = node.cur if variant == "kill" else node.dur
            for name, child in sorted(entries.items()):
                path = f"{prefix}{name}"
                if child.kind == "d":
                    dirs.append(path)
                    walk(child, path + "/")
                else:
                    files[path] = bytes(child.cur if variant == "kill" else child.dur)

        walk(self.root, "")
        return dirs, files


def digest(image):
    dirs, files = image
    h = hashlib.sha256()
    for path in dirs:
        h.update(b"d" + path.encode() + b"\0")
    for path, data in sorted(files.items()):
        h.update(b"f" + path.encode() + b"\0" + hashlib.sha256(data).digest())
    return h.hexdigest()


# --------------------------------------------------------------------- mutants

def mutate(ops, name):
    if name is None:
        return ops
    kept = []
    for op in ops:
        if op["op"] == "fsync":
            path = op.get("path") or ""
            base = os.path.basename(path)
            if name == "drop-wal-fsync" and path.endswith("-wal"):
                continue
            if name == "drop-binding-dir-fsync" and path.endswith("/st/scourge"):
                continue
            if name == "drop-binding-file-fsync" and "/st/scourge/" in path \
                    and base.startswith(".") and base.endswith(".tmp"):
                continue
        kept.append(op)
    if len(kept) == len(ops):
        raise HarnessError(f"mutant {name} removed no operation; the trace has nothing to drop")
    return kept


# ---------------------------------------------------------------- the scenario

def scenario(base):
    ws, st = base / "ws", base / "st"
    second = ROOT / "fixtures/target/schema-examples/engagement.toml"
    common = ["--format", "json"]
    work = ["--workspace", str(ws), "--engagement", "engagement"]
    return [
        ("init", "scourge", common + ["init", str(ws), "--engagement", str(ENGAGEMENT)], 1),
        ("lead-1", "scourge", common + work + ["lead", "add", "first observation"], 1),
        # One long-lived connection, three commits, each acknowledged before
        # the connection closes: a log flush missing from a commit shows here.
        ("batch", "driver", [str(ws), str(st), "engagement", "3"], 3),
        ("bind-second", "scourge", common + ["--workspace", str(ws), "engagement", "add",
                                             str(second), "--name", "second"], 1),
        ("lead-3", "scourge", common + work + ["lead", "add", "third observation"], 1),
    ]


def environment(base):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SCOURGE_", "XDG_"))}
    env["XDG_STATE_HOME"] = str(base / "st")
    env.pop("FORMAT", None)
    return env


def prepare(base):
    if base.exists():
        shutil.rmtree(base)
    for sub in ("ws", "st", "cwd"):
        (base / sub).mkdir(parents=True)
    return ["ws", "st", "cwd"]


def record(binary, driver, base, profile):
    initial = prepare(base)
    model = Model(profile, initial)
    converter = Converter(base, str(base / "cwd"))
    ops, acks, versions = [], [], {}
    with tempfile.TemporaryDirectory() as scratch:
        for number, (name, tool, argv, expected) in enumerate(scenario(base)):
            trace = Path(scratch) / f"{number}.strace"
            result = subprocess.run(
                ["strace", "-f", "-y", "-qq", "-s", "1000000", "-xx", "-o", str(trace),
                 "-e", f"trace={TRACED}", str(binary if tool == "scourge" else driver), *argv],
                cwd=base / "cwd", env=environment(base), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True)
            if not trace.exists():
                raise HarnessError(f"strace wrote no trace: {result.stderr[:300]}")
            step_ops = converter.convert(trace.read_text().splitlines(True))
            seen = 0
            for op in step_ops:
                if op["op"] != "stdout":
                    continue
                for line in op["data"].splitlines():
                    try:
                        body = json.loads(line)
                    except ValueError:
                        continue
                    if body.get("ok") is True:
                        seen += 1
                        label = name if expected == 1 else f"{name}-{seen}"
                        ack = {"op": "ack", "step": label, "result": body.get("result"),
                               "lead": (body.get("lead") or {}).get("id")}
                        op.clear()
                        op.update(ack)
                        acks.append(ack)
                        break
            if result.returncode != 0 or seen != expected:
                raise HarnessError(f"scenario step {name} was acknowledged {seen} of "
                                   f"{expected} times: exit {result.returncode} "
                                   f"{result.stdout[:200]} {result.stderr[:200]}")
            for op in step_ops:
                model.apply(op)
            binding = binding_path(model)
            if binding is not None:
                versions[name] = bytes(model.lookup(binding).cur)
            ops.extend(step_ops)
    # The live final state is the expectation. Read it from the real directory.
    audit = read_audit(base / "ws/.scourge/state.sqlite3")
    return {"ops": ops, "initial_dirs": initial, "profile": profile, "base": str(base),
            "audit": audit, "binding_path": binding_path(model),
            "versions": versions}


def binding_path(model):
    directory = model.lookup("st/scourge")
    if directory is None:
        return None
    for name, node in directory.cur.items():
        if node.kind == "f" and re.fullmatch(r"[0-9a-f]{64}", name):
            return f"st/scourge/{name}"
    return None


def read_audit(path):
    db = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
    try:
        return [list(row) for row in db.execute(
            "SELECT revision, operation, subject FROM audit_events ORDER BY revision")]
    finally:
        db.close()


# -------------------------------------------------------------------- the check

def materialize(base, image):
    prepare(base)
    dirs, files = image
    for path in dirs:
        (base / path).mkdir(parents=True, exist_ok=True)
    for path, data in files.items():
        target = base / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o600)
    for path in dirs:
        (base / path).chmod(0o700)


def run_cli(binary, base, *args, expect_ok=True):
    result = subprocess.run([str(binary), "--format", "json", *args], cwd=base / "cwd",
                            env=environment(base), capture_output=True, text=True, timeout=120)
    try:
        body = json.loads(result.stdout)
    except ValueError:
        body = {"ok": False, "raw": result.stdout[:300] + result.stderr[:300]}
    return body


def store_problems(base, expect_audit, acked_leads, required):
    """What the image's store holds against what the live run acknowledged."""
    path = base / "ws/.scourge/state.sqlite3"
    if not path.exists():
        return ["store file missing"] if required else []
    work = Path(tempfile.mkdtemp(prefix="sf-copy-"))
    try:
        for suffix in ("", "-wal", "-journal"):
            if (base / ("ws/.scourge/state.sqlite3" + suffix)).exists():
                shutil.copy(str(path) + suffix, work / ("state.sqlite3" + suffix))
        db = sqlite3.connect(work / "state.sqlite3")
        try:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
            if "audit_events" not in tables:
                return ["store holds no audit log"] if required else []
            problems = []
            check = db.execute("PRAGMA integrity_check").fetchall()
            if check != [("ok",)]:
                problems.append(f"integrity_check: {check[:2]}")
            rows = [list(r) for r in db.execute(
                "SELECT revision, operation, subject FROM audit_events ORDER BY revision")]
            if rows != expect_audit[: len(rows)]:
                problems.append("audit log is not a prefix of the live log")
            revision = db.execute("SELECT revision FROM store_revision").fetchone()
            head = rows[-1][0] if rows else 0
            if revision is None or revision[0] != head:
                problems.append(f"store revision {revision} is not the audit head {head}")
            leads = {r[0] for r in db.execute("SELECT id FROM leads")}
            audited = {r[2] for r in rows if r[1] == "lead.revision"}
            if leads != audited:
                problems.append(f"leads {sorted(leads)} and lead audit events {sorted(audited)} differ")
            for lead in acked_leads:
                event = next((r for r in expect_audit if r[2] == lead), None)
                if lead not in leads:
                    problems.append(f"acknowledged lead {lead} is missing")
                if event is None or event not in rows:
                    problems.append(f"acknowledged lead {lead} lost its audit event")
                elif revision is None or revision[0] < event[0]:
                    problems.append(f"store revision is below acknowledged revision {event[0]}")
            return problems
        finally:
            db.close()
    except sqlite3.DatabaseError as error:
        return [f"store does not open: {error}"]
    finally:
        shutil.rmtree(work, ignore_errors=True)


def binding_problems(base, run, acked_steps):
    versions = list(run["versions"].values())
    valid = {bytes(v) for v in versions}
    path = run["binding_path"]
    present = base / path if path else None
    if present is None or not present.exists():
        return ["binding file is missing after init was acknowledged"] if "init" in acked_steps else []
    data = present.read_bytes()
    if data not in valid:
        return ["binding is neither the old nor the new version"]
    if "bind-second" in acked_steps and data != run["versions"]["bind-second"]:
        return ["acknowledged binding replacement was lost"]
    identity = {json.loads(v)["workspace_id"] for v in valid}
    if json.loads(data)["workspace_id"] not in identity or len(identity) != 1:
        return ["binding identity changed"]
    return []


# The store refuses an image it cannot open read-only: a lone log, or a hot
# rollback journal. Those refusals are classified, not excused: the image must
# then pass every check after SQLite recovers it once.
GUARD = re.compile(r"-shm|-wal|Could not open local coordination metadata")


def restart(binary, base, acked_steps):
    """Restart scourge from the materialized image. Returns problems."""
    problems = []
    work = ["--workspace", str(base / "ws"), "--engagement", "engagement"]
    if "init" in acked_steps:
        status = run_cli(binary, base, *work, "status")
        if status.get("error"):
            return [f"restart: status failed: {status['error']}"]
        before = len(read_audit_safe(base))
        added = run_cli(binary, base, *work, "lead", "add", "after restart")
        if added.get("ok") is not True:
            return [f"restart: lead add refused: {added.get('error') or added.get('raw')}"]
        if len(read_audit_safe(base)) != before + 1:
            problems.append("restart: the new commit did not advance the audit log by one")
    else:
        retried = run_cli(binary, base, "init", str(base / "ws"), "--engagement", str(ENGAGEMENT))
        if retried.get("ok") is not True:
            problems.append("restart: identical init retry refused: "
                            f"{retried.get('error') or retried.get('raw')}")
    return problems


def operator_recovery(base):
    """The recovery the store's refusal names: open the store once with SQLite."""
    db = sqlite3.connect(base / "ws/.scourge/state.sqlite3")
    try:
        db.execute("SELECT count(*) FROM sqlite_schema").fetchall()
    finally:
        db.close()


def check_image(binary, base, run, acked, image):
    """Materialize `image`, check it, restart scourge from it.

    Returns (problems, note). The note is "operator-recovery" when the store
    refused the image as it stood and every check, including a fresh commit,
    passed once SQLite had recovered the store.
    """
    materialize(base, image)
    acked_steps = {a["step"] for a in acked}
    acked_leads = [a["lead"] for a in acked if a["lead"]]
    problems = store_problems(base, run["audit"], acked_leads, "init" in acked_steps)
    problems += binding_problems(base, run, acked_steps)
    if problems:
        return problems, None
    problems = restart(binary, base, acked_steps)
    if not problems:
        return [], None
    if not all(GUARD.search(p) for p in problems):
        return problems, None
    # The store refused with a named, recoverable condition. Recover as it says
    # and require everything acknowledged to be there and the restart to work.
    operator_recovery(base)
    again = store_problems(base, run["audit"], acked_leads, "init" in acked_steps)
    again += binding_problems(base, run, acked_steps)
    again += restart(binary, base, acked_steps)
    reason = re.search(r"'message': '([^']*)'", problems[0])
    text = reason.group(1) if reason else problems[0]
    text = re.sub(r"The coordination store \S+ cannot be used safely: ", "", text)
    return again, (text.split(";")[0] if not again else None)


def read_audit_safe(base):
    """The audit log of the image, read from a copy so SQLite's own recovery
    never touches the image before scourge has been restarted from it."""
    source = base / "ws/.scourge"
    work = Path(tempfile.mkdtemp(prefix="sf-audit-"))
    try:
        for suffix in ("", "-wal", "-journal"):
            if (source / ("state.sqlite3" + suffix)).exists():
                shutil.copy(source / ("state.sqlite3" + suffix), work / ("state.sqlite3" + suffix))
        db = sqlite3.connect(work / "state.sqlite3")
        try:
            return [list(r) for r in db.execute(
                "SELECT revision, operation, subject FROM audit_events ORDER BY revision")]
        finally:
            db.close()
    except sqlite3.DatabaseError:
        return []
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------------------------------ sweep/trace

def describe(op):
    kind = op["op"]
    if kind == "write":
        return f"write {op.get('path') or 'fd%d' % op['fd']} off={op['off']} len={len(op['data'])}"
    if kind == "stdout":
        return "stdout " + op["data"][:60].strip()
    if kind == "ack":
        return f"ACK {op['step']} {op.get('lead') or ''}".strip()
    return " ".join(f"{k}={v}" for k, v in op.items() if k != "data")


def sweep(binary, base, run, out, variants=("loss", "kill")):
    ops = run["ops"]
    out.mkdir(parents=True, exist_ok=True)
    save_archive(run, out / "trace.json.gz")
    model = Model(run["profile"], run["initial_dirs"])
    seen, results, failures = {}, {"cuts": 0, "images": 0, "failures": 0}, []
    acked = []
    for index, op in enumerate(ops):
        model.apply(op)
        if op["op"] == "ack":
            acked.append(op)
        for variant in variants:
            image = model.image(variant)
            key = (variant, digest(image), tuple(a["step"] for a in acked))
            results["cuts"] += 1
            if key in seen:
                seen[key]["cuts"].append(index)
                continue
            problems, note = check_image(binary, base, run, acked, image)
            seen[key] = {"cuts": [index], "problems": problems}
            results["images"] += 1
            if note:
                recovered = results.setdefault("operator_recovery", {})
                recovered.setdefault(variant, {}).setdefault(note, []).append(index)
            if problems:
                results["failures"] += 1
                failures.append(write_failure(out, run, ops, index, variant, acked, image, problems))
    results["failure_traces"] = failures
    return results


def write_failure(out, run, ops, index, variant, acked, image, problems):
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"fault-{variant}-cut{index}.txt"
    dirs, files = image
    lines = [f"scourge.storage-fault trace: {variant} image at cut {index} of {len(ops)}",
             f"profile: {run['profile']}", "problems:"]
    lines += [f"  - {p}" for p in problems]
    lines.append("acknowledged before the cut: " + ", ".join(a["step"] for a in acked))
    lines.append("replay: python3 -B scripts/storage-fault.py --replay "
                 f"{out / 'trace.json.gz'} --cut {index} --variant {variant}")
    lines.append("image:")
    lines += [f"  {p}  {len(d)} bytes  {hashlib.sha256(d).hexdigest()[:12]}"
              for p, d in sorted(files.items())]
    lines.append("operations up to the cut (flushes, renames and acknowledgements in full):")
    for number, op in enumerate(ops[: index + 1]):
        if op["op"] in ("fsync", "rename", "unlink", "mkdir", "ack", "open", "exit") \
                or number > index - 12:
            lines.append(f"  {number:5d} {describe(op)}")
    path.write_text("\n".join(lines) + "\n")
    return str(path)


def save_archive(run, path):
    def encode(value):
        if isinstance(value, bytes):
            return {"$b": base64.b64encode(value).decode()}
        raise TypeError(type(value))

    with gzip.open(path, "wt") as handle:
        json.dump(run, handle, default=encode)


def load_archive(path):
    def hook(value):
        return base64.b64decode(value["$b"]) if set(value) == {"$b"} else value

    with gzip.open(path, "rt") as handle:
        return json.load(handle, object_hook=hook)


def replay(binary, base, run, cut, variant):
    model = Model(run["profile"], run["initial_dirs"])
    acked = []
    for op in run["ops"][: cut + 1]:
        model.apply(op)
        if op["op"] == "ack":
            acked.append(op)
    return check_image(binary, base, run, acked, model.image(variant)), acked


# ------------------------------------------------------------------------ main

def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--scourge", default=str(ROOT / "target/debug/scourge"))
    parser.add_argument("--driver",
                        default=str(ROOT / "target/debug/examples/storage_fault_driver"))
    parser.add_argument("--out", default=str(ROOT / "target/storage-faults"))
    parser.add_argument("--profile", choices=("honoring", "strict"), default="honoring")
    parser.add_argument("--mutant", choices=sorted(MUTANTS))
    parser.add_argument("--all-mutants", action="store_true",
                        help="also run every mutant and require each to be caught")
    parser.add_argument("--replay", help="trace.json.gz from an earlier run")
    parser.add_argument("--cut", type=int)
    parser.add_argument("--variant", choices=("loss", "kill"), default="loss")
    parser.add_argument("--expect-failures", action="store_true",
                        help="succeed only if the sweep finds a failure (for mutants and the strict profile)")
    args = parser.parse_args()
    binary, out = Path(args.scourge), Path(args.out)
    base = Path(tempfile.mkdtemp(prefix="scourge-storage-")) / "b"
    try:
        if args.replay:
            run = load_archive(args.replay)
            # The binding names its workspace by absolute path, so the image
            # is rebuilt where the live run recorded it.
            base = Path(run["base"])
            if not base.parent.name.startswith("scourge-storage-"):
                raise HarnessError("the archive names an unexpected base directory")
            base.parent.mkdir(parents=True, exist_ok=True)
            (problems, note), acked = replay(binary, base, run, args.cut, args.variant)
            print(json.dumps({"schema": SCHEMA, "replay": True, "cut": args.cut,
                              "variant": args.variant, "problems": problems,
                              "note": note}))
            return 1 if problems else 0
        run = record(binary, Path(args.driver), base, args.profile)
        out.mkdir(parents=True, exist_ok=True)
        for stale in list(out.glob("fault-*.txt")) + list(out.glob("mutant-*")):
            shutil.rmtree(stale) if stale.is_dir() else stale.unlink()
        run["ops"] = mutate(run["ops"], args.mutant)
        summary = sweep(binary, base, run, out)
        summary.update({"schema": SCHEMA, "profile": args.profile, "mutant": args.mutant,
                        "operations": len(run["ops"])})
        if args.all_mutants and not args.mutant:
            summary["mutants"] = {}
            for name in sorted(MUTANTS):
                mutated = dict(run, ops=mutate(run["ops"], name))
                sub = sweep(binary, base, mutated, out / f"mutant-{name}", variants=("loss",))
                summary["mutants"][name] = {"images": sub["images"], "failures": sub["failures"],
                                            "first_trace": (sub["failure_traces"] or [None])[0]}
        print(json.dumps(summary, indent=2))
        caught = all(m["failures"] > 0 for m in summary.get("mutants", {}).values())
        if args.expect_failures:
            return 0 if summary["failures"] else 1
        return 0 if summary["failures"] == 0 and caught else 1
    except HarnessError as error:
        print(json.dumps({"schema": SCHEMA, "harness_error": str(error)}))
        return 2
    finally:
        shutil.rmtree(base.parent, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

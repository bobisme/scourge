#!/usr/bin/env python3
"""Offline checks of the storage-fault harness: parser, file model, mutants.

`just check` runs this. It needs no scourge binary and no strace; the native
lane is `just storage-fault-check`.
"""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("storage_fault", ROOT / "scripts/storage-fault.py")
sf = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = sf
SPEC.loader.exec_module(sf)

BASE = "/tmp/x/b"


def hexed(text):
    return "".join(f"\\x{byte:02x}" for byte in text.encode())


def op_open(fd, path, *flags):
    return {"op": "open", "fd": fd, "path": path, "flags": list(flags)}


def op_write(fd, data, off=None):
    return {"op": "write", "fd": fd, "off": off, "data": data, "path": None}


def op_fsync(fd, path):
    return {"op": "fsync", "fd": fd, "path": path, "data_only": False}


def replace(old=b"old", new=b"new", dir_fsync=True, file_fsync=True):
    """The binding replacement: temp file, flush, rename over, flush the parent."""
    ops = [
        op_open(3, "st/scourge", "O_RDONLY", "O_DIRECTORY"),
        op_open(4, "st/scourge/.t.tmp", "O_WRONLY", "O_CREAT", "O_EXCL"),
        op_write(4, new),
    ]
    if file_fsync:
        ops.append(op_fsync(4, f"{BASE}/st/scourge/.t.tmp"))
    ops.append({"op": "rename", "old": "st/scourge/.t.tmp", "new": "st/scourge/binding"})
    if dir_fsync:
        ops.append(op_fsync(3, f"{BASE}/st/scourge"))
    return ops


def prepared(profile="honoring"):
    """A model whose `st/binding` already holds b"old" on storage."""
    model = sf.Model(profile, ["st/scourge"])
    for op in [op_open(3, "st/scourge/binding", "O_WRONLY", "O_CREAT"), op_write(3, b"old"),
               op_fsync(3, f"{BASE}/st/scourge/binding"), op_open(4, "st/scourge", "O_RDONLY", "O_DIRECTORY"),
               op_fsync(4, f"{BASE}/st/scourge"), {"op": "exit"}]:
        model.apply(op)
    return model


def contents(model, variant):
    return {k: v for k, v in model.image(variant)[1].items()}


class Parsing(unittest.TestCase):
    def convert(self, lines):
        return sf.Converter(BASE, f"{BASE}/cwd").convert(lines)

    def test_paths_resolve_through_directory_annotations_and_data_decodes(self):
        directory = f"3<{hexed(BASE + '/st/scourge')}>"
        lines = [
            f'10 openat({directory}, "{hexed(".t.tmp")}", O_WRONLY|O_CREAT|O_EXCL, 0600) = '
            f"4<{hexed(BASE + '/st/scourge/.t.tmp')}>\n",
            f'10 write(4<{hexed(BASE + "/st/scourge/.t.tmp")}>, "{hexed("abc")}", 3) = 3\n',
            f'10 fsync(4<{hexed(BASE + "/st/scourge/.t.tmp")}>) = 0\n',
            f'10 renameat2({directory}, "{hexed(".t.tmp")}", {directory}, "{hexed("binding")}", '
            "RENAME_NOREPLACE) = 0\n",
            f'10 openat({directory}, "{hexed("gone")}", O_RDONLY) = -1 ENOENT (No such file)\n',
        ]
        ops = self.convert(lines)
        self.assertEqual(ops[0]["path"], "st/scourge/.t.tmp")
        self.assertEqual(ops[1]["data"], b"abc")
        self.assertEqual(ops[2]["op"], "fsync")
        self.assertEqual(ops[3], {"op": "rename", "old": "st/scourge/.t.tmp", "new": "st/scourge/binding"})
        self.assertEqual([o["op"] for o in ops], ["open", "write", "fsync", "rename", "exit"])

    def test_unfinished_and_resumed_calls_join(self):
        lines = [
            f'7 fsync(4<{hexed(BASE + "/st/scourge/f")}> <unfinished ...>\n',
            f"8 close(9) = 0\n",
            "7 <... fsync resumed>) = 0\n",
        ]
        ops = self.convert(lines)
        self.assertIn("fsync", [o["op"] for o in ops])

    def test_a_call_the_model_does_not_cover_is_refused(self):
        with self.assertRaises(sf.HarnessError):
            self.convert([f'7 sync_file_range(4<{hexed(BASE + "/st/scourge/f")}>, 0, 0, 0) = 0\n'])


class Model(unittest.TestCase):
    def test_an_unflushed_write_is_lost_and_survives_a_kill(self):
        model = sf.Model("honoring", ["st/scourge"])
        for op in [op_open(3, "st/scourge/f", "O_WRONLY", "O_CREAT"), op_write(3, b"data")]:
            model.apply(op)
        self.assertEqual(contents(model, "kill"), {"st/scourge/f": b"data"})
        self.assertEqual(contents(model, "loss"), {})

    def test_a_flushed_file_keeps_its_data_and_its_creation_link(self):
        model = sf.Model("honoring", ["st/scourge"])
        for op in [op_open(3, "st/scourge/f", "O_WRONLY", "O_CREAT"), op_write(3, b"data"),
                   op_fsync(3, f"{BASE}/st/scourge/f")]:
            model.apply(op)
        self.assertEqual(contents(model, "loss"), {"st/scourge/f": b"data"})

    def test_the_strict_profile_needs_the_directory_flush_for_the_link(self):
        model = sf.Model("strict", ["st/scourge"])
        for op in [op_open(3, "st/scourge/f", "O_WRONLY", "O_CREAT"), op_write(3, b"data"),
                   op_fsync(3, f"{BASE}/st/scourge/f")]:
            model.apply(op)
        self.assertEqual(contents(model, "loss"), {})
        for op in [op_open(4, "st/scourge", "O_RDONLY", "O_DIRECTORY"), op_fsync(4, f"{BASE}/st/scourge")]:
            model.apply(op)
        self.assertEqual(contents(model, "loss"), {"st/scourge/f": b"data"})

    def test_a_correct_replacement_is_old_or_new_at_every_cut(self):
        model = prepared()
        seen = set()
        for op in replace():
            model.apply(op)
            seen.add(contents(model, "loss")["st/scourge/binding"])
            self.assertIn(contents(model, "loss")["st/scourge/binding"], (b"old", b"new"))
        self.assertEqual(contents(model, "loss")["st/scourge/binding"], b"new")
        self.assertEqual(seen, {b"old", b"new"})

    def test_without_the_directory_flush_an_acknowledged_replacement_is_lost(self):
        model = prepared()
        for op in replace(dir_fsync=False):
            model.apply(op)
        # The caller would acknowledge here. The new name is not on storage.
        self.assertEqual(contents(model, "loss")["st/scourge/binding"], b"old")
        self.assertEqual(contents(model, "kill")["st/scourge/binding"], b"new")

    def test_without_the_file_flush_a_flushed_directory_names_empty_contents(self):
        model = prepared()
        for op in replace(file_fsync=False):
            model.apply(op)
        self.assertEqual(contents(model, "loss")["st/scourge/binding"], b"")

    def test_pwrite_truncate_and_dup_follow_the_descriptor(self):
        model = sf.Model("honoring", ["st/scourge"])
        for op in [op_open(3, "st/scourge/f", "O_RDWR", "O_CREAT"), op_write(3, b"abcdef", 0),
                   {"op": "dup", "old": 3, "new": 5}, {"op": "close", "fd": 3},
                   {"op": "trunc", "fd": 5, "len": 3}, op_write(5, b"Z", 1)]:
            model.apply(op)
        self.assertEqual(contents(model, "kill"), {"st/scourge/f": b"aZc"})

    def test_a_shm_file_is_part_of_the_image(self):
        model = sf.Model("honoring", ["st/scourge"])
        for op in [op_open(3, "st/scourge/db-shm", "O_RDWR", "O_CREAT"),
                   {"op": "trunc", "fd": 3, "len": 32768}]:
            model.apply(op)
        self.assertEqual(len(contents(model, "kill")["st/scourge/db-shm"]), 32768)


class Mutants(unittest.TestCase):
    def ops(self):
        return replace() + [op_fsync(8, f"{BASE}/ws/.scourge/state.sqlite3-wal")]

    def test_each_mutant_removes_exactly_its_flush(self):
        ops = self.ops()
        wal = sf.mutate(ops, "drop-wal-fsync")
        self.assertEqual(len(ops) - len(wal), 1)
        directory = sf.mutate(ops, "drop-binding-dir-fsync")
        self.assertFalse(any(o["op"] == "fsync" and o["path"].endswith("/st/scourge") for o in directory))
        temp = sf.mutate(ops, "drop-binding-file-fsync")
        self.assertFalse(any(o["op"] == "fsync" and o["path"].endswith(".t.tmp") for o in temp))

    def test_a_mutant_with_nothing_to_drop_is_an_error(self):
        with self.assertRaises(sf.HarnessError):
            sf.mutate([op_open(3, "st/scourge/f", "O_RDONLY")], "drop-wal-fsync")

    def test_the_dir_flush_mutant_turns_a_clean_replacement_into_a_loss(self):
        clean, broken = prepared(), prepared()
        for op in replace():
            clean.apply(op)
        for op in sf.mutate(replace() + [op_fsync(8, f"{BASE}/x-wal")], "drop-binding-dir-fsync"):
            broken.apply(op)
        self.assertEqual(contents(clean, "loss")["st/scourge/binding"], b"new")
        self.assertEqual(contents(broken, "loss")["st/scourge/binding"], b"old")


class Archive(unittest.TestCase):
    def test_a_run_round_trips_with_its_bytes(self):
        run = {"ops": [op_write(3, b"\x00\xff")], "initial_dirs": ["st/scourge"], "profile": "honoring"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trace.json.gz"
            sf.save_archive(run, path)
            self.assertEqual(sf.load_archive(path), run)

    def test_equal_images_have_equal_digests_and_different_ones_do_not(self):
        a, b = prepared(), prepared()
        self.assertEqual(sf.digest(a.image("loss")), sf.digest(b.image("loss")))
        for op in replace():
            b.apply(op)
        self.assertNotEqual(sf.digest(a.image("loss")), sf.digest(b.image("loss")))


if __name__ == "__main__":
    unittest.main()

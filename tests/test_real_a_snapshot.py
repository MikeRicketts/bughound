import importlib.util
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest


MODULE_PATH = Path(__file__).resolve().parents[1] / "docker" / "real-a" / "snapshot.py"
SPEC = importlib.util.spec_from_file_location("real_a_snapshot", MODULE_PATH)
snapshot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(snapshot)


class SnapshotTests(unittest.TestCase):
    def test_deterministic_independent_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            first = root / "first"
            second = root / "second"
            (source / "nested").mkdir(parents=True)
            (source / "empty").mkdir()
            (source / "nested" / "b.txt").write_bytes(b"b\x00")
            (source / "a.txt").write_bytes(b"a\n")
            one = snapshot.create_snapshot(source, first)
            two = snapshot.create_snapshot(source, second)
            self.assertEqual(one["sha256"], two["sha256"])
            self.assertEqual(one["files"], 2)
            self.assertEqual((first / "nested" / "b.txt").read_bytes(), b"b\x00")
            (source / "a.txt").write_bytes(b"changed")
            self.assertEqual((first / "a.txt").read_bytes(), b"a\n")
            three = snapshot.create_snapshot(source, root / "third")
            self.assertNotEqual(one["sha256"], three["sha256"])

    def test_rejects_symlinks_and_special_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "file").write_text("safe", encoding="utf-8")
            os.symlink("file", source / "link")
            with self.assertRaisesRegex(ValueError, "unsupported source entry"):
                snapshot.create_snapshot(source, root / "copy")
            self.assertFalse((root / "copy").exists())

    def test_rejects_missing_or_file_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(ValueError, "source directory"):
                snapshot.create_snapshot(root / "missing", root / "copy")
            (root / "plain").write_text("x", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "source directory"):
                snapshot.create_snapshot(root / "plain", root / "copy")

    def test_stream_extracts_only_contained_regular_files(self):
        for member_name, link_name in (("node_modules/a.txt", ""), ("../escape", ""), ("source/evil", ""), ("node_modules/link", "/etc/passwd")):
            with self.subTest(member=member_name, link=link_name), tempfile.TemporaryDirectory() as temporary:
                raw = io.BytesIO()
                with tarfile.open(fileobj=raw, mode="w") as archive:
                    member = tarfile.TarInfo(member_name)
                    if link_name:
                        member.type = tarfile.SYMTYPE
                        member.linkname = link_name
                        archive.addfile(member)
                    else:
                        data = b"safe"
                        member.size = len(data)
                        archive.addfile(member, io.BytesIO(data))
                raw.seek(0)
                destination = Path(temporary)
                if member_name == "node_modules/a.txt":
                    old_umask = os.umask(0o077)
                    try:
                        snapshot.extract_stream(raw, destination)
                    finally:
                        os.umask(old_umask)
                    extracted = destination / "node_modules" / "a.txt"
                    self.assertEqual(extracted.read_bytes(), b"safe")
                    self.assertEqual(extracted.stat().st_mode & 0o777, 0o644)
                    self.assertEqual(extracted.parent.stat().st_mode & 0o777, 0o755)
                else:
                    with self.assertRaises(ValueError):
                        snapshot.extract_stream(raw, destination)
                    self.assertFalse((destination / "node_modules").exists())
                    self.assertFalse((destination / "escape").exists())

    def test_stream_directory_limit_and_partial_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode="w") as archive:
                for name in ("node_modules", "node_modules/a", "node_modules/b"):
                    member = tarfile.TarInfo(name)
                    member.type = tarfile.DIRTYPE
                    archive.addfile(member)
            raw.seek(0)
            destination = Path(temporary)
            with self.assertRaisesRegex(ValueError, "entry limit"):
                snapshot.extract_stream(raw, destination, max_files=2)
            self.assertFalse((destination / "node_modules").exists())
        with tempfile.TemporaryDirectory() as temporary:
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode="w") as archive:
                data = b"safe"
                member = tarfile.TarInfo("node_modules/a.txt")
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
                link = tarfile.TarInfo("node_modules/link")
                link.type = tarfile.SYMTYPE
                link.linkname = "/etc/passwd"
                archive.addfile(link)
            raw.seek(0)
            destination = Path(temporary)
            with self.assertRaises(ValueError):
                snapshot.extract_stream(raw, destination)
            self.assertFalse((destination / "node_modules").exists())


if __name__ == "__main__":
    unittest.main()

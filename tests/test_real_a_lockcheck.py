import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


MODULE_PATH = Path(__file__).resolve().parents[1] / "docker" / "real-a" / "lockcheck.py"
SPEC = importlib.util.spec_from_file_location("real_a_lockcheck", MODULE_PATH)
lockcheck = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lockcheck)

VALID_LOCK = '''# yarn lockfile v1

"left-pad@^1.0.0":
  version "1.3.0"
  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#abcdef"
  integrity sha512-AAAA
'''


class LockcheckTests(unittest.TestCase):
    def write_case(self, root, lock=VALID_LOCK, package=None):
        package_path = root / "package.json"
        lock_path = root / "yarn.lock"
        metadata = {"scripts": {"start": "node server.js"}}
        if package:
            metadata.update(package)
        else:
            metadata["dependencies"] = {"left-pad": "^1.0.0"}
        package_path.write_text(json.dumps(metadata), encoding="utf-8")
        lock_path.write_text(lock, encoding="utf-8")
        return package_path, lock_path

    def test_valid_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            package, lock = self.write_case(Path(temporary))
            result = lockcheck.validate_lock(package, lock)
            self.assertEqual(result["entries"], 1)
            self.assertEqual(result["tarballs"], 1)
        lockcheck.validate_range("npm:string-width@^4.2.0")
        with self.assertRaises(ValueError):
            lockcheck.validate_range("npm:https://example.invalid/package.tgz")

    def test_rejects_other_host_http_and_missing_metadata(self):
        bad_values = [
            VALID_LOCK.replace("https://registry.yarnpkg.com", "https://example.invalid"),
            VALID_LOCK.replace("https://registry.yarnpkg.com", "http://registry.yarnpkg.com"),
            VALID_LOCK.replace("  integrity sha512-AAAA\n", ""),
            VALID_LOCK.replace(next(line for line in VALID_LOCK.splitlines() if line.strip().startswith("resolved ")) + "\n", ""),
            VALID_LOCK.replace("resolved \"https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#abcdef\"", "resolved \"git+https://registry.yarnpkg.com/example.git\""),
        ]
        for lock in bad_values:
            with self.subTest(lock=lock), tempfile.TemporaryDirectory() as temporary:
                package, lock_path = self.write_case(Path(temporary), lock=lock)
                with self.assertRaises(ValueError):
                    lockcheck.validate_lock(package, lock_path)

    def test_rejects_missing_or_mismatched_selectors(self):
        with tempfile.TemporaryDirectory() as temporary:
            package, lock = self.write_case(Path(temporary), package={"dependencies": {"other": "^1.0.0"}})
            with self.assertRaisesRegex(ValueError, "selector"):
                lockcheck.validate_lock(package, lock)

    def test_rejects_optional_selector_missing_from_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            package, lock = self.write_case(
                Path(temporary),
                package={"optionalDependencies": {"left-pad": "^2.0.0"}},
            )
            with self.assertRaisesRegex(ValueError, "selector"):
                lockcheck.validate_lock(package, lock)

    def test_rejects_nested_url_duplicate_and_unknown_sections(self):
        nested_url = VALID_LOCK.replace(
            "  integrity sha512-AAAA",
            "  dependencies:\n    other \"git+https://example.invalid/repo.git\"\n  integrity sha512-AAAA",
        )
        duplicate_map = VALID_LOCK.replace(
            "  integrity sha512-AAAA",
            "  dependencies:\n    left-pad \"^1.0.0\"\n  dependencies:\n    left-pad \"^1.0.0\"\n  integrity sha512-AAAA",
        )
        malformed_nested = VALID_LOCK.replace(
            "  integrity sha512-AAAA",
            "  dependencies:\n    other not-quoted\n  integrity sha512-AAAA",
        )
        for lock in (nested_url, duplicate_map, malformed_nested):
            with self.subTest(lock=lock), tempfile.TemporaryDirectory() as temporary:
                package, lock_path = self.write_case(Path(temporary), lock=lock)
                with self.assertRaises(ValueError):
                    lockcheck.validate_lock(package, lock_path)
        with tempfile.TemporaryDirectory() as temporary:
            package, lock = self.write_case(Path(temporary), package={"workspaces": ["packages/*"]})
            with self.assertRaisesRegex(ValueError, "unsupported"):
                lockcheck.validate_lock(package, lock)


if __name__ == "__main__":
    unittest.main()

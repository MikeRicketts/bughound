"""Documentation that a project keeps in a repo of its own: which repo is taken, what is copied, and what the models are told."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "setup")]
import challenge
import combine
import prove
import report
import scan
import snapshot

APP = "https://github.com/some-owner/Toy.App"


def repo(name, about=None, site=None, **more):
    return {"name": name, "description": about, "homepage": site, "fork": False, "archived": False, "size": 100, **more}


class SeparateDocsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def git(self, *words):
        subprocess.run(["git", "-C", str(self.root / "docs"), "-c", "user.name=t", "-c", "user.email=t@example.test", *words], check=True, capture_output=True)

    def make(self, files):
        """An app with a README, and a docs repo with these files."""
        (self.root / "app").mkdir()
        (self.root / "app/README.md").write_text("The app\n")
        (self.root / "app/app.py").write_text("check()\n")
        snapshot.create(self.root / "app", self.root / "snapshot")
        for name, text in files.items():
            path = self.root / "docs" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.git("init", "-q")
        self.git("remote", "add", "origin", "https://user:secret@github.com/some-owner/toy-app-docs")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "docs")

    def test_only_a_repo_that_names_this_project_is_taken(self):
        for repos, wanted in (
            ([repo("unrelated"), repo("toy-app-docs")], "toy-app-docs"),
            ([repo("docs", "The documentation for Toy App."), repo("ToyApp-documentation")], "ToyApp-documentation"),  # Its name is the better sign.
            ([repo("docs", "The documentation for Toy App.")], "docs"),
            ([repo("docs", None, "https://toyapp.example/docs")], "docs"),
            ([repo("docs", "Docs is a text editor", "https://docs.example")], None),  # An app of the same owner.
            ([repo("docs", "Made with toyapplication")], None),
            ([repo("other-docs", "For Toy App")], None),
            ([repo("toy-app-docs", fork=True), repo("toy-app-docs-old", archived=True), repo("docs", "Toy App", size=10**6)], None),
            ([repo("Toy.App", "The guide to itself"), repo("toy-app-docker")], None),
            ([], None),
        ):
            with self.subTest(wanted=wanted, repos=[item["name"] for item in repos]):
                self.assertEqual(combine.docs_repo(APP, lambda path: repos), wanted and f"https://github.com/some-owner/{wanted}")
        for answer in (OSError("rate limit"), [{"name": "docs"}], [repo("toy-app-docs"), None]):
            with self.assertRaises(report.ReportError):
                combine.docs_repo(APP, mock.Mock(side_effect=answer) if isinstance(answer, Exception) else lambda path: answer)

    def test_only_texts_are_copied_and_the_code_stays_as_it_was(self):
        self.make({"docs/roles.md": "Viewers see every project.\n", "index.rst": "Start\n", "package.json": "{}", "src/theme.js": "x", "i18n/fr/roles.md": "fr", "versioned_docs/1.0/roles.md": "old", ".github/x.md": "x"})
        (self.root / "docs/link.md").symlink_to("/etc/passwd")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "link")
        before = json.loads((self.root / "snapshot/snapshot.json").read_text())
        added = snapshot.add_docs(self.root / "snapshot", self.root / "docs")
        place = self.root / "snapshot/source" / snapshot.DOCS
        self.assertEqual(sorted(path.relative_to(place).as_posix() for path in place.rglob("*") if path.is_file()), ["docs/roles.md", "index.rst"])
        self.assertEqual((added["files"], added["repo"]), (2, "https://github.com/some-owner/toy-app-docs"))
        after = json.loads((self.root / "snapshot/snapshot.json").read_text())
        self.assertEqual({**before, "docs": added}, after)
        with self.assertRaises(snapshot.SnapshotError):
            snapshot.add_docs(self.root / "snapshot", self.root / "docs")

    def test_too_much_documentation_leaves_nothing_behind(self):
        self.make({f"{n}.md": "x" for n in range(4)})
        with mock.patch.object(snapshot, "MAX_DOCS", 3), self.assertRaises(snapshot.SnapshotError):
            snapshot.add_docs(self.root / "snapshot", self.root / "docs")
        self.assertFalse((self.root / "snapshot/source" / snapshot.DOCS).exists())

    def test_the_checking_model_is_told_and_no_finding_can_rest_on_it(self):
        self.make({"docs/roles.md": "Viewers see every project.\n"})
        files = challenge.FileTools(self.root / "snapshot")
        self.assertNotIn(snapshot.DOCS, challenge.opening([], None, challenge.guides(files))[1]["content"])
        snapshot.add_docs(self.root / "snapshot", self.root / "docs")
        texts = challenge.guides(files)
        self.assertEqual(texts, ["README.md", "separate-docs/docs/roles.md"])
        self.assertIn("`separate-docs/` holds the project's documentation", challenge.opening([], None, texts)[1]["content"])
        prove.check_trace(files, [{"file": "app.py", "line": 1, "code": "check()"}])
        with self.assertRaisesRegex(prove.ToolError, "is documentation"):
            prove.check_trace(files, [{"file": "separate-docs/docs/roles.md", "line": 1, "code": "Viewers see every project."}])


class ScanWithDocsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.calls, self.found, self.code = Path(folder.name), [], "https://github.com/some-owner/toy-app-docs", {}
        self.copy = self.folder / "snapshot"
        self.copy.mkdir()
        (self.copy / "snapshot.json").write_text("{}")

    def fake(self, *command, **options):
        words = [str(part) for part in command]
        kind = "clone" if "clone" in words else "find" if words[-1] == str(self.copy) else "add"
        self.calls.append(kind)
        return self.code.get(kind, 0), "a\nAdded 3 pages\n" if kind == "add" else f"{self.found}\n"

    def go(self):
        out = io.StringIO()
        with mock.patch.object(scan, "run", self.fake), contextlib.redirect_stdout(out):
            scan.add_docs(self.folder, self.copy)
        return out.getvalue()

    def test_the_docs_are_found_copied_and_named(self):
        self.assertIn("Added 3 pages", self.go())
        self.assertEqual(self.calls, ["find", "clone", "add"])

    def test_a_scan_goes_on_without_them(self):
        for kind in ("find", "clone", "add"):
            self.calls, self.code = [], {kind: 1}
            self.assertIn("could not be added", self.go())
            self.assertEqual(self.calls[-1], kind)
        self.calls, self.code, self.found = [], {}, "There is no separate documentation"
        self.assertEqual((self.go(), self.calls), ("", ["find"]))

    def test_what_was_read_already_keeps_its_opening(self):
        (self.folder / "areas").mkdir()
        self.assertEqual((self.go(), self.calls), ("", []))


if __name__ == "__main__":
    unittest.main()

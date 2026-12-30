"""The pages that show each finding next to its code: the right line, and nothing from a stranger's code can run."""
import base64
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "setup"))
import viewer

HOSTILE = "</script><script>document.title = 'ran'</script><img src=x onerror=\"document.title = 'ran'\">"
CODE = ["import db", "", "def export(note_id):", "    note = db.get(note_id)", "    return note.text", "", f"PAGE = '''{HOSTILE}'''", "level = 'user\u202e'  # \u200bhidden", ""]
PROOF = {"kind": "read", "attacker": "a", "needs": {}, "steps": [
    {"as": "b", "path": "/notes", "json": {"text": "{mark}"}}, {"as": "a", "path": "/notes/1/export", "expect": "shows", "decides": True}]}


def finding(name, trace, **more):
    return {"id": name, "title": f"Bug {name}", "type": "idor", "severity": "high", "confidence": "high", "state": "LEAD", "entry_point": "GET /x", "hunts": ["h"], "trace": trace, **more}


def step(line, code, file="app/notes.py"):
    return {"file": file, "line": line, "code": code}


class ViewerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.runs = Path(folder.name) / "runs"
        source = self.runs / "scans/toy/snapshot/source"
        (source / "app").mkdir(parents=True)
        (source / "app/notes.py").write_text("\r\n".join(CODE), encoding="utf-8", newline="")
        (source.parent / "snapshot.json").write_text(json.dumps({"commit": "c" * 40, "excluded_from_search": []}))
        self.source = source

    def save(self, name, findings, commit="c" * 40, blind=False):
        folder = self.runs / "hunts" / name
        folder.mkdir(parents=True)
        (folder / "all.json").write_text(json.dumps({"target": {"repo": "https://github.com/example/toy.git", "commit": commit}, "findings": findings}), encoding="utf-8")
        if blind:
            (folder / "blind").touch()
        return folder

    def page(self, name="toy.html"):
        """The text of a page and the data in it."""
        viewer.write(self.runs / "hunts", self.runs / "out")
        text = (self.runs / "out" / name).read_text(encoding="utf-8")
        return text, json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', text, re.S)[1])

    def test_a_step_is_found_by_its_code(self):
        self.save("toy-all", [finding("one", [step(4, "note = db.get(note_id)"), step(9, "    return note.text\n"), step(5, "return note.html"), step(3, "")])])
        _, data = self.page()
        self.assertEqual([one["line"] for one in data["findings"][0]["steps"]], [4, 5, None, 3])
        self.assertEqual(data["files"]["app/notes.py"][0][0], 1)
        self.assertEqual(data["files"]["app/notes.py"][0][1].split("\n")[3], CODE[3])
        self.assertEqual(data["links"]["app/notes.py"], f"https://github.com/example/toy/blob/{'c' * 40}/app/notes.py")
        self.assertEqual(data["home"], f"https://github.com/example/toy/tree/{'c' * 40}/")

    def test_of_several_equal_lines_the_nearest_counts(self):
        self.assertEqual(viewer.find(["x()", "a", "x()", "b", "c", "x()"], {"line": 4, "code": "x()"}), 3)
        self.assertIsNone(viewer.find(["a"], {"line": 7, "code": ""}))

    def test_the_checking_models_lines_come_after_and_only_once(self):
        self.save("toy-all", [finding("one", [step(4, "note = db.get(note_id)")], challenge={"verdict": "holds", "severity": "high", "trace": [step(4, "note = db.get(note_id)"), step(1, "import db")]})])
        self.assertEqual([(one["line"], one["by"]) for one in self.page()[1]["findings"][0]["steps"]], [(4, "reader"), (1, "checker")])

    def test_text_from_a_stranger_stays_text(self):
        self.save("toy-all", [finding("one", [step(7, CODE[6])], title=HOSTILE, summary=HOSTILE, known=[{"kind": "issue", "id": 1, "title": HOSTILE, "url": "javascript:alert(1)"}])])
        text, data = self.page()
        self.assertEqual(data["findings"][0]["title"], HOSTILE)  # Shown as it is, but only inside the data.
        self.assertEqual((text.count("<script"), text.count("</script")), (2, 2))
        self.assertNotIn("onerror", re.sub(r'<script type="application/json".*?</script>', "", text, flags=re.S))
        self.assertNotIn("<img", text)

    def test_the_browser_may_only_run_our_own_script(self):
        self.save("toy-all", [finding("one", [])])
        text, _ = self.page()
        rules = re.search(r'Content-Security-Policy" content="([^"]+)"', text)[1]
        self.assertTrue(rules.startswith("default-src 'none'; "))
        self.assertNotIn("unsafe", rules)
        for tag in ("script", "style"):
            inside = re.search(rf"<{tag}>(.*?)</{tag}>", text, re.S)[1]
            self.assertIn(f"{tag}-src 'sha256-{base64.b64encode(hashlib.sha256(inside.encode()).digest()).decode()}'", rules)
        for risky in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(", "srcdoc"):
            self.assertNotIn(risky, (ROOT / "setup/viewer.html").read_text(encoding="utf-8"))

    def test_hidden_characters_are_made_visible(self):
        self.save("toy-all", [finding("one", [step(8, "level = 'user")], title="a\u202eb\x07")])
        _, data = self.page()
        self.assertEqual(data["findings"][0]["title"], "a\ufffdb\ufffd")
        self.assertEqual(data["files"]["app/notes.py"][0][1].split("\n")[7], "level = 'user\ufffd'  # \ufffdhidden")

    def test_a_finding_cannot_name_a_file_outside_the_copy(self):
        (self.runs / "secret.txt").write_text("private words")
        (self.source / "link.txt").symlink_to(self.runs / "secret.txt")
        places = ["../../../../secret.txt", str(self.runs / "secret.txt"), "link.txt", "app", "gone.py", None]
        self.save("toy-all", [finding("one", [step(1, "private words", file) for file in places])])
        text, data = self.page()
        self.assertEqual(data["files"], {})
        self.assertEqual({one["line"] for one in data["findings"][0]["steps"]}, {None})
        self.assertEqual(text.count("private words"), len(places))  # Only what the finding itself says.

    def test_a_very_long_file_is_cut_around_the_lines(self):
        lines = [f"line {n}" for n in range(1, viewer.WHOLE + 500)]
        parts = viewer.excerpt(lines, {5, 50, 4_000})
        self.assertEqual([(start, start + text.count("\n")) for start, text in parts], [(1, 110), (3_940, 4_060)])
        self.assertEqual(parts[1][1].split("\n")[60], "line 4000")
        self.assertEqual(len(viewer.excerpt(["x" * 700_000], {1})[0][1]), viewer.LONG)

    def test_proof_report_and_notes_are_on_the_page(self):
        folder = self.save("toy-all", [finding("one", [step(4, CODE[3])], challenge={"verdict": "holds", "severity": "high"}, proof={"proven": True, "app": "toy", "proof": PROOF}), finding("two", [], missing="A second account.")])
        (folder / "reports").mkdir()
        (folder / "reports/one.md").write_text("# The report")
        (folder / "reports/one.notes.md").write_text("# The notes")
        one, two = self.page()[1]["findings"]
        self.assertIn("**The attacker** (user A) sends `GET /notes/1/export`. **The answer contains that private text.**", one["proof"])
        self.assertTrue(one["try"].endswith("toy/one"))
        self.assertEqual((one["draft"], one["notes"]), ("# The report", "# The notes"))
        self.assertEqual((two["proven"], two["proof"], two["try"], two["draft"], two["missing"]), (False, "", "", "", "A second account."))

    def test_a_version_without_saved_code_still_gets_a_page(self):
        self.save("toy-all", [finding("one", [step(4, CODE[3])])], commit="d" * 40)
        _, data = self.page()
        self.assertEqual((data["code"], data["files"], data["findings"][0]["steps"][0]["code"]), (False, {}, CODE[3]))

    def test_tests_on_older_versions_are_listed_apart(self):
        self.save("toy-all", [finding("one", [])], commit="d" * 40)
        self.save("toy-old-all", [finding("one", []), finding("two", [])], blind=True)
        rows = viewer.write(self.runs / "hunts", self.runs / "out")
        self.assertEqual([(row["name"], row["file"], row["test"]) for row in rows], [("toy", "toy.html", False), ("toy ccccccc", "toy-ccccccc.html", True)])
        self.assertEqual(self.page("index.html")[1]["projects"], rows)
        self.assertTrue(self.page("toy-ccccccc.html")[1]["test"])


if __name__ == "__main__":
    unittest.main()

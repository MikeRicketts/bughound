"""Slow text patterns: which ones plain code reports, and that a reader has to answer for them."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hunter"))
import cli
import coverage
import hunt
import slow

NESTED = r"^([a-z0-9]+[._-]?)*@[a-z]+$"
APP = f'''import re
from flask import Flask, request
app = Flask(__name__)
SHAPE = r"{NESTED}"

@app.post("/sign-up")
def sign_up():
    if not re.fullmatch(r"[a-z]+", request.form["name"]):
        return "no", 400
    return "ok" if re.match(SHAPE, request.form["email"]) else ("no", 400)
'''


class SlowTests(unittest.TestCase):
    def copy(self, files):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        for name, text in files.items():
            (root / "source" / name).parent.mkdir(parents=True, exist_ok=True)
            (root / "source" / name).write_text(text, encoding="utf-8")
        (root / "snapshot.json").write_text(json.dumps({"excluded_from_search": ["skipped.py"], "repo": "x/y", "commit": "1"}))
        return root

    def test_only_patterns_that_a_short_text_can_hold_up_are_reported(self):
        for pattern, how, expected in ((NESTED, "match", True), (r"^(a+)+$", "match", True), (r"(a|a)*b", "match", True), (r"(.*)(.*)(.*)x$", "match", True),
                                       (r"^[a-z]+$", "match", False), (r"\s+$", "search", False), (r"<[^>]*>", "search", False), (r"^(\w+)@(\w+)\.com$", "fullmatch", False), ("(", "match", False)):
            with self.subTest(pattern):
                self.assertEqual(bool(slow.slow_text(pattern, how)), expected)

    def test_patterns_are_found_where_they_are_used(self):
        source = 'import re\nA = r"a+"\nre.match(A, x)\nre.compile(r"b", re.I | re.X)\nRegexp("c")\nre.sub(name, "", x)\nother.match("d")\nre.search(pattern=r"e", string=x)\n'
        self.assertEqual(sorted((line, pattern, how) for line, pattern, how, _ in slow.patterns(source)), [(2, "a+", "match"), (4, "b", "match"), (5, "c", "match"), (8, "e", "search")])
        self.assertEqual({pattern: flags for _, pattern, _, flags in slow.patterns(source)}["b"], 66)

    def test_a_reader_gets_it_as_something_to_close(self):
        copy = self.copy({"app/routes.py": APP, "app/shape.py": f'import re\nre.compile(r"{NESTED}")\n', "skipped.py": APP, "broken.py": "def ("})
        config, place = copy / "read.json", copy / "areas"
        config.write_text(json.dumps({"cases": {}, "role": "read_cheap", "notes": ""}))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["areas", str(copy), str(config), str(place)]), 0)
        area = hunt.load_config(place / "area-01.json")["area"]
        self.assertEqual([(item["file"], item["line"]) for item in area["slow"]], [("app/routes.py", 4), ("app/shape.py", 2)])
        entries = coverage.in_area(hunt.entry_points(copy)["entry_points"], area)
        self.assertEqual([entry["kind"] for entry in entries], ["route", "slow pattern", "slow pattern"])
        shown = "\n".join(hunt.area_lines(hunt.entry_points(copy), area, reading=True))
        self.assertIn("2. slow pattern takes over a second for", shown)
        self.assertIn("anything limits its length before that line", shown)
        self.assertNotIn("slow pattern", "\n".join(hunt.area_lines(hunt.entry_points(copy), {**area, "slow": []}, reading=True)))
        with self.assertRaises(ValueError):
            coverage.check_area({**area, "slow": [{"file": "app/routes.py"}]})

    def test_a_pattern_goes_to_the_part_of_the_file_or_close_by(self):
        areas = [{"files": ["a/x.py"], "lines": [1, 50]}, {"files": ["a/x.py"], "lines": [51, 10 ** 6]}, {"files": ["b/y.py"]}]
        slow.share(areas, [{"file": "a/x.py", "line": 60}, {"file": "b/helper.py", "line": 3}])
        self.assertEqual([len(area.get("slow", [])) for area in areas], [0, 1, 1])
        self.assertEqual(slow.share([], [{"file": "a.py", "line": 1}]), [])


if __name__ == "__main__":
    unittest.main()

"""The spreadsheet and the page for every hunt. Saved numbers, formulas and pages must say the same."""
import contextlib
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
import xml.etree.ElementTree
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "setup"))
import overview

NS = {"m": overview.MAIN}


def finding(n, severity, verdict=None, checked=None, **more):
    opinion = {"challenge": {"verdict": verdict, "severity": checked or severity}} if verdict else {}
    return {"id": f"f{n}", "title": f"Bug {n}", "type": "data_change", "severity": severity, "confidence": "high", "state": "LEAD", "entry_point": "GET /x", "hunts": ["h"], **opinion, **more}


class OverviewTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.save("one-all", "one", [finding(1, "high", "holds", "medium"), finding(2, "medium", "wrong", "none"), finding(3, "low", title="=1+1 <b>\x01&"), finding(4, "high", "holds", proof={"proven": True})])
        self.save("one-test", "one", [finding(1, "critical")])  # A smaller list of the same version.
        self.save("two-all", "two", [finding(1, "critical", state="REPRODUCED")])
        self.save("old-all", "old", [finding(1, "critical")])
        (self.root / "old-all/blind").touch()  # A test on an old version must not look like a result.
        self.save("one-read", "one", [], "findings.json")
        (self.root / "one-read/cost.jsonl").write_text('{"event": "reserve", "usd": 5}\n{"event": "settle", "usd": 0.5}\n')
        (self.root / "one-all/opinions/a").mkdir(parents=True)
        (self.root / "one-all/opinions/a/cost.jsonl").write_text('{"event": "settle", "usd": 0.25}\n')

    def save(self, folder, name, findings, file="all.json"):
        (self.root / folder).mkdir()
        (self.root / folder / file).write_text(json.dumps({"target": {"repo": f"https://example.test/x/{name}.git", "commit": "c" * 40}, "findings": findings}))

    def cells(self, apps):
        overview.write(apps, self.root / "out")
        with zipfile.ZipFile(self.root / "out/overview.xlsx") as book:
            trees = {name: xml.etree.ElementTree.fromstring(book.read(name)) for name in book.namelist()}
        self.links = [link.get("Target") for link in trees["xl/worksheets/_rels/sheet1.xml.rels"]]
        found = []
        for n in (1, 2):
            found.append({c.get("r"): ("".join(c.itertext()) if c.get("t") else c.findtext("m:v", namespaces=NS), c.findtext("m:f", namespaces=NS)) for c in trees[f"xl/worksheets/sheet{n}.xml"].iter(f"{{{overview.MAIN}}}c")})
        return found

    def table(self, hunts):
        heads = {hunts[f"{overview.column(n)}3"][0]: overview.column(n) for n in range(1, 11) if f"{overview.column(n)}3" in hunts}
        return heads, [{name: hunts[f"{letter}{n}"][0] for name, letter in heads.items()} for n in range(4, 4 + len(self.links))]

    def test_a_page_links_to_a_copy_of_its_draft_reports(self):
        reports = self.root / "one-all/reports"
        reports.mkdir()
        for name in ("f4.md", "f4.py", "f4.notes.md", "lost.md"):
            (reports / name).write_text(name)
        overview.write(overview.load(self.root), self.root / "out")
        self.assertIn("- **Draft report:** [f4.md](../draft-reports/one/f4.md)", (self.root / "out/hunts/one.md").read_text())
        self.assertEqual({path.relative_to(self.root / "out/draft-reports").as_posix() for path in (self.root / "out/draft-reports").rglob("*.*")}, {"one/f4.md", "one/f4.py", "one/f4.notes.md"})

    def test_a_page_names_files_that_were_not_covered(self):
        (self.root / "one-all/unread.json").write_text(json.dumps([{"file": "app/<b>.py", "why": "SyntaxError"}]))
        (self.root / "two-all/unread.json").write_text("[]")
        overview.write(overview.load(self.root), self.root / "out")
        self.assertIn("## Not covered", (self.root / "out/hunts/one.md").read_text())
        self.assertIn("- app/\\<b\\>.py (SyntaxError)", (self.root / "out/hunts/one.md").read_text())
        self.assertNotIn("Not covered", (self.root / "out/hunts/two.md").read_text())

    def test_counts_and_formulas_agree(self):
        hunts, findings = self.cells(overview.load(self.root))
        heads, (two, one) = self.table(hunts)
        self.assertEqual(list(heads), ["Priority", "Hunt", "Critical", "High", "Medium", "Low", "Seen working", "Still to check", "Next step", "Last updated"])
        self.assertEqual([two[name] for name in list(heads)[:8]], ["1", "two", "1", "0", "0", "0", "1", "0"])  # The worst one comes first.
        self.assertEqual([one[name] for name in list(heads)[:8]], ["2", "one", "0", "1", "1", "0", "1", "1"])
        rows = [{letter: findings[f"{letter}{n}"][0] for letter in "ABCD"} for n in range(2, 7)]
        checked = 0
        for place, (value, formula) in hunts.items():
            if formula:  # Work the formula out again from the other sheet.
                total = 0
                for part in formula.split("+"):
                    pairs = re.findall(r'Findings!\$([ABCD])\$2:\$[ABCD]\$6,(?:\$?([A-Z])\$?(\d+)|"([\w ]+)")', part)
                    self.assertEqual(len(pairs), part.count("Findings!"))
                    total += sum(all(r[c] == (word or hunts[letter + number][0]) for c, letter, number, word in pairs) for r in rows)
                self.assertEqual(int(value), total, place)
                checked += 1
        self.assertEqual(checked, 12)

    def test_every_hunt_links_to_its_page(self):
        apps = overview.load(self.root)
        self.cells(apps)
        self.assertEqual(self.links, ["hunts/two.md", "hunts/one.md"])
        page = (self.root / "out/hunts/one.md").read_text()
        self.assertIn("| Real or likely real | - | 1 | 1 | - |", page)
        self.assertIn("| Still to check | - | - | - | 1 |", page)
        self.assertIn("$0.75", page)
        self.assertLess(page.index("### High: Bug 4"), page.index("### Medium: Bug 1"))
        self.assertLess(page.index("## Not bugs, already public, or turned down"), page.index("Bug 2"))

    def test_own_notes_and_checks_count_for_more_than_a_model(self):
        (self.root / "one-all/notes.md").write_text("Next: Send it\n\nMy note\n")
        (self.root / "one-all/hand.json").write_text(json.dumps({"f1": {"verdict": "known", "note": "Issue 5"}, "f2": {"verdict": "real", "severity": "high", "note": "Seen"}, "f4": {"verdict": "no"}, "gone": {"verdict": "real"}}))
        with contextlib.redirect_stdout(io.StringIO()) as said:
            app = next(app for app in overview.load(self.root) if app["name"] == "one")
        self.assertIn("is about gone", said.getvalue())
        proven = {"id": "f9", "title": "t", "severity": "high", "state": "LEAD", "proof": {"proven": True}, "challenge": {"verdict": "unsure"}}
        self.assertEqual((overview.state(proven), overview.group(proven)), ("Maybe intended", overview.GROUPS[1]))
        self.assertEqual(overview.state({**proven, "hand": {"verdict": "real"}}), "Proven")
        self.assertEqual({f["id"]: (overview.state(f), overview.level(f)) for f in app["findings"]}, {"f1": ("Already public", "Medium"), "f2": ("Checked by hand", "High"), "f3": ("Not checked", "Low"), "f4": ("Proven", "High")})
        self.assertEqual((app["next"], app["notes"]), ("Send it", "My note"))
        (self.root / "one-all/notes.md").write_text("Only a note\n")
        app = next(app for app in overview.load(self.root) if app["name"] == "one")
        self.assertEqual((app["next"], app["notes"]), ("Pick a bug to report", "Only a note"))

    def test_a_proven_bug_that_somebody_else_reported_first_is_public(self):
        proven = finding(4, "high", "holds", proof={"proven": True})
        self.assertEqual(["Proven", "Already public", "Proven"], [overview.state({**proven, "hand": hand}) for hand in (None, {"verdict": "known"}, {"verdict": "real"})])

    def test_a_bug_that_the_project_turned_down_is_set_aside_but_stays_visible(self):
        known = [{"kind": "issue", "id": "#7", "title": "t", "state": "closed", "turned_down": True}]
        bug = {"id": "f9", "title": "t", "severity": "high", "state": "LEAD", "proof": {"proven": True}, "known": known, "challenge": {"verdict": "holds", "known_as": "#7", "reason": "It works."}}
        self.assertEqual((overview.state(bug), overview.group(bug)), ("Turned down", overview.GROUPS[2]))
        self.assertEqual(overview.why(bug), "The project closed issue #7 about this as not planned. Plain code did show it on fresh copies of the app. It works.")
        self.assertEqual(overview.state({**bug, "proof": None}), "Turned down")
        self.assertEqual(overview.state({**bug, "hand": {"verdict": "real"}}), "Proven")
        self.assertEqual(overview.state({**bug, "known": [{**known[0], "turned_down": False}]}), "Proven")

    def test_text_from_a_finding_stays_text(self):
        _, findings = self.cells(overview.load(self.root))
        self.assertIn(("=1+1 <b>&", None), findings.values())

    def test_a_missing_severity_gets_its_own_column_and_no_apps_is_fine(self):
        self.save("three-all", "three", [finding(1, None, "holds")])
        apps, _ = self.cells(overview.load(self.root))
        self.assertIn(("Not rated", None), apps.values())
        self.cells([])


if __name__ == "__main__":
    unittest.main()

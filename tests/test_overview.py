"""The spreadsheet about all apps. Its saved numbers and its formulas must say the same."""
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
        self.save("one-read", "one", [], "findings.json")
        (self.root / "one-read/cost.jsonl").write_text('{"event": "reserve", "usd": 5}\n{"event": "settle", "usd": 0.5}\n')
        (self.root / "one-all/opinions/a").mkdir(parents=True)
        (self.root / "one-all/opinions/a/cost.jsonl").write_text('{"event": "settle", "usd": 0.25}\n')

    def save(self, folder, name, findings, file="all.json"):
        (self.root / folder).mkdir()
        (self.root / folder / file).write_text(json.dumps({"target": {"repo": f"https://example.test/x/{name}.git", "commit": "c" * 40}, "findings": findings}))

    def cells(self, apps):
        overview.write(apps, self.root / "o.xlsx")
        with zipfile.ZipFile(self.root / "o.xlsx") as book:
            trees = {name: xml.etree.ElementTree.fromstring(book.read(name)) for name in book.namelist()}
        found = []
        for n in (1, 2):
            found.append({c.get("r"): ("".join(c.itertext()) if c.get("t") else c.findtext("m:v", namespaces=NS), c.findtext("m:f", namespaces=NS)) for c in trees[f"xl/worksheets/sheet{n}.xml"].iter(f"{{{overview.MAIN}}}c")})
        return found

    def test_counts_and_formulas_agree(self):
        apps, findings = self.cells(overview.load(self.root))
        heads = {apps[f"{overview.column(n)}3"][0]: overview.column(n) for n in range(1, 16)}
        self.assertNotIn("Not rated", heads)
        row = {name: apps[f"{letter}4"][0] for name, letter in heads.items()}
        self.assertEqual([row[name] for name in ("App", "Findings", "Critical", "High", "Medium", "Low", "Proven", "Second model agrees", "Not checked", "Rejected", "Cost")], ["one", "4", "0", "1", "1", "1", "1", "1", "1", "1", "0.75"])
        rows = [{name: findings[f"{letter}{n}"][0] for name, letter in (("A", "A"), ("B", "B"), ("C", "C"))} for n in range(2, 7)]
        checked = 0
        for place, (value, formula) in apps.items():
            if formula and formula.startswith("COUNTIFS"):  # Work the formula out again from the other sheet.
                pairs = re.findall(r'Findings!\$([ABC])\$2:\$[ABC]\$6,(?:\$?([A-Z])\$?(\d+)|"<>(\w+)")', formula)
                self.assertEqual(len(pairs), formula.count("Findings!"))
                self.assertEqual(int(value), sum(all(r[c] != no if no else r[c] == apps[letter + number][0] for c, letter, number, no in pairs) for r in rows), place)
                checked += 1
            elif formula:
                letter, first, last = re.fullmatch(r"SUM\(([A-Z])(\d+):[A-Z](\d+)\)", formula).groups()
                self.assertAlmostEqual(float(value), sum(float(apps[f"{letter}{n}"][0]) for n in range(int(first), int(last) + 1)), 2)
        self.assertEqual(checked, 20)

    def test_text_from_a_finding_stays_text(self):
        _, findings = self.cells(overview.load(self.root))
        self.assertIn(("=1+1 <b>&", None), findings.values())

    def test_a_missing_severity_gets_its_own_column_and_no_apps_is_fine(self):
        self.save("three-all", "three", [finding(1, None)])
        apps, _ = self.cells(overview.load(self.root))
        self.assertIn(("Not rated", None), apps.values())
        self.cells([])


if __name__ == "__main__":
    unittest.main()

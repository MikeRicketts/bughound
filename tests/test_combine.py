"""Merging the findings of several hunts, and marking what the project may know already. No network."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hunter"))
import cli
import combine
import report

TARGET = {"repo": "https://github.com/example/notes", "commit": "a" * 40}


def finding(title, lines, kind="idor", file="src/note_store/share.py", **extra):
    return {"id": f"f{abs(hash((title, str(lines)))) % 10 ** 8}", "type": kind, "title": title, "entry_point": "GET /notes/<id>", "attacker_needs": "an account",
            "impact": "reads notes", "state": "LEAD", "severity": "medium", "confidence": "medium",
            "trace": [{"file": file, "line": line, "code": "x"} for line in lines], **extra}


class CombineTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def run_folder(self, name, *findings, target=TARGET):
        folder = self.root / name
        folder.mkdir()
        (folder / "findings.json").write_text(json.dumps({"target": target, "findings": list(findings)}))
        return folder

    def titles(self, *runs):
        return [f["title"] for f in combine.combine(runs)["findings"]]

    def test_the_same_bug_is_listed_once_with_the_surest_version_first(self):
        one = self.run_folder("one", finding("Notes leak", [10, 20, 30]))
        two = self.run_folder("two", finding("Any note can be read", [20, 30], severity="high"))
        found = combine.combine([one, two])["findings"]
        self.assertEqual([(f["title"], f["also"], f["hunts"]) for f in found], [("Any note can be read", ["Notes leak"], ["one", "two"])])

    def test_different_bugs_that_share_code_stay_apart(self):
        run = self.run_folder("one", finding("Read", [10, 20]), finding("Change", [10, 20], "data_change"), finding("Elsewhere", [40, 50]), finding("One line shared", [10, 60, 70, 80]))
        self.assertEqual(len(self.titles(run)), 4)

    def test_another_type_in_the_same_lines_is_not_hidden(self):
        one = self.run_folder("one", finding("Notes on another user's book", [432, 437, 438, 455], "data_change"))
        two = self.run_folder("two", finding("The visibility check is always true", [437, 438, 439], "other", severity="low"))
        self.assertEqual([(f["title"], f["also"]) for f in combine.combine([one, two])["findings"]], [("Notes on another user's book", []), ("The visibility check is always true", [])])

    def test_bugs_are_not_chained_together(self):
        run = self.run_folder("one", finding("A", [1, 2]), finding("B", [2, 1]), finding("C", [2, 3]), finding("D", [3, 4]))
        self.assertGreater(len(self.titles(run)), 1)

    def test_order(self):
        run = self.run_folder("one", finding("Low", [1], severity="low"), finding("Unsure", [2], severity="high", confidence="low"), finding("Sure", [3], severity="high", confidence="high"),
                              finding("Proven", [4], severity="low", state="REPRODUCED", proof_sha256="0" * 64))
        self.assertEqual(self.titles(run), ["Proven", "Sure", "Unsure", "Low"])

    def test_hunts_of_different_versions_are_refused_and_empty_ones_skipped(self):
        (self.root / "empty").mkdir()
        one, other = self.run_folder("one", finding("A", [1])), self.run_folder("two", finding("B", [2]), target={**TARGET, "commit": "b" * 40})
        self.assertEqual(self.titles(one, self.root / "empty"), ["A"])
        with self.assertRaisesRegex(report.ReportError, "same version"):
            combine.combine([one, other])

    def item(self, number, title, body="", state="closed", kind="issue"):
        return {"kind": kind, "id": f"#{number}", "title": title, "state": state, "date": "2026-01-01", "url": "https://github.com/example/notes", "body": body}

    def test_an_open_fix_named_after_the_folder_is_shown(self):
        other = [self.item(n, "Dark mode", "Please add it to the page") for n in range(60)]
        known = {"repo": "example/notes", "complete": True, "items": other + [self.item(99, "fix(note_store): check the owner", state="open", kind="pull request")]}
        shown = combine.look_up([finding("Notes leak", [10]), finding("Unrelated", [5], file="lib/mail_queue/send.py")], known)
        self.assertEqual([[item["id"] for item in items] for items in shown], [["#99"], []])

    def test_names_that_are_everywhere_say_nothing(self):
        known = {"repo": "example/notes", "complete": True, "items": [self.item(n, "About note_store and share.py") for n in range(60)]}
        self.assertEqual(combine.look_up([finding("Notes leak", [10])], known), [[]])

    def test_a_proven_bug_that_was_reported_and_closed_is_not_hidden(self):
        there = {**finding("Notes leak", [10]), "known": [self.item(7, "Notes leak", state="merged")], "challenge": {"known_as": "#7", "verdict": "holds"}, "proof": {"proven": True}}
        self.assertEqual(combine.missed(there)["id"], "#7")
        for change in ({"proof": None}, {"challenge": {"verdict": "holds"}}, {"challenge": {"known_as": ""}}, {"known": [self.item(7, "Notes leak", state="open")]}, {"known": []}):
            with self.subTest(change):
                self.assertIsNone(combine.missed({**there, **change}))

    def test_a_report_that_the_project_turned_down_is_no_missed_fix(self):
        there = {**finding("Notes leak", [10]), "known": [{**self.item(7, "Notes leak"), "shared": ["x"], "turned_down": True}], "challenge": {"known_as": "#7", "verdict": "holds", "tests": [], "model": "m", "reason": "r"},
                 "proof": {"proven": True, "kind": "read", "copies": 2, "notes": [], "needs": {}}}
        self.assertEqual((combine.missed(there), combine.turned_down(there)["id"]), (None, "#7"))
        self.assertIsNone(combine.turned_down({**there, "challenge": {"known_as": ""}}))
        self.assertIsNone(combine.turned_down({**there, "known": [self.item(7, "Notes leak")]}))
        text = combine.render({"target": TARGET, "findings": [{**there, "hunts": ["one"], "also": []}]})
        self.assertIn("**Turned down:** the project closed issue", text)
        self.assertNotIn("still works here", text)

    def test_only_a_refusal_counts_as_turned_down(self):
        def issue(number, **more):
            return {"number": number, "title": "note_store share.py leak", "state": "closed", "state_reason": "not_planned", "created_at": "2026-01-01T00:00:00Z", "html_url": "u", "body": None, "labels": [], **more}
        found = [issue(1), issue(2, labels=[{"name": "bug"}]), issue(3, state_reason="completed"), issue(4, state_reason=None), issue(5, state_reason="duplicate"), issue(6, state="open"), issue(7, pull_request={"merged_at": None}),
                 *(issue(8 + n, labels=[{"name": name}]) for n, name in enumerate(("Stale", "status: inactive", "duplicate", "no-response", "needs more info")))]
        known = combine.fetch_known(TARGET["repo"], lambda path: [] if "advisories" in path else found)
        self.assertEqual([item["id"] for item in known["items"] if item.get("turned_down")], ["#1", "#2"])
        self.assertEqual({item["state"] for item in known["items"][:2]}, {"closed"})
        shown = combine.look_up([finding("Leak", [10])], {**known, "items": known["items"][:1]})
        self.assertTrue(shown[0][0]["turned_down"])

    def test_github_is_asked_for_the_project_only(self):
        asked = []

        def get(path):
            asked.append(path)
            if "advisories" in path:
                return [{"ghsa_id": "GHSA-x", "summary": "Leak", "state": "published", "published_at": "2026-01-01T00:00:00Z", "html_url": "u", "description": None, "vulnerabilities": [{"patched_versions": "1.2"}, {"patched_versions": None}]}]
            return [{"number": n, "title": "t", "state": "open", "created_at": "2026-01-01T00:00:00Z", "html_url": "u", "body": None, **({"pull_request": {"merged_at": "2026-02-01" if n == 2 else None}} if n else {})} for n in range(100)]
        known = combine.fetch_known(TARGET["repo"] + ".git", get, pages=2)
        self.assertEqual((len(known["items"]), known["complete"], len(asked)), (201, False, 3))
        self.assertEqual([known["items"][n]["kind"] for n in (0, 1, 200)], ["issue", "pull request", "advisory"])
        self.assertEqual([known["items"][n]["state"] for n in (0, 1, 2, 200)], ["open", "open", "merged", "published"])
        self.assertEqual(known["items"][200]["fixed_in"], "1.2")
        self.assertEqual(combine.look_up([finding("Leak", [10])], {**known, "items": [{**known["items"][200], "title": "note_store share.py leak"}]})[0][0]["fixed_in"], "1.2")
        self.assertTrue(all(path.startswith("/repos/example/notes/") for path in asked))
        for bad in (None, "https://gitlab.com/a/b", "https://github.com/a/..", "https://github.com/a/b/c", "https://github.com/a/b?x=1"):
            with self.subTest(bad), self.assertRaises(report.ReportError):
                combine.repo_name(bad)

    def test_newer_code_and_reporting_rules_are_shown(self):
        import base64
        import urllib.error

        def get(path):
            if path.endswith("compare/" + "a" * 40 + "...HEAD"):
                return {"ahead_by": 2, "files": [{"filename": "new.py", "previous_filename": "app.py"}]}
            if path.endswith("contents/SECURITY.md"):
                return {"content": base64.b64encode(b"One bug per report.").decode()}
            raise urllib.error.HTTPError(path, 404, "missing", {}, None)
        project = combine.fetch_project(TARGET["repo"], "a" * 40, get)
        self.assertEqual(project, {"policy": {"path": "SECURITY.md", "text": "One bug per report."}, "policy_checked": True, "private_reports": None, "newer": {"commits": 2, "files": ["app.py", "new.py"]}})
        self.assertIsNone(combine.fetch_project(TARGET["repo"], "main; x", get)["newer"])
        run = self.run_folder("one", finding("Leak", [10]))
        where = finding("Leak", [10])["trace"][0]["file"]
        data = combine.write([run], self.root / "all", {"items": [], "complete": True, **project, "newer": {"commits": 2, "files": [where]}})
        text = (self.root / "all/all.md").read_text()
        self.assertEqual(data["findings"][0]["changed"], [where])
        for words in ("2 commits after this copy", "May be fixed", "Reporting rules"):
            self.assertIn(words, text)
        combine.write([run], self.root / "old", {"items": [], "complete": True})
        self.assertNotIn("May be fixed", (self.root / "old/all.md").read_text())

    def test_no_answer_is_not_the_same_as_no_rules(self):
        for code, checked in ((404, True), (403, False), (429, False)):
            def get(path):
                raise urllib.error.HTTPError(path, code, "no", None, None)
            with self.subTest(code):
                project = combine.fetch_project(TARGET["repo"], "a" * 40, get)
                self.assertEqual((project["policy"], project["policy_checked"]), (None, checked))

    def test_the_command_writes_one_safe_list(self):
        one = self.run_folder("one", finding("Notes <script> leak", [10]))
        (self.root / "known.json").write_text(json.dumps({"repo": "example/notes", "complete": False, "items": [self.item(7, "note_store [link](http://x)", state="open")]}))
        with mock.patch("builtins.print"):
            self.assertEqual(cli.main(["combine", str(self.root / "out"), str(one), "--known", str(self.root / "known.json")]), 0)
        text = (self.root / "out/all.md").read_text()
        self.assertIn("0 proven, 1 unproven", text)
        self.assertIn("**May be known:** issue \\#7", text)
        self.assertIn("Older ones were not checked", text)
        self.assertNotIn("<script>", text)
        self.assertNotIn("[link](", text)


class DifferentTests(unittest.TestCase):
    def test_one_file_is_one_match_however_it_is_written(self):
        finding = {"trace": [{"file": "backend/accounts/users.py", "line": 1}, {"file": "web/pages.py", "line": 2}]}
        for words, count in ((["users", "users.py"], 1), (["users.py", "accounts"], 1), (["accounts"], 1), (["users.py", "pages"], 2), (["users.py", "remove_user"], 2)):
            self.assertEqual(combine.different(words, finding), count, words)

if __name__ == "__main__":
    unittest.main()

"""The one-command scan, with every stage replaced. No containers, no network and no model."""
import contextlib
import io
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "setup")]
import scan

URL = "https://github.com/Some-Owner/My.App"
FINDINGS = [{"id": "small", "title": "A small thing", "state": "LEAD", "severity": "low"}, {"id": "leak", "title": "A leak", "state": "LEAD", "severity": "high"},
            {"id": "shown", "title": "Shown", "state": "LEAD", "severity": "medium"}]


class ScanTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root, self.calls, self.fail, self.areas, self.cost, self.slow, self.busy = Path(folder.name), [], {}, 3, 0.25, 0, [0, 0]
        self.answers = []  # What a person types. Without it, nobody is there.
        for change in (mock.patch.object(scan, "ROOT", self.root), mock.patch.object(scan, "run", self.fake), mock.patch.object(scan.combine, "save", lambda data, folder: (folder / "all.json").write_text(json.dumps(data))), mock.patch.object(scan.signal, "signal")):
            change.start()
            self.addCleanup(change.stop)

    def fake(self, *command, log=None, **options):
        words = [str(part) for part in command]
        text = " ".join(words)
        self.calls.append(text)
        for part, answer in self.fail.items():
            if part in text:
                return answer
        if words[0] == "pgrep":
            return 1, ""
        if "clone" in words:
            (Path(words[-1]) / ".git").mkdir(parents=True)
        elif "snapshot" in words:
            Path(words[-1]).mkdir()
            (Path(words[-1]) / "snapshot.json").write_text(json.dumps({"commit": "abcdef1234567"}))
        elif "areas" in words:
            Path(words[-1]).mkdir()
            for number in range(self.areas):
                (Path(words[-1]) / f"area-{number + 1:02}.json").write_text(json.dumps({"area": {"name": f"area-{number + 1:02}"}}))
        elif "hunt.sh" in words[0]:
            out = self.root / "runs/hunts" / words[2]
            self.busy[0] += 1
            self.busy[1] = max(self.busy)
            time.sleep(self.slow)
            self.busy[0] -= 1
            out.mkdir(parents=True, exist_ok=True)
            (out / "run.json").write_text(json.dumps({"finished": True, "error": None}))
            (out / "findings.json").write_text("[]")
            check = {"file": "a.py", "line": 1, "code": "check()"}
            second = {"items": [], "answers": {}} if json.loads(Path(words[3]).read_text()).get("area", {}).get("recheck", True) else None
            (out / "coverage.json").write_text(json.dumps({"recheck": second, "closed": {"1": {"entry": f"1. GET /{words[2]}", "result": "protected", "check": check}}}))
            (out / "cost.jsonl").write_text(json.dumps({"event": "settle", "usd": self.cost}) + "\n")
        elif "auto_setup.py" in text:
            app = self.root / "runs/apps" / words[-1]
            app.mkdir(parents=True)
            (app / "hunt.json").write_text("{}")
        elif "replay.py" in text:
            out = Path(words[-1])
            out.mkdir(parents=True, exist_ok=True)
            for file in ("run.json", "findings.json", "list.json"):
                (out / file).write_text(json.dumps({"finished": True, "error": None}))
        elif "--group" in words:
            path = Path(words[3]) / "all.json"
            path.write_text(json.dumps({**json.loads(path.read_text()), "grouped": True}))
        elif "second_opinion.py" in text:
            path, chosen = Path(words[3]) / "all.json", words[words.index("--only") + 1].split(",")
            data = json.loads(path.read_text())
            for finding in data["findings"]:
                if finding["id"] in chosen:
                    finding.update({"challenge": {"verdict": "holds", "severity": finding["severity"]}, **({"proof": {"proven": True}} if finding["id"] == "shown" else {})})
            path.write_text(json.dumps(data))
        elif "combine" in words:
            Path(words[3]).mkdir(parents=True, exist_ok=True)
            (Path(words[3]) / "all.json").write_text(json.dumps({"findings": FINDINGS}))
        return 0, "fine\n"

    def go(self, *more, check="all"):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(scan, "somebody", lambda: bool(self.answers)), mock.patch("builtins.input", self.type):
            code = scan.main([URL, *more, *(["--check", check] if check else [])])
        return code, out.getvalue(), err.getvalue()

    def type(self, question):
        print(question)
        answer = self.answers.pop(0)
        if isinstance(answer, EOFError):
            raise answer
        return answer

    def asked(self, part):
        return [call for call in self.calls if part in call]

    def test_every_stage_runs_once_and_the_keys_go_back(self):
        code, out, err = self.go()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual([call.split()[2][-8:] for call in self.asked("hunt.sh")][3:], ["-compare"])  # After the three areas.
        self.assertEqual(json.loads((self.root / "runs/scans/my-app/compare.json").read_text())["compare"], [f"- GET /my-app-abcdef1-read-0{n}: a.py:1 `check()`" for n in (1, 2, 3)])
        self.assertIn("my-app-abcdef1-read-compare", self.asked(" combine ")[0])
        self.assertIn("my-app-abcdef1-read-replay", self.asked(" combine ")[0])
        self.assertIn("--app my-app-abcdef1", self.asked("--only")[0])
        self.assertIn("--limit 14.00 --only leak,shown,small ", self.asked("--only")[0])  # $15, less $1.00 for reading. The worst come first.
        self.assertIn("3 findings: 1 proven, 2 more", out)
        self.assertIn("The fake keys are back.", out)
        order = [next(n for n, call in enumerate(self.calls) if part in call) for part in ("clone", " known ", "use-real-keys.sh", "hunt.sh", " combine ", "--group", "use-real-keys.sh off", "--only", "overview.py")]  # The fake keys are back before anybody chooses.
        self.assertEqual(order, sorted(order))

    def test_the_second_look_is_only_taken_on_request_and_also_later(self):
        def taken():
            return [json.loads(path.read_text())["recheck"] is not None for path in sorted(self.root.glob("runs/hunts/*-read-0*/coverage.json"))]
        self.go()
        self.assertEqual(taken(), [False] * 3)
        before = len(self.asked("hunt.sh"))
        self.assertEqual(self.go("--second-look")[0], 0)
        self.assertEqual((taken(), len(self.asked("hunt.sh")) - before), ([True] * 3, 3))  # Every area once more, and nothing else.
        self.assertEqual(len(self.asked(" combine ")), 2)  # What it found has to get into the list.
        for more in ((), ("--second-look",)):  # Nothing is read a third time.
            self.assertEqual(self.go(*more)[0], 0)
        self.assertEqual((len(self.asked("hunt.sh")) - before, len(self.asked(" combine "))), (3, 2))

    def test_it_says_what_a_second_look_could_bring(self):
        self.assertNotIn("second look at those", self.go()[1])  # Nothing was flagged.
        paths = sorted(self.root.glob("runs/hunts/*-read-0*/coverage.json"))
        for path, results in zip(paths, (("blocked", None, "lead"), ("blocked",), ("tested",))):
            path.write_text(json.dumps({**json.loads(path.read_text()), "suspicions": [{"settled": result and {"result": result}} for result in results]}))
        out = self.go()[1]
        self.assertIn("The reader flagged 3 more places and then decided that they were safe.", out)
        self.assertIn("It would cost up to about $0.12. To add it, run the same command with --second-look.", out)

    def test_a_list_from_before_this_option_stays_as_it_is(self):
        self.go("--second-look")
        (self.root / "runs/hunts/my-app-abcdef1-all/read-twice.json").unlink()
        self.go()
        self.assertEqual(len(self.asked(" combine ")), 1)

    def test_files_that_could_not_be_read_are_named(self):
        self.assertNotIn("could not be read", self.go()[1])
        self.assertEqual(json.loads((self.root / "runs/hunts/my-app-abcdef1-all/unread.json").read_text()), [])
        missed = [{"file": f"app/new{n}.py", "why": "SyntaxError"} for n in range(22)]
        (self.root / "runs/scans/my-app/areas/unread.json").write_text(json.dumps(missed))
        code, out, _ = self.go()
        self.assertEqual(code, 0)
        self.assertIn("22 files could not be read", out)
        self.assertIn("'app/new19.py' (SyntaxError)", out)
        self.assertNotIn("new20.py", out)
        self.assertIn("and 2 more, see runs/scans/my-app/areas/unread.json", out)
        self.assertIn("Not covered: 22 files", out)
        self.assertEqual(json.loads((self.root / "runs/hunts/my-app-abcdef1-all/unread.json").read_text()), missed)

    def test_an_app_without_pages_still_names_unread_files(self):
        self.areas = 0
        place = self.root / "runs/scans/my-app/areas"
        place.mkdir(parents=True)
        (place / "unread.json").write_text(json.dumps([{"file": "a.py", "why": "SyntaxError"}]))
        code, _, err = self.go()
        self.assertEqual(code, 1)
        self.assertIn("1 files could not be read", err)

    def test_a_second_run_keeps_what_is_done(self):
        self.go()
        self.calls.clear()
        self.assertEqual(self.go()[0], 0)
        for part in ("clone", " snapshot ", "hunt.sh", "auto_setup.py", "replay.py", " combine "):
            self.assertEqual(self.asked(part), [], part)
        self.assertEqual(self.asked("second_opinion.py"), [])  # All of it was checked.

    def test_a_lookup_that_fails_uses_the_reports_of_an_earlier_run(self):
        self.fail[" known "] = (1, "Error: GitHub could not be read: HTTP Error 403: rate limit exceeded\n")
        code, _, err = self.go()
        self.assertEqual((code, self.asked("use-real-keys")), (1, []))
        self.assertIn("Looking up public reports failed:\nError: GitHub could not be read", err)
        (self.root / "runs/scans/my-app/known.json").write_text('{"items": []}')
        code, out, err = self.go()
        self.assertEqual((code, err), (0, ""))
        self.assertRegex(out, r"rate limit exceeded\n  The public reports saved on 20\d\d-\d\d-\d\d \d\d:\d\d are used instead\.")

    def test_nothing_is_spent_with_a_tiny_limit_or_during_the_test_suite(self):
        code, _, err = self.go("--limit", "2")
        self.assertEqual((code, self.asked("use-real-keys")), (1, []))
        self.assertIn("nothing was spent", err)
        self.fail["pgrep"] = (0, "1")
        self.assertIn("test suite is running", self.go()[2])
        self.assertEqual(self.asked("use-real-keys"), [])

    def test_reading_stops_before_the_limit_and_goes_on_with_a_higher_one(self):
        self.areas = 30
        self.fail["--only"] = (3, "Not everything was checked")
        code, out, _ = self.go("--limit", "3.7")  # $1.40 is left for reading, and each area costs $0.25.
        first = len(self.asked("hunt.sh"))
        self.assertEqual(code, 0)
        self.assertLessEqual(first * 0.25, 1.4)
        self.assertGreater(first, 3)
        self.assertIn(f"{30 - first} of 30 areas were not read", out)
        self.assertIn(f"Not read: {30 - first} of 30 areas. Run the same command with a higher --limit", out)
        self.assertEqual([call for call in self.asked("hunt.sh") if "compare" in call], [])
        self.assertIn(f"cost ${first * 0.25:.2f} so far", out)
        path = self.root / "runs/hunts/my-app-abcdef1-all/all.json"
        data = json.loads(path.read_text())
        data["findings"][0]["challenge"] = {"verdict": "holds", "reason": "Asked before"}
        path.write_text(json.dumps(data))
        self.fail.clear()
        self.assertIn("is spent on this project already", self.go("--limit", "20")[1])
        self.assertEqual((len(self.asked("hunt.sh")), len(self.asked(" combine "))), (31, 2))
        self.assertEqual(json.loads(path.read_text())["findings"][0]["challenge"]["reason"], "Asked before")

    def test_areas_wait_for_the_real_cost_of_the_ones_before(self):
        self.areas, self.cost, self.slow = 9, 0.05, 0.1
        out = self.go("--limit", "3.9", "--second-look")[1]  # At their most expensive, only three fit at once.
        self.assertIn("Read 9 of 9 areas", out)
        self.assertEqual(self.busy, [0, 3])

    def agree(self, limit, before, unread, *answers, second=False):
        """Returns the limit that comes out, what was printed and how many questions were asked. No answers means that nobody is there."""
        out, asked = io.StringIO(), mock.Mock(side_effect=answers)
        with contextlib.redirect_stdout(out), mock.patch("builtins.input", asked):
            return scan.agree(limit, before, unread, 1.5, bool(answers), second), out.getvalue(), asked.call_count

    def test_a_limit_that_looks_too_low_can_be_changed_before_the_start(self):
        limit, text, asked = self.agree(5, 0, 48, "9")
        self.assertEqual((limit, asked), (9, 1))
        self.assertIn("Reading all of them usually costs $1 to $4. Then you choose what gets checked, at $0.06 to $0.40 a finding.", text)
        self.assertIn("Your limit of $5.00 may not cover that. $6 should be enough", text)
        self.assertIn("$2.50 will probably not cover that", self.agree(2.5, 0, 48, "")[1])
        for answers, wanted in ((["", "x"], 5), (["lots", "-3", "nan", "inf", "0", " $7,50 "], 7.5), (["4"], 4)):
            with self.subTest(answers=answers):
                self.assertEqual(self.agree(5, 0, 48, *answers)[0], wanted)
        for answer in ("q", "Stop", EOFError()):
            with self.subTest(answer=answer), self.assertRaisesRegex(scan.ScanError, "Nothing was spent"):
                self.agree(5, 0, 48, answer)

    def test_nobody_is_asked_when_the_limit_is_fine_or_nobody_is_there(self):
        self.assertEqual(self.agree(5, 0, 25, "q")[::2], (5, 0))  # A project that fits starts at once.
        self.assertEqual(self.agree(5, 4.9, 0, "q"), (5, "", 0))  # All of it was read already.
        limit, text, asked = self.agree(5, 0, 25, second=True)  # The second look costs as much again.
        self.assertEqual((limit, asked), (5, 0))
        self.assertIn("$2 to $4.", text)
        self.assertIn("may not cover that", text)

    def test_what_is_spent_counts_in_the_guess(self):
        limit, text, _ = self.agree(5, 3, 15, "2", "9")
        self.assertEqual(limit, 9)
        self.assertIn("the 15 that are left usually costs $0.45 to $1.", text)
        self.assertIn("not an amount above the $3.00 that is spent already", text)

    def test_without_a_choice_it_only_reads_and_shows_the_list(self):
        code, out, err = self.go(check=None)
        self.assertEqual((code, err, self.asked("--only")), (0, "", []))
        self.assertRegex(out, r"Nobody has checked these 3 findings yet.*bughound show my-app-abcdef1\n\n    1  high       A leak\n    2  medium     Shown\n    3  low        A small thing\n")
        self.assertIn("usually costs $0.06 to $0.40, or about $0.01 if it is rated low. $14.00 is left under your limit.", out)
        self.assertIn("--check best takes the 2 that are not rated low, for $0.12 to $0.80.", out)
        self.assertIn("Not checked: 3 findings.", out)
        self.assertIn("The fake keys are back.", out)
        self.assertEqual(self.go(check="2")[0], 0)  # The same command goes on from there.
        self.assertIn("--only shown ", self.asked("--only")[0])
        self.assertEqual((len(self.asked("hunt.sh")), len(self.asked(" combine ")), len(self.asked("--group"))), (4, 1, 1))
        out = self.go(check=None)[1]
        self.assertIn("    1  high       A leak\n    3  low        A small thing\n", out)  # A finding keeps its number.

    def test_a_person_chooses_from_the_list(self):
        for answers, wanted in (([""], "leak,shown"), (["best"], "leak,shown"), (["all"], "leak,shown,small"), (["3, 1"], "leak,small"), (["2 - 3"], "shown,small"), (["4", "x", "3-1", "0", "1-99", "1,,2"], "leak,shown"), (["none"], None), ([EOFError()], None)):
            with self.subTest(answers=answers):
                self.setUp()
                self.answers = list(answers)
                code, out, err = self.go(check=None)
                self.assertEqual((code, err, self.answers), (0, "", []))
                self.assertEqual([call.split("--only ")[1].split()[0] for call in self.asked("--only")], [wanted] if wanted else [])
                self.assertIn("Press Enter for the 2 that are not rated low ($0.12 to $0.80)", out)

    def test_the_price_of_a_choice_is_said(self):
        high, low = {"severity": "high"}, {"severity": "low"}
        for findings, words in (([high] * 6, "$0.36 to $2.40"), ([high, low, low], "$0.08 to $0.42"), ([low] * 3, "about $0.03"), ([high] * 20, "$1.20 to $4.00")):
            self.assertEqual(scan.price(findings), words)
        _, out, _ = self.go(check="best")
        self.assertIn("Checking these 2 usually costs $0.12 to $0.80.", out)

    def test_a_wrong_choice_is_refused_before_anything_is_spent(self):
        for wrong in ("most", "1;2", "-1", "leak"):
            with self.subTest(wrong):
                code, _, err = self.go("--check=" + wrong, check=None)
                self.assertEqual((code, self.asked("clone"), self.asked("use-real-keys.sh")), (1, [], []))
                self.assertIn("--check takes best, all, none, or numbers", err)
        code, out, _ = self.go(check="1,9")  # Only the list can say that there is no number 9.
        self.assertEqual((code, self.asked("--only")), (0, []))
        self.assertIn("'9' is not a number in the list.", out)

    def test_a_list_that_could_not_be_folded_waits(self):
        self.fail["--group"] = (1, "The list was not grouped: HTTP 500")
        code, out, _ = self.go()
        self.assertEqual((code, self.asked("--only")), (0, []))
        self.assertIn("Run the same command again to go on.", out)
        self.fail.clear()
        self.go()
        self.assertEqual(len(self.asked("--only")), 1)

    def test_the_new_limit_is_the_one_that_counts(self):
        self.areas = 30
        with mock.patch.object(scan, "agree", lambda *_: 20):
            out = self.go("--limit", "5.2")[1]
        self.assertIn("before this project has cost more than $20.00", out)
        self.assertNotIn("Not read:", out)

    def test_too_little_credit_is_said_before_anything_is_spent(self):
        for credit, warned in (("3.10\n", True), ("15.00\n", False), ("fine\n", False)):
            with self.subTest(credit):
                self.setUp()
                self.fail["api/v1/credits"] = (0, credit)
                self.assertEqual("WARNING: that is less than the $15.00" in self.go()[1], warned)

    def test_opinions_from_reading_are_asked_again_once_the_app_runs(self):
        self.fail["auto_setup.py"] = (3, "gave up")
        self.go()
        del self.fail["auto_setup.py"]
        path, saved = self.root / "runs/hunts/my-app-abcdef1-all/all.json", []
        with mock.patch.object(scan.combine, "save", lambda data, folder: saved.append(data) or path.write_text(json.dumps(data))):
            self.go()
            self.go()
        self.assertEqual(len(saved), 2)  # Once for the list with the replay in it, and once to forget the opinions.
        self.assertEqual(["challenge" in f for f in saved[1]["findings"]], [False, False, True])  # What was proven stays.

    def test_a_refused_account_stops_everything_and_can_go_on(self):
        self.areas = 30
        self.fail["hunt.sh"] = (3, "Reason: HTTP 402 no credit")
        code, out, err = self.go()
        self.assertEqual(code, 1)
        self.assertIn("HTTP 402", err)
        self.assertLess(len(self.asked("hunt.sh")), 30)
        self.assertEqual(self.asked("second_opinion.py"), [])
        self.assertIn("The fake keys are back.", out)
        self.fail.clear()
        self.assertEqual(self.go()[0], 0)

    def test_a_failed_setup_still_gives_a_list(self):
        self.fail["auto_setup.py"] = (3, "gave up: needs a database")
        code, out, _ = self.go()
        self.assertEqual(code, 0)
        self.assertNotIn("--app", self.asked("second_opinion.py")[0])
        self.assertIn("can only read", out)

    def test_a_failed_replay_costs_nothing_else(self):
        self.fail["replay.py"] = (3, "The replay did not work: the copy stopped")
        code, out, _ = self.go()
        self.assertEqual(code, 0)
        self.assertIn("replay: The replay did not work", out)
        self.assertNotIn("replay", self.asked(" combine ")[0])
        self.assertIn("--app", self.asked("--only")[0])
        place = self.root / "runs/hunts/my-app-abcdef1-read-replay"
        place.mkdir()
        (place / "run.json").write_text('{"finished": false, "error": "The model wrote no usable request."}')
        self.go()
        self.assertEqual(len(self.asked("replay.py")), 1)
        (place / "list.json").write_text("{}")  # The list was fine, only the copy was not.
        self.go()
        self.assertEqual(len(self.asked("replay.py")), 2)

    def test_draft_reports_are_counted_and_a_failure_does_not_hide_the_list(self):
        for found, part in (([Path("one.md"), Path("two.md")], "Draft reports: 2"), (KeyError("steps"), "could not be written: KeyError")):
            with self.subTest(part=part), mock.patch.object(scan.drafts, "write", side_effect=[found]):
                code, text, _ = self.go()
                self.assertEqual(0, code)
                self.assertIn(part, text)
                self.assertIn("List: runs/hunts/", text)

    def test_real_keys_left_behind_are_reported(self):
        self.fail["exit 0"] = (1, "")
        self.assertIn("WARNING: the real keys may still be loaded", self.go()[1])

    def test_only_github_addresses_are_taken(self):
        for url in ("https://example.com/a/b", "--upload-pack=x", "https://github.com/a/..", "file:///etc"):
            with self.subTest(url), contextlib.redirect_stderr(io.StringIO()):
                try:
                    code = scan.main([url])
                except SystemExit as stop:
                    code = stop.code
                self.assertNotEqual(code, 0)
        self.assertEqual(self.asked("clone"), [])

    def test_an_old_version_is_scanned_without_public_reports(self):
        code, out, err = self.go("--version", "v1.7.0", "--blind")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("--branch v1.7.0 https://github.com/Some-Owner/My.App", self.asked("clone")[0])
        self.assertEqual(self.asked(" known "), [])
        self.assertEqual(json.loads((self.root / "runs/scans/my-app-v1-7-0-blind/known.json").read_text())["items"], [])
        self.assertTrue((self.root / "runs/hunts/my-app-abcdef1-all/blind").exists())
        self.assertFalse((self.root / "runs/scans/my-app").exists())
        self.assertIn("name of a tag", self.go("--version=--upload-pack=x")[2])
        self.assertEqual(len(self.asked("clone")), 1)

    def test_names_fit_every_part(self):
        for repo in ("My.App", "x" * 60, "UPPER_case", "---", "a-very-long-name--here"):
            self.assertRegex(scan.short(f"https://github.com/o/{repo}") + "-abcdef1", r"^[a-z0-9][a-z0-9-]{0,24}$")


class StopTests(unittest.TestCase):
    """On its own, because the other tests replace signal.signal."""
    def test_a_closed_window_ends_a_scan_like_a_stop(self):
        for sign in (signal.SIGHUP, signal.SIGTERM):  # Both must run the part that puts the fake keys back.
            self.addCleanup(signal.signal, sign, signal.getsignal(sign))
            cleaned = []

            def stopped(options):
                try:
                    os.kill(os.getpid(), sign)
                    time.sleep(5)
                finally:
                    cleaned.append(sign)
            with self.subTest(sign=sign), mock.patch.object(scan, "scan", stopped):
                with self.assertRaises(SystemExit) as ended:
                    scan.main([URL])
                self.assertEqual((ended.exception.code, cleaned), (143, [sign]))


if __name__ == "__main__":
    unittest.main()

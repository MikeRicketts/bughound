"""Seeing a proven bug with one command: which bug is meant, that nothing else is disturbed, and what the copy prints."""
import contextlib
import datetime
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "setup"))
import auto_setup
import second_opinion
import try_bug

APP = '''
import http.server, os, sys
class Handler(http.server.BaseHTTPRequestHandler):
    notes = []
    def answer(self, text, status=200):
        self.send_response(status); self.end_headers(); self.wfile.write(text.encode())
    def do_GET(self):
        print("EXIT 0", flush=True)  # The app's own output must not count as a result.
        leaks = "LEAKS" in os.environ
        self.answer("ok" if self.path == "/" else " ".join(self.notes) if leaks else "no", 200 if self.path == "/" or leaks else 403)
    def do_POST(self):
        self.notes.append(self.rfile.read(int(self.headers["Content-Length"])).decode()); self.answer("{}")
http.server.HTTPServer((os.environ["HOST"], int(os.environ["PORT"])), Handler).serve_forever()
'''
PROOF = {"kind": "read", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "b", "path": "/notes", "json": {"text": "{mark}"}}, {"as": "visitor", "path": "/notes", "expect": "shows", "decides": True}]}


def finding(name="notes-leak", **changes):
    return {"id": name, "state": "UNPROVEN", "title": "Anyone can read notes", "severity": "high", "challenge": {"verdict": "holds"},
            "proof": {"proven": True, "copies": 2, "app": "toy", "proof": PROOF}, **changes}


class TryBug(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.runs = Path(folder.name)
        self.add("toy-all", [finding(), finding("open-door"), finding("not-proven", proof=None), finding("by-hand", proof={"proven": True}), finding("../outside")])
        self.add("other-all", [finding("open-door")])
        (self.runs / "apps/toy/proof").mkdir(parents=True)
        (self.runs / "apps/toy/tries").mkdir()
        self.accounts = {"start": [sys.executable, "-c", APP], "directory": folder.name, "ready": "/", "port": self.port(), "steps": [], "plant": [], "env": {"LEAKS": "1"}}
        (self.runs / "apps/toy/tries/1.json").write_text(json.dumps({"ok": True, "accounts": self.accounts, "notes": ""}))
        patch = mock.patch.object(try_bug, "RUNS", self.runs)
        patch.start()
        self.addCleanup(patch.stop)

    def add(self, name, findings):
        (self.runs / "hunts" / name).mkdir(parents=True)
        (self.runs / "hunts" / name / "all.json").write_text(json.dumps({"findings": findings}))

    @staticmethod
    def port():
        with socket.create_server(("127.0.0.1", 0)) as server:
            return server.getsockname()[1]

    def inside(self, command, seconds, data, stop, size):
        """What the container does, but here, with a toy app that we wrote."""
        self.command, sent = command, json.loads(data)
        sent.update(kit=str(ROOT / "docker/kit/start.py"), place=str(self.runs / "report.py"))
        done = subprocess.run([sys.executable, *command[-2:]], input=json.dumps(sent).encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        return done.returncode, done.stdout.decode()

    def main(self, *words):
        out, wrong, self.built = io.StringIO(), io.StringIO(), []
        with (mock.patch.object(auto_setup, "tail", self.inside), mock.patch.object(try_bug, "others", return_value=self.running), mock.patch.object(sys, "argv", ["try_bug.py", *words]),
              mock.patch.object(try_bug.show, "__defaults__", (self.built.append,)), contextlib.redirect_stdout(out), contextlib.redirect_stderr(wrong)):
            return try_bug.main(), out.getvalue(), wrong.getvalue()

    running = None

    def test_a_bug_is_shown_on_a_fresh_copy_of_its_own(self):
        code, out, wrong = self.main("toy/notes-leak")
        self.assertEqual(0, code, out + wrong)
        self.assertIn("\nThe bug is there.\n", out)
        mark = re.search(r"The test text of this run is (bh[0-9a-f]{16})\.", out)[1]
        self.assertIn(f"1. User B: POST /notes -> 200 OK\n      sent:   {{'text': '{mark}'}}\n2. The attacker, without an account: GET /notes -> 200 OK, the attacker sees the private text. THIS IS THE BUG\n      answer: {{\"text\": \"{mark}\"}}\n", out)
        self.assertIn("The attacker gets data that is private to somebody else.", out)
        self.assertIn("bughound show toy/notes-leak", out)
        self.assertEqual([self.runs / "apps/toy/app.json"], self.built)
        self.assertIn(try_bug.build_app.TRY_IMAGE, self.command)  # Never the image that a scan uses.
        self.assertEqual("none", self.command[self.command.index("--network") + 1])

    def test_a_fixed_app_does_not_show_it(self):
        path = self.runs / "apps/toy/tries/1.json"
        path.write_text(json.dumps({"ok": True, "accounts": {**self.accounts, "env": {}}, "notes": ""}))
        code, out, _ = self.main("toy/notes-leak")
        self.assertEqual(1, code)
        self.assertIn("\nThe bug was not shown.\n", out)
        self.assertIn("-> 403 Forbidden  <- not as in the report\n      answer: no\n", out)
        self.assertNotIn("private to somebody else", out)

    def test_the_script_of_the_draft_runs_with_its_changes(self):
        (self.runs / "hunts/toy-all/reports").mkdir()
        (self.runs / "hunts/toy-all/reports/notes-leak.py").write_text("print('my own words')")
        (self.runs / "hunts/toy-all/reports/notes-leak.md").write_text("draft")
        code, out, _ = self.main("notes-leak.md")
        self.assertEqual(0, code)
        self.assertIn("my own words", out)
        self.assertIn("notes-leak.md", out.splitlines()[-1])

    def test_a_copy_that_does_not_start_says_nothing_about_the_bug(self):
        path = self.runs / "apps/toy/tries/1.json"
        path.write_text(json.dumps({"ok": True, "accounts": {**self.accounts, "start": [sys.executable, "-c", "raise SystemExit('EXIT 0')"]}, "notes": ""}))
        code, out, wrong = self.main("toy/notes-leak")
        self.assertEqual(2, code)
        self.assertIn("says nothing about the bug", wrong)
        self.assertNotIn("The bug is there", out)

    def test_a_build_that_fails_says_why(self):
        with self.assertRaisesRegex(try_bug.TryError, "could not be built(?s:.*)missing.json"):
            try_bug.build(self.runs / "missing.json")

    def building(self, results, start=0):
        """Returns what went wrong and which parts of the tool were called. results holds what each build returns."""
        calls, out, results = [], io.StringIO(), iter(results)

        def make(path):
            calls.append("build")
            return next(results)

        def call(script, quiet=False):
            calls.append(script.name)
            return start if script.name == "start.sh" else 0
        with mock.patch.object(try_bug, "make", make), mock.patch.object(try_bug.containers, "call", call), mock.patch.object(try_bug.containers, "FIREWALL", Path(__file__)), mock.patch.object(try_bug.containers, "up", return_value=False), contextlib.redirect_stdout(out):
            try:
                try_bug.build(self.runs / "app.json")
            except try_bug.TryError as error:
                return str(error), calls
        return None, calls

    def test_the_containers_run_only_for_a_download(self):
        self.assertEqual((None, ["build"]), self.building([(0, "")]))
        self.assertEqual((None, ["build", "start.sh", "build", "stop.sh"]), self.building([(75, ""), (0, "")]))
        wrong, calls = self.building([(75, ""), (1, "Traceback\n  a lot\nbuild_app.BuildError: pip failed\n")])
        self.assertEqual(["build", "start.sh", "build", "stop.sh"], calls)
        self.assertIn("The last line was: pip failed", wrong)
        self.assertNotIn("a lot", wrong)
        self.assertIn("a lot", (self.runs / "try-build.log").read_text())

    def test_nothing_is_downloaded_when_the_containers_do_not_start(self):
        wrong, calls = self.building([(75, "")], start=1)  # Such as FIREWALL MISSING.
        self.assertEqual(["build", "start.sh"], calls)
        self.assertIn("says nothing about the bug", wrong)

    def test_a_download_without_its_network_is_told_apart(self):
        answers = {"ps": mock.Mock(returncode=0, stdout=""), "network": mock.Mock(returncode=1, stdout="")}
        with mock.patch.object(try_bug.build_app, "docker", lambda *args, **more: answers[args[0]]), self.assertRaises(try_bug.build_app.NoNetwork):
            try_bug.build_app.stop_neighbours()
        code = "import sys; sys.path.insert(0, sys.argv[1]); import build_app; build_app.build = lambda *a, **k: (_ for _ in ()).throw(build_app.NoNetwork('x'))\n"
        real = subprocess.Popen
        with mock.patch.object(subprocess, "Popen", lambda command, **more: real([*command[:2], code + command[2].partition("import build_app")[2], *command[3:]], **more)):
            self.assertEqual(try_bug.NO_NETWORK, try_bug.make(self.runs / "app.json")[0])

    def test_ctrl_c_waits_until_the_build_has_cleaned_up(self):
        process = mock.Mock(**{"communicate.side_effect": [KeyboardInterrupt, ("", None)]})
        with mock.patch.object(subprocess, "Popen", return_value=process), self.assertRaises(KeyboardInterrupt):
            try_bug.build(self.runs / "app.json")
        self.assertEqual(2, process.communicate.call_count)
        with mock.patch.object(try_bug, "show", side_effect=KeyboardInterrupt), mock.patch.object(try_bug, "others", return_value=None), mock.patch.object(sys, "argv", ["try_bug.py", "toy/notes-leak"]):
            out, wrong = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(wrong):
                self.assertEqual(130, try_bug.main())
        self.assertIn("Stopped", wrong.getvalue())

    def test_it_says_first_what_the_bug_leads_to(self):
        text = try_bug.about(finding(impact="Anyone reads\x1b[2J notes. " + "It goes on and on. " * 40, attacker_needs="Nothing at all, e.g. no account."))
        self.assertTrue(text.startswith("Anyone can read notes\n\nAnyone reads [2J notes. It goes on"))
        self.assertTrue(text.endswith("What an attacker needs: Nothing at all, e.g. no account."))
        self.assertLess(len(text), 600)
        self.assertEqual("The plain words.", try_bug.about(finding(impact="Other", challenge={"report": {"problem": "The plain words."}})).split("\n\n")[1])
        self.assertTrue(try_bug.start_of("word " * 200, 100).endswith(" ..."))

    def test_files_have_an_address_that_opens(self):
        with mock.patch.dict(os.environ, {"WSL_DISTRO_NAME": "some-linux"}):
            self.assertEqual("\\\\wsl.localhost\\some-linux\\home\\x\\a.md", try_bug.address(Path("/home/x/a.md")))
        with mock.patch.dict(os.environ, clear=True):
            self.assertEqual("/home/x/a.md", try_bug.address(Path("/home/x/a.md")))

    def test_dates_that_have_passed_move_as_far_as_the_day_did(self):
        day = datetime.date.fromisoformat
        new = lambda text, today="2027-01-09": try_bug.moved([{"path": text}], day("2026-12-30"), day(today))
        self.assertEqual({"2026-12-30": "2027-01-09", "2027-01-02": "2027-01-12"}, new("/a?from=2026-12-30&next=%2Fb%3Fto%3D2027-01-02"))
        self.assertEqual({"2026-12-31": "2027-01-10"}, new("2026-12-31T10:00:00Z 2026-01-01 2026-02-31 2026-12-311 id-2026-12-30"))  # The rest was past already, or is no date.
        for text, today in (("2027-12-25", "2027-01-09"), ("2026-12-30", "2026-12-30"), ("2026-01-01", "2027-01-09"), ("no date", "2027-01-09")):
            self.assertEqual({}, new(text, today), text)

    def test_a_test_with_a_date_works_later_too(self):
        today = datetime.datetime.now(datetime.timezone.utc).date()
        at = lambda days: str(today + datetime.timedelta(days=days))
        steps = [{**PROOF["steps"][0], "json": {"text": "{mark}", "on": at(-2), "next": at(5)}}, PROOF["steps"][1]]
        dated = {"proven": True, "app": "toy", "proof": {**PROOF, "steps": steps}}
        self.add("dated-all", [finding("new", proof={**dated, "day": at(-7)}), finding("old", proof=dated), finding("past", proof={**dated, "day": at(-1)})])
        then = datetime.datetime.now().timestamp() - 7 * 86400
        os.utime(self.runs / "hunts/dated-all/all.json", (then, then))
        for name in ("new", "old"):  # An old proof does not say its day, so the day of its list counts.
            code, out, wrong = self.main(name)
            self.assertEqual(0, code, out + wrong)
            self.assertIn(f"This test is from {at(-7)} and has dates that have passed, so this run uses {at(5)} instead of {at(-2)}, {at(12)} instead of {at(5)}.\n", out)
            self.assertIn(f"'on': '{at(5)}', 'next': '{at(12)}'", out)
        code, out, _ = self.main("past")  # It was two days ago on purpose.
        self.assertNotIn("have passed", out)
        self.assertIn(f"'on': '{at(-2)}', 'next': '{at(5)}'", out)

    def test_the_name_must_fit_one_bug(self):
        for name, words in (("open-door", "toy/open-door"), ("missing", "no proven bug"), ("not-proven", "no proven bug"), ("by-hand", "no proven bug")):
            with self.subTest(name=name):
                code, _, wrong = self.main(name)
                self.assertEqual((2, []), (code, self.built))
                self.assertIn(words, wrong)
        self.assertEqual("toy/open-door", try_bug.choose("toy-all/open-door", try_bug.bugs(self.runs)))
        code, out, _ = self.main()
        self.assertEqual(0, code)
        self.assertIn("3 proven bugs", out)

    def test_it_waits_for_nobody_and_disturbs_nobody(self):
        self.running = "setup/scan.py"
        code, _, wrong = self.main("toy/notes-leak")
        self.assertEqual((2, []), (code, self.built))
        self.assertIn("setup/scan.py is running", wrong)
        proc = self.runs / "proc"
        for number, words in (("7", ["python3", "/home/x/setup/scan.py", "URL"]), ("8", ["grep", "-r", "about setup/scan.py in a text"])):
            (proc / number).mkdir(parents=True)
            (proc / number / "cmdline").write_bytes("\0".join(words).encode())
        self.assertEqual("setup/scan.py", try_bug.others(proc))
        self.assertIsNone(try_bug.others(proc, own="7"))

    def test_a_bug_without_a_script_runs_its_proof_again(self):
        proof = {"kind": "server_opens", "attacker": "a", "needs": {}, "steps": [{"as": "a", "path": "/fetch", "json": {"url": "http://127.0.0.1:{inside_port}/"}, "decides": True}]}
        asked, answer = [], {"status": 200, "headers": [["Content-Type", "text/plain"]], "body": "fetched\x1b[2J"}
        with mock.patch.object(second_opinion.Proofs, "run", lambda self, proof: asked.append(proof) or {"proven": False, "reason": "the server did not open it"}):
            self.add("third-all", [finding("opens", proof={"proven": True, "app": "toy", "proof": proof})])
            code, out, _ = self.main("opens")
        self.assertEqual((1, [proof]), (code, asked))
        self.assertIn("The bug was not shown: the server did not open it", out)
        with mock.patch.object(second_opinion.Proofs, "run", lambda self, proof: {"proven": True, "reason": "", "answers": json.dumps(answer)}):
            code, out, _ = self.main("opens")
        self.assertEqual(0, code)
        self.assertRegex(out, r"(?m)^1\. The attacker \(user A\) sends POST /fetch with .*\n      answer: 200 OK, fetched \[2J\n      Our small web server")


if __name__ == "__main__":
    unittest.main()

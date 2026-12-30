"""The one command: what it starts and stops around a scan, that Ctrl+C lets a scan clean up, and which project a name means."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader("bughound", str(ROOT / "bughound"))
bughound = importlib.util.module_from_spec(importlib.util.spec_from_loader("bughound", loader))
loader.exec_module(bughound)

ADDRESS = "https://github.com/example/toy"
CHILD = """import signal, sys, time
def stop(*_):
    time.sleep(1.5)  # Longer than subprocess.run would wait before it kills.
    open(sys.argv[1], "w").write("cleaned up")
    sys.exit(7)
signal.signal(signal.SIGINT, stop)
print("ready", flush=True)
time.sleep(30)
"""


class BughoundTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.runs = Path(folder.name) / "runs"
        self.calls, self.codes = [], {}
        for name, value in (("RUNS", self.runs), ("call", self.call)):
            patch = mock.patch.object(bughound, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        for folder, repo, commit, blind in (("toy-1111111-all", "toy", "1" * 40, False), ("toy-2222222-all", "toy", "2" * 40, True), ("shop-all", "web-shop", "3" * 40, False), ("shopper-all", "shopper", "4" * 40, False)):
            place = self.runs / "hunts" / folder
            place.mkdir(parents=True)
            (place / "all.json").write_text(json.dumps({"target": {"repo": f"https://github.com/example/{repo}", "commit": commit}, "findings": [
                {"id": "note-leak", "title": "Notes leak", "type": "idor", "severity": "high", "state": "LEAD", "trace": []}]}))
            if blind:
                (place / "blind").touch()

    def call(self, *command, quiet=False):
        self.calls.append(" ".join(str(part).replace(str(ROOT) + "/", "").replace(str(self.runs) + "/", "") for part in command if part != sys.executable))
        return next((code for name, code in self.codes.items() if name in self.calls[-1]), 0)

    def run_it(self, *words, up=True, busy=None):
        """Returns (exit code, what it printed)."""
        out = io.StringIO()
        with mock.patch.object(bughound, "up", return_value=up), mock.patch.object(bughound.try_bug, "others", return_value=busy), mock.patch.dict(os.environ, {"WSL_DISTRO_NAME": "some-linux"}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            return bughound.main(list(words)), out.getvalue()

    def test_a_scan_starts_the_containers_and_stops_them_again(self):
        self.assertEqual(self.run_it("scan", ADDRESS, "--limit", "5", up=False)[0], 0)
        self.assertEqual(self.calls, ["setup/start.sh", f"setup/scan.py {ADDRESS} --limit 5", "setup/stop.sh"])

    def test_containers_that_were_running_stay(self):
        self.run_it("scan", ADDRESS)
        self.assertEqual(self.calls, [f"setup/scan.py {ADDRESS}"])

    def test_nothing_is_scanned_when_the_start_fails(self):
        self.codes = {"start.sh": 1}  # Such as FIREWALL MISSING.
        code, text = self.run_it("scan", ADDRESS, up=False)
        self.assertEqual((code, self.calls), (1, ["setup/start.sh"]))
        self.assertIn("nothing was spent", text)

    def test_a_scan_that_fails_still_stops_the_containers(self):
        self.codes = {"scan.py": 1}
        self.assertEqual(self.run_it("scan", ADDRESS, up=False)[0], 1)
        self.assertEqual(self.calls[-1], "setup/stop.sh")

    def test_a_start_never_disturbs_something_that_runs(self):
        code, text = self.run_it("scan", ADDRESS, up=False, busy="tests/run.sh")
        self.assertEqual((code, self.calls), (2, []))
        self.assertIn("tests/run.sh is running", text)

    def test_a_wrong_address_starts_nothing(self):
        for words in ((), ("https://example.test/x/y",), ("--limit", "5")):
            self.assertEqual(self.run_it("scan", *words, up=False)[0], 2)
        self.assertEqual(self.calls, [])

    def test_ctrl_c_lets_the_part_that_runs_clean_up(self):
        mark = self.runs / "mark"
        driver = f"import importlib.machinery as m; b = m.SourceFileLoader('bughound', {str(ROOT / 'bughound')!r}).load_module(); import sys; sys.exit(b.call(sys.executable, '-c', {CHILD!r}, {str(mark)!r}))"
        process = subprocess.Popen([sys.executable, "-W", "ignore", "-c", driver], stdout=subprocess.PIPE, text=True, start_new_session=True)
        self.addCleanup(process.stdout.close)
        self.assertEqual(process.stdout.readline().strip(), "ready")
        os.killpg(process.pid, signal.SIGINT)  # A terminal sends it to everything that runs in it.
        time.sleep(0.5)
        os.kill(process.pid, signal.SIGINT)  # Somebody who does not want to wait.
        self.assertEqual(process.wait(15), 7)
        self.assertEqual(mark.read_text(), "cleaned up")

    def test_quiet_output_only_shows_when_something_fails(self):
        for code, shown in ((0, ""), (3, "FIREWALL MISSING")):
            driver = f"import importlib.machinery as m; b = m.SourceFileLoader('bughound', {str(ROOT / 'bughound')!r}).load_module(); import sys; sys.exit(b.call('sh', '-c', 'echo FIREWALL MISSING; exit {code}', quiet=True))"
            done = subprocess.run([sys.executable, "-W", "ignore", "-c", driver], capture_output=True, text=True)
            self.assertEqual((done.returncode, done.stdout, done.stderr.strip()), (code, "", shown))

    def test_show_leads_to_the_page_and_the_bug(self):
        for word, place in (((), "index.html"), (("toy",), "toy.html"), (("toy/note-leak",), "toy.html#note-leak"), (("shop/note-leak",), "web-shop.html#note-leak"), (("toy-2222222",), "toy-2222222.html"), (("WEB",), "web-shop.html")):
            with self.subTest(word=word):
                code, text = self.run_it("show", *word)
                self.assertEqual(code, 0, text)
                page = (self.runs / "overview/viewer/open.html").read_text()
                self.assertEqual(re.search(r"content=\"0;url=([^\"]+)\"", page)[1], place)
                self.assertTrue((self.runs / "overview/viewer" / place.partition("#")[0]).is_file())
                self.assertIn(r"\\wsl.localhost\some-linux", text)

    def test_show_says_what_is_there_when_a_name_is_wrong(self):
        self.assertIn("no project called gone. These are there: ", self.run_it("show", "gone")[1])
        self.assertIn("toy has no bug called gone", self.run_it("show", "toy/gone")[1])
        code, text = self.run_it("show", "sho")
        self.assertEqual((code, "2 projects fit sho: " in text), (2, True))

    def test_try_takes_the_same_names(self):
        self.run_it("try")
        self.run_it("try", "toy/note-leak")
        self.run_it("try", "gone/note-leak")
        self.run_it("try", "note-leak")
        self.assertEqual(self.calls, ["setup/try_bug.py", "setup/try_bug.py toy-1111111/note-leak", "setup/try_bug.py gone/note-leak", "setup/try_bug.py note-leak"])

    def test_try_runs_a_check_that_was_made_by_hand(self):
        place = self.runs / "repro/old-login"
        place.mkdir(parents=True)
        (place / "run.sh").touch()
        self.assertEqual(self.run_it("try", "old-login", "fixed")[0], 2)
        (place / "run-fixed.sh").touch()
        self.run_it("try", "old-login")
        self.run_it("try", "old-login", "fixed")
        self.assertEqual(self.run_it("try", "old-login", "other")[0], 2)
        self.assertEqual(self.calls, ["repro/old-login/run.sh", "repro/old-login/run-fixed.sh"])

    def test_help_and_wrong_commands(self):
        self.assertEqual(self.run_it()[0], 0)
        code, text = self.run_it("hunt")
        self.assertEqual((code, "no command called hunt" in text, "bughound scan" in text), (2, True, True))

    def test_the_windows_launcher(self):
        text = (ROOT / "setup/bughound.ps1").read_text(encoding="utf-8")
        self.assertIn("-e ./bughound @args", text)  # Each word goes on as it is, and no shell reads it again.
        self.assertIn("\\runs\\overview\\viewer\\open.html", text)
        self.assertTrue(os.access(ROOT / "bughound", os.X_OK))


if __name__ == "__main__":
    unittest.main()

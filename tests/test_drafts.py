"""The draft reports, and their scripts against small apps with and without the bug. No containers and no model."""
import contextlib
import http.server
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "setup")]
import drafts

ACCOUNTS = {"steps": [{"method": "POST", "path": "/login", "json": {"name": "b", "password": "{password_b}"}, "save": {"TOKEN_B": "json:token"}}], "plant": []}
READ = {"kind": "read", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "b", "method": "POST", "path": "/notes", "headers": {"Authorization": "Bearer ${TOKEN_B}", "X-Mode": "plain"}, "json": {"text": "{mark}"}, "save": {"NOTE": "json:id"}},
    {"as": "visitor", "path": "/notes/${NOTE}", "expect": "refused", "control": True},
    {"as": "visitor", "path": "/export/${NOTE}", "expect": "shows", "decides": True}]}
REDIRECT = {"kind": "redirect", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "visitor", "path": "/go?to=https://evil.example/x", "control": True},
    {"as": "visitor", "path": "/go?to=//evil.example/x", "decides": True}]}

BUSY = {"kind": "busy", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "visitor", "path": "/count?to=3", "control": True}, {"as": "visitor", "path": "/count?to=0", "decides": True}]}


class App(http.server.BaseHTTPRequestHandler):
    broken, notes = True, []

    def answer(self, status, body=b"{}", headers=()):
        self.send_response(status)
        for name, value in (*headers, ("Content-Length", str(len(body)))):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        sent = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/login":
            return self.answer(200, b'{"token": "secret-login"}')
        if self.headers["Authorization"] != "Bearer secret-login":
            return self.answer(401)
        self.notes.append(sent["text"])
        self.answer(200, json.dumps({"id": len(self.notes)}).encode())

    def do_GET(self):
        if self.path.startswith("/count") and self.broken and self.path.endswith("=0"):
            time.sleep(5.2)
        if self.path.startswith("/go?to="):
            to = self.path[7:]
            return self.answer(302, headers=[("Location", to if self.broken and not to.startswith("http") else "/")])
        if self.path.startswith("/export/") and self.broken:
            return self.answer(200, self.notes[-1].encode())
        self.answer(200 if self.path.startswith("/count") else 403)

    def log_message(self, *_):
        pass


@contextlib.contextmanager
def app(broken):
    handler = type("Copy", (App,), {"broken": broken, "notes": []})
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()


def finding(sent=READ, **changes):
    return {"id": "export-leak", "type": "idor", "title": "Anyone can read \"private\" notes", "entry_point": "GET /export/<id>", "attacker_needs": "Nothing.", "impact": "Private notes leak.",
            "trace": [{"file": "app.py", "line": 7, "code": "return note"}], "fix": "Check the owner.", "summary": "The export has no check.", "severity": "high", "state": "LEAD",
            "challenge": {"verdict": "holds", "severity": "medium"}, "proof": {"proven": True, "kind": sent["kind"], "copies": 2, "needs": {}, "app": "toy", "proof": sent}, **changes}


class DraftTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        change = mock.patch.object(drafts.second_opinion, "about", lambda place: (ACCOUNTS, ""))
        change.start()
        self.addCleanup(change.stop)

    def write(self, *findings, again=False, **more):
        (self.folder / "all.json").write_text(json.dumps({"target": {"repo": "https://github.com/some/toy.git", "commit": "a" * 40}, "findings": findings, **more}))
        return drafts.write(self.folder, again)

    def run_script(self, broken):
        with app(broken) as port:
            return subprocess.run([sys.executable, self.folder / "reports/export-leak.py", str(port)], capture_output=True, text=True, timeout=30)

    def test_the_script_finds_the_bug_only_where_it_is(self):
        for proof in (READ, REDIRECT, BUSY):
            with self.subTest(kind=proof["kind"]):
                self.write(finding(proof), again=True)
                there, gone = self.run_script(True), self.run_script(False)
                self.assertEqual((0, "The bug is there."), (there.returncode, there.stdout.strip().splitlines()[-1]), there.stderr)
                self.assertEqual((1, "The bug was not shown."), (gone.returncode, gone.stdout.strip().splitlines()[-1]), gone.stderr)
                self.assertIn("not as in the report", gone.stdout)

    def test_the_script_needs_a_port_and_says_when_a_login_fails(self):
        self.write(finding())
        self.assertNotEqual(0, subprocess.run([sys.executable, self.folder / "reports/export-leak.py"], capture_output=True, timeout=30).returncode)
        with mock.patch.dict(ACCOUNTS, steps=[{**ACCOUNTS["steps"][0], "save": {"TOKEN_B": "json:missing"}}]):
            self.write(finding(), again=True)
        done = self.run_script(True)
        self.assertEqual(1, done.returncode)
        self.assertIn("This says nothing about the bug", done.stderr)

    def test_a_report_says_what_was_sent_and_what_is_left_to_do(self):
        known = [{"kind": "advisory", "id": "GHSA-1", "title": "Another leak"}]
        body = self.write(finding(known=known), checked={"policy": "SECURITY.md"})[0].read_text()
        for part in ('# Anyone can read "private" notes', "**Suggested severity:** Medium", "https://github.com/some/toy, commit", "blob/" + "a" * 40 + "/app.py#L7", 'User B sends `POST /notes` with `{"text": "{mark}"}`',
                     '{"X-Mode": "plain"}', "**The attacker** (no account) sends `GET /notes/${NOTE}`. The app refuses this", "**The answer contains that private text.**", "SECURITY.md", "GHSA-1", "export-leak.py 8080"):
            self.assertIn(part, body)
        self.assertNotIn("secret-login", body)
        self.assertNotIn("Authorization", body)
        self.assertNotIn("TODO", body)

    def test_only_proven_bugs_that_nobody_doubts_get_a_report(self):
        for changes in ({"proof": {"proven": False}}, {"proof": None}, {"challenge": {"verdict": "unsure"}}, {"challenge": {"verdict": "holds", "known_as": "GHSA-1"}}, {"id": "../outside"}):
            with self.subTest(changes=changes):
                self.assertEqual([], self.write(finding(**changes)))
        (self.folder / "hand.json").write_text(json.dumps({"export-leak": {"verdict": "intended"}}))
        self.assertEqual([], self.write(finding()))
        self.assertFalse((self.folder / "reports").exists())

    def test_edits_survive_unless_asked(self):
        report = self.write(finding())[0]
        report.write_text("my words")
        self.assertEqual([report], self.write(finding()))
        self.assertEqual("my words", report.read_text())
        self.write(finding(), again=True)
        self.assertNotEqual("my words", report.read_text())

    def test_bugs_about_files_on_the_server_have_no_script(self):
        proof = {"kind": "file_read", "attacker": "visitor", "needs": {}, "steps": [{"as": "visitor", "path": "/file?name={outside_file}", "expect": "shows", "decides": True}]}
        body = self.write(finding(proof))[0].read_text()
        self.assertFalse((self.folder / "reports/export-leak.py").exists())
        self.assertNotIn("attached script", body)


if __name__ == "__main__":
    unittest.main()

"""The draft reports, and their scripts against small apps with and without the bug. No containers and no model."""
import base64
import contextlib
import hmac
import http.server
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "setup")]
import auto_setup
import confirm
import drafts
import second_opinion

ACCOUNTS = {"steps": [{"method": "POST", "path": "/login", "json": {"name": "b", "password": "{password_b}"}, "save": {"TOKEN_B": "json:token", "JAR_B": "cookies"}},
                      {"method": "POST", "path": "/login", "json": {"name": "a", "password": "{password_a}"}, "save": {"TOKEN_A": "json:token"}}], "plant": [], "env": {"APP_KEY": "ours"}}
READ = {"kind": "read", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "b", "method": "POST", "path": "/notes", "headers": {"Authorization": "Bearer ${TOKEN_B}", "X-Mode": "plain"}, "json": {"text": "{mark}"}, "save": {"NOTE": "json:id"}},
    {"as": "visitor", "path": "/notes/${NOTE}", "expect": "refused", "control": True},
    {"as": "visitor", "path": "/export/${NOTE}", "expect": "shows", "decides": True}]}
REDIRECT = {"kind": "redirect", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "visitor", "path": "/go?to=https://evil.example/x", "control": True},
    {"as": "visitor", "path": "/go?to=//evil.example/x", "decides": True}]}

B, A = {"Authorization": "Bearer ${TOKEN_B}"}, {"Authorization": "Bearer ${TOKEN_A}"}
REMOVED = {"kind": "removed", "attacker": "a", "needs": {}, "steps": [
    {"as": "b", "method": "POST", "path": "/notes", "headers": B, "json": {"text": "{mark}"}, "save": {"NOTE": "json:id"}},
    {"as": "a", "method": "POST", "path": "/notes/${NOTE}/delete", "headers": A, "json": {}, "expect": "refused", "control": True},
    {"as": "b", "path": "/mine", "headers": B, "expect": "shows"}, {"as": "a", "path": "/tidy", "headers": A}, {"as": "b", "path": "/mine", "headers": B, "expect": "hides", "decides": True}]}
CLICK = {"kind": "other_site", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "b", "method": "POST", "path": "/notes", "headers": B, "json": {"text": "{mark}"}}, {"as": "b", "path": "/mine", "headers": B, "expect": "shows"},
    {"as": "b", "path": "/clear?all=1&really=1", "headers": {"Cookie": "${JAR_B}"}, "other_site": True}, {"as": "b", "path": "/mine", "headers": B, "expect": "hides", "decides": True}]}
FORM = {"kind": "other_site", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "b", "path": "/mine", "headers": B, "expect": "hides"},
    {"as": "b", "method": "POST", "path": "/quick", "headers": {"Cookie": "${JAR_B}"}, "form": {"text": "{mark}"}, "other_site": True}, {"as": "b", "path": "/mine", "headers": B, "expect": "shows", "decides": True}]}
BUSY = {"kind": "busy", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "visitor", "path": "/count?to=3", "control": True}, {"as": "visitor", "path": "/count?to=0", "decides": True}]}
AT_ONCE = {"kind": "at_once", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "visitor", "method": "POST", "path": "/redeem", "json": {"text": "{mark}"}, "times": 5}, {"as": "visitor", "path": "/redeemed", "expect": "shows", "decides": True}]}

SHIPPED = {"kind": "default_key", "attacker": "visitor", "needs": {}, "key": {"value": "please-change-me", "file": "app.py", "line": 6, "setting": "APP_KEY", "claims": {"sub": "b"}}, "steps": [
    {"as": "b", "method": "POST", "path": "/notes", "headers": {"Authorization": "Bearer ${TOKEN_B}"}, "json": {"text": "{mark}"}},
    {"as": "a", "path": "/mine", "headers": {"Authorization": "Bearer ${TOKEN_A}"}, "control": True, "expect": "hides"},
    {"as": "visitor", "path": "/mine", "headers": {"Authorization": "Bearer {wrong_token}"}, "control": True, "expect": "refused"},
    {"as": "visitor", "path": "/mine", "headers": {"Authorization": "Bearer {token}"}, "decides": True, "expect": "shows"}]}


class App(http.server.BaseHTTPRequestHandler):
    broken, notes, lock, same_site = True, [], threading.Lock(), ""

    def from_outside(self):
        """The broken app only looks at the cookie. The other one also looks where the request comes from."""
        return self.headers["Cookie"] == "session=cookie-of-b" and (self.broken or self.headers["Sec-Fetch-Site"] != "cross-site")

    def redeem(self, code):
        """Once for each code. The check and the change belong together."""
        with contextlib.nullcontext() if self.broken else self.lock:
            if code in self.notes:
                return self.answer(409)
            time.sleep(0.3)
            self.notes.append(code)
        self.answer(200)

    def mine(self, token):
        """The notes of b, for b. The broken app signs its tokens with a key that everybody can read."""
        text, _, signature = token.rpartition(".")
        key = b"please-change-me" if self.broken else secrets.token_bytes(32)
        if token == "login-of-a":
            return self.answer(200)
        if token != "secret-login" and base64.urlsafe_b64encode(hmac.digest(key, text.encode(), "sha256")).rstrip(b"=") != signature.encode():
            return self.answer(422)
        self.answer(200, " ".join(self.notes).encode())

    def answer(self, status, body=b"{}", headers=()):
        self.send_response(status)
        for name, value in (*headers, ("Content-Length", str(len(body)))):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/quick":
            if self.from_outside():
                self.notes.append(urllib.parse.parse_qs(body.decode())["text"][0])
            return self.answer(302, headers=[("Location", "/mine")])
        sent = json.loads(body)
        if self.path == "/login":
            return self.answer(200, b'{"token": "login-of-a"}' if sent["name"] == "a" else b'{"token": "secret-login"}', [] if sent["name"] == "a" else [("Set-Cookie", "session=cookie-of-b; HttpOnly; Path=/" + self.same_site)])
        if self.path == "/redeem":
            return self.redeem(sent["text"])
        if self.headers["Authorization"] != "Bearer secret-login":
            return self.answer(401)
        self.notes.append(sent["text"])
        self.answer(200, json.dumps({"id": len(self.notes)}).encode())

    def do_GET(self):
        if self.path.startswith("/count") and self.broken and self.path.endswith("=0"):
            time.sleep(5.2)
        if self.path == "/mine":
            return self.mine((self.headers["Authorization"] or "").removeprefix("Bearer "))
        if self.path.startswith("/clear"):
            if self.from_outside():
                self.notes.clear()
            return self.answer(302, headers=[("Location", "/mine")])
        if self.path == "/tidy" and self.broken:
            self.notes.clear()
            return self.answer(200)
        if self.path == "/redeemed":
            return self.answer(200, " ".join(self.notes).encode())
        if self.path.startswith("/go?to="):
            to = self.path[7:]
            return self.answer(302, headers=[("Location", to if self.broken and not to.startswith("http") else "/")])
        if self.path.startswith("/export/") and self.broken:
            return self.answer(200, self.notes[-1].encode())
        self.answer(200 if self.path.startswith("/count") else 403)

    def log_message(self, *_):
        pass


@contextlib.contextmanager
def app(broken, same_site=""):
    handler = type("Copy", (App,), {"broken": broken, "notes": [], "same_site": same_site})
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

    def notes(self):
        return (self.folder / "reports/export-leak.notes.md").read_text()

    def run_script(self, broken):
        with app(broken) as port:
            return subprocess.run([sys.executable, self.folder / "reports/export-leak.py", str(port)], capture_output=True, text=True, timeout=30)

    def test_the_script_finds_the_bug_only_where_it_is(self):
        for proof in (READ, REDIRECT, BUSY, AT_ONCE, SHIPPED, REMOVED, CLICK, FORM):
            with self.subTest(kind=proof["kind"]):
                self.write(finding(proof), again=True)
                there, gone = self.run_script(True), self.run_script(False)
                self.assertEqual((0, "The bug is there."), (there.returncode, there.stdout.strip().splitlines()[-1]), there.stderr)
                self.assertEqual((1, "The bug was not shown."), (gone.returncode, gone.stdout.strip().splitlines()[-1]), gone.stderr)
                self.assertIn("not as in the report", gone.stdout)

    def test_a_limit_that_breaks_at_the_same_moment_is_proven_only_where_it_is(self):
        kit = auto_setup.kit

        def ask(broken):
            def go(requests, values):
                out = io.StringIO()
                with app(broken) as port, contextlib.redirect_stdout(out):
                    kit.ask(port, {"mark": "LINE", "values": values, "requests": requests}, {})
                return {"ok": True, "text": "\n".join(line[4:] for line in out.getvalue().splitlines() if line.startswith("LINE"))}
            return go
        there = confirm.run(AT_ONCE, ACCOUNTS, ask(True), second_opinion.new_mark)
        self.assertTrue(there["proven"], there["reason"])
        self.assertEqual((3, 1), (there["copies"], there["counts"][0]))
        gone = confirm.run(AT_ONCE, ACCOUNTS, ask(False), second_opinion.new_mark)
        self.assertEqual((False, [1, 1, 1, 1]), (gone["proven"], gone["counts"]))
        body = self.write({**finding(AT_ONCE), "proof": {**finding()["proof"], **there, "proof": AT_ONCE}}, again=True)[0].read_text()
        self.assertIn("5 times at the same moment.", body)
        self.assertIn("5 requests one after the other never left more than 1; at the same moment they left", self.notes())

    def test_a_deletion_is_proven_only_where_the_app_allows_it(self):
        kit, asked = auto_setup.kit, []

        def ask(broken):
            def go(requests, values):
                out = io.StringIO()
                asked.append(requests)
                with app(broken) as port, contextlib.redirect_stdout(out):
                    kit.ask(port, {"mark": "LINE", "values": values, "requests": requests}, {"TOKEN_A": "login-of-a", "TOKEN_B": "secret-login"})
                return {"ok": True, "text": "\n".join(line[4:] for line in out.getvalue().splitlines() if line.startswith("LINE"))}
            return go
        there = confirm.run(REMOVED, {**ACCOUNTS, "ready": "/count"}, ask(True), second_opinion.new_mark)
        self.assertTrue(there["proven"], there["reason"])
        self.assertEqual(3, len(asked))
        gone = confirm.run(REMOVED, ACCOUNTS, ask(False), second_opinion.new_mark)
        self.assertIn("the mark is in the answer, but it should not be", gone["reason"])
        body = self.write({**finding(REMOVED), "proof": {**finding()["proof"], **there, "proof": REMOVED}}, again=True)[0].read_text()
        self.assertIn("It is gone: the answer does not contain that text any more.", body)
        self.assertIn("without the attack, it stayed", self.notes())
        self.assertIn("The app refuses this, as it should.", body)

    def test_another_website_gets_only_the_cookies_that_a_browser_sends(self):
        def ask(broken, same_site=""):
            def go(requests, values):
                out, names = io.StringIO(), {"password_a": "x", "password_b": "y"}
                with app(broken, same_site) as port, contextlib.redirect_stdout(out):
                    auto_setup.kit.run(port, ACCOUNTS["steps"], names, "steps")
                    auto_setup.kit.ask(port, {"mark": "LINE", "values": values, "requests": requests}, names)
                return {"ok": True, "text": "\n".join(line[4:] for line in out.getvalue().splitlines() if line.startswith("LINE"))}
            return go
        for proof, same_site, words in ((CLICK, "", None), (CLICK, "; SameSite=Lax", None), (CLICK, "; SameSite=None; Secure", None), (FORM, "", None), (FORM, "; SameSite=None; Secure", None),
                                        (CLICK, "; SameSite=Strict", "SameSite=Strict"), (FORM, "; samesite=lax", "SameSite=Lax"), (FORM, "; SameSite=None", "which browsers refuse")):
            with self.subTest(place=proof["steps"][-2]["path"], same_site=same_site):
                result = confirm.run(proof, ACCOUNTS, ask(True, same_site), second_opinion.new_mark)
                self.assertEqual(result["proven"], words is None, result["reason"])
                self.assertIn(words or "answered as described", result["reason"])
        for proof, words in ((CLICK, "the mark is in the answer"), (FORM, "the mark is not in the answer")):
            self.assertIn(words, confirm.run(proof, ACCOUNTS, ask(False), second_opinion.new_mark)["reason"])
        for proof, parts in ((CLICK, ('Another website makes the browser of User B send `GET /clear?all=1&really=1`.', '<a href="http://localhost:8080/clear?all=1&amp;really=1">Click me</a>')),
                             (FORM, ('Another website makes the browser of User B send `POST /quick` with `{"text": "{mark}"}`.', '<form method="post" action="http://localhost:8080/quick">', '<input type="hidden" name="text" value="{mark}">', "**It worked"))):
            done = confirm.run(proof, ACCOUNTS, ask(True), second_opinion.new_mark)
            body = self.write({**finding(proof), "proof": {**finding()["proof"], **done, "proof": proof}}, again=True)[0].read_text()
            for part in parts:
                self.assertIn(part, body)
            self.assertNotIn("JAR_B", body)
        self.assertIn("Chrome and Edge only do so for two minutes", self.notes())

    def test_a_shipped_key_is_proven_only_where_the_app_uses_it(self):
        def ask(broken):
            def go(requests, values):
                out = io.StringIO()
                with app(broken) as port, contextlib.redirect_stdout(out):
                    auto_setup.kit.ask(port, {"mark": "LINE", "values": values, "requests": requests}, {"TOKEN_A": "login-of-a", "TOKEN_B": "secret-login"})
                return {"ok": True, "text": "\n".join(line[4:] for line in out.getvalue().splitlines() if line.startswith("LINE"))}
            return go
        there = confirm.run(SHIPPED, ACCOUNTS, ask(True), second_opinion.new_mark)
        self.assertTrue(there["proven"], there["reason"])
        gone = confirm.run(SHIPPED, ACCOUNTS, ask(False), second_opinion.new_mark)
        self.assertFalse(gone["proven"])
        self.assertIn("request 4 as visitor: the mark is not in the answer (status 422)", gone["reason"])
        body = self.write(finding(SHIPPED), again=True)[0].read_text()
        for part in ("without setting `APP_KEY`", 'the key from `app.py`, line 6: `{"sub": "b"}`', "with the token signed by a random key. The app refuses this", "with the token signed by the shipped key. **The app accepts the token"):
            self.assertIn(part, body)
        self.assertNotIn("Bearer", body)
        self.assertIn("without setting APP_KEY", (self.folder / "reports/export-leak.py").read_text())

    def test_the_script_creates_the_accounts_that_the_proof_signs_in_with(self):
        for body, wanted in (({"password": "{password_a}"}, True), ({"password": auto_setup.kit.PASSWORD_A}, True), ({"name": "{secret}"}, True), ({"name": "x"}, False)):
            with self.subTest(body=body):
                steps = drafts.account_steps({"steps": [{"as": "a", "path": "/login", "form": body}]}, ACCOUNTS)
                self.assertEqual([*ACCOUNTS["steps"], *ACCOUNTS["plant"]] if wanted else [], steps)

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
        requests = ('User B sends `POST /notes` with `{"text": "{mark}"}`', '{"X-Mode": "plain"}', "**The attacker** (no account) sends `GET /notes/${NOTE}`. The app refuses this", "**The answer contains that private text.**")
        for part in ('# Anyone can read "private" notes', "https://github.com/some/toy, commit", "blob/" + "a" * 40 + "/app.py#L7", "export-leak.py 8080", "What an attacker needs: Nothing.", *requests):
            self.assertIn(part, body)
        for part in ("would say **medium**", "SECURITY.md", "GHSA-1", "https://github.com/some/toy/security/advisories", *requests):
            self.assertIn(part, self.notes())
        for part in ("- [ ]", "SECURITY.md", "GHSA-1", "everity", "try_bug"):  # What only the sender needs.
            self.assertNotIn(part, body)
        for text in (body, self.notes()):
            for part in ("secret-login", "Authorization", "TODO"):
                self.assertNotIn(part, text)

    def test_a_report_uses_the_words_of_the_model_that_proved_it(self):
        written = {"title": "Anybody can export notes", "problem": "The export never asks who you are. <b>", "cause": "`export()` in `app.py:7` skips `own_note()`, see also app/other.py:12 and `app/other.py:20-24`.", "steps": ["Save a note.", "Open `/export/1` signed out. It downloads."],
                   "impact": "All notes are readable.", "fix": "Use `own_note()`."}
        body = self.write(finding(challenge={"verdict": "holds", "severity": "high", "report": written}))[0].read_text()
        link = "https://github.com/some/toy/blob/" + "a" * 40
        for part in ("# Anybody can export notes\n\nThe export never asks who you are. \\<b\\>\n\nTested on", f"`export()` in [app.py, line 7]({link}/app.py#L7) skips `own_note()`, see also [app/other.py, line 12]({link}/app/other.py#L12) and [app/other.py, lines 20 to 24]({link}/app/other.py#L20-L24).",
                     "1. Save a note.\n2. Open `/export/1` signed out. It downloads.\n", "## Impact\n\nAll notes are readable.\n\n## Suggested fix\n\nUse `own_note()`.", "export-leak.py 8080"):
            self.assertIn(part, body)
        for part in ("${NOTE}", "{mark}", "The attacker", "The export has no check."):
            self.assertNotIn(part, body)
        self.assertIn("**The attacker** (no account) sends `GET /export/${NOTE}`", self.notes())

    def test_a_report_leaves_out_signing_in_but_the_notes_do_not(self):
        steps = [{"as": "b", "method": "POST", "path": "/login", "json": {"name": "b"}, "save": {"OWN": "json:token"}}, *READ["steps"]]
        body = self.write(finding({**READ, "steps": steps}))[0].read_text()
        self.assertIn("\n1. User B sends `POST /notes`", body)
        self.assertIn("The script does all of it.", body)
        self.assertNotIn("/login", body)
        self.assertIn("1. User B sends `POST /login`", self.notes())
        self.write(finding(REMOVED), again=True)
        self.assertIn("**The attacker** (user A) sends `GET /tidy`.", (self.folder / "reports/export-leak.md").read_text())  # The attack has no mark in it.
        ended = {"kind": "ended", "attacker": "e", "needs": {}, "steps": [{"as": "d", "method": "POST", "path": "/login", "json": {}}, {"as": "e", "method": "POST", "path": "/login", "json": {}, "save": {"OLD": "cookies"}},
                 {"as": "d", "method": "POST", "path": "/password", "json": {}, "ends": True}, {"as": "e", "path": "/mine", "expect": "shows", "decides": True}]}
        body = self.write(finding(ended), again=True)[0].read_text()
        self.assertIn("\n1. **The attacker** sends `POST /login`.\n2. User D sends `POST /password`. This should end the old access.\n3. ", body)

    def test_a_sign_out_says_whose_login_it_ends(self):
        steps = [{"as": "e", "path": "/login", "json": {"name": "d"}, "save": {"OLD_LOGIN": "json:t"}}, {"as": "d", "method": "POST", "path": "/logout", "headers": {"Authorization": "Bearer ${OLD_LOGIN}"}, "ends": True}]
        self.assertEqual(drafts.request_lines({"kind": "ended", "attacker": "e", "steps": steps})[1],
                         "2. User D sends `POST /logout`. This signs out the very login that the attacker has, so it should stop working.")

    def test_a_report_starts_with_the_command_that_shows_the_bug(self):
        for distro, words in (("", "first: `python3 setup/try_bug.py "), ("some-linux", f"first: `wsl -d some-linux --cd {ROOT} -- python3 setup/try_bug.py ")):
            with self.subTest(distro=distro), mock.patch.dict(os.environ, {"WSL_DISTRO_NAME": distro}):
                self.write(finding(), again=True)
                self.assertIn(f"{words}{self.folder.name}/export-leak`", self.notes().partition("## Everything")[0])

    def test_a_report_names_the_version_that_the_proof_ran_on(self):
        body = self.write(finding(proof={**finding()["proof"], "commit": "b" * 40}))[0].read_text()
        self.assertIn(f"commit `{'b' * 40}`.", body)
        self.assertIn(f"These lines are from commit `{'a' * 12}`, and the proof ran on `{'b' * 12}`", self.notes())
        self.assertIn("blob/" + "a" * 40 + "/app.py#L7", body)  # The lines were read there.
        self.write(finding(proof={**finding()["proof"], "commit": "a" * 40}), again=True)
        self.assertNotIn("These lines are from", self.notes())

    def test_only_proven_bugs_that_nobody_doubts_get_a_report(self):
        for changes in ({"proof": {"proven": False}}, {"proof": None}, {"challenge": {"verdict": "unsure"}}, {"challenge": {"verdict": "holds", "known_as": "GHSA-1"}}, {"id": "../outside"}):
            with self.subTest(changes=changes):
                self.assertEqual([], self.write(finding(**changes)))
        (self.folder / "hand.json").write_text(json.dumps({"export-leak": {"verdict": "intended"}}))
        self.assertEqual([], self.write(finding()))
        self.assertFalse((self.folder / "reports").exists())

    def test_a_bug_that_an_earlier_fix_missed_gets_a_report_that_says_so(self):
        known = [{"kind": "advisory", "id": "GHSA-1", "title": "Notes leak", "state": "published", "fixed_in": "1.2"}, {"kind": "issue", "id": "#4", "title": "Other", "state": "open"}]
        body = self.write(finding(known=known, challenge={"verdict": "holds", "known_as": "GHSA-1", "severity": "high"}))[0].read_text()
        self.assertIn("Read advisory GHSA-1 first (Notes leak, fixed in 1.2)", self.notes())
        self.assertIn("This is related to advisory GHSA-1 (Notes leak), but the case below still works in the tested version.", body)
        self.assertNotIn("#4", body)
        self.assertEqual([], self.write(finding(known=known, challenge={"verdict": "holds", "known_as": "#4"}), again=True))

    def test_a_bug_that_the_project_turned_down_gets_no_report(self):
        known, same = [{"kind": "issue", "id": "#4", "title": "Notes leak", "state": "closed"}], {"verdict": "holds", "known_as": "#4", "severity": "high"}
        self.assertEqual([], self.write(finding(known=[{**known[0], "turned_down": True}], challenge=same)))
        self.assertEqual(1, len(self.write(finding(known=known, challenge=same))))

    def test_a_report_tells_who_opens_which_email(self):
        proof = {**READ, "attacker": "a", "steps": [*READ["steps"][:1], {"as": "b", "path": "/bughunter-mail/b%40example.com", "expect": "shows"}, {"as": "a", "path": "/bughunter-mail/a@example.com", "expect": "shows", "decides": True}]}
        body = self.write(finding(proof))[0].read_text()
        self.assertIn("2. User B opens the emails that the app sent to `b@example.com`. The email contains that text, as it should.", body)
        self.assertIn("3. **The attacker** (user A) opens the emails that the app sent to `a@example.com`. **The email contains that text.**", body)
        self.assertNotIn("bughunter-mail", body)
        self.assertFalse((self.folder / "reports/export-leak.py").exists())  # Only our own copies have this mailbox.

    def test_a_report_tells_who_signs_in_elsewhere(self):
        proof = {**READ, "attacker": "a", "steps": [*READ["steps"][:1], {"as": "a", "path": "/bughunter-signin/b%40example.com", "json": {"verified": False}, "save": {"CODE": "json:code"}}, {"as": "a", "path": "/back?code=${CODE}", "expect": "shows", "decides": True}]}
        body = self.write(finding(proof))[0].read_text()
        self.assertIn("2. **The attacker** (user A) signs in at the other service as `b@example.com`. The service tells the app that this address is **not checked** (`email_verified`: `false`).", body)
        self.assertIn("The app must be connected to a sign-in service (OpenID Connect) that lets people use an address without showing that it is theirs.", body)
        self.assertNotIn("bughunter-signin", body + self.notes())
        self.assertNotIn("Compare with what", self.notes())
        ours = finding(proof)
        ours["proof"]["notes"] = [f"{confirm.OURS} CHECK_MAIL=off"]
        self.write(ours, again=True)
        self.assertIn("- [ ] Compare with what the project ships, because our own setup sets CHECK_MAIL=off.", self.notes())
        self.assertFalse((self.folder / "reports/export-leak.py").exists())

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

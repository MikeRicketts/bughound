"""The general starter, against a small app that makes a new random login token each time."""
import base64
import contextlib
from email.message import EmailMessage
import hashlib
import hmac
import http.client
import importlib.util
import io
import json
import os
from pathlib import Path
import random
import secrets
import smtplib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from urllib.parse import urlencode

KIT = Path(__file__).resolve().parents[1] / "docker/kit"
spec = importlib.util.spec_from_file_location("kit_start", KIT / "start.py")
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)

APP = '''
import json, secrets, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
users, tokens, notes, LEAKY = {}, {}, {}, sys.argv[2] == "leaky"
class App(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def answer(self, status, body, **headers):
        data = json.dumps(body).encode()
        self.send_response(status)
        for name, value in headers.items(): self.send_header(name.replace("_", "-"), value)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def handle_all(self):
        url = urlsplit(self.path); query = parse_qs(url.query)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)); body = json.loads(raw) if raw else {}
        if url.path == "/health": return self.answer(200, {})
        if url.path == "/echo": return self.answer(200, {"path": self.path, "headers": self.headers.items(), "body": raw.decode()})
        if url.path == "/read": return self.answer(200, {"text": open(query["name"][0]).read() if query["name"][0] != "none" else ""})
        if url.path == "/open":  # On purpose, like the next one.
            import urllib.request
            return self.answer(200, {"text": urllib.request.urlopen(body["url"], timeout=5).read().decode()})
        if url.path == "/repeat":
            count, done = body["count"], 0
            while done != count: done += 1
            return self.answer(200, {"done": done})
        if url.path == "/later":  # Answers first and works afterwards, like a background job.
            threading.Thread(target=lambda ends: [None for _ in iter(lambda: time.process_time() < ends, False)], args=(time.process_time() + body["seconds"],), daemon=True).start()
            return self.answer(202, {})
        if url.path == "/run":  # On purpose: the tests need an app that really has this hole.
            import base64
            code = body["code"] if "code" in body else base64.b64decode(body["packed"]).decode()
            return self.answer(200, {"text": str(eval(code))})
        if url.path == "/join": users[body["name"]] = body["password"]; return self.answer(201, {})
        if url.path == "/login":
            if users.get(body["name"]) != body["password"]: return self.answer(401, {})
            token = secrets.token_hex(8) + "+/="; tokens[token] = body["name"]
            return self.answer(200, {"result": {"keys": [token]}}, Set_Cookie=f"sid={token}; Path=/; HttpOnly")
        me = tokens.get((query.get("key") or [self.headers.get("X-Key")])[0])
        if not me: return self.answer(401, {})
        if url.path == "/notes": notes[len(notes) + 1] = (me, body["text"]); return self.answer(201, {"id": len(notes)})
        owner, text = notes[int(url.path.rsplit("/", 1)[1])]
        return self.answer(200, {"text": text}) if owner == me or LEAKY else self.answer(403, {})
    do_GET = do_POST = do_PUT = handle_all
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), App).serve_forever()
'''


def free_port(given=set()):
    """Never the same one twice, and none that the system hands out itself. Otherwise a test may talk to the wrong program."""
    while True:
        port = random.randrange(20000, 32000)
        with contextlib.suppress(OSError), socket.socket() as probe:
            probe.bind(("127.0.0.1", port))
            if port not in given:
                given.add(port)
                return port


def login(who):
    return [{"path": "/join", "json": {"name": who, "password": "{password_%s}" % who.lower()}, "status": 201},
            {"path": "/login", "json": {"name": who, "password": "{password_%s}" % who.lower()}, "save": {f"TOKEN_{who}": "json:result.keys.0", f"COOKIE_{who}": "cookies", f"SID_{who}": "cookie:sid"}}]


class KitTests(unittest.TestCase):
    def test_cookies_leave_home_only_as_a_browser_lets_them(self):
        names = {"JAR_B": "session=x=1; other=2"}
        kit.remember(names, "/account/login?next=/", [("Set-Cookie", "session=x=1; HttpOnly; path=/; SAMESITE=lax"), ("set-cookie", "other=2"), ("Set-Cookie", "deep=3; Path=/account; SameSite=None; Secure"), ("Location", "/")])
        self.assertEqual(names["jar"]["other=2"], {"path": "/account"})  # Without a path it is only for the folder that set it.

        def sent(cookie, path="/account/x", **more):
            return [(pair, who, why) for pair, who, why in kit.along({"path": path, "headers": {"cookie": cookie}, **more}, names)]
        self.assertEqual(sent("${JAR_B}"), [("session=x=1", "all", "SameSite=Lax"), ("other=2", "all", "no SameSite setting")])
        self.assertEqual(sent("${JAR_B}", form={"a": "b"}), [("session=x=1", "", "SameSite=Lax"), ("other=2", "some", "no SameSite setting")])
        self.assertEqual(sent("${JAR_B}", method="post")[0][1], "")
        self.assertEqual(sent("other=2", "/accounts"), [("other=2", "", "it is only for /account")])
        self.assertEqual(sent("deep=3", "/account?x=/other", method="POST"), [("deep=3", "all", "SameSite=None")])
        self.assertEqual(sent("session=made-up; "), [("session=made-up", "", "the app never set this cookie")])
        self.assertEqual(kit.along({"path": "/"}, {}), [])

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "app.py").write_text(APP)
        self.port, inner = free_port(), free_port()
        self.config = {"start": [sys.executable, "app.py", str(inner), "safe"], "directory": str(self.root), "port": inner, "ready": "/health",
                       "steps": [*login("A"), *login("B"), {"path": "/notes?key=${SID_A}", "json": {"text": "mine"}, "save": {"NOTE_A": "json:id"}}], "hunter": ["TOKEN_A", "COOKIE_A", "NOTE_B"], "other": ["TOKEN_B", "COOKIE_B", "SID_B"],
                       "plant": [{"path": "/notes", "headers": {"X-Key": "${TOKEN_B}"}, "json": {"text": "{secret}"}, "status": 201, "save": {"NOTE_B": "json:id"}}],
                       "checks": [{"path": "/notes/${NOTE_B}", "headers": {"X-Key": "${TOKEN_B}"}, "secret": True}, {"path": "/notes/${NOTE_B}", "headers": {"X-Key": "${TOKEN_A}"}, "status": 403, "secret": False}]}
        self.config["steps"][-1]["path"], self.config["steps"][-1]["headers"] = "/notes", {"X-Key": "${TOKEN_A}"}

    def environment(self):
        (self.root / "accounts.json").write_text(json.dumps(self.config))
        return {**os.environ, "BUGHUNTER_ACCOUNTS": str(self.root / "accounts.json"), "BUGHUNTER_CONTROL": str(self.root / "plant.sock"), "BUGHUNTER_PORT": str(self.port), "BUGHUNTER_READY_SECONDS": "10"}

    def check(self):
        return subprocess.run([sys.executable, str(KIT / "start.py"), "--check"], env=self.environment(), capture_output=True, text=True, timeout=30)

    def serve(self):
        running = subprocess.Popen([sys.executable, str(KIT / "start.py")], env=self.environment(), stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (subprocess.run(["pkill", "-P", str(running.pid)]), running.kill(), running.wait()))
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return
            except OSError:
                time.sleep(0.05)
        self.fail("the starter did not open its port")

    def ask(self, path, method="GET", body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(connection.close)
        connection.request(method, path, body, {name.replace("_", "-"): value for name, value in headers.items()})
        reply = connection.getresponse()
        return reply.status, json.loads(reply.read() or b"{}")

    def seed(self, secret):
        return subprocess.run([sys.executable, str(KIT / "seed.py")], env=self.environment(), input=json.dumps({"secret": secret}).encode(), capture_output=True, timeout=30).returncode

    def test_a_good_setup_passes_its_checks(self):
        done = self.check()
        self.assertEqual((done.returncode, json.loads(done.stdout)["ok"]), (0, True), done.stderr)

    def test_folders_that_the_app_writes_to_are_filled_before_it_starts(self):
        kept = self.root / "writable/server/data"
        kept.mkdir(parents=True)
        (kept / "first.txt").write_text("shipped")
        copied = []
        with mock.patch.object(kit, "FOLDER", self.root), mock.patch.object(kit.shutil, "copytree", lambda source, target, **more: copied.append((source, target))), \
                mock.patch.object(kit, "launch", side_effect=kit.SetupError("far enough")), self.assertRaisesRegex(kit.SetupError, "far enough"):
            kit.start_app({"start": ["x"], "ready": "/"})
        self.assertEqual(copied, [(self.root / "writable", "/tmp/writable")])
        with mock.patch.object(kit, "FOLDER", self.root), mock.patch.object(kit, "MAX_WRITABLE", -1), self.assertRaisesRegex(kit.SetupError, "Name smaller folders"):
            kit.start_app({"start": ["x"], "ready": "/"})

    def test_a_third_user_with_a_higher_role_stays_away_from_the_hunter(self):
        self.config["steps"] += login("C")
        self.config["other"].append("TOKEN_C")
        done = self.check()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.config["other"].remove("TOKEN_C")
        self.config["hunter"].append("TOKEN_C")
        self.assertIn("TOKEN_C belongs to user C", self.check().stderr)

    def test_an_app_without_sign_up_gets_the_passwords_when_it_starts(self):
        self.config["steps"] = [step for step in self.config["steps"] if step["path"] != "/join"]
        self.assertIn("answered 401", self.check().stderr)
        text = (self.root / "app.py").read_text()
        (self.root / "app.py").write_text(text.replace("class App", "import os; users.update(A=os.environ['PASSWORD_A'], B=os.environ['PASSWORD_B'])\nclass App", 1))
        self.assertEqual(self.check().returncode, 0)

    def test_background_workers_run_next_to_the_app(self):
        """The worker does a job that the app only leaves for it, and a worker that ends is a mistake in the setup."""
        self.config["env"] = {"JOBS": str(self.root)}
        (self.root / "worker.py").write_text("import os, pathlib, time\njobs = pathlib.Path(os.environ['JOBS'])\nwhile True:\n    (jobs / 'done').write_text(os.environ['PASSWORD_A'])\n    time.sleep(0.1)\n")
        self.config["workers"] = [[sys.executable, "worker.py"]]
        self.config["checks"][0]["wait"] = 0.5
        done = self.check()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual((self.root / "done").read_text(), kit.PASSWORD_A)
        (self.root / "done").unlink()
        time.sleep(0.3)
        self.assertFalse((self.root / "done").exists(), "the worker still runs")
        self.config["workers"].append([sys.executable, "-c", "raise SystemExit(4)"])
        done = self.check()
        self.assertEqual(done.returncode, 1)
        self.assertIn("worker 2 stopped by itself with exit code 4", done.stderr)
        for step, seconds, words in ((0, 9, "at most 5"), (0, True, "at most 5"), (1, 1, "only the first check may wait")):
            self.config["checks"][step]["wait"] = seconds
            self.assertIn(words, self.check().stderr)
            del self.config["checks"][step]["wait"]
        for wrong in ("worker.py", ["worker.py"], [[]], [["a"], ["b"], ["c"]]):
            self.config["workers"] = wrong
            self.assertIn("workers must be a list of at most 2 commands", self.check().stderr)

    def test_a_setup_that_shows_the_secret_to_the_hunter_is_refused(self):
        self.config["start"][-1] = "leaky"
        done = self.check()
        self.assertEqual(done.returncode, 1)
        self.assertIn("checks, request 2", done.stderr)

    def test_problems_are_explained(self):
        good = json.dumps(self.config)
        for change, words in ((lambda c: c["steps"][1]["json"].update(name="nobody"), "steps, request 2 (/login): the app answered 401"),
                              (lambda c: c["steps"][1]["save"].update(TOKEN_A="json:result.nothing"), "json:result.nothing is not in the answer"),
                              (lambda c: c["steps"][-1]["headers"].update({"X-Other": "${TOKEN_C}"}), "TOKEN_C was not saved"),
                              (lambda c: c.update(start=[sys.executable, "-c", "raise SystemExit(3)"]), "exit code 3"),
                              (lambda c: c.update(hunter=["TOKEN_X"]), "hunter must list"), (lambda c: c.update(checks=c["checks"][:1]), "checks need the same request twice"),
                              (lambda c: c["checks"][1].update(path="/notes/${NOTE_A}"), "checks need the same request twice"),
                              (lambda c: c["checks"][1].update(headers={"X-Key": "${TOKEN_B}"}), "uses TOKEN_B from other"),
                              (lambda c: (c["hunter"].remove("NOTE_B"), c["other"].append("NOTE_B")), "uses NOTE_B from other"),
                              (lambda c: c.update(notes="Sign in first."), "It has notes, which does not belong there"),
                              (lambda c: c["hunter"].append("TOKEN_B"), "cannot be in both"),
                              (lambda c: [step["json"].update(password="{password_a}") for step in c["steps"][2:4]], "steps must sign the other user up"),
                              (lambda c: c["steps"][3]["json"].update(password="{password_a}"), "must not share the hunter's password"),
                              (lambda c: c["steps"][0]["json"].update(password="Known-pass-1"), "not a fixed one"),
                              (lambda c: c["steps"].pop(), "steps must show that the hunter is signed in"),
                              (lambda c: (c["checks"][1]["headers"].update({"X-Wrong": "${TOKEN_A}", "X-Key": "x"}), c["checks"][1].pop("status")), "the hunter is not signed in"),
                              (lambda c: c["plant"][0]["json"].update(text="x"), "plant must send")):
            self.config = json.loads(good)
            change(self.config)
            with self.subTest(words):
                done = self.check()
                self.assertEqual(done.returncode, 1)
                self.assertIn(words, done.stderr)

    def test_a_reviewer_gets_an_answer_to_every_request(self):
        requests = [{"path": "/notes/${NOTE_B}", "headers": {"X-Key": "${TOKEN_A}"}}, {"nonsense": 1},
                    {"path": "/login", "json": {"name": "A", "password": "{password_a}"}, "save": {"AGAIN": "json:result.keys.0"}}, {"path": "//notes/1?x=/../", "headers": {"X-Key": "${AGAIN}"}}]
        (self.root / "requests.json").write_text(json.dumps({"mark": "MARK", "requests": requests}))
        done = subprocess.run([sys.executable, str(KIT / "start.py"), "--ask"], env={**self.environment(), "BUGHUNTER_REQUESTS": str(self.root / "requests.json")}, capture_output=True, text=True, timeout=30)
        found = [json.loads(line[4:]) for line in done.stdout.splitlines() if line.startswith("MARK")]
        self.assertEqual((done.returncode, [item.get("status") for item in found]), (0, [403, None, 200, 200]), done.stderr)
        self.assertIn("error", found[1])

    def mailbox(self):
        box, server = kit.Mailbox(), socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=kit.listen, args=(server, box.talk), daemon=True).start()
        self.enterContext(mock.patch.object(kit, "MAIL_SECONDS", 0.2))
        return box, server.getsockname()[1]

    def letter(self, to, subject, text="", page=""):
        letter = EmailMessage()
        letter["From"], letter["To"], letter["Subject"] = "app@example.com", to, subject
        letter.set_content(text)
        if page:
            letter.set_content(page, subtype="html", cte="quoted-printable")
        return letter

    def test_the_mailbox_keeps_what_the_app_sends(self):
        box, port = self.mailbox()
        self.assertEqual(box.read("a@example.com")[0::2], (404, "No email came for a@example.com. The app has not sent any email."))
        with smtplib.SMTP("127.0.0.1", port, timeout=10) as app:
            app.login("any", "thing")
            app.send_message(self.letter("A <A@example.com>", "Older", "Hello\n.\n..two dots\ntoken=old"))
            time.sleep(0.01)
            box.asked = time.monotonic()
            app.send_message(self.letter("a@example.com", "Newer", page="<title>no</title><style>p {}</style><p>Hi &amp; <b>welcome</b></p><a href='http://x/reset?a=1&amp;token=" + "n" * 90 + "'>Reset</a>"), to_addrs=["a@example.com", "hidden@example.com"])
        with smtplib.SMTP("127.0.0.1", port, timeout=10) as app:
            app.user, app.password = "any", "thing"
            app.ehlo()
            self.assertEqual(app.auth("LOGIN", app.auth_login)[0], 235)
            self.assertEqual(app.docmd("STARTTLS")[0], 502)
            self.assertEqual(app.docmd("DATA")[0], 503)
        status, _, text = box.read("a@example.com")
        newer, older = text.split("EMAIL 2 of 2")
        self.assertEqual(status, 200)
        self.assertIn("EMAIL 1 of 2, sent after the last request", newer)
        self.assertIn("Hi & welcome Reset", newer)
        self.assertIn("Links:\nhttp://x/reset?a=1&token=" + "n" * 90 + "\n", newer)
        self.assertIn("sent before the last request", older)
        self.assertIn("Hello\n.\n..two dots\ntoken=old", older)
        self.assertIn("Newer", box.read("hidden@example.com")[2])  # The address on the envelope counts, not the one in the letter.
        self.assertIn("The app has sent 2 to other addresses.", box.read("b@example.com")[2])

    def test_the_mailbox_survives_broken_emails(self):
        box, port = self.mailbox()
        for data, ends in ((b"half an email", b""), (b"To: =?x?q?=@@,<\r\nContent-Type: text/plain; charset=nonsense\r\n\r\nstill here \xff\r\n", b".\r\n")):
            with socket.create_connection(("127.0.0.1", port), timeout=10) as app, app.makefile("rb") as answers:
                for line in (b"HELO x\r\n", b"MAIL FROM:<>\r\n", b"RCPT TO:<a@example.com>\r\n", b"DATA\r\n"):
                    app.sendall(line)
                app.sendall(data + ends)
                if ends:
                    while not answers.readline().startswith(b"250 Kept"):
                        pass
        self.assertEqual(len(box.mails), 1)
        self.assertIn("still here", box.read("a@example.com")[2])
        with smtplib.SMTP("127.0.0.1", port, timeout=10) as app:
            for number in range(kit.MAX_MAILS + 5):
                app.sendmail("x@example.com", ["b@example.com"], f"Subject: {number}\r\n\r\nx")
        self.assertEqual((len(box.mails), box.read("a@example.com")[0]), (kit.MAX_MAILS, 404))
        self.assertIn("EMAIL 5 of 5", box.read("b@example.com")[2])

    def service(self):
        """The sign-in service on a port of its own, and a function that asks it what an app asks."""
        port = str(free_port())
        self.enterContext(mock.patch.dict(os.environ, {"BUGHUNTER_SIGN_IN_PORT": port}))
        self.enterContext(mock.patch.object(kit, "SERVICE", kit.SignIn()))
        kit.open_sign_in({"start": ["app"]})

        def ask(path, body=None, headers=()):
            connection = http.client.HTTPConnection("127.0.0.1", int(port), timeout=20)
            with contextlib.closing(connection):
                connection.request("GET" if body is None else "POST", path, body, dict(headers))
                reply = connection.getresponse()
                return reply.status, json.loads(reply.read())
        return ask, f"http://127.0.0.1:{port}"

    def enter(self, address, **body):
        status, _, text = kit.SERVICE.enter(address, body)
        return status, json.loads(text)

    def test_the_sign_in_service_says_who_somebody_is(self):
        ask, place = self.service()
        status, about = ask("/.well-known/openid-configuration")
        self.assertEqual((status, about["issuer"], about["token_endpoint"]), (200, place, f"{place}/token"))
        asked = f"{place}/authorize?response_type=code&client_id=shop&redirect_uri=http%3A%2F%2F127.0.0.1%3A8081%2Fauth%2Fback%3Fvia%3Dsso&scope=openid+email&state=a%26b&nonce=n1&code_challenge_method=S256&code_challenge="
        verifier = "v" * 43
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        status, back = self.enter("userb@example.com", verified=False, at=asked + challenge)
        self.assertEqual((status, back["back"]), (200, f"auth/back?via=sso&code={back['code']}&state=a%26b"))
        form = {"grant_type": "authorization_code", "code": back["code"], "redirect_uri": "http://127.0.0.1:8081/auth/back?via=sso", "code_verifier": verifier}
        status, tokens = ask("/token", urlencode(form), {"Authorization": "Basic " + base64.b64encode(b"shop:any").decode()})
        self.assertEqual((status, tokens["token_type"]), (200, "Bearer"))
        head, claims, signature = tokens["id_token"].split(".")
        open_part = lambda part: base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        said = json.loads(open_part(claims))
        self.assertEqual((said["iss"], said["aud"], said["nonce"], said["email"], said["email_verified"]), (place, "shop", "n1", "userb@example.com", False))
        published = ask(about["jwks_uri"].removeprefix(place))[1]["keys"][0]
        n, e = (int.from_bytes(open_part(published[name]), "big") for name in "ne")
        self.assertEqual((n.bit_length(), json.loads(open_part(head))), (2048, {"alg": "RS256", "typ": "JWT", "kid": published["kid"]}))
        plain = pow(int.from_bytes(open_part(signature), "big"), e, n).to_bytes(256, "big")
        self.assertTrue(plain.startswith(b"\x00\x01" + b"\xff" * 202 + b"\x00\x30\x31"))
        self.assertTrue(plain.endswith(hashlib.sha256(f"{head}.{claims}".encode()).digest()))
        status, who = ask("/userinfo", headers={"Authorization": f"Bearer {tokens['access_token']}"})
        self.assertEqual((status, who["sub"], who["email"], who["email_verified"]), (200, said["sub"], "userb@example.com", False))
        self.assertEqual(ask("/userinfo", headers={"Authorization": "Bearer nobody"})[0], 401)

    def test_a_code_works_once_and_only_for_its_own_sign_in(self):
        ask, place = self.service()
        at = f"{place}/authorize?response_type=code&client_id=shop&redirect_uri=http://x/back&code_challenge=plain-text&state=s"
        form = {"grant_type": "authorization_code", "client_id": "shop", "redirect_uri": "http://x/back", "code_verifier": "plain-text"}
        for change, words in (({"client_id": "other"}, "client_id"), ({"redirect_uri": "http://x/there"}, "redirect_uri"), ({"code_verifier": "wrong"}, "code_challenge"), ({"code": "made-up"}, "never given out"), ({}, None)):
            with self.subTest(change=change):
                code = self.enter("a@example.com", verified=True, at=at)[1]["code"]
                status, said = ask("/token", json.dumps({**form, "code": code, **change}), {"Content-Type": "application/json"})
                self.assertEqual(status, 400 if words else 200, said)
                self.assertIn(words or "", said.get("error_description", ""))
        self.assertIn("used already", ask("/token", urlencode({**form, "code": code}))[1]["error_description"])
        self.assertEqual(ask("/token", "grant_type=password&client_id=x")[1]["error"], "unsupported_grant_type")
        self.assertEqual(ask("/token", "grant_type=authorization_code")[0], 401)
        self.assertEqual(ask("/token", "{", {"Content-Type": "application/json"})[0], 400)
        self.assertIn("/bughunter-signin/", ask("/authorize?x=1")[1]["error"])
        # Two people who write the same address are still two people, and only one of them has shown that it is theirs.
        people = [kit.SERVICE.codes[self.enter("a@example.com", verified=way)[1]["code"]]["who"] for way in (True, False, True)]
        self.assertEqual(people[0], people[2])
        for name in ("sub", "preferred_username", "email_verified"):
            self.assertNotEqual(people[0][name], people[1][name])
        for address, body, words in (("a", {"verified": True}, "write a path"), ("a@example.com", {}, "write a path"), ("a@example.com", {"verified": "yes"}, "write a path"), ("a@example.com", {"verified": True, "email": "b@example.com"}, "write a path"),
                                     ("a@example.com", {"verified": True, "at": "https://evil.example/authorize?x=1"}, "did not send"), ("a@example.com", {"verified": True, "at": f"{place}/authorize?response_type=token&redirect_uri=x"}, "only knows")):
            with self.subTest(address=address, body=body):
                status, said = self.enter(address, **body)
                self.assertEqual(status, 400)
                self.assertIn(words, said["error"])

    def test_somebody_signs_in_to_the_app_through_the_service(self):
        """The app believes every address that the service names, checked or not. The request list shows it from start to end."""
        text = (self.root / "app.py").read_text()
        (self.root / "app.py").write_text(text.replace('if url.path == "/health": return self.answer(200, {})', '''if url.path == "/health": return self.answer(200, {})
        if url.path in ("/sso", "/sso/back"):
            import os, urllib.request
            from urllib.parse import urlencode
            place = os.environ["SSO"]
            if url.path == "/sso": return self.answer(302, {}, Location=place + "/authorize?" + urlencode({"response_type": "code", "client_id": "shop", "redirect_uri": "http://127.0.0.1/sso/back", "state": "s1"}), Set_Cookie="state=s1; Path=/")
            if query["state"] != ["s1"] or "state=s1" not in self.headers.get("Cookie", ""): return self.answer(400, {})
            got = json.load(urllib.request.urlopen(place + "/token", urlencode({"grant_type": "authorization_code", "client_id": "shop", "code": query["code"][0], "redirect_uri": "http://127.0.0.1/sso/back"}).encode()))
            who = json.load(urllib.request.urlopen(urllib.request.Request(place + "/userinfo", headers={"Authorization": "Bearer " + got["access_token"]})))
            return self.answer(200, who)'''))
        port = str(free_port())
        self.enterContext(mock.patch.dict(os.environ, {"BUGHUNTER_SIGN_IN_PORT": port}))
        self.config["env"] = {**self.config.get("env", {}), "SSO": f"http://127.0.0.1:{port}"}
        requests = [{"path": "/sso", "save": {"PAGE": "header:Location", "COOKIE_E": "cookies"}}, {"path": "/bughunter-signin/UserB%40example.com", "json": {"verified": False, "at": "${PAGE}"}, "save": {"BACK": "json:back"}},
                    {"path": "/${BACK}", "headers": {"Cookie": "${COOKIE_E}"}}, {"path": "/${BACK}"}]
        (self.root / "requests.json").write_text(json.dumps({"mark": "MARK", "requests": requests, "values": {"mark": "bh0123456789abcdef", "number": 1}}))
        done = subprocess.run([sys.executable, str(KIT / "start.py"), "--ask"], env={**self.environment(), "BUGHUNTER_REQUESTS": str(self.root / "requests.json")}, capture_output=True, text=True, timeout=30)
        found = [json.loads(line[4:]) for line in done.stdout.splitlines() if line.startswith("MARK")]
        self.assertEqual([item.get("status") for item in found], [302, 200, 200, 400], done.stdout + done.stderr)
        who = json.loads(found[2]["body"])
        self.assertEqual((who["email"], who["email_verified"]), ("userb@example.com", False))
        good = json.dumps(self.config)
        for part, step, words in (("checks", {"path": "/bughunter-signin/a@example.com", "json": {"verified": True}}, "checks cannot sign anybody in"), ("steps", {"path": "/bughunter-signin/usera", "json": {"verified": True}}, "send only a path"),
                                  ("steps", {"path": "/bughunter-signin/a@example.com"}, "send only a path"), ("steps", {"path": "/bughunter-signin/a@example.com", "method": "GET", "json": {"verified": True}}, "send only a path")):
            self.config = json.loads(good)
            self.config[part][0] = step
            with self.subTest(words=words, step=step):
                self.assertIn(words, self.check().stderr)

    def test_requests_read_the_emails_of_the_app(self):
        """The app only lets people in who confirm their address, and the setup does so with the email."""
        text = (self.root / "app.py").read_text()
        (self.root / "app.py").write_text(text.replace('if url.path == "/join": users[body["name"]] = body["password"]; return self.answer(201, {})', '''if url.path == "/join":
            import os, smtplib
            code = secrets.token_hex(8); tokens["new " + code] = (body["name"], body["password"])
            with smtplib.SMTP("127.0.0.1", int(os.environ["MAIL"])) as mail: mail.sendmail("app@example.com", [body["name"] + "@example.com"], "Subject: Welcome\\r\\n\\r\\nOpen /confirm/" + code)
            return self.answer(201, {})
        if url.path.startswith("/confirm/"): name, word = tokens.pop("new " + url.path[9:]); users[name] = word; return self.answer(200, {})'''))
        port = str(free_port())
        self.enterContext(mock.patch.dict(os.environ, {"BUGHUNTER_MAIL_PORT": port}))
        self.config["env"] = {"MAIL": port}
        self.assertIn("answered 401", self.check().stderr)
        steps = []
        for step in self.config["steps"]:
            who = step.get("json", {}).get("name")
            steps += [step] + ([{"path": f"/bughunter-mail/{who}@example.com", "save": {f"CODE_{who}": "match:confirm/(\\w+)"}}, {"path": f"/confirm/${{CODE_{who}}}"}] if step["path"] == "/join" else [])
        self.config["steps"] = steps
        self.assertEqual(self.check().returncode, 0, self.check().stderr)
        join = {"path": "/join", "json": {"name": "New", "password": "x"}}
        requests = [join, {"path": "/bughunter-mail/new%40example.com", "save": {"CODE": "match:confirm/(\\w+)"}, "look": True}, {"path": "/confirm/${CODE}"}, {"path": "/login", "json": join["json"]}, {"path": "/bughunter-mail/other@example.com"}]
        (self.root / "requests.json").write_text(json.dumps({"mark": "MARK", "requests": requests, "values": {"mark": "bh0123456789abcdef", "number": 1}}))
        done = subprocess.run([sys.executable, str(KIT / "start.py"), "--ask"], env={**self.environment(), "BUGHUNTER_REQUESTS": str(self.root / "requests.json")}, capture_output=True, text=True, timeout=30)
        found = [json.loads(line[4:]) for line in done.stdout.splitlines() if line.startswith("MARK")]
        self.assertEqual([item.get("status") for item in found], [201, 200, 200, 200, 404], done.stdout + done.stderr)
        self.assertIn("Subject: Welcome", found[1]["body"])
        good = json.dumps(self.config)
        for part, step, words in (("checks", {"path": "/bughunter-mail/a@example.com"}, "checks cannot read emails"), ("steps", {"path": "/bughunter-mail/usera"}, "with the address itself"),
                                  ("steps", {"path": "/bughunter-mail/a@example.com", "json": {}}, "with the address itself")):
            self.config = json.loads(good)
            self.config[part][0] = step
            self.assertIn(words, self.check().stderr)
        self.config = {**json.loads(good), "port": 1025}
        self.assertIn("not 8080, 1025 or 1026", self.check().stderr)

    def test_long_answers_are_compared_without_what_is_new_every_time(self):
        page = "<p>%s</p>" % ("x" * 2000) + "<input name='csrf_token' value='%s'> MKB012Z mka003z mkb012z and mkb12z <script nonce='%s'>send('" + "ab1_" * 9 + "%s')"
        one, two = kit.compared(page % ("1a", "2b", "x")), kit.compared(page % ("3c", "4d", "y"))
        self.assertEqual((one, one["marks"]), (two, ["mka003z", "mkb012z"]))
        self.assertNotEqual(one["hash"], kit.compared(page.replace("MKB012Z", "MKB013Z", 1) % ("1a", "2b", "x"))["hash"])
        requests = [{"path": "/notes", "headers": {"X-Key": "${TOKEN_B}"}, "json": {"text": "y" * 3000 + "mkb001z"}, "save": {"NEW": "json:id"}}, {"path": "/notes/${NEW}", "headers": {"X-Key": "${TOKEN_B}"}}]
        for compare in (True, False):
            (self.root / "requests.json").write_text(json.dumps({"mark": "MARK", "requests": requests, "compare": compare}))
            done = subprocess.run([sys.executable, str(KIT / "start.py"), "--ask"], env={**self.environment(), "BUGHUNTER_REQUESTS": str(self.root / "requests.json")}, capture_output=True, text=True, timeout=30)
            found = [json.loads(line[4:]) for line in done.stdout.splitlines() if line.startswith("MARK")]
            self.assertEqual((found[1].get("marks"), len(found[1]["body"])), (["mkb001z"], 300) if compare else (None, 1500), done.stderr)

    def test_a_proof_sees_the_mark_the_logins_and_uploads(self):
        values = {"mark": "bh0123456789abcdef", "number": 482130}
        requests = [{"path": "/notes", "headers": {"X-Key": "${TOKEN_B}"}, "json": {"text": "{mark}", "n": "{number}"}, "save": {"NEW": "json:id"}, "look": True},
                    {"path": "/notes/${NEW}", "headers": {"X-Key": "${TOKEN_B}"}, "look": True}, {"path": "/notes/${NEW}", "headers": {"X-Key": "${TOKEN_A}"}, "look": True},
                    {"path": "/echo?n={number}", "look": True}, {"path": "/echo?n=1{number}", "look": True},
                    {"path": "/login", "json": {"name": "B", "password": "{password_b}"}, "save": {"SAME": "json:result.keys.0"}, "look": True},
                    {"path": "/login", "method": "POST", "headers": {"X-Note": "it is ${SAME}"}, "json": {"name": "A", "password": "wrong"}, "look": True}]
        (self.root / "requests.json").write_text(json.dumps({"mark": "MARK", "values": values, "requests": requests}))
        done = subprocess.run([sys.executable, str(KIT / "start.py"), "--ask"], env={**self.environment(), "BUGHUNTER_REQUESTS": str(self.root / "requests.json")}, capture_output=True, text=True, timeout=30)
        found = [json.loads(line[4:]) for line in done.stdout.splitlines() if line.startswith("MARK")]
        self.assertEqual([item["mark"] for item in found], [False, True, False, True, False, False, False], done.stdout + done.stderr)
        self.assertEqual([item["carries"] for item in found[1:4]], [["SID_B", "TOKEN_B"], ["SID_A", "TOKEN_A"], []])
        self.assertEqual(found[6]["carries"], ["SAME"])

    def test_a_token_is_signed_with_the_shipped_key_and_with_another_one(self):
        def read(token):
            head, body, signature = token.split(".")
            text = lambda part: base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
            good = hmac.compare_digest(text(signature), hmac.digest(b"please-change-me", f"{head}.{body}".encode(), "sha384"))
            return json.loads(text(head)), json.loads(text(body)), good
        values = {"mark": "bh0123456789abcdef", "number": 482130, "key": {"value": "please-change-me", "algorithm": "HS384", "claims": {"sub": "${NEW}", "of": "${SID_B}", "type": "access"}}}
        requests = [{"path": "/notes", "headers": {"X-Key": "${TOKEN_B}"}, "json": {"text": "{mark}"}, "save": {"NEW": "json:id"}, "look": True},
                    {"path": "/echo", "headers": {"X-Sent": "{token}"}, "look": True}, {"path": "/echo", "headers": {"X-Sent": "{wrong_token}"}, "look": True}]
        for given in (values, {"mark": values["mark"], "number": 1}):
            (self.root / "requests.json").write_text(json.dumps({"mark": "MARK", "values": given, "requests": requests}))
            done = subprocess.run([sys.executable, str(KIT / "start.py"), "--ask"], env={**self.environment(), "BUGHUNTER_REQUESTS": str(self.root / "requests.json")}, capture_output=True, text=True, timeout=30)
            found = [json.loads(line[4:]) for line in done.stdout.splitlines() if line.startswith("MARK")]
            sent = [dict(json.loads(item["body"])["headers"])["X-Sent"] for item in found[1:]]
            if given is not values:
                self.assertEqual(sent, ["{token}", "{wrong_token}"])  # Without a key these are ordinary text.
                continue
            (head, claims, good), (_, same, wrong) = map(read, sent)
            self.assertEqual((head["alg"], claims["sub"], claims["type"], good, wrong), ("HS384", 3, "access", True, False), done.stdout + done.stderr)
            self.assertEqual({name for name in claims if claims[name] != same[name]} - {"iat", "nbf", "exp"}, set())
            self.assertTrue(claims["iat"] <= time.time() < claims["exp"])
            self.assertEqual([item["carries"] for item in found[1:]], [["COOKIE_B", "SID_B", "TOKEN_B"]] * 2 if "COOKIE_B" in found[1]["carries"] else [["SID_B", "TOKEN_B"]] * 2)  # A random value inside a token still counts.

    def test_a_proof_sees_what_the_server_did(self):
        values = {"mark": "bh0123456789abcdef", "number": 482130, "number2": 731906, "kept": "5e" * 16, "outside_file": str(self.root / "o/outside"), "made_file": str(self.root / "o/made")}
        run = {"method": "POST", "path": "/run", "look": True}
        requests = [{"path": "/read?name=none", "look": True}, {"path": "/read?name={outside_file}.png", "look": True}, {"path": "/echo?name={outside_file}", "look": True},
                    {**run, "json": {"code": "'{number}*{number2}'"}}, {**run, "json": {"code": "{number}*{number2}"}}, {**run, "json": {"packed": "{b64:{number}*{number2}:b64}"}},
                    {**run, "json": {"code": "open('{made_file}', 'w').write('{mark}')"}}, {**run, "json": {"code": "open('{made_file}', 'w').write(str({number}*{number2}))"}}]
        (self.root / "requests.json").write_text(json.dumps({"mark": "MARK", "values": values, "requests": requests}))
        done = subprocess.run([sys.executable, str(KIT / "start.py"), "--ask"], env={**self.environment(), "BUGHUNTER_REQUESTS": str(self.root / "requests.json")}, capture_output=True, text=True, timeout=30)
        found = [json.loads(line[4:]) for line in done.stdout.splitlines() if line.startswith("MARK")]
        seen = [[name for name in ("kept", "result", "made", "made_mark", "made_result") if item.get(name)] for item in found]
        self.assertEqual(seen, [[], ["kept"], [], [], ["result"], ["result"], ["made", "made_mark"], ["made", "made_result"]], done.stdout + done.stderr)

    def test_a_proof_sees_that_the_server_opened_an_address(self):
        values = {"mark": "bh0123456789abcdef", "number": 482130, "inside_text": "7a" * 16}
        step = {"method": "POST", "path": "/open", "look": True}
        requests = [{**step, "path": "/echo", "json": {"url": "http://127.0.0.1:{inside_port}/"}}, {**step, "json": {"url": f"http://127.0.0.1:{self.config['port']}/health"}},
                    {**step, "json": {"url": "http://127.0.0.1:{inside_port}/x"}}, {"path": "/health", "look": True}]
        (self.root / "requests.json").write_text(json.dumps({"mark": "MARK", "values": values, "requests": requests}))
        done = subprocess.run([sys.executable, str(KIT / "start.py"), "--ask"], env={**self.environment(), "BUGHUNTER_REQUESTS": str(self.root / "requests.json")}, capture_output=True, text=True, timeout=30)
        found = [json.loads(line[4:]) for line in done.stdout.splitlines() if line.startswith("MARK")]
        self.assertEqual([(item["reached"], item["inside"]) for item in found], [(False, False), (False, False), (True, True), (True, False)], done.stdout + done.stderr)

    def only(self, app):
        """In a copy only the app runs. Here other programs do too, and they must not count."""
        return lambda: sum(map(int, Path(f"/proc/{app.pid}/stat").read_text().rsplit(")", 1)[1].split()[11:15])) / os.sysconf("SC_CLK_TCK")

    def test_a_request_that_never_ends_is_watched_and_left(self):
        app = subprocess.Popen(self.config["start"], cwd=self.root)
        self.addCleanup(lambda: (app.kill(), app.wait()))
        for _ in range(100):
            try:
                kit.send(self.config["port"], {"path": "/health"}, {})
                break
            except OSError:
                time.sleep(0.05)
        step = {"method": "POST", "path": "/repeat", "json": {"count": 3}, "busy": True}
        with mock.patch.object(kit, "BUSY_SECONDS", 4), mock.patch.object(kit, "work", self.only(app)):
            (status, _, body), busy = kit.watch(self.config["port"], step, {}, "/health")
            self.assertEqual((status, body, busy["others"]), (200, '{"done": 3}', None))
            (status, _, body), busy = kit.watch(self.config["port"], {**step, "json": {"count": -1}}, {}, "/health")
        self.assertEqual((status, body), (0, ""))
        self.assertGreaterEqual(busy["seconds"], 4)
        self.assertGreater(busy["work"], 1)
        self.assertIn(busy["others"], (True, False))

    def test_work_after_the_answer_counts_when_the_app_has_workers(self):
        app = subprocess.Popen(self.config["start"], cwd=self.root)
        self.addCleanup(lambda: (app.kill(), app.wait()))
        for _ in range(100):
            try:
                kit.send(self.config["port"], {"path": "/health"}, {})
                break
            except OSError:
                time.sleep(0.05)
        step = {"method": "POST", "path": "/later", "json": {"seconds": 2.5}, "busy": True}
        with mock.patch.object(kit, "PICKUP_SECONDS", 1), mock.patch.object(kit, "work", self.only(app)):
            (status, _, _), busy = kit.watch(self.config["port"], step, {}, "/health", [app])
            self.assertEqual(status, 202)
            self.assertGreater(busy["later"], 2)
            self.assertGreaterEqual(busy["work"], busy["later"])
            (_, _, _), busy = kit.watch(self.config["port"], {**step, "json": {"seconds": 0}}, {}, "/health", [app])
            self.assertLess(busy["later"], 1)
            (_, _, _), busy = kit.watch(self.config["port"], step, {}, "/health")
            self.assertNotIn("later", busy)

    def test_a_harmless_request_that_was_slow_once_is_measured_again(self):
        slow, quick, broken = ((200, [], "slow"), {"work": 5.3}), ((204, [], "quick"), {"work": 0.1}), ((500, [], "no"), {"work": 0.1})
        for busy, answers, kept in (("warm", [slow, quick], 0.1), ("warm", [slow, slow], 5.3), ("warm", [slow, broken], 5.3), ("warm", [quick], 0.1), (True, [slow], 5.3)):
            out = io.StringIO()
            with self.subTest(busy=busy, answers=answers), mock.patch.object(kit, "watch", side_effect=answers) as watched, contextlib.redirect_stdout(out):
                kit.ask(1, {"mark": "MARK", "requests": [{"path": "/", "busy": busy}]}, {})
                self.assertEqual((json.loads(out.getvalue().split("MARK")[1])["busy"]["work"], watched.call_count), (kept, len(answers)))

    def test_only_a_live_tag_counts(self):
        tag = "<img src=x onerror=alert('bh1')>"
        for page, live in ((tag, True), (f"<p>{tag}</p>", True), (f"<textarea>{tag}</textarea>", False), (f"<textarea></textarea>{tag}", True), (f"<script>x = \"{tag}\"</script>", False),
                           (f"<title/>{tag}</title>", False), (tag.replace("<", "&lt;"), False), (f"<!-- {tag} -->", False), (f'<a title="{tag}">x</a>', False), (f'<a title=""{tag}>', False)):
            with self.subTest(page):
                self.assertEqual(kit.look({"path": "/"}, [("Content-Type", "text/html")], page, {"mark": "bh1", "number": 1})["tag"], live)
        self.assertFalse(kit.look({"path": "/"}, [("Content-Type", "application/json")], tag, {"mark": "bh1", "number": 1})["tag"])

    def test_uploads_are_real_files(self):
        import email
        import io
        import xml.etree.ElementTree
        import zipfile
        body, kind = kit.multipart({"token": "t"}, {"f": {"filename": "a.xlsx", "rows": [["name", "a & b"], ["<x>", 5]]}, "g": {"filename": "b.zip", "zip": {"in/a.json": "{}"}}, "h": {"filename": "c.csv", "text": "é"}})
        parts = email.message_from_bytes(b"Content-Type: " + kind.encode() + b"\r\n\r\n" + body).get_payload()
        self.assertEqual([part.get_filename() for part in parts], [None, "a.xlsx", "b.zip", "c.csv"])
        with zipfile.ZipFile(io.BytesIO(parts[1].get_payload(decode=True))) as book:
            trees = {name: xml.etree.ElementTree.fromstring(book.read(name)) for name in book.namelist()}
        self.assertEqual([cell.text for cell in trees["xl/worksheets/sheet1.xml"].iter() if cell.tag.endswith("}t")], ["name", "a & b", "<x>", "5"])
        self.assertEqual(zipfile.ZipFile(io.BytesIO(parts[2].get_payload(decode=True))).read("in/a.json"), b"{}")
        self.assertEqual(kit.fill({"zip": {"in/${LINK}": "{mark}", "{number}": 1}}, {"LINK": "x.pdf", "mark": "m", "number": 7}), {"zip": {"in/x.pdf": "m", "7": 1}})
        self.assertEqual(parts[3].get_payload(decode=True).decode(), "é")

    def test_the_hunter_gets_its_own_login_and_never_the_other_one(self):
        self.serve()
        secret = secrets.token_hex(32)
        self.assertEqual(self.seed(secret), 0)
        self.assertEqual(self.ask("/notes/1", X_Key="TOKEN_A"), (200, {"text": "mine"}))
        self.assertEqual(self.ask("/notes/1?key=TOKEN_A")[0], 200)  # The token holds +/=, so this only works when it is encoded.
        self.assertEqual(self.ask("/notes/2", X_Key="TOKEN_A")[0], 403)
        self.assertEqual(self.ask("/notes/NOTE_B", X_Key="TOKEN_A")[0], 403)  # Its ID is known, but not its login.
        self.assertEqual(self.ask("/notes/2", X_Key="TOKEN_B")[0], 401)
        self.assertEqual(self.ask("/notes/1")[0], 401)

    def test_the_secret_is_planted_once(self):
        self.serve()
        self.assertEqual([self.seed("bad"), self.seed("a" * 64), self.seed("b" * 64)], [64, 0, 65])

    def test_requests_pass_through_unchanged_except_for_the_login(self):
        self.serve()
        status, seen = self.ask("/echo?q=%2e%2e%2Fa//b", "POST", b'{"t": "TOKEN_A", "u": "TOKEN_B"}', X_Odd="a:b", Content_Type="application/json")
        self.assertEqual((status, seen["path"]), (200, "/echo?q=%2e%2e%2Fa//b"))
        body, headers = json.loads(seen["body"]), dict(seen["headers"])
        self.assertTrue(body["t"].endswith("+/="))
        self.assertEqual((body["u"], headers["X-Odd"], headers["Content-Length"]), ("TOKEN_B", "a:b", str(len(seen["body"]))))
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as raw:
            raw.sendall(b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
            self.assertTrue(raw.recv(100).startswith(b"HTTP/1.1 400"))


if __name__ == "__main__":
    unittest.main()

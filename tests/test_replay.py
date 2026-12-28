"""The replay against a small app with bugs that were put there on purpose. No containers, no network and no model."""
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "setup"), str(ROOT / "tests")]
import combine
import replay
from test_kit import KIT, free_port

APP = '''
import hashlib, itertools, json, secrets, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
users, tokens, items, count, SAFE = {}, {}, {}, itertools.count(1), sys.argv[2] == "safe"
class App(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def answer(self, status, body):
        data = json.dumps(body).encode(); self.send_response(status)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def handle_all(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)); body = json.loads(raw) if raw else {}
        path, method = urlsplit(self.path).path, self.command
        if path == "/health": return self.answer(200, {})
        if path == "/join": users[body["name"]] = body["password"]; return self.answer(201, {})
        if path == "/login":
            if users.get(body["name"]) != body["password"]: return self.answer(401, {})
            token = secrets.token_hex(12); tokens[token] = body["name"]; return self.answer(200, {"token": token})
        if path == "/titles": return self.answer(200, [i["text"] for i in items.values() if i["public"] or not SAFE])  # BUG 1: a visitor sees private texts.
        key = self.headers.get("X-Key"); me = tokens.get(key)
        if not me: return self.answer(401, {})
        if path == "/clock": return self.answer(200, {"tick": next(count)})
        if path == "/form": return self.answer(200, {"script": "send('" + hashlib.sha256(str(time.time_ns()).encode()).hexdigest() + "')"})  # A new token each time.
        if path == "/key/new": tokens.pop(key); return self.answer(200, {"token": "shown once"})
        if path == "/feed": return self.answer(200, [i["text"] for i in items.values() if i["done"] and (i["owner"] == me or not SAFE)])  # BUG 6: what is finished shows up for everybody signed in.
        if path == "/broken": return self.answer(400, {})
        if path == "/logout":
            if SAFE: tokens.pop(key)  # BUG 4: the sign-in keeps working.
            return self.answer(200, {})
        if path == "/logout-everywhere": tokens.pop(key); return self.answer(200, {})
        if path == "/items" and method == "GET": return self.answer(200, [i for i in items.values() if me in (i["owner"], *i["with"])])
        if path == "/items":
            number = len(items) + 1; items[number] = {"id": number, "owner": me, "text": body["text"], "notes": [], "links": [], "with": [], "done": False, "public": bool(body.get("public"))}
            return self.answer(201, {"id": number})
        parts = path.strip("/").split("/"); item = items.get(int(parts[1])) if len(parts) > 1 and parts[1].isdigit() else None
        if not item: return self.answer(404, {})
        if parts[0] == "copy" and (item["public"] or item["owner"] == me or not SAFE): return self.answer(200, item)  # BUG 2: anybody signed in reads it.
        if parts[2:] == ["notes"] and not SAFE: item["notes"].append(body["text"]); return self.answer(201, {})  # BUG 3: anybody signed in adds to it.
        if method == "GET" and me in item["with"]: return self.answer(200, item)
        if item["owner"] != me: return self.answer(403, {})
        if parts[2:] == ["share"]: item["with"].append(body["name"]); return self.answer(201, {})
        if parts[2:] == ["notes"]: item["notes"].append(body["text"]); return self.answer(201, {})
        if parts[2:] == ["finish"]: item["done"] = True; return self.answer(201, {})
        if parts[2:] == ["links"]:
            other = items.get(body["to"])
            if not other or SAFE and other["owner"] != me: return self.answer(403, {})
            item["links"].append(other["text"]); return self.answer(201, {})  # BUG 5: only the first ID is checked.
        if method == "DELETE": del items[item["id"]]; return self.answer(200, {})
        if method == "PATCH": item["text"] = body["text"]
        return self.answer(200, item)
    do_GET = do_POST = do_PATCH = do_DELETE = handle_all
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), App).serve_forever()
'''


def login(who):
    password = "{password_%s}" % who.lower()
    return [{"path": "/join", "json": {"name": "user" + who, "password": password}, "status": 201}, {"path": "/login", "json": {"name": "user" + who, "password": password}, "save": {"TOKEN_" + who: "json:token"}}]


def key(who):
    return {"X-Key": "${TOKEN_%s}" % who}


STEPS = [{"method": "POST", "path": "/key/new"}, {"path": "/form"}, {"method": "POST", "path": "/items", "json": {"text": "{text}"}, "save": {"ITEM_OWNER": "json:id"}}, {"method": "POST", "path": "/items", "json": {"text": "{text}"}, "save": {"SECOND_OWNER": "json:id"}},
         {"method": "POST", "path": "/items", "json": {"text": "{text}", "public": True}, "save": {"ITEM_PUBLIC_OWNER": "json:id"}},
         {"path": "/items"}, {"path": "/items/${ITEM_OWNER}"}, {"path": "/copy/${ITEM_OWNER}"}, {"path": "/copy/${ITEM_PUBLIC_OWNER}"}, {"path": "/titles"}, {"path": "/titles?sort=new"}, {"path": "/feed"}, {"path": "/clock"}, {"path": "/broken"},
         {"method": "PATCH", "path": "/items/${ITEM_OWNER}", "json": {"text": "{text}"}}, {"method": "POST", "path": "/items/${ITEM_OWNER}/notes", "json": {"text": "{text}"}},
         {"method": "POST", "path": "/items/${ITEM_OWNER}/share", "json": {"name": "userA"}}, {"path": "/items?page=1"}, {"method": "POST", "path": "/items/${SECOND_OWNER}/finish"},
         {"method": "POST", "path": "/items/${ITEM_OWNER}/links", "json": {"to": "${SECOND_OWNER}"}}, {"method": "DELETE", "path": "/items/${SECOND_OWNER}", "last": True}]
ENDINGS = [{"name": name, "route": 4, "sign_in": [{"method": "POST", "path": "/join", "json": {"name": "userE", "password": "Ending-pass-1"}}, {"method": "POST", "path": "/login", "json": {"name": "userE", "password": "Ending-pass-1"}, "save": {"TOKEN_E": "json:token"}}],
            "still": {"path": "/items", "headers": key("E")}, "end": [{"method": "POST", "path": name, "headers": key("E")}]} for name in ("/logout", "/logout-everywhere")]
LISTING = {"logins": {"key": {"X-Key": "${TOKEN_ME}"}}, "steps": [{"method": "GET", "route": 1 + n % 3, "login": "key", **step} for n, step in enumerate(STEPS)], "endings": ENDINGS + [{"name": "nonsense"}],
           "addresses": [{"method": "GET", "path": "/x", "file": "app.py", "line": n, "code": f"line {n}"} for n in (3, 5, 8)]}


class ReplayTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name in ("SOON", "LATER"):  # This app does everything before it answers.
            change = mock.patch.object(replay, name, 0.01)
            change.start()
            self.addCleanup(change.stop)
        self.root, self.asked = Path(folder.name), []
        (self.root / "app.py").write_text(APP)
        self.accounts = {"start": [sys.executable, "app.py", "PORT", "buggy"], "directory": str(self.root), "ready": "/health", "steps": [*login("A"), *login("B"), {"path": "/items", "headers": key("A")}], "hunter": ["TOKEN_A"], "other": ["TOKEN_B"],
                         "plant": [{"path": "/items", "headers": key("B"), "json": {"text": "{secret}"}, "save": {"SECRET_ITEM": "json:id"}}],
                         "checks": [{"path": "/items/${SECRET_ITEM}", "headers": key("B"), "secret": True}, {"path": "/items/${SECRET_ITEM}", "headers": key("A"), "status": 403, "secret": False}]}

    def answers(self, accounts, requests, **options):
        """The real starter of a test copy, without the container around it."""
        self.asked.append(len(requests))
        self.assertTrue(options["compare"])
        port, mark = free_port(), secrets.token_hex(12)
        (self.root / "accounts.json").write_text(json.dumps({**accounts, "port": port, "start": [str(port) if part == "PORT" else part for part in accounts["start"]]}))
        (self.root / "requests.json").write_text(json.dumps({"mark": mark, "requests": requests, "compare": True}))
        done = subprocess.run([sys.executable, str(KIT / "start.py"), "--ask"], capture_output=True, text=True, timeout=50,
                              env={**os.environ, "BUGHUNTER_ACCOUNTS": str(self.root / "accounts.json"), "BUGHUNTER_REQUESTS": str(self.root / "requests.json"), "BUGHUNTER_READY_SECONDS": "10"})
        found = [line[len(mark):] for line in done.stdout.splitlines() if line.startswith(mark)]
        return {"ok": len(found) == len(requests), "text": "\n".join(found) if len(found) == len(requests) else done.stderr[-1500:] or "stopped"}

    def go(self, listing=LISTING, answers=None):
        tried = replay.Replay(self.accounts, listing, answers or self.answers)
        with mock.patch("builtins.print"):
            hits, counts = tried.run()
        return tried, {(hit["kind"], hit["who"], tried.title(hit["step"])) if "step" in hit else (hit["kind"], tried.endings[hit["number"]]["name"]): hit for hit in hits}, counts

    def test_it_finds_what_was_put_there_and_nothing_else(self):
        tried, hits, counts = self.go()
        self.assertEqual(set(hits), {("ended", "/logout"), ("sees", "visitor", "GET /titles"), ("sees", "A", "GET /copy/{ITEM}"), ("changes", "A", "POST /items/{ITEM}/notes"), ("sees", "A", "GET /items"), ("sees", "A", "GET /feed")})
        self.assertEqual([tried.title(page) for page in hits[("sees", "visitor", "GET /titles")]["also"]], ["GET /titles?sort=new"])  # Two pages, one finding.
        mixed = hits[("sees", "A", "GET /items")]  # User A's own list, after a link to one of B's. Two pages show it, and it counts once.
        self.assertEqual((mixed["own"], mixed["only"]), (True, "SECOND"))
        self.assertTrue(all(hit.get("shown", True) for hit in hits.values()), hits)
        self.assertEqual((counts["asked"], counts["worked"], counts["lost"], counts["failed"]), (18, 17, 0, [("GET /broken", 400)]))
        self.assertEqual(counts["shares"], ["POST /items/{ITEM}/share"])  # What user A sees after that is no leak.
        self.assertEqual(counts["breaks"], ["POST /key/new"])  # All the others need the sign-in that this one ends.
        for name, most in ((("sees", "visitor", "GET /titles"), 3), (("sees", "A", "GET /copy/{ITEM}"), 6), (("changes", "A", "POST /items/{ITEM}/notes"), 7)):
            self.assertLessEqual(len(hits[name]["requests"]), most, name)  # Only what it takes, so that somebody can read it.
        self.assertEqual([request.get("wait") for request in hits[("changes", "A", "POST /items/{ITEM}/notes")]["requests"]][-4:], [0.01, 0.01, None, 0.01])  # The look without a change waits just as long.
        self.assertEqual([request["as"] for request in hits[("sees", "visitor", "GET /titles")]["requests"]][-1], "visitor")
        self.assertNotIn("X-Key", hits[("sees", "visitor", "GET /titles")]["requests"][-1]["headers"])

    def test_a_careful_app_gives_nothing(self):
        self.accounts["start"][-1] = "safe"
        _, hits, counts = self.go()
        self.assertEqual((hits, counts["worked"], counts["lost"]), ({}, 17, 0))

    def test_findings_fit_the_list(self):
        tried, hits, _ = self.go()
        found = [tried.finding(hit, number, "cheap") for number, hit in enumerate(hits.values(), 1)]
        folder = self.root / "one"
        folder.mkdir()
        (folder / "findings.json").write_text(json.dumps({"target": {"repo": "r", "commit": "c"}, "findings": found}))
        data = combine.combine([folder])
        self.assertEqual(len(data["findings"]), 6)  # Also when one line of code holds several of the addresses.
        self.assertIn("Seen on a running copy", combine.render(data))
        by = {f["entry_point"]: f for f in found}
        self.assertEqual((by["GET /titles"]["type"], by["GET /titles"]["attacker_needs"], by["POST /items/{ITEM}/notes"]["type"], by["POST /logout"]["type"]), ("idor", "Nothing, not even an account", "data_change", "login"))
        self.assertEqual(by["POST /logout"]["trace"], [])  # The list has no address with this number.
        self.assertIn("except for SECOND", by["GET /items"]["impact"])
        reader = {**by["GET /titles"], "id": "titles", "title": "Titles leak", "confidence": "high", "severity": "high"}
        del reader["replay"]
        (self.root / "two").mkdir()
        (self.root / "two/findings.json").write_text(json.dumps({"target": {"repo": "r", "commit": "c"}, "findings": [reader]}))
        both = next(f for f in combine.combine([folder, self.root / "two"])["findings"] if f["id"] == "titles")
        self.assertEqual(both["replay"], by["GET /titles"]["replay"])  # The reader described it best, and the requests stay with it.

    def test_the_setup_knows_the_sign_in_when_the_model_does_not(self):
        _, hits, _ = self.go({**LISTING, "logins": {}, "endings": []})
        self.assertEqual(len(hits), 5)

    def test_a_visitor_has_no_sign_in_anywhere(self):
        tried = replay.Replay(self.accounts, {"logins": {}, "steps": [{"method": "POST", "path": "/things/${THING_OWNER}?key=${TOKEN_ME}", "json": {"csrf": "${CSRF_ME}"}, "headers": {"X-Other": "${TOKEN_ME}", "Cookie": "c=1", "X-Kind": "1"}, "login": "unknown"}]})
        self.assertEqual(tried.made(0, "B", None, "X"), {"method": "POST", "path": "/things/${THING_B}?key=none", "json": {"csrf": "${CSRF_A}"}, "headers": {"X-Other": "none", "X-Kind": "1"}})
        self.assertEqual(tried.made(0, "B", "A", "X")["headers"], {"X-Other": "${TOKEN_A}", "Cookie": "c=1", "X-Kind": "1", "X-Key": "${TOKEN_A}"})
        self.assertEqual(replay.sign_in({"checks": [{"path": "/x?key=${TOKEN_B}", "secret": True}]}), {})

    def test_everybody_uses_their_own_password(self):
        tried = replay.Replay(self.accounts, {"logins": {}, "steps": [{"method": "DELETE", "path": "/users/${USER_OWNER}", "json": {"password": "{password_me}"}}]})
        self.assertEqual([tried.made(0, "B", actor, "X")["json"]["password"] for actor in ("B", "A", None)], ["{password_b}", "{password_a}", "none"])

    def test_an_id_from_a_list_needs_what_was_created_before(self):
        steps = [{"method": "POST", "path": "/games", "json": {"name": "{text}"}}, {"method": "GET", "path": "/clock"}, {"method": "GET", "path": "/games", "save": {"GAME_OWNER": "json:0.id"}}, {"method": "POST", "path": "/games/${GAME_OWNER}/rounds"},
                 {"method": "PUT", "path": "/games/${GAME_OWNER}"}, {"method": "GET", "path": "/games/${GAME_OWNER}", "save": {"ROUND_OWNER": "json:rounds.0"}}, {"method": "POST", "path": "/games/${GAME_OWNER}/end", "last": True}]
        tried = replay.Replay(self.accounts, {"logins": {"key": {}}, "steps": steps})
        self.assertEqual(sorted(tried.needs([{"path": "/rounds/${ROUND_B}"}])), [("B", 0), ("B", 2), ("B", 3), ("B", 5)])
        self.assertEqual([name for name, _ in tried.order(tried.needs([{"path": "/${GAME_A}/${GAME_B}"}]))], [("B", 0), ("B", 2), ("A", 0), ("A", 2)])

    def test_what_does_not_show_again_is_dropped(self):
        def first(most):
            def answers(accounts, requests, **options):  # The marks are only there in copies with at least this many requests.
                result = self.answers(accounts, requests, **options)
                return result if len(requests) >= most else {**result, "text": re.sub(r'"marks": \[[^]]*\]', '"marks": []', result["text"])}
            return answers
        few = {**LISTING, "steps": [step for step in LISTING["steps"] if step["path"] in ("/items", "/titles")], "endings": []}
        tried, hits, counts = self.go(few, first(9))
        hit = hits[("sees", "visitor", "GET /titles")]
        self.assertEqual((hit["after_all"], len(hit["requests"]), len(hit["statuses"]), counts["not_repeated"]), (True, 1, 1, 0))
        finding = tried.finding(hit, 1, "cheap")
        self.assertEqual(finding["confidence"], "low")
        self.assertIn("takes more", finding["replay"]["shown"])
        self.asked.clear()
        _, hits, counts = self.go(few, first(14))
        self.assertEqual((hits, counts["not_repeated"]), ({}, 1))

    def test_a_big_app_gets_more_copies_and_fewer_pages(self):
        with mock.patch.object(replay, "MAX_SENT", 16), mock.patch.object(replay, "MANY_COPIES", 1), mock.patch.object(replay, "FEW_PAGES", 2):
            tried, hits, counts = self.go({**LISTING, "endings": []})
        self.assertEqual((tried.most, counts["lost"]), (2, 0))
        self.assertGreater(counts["copies"], 9)
        self.assertEqual(len(hits), 5)  # The pages about the same record come first, so nothing is lost here.

    def test_a_copy_that_stops_costs_only_its_own_requests(self):
        def stops(accounts, requests, **options):
            return {"ok": False, "text": "The copy stopped"} if len(self.asked) == number and not self.asked.append(0) else self.answers(accounts, requests, **options)
        number = 5  # The second look for sharing.
        self.assertEqual(len(self.go({**LISTING, "endings": []}, stops)[1]), 5)
        self.asked.clear()
        number = 6  # The first part of the changes.
        _, hits, counts = self.go({**LISTING, "endings": []}, stops)
        self.assertGreater(counts["lost"], 0)
        self.assertIn(("sees", "visitor", "GET /titles"), hits)
        with self.assertRaises(replay.ReplayError):
            self.go(answers=lambda *_, **__: {"ok": False, "text": "no answer"})


class CommandTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root, self.wrote = Path(folder.name), []
        (self.root / "copy").mkdir()
        (self.root / "copy/snapshot.json").write_text('{"repo": "r", "commit": "c", "files": 3}')
        self.out = self.root / "runs/hunts/shop-read-replay"

        def write_list(*_):
            self.wrote.append(1)
            return {**LISTING, "forgotten": ["2 (GET)"]}, {"finished": True, "error": None, "usd": 0.03, "model": "cheap"}
        self.build = mock.Mock()
        for change in (mock.patch.object(replay.auto_setup, "ROOT", self.root), mock.patch.object(replay.second_opinion, "about", lambda app: ({"checks": []}, {})), mock.patch.object(replay, "write_list", write_list), mock.patch.object(replay.auto_setup, "copy_kit"),
                       mock.patch.object(replay.build_app, "build", self.build), mock.patch.object(replay.sys, "argv", ["replay.py", str(self.root / "copy"), "shop"])):
            change.start()
            self.addCleanup(change.stop)

    def go(self, run):
        with mock.patch.object(replay.Replay, "run", run), mock.patch("builtins.print") as said:
            return replay.main(), " ".join(str(call.args[0]) for call in said.call_args_list if call.args)

    def test_the_list_is_paid_for_once(self):
        def stops(_):
            raise replay.ReplayError("The copy stopped")
        code, said = self.go(stops)
        self.assertEqual((code, (self.out / "findings.json").exists()), (3, False))
        self.assertIn("The copy stopped", said)
        counts = {"asked": 9, "worked": 8, "tried": 20, "lost": 2, "left_out": []}
        code, said = self.go(lambda _: ([{"kind": "ended", "number": 0, "requests": [], "statuses": []}], counts))
        self.assertEqual((code, len(self.wrote), self.build.call_count), (0, 1, 2))
        self.assertIn("8 of 9 ordinary requests worked, 18 tried as somebody else. 1 stood out. $0.03", said)
        self.assertEqual(json.loads((self.out / "findings.json").read_text())["target"], {"repo": "r", "commit": "c"})
        self.assertEqual(json.loads((self.out / "run.json").read_text())["forgotten"], ["2 (GET)"])


if __name__ == "__main__":
    unittest.main()

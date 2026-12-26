"""The code that decides whether requests prove a bug. No containers and no model."""
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "setup")]
import confirm
import second_opinion

ACCOUNTS = {"other": ["TOKEN_B"], "steps": [{"path": "/login", "save": {"TOKEN_A": "json:t"}}, {"path": "/login", "save": {"TOKEN_B": "json:t", "NOTE_B": "json:id", "FILE_B": "json:file"}}], "plant": []}


def key(who):
    return {"X-Key": "${TOKEN_%s}" % who}


READ = {"kind": "read", "attacker": "a", "needs": {}, "steps": [
    {"as": "b", "method": "POST", "path": "/notes", "headers": key("B"), "json": {"text": "{mark}"}},
    {"as": "a", "path": "/notes/${NOTE_B}", "headers": key("A"), "control": True, "expect": "refused"},
    {"as": "a", "path": "/search?id=${NOTE_B}", "headers": key("A"), "decides": True, "expect": "shows"},
    {"as": "b", "path": "/notes/${NOTE_B}", "headers": key("B"), "expect": "shows"}]}
WRITE = {"kind": "write", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "b", "path": "/list", "headers": key("B"), "expect": "hides"},
    {"as": "visitor", "path": "/list", "control": True, "expect": "refused"},
    {"as": "visitor", "method": "POST", "path": "/import", "files": {"f": {"filename": "a.csv", "text": "{mark}"}}},
    {"as": "b", "path": "/list", "headers": key("B"), "decides": True, "expect": "shows"}]}
ENDED = {"kind": "ended", "attacker": "c", "needs": {}, "steps": [
    {"as": "c", "path": "/login", "json": {"password": "{password_a}"}, "save": {"OLD_LOGIN": "json:t"}},
    {"as": "a", "path": "/password", "headers": key("A"), "json": {"password": "Changed-1"}, "ends": True},
    {"as": "a", "path": "/notes", "headers": key("A"), "json": {"text": "{mark}"}},
    {"as": "c", "path": "/login", "json": {"password": "{password_a}"}, "save": {"NEW_LOGIN": "cookies"}},
    {"as": "b", "path": "/notes", "headers": key("B"), "control": True, "expect": "hides"},
    {"as": "c", "path": "/notes", "headers": {"X-Key": "${OLD_LOGIN}"}, "decides": True, "expect": "shows"}]}
REDIRECT = {"kind": "redirect", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "a", "path": "/login?next=https%3A%2F%2Fevil.example", "control": True}, {"as": "a", "path": "/login?next=https:///evil.example", "decides": True}]}
MARKUP = {"kind": "markup", "attacker": "a", "needs": {}, "steps": [
    {"as": "a", "path": "/notes", "headers": key("A"), "json": {"text": "<img src=x onerror=alert('{mark}')>"}}, {"as": "b", "path": "/notes", "headers": key("B"), "decides": True}]}

FILE = {"kind": "file_read", "attacker": "a", "needs": {}, "steps": [
    {"as": "a", "path": "/file?name=logo.png", "headers": key("A"), "control": True, "expect": "hides"}, {"as": "a", "path": "/file?name=../..{outside_file}", "headers": key("A"), "decides": True, "expect": "shows"}]}
RUNS = {"kind": "server_runs", "attacker": "a", "needs": {}, "steps": [
    {"as": "a", "method": "POST", "path": "/page", "headers": key("A"), "json": {"text": "hello"}, "control": True, "expect": "hides"},
    {"as": "a", "method": "POST", "path": "/page", "headers": key("A"), "json": {"text": "{{ {number}*{number2} }}"}}, {"as": "b", "path": "/page", "headers": key("B"), "decides": True, "expect": "shows"}]}
WRITES = {"kind": "file_write", "attacker": "a", "needs": {}, "steps": [
    {"as": "a", "method": "POST", "path": "/unpack", "headers": key("A"), "files": {"f": {"filename": "a.zip", "zip": {"a.txt": "x"}}}, "control": True, "expect": "hides"},
    {"as": "a", "method": "POST", "path": "/unpack", "headers": key("A"), "files": {"f": {"filename": "a.zip", "zip": {"../../../..{made_file}": "{mark}"}}}, "decides": True, "expect": "shows"}]}

OPENS = {"kind": "server_opens", "attacker": "a", "needs": {}, "steps": [
    {"as": "a", "method": "POST", "path": "/feed", "headers": key("A"), "json": {"url": "https://example.org/feed"}, "control": True, "expect": "hides"},
    {"as": "a", "method": "POST", "path": "/feed", "headers": key("A"), "json": {"url": "http://127.0.0.1:{inside_port}/"}, "decides": True, "expect": "shows"}]}
HANGS = {"kind": "busy", "attacker": "a", "needs": {}, "steps": [
    {"as": "a", "method": "POST", "path": "/plans/1", "headers": key("A"), "json": {"count": 3}, "control": True},
    {"as": "a", "method": "POST", "path": "/plans/2", "headers": key("A"), "json": {"count": 10 ** 9}, "decides": True}]}


AT_ONCE = {"kind": "at_once", "attacker": "a", "needs": {}, "steps": [
    {"as": "a", "method": "POST", "path": "/redeem", "headers": key("A"), "json": {"code": "ONE", "note": "{mark}"}, "times": 5}, {"as": "a", "path": "/redeemed", "headers": key("A"), "decides": True, "expect": "shows"}]}


def ok(status=200, **more):
    return {"status": status, "headers": [], "mark": False, "tag": False, "carries": [], **more}


GOOD = {
    "read": [ok(carries=["TOKEN_B"]), ok(403, carries=["TOKEN_A"]), ok(mark=True, carries=["TOKEN_A"]), ok(mark=True, carries=["TOKEN_B"])],
    "write": [ok(), ok(302), ok(302), ok(mark=True)],
    "ended": [ok(), ok(), ok(mark=True), ok(), ok(carries=["TOKEN_B"]), ok(mark=True, carries=["OLD_LOGIN"])],
    "redirect": [ok(302, headers=[["Location", "/home"]]), ok(302, headers=[["Location", "https:///evil.example"]])],
    "markup": [ok(), ok(mark=True, tag=True)],
    "file_read": [ok(), ok(kept=True)], "server_runs": [ok(), ok(500), ok(made_result=True)], "file_write": [ok(), ok(made=True, made_mark=True)],
    "server_opens": [ok(502, reached=False), ok(500, reached=True)], "busy": [ok(busy={"seconds": 0.1, "work": 0.1, "others": None}), ok(0, busy={"seconds": 10, "work": 9.8, "others": False})]}


class ConfirmTests(unittest.TestCase):
    def go(self, proof, answers, second=None, visitor=ok(401)):
        runs = [answers, second or answers]
        self.asked = []

        def ask(requests, values):
            self.asked.append((requests, values))
            given = copy.deepcopy(runs[len(self.asked) - 1])
            return {"ok": True, "text": "\n".join(json.dumps(a) for a in given + [visitor] * (len(requests) - len(given)))}
        return confirm.run(proof, ACCOUNTS, ask, second_opinion.new_mark)

    def test_the_deciding_request_cannot_bring_the_mark_itself(self):
        for proof, position in ((WRITE, 3), (MARKUP, 1)):
            with self.subTest(proof["kind"]):
                self.bad("must not send the mark itself", proof, position, headers={**key("B"), "X-Trace": "{mark}"})
                self.bad("must not send the mark itself", proof, position, path="/list?q={number}")

    def test_a_record_number_in_a_header_is_not_a_login(self):
        proof = copy.deepcopy(READ)
        proof["needs"] = {"FILE_B": "printed on a receipt"}
        deciding = next(step for step in proof["steps"] if step.get("decides"))
        deciding["headers"] = {**deciding["headers"], "X-Record": "${FILE_B}"}
        confirm.check(proof, ACCOUNTS)
        for name, who in (("X-Session", deciding), ("X-Record", proof["steps"][0])):  # Where logins go, or sent by its owner.
            other = copy.deepcopy(proof)
            other["steps"][proof["steps"].index(who)]["headers"][name] = "${FILE_B}"
            with self.subTest(name), self.assertRaisesRegex(confirm.ProofError, "somebody else's login: FILE_B"):
                confirm.check(other, ACCOUNTS)

    def test_a_change_that_was_saved_counts_although_the_app_crashed_after_it(self):
        result = self.go(WRITE, self.changed("write", 2, status=500))
        self.assertTrue(result["proven"])
        self.assertIn("answered 500 to the attack, but the change was made", " ".join(result["notes"]))
        for position, more in ((0, {}), (1, {}), (3, {"mark": True})):  # Before it, the control and the deciding request.
            with self.subTest(position):
                self.assertIn("a crash proves nothing", self.go(WRITE, self.changed("write", position, status=500, **more))["reason"])
        both = self.changed("write", 2, status=500)
        both[3] = ok(mark=False)
        self.assertFalse(self.go(WRITE, both)["proven"])

    def bad(self, words, proof, position=None, drop=(), **changes):
        proof = copy.deepcopy(proof)
        target = proof if position is None else proof["steps"][position]
        target.update(changes)
        for name in drop:
            del target[name]
        with self.assertRaisesRegex(confirm.ProofError, words):
            confirm.check(proof, ACCOUNTS)

    def changed(self, kind, position, **changes):
        answers = copy.deepcopy(GOOD[kind])
        answers[position].update(changes)
        return answers

    def test_every_kind_can_be_proven_and_needs_both_copies(self):
        for proof in (READ, WRITE, ENDED, REDIRECT, MARKUP, FILE, RUNS, WRITES):
            with self.subTest(proof["kind"]):
                result = self.go(proof, GOOD[proof["kind"]])
                self.assertTrue(result["proven"], result)
                self.assertNotEqual(self.asked[0][1], self.asked[1][1])
                last = len(GOOD[proof["kind"]]) - 1
                second = self.changed(proof["kind"], last, mark=False, tag=False, headers=[], kept=False, made_mark=False, made_result=False)
                result = self.go(proof, GOOD[proof["kind"]], second)
                self.assertEqual((result["proven"], result["reason"][:6]), (False, "Copy 2"))

    def test_the_attacker_never_uses_what_belongs_to_somebody_else(self):
        result = self.go(READ, self.changed("read", 2, carries=["TOKEN_B"]))
        self.assertIn("TOKEN_B, which belongs to b", result["reason"])
        self.bad("somebody else's login", READ, needs={"TOKEN_B": "stolen"})
        for place, used in (("json:data.access_token", {}), ("json:value", {"Authorization": "Bearer ${BROWSER_DATA}"}), ("cookies", {}), ("json:refresh_token", {})):
            renamed = copy.deepcopy(ENDED)  # The same login under a name that says nothing.
            renamed["steps"][0] = {"as": "a", "path": "/login", "json": {"password": "{password_a}"}, "save": {"BROWSER_DATA": place}}
            renamed["steps"][5]["headers"] = used or {"X-Any": "1"}
            with self.subTest(place):
                self.bad("BROWSER_DATA. Another name for it changes nothing. Let the attacker sign in themselves", renamed, needs={"BROWSER_DATA": "copied from the browser"})
        self.assertIn("FILE_B", self.go(READ, self.changed("read", 2, carries=["FILE_B"]))["reason"])
        result = self.go({**READ, "needs": {"FILE_B": "seen before"}}, self.changed("read", 2, carries=["FILE_B"]))
        self.assertEqual((result["proven"], result["needs"]), (True, {"FILE_B": "seen before"}))
        self.bad("a visitor has no password", WRITE, 2, json={"password": "x"})
        self.bad("somebody else's password", READ, 2, json={"password": "{password_b}"})
        shared = copy.deepcopy(READ)
        shared["steps"][0]["json"]["password"] = "Same-1"
        self.bad("a password that somebody else uses", shared, 2, json={"password": "Same-1"})
        self.bad("An admin is no attacker", READ, attacker="admin")

    def test_a_higher_role_is_somebody_else(self):
        accounts = copy.deepcopy(ACCOUNTS)
        accounts["other"].append("TOKEN_C")
        accounts["steps"].append({"path": "/login", "save": {"TOKEN_C": "json:t"}})
        self.assertEqual([confirm.owner(name, accounts) for name in ("TOKEN_A", "TOKEN_B", "TOKEN_C", "ADMIN_KEY")], ["a", "b", "c", "admin"])
        borrowed, own = copy.deepcopy(READ), copy.deepcopy(READ)
        borrowed["steps"][2]["headers"] = key("C")
        answers = [ok(), ok(403), ok(mark=True, carries=["TOKEN_C"]), ok(mark=True)]
        self.assertIn("TOKEN_C, which belongs to c", confirm.judge(borrowed, 2, answers, accounts)[0])
        own["attacker"] = "c"
        for step in own["steps"][1:3]:
            step.update({"as": "c", "headers": key("C")})
        self.assertEqual(confirm.check(own, accounts), 2)
        self.assertIsNone(confirm.judge(own, 2, answers, accounts)[0])
        self.bad("somebody else's password", READ, 2, json={"password": "{password_c}"})

    def test_a_proof_without_a_fair_comparison_is_refused(self):
        self.bad("must show the attacker being refused", READ, 1, drop=["control"])
        self.bad("must not send the mark", READ, 2, path="/search?q={mark}")
        self.bad("Request 3 sends {mark} or {number}, and both count", READ, 2, path="/search?q={number}")
        self.bad("somebody else must save", READ, 0, json={"text": "fixed"})
        self.bad("exactly one request", READ, 2, drop=["decides"])
        self.bad("must come before the attack", WRITE, 0, path="/other")
        self.bad("must be somebody else's", WRITE, 3, **{"as": "visitor"})
        self.bad("where the app does protect", WRITE, 1, expect="hides")
        self.bad("ask for the same thing", ENDED, 4, path="/other")
        self.bad("ask for the same thing", ENDED, 4, headers={"X-Key": "invalid"})
        self.bad("ask for the same thing", ENDED, 4, **{"as": "c", "headers": {"X-Key": "${NEW_LOGIN}"}})
        self.bad("ask for the same thing", ENDED, 4, **{"as": "a", "headers": key("A")})  # The one who saves the mark.
        same = copy.deepcopy(ENDED)
        same["steps"][4].update({"as": "c", "headers": {"X-Key": "${OLD_LOGIN}"}, "expect": "refused"})
        confirm.check(same, ACCOUNTS)
        self.bad("not a made-up one", READ, 1, headers={"X-Key": "invalid"})
        self.bad("not a made-up one", READ, 1, drop=["headers"])
        self.bad(r'Request 2 sends no login: "as" only says who it is', READ, 1, drop=["headers"])
        signed_in = {**WRITE, "attacker": "a", "steps": [{**step, "as": "a", "headers": key("A")} if step["as"] == "visitor" else step for step in WRITE["steps"]]}
        confirm.check(signed_in, ACCOUNTS)
        self.bad("not a made-up one", signed_in, 1, headers={"X-Key": "invalid", "X-CSRF": "x"})
        self.bad("had before the access ended", ENDED, 5, headers={"X-Key": "${NEW_LOGIN}"})
        self.bad('"ends": true', ENDED, 1, drop=["ends"])
        self.bad("plain address", REDIRECT, 0, path="/login?next=/x")
        self.bad("must send <img", MARKUP, 0, json={"text": "<b>{mark}</b>"})

    def test_the_comparison_is_about_the_same_data(self):
        """A guestbook is public. Being refused somewhere else says nothing about it."""
        self.bad("the very same request", READ, 1, path="/admin")
        self.bad("the very same request", READ, 3, path="/notes/${FILE_B}")
        self.bad("the very same request", READ, 3, drop=["expect"])
        self.bad("about the same thing", WRITE, 1, path="/admin")
        self.bad("about the same thing", WRITE, 1, path="/import?for=staff")
        confirm.check({**WRITE, "steps": [WRITE["steps"][0], {**WRITE["steps"][1], "path": "/import"}, *WRITE["steps"][2:]]}, ACCOUNTS)
        self.bad("come before the attack", {**WRITE, "steps": [{**step, "path": "/notes/${NOTE_B}"} if step["as"] == "b" else step for step in WRITE["steps"]]}, 0, path="/notes/${FILE_B}")
        other = {**ENDED, "steps": [{**step, "path": "/notes/${NOTE_B}"} if step.get("control") or step.get("decides") else step for step in ENDED["steps"]]}
        confirm.check(other, ACCOUNTS)
        self.bad("ask for the same thing", other, 4, path="/notes/${FILE_B}")

    def test_nobody_else_does_the_work_of_the_attacker(self):
        planted = {**WRITE, "steps": [*WRITE["steps"][:3], {"as": "b", "method": "POST", "path": "/list", "headers": key("B"), "json": {"text": "{mark}"}}, WRITE["steps"][3]]}
        self.bad("only the attacker may send the mark", planted)
        self.bad("only the attacker may send the attack", RUNS, 1, **{"as": "b", "headers": key("B")})
        self.bad("is a login of the attacker", MARKUP, 1, headers=key("A"))
        self.bad("the attacker's password", MARKUP, 1, json={"password": "{password_a}"})

    def test_a_login_may_be_in_the_body(self):
        body = [{**step, "json": {**step.get("json", {}), "auth": step["headers"]["X-Key"]}, "headers": {}} for step in READ["steps"]]
        confirm.check({**READ, "steps": body}, ACCOUNTS)
        self.bad("not a made-up one", {**READ, "steps": body}, 1, json={"auth": "invalid"})
        confirm.check({**REDIRECT, "steps": [{"as": "a", "method": "POST", "path": "/go", "json": {"next": place}, **more} for place, more in (("https://evil.example", {"control": True}), ("//evil.example", {"decides": True}))]}, ACCOUNTS)

    def test_a_refusal_is_a_fair_answer_too(self):
        self.assertTrue(self.go(REDIRECT, self.changed("redirect", 0, status=400, headers=[]))["proven"])
        extra = {"as": "a", "method": "POST", "path": "/unpack", "headers": key("A"), "json": {"name": "x"}, "control": True, "expect": "refused"}
        for position in (1, 2):  # The second one comes after the attack, when the file is there.
            steps, answers = [*WRITES["steps"], {**extra, "path": "/last"}], [*GOOD["file_write"], ok(made_mark=True, status=403)]
            if position == 1:
                steps.insert(1, extra)
                answers.insert(1, ok(403))
            with self.subTest(position):
                self.assertTrue(self.go({**WRITES, "steps": steps}, answers)["proven"])

    def test_server_proofs_need_a_real_attack_and_a_harmless_twin(self):
        self.bad("must ask for", FILE, 1, path="/file?name=/etc/passwd")
        self.bad("with harmless input", FILE, 0, drop=["control"])
        self.bad("with harmless input", FILE, 0, method="POST")
        self.bad("not a made-up one", FILE, 0, headers={"X-Key": "invalid"})
        self.bad("both", WRITES, 1, files={"f": {"filename": "{made_file}", "text": "x"}})
        for text in ("{number}*{number2}", "expr {number} '*' {number2}", "$(({number} * {number2}))", "{% widthratio {number} 1 {number2} %}"):
            confirm.check({**RUNS, "steps": [RUNS["steps"][0], {**RUNS["steps"][1], "json": {"text": text}}, RUNS["steps"][2]]}, ACCOUNTS)
        confirm.check({**RUNS, "steps": [RUNS["steps"][0], {**RUNS["steps"][1], "json": None, "path": "/page?q=%7B%7B{number}%2A{number2}%7D%7D"}, RUNS["steps"][2]]}, ACCOUNTS)
        self.bad("for the server to work out", RUNS, 1, json={"price": "{number}", "count": "{number2}"})  # A shop does this too.
        self.bad("may only stand in the sum", RUNS, 1, json={"price": "{number}", "count": "{number2}", "note": "{number}*{number2}"})
        self.assertIn("harmless request must work", self.go(FILE, self.changed("file_read", 0, status=404))["reason"])
        self.assertIn("the file is not in the answer", self.go(FILE, self.changed("file_read", 1, kept=False, mark=True))["reason"])
        self.assertIn("neither in the answer", self.go(RUNS, self.changed("server_runs", 2, made_result=False, mark=True))["reason"])
        self.assertIn("a visitor without an account sees it too", self.go(FILE, GOOD["file_read"], visitor=ok(kept=True))["notes"])

    def test_the_server_must_open_the_address_itself(self):
        result = self.go(OPENS, GOOD["server_opens"])
        self.assertTrue(result["proven"], result["reason"])
        self.assertIn("the attacker does not see what that address answers", result["notes"])
        self.assertIn("the attacker also reads what that address answers", self.go(OPENS, self.changed("server_opens", 1, inside=True))["notes"])
        self.assertIn("did not open the address", self.go(OPENS, self.changed("server_opens", 1, reached=False, inside=True, mark=True))["reason"])
        self.assertFalse(self.go(OPENS, self.changed("server_opens", 0, reached=True))["proven"])
        self.bad("must send an address with", OPENS, 1, json={"url": "http://127.0.0.1:8081/"})
        self.bad("with harmless input", OPENS, 0, drop=["control"])

    def test_only_real_work_from_one_small_request_counts_as_busy(self):
        result = self.go(HANGS, GOOD["busy"])
        self.assertTrue(result["proven"], result["reason"])
        self.assertEqual(result["notes"], ["nobody else got an answer meanwhile", "the server was still busy when we stopped watching"])
        self.assertEqual([step.get("busy") for step in self.asked[0][0]], ["warm", True])
        self.assertTrue(self.go(HANGS, self.changed("busy", 1, status=500, busy={"seconds": 7, "work": 6.9, "others": True}))["proven"])
        for position, change, words in ((1, {"busy": {"seconds": 10, "work": 0.2, "others": False}}, "work for 0.2 seconds"),  # It only waited.
                                        (1, {"status": 200, "busy": None}, "work for 0 seconds"), (0, {"busy": {"seconds": 3, "work": 2.5, "others": True}}, "must work and be quick"),
                                        (0, {"status": 400}, "must work and be quick"), (0, {"status": 0}, "must work and be quick")):
            with self.subTest(change=change):
                result = self.go(HANGS, self.changed("busy", position, **change))
                self.assertFalse(result["proven"])
                self.assertIn(words, result["reason"])
        result = self.go(HANGS, self.changed("busy", 1, status=202, busy={"seconds": 0.1, "work": 9.8, "others": None, "later": 9.7}))
        self.assertTrue(result["proven"])
        self.assertEqual(result["notes"], ["the app answered at once, and a background worker did the work afterwards, so other jobs had to wait"])
        self.bad("a big one is slow everywhere", HANGS, 1, json={"text": "x" * 6000})
        self.bad("harmless values to the same address", HANGS, 0, path="/other/1")
        self.bad("harmless values to the same address", HANGS, 0, method="PUT")
        self.bad("harmless values to the same address", HANGS, 0, path="/plans/2", json={"count": 10 ** 9})
        self.bad("not a made-up one", HANGS, 0, headers={"X-Key": "invalid"})
        self.bad("the last one", HANGS, steps=[*HANGS["steps"], {"as": "b", "path": "/", "headers": key("B")}])

    def test_a_limit_must_hold_one_after_the_other_and_break_twice_at_the_same_moment(self):
        def go(*counts, status=200):
            sent = []

            def ask(requests, values):
                sent.append(requests)
                count = counts[len(sent) - 1]
                each = count if isinstance(count, tuple) else (count,) * 6  # What the page shows after every request, and at the end.
                rows = [answer for n in range(5) for answer in (ok(status), ok(count=each[n]))] if len(sent) == 1 else [ok(status)]
                return {"ok": True, "text": "\n".join(json.dumps(answer) for answer in (*rows, ok(mark=each[-1] > 0, count=each[-1])))}
            return confirm.run(AT_ONCE, ACCOUNTS, ask, second_opinion.new_mark), sent
        result, sent = go(1, 3, 5)
        self.assertTrue(result["proven"], result["reason"])
        self.assertEqual((result["counts"], result["notes"]), ([1, 3, 5], ["5 requests one after the other never left more than 1; at the same moment they left 3, 5"]))
        self.assertEqual([step["path"] for step in sent[0]], ["/redeem", "/redeemed"] * 5 + ["/redeemed"])
        self.assertFalse(any("times" in step or "together" in step for step in sent[0]))
        self.assertEqual([(copy[0]["times"], copy[0]["together"], len(copy)) for copy in sent[1:]], [(5, True, 2)] * 2)
        # A safe page that also repeats the mark in "redeemed: ..." shows two until the next request is refused.
        self.assertIn("on 0 of 3 copies", go((2, 1, 1, 1, 1, 1), 2, 2, 2)[0]["reason"])
        self.assertTrue(go((2, 1, 1, 1, 1, 1), 3, 4)[0]["proven"])
        self.assertTrue(go(1, 1, 2, 2)[0]["proven"])  # Chance decides who comes first.
        for counts, words in (((1, 1, 2, 1), "on 1 of 3 copies"), ((5,), "keeps no limit"), ((0,), "mark is not in the answer"), ((2, 2, 2, 1), "on 0 of 3 copies")):
            with self.subTest(counts=counts):
                result = go(*counts)[0]
                self.assertFalse(result["proven"])
                self.assertIn(words, result["reason"])
        self.assertIn("a crash proves nothing", go(1, status=500)[0]["reason"])
        self.bad('needs "times"', AT_ONCE, 0, drop=["times"])
        self.bad('needs "times"', AT_ONCE, 0, **{"as": "b", "headers": key("B")})
        self.bad("from 2 to 6", AT_ONCE, 0, times=100)
        self.bad("times is for the kind at_once", READ, 0, times=5)
        self.bad("must not send the mark itself", AT_ONCE, 1, path="/redeemed?q={mark}")
        self.bad(r"a page or a list \(GET\)", AT_ONCE, 1, method="POST")
        self.bad("must send {mark}", AT_ONCE, 0, json={"code": "ONE", "note": "{number}"})

    def test_mistakes_are_explained(self):
        self.bad("nothing saved other_name", READ, 2, path="/x/${other_name}")
        self.bad("unknown field body", READ, 2, body="x")
        self.bad("NAME in capitals", READ, 0, save={"small": "json:id"})
        self.bad("seconds up to 5", READ, 2, wait=60)
        self.bad("steps must be a list", READ, steps="x")

    def test_the_answers_decide(self):
        for kind, position, change, words in (
                ("read", 1, {"status": 200}, "expected a refusal"), ("read", 1, {"mark": True}, "it should not be"), ("read", 2, {"status": 500}, "a crash proves nothing"),
                ("read", 0, {"error": "timeout"}, "timeout"), ("read", 0, {"not_saved": "X"}, "X was not in"), ("write", 0, {"mark": True}, "it should not be"),
                ("markup", 1, {"tag": False}, "no live tag"), ("redirect", 0, {"headers": [["Location", "https://evil.example"]]}, "control should be"), ("redirect", 0, {"status": 200}, "control should be"),
                ("redirect", 1, {"headers": [["Location", "/evil.example"]]}, "would stay")):
            with self.subTest(kind=kind, change=change):
                proof = {"read": READ, "write": WRITE, "markup": MARKUP, "redirect": REDIRECT}[kind]
                result = self.go(proof, self.changed(kind, position, **change))
                self.assertFalse(result["proven"])
                self.assertIn(words, result["reason"])

    def test_a_visitor_tries_the_same_request(self):
        self.assertIn("a visitor without an account does not see it", self.go(READ, GOOD["read"])["notes"])
        self.assertNotIn("headers", self.asked[1][0][-1])
        self.assertEqual(len(self.asked[0][0]), 4)
        self.assertIn("a visitor without an account sees it too", self.go(READ, GOOD["read"], visitor=ok(mark=True))["notes"])

    def test_addresses_are_read_as_a_browser_does(self):
        for place, https, http in (("https://evil.example/x", 1, 1), ("https:evil.example", 0, 1), ("http:evil.example", 1, 0), ("https:/evil.example", 0, 1), ("https:///evil.example", 1, 1), ("//evil.example", 1, 1),
                                   ("/\\evil.example", 1, 1), ("\t//evil.example", 1, 1), ("/evil.example", 0, 0), ("evil.example", 0, 0), ("/x?u=https://evil.example", 0, 0), ("javascript:alert(1)", 0, 0), (None, 0, 0)):
            with self.subTest(place):
                self.assertEqual([confirm.leads_to(place, scheme) for scheme in ("https", "http")], ["evil.example" if out else None for out in (https, http)])
        self.assertEqual(confirm.leads_to("https://evil.example@good.example/", "https"), "good.example")

    def test_results_stay_outside_and_can_be_repeated(self):
        proofs = second_opinion.Proofs(ACCOUNTS, lambda accounts, requests, values: {"ok": True, "text": "\n".join(json.dumps(a) for a in (GOOD["read"] + [ok(401)])[:len(requests)])})
        self.assertIn("exactly one", proofs.run({**READ, "steps": READ["steps"][:2]})["refused"])
        self.assertIn("refused", proofs.run({"kind": "read"}))
        result = proofs.run(READ)
        self.assertTrue(result["proven"])
        saved = proofs.saved(result["number"], "app-1")
        self.assertEqual((saved["proof"], saved["app"], "answers" in saved), (READ, "app-1", False))



class TidyTests(unittest.TestCase):
    """Slips in the form are repaired. What counts as proven stays the same."""
    ACCOUNTS = {**ACCOUNTS, "checks": [{"path": "/notes/${NOTE_B}", "headers": key("B"), "secret": True}, {"path": "/notes/${NOTE_B}", "headers": key("A"), "secret": False}]}

    def tidy(self, proof):
        before = copy.deepcopy(proof)
        result = confirm.tidy(proof, self.ACCOUNTS)
        self.assertEqual(proof, before)  # The original stays as it was written.
        return result

    def test_good_proofs_stay_the_same(self):
        for proof in (READ, WRITE, ENDED, MARKUP, FILE, RUNS, WRITES):
            self.assertEqual(self.tidy(proof), (proof, []))

    def test_a_forgotten_login_is_the_senders_own(self):
        proof = copy.deepcopy(READ)
        del proof["steps"][1]["headers"], proof["steps"][3]["headers"]
        with self.assertRaises(confirm.ProofError):
            confirm.check(proof, self.ACCOUNTS)
        fixed, changed = self.tidy(proof)
        self.assertEqual(fixed, READ)
        self.assertEqual(len(changed), 2)
        self.assertEqual(confirm.check(fixed, self.ACCOUNTS), 2)

    def test_a_record_called_secret_is_no_login(self):
        accounts = {**self.ACCOUNTS, "steps": [*ACCOUNTS["steps"], {"path": "/x", "save": {"SECRET_ID": "json:id"}}], "checks": [{"path": "/notes/${SECRET_ID}", "headers": key("A"), "secret": False}]}
        proof, changed = confirm.tidy({"kind": "read", "attacker": "a", "steps": [{"as": "a", "path": "/notes/${SECRET_ID}", "headers": {"X-Other": "1"}}]}, accounts)
        self.assertEqual((proof["steps"][0]["headers"], len(changed)), ({"X-Other": "1", **key("A")}, 1))

    def test_the_owner_is_not_the_attacker(self):
        proof = copy.deepcopy(ENDED)
        for number in (1, 2):
            proof["steps"][number]["as"] = "c"
        with self.assertRaisesRegex(confirm.ProofError, "request 2 ends the access and is sent as c.*two letters"):
            confirm.check(proof, self.ACCOUNTS)

    def test_a_proof_that_follows_the_rules_is_not_touched(self):
        for proof in (REDIRECT, {**READ, "steps": [*READ["steps"], {"as": "a", "path": "/about"}]}):
            self.assertEqual(self.tidy(proof), (proof, []))

    def test_a_save_that_is_no_object_is_named(self):
        proof = copy.deepcopy(READ)
        proof["steps"][0]["save"] = "NOTE_X"
        answer = second_opinion.Proofs(self.ACCOUNTS).run(proof)
        self.assertIn("request 1: save must map a NAME", answer["refused"])

    def test_the_control_is_about_the_same_page(self):
        """On a safe app: everybody may write on the public board, and only the staff on theirs."""
        def proof(control, page):
            return {"kind": "write", "attacker": "a", "needs": {}, "steps": [
                {"as": "b", "path": page, "headers": key("B"), "expect": "hides"},
                {"as": "a", "path": control, "headers": key("A"), "control": True, "expect": "refused"},
                {"as": "a", "method": "POST", "path": "/posts", "headers": key("A"), "json": {"text": "{mark}"}},
                {"as": "b", "path": page, "headers": key("B"), "decides": True, "expect": "shows"}]}
        for control, page in (("/feed?board=staff", "/feed?board=public"), ("/feed?board=staff", "/feed")):
            with self.assertRaisesRegex(confirm.ProofError, "about the same thing"):
                confirm.check(proof(control, page), self.ACCOUNTS)
        for control, page in (("/feed", "/feed?owner=all"), ("/feed?x=1", "/feed?y=2&x=1"), ("/feed?key=${TOKEN_A}", "/feed")):
            self.assertEqual(confirm.check(proof(control, page), self.ACCOUNTS), 3)

    def test_the_mark_is_saved_in_one_place(self):
        """On a safe app: names are public and notes are private, so a mark in both proves nothing."""
        def proof(name):
            return {"kind": "read", "attacker": "a", "needs": {}, "steps": [
                {"as": "d", "method": "POST", "path": "/users", "json": {"username": name, "password": "Own-pass-1"}, "save": {"D_TOKEN": "json:t"}},
                {"as": "d", "method": "POST", "path": "/notes", "headers": {"X-Key": "${D_TOKEN}"}, "json": {"text": "{mark}"}, "save": {"NOTE_D": "json:id"}},
                {"as": "a", "path": "/notes/${NOTE_D}", "headers": key("A"), "control": True, "expect": "refused"},
                {"as": "d", "path": "/notes/${NOTE_D}", "headers": {"X-Key": "${D_TOKEN}"}, "expect": "shows"},
                {"as": "a", "path": "/users", "headers": key("A"), "decides": True, "expect": "shows"}]}
        with self.assertRaisesRegex(confirm.ProofError, "requests 1, 2 all save the mark"):
            confirm.check(proof("dora{number}"), self.ACCOUNTS)
        fixed, changed = self.tidy(proof("dora{number}"))  # Then the public list no longer shows the mark, and the proof fails when it runs.
        self.assertEqual((fixed, len(changed)), (proof("dora481632"), 1))
        searching = proof("dora")
        searching["steps"].insert(3, {"as": "d", "path": "/notes?q={mark}", "headers": {"X-Key": "${D_TOKEN}"}})
        self.assertEqual(confirm.check(searching, self.ACCOUNTS), 5)

    def test_a_name_always_means_the_same_record(self):
        """On a safe app: b's note is private, and a adds a public note of their own."""
        def proof(first, second):
            return {"kind": "write", "attacker": "a", "needs": {}, "steps": [
                {"as": "b", "method": "POST", "path": "/notes", "headers": key("B"), "json": {"text": "mine"}, "save": {first: "json:id"}},
                {"as": "b", "path": "/notes/${%s}" % first, "headers": key("B"), "expect": "hides"},
                {"as": "a", "method": "PUT", "path": "/notes/${%s}" % first, "headers": key("A"), "json": {"text": "x"}, "control": True, "expect": "refused"},
                {"as": "a", "method": "POST", "path": "/notes", "headers": key("A"), "json": {"text": "{mark}", "public": True}},
                {"as": "b", "path": "/notes", "headers": key("B"), "save": {second: "json:0.id"}},
                {"as": "b", "path": "/notes/${%s}" % second, "headers": key("B"), "decides": True, "expect": "shows"}]}
        with self.assertRaisesRegex(confirm.ProofError, "request 5: PAGE is saved already"):
            confirm.check(proof("PAGE", "PAGE"), self.ACCOUNTS)
        for second in ("OTHER", "KEY_TWO"):
            with self.assertRaisesRegex(confirm.ProofError, "the same request as the deciding one"):
                confirm.check(proof("KEY_ONE", second), self.ACCOUNTS)
        overwritten = copy.deepcopy(READ)
        overwritten["steps"][0]["save"] = {"NOTE_B": "json:id"}
        with self.assertRaisesRegex(confirm.ProofError, "NOTE_B is saved already"):
            confirm.check(overwritten, self.ACCOUNTS)

    def test_a_login_in_the_address_is_still_no_record(self):
        first, second = ({"as": "a", "path": "/notes/1?api_key=${%s}" % name} for name in ("TOKEN_A", "TOKEN_B"))
        self.assertEqual(confirm.asked(first), confirm.asked(second))
        self.assertEqual(confirm.records(first), set())

    def test_no_login_where_there_may_be_none_on_purpose(self):
        steps = [{"as": "a", "path": "/session", "save": {"NEW_ONE": "json:access_token"}}, {"as": "a", "method": "POST", "path": "/notes", "json": {"auth": "${NEW_ONE}"}}, {"as": "a", "path": "/login", "json": {"password": "{password_a}"}}, {"as": "a", "path": "/login", "save": {"CSRF_X": "cookie:csrftoken"}}, {"as": "visitor", "path": "/notes"},
                 {"as": "d", "path": "/notes"}, {"as": "a", "path": "/notes", "headers": {"x-key": "made up"}}, {"as": "a", "path": "/notes", "headers": key("B")}]
        self.assertEqual(self.tidy({"kind": "read", "attacker": "a", "steps": steps})[1], ["request 1 had no login, so it got the prepared one of a"])

    def test_the_mark_in_a_sign_up_becomes_a_fixed_text(self):
        proof = copy.deepcopy(READ)
        proof["attacker"] = "d"
        signs_up = {"as": "d", "method": "POST", "path": "/users", "json": {"email": "d-{number}@example.org", "name": "{mark}", "password": "Own-pass-1"}, "save": {"D_TOKEN": "json:t"}}
        proof["steps"] = [signs_up, proof["steps"][0], {"as": "b", "path": "/find?q=d-{number}@example.org", "headers": key("B")}]
        fixed, changed = self.tidy(proof)
        self.assertEqual(fixed["steps"][0]["json"], {"email": "d-481632@example.org", "name": "fixed-text", "password": "Own-pass-1"})
        self.assertEqual(fixed["steps"][1]["json"], {"text": "{mark}"})  # The private data keeps the mark.
        self.assertEqual(fixed["steps"][2]["path"], "/find?q=d-481632@example.org")
        self.assertEqual(len(changed), 1)

    def test_a_mark_that_the_attacker_sends_elsewhere_is_still_refused(self):
        proof = copy.deepcopy(READ)
        proof["steps"][2]["path"] = "/search?q={mark}"
        fixed, changed = self.tidy(proof)
        self.assertEqual(changed, [])
        with self.assertRaisesRegex(confirm.ProofError, "must not send the mark"):
            confirm.check(fixed, self.ACCOUNTS)

    def test_a_borrowed_login_is_still_refused(self):
        proof = copy.deepcopy(READ)
        del proof["steps"][1]["headers"]
        proof["steps"][2]["headers"] = key("B")
        fixed, _ = self.tidy(proof)
        self.assertEqual(fixed["steps"][2]["headers"], key("B"))
        proof["needs"] = {"TOKEN_B": "found it"}
        with self.assertRaisesRegex(confirm.ProofError, "somebody else's login"):
            confirm.check(self.tidy(proof)[0], self.ACCOUNTS)

    def test_all_wrong_requests_are_named_at_once(self):
        proof = copy.deepcopy(READ)
        del proof["steps"][0]["as"]
        proof["steps"][3]["expect"] = "secret"
        self.assertEqual(self.tidy(proof), (proof, []))
        with self.assertRaisesRegex(confirm.ProofError, r'request 1: "as" must say.*request 4: expect must be'):
            confirm.check(proof, self.ACCOUNTS)

    def test_the_reviewer_hears_what_changed(self):
        proof = copy.deepcopy(READ)
        del proof["steps"][1]["headers"]
        ran = second_opinion.Proofs(self.ACCOUNTS, ask=lambda *_, **__: {"ok": False, "text": "did not start"})
        answer = ran.run(proof)
        self.assertIn("request 2 had no login", answer["changed"][0])
        self.assertEqual(ran.saved(answer["number"], "app")["proof"], READ)  # The saved proof is the one that ran.


if __name__ == "__main__":
    unittest.main()

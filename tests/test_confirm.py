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


def ok(status=200, **more):
    return {"status": status, "headers": [], "mark": False, "tag": False, "carries": [], **more}


GOOD = {
    "read": [ok(carries=["TOKEN_B"]), ok(403, carries=["TOKEN_A"]), ok(mark=True, carries=["TOKEN_A"]), ok(mark=True, carries=["TOKEN_B"])],
    "write": [ok(), ok(302), ok(302), ok(mark=True)],
    "ended": [ok(), ok(), ok(mark=True), ok(), ok(carries=["TOKEN_B"]), ok(mark=True, carries=["OLD_LOGIN"])],
    "redirect": [ok(302, headers=[["Location", "/home"]]), ok(302, headers=[["Location", "https:///evil.example"]])],
    "markup": [ok(), ok(mark=True, tag=True)],
    "file_read": [ok(), ok(kept=True)], "server_runs": [ok(), ok(500), ok(made_result=True)], "file_write": [ok(), ok(made=True, made_mark=True)]}


class ConfirmTests(unittest.TestCase):
    def go(self, proof, answers, second=None, visitor=ok(401)):
        runs = [answers, second or answers]
        self.asked = []

        def ask(requests, values):
            self.asked.append((requests, values))
            given = copy.deepcopy(runs[len(self.asked) - 1])
            return {"ok": True, "text": "\n".join(json.dumps(a) for a in given + [visitor] * (len(requests) - len(given)))}
        return confirm.run(proof, ACCOUNTS, ask, second_opinion.new_mark)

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
        for path in ("/import", "/import?x=1"):
            confirm.check({**WRITE, "steps": [WRITE["steps"][0], {**WRITE["steps"][1], "path": path}, *WRITE["steps"][2:]]}, ACCOUNTS)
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


if __name__ == "__main__":
    unittest.main()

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

SHIPPED = {"kind": "default_key", "attacker": "visitor", "needs": {}, "key": {"value": "please-change-me", "file": "config.py", "line": 6, "setting": "APP_KEY", "claims": {"sub": "${NOTE_B}", "type": "access"}}, "steps": [
    {"as": "b", "method": "POST", "path": "/notes", "headers": key("B"), "json": {"text": "{mark}"}},
    {"as": "a", "path": "/notes", "headers": key("A"), "control": True, "expect": "hides"},
    {"as": "visitor", "path": "/notes", "headers": {"X-Key": "{wrong_token}"}, "control": True, "expect": "refused"},
    {"as": "visitor", "path": "/notes", "headers": {"X-Key": "{token}"}, "decides": True, "expect": "shows"}]}
REMOVED = {"kind": "removed", "attacker": "a", "needs": {}, "steps": [
    {"as": "b", "method": "PUT", "path": "/notes/${NOTE_B}", "headers": key("B"), "json": {"text": "{mark}"}},
    {"as": "a", "method": "DELETE", "path": "/notes/${NOTE_B}", "headers": key("A"), "control": True, "expect": "refused"},
    {"as": "b", "path": "/notes/${NOTE_B}", "headers": key("B"), "expect": "shows"},
    {"as": "a", "method": "POST", "path": "/restore", "headers": key("A"), "json": {"replace": True}, "wait": 1},
    {"as": "b", "path": "/notes/${NOTE_B}", "headers": key("B"), "decides": True, "expect": "hides"}]}
JAR = {"Cookie": "session=${JAR_B}"}
COOKIES = {"other": ["TOKEN_B", "JAR_B"], "steps": [*ACCOUNTS["steps"], {"path": "/login", "save": {"JAR_B": "cookie:session", "JAR_A": "cookie:session", "CSRF_B": "match:x"}}], "plant": []}
CLICK = {"kind": "other_site", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "b", "method": "PUT", "path": "/notes/${NOTE_B}", "headers": key("B"), "json": {"text": "{mark}"}},
    {"as": "b", "path": "/notes", "headers": key("B"), "expect": "shows"},
    {"as": "b", "path": "/notes/1/delete", "headers": JAR, "other_site": True},
    {"as": "b", "path": "/notes", "headers": key("B"), "decides": True, "expect": "hides"}]}
FORM = {"kind": "other_site", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "b", "path": "/notes", "headers": key("B"), "expect": "hides"},
    {"as": "b", "method": "POST", "path": "/notes", "headers": JAR, "form": {"text": "{mark}"}, "other_site": True},
    {"as": "b", "path": "/notes", "headers": key("B"), "decides": True, "expect": "shows"}]}
OPENED = {"kind": "other_site", "attacker": "visitor", "needs": {}, "steps": [
    {"as": "b", "method": "PUT", "path": "/notes/1", "headers": key("B"), "json": {"text": "{mark}"}},
    {"as": "visitor", "path": "/notes/1", "expect": "hides"},
    {"as": "b", "path": "/notes/1/publish", "headers": JAR, "other_site": True},
    {"as": "visitor", "path": "/notes/1", "decides": True, "expect": "shows"}]}
WITH_KEY = {**ACCOUNTS, "env": {"APP_KEY": "ours-for-practice", "MODE": "test"}, "start": ["python3", "app.py"]}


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


MAILED = {"other": ["TOKEN_B"], "plant": [], "steps": [{"path": "/join", "json": {"email": f"user{who.lower()}@example.com", "password": "{password_%s}" % who.lower()}, "save": {f"TOKEN_{who}": "json:t", **({"NOTE_B": "json:id"} if who == "B" else {})}} for who in "AB"]}
INVITE = {"kind": "read", "attacker": "a", "needs": {"NOTE_B": "it is in the link"}, "steps": [
    {"as": "b", "method": "POST", "path": "/notes", "headers": key("B"), "json": {"text": "{mark}"}},
    {"as": "a", "path": "/notes/${NOTE_B}", "headers": key("A"), "control": True, "expect": "refused"},
    {"as": "b", "path": "/notes/${NOTE_B}", "headers": key("B"), "expect": "shows"},
    {"as": "a", "method": "POST", "path": "/digest", "headers": key("A"), "json": {"note": "${NOTE_B}"}},
    {"as": "a", "path": "/bughunter-mail/usera@example.com", "decides": True, "expect": "shows"}]}

# User A signs in through the other service with the address of user B, which nobody checked, and gets B's account.
CLAIM = {"kind": "read", "attacker": "a", "needs": {}, "steps": [
    {"as": "b", "method": "POST", "path": "/notes", "headers": key("B"), "json": {"text": "{mark}"}},
    {"as": "a", "path": "/notes", "headers": key("A"), "control": True, "expect": "hides"},
    {"as": "b", "path": "/notes", "headers": key("B"), "expect": "shows"},
    {"as": "a", "path": "/sso", "save": {"PAGE": "header:Location", "STATE": "cookies"}},
    {"as": "a", "method": "POST", "path": "/bughunter-signin/userb@example.com", "json": {"verified": False, "at": "${PAGE}"}, "save": {"BACK": "json:back"}},
    {"as": "a", "path": "/${BACK}", "headers": {"Cookie": "${STATE}"}, "save": {"TOKEN_NEW": "json:t"}},
    {"as": "a", "path": "/notes", "headers": {"X-Key": "${TOKEN_NEW}"}, "decides": True, "expect": "shows"}]}


class ConfirmTests(unittest.TestCase):
    def go(self, proof, answers, second=None, visitor=ok(401)):
        runs = [answers, second or answers]
        self.asked = []

        def ask(requests, values):
            self.asked.append((requests, values))
            given = copy.deepcopy(runs[len(self.asked) - 1])
            return {"ok": True, "text": "\n".join(json.dumps(a) for a in given + [visitor] * (len(requests) - len(given)))}
        return confirm.run(proof, ACCOUNTS, ask, second_opinion.new_mark)

    def test_nobody_reads_the_emails_of_somebody_else(self):
        self.assertEqual(confirm.check(copy.deepcopy(INVITE), MAILED), 4)

        def told(change, accounts=MAILED):
            proof = copy.deepcopy(INVITE)
            change(proof["steps"])
            with self.assertRaises(confirm.ProofError) as found:
                confirm.check(proof, accounts)
            return str(found.exception)
        joins = lambda who, address: {"as": who, "method": "POST", "path": "/join", "json": {"email": address, "password": "Some-pass-1"}}
        steal = {"as": "a", "path": "/reset/${RESET}"}
        for words, change in {
            "userb@example.com is not theirs": lambda steps: steps[4].update(path="/bughunter-mail/UserB%40example.com"),
            "new@example.com is not theirs": lambda steps: steps[4].update(path="/bughunter-mail/new@example.com"),
            "usera@example.com is not theirs": lambda steps: steps.insert(0, joins("d", "UserA@example.com")),
            "attacker1@example.com is not theirs": lambda steps: (steps.insert(0, joins("d", "attacker1@example.com")), steps[5].update(path="/bughunter-mail/attacker1@example.com")),
            "RESET came in an email to userb@example.com": lambda steps: steps.__setitem__(slice(3, 4), [{"as": "b", "path": "/bughunter-mail/userb@example.com", "save": {"RESET": "match:x"}}, steal]),
            "it cannot be a control": lambda steps: steps.insert(4, {"as": "b", "path": "/bughunter-mail/userb@example.com", "expect": "refused"}),
            "takes only": lambda steps: steps[4].update(headers=key("A")),
            "write the address itself": lambda steps: steps[4].update(path="/bughunter-mail/${NOTE_B}"),
        }.items():
            with self.subTest(words):
                self.assertIn(words, told(change))
        # A visitor is not a way around it, and neither is an address that somebody else reads too.
        self.assertIn("not theirs", told(lambda steps: steps.insert(4, {"as": "visitor", "path": "/bughunter-mail/userb@example.com"})))
        self.assertIn("not theirs", told(lambda steps: (steps.insert(3, joins("a", "both@example.com")), steps.insert(3, {"as": "b", "path": "/bughunter-mail/both@example.com"}), steps[6].update(path="/bughunter-mail/both@example.com"))))
        prepared = {**MAILED, "steps": [*MAILED["steps"], {"path": "/bughunter-mail/userb@example.com", "save": {"RESET": "match:x"}}]}
        self.assertIn("RESET", told(lambda steps: steps.insert(3, steal), prepared))
        for change in (lambda steps: steps[4].update(path="/bughunter-mail/attacker@example.com"), lambda steps: (steps.insert(3, joins("a", "new@example.com")), steps[5].update(path="/bughunter-mail/new@example.com"))):
            proof = copy.deepcopy(INVITE)
            change(proof["steps"])
            confirm.check(proof, MAILED)

    def test_a_checked_address_belongs_to_one_person(self):
        self.assertEqual(confirm.check(copy.deepcopy(CLAIM), MAILED), 6)
        enters = lambda who, address, way, **more: {"as": who, "path": f"/bughunter-signin/{address}", "json": {"verified": way}, **more}

        def told(change, accounts=MAILED):
            proof = copy.deepcopy(CLAIM)
            change(proof["steps"])
            with self.assertRaises(confirm.ProofError) as found:
                confirm.check(proof, accounts)
            return str(found.exception)
        for words, change in {
            "userb@example.com is not the attacker's": lambda steps: steps[4]["json"].update(verified=True),
            "new@example.com is not the attacker's": lambda steps: steps.insert(3, enters("a", "new@example.com", True)),
            "attacker@example.com is not the attacker's": lambda steps: steps.__setitem__(slice(3, 3), [enters("d", "attacker@example.com", True), enters("a", "Attacker%40example.com", True)]),
            "only the attacker may use an address that nobody checked": lambda steps: steps.insert(3, enters("b", "userb@example.com", False)),
            "BACK2 comes from the sign-in of b": lambda steps: steps.__setitem__(slice(3, 3), [enters("b", "userb@example.com", True, save={"BACK2": "json:back"}), {"as": "a", "path": "/${BACK2}"}]),
            "BACK2 comes from the sign-in of a": lambda steps: steps.__setitem__(slice(0, 0), [enters("a", "attacker@example.com", True, save={"BACK2": "json:back"}), {"as": "b", "path": "/${BACK2}"}]),
            "PAGE2 was not saved by a": lambda steps: (steps.insert(3, {"as": "b", "path": "/sso", "save": {"PAGE2": "header:Location"}}), steps[5]["json"].update(at="${PAGE2}")),
            "a visitor signs in nowhere": lambda steps: steps.insert(3, enters("visitor", "attacker@example.com", True)),
            "takes only as": lambda steps: steps[4].update(headers=key("A")),
            'only "verified"': lambda steps: steps[4]["json"].update(email="x@example.com"),
            "write the address itself": lambda steps: steps[4].update(path="/bughunter-signin/${NOTE_B}"),
            "request 8: signing in at the other service takes only as": lambda steps: (steps[6].pop("decides"), steps.append({"as": "a", "path": "/bughunter-signin/attacker@example.com", "json": {"verified": True}, "decides": True})),
        }.items():
            with self.subTest(words):
                self.assertIn(words, told(change))
        prepared = {**MAILED, "steps": [*MAILED["steps"], enters("b", "userb@example.com", True, save={"CODE_B": "json:code"})]}
        self.assertIn("CODE_B comes from the sign-in of b", told(lambda steps: steps.insert(3, {"as": "a", "path": "/sso/back?code=${CODE_B}"}), prepared))
        # Fair: an address of their own, and somebody whose own address is checked after the attacker wrote it into an ordinary sign-up.
        for change in (lambda steps: steps.insert(3, enters("a", "attacker@example.com", True)), lambda steps: steps.insert(3, enters("a", "usera@example.com", True)), lambda steps: steps.insert(3, enters("d", "new@example.com", True)),
                       lambda steps: steps.__setitem__(slice(3, 3), [{"as": "a", "path": "/join", "json": {"email": "new@example.com", "password": "Some-pass-1"}}, enters("d", "new@example.com", True)])):
            proof = copy.deepcopy(CLAIM)
            change(proof["steps"])
            confirm.check(proof, MAILED)

    def test_our_own_setup_must_not_trust_every_address(self):
        for ours in ({"env": {"OIDC_TRUST_EMAIL": "true"}}, {"env": {"SKIP_OAUTH_EMAIL_VERIFICATION": "1"}}, {"env": {"SOCIALACCOUNT_EMAIL_VERIFICATION": "none"}}, {"env": {"OAUTH_ALLOW_DANGEROUS_EMAIL_ACCOUNT_LINKING": "yes"}},
                     {"start": ["sh", "-c", "OIDC_AUTO_CONNECT='true' python app.py"]}, {"workers": [["app", "--sso-email-verified=false"]]}, {"start": ["python", "-c", "os.environ['OIDC_TRUST_EMAIL'] = 'true'"]}):
            with self.subTest(ours), self.assertRaisesRegex(confirm.ProofError, "our own setup sets"):
                confirm.check(copy.deepcopy(CLAIM), {**MAILED, **ours})
        fine = {"TRUST_PROXY": "true", "AUTH_TRUST_HOST": "true", "DB_CONNECT_RETRY": "1", "FOLLOW_SYMLINKS": "yes", "OIDC_TLS_VERIFY": "false", "OIDC_TRUST_EMAIL": "false", "REQUIRE_EMAIL_VERIFICATION": "true", "CHECK_FOR_UPDATES": "false", "OIDC_DISABLE_LOCAL_LOGIN": "true", "EMAIL_USE_TLS": "false", "SSO_CONNECT_URL": "http://127.0.0.1:1026"}
        self.assertEqual(confirm.check(copy.deepcopy(CLAIM), {**MAILED, "env": fine}), 6)
        self.assertEqual(confirm.trusting({"env": fine}), ([], []))
        for ordinary in ({"AUTH_REQUIRE_VERIFICATION": "False"}, {"SKIP_EMAIL_VERIFICATION": "1"}, {"ACCOUNT_EMAIL_VERIFICATION": "none"}):  # The project may ship these itself.
            self.assertEqual(confirm.check(copy.deepcopy(CLAIM), {**MAILED, "env": ordinary}), 6)
            self.assertEqual(len(confirm.trusting({"env": ordinary})[1]), 1)
        self.assertEqual(confirm.check(copy.deepcopy(READ), {**ACCOUNTS, "env": {"OIDC_TRUST_EMAIL": "true"}}), 2)  # It has nothing to do with this one.

    def test_a_proof_with_an_unchecked_address_says_so(self):
        answers = [ok(201), ok(), ok(mark=True), ok(302), ok(), ok(), ok(mark=True)]
        ours = {**MAILED, "env": {"REQUIRE_VERIFICATION_OF_EMAIL": "off"}}
        for way, note in ((False, True), (True, False)):
            proof = copy.deepcopy(CLAIM)
            proof["steps"][4].update(path="/bughunter-signin/" + ("attacker" if way else "userb") + "@example.com", json={"verified": way, "at": "${PAGE}"})
            result = confirm.run(proof, ours, lambda requests, values: {"ok": True, "text": "\n".join(json.dumps(a) for a in (answers + [ok(401)])[:len(requests)])}, second_opinion.new_mark)
            self.assertTrue(result["proven"], result["reason"])
            self.assertEqual((confirm.UNCHECKED in result["notes"], f"{confirm.OURS} REQUIRE_VERIFICATION_OF_EMAIL=off" in result["notes"]), (note, note))
        slip = copy.deepcopy(CLAIM)
        del slip["steps"][1]["headers"]
        fixed, changed = confirm.tidy(slip, {**MAILED, "checks": [{"path": "/notes", "headers": key("A")}]})
        self.assertEqual((fixed["steps"][1]["headers"], "headers" in fixed["steps"][4], len(changed)), (key("A"), False, 1))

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

    def removed(self, *runs, proof=REMOVED, accounts=ACCOUNTS):
        """Two copies with the attack, and a third one without it. Its last answer is what a visitor gets."""
        self.asked = []

        def ask(requests, values):
            self.asked.append(requests)
            return {"ok": True, "text": "\n".join(map(json.dumps, runs[len(self.asked) - 1]))}
        return confirm.run(proof, accounts, ask, second_opinion.new_mark)

    def test_a_deletion_needs_the_attack_and_nothing_else(self):
        gone, calm = [ok(), ok(403), ok(mark=True), ok(), ok(404)], [ok(), ok(403), ok(mark=True), ok(), ok(mark=True), ok(401)]
        result = self.removed(gone, gone, calm, accounts={**ACCOUNTS, "ready": "/health"})
        self.assertEqual((result["proven"], result["copies"]), (True, 2), result)
        self.assertIn("on a third copy without the attack, it stayed", result["notes"])
        self.assertIn("its own address answers 404 afterwards", result["notes"])
        self.assertEqual([step["path"] for step in self.asked[1]], [step["path"] for step in REMOVED["steps"]])
        self.assertEqual((self.asked[2][3]["path"], self.asked[2][3]["wait"], self.asked[2][-1]), ("/health", 1, {"path": "/notes/${NOTE_B}", "look": True}))  # No attack, but as much time.
        self.assertTrue(self.removed([*gone[:3], ok(500), ok(404)], gone, calm)["proven"])  # It may delete first and crash then.

        def last(answers, answer):
            return [*answers[:-1], answer]
        page, open_to_all = last(gone, ok()), last(calm, ok(mark=True))
        self.assertTrue(self.removed(page, page, calm)["proven"])
        self.assertTrue(self.removed(gone, gone, open_to_all)["proven"])
        for words, *runs in (("mark is in the answer", last(gone, ok(mark=True)), gone, calm), ("Copy 2, request 5", gone, last(gone, ok(mark=True)), calm),
                             ("may only mean that b is signed out", last(gone, ok(302)), gone, calm), ("may only mean that b is signed out", last(gone, ok(401)), gone, calm), ("a crash proves nothing", last(gone, ok(500)), gone, calm),
                             ("request 3 as b: the mark is not in the answer", [ok(), ok(403), ok(404), ok(), ok(404)], gone, calm),  # The app only looked as if it refused.
                             ("without the attack, request 5 as b: the mark is not in the answer", gone, gone, [*calm[:4], ok(404), ok(401)]),  # A message that is shown once, or something that expires.
                             ("what a visitor without a login gets too (200)", page, page, last(calm, ok())), ("what a visitor without a login gets too (404)", gone, gone, last(calm, ok(404)))):
            with self.subTest(words):
                result = self.removed(*runs)
                self.assertFalse(result["proven"])
                self.assertIn(words, result["reason"])

    def test_another_website_needs_the_login_of_the_browser(self):
        def by(sent="all", why="no SameSite setting", status=302, **more):
            return ok(status, cookies=[{"name": "session", "sent": sent, "why": why}], **more)
        there, gone, nobody = ok(mark=True), ok(), ok(cookies=[])
        good = {"gone": (CLICK, [ok(), there, by(), gone], [ok(), there, nobody, there, ok(401)]),
                "added": (FORM, [gone, by("some"), there], [gone, nobody, gone, ok(401)]),
                "public": (OPENED, [ok(), ok(403), by(), there], [ok(), ok(403), nobody, ok(403), ok(403)])}
        for name, (proof, run, calm) in good.items():
            with self.subTest(name):
                result = self.removed(run, run, calm, proof=proof, accounts=COOKIES)
                self.assertEqual((result["proven"], result["copies"]), (True, 2), result)
                self.assertIn("on a third copy, the same requests from a browser that is not signed in changed nothing", result["notes"])
                self.assertIn("from another website a browser sends the cookie session (no SameSite setting)", result["notes"])
                self.assertEqual("Chrome and Edge only do so" in str(result["notes"]), name == "added")
                self.assertEqual([[bool(step.get("headers")) for step in asked if step.get("other_site")] for asked in self.asked], [[True], [True], [False]])
        proof, run, calm = good["gone"]
        self.assertTrue(self.removed([*run[:2], by(status=500), gone], run, calm, proof=proof, accounts=COOKIES)["proven"])  # It may change first and crash then.
        self.assertFalse(self.removed([ok(), there, by(), ok(302)], run, calm, proof={**proof, "calm": True}, accounts=COOKIES)["proven"])  # Our own mark, which nobody else may set.
        for words, name, *runs in (("a browser does not send the login along from another website (session: SameSite=Strict)", "gone", [ok(), there, by("", "SameSite=Strict"), gone], run, calm),
                                   ("Copy 2, request 4 as b: the mark is in the answer", "gone", run, [ok(), there, by(), there], calm),
                                   ("may only mean that b is signed out", "gone", [ok(), there, by(), ok(302)], run, calm),
                                   ("what a visitor without a login gets too (200)", "gone", run, run, [ok(), there, nobody, there, ok()]),
                                   ("So it needs no login", "gone", run, run, [ok(), there, nobody, gone, ok(401)]),
                                   ("So it needs no login", "added", good["added"][1], good["added"][1], [gone, nobody, there, ok(401)]),
                                   ("contains NOTE_B, which belongs to b", "gone", [ok(), there, by(carries=["NOTE_B"]), gone], run, calm)):
            with self.subTest(words):
                result = self.removed(*runs, proof=good[name][0], accounts=COOKIES)
                self.assertFalse(result["proven"])
                self.assertIn(words, result["reason"])

    def test_another_website_can_only_do_what_a_browser_lets_it(self):
        def refused(words, proof, position=None, accounts=COOKIES, drop=(), **changes):
            proof = copy.deepcopy(proof)
            if position is not None:
                proof["steps"][position].update(changes)
                for name in drop:
                    del proof["steps"][position][name]
            with self.subTest(words), self.assertRaisesRegex(confirm.ProofError, words):
                confirm.check(proof, accounts)
        for proof in (CLICK, FORM, OPENED):
            confirm.check(proof, COOKIES)
        refused("the browser first asks the app", CLICK, 2, method="DELETE")
        refused("the browser first asks the app", CLICK, 2, method="POST", json={"id": 1})
        refused("a GET has no form", CLICK, 2, method="GET", form={"id": 1})
        refused("Cookie of b and nothing else", CLICK, 2, headers=key("B"))
        refused("Cookie of b and nothing else", CLICK, 2, headers={**JAR, "X-Requested-With": "x"})
        refused("Cookie of b and nothing else", CLICK, 2, drop=["headers"])
        refused("must be a saved login of b", CLICK, 2, headers={"Cookie": "session=made-up"})
        refused("is a login of the attacker", {**CLICK, "attacker": "a"}, 2, headers={"Cookie": "session=${JAR_A}"})
        refused("sent as b, who is the attacker", {**CLICK, "attacker": "b"})
        refused('no request has "other_site": true', CLICK, 2, other_site=False)
        refused("cannot read CSRF_B", FORM, 1, form={"text": "{mark}", "token": "${CSRF_B}"})
        # Another name for the token changes nothing.
        renamed = copy.deepcopy(FORM)
        renamed["steps"].insert(0, {"as": "b", "path": "/notes/new", "headers": key("B"), "save": {"HIDDEN_FIELD": 'match:name="csrf_token" value="([^"]+)"'}})
        refused("cannot read HIDDEN_FIELD", {**renamed, "needs": {"HIDDEN_FIELD": "it is in the page"}}, 2, form={"text": "{mark}", "t": "${HIDDEN_FIELD}"})
        refused("must come before the attack too", FORM, 0, path="/other")
        refused("and no others", {**CLICK, "steps": [*CLICK["steps"][:3], {"as": "b", "path": "/", "headers": key("B")}, CLICK["steps"][3]]})
        refused("only the other website may send the mark", {**FORM, "steps": [CLICK["steps"][0], *FORM["steps"]]})
        refused("either the other website sends", CLICK, 0, json={"text": "x"})
        for setup in ({"env": {"WTF_CSRF_ENABLED": "False"}}, {"env": {"SESSION_COOKIE_SAMESITE": "None"}}, {"env": {"CSRF_TRUSTED_ORIGINS": "*"}}, {"start": ["python3", "-c", "app.config['WTF_CSRF_ENABLED'] = False; app.run()"]}):
            refused("our own setup switches this protection off", CLICK, accounts={**COOKIES, **setup})
        for setup in ({"env": {"COOKIE_SAMESITE": "strict", "DEBUG": "False"}}, {"env": {"CSRF_TRUSTED_ORIGINS": "http://localhost:8080", "WTF_CSRF_ENABLED": "true"}}):
            confirm.check(CLICK, {**COOKIES, **setup})
        # In the other kinds nobody may only pretend that a request comes from another website.
        refused("only claims to come from another website", READ, 3, headers={**key("B"), "Origin": "https://evil.example"})
        refused("only for the kind other_site", READ, 3, other_site=True)
        fine = copy.deepcopy(READ)
        fine["steps"][3]["headers"]["Origin"] = "http://localhost:8080"
        confirm.check(fine, ACCOUNTS)

    def test_a_deletion_is_only_fair_if_the_app_refuses_the_normal_way(self):
        def story(*positions, **more):
            return {**REMOVED, "steps": [REMOVED["steps"][n] for n in positions], **more}
        self.assertEqual(confirm.check(REMOVED, ACCOUNTS), 4)
        self.bad("must not send {mark}", REMOVED, 3, json={"name": "{mark}"})
        self.bad("somebody else must save", REMOVED, 0, json={"text": "fixed"})
        self.bad("must be somebody else's, with \"expect\": \"hides\"", REMOVED, 4, expect="shows")
        self.bad("must come before the attack too", REMOVED, 2, path="/notes")
        self.bad("must come before the attack too", REMOVED, 2, drop=["expect"])
        self.bad("nobody else may send anything", REMOVED, 3, **{"as": "admin", "headers": {}})
        self.bad("nobody else may send anything", story(0, 1, 2, 4))
        self.bad("try to delete it the normal way", REMOVED, 1, drop=["control"])
        self.bad("try to delete it the normal way", REMOVED, 1, method="GET")  # That only shows that they may not read it.
        self.bad("try to delete it the normal way", story(0, 2, 1, 3, 4))  # Nobody looks after it.
        self.bad("not a made-up one", REMOVED, 1, headers={"X-Key": "invalid"})
        self.bad("must be about the same record", REMOVED, 1, path="/users/1")
        own = story(0, 1, 2, 3, 4)
        own["steps"] = [{"as": "a", "method": "POST", "path": "/notes", "headers": key("A"), "save": {"NOTE_MINE": "json:id"}}, *own["steps"]]
        own["steps"][4] = {**own["steps"][4], "path": "/restore/${NOTE_MINE}"}
        self.bad("must be about the same record", own, 2, path="/notes/${NOTE_MINE}")
        confirm.check({**REMOVED, "steps": [REMOVED["steps"][0], {**REMOVED["steps"][1], "method": "GET", "path": "/notes/${NOTE_B}/delete"}, *REMOVED["steps"][2:]]}, ACCOUNTS)

    def test_the_refusal_may_be_about_the_page_of_the_file_or_about_another_record(self):
        file = {"kind": "removed", "attacker": "a", "needs": {"LINK": "sent to them"}, "steps": [
            {"as": "b", "method": "POST", "path": "/bills", "headers": key("B"), "files": {"f": {"filename": "a.txt", "text": "{mark}"}}},
            {"as": "b", "path": "/bills", "headers": key("B"), "save": {"LINK": "match:/files/([^\"]+)", "BILL": "match:/bills/([0-9]+)"}},
            {"as": "a", "method": "POST", "path": "/bills/${BILL}/delete", "headers": key("A"), "control": True, "expect": "refused"},
            {"as": "b", "path": "/files/${LINK}", "headers": key("B"), "expect": "shows"},
            {"as": "a", "method": "POST", "path": "/restore", "headers": key("A"), "files": {"f": {"filename": "a.zip", "zip": {"uploads/${LINK}": "x"}}}},
            {"as": "b", "path": "/files/${LINK}", "headers": key("B"), "decides": True, "expect": "hides"}]}
        confirm.check(file, ACCOUNTS)
        self.bad("must be about the same record", file, 2, path="/bills/7/delete")
        listed = {**REMOVED, "steps": [{"as": "b", "method": "POST", "path": "/notes", "headers": key("B"), "json": {"text": "{mark}"}, "save": {"MADE": "json:id"}}, {**REMOVED["steps"][1], "path": "/notes/${MADE}"},
                                       *({**step, "path": "/notes"} if step["as"] == "b" else step for step in REMOVED["steps"][2:])]}
        confirm.check(listed, ACCOUNTS)  # The list and the attack name no record.
        self.bad("must be about the same record", listed, 1, path="/notes/${NOTE_B}")
        plan = {"as": "b", "method": "POST", "path": "/plans", "headers": key("B")}
        remove = {"as": "a", "method": "POST", "path": "/plans/delete", "headers": key("A")}
        look = {"path": "/plans", "expect": "shows"}
        other = {"kind": "removed", "attacker": "a", "needs": {"PLAN_D": "can be guessed"}, "steps": [
            {"as": "d", "method": "POST", "path": "/signup", "json": {"name": "dora", "password": "Dora-pass-1"}, "save": {"D_LOGIN": "cookies"}},
            {**plan, "json": {"name": "{number}"}, "save": {"PLAN_TWO": "json:name"}}, {**plan, "as": "d", "headers": {"Cookie": "${D_LOGIN}"}, "json": {"name": "{mark}"}, "save": {"PLAN_D": "json:name"}},
            {**remove, "json": {"name": "${PLAN_TWO}"}, "control": True, "expect": "refused"}, {**look, "as": "b", "headers": key("B")}, {**look, "as": "d", "headers": {"Cookie": "${D_LOGIN}"}},
            {**remove, "json": {"name": "${PLAN_D}"}}, {**look, "as": "d", "headers": {"Cookie": "${D_LOGIN}"}, "expect": "hides", "decides": True}]}
        confirm.check(other, ACCOUNTS)
        self.bad("sees it again after the refusal", other, 4, drop=["expect"])  # The app may have deleted it and answered the same.
        self.bad("sees it again after the refusal", other, 3, path="/plans/remove")

    def test_the_mark_in_a_sign_up_is_repaired_for_a_deletion(self):
        proof = copy.deepcopy(REMOVED)
        proof["steps"].insert(0, {"as": "a", "method": "POST", "path": "/profile", "headers": key("A"), "json": {"name": "a-{mark}", "password": "{password_a}"}})
        fixed, changed = confirm.tidy(proof, ACCOUNTS)
        self.assertEqual((fixed["steps"][0]["json"]["name"], confirm.check(fixed, ACCOUNTS), len(changed)), ("a-fixed-text", 5, 1))

    def shipped(self, answers, second=None, accounts=WITH_KEY, proof=SHIPPED):
        runs, self.asked = [answers, second or answers], []

        def ask(started, requests, values):
            self.asked.append((started, values))
            return {"ok": True, "text": "\n".join(map(json.dumps, runs[len(self.asked) - 1]))}
        return second_opinion.Proofs(accounts, ask).run(proof)

    def test_a_shipped_key_is_proven_without_our_own_key(self):
        good = [ok(carries=["TOKEN_B"]), ok(carries=["TOKEN_A"]), ok(422), ok(mark=True)]  # 422 is how one library refuses a signature.
        result = self.shipped(good)
        self.assertTrue(result["proven"], result)
        self.assertIn("its own default for APP_KEY", " ".join(result["notes"]))
        self.assertEqual([started["env"] for started, _ in self.asked], [{"MODE": "test"}] * 2)  # The app must fall back to its default.
        self.assertEqual(WITH_KEY["env"]["APP_KEY"], "ours-for-practice")
        self.assertEqual(self.asked[0][1]["key"], SHIPPED["key"])
        for position, answer, words in ((1, ok(mark=True), "should not be"), (2, ok(200, mark=True), "should not be"), (2, ok(200), "expected a refusal"), (2, ok(500), "a crash proves nothing"),
                                        (3, ok(422), "not in the answer"), (3, ok(mark=True, carries=["FILE_B"]), "cannot be guessed")):
            with self.subTest(position=position, answer=answer):
                answers = [*good[:position], answer, *good[position + 1:]]
                self.assertIn(words, self.shipped(answers)["reason"])
                self.assertFalse(self.shipped(good, answers)["proven"])

    def test_a_shipped_key_needs_two_fair_comparisons_and_a_key_that_is_not_ours(self):
        def bad(words, accounts=WITH_KEY, position=None, **changes):
            proof = copy.deepcopy(SHIPPED)
            (proof if position is None else proof["steps"][position]).update(changes)
            with self.subTest(words), self.assertRaisesRegex(confirm.ProofError, words):
                confirm.check(proof, accounts)
        made = SHIPPED["key"]
        self.assertEqual(confirm.check(SHIPPED, WITH_KEY), 3)
        confirm.check({**SHIPPED, "key": {name: value for name, value in made.items() if name != "setting"}}, ACCOUNTS)  # Our setup sets nothing.
        bad("does not set SECRET. It sets APP_KEY, MODE", key={**made, "setting": "SECRET"})
        bad("our own setup gives the app this key", {**WITH_KEY, "env": {"APP_KEY": "x", "OTHER": "please-change-me"}})
        bad("our own setup gives the app this key", {**WITH_KEY, "start": ["sh", "-c", "APP_KEY=please-change-me python3 app.py"]})
        bad("our own setup gives the app this key", key={**made, "value": "ours-for-practice", "setting": None})
        bad("algorithm must be one of", key={**made, "algorithm": "none"})
        bad("claims use USER_B", key={**made, "claims": {"sub": "${USER_B}"}})
        bad("needs \"key\"", key=None)
        bad("needs \"key\"", key={**made, "claims": {}})
        bad("must be \"visitor\"", attacker="a")
        bad("go into headers", position=3, path="/notes?key={token}")
        bad("only the attacker may send", position=1, headers={"X-Key": "{token}"})
        bad("must send {token} in its headers", position=3, headers={"X-Key": "{wrong_token}"})
        bad("exactly the deciding request with {wrong_token}", position=2, path="/other")
        bad("exactly the deciding request with {wrong_token}", position=2, headers={"X-Key": "{wrong_token}", "X-More": "1"})
        bad("exactly the deciding request with {wrong_token}", position=2, control=False)
        bad("with their prepared login", position=1, path="/other")
        bad("with their prepared login", position=1, headers={})
        bad("must not send the mark", position=2, json={"text": "{mark}"})
        bad("somebody else's login: TOKEN_B", needs={"TOKEN_B": "found it"})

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
        self.bad("NAME of at least three capitals", READ, 0, save={"small": "json:id"})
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
        self.assertRegex(saved["day"], r"^20\d\d-\d\d-\d\d$")  # For the dates in it, when somebody tries it later.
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

    def test_short_names_say_what_they_hold(self):
        proof = copy.deepcopy(READ)
        proof["steps"][:0] = [{"as": "d", "path": "/login", "save": {"N": "match:csrfNonce': \"([^\"]+)\"", "C": "cookies"}},
                              {"as": "d", "method": "POST", "path": "/login", "headers": {"Cookie": "${C}"}, "form": {"nonce": "${N}"}, "save": {"ID": "json:id"}}]
        with self.assertRaisesRegex(confirm.ProofError, "N must be a NAME"):
            confirm.check(proof, self.ACCOUNTS)
        fixed, changed = self.tidy({**proof, "needs": {"ID": "on the page"}})
        self.assertEqual([step.get("save") for step in fixed["steps"][:2]], [{"N_CSRF": "match:csrfNonce': \"([^\"]+)\"", "C_LOGIN": "cookies"}, {"ID_VALUE": "json:id"}])
        self.assertEqual((fixed["steps"][1]["headers"], fixed["steps"][1]["form"], fixed["needs"]), ({"Cookie": "${C_LOGIN}"}, {"nonce": "${N_CSRF}"}, {"ID_VALUE": "on the page"}))
        self.assertIn("C is now C_LOGIN", changed[0])
        self.assertEqual(confirm.check(fixed, self.ACCOUNTS), 4)

    def test_a_short_name_hides_no_login(self):
        """The longer name comes from the place, so a stolen login is still seen as one."""
        proof = {"kind": "read", "attacker": "a", "needs": {"T": "it is in a link"}, "steps": [
            {"as": "d", "method": "POST", "path": "/login", "json": {"password": "Own-pass-1"}, "save": {"T": "json:token"}},
            {"as": "d", "method": "POST", "path": "/notes", "headers": {"X-Key": "${T}"}, "json": {"text": "{mark}"}},
            {"as": "a", "path": "/notes", "headers": key("A"), "control": True, "expect": "hides"},
            {"as": "d", "path": "/notes", "headers": {"X-Key": "${T}"}, "expect": "shows"},
            {"as": "a", "path": "/notes?key=${T}", "headers": key("A"), "decides": True, "expect": "shows"}]}
        answer = second_opinion.Proofs(self.ACCOUNTS).run(proof)
        self.assertIn("cannot need somebody else's login: T_LOGIN", answer["refused"])

    def test_one_short_name_for_two_things_stays_refused(self):
        proof = copy.deepcopy(READ)
        proof["steps"][:0] = [{"as": "d", "path": "/login", "save": {"X": "cookies"}}, {"as": "d", "path": "/me", "headers": {"Cookie": "${X}"}, "save": {"X": "json:id"}}]
        self.assertEqual(self.tidy(proof), (proof, []))

    def visitor(self):
        """Somebody else is refused, but the attacker is a visitor."""
        proof = {**copy.deepcopy(READ), "attacker": "visitor"}
        proof["steps"][2] = {"as": "visitor", "path": "/search?id=${NOTE_B}", "decides": True, "expect": "shows"}
        proof["steps"][1]["headers"] = {**key("A"), "Accept": "application/json"}
        return proof

    def test_a_visitor_makes_the_comparison_too(self):
        proof = self.visitor()
        with self.assertRaisesRegex(confirm.ProofError, "must show the attacker being refused"):
            confirm.check(proof, self.ACCOUNTS)
        fixed, changed = self.tidy(proof)
        self.assertEqual(fixed["steps"][2], {"as": "visitor", "path": "/notes/${NOTE_B}", "headers": {"Accept": "application/json"}, "control": True, "expect": "hides"})
        self.assertEqual((len(fixed["steps"]), len(changed), confirm.check(fixed, self.ACCOUNTS)), (5, 1, 3))
        # Everybody may read this app's notes, so the added request sees the note and nothing is proven.
        answers = [ok(), ok(403), ok(mark=True), ok(mark=True), ok(mark=True)]
        self.assertIn("should not be", confirm.judge({**fixed, "needs": {"NOTE_B": "public"}}, 3, answers, self.ACCOUNTS)[0])

    def test_somebody_with_an_account_makes_their_own_comparison(self):
        proof = {**copy.deepcopy(READ), "attacker": "d"}
        proof["steps"][2]["as"] = "d"
        self.assertEqual(self.tidy(proof)[1], [])

    def test_the_same_request_with_harmless_input_is_the_control(self):
        for good in (FILE, OPENS, WRITES, RUNS):
            proof = copy.deepcopy(good)
            del proof["steps"][0]["control"], proof["steps"][0]["expect"]
            with self.assertRaises(confirm.ProofError):
                confirm.check(proof, self.ACCOUNTS)
            fixed, changed = self.tidy(proof)
            self.assertEqual((fixed, len(changed)), (good, 1))
        proof["steps"][0]["path"] = "/another"  # Another feature says nothing about this one.
        self.assertEqual(self.tidy(proof), (proof, []))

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

    def test_a_sign_out_only_ends_the_login_that_signs_out(self):
        def proof(login="A", saved=None, **out):
            made = copy.deepcopy(ENDED)
            made["steps"][0]["save"] = saved or {"OLD_LOGIN": "json:t"}
            made["steps"][1] = {"as": "a", "method": "POST", "path": "/logout", "headers": key(login) if len(login) == 1 else {"X-Key": "${%s}" % login}, "ends": True, **out}
            return made
        with self.assertRaisesRegex(confirm.ProofError, "rightly leaves another one signed in. So request 2 must sign out the very login .* a sends it with the login that c saved"):
            confirm.check(proof(), self.ACCOUNTS)  # Two browsers, and only one of them signs out.
        confirm.check(proof("OLD_LOGIN"), self.ACCOUNTS)
        both = {"OLD_COOKIE": "cookies", "OLD_LOGIN": "json:t"}
        confirm.check(proof("OLD_COOKIE", both), self.ACCOUNTS)  # The token came with the cookie that signs out.
        for more in ({"path": "/logout-all"}, {"path": "/users/sign_out/everywhere"}, {"path": "/logout?scope=global"}, {"json": {"scope": "global"}}, {"path": "/sessions/others/logout"}):
            with self.subTest(more=more):  # This one should end every login.
                confirm.check(proof(**more), self.ACCOUNTS)
        for path in ("/allauth/logout", "/install/signout", "/api/log_off", "/auth/logoff?next=/", "/Account/LogOut"):
            with self.subTest(path=path), self.assertRaisesRegex(confirm.ProofError, "very login"):
                confirm.check(proof(path=path), self.ACCOUNTS)
        changed = proof()
        changed["steps"].insert(1, copy.deepcopy(ENDED["steps"][1]))  # A new password should end the other logins too.
        confirm.check(changed, self.ACCOUNTS)
        borrowed = copy.deepcopy(ENDED)
        borrowed["steps"][1]["headers"] = {"X-Key": "${OLD_LOGIN}"}
        with self.assertRaisesRegex(confirm.ProofError, "is a login of the attacker"):
            confirm.check(borrowed, self.ACCOUNTS)  # Only a sign-out may use it.

    def test_a_refused_change_ends_nothing(self):
        at = confirm.check(ENDED, self.ACCOUNTS)
        for status, words in ((200, None), (302, None), (400, "the app refused it with 400, so nothing has ended"), (405, "refused it with 405"), (500, "a crash proves nothing")):
            with self.subTest(status=status):
                answers = copy.deepcopy(GOOD["ended"])
                answers[1]["status"] = status
                reason = confirm.judge(ENDED, at, answers, self.ACCOUNTS)[0]
                self.assertIn(words, reason) if words else self.assertIsNone(reason)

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

"""Comparing places that do the same job, with a scripted model. Nothing leaves this machine."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "tests")]
import cli
import compare
import hunt
import llm
import snapshot
from test_loop import call, reply

APP = "def login(user):\n    session.cycle_key()\n    session['user'] = user\n\ndef sign_up(user):\n    session['user'] = user.id\n\ndef one(): pass\ndef two(): pass\ndef three(): pass\n"
LOGIN, SIGN_UP = {"file": "app.py", "line": 3, "code": "session['user'] = user"}, {"file": "app.py", "line": 6, "code": "session['user'] = user.id"}
FINDING = dict(idea="old-session", bug_type="login", title="Signing up keeps the old session", entry_point="POST /sign-up", attacker_needs="n", impact="i", trace=[SIGN_UP], confidence="high")
DIFFERENCE = "Logging in makes a new session key. Signing up keeps the key the visitor came with."


def pair(number, first=LOGIN, second=SIGN_UP, **more):
    return call("compare_places", number, **{"job": "Both of them start a session.", "first": first, "second": second, "difference": DIFFERENCE, "result": "safe", **more})


def line(number):
    return {"file": "app.py", "line": number, "code": APP.splitlines()[number - 1]}


class CompareTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "repo").mkdir()
        (self.root / "repo/app.py").write_text(APP)
        snapshot.create(self.root / "repo", self.root / "snap")

    def go(self, replies, function):
        replies, sent = list(replies), []

        def send(client, url, data, headers):
            sent.append(json.loads(data))
            return replies.pop(0)
        with mock.patch.dict("os.environ", {"OPENROUTER_API_KEY": "FAKE"}), mock.patch.object(llm.Client, "_send", send):
            return function(), sent

    def test_a_difference_becomes_a_lead_and_the_run_goes_on_until_enough_pairs_were_sent(self):
        config = self.root / "hunt.json"
        config.write_text(json.dumps({"cases": {}, "role": "compare", "notes": "NOTES", "compare": ["- POST /login: app.py:2 `session.cycle_key()`"] * 30}))
        replies = [reply(calls=[pair(1, result="lead", idea="old-session"), call("record_finding", 2, **FINDING), pair(3, result="lead", idea="old-session"), pair(4, first=SIGN_UP, second=LOGIN), pair(5, second=LOGIN)]),
                   reply("Done."), reply(calls=[pair(10 + n, first=line(n), second=line(n + 1)) for n in (1, 5, 8, 9)]), reply("Done.")]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code, sent = self.go(replies, lambda: cli.main(["hunt", str(self.root / "snap"), str(self.root / "run"), str(config)]))
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("Compared 5 pairs of places that do the same job. 1 of them became leads.", out.getvalue())
        opening, last = sent[0]["messages"][1]["content"], json.dumps(sent[-1]["messages"])
        self.assertIn("NOTES", opening)
        self.assertEqual(opening.count("POST /login"), 30)
        for words in ("save it with record_finding first", "this pair was already sent", "must be two different places", "You have compared 1 pairs and need at least 5."):
            self.assertIn(words, last)
        self.assertNotIn("run_proof", {tool["function"]["name"] for tool in sent[0]["tools"]})
        saved = json.loads((self.root / "run/findings.json").read_text())["findings"]
        self.assertEqual([(f["id"], f["state"]) for f in saved], [("old-session", "LEAD")])
        self.assertEqual(json.loads((self.root / "run/compare.json").read_text())[0]["idea"], "old-session")

    def test_the_list_names_what_protects_each_entry_point(self):
        closed = {"10": {"entry": "10. GET /b (b.py:1)", "result": "lead", "idea": "leak"}, "2": {"entry": "2. GET /a (a.py:1)", "result": "protected", "check": {"file": "a.py", "line": 4, "code": "  check(user)" + "x" * 200}},
                  "3": {"entry": "3. GET /c", "result": "not_reachable", "check": {}}}
        lines = compare.listing([{"closed": closed}, {}])
        self.assertEqual(lines, ["- GET /a (a.py:1): a.py:4 `check(user)" + "x" * 89 + "`", "- GET /b (b.py:1): saved as a lead already (leak)"])
        _, sent = self.go([reply("Done.")] * 20, lambda: compare.run(llm.Client(self.root / "cost.jsonl"), self.root / "snap", self.root / "long", "", ["- " + "y" * 998] * 200, max_turns=3))
        self.assertLess(len(sent[0]["messages"][1]["content"]), compare.MAX_LIST + 5000)
        self.assertIn("The list goes on", sent[0]["messages"][1]["content"])

    def test_only_the_compare_role_has_a_list(self):
        path = self.root / "c.json"
        for more, good in (({"role": "compare", "compare": ["- a"]}, True), ({"role": "compare"}, False), ({"role": "compare", "compare": []}, False), ({"role": "compare", "compare": "a"}, False),
                           ({"role": "read", "compare": ["- a"]}, False), ({"compare": ["- a"]}, False), ({"role": "compare", "compare": ["- a"], "cases": {"idor": "x"}}, False)):
            path.write_text(json.dumps({"cases": {}, "notes": "", **more}))
            with self.subTest(more=more):
                if good:
                    self.assertEqual(hunt.load_config(path)["role"], "compare")
                else:
                    self.assertRaises(ValueError, hunt.load_config, path)


if __name__ == "__main__":
    unittest.main()

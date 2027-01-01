"""The second opinion, with a scripted model and no containers. Nothing leaves this machine."""
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "setup"), str(ROOT / "tests")]
import challenge
import confirm
import combine
import llm
import second_opinion
import snapshot
from test_loop import call, reply

LINE = {"file": "app.py", "line": 2, "code": "check(user)"}


def finding(number, **more):
    return {"id": f"f{number}", "title": f"Bug {number}", "type": "login", "state": "LEAD", "severity": "critical", "confidence": "high", "entry_point": "GET /", "attacker_needs": "a",
            "impact": "i", "trace": [LINE], "hunts": ["one"], "also": [], "model": "deepseek-flash", **more}



class ReportTests(unittest.TestCase):
    """What the reviewer writes for the app's developers when it has proven a claim."""
    GOOD = {"title": "Anybody can export notes", "problem": "The export never asks who you are.", "cause": "`export()` in `app.py:1` has no check.", "steps": ["Save a note.", "Open `/export/1` signed out. It downloads, and should not."],
            "impact": "All notes are readable.", "fix": "Check the owner."}

    def review(self, proven=(1,), claims=2):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        repo = Path(folder.name) / "repo"
        (repo / "app/[id]").mkdir(parents=True)
        (repo / "app.py").write_text("return note\n")
        (repo / "app/[id]/page.tsx").write_text("a\nb\n")
        snapshot.create(repo, repo.with_name("snap"))
        review = challenge.Review(challenge.FileTools(repo.with_name("snap")), [finding(n) for n in range(1, claims + 1)], live=lambda message: None)
        review.proofs = {claim: claim for claim in proven}
        return review

    def test_the_example_in_the_instructions_is_a_good_report(self):
        example = json.loads(challenge.PROOF.split("```json")[1].split("```")[0])
        review = self.review()
        with mock.patch.object(challenge, "PLACE", re.compile("(never)(x)(y)")):  # The imaginary app is not on disk.
            self.assertEqual(example, review.written(example))
        self.assertIn(example["problem"], challenge.opening([finding(1)], {"notes": "n", "names": []})[0]["content"])

    def test_a_proven_claim_is_asked_for_its_report_once(self):
        review = self.review()
        self.assertIn("Still to judge: claim 2. Claim 1 is proven, so its developers get a report", review.judge(1, "holds", "r", "high"))
        self.assertIn("All claims are judged", self.review(claims=1).judge(1, "holds", "r", "high", report=self.GOOD))
        said = review.judge(1, "holds", "r", "high")  # It did not write one. The verdict counts all the same.
        self.assertEqual("Saved. Still to judge: claim 2.", said)
        self.assertNotIn("report", review.verdicts[1])

    def test_only_a_proven_claim_that_holds_needs_one(self):
        for proven, verdict in (((), "holds"), ((1,), "unsure")):
            with self.subTest(verdict=verdict):
                review = self.review(proven, claims=1)
                self.assertEqual("Saved. All claims are judged.", review.judge(1, verdict, "r", "high", report=self.GOOD))
                self.assertNotIn("report", review.verdicts[1])
        self.assertNotIn("report", challenge.Review(None, [], None).tools()[0].schema()["function"]["parameters"]["properties"])

    def test_a_report_survives_a_second_verdict(self):
        review = self.review(claims=1)
        review.judge(1, "holds", "r", "high", report=self.GOOD)
        review.judge(1, "holds", "better reason", "medium")
        self.assertEqual((self.GOOD, "medium"), (review.verdicts[1]["report"], review.verdicts[1]["severity"]))

    def test_a_report_that_strangers_cannot_use_is_refused_but_not_the_verdict(self):
        for change, words in (({"fix": " "}, "each filled in"), ({"steps": "Open it."}, "steps as a list"), ({"steps": []}, "each filled in"), ({"problem": "x" * 9000}, "too long"), ({"steps": ["Save {mark}."]}, "{mark}"), ({"cause": "See ${NOTE_ID}."}, "${NOTE_ID}"),
                              ({"steps": ["Sign in with Practice-pass-A1."]}, "Practice-pass-A1"), ({"problem": "As claim 2 says."}, "claim 2"), ({"cause": "In `app.py:2`."}, "app.py:2 is not in the project"), ({"cause": "In other/app.py:1."}, "other/app.py:1 is not"), ({"cause": "In `app.py:1-9`."}, "app.py:1-9 is not in the project")):
            with self.subTest(change=str(change)[:60]):
                review = self.review(claims=1)
                said = review.judge(1, "holds", "r", "high", report={**self.GOOD, **change})
                self.assertIn("Saved, but without the report", said)
                self.assertIn(words, said)
                self.assertEqual("holds", review.verdicts[1]["verdict"])
        for cause in ("It is open (app.py:1).", "Next.js page `app/[id]/page.tsx:2`.", "Both lines, app/[id]/page.tsx:1-2.", "Send it to http://localhost:8080 or 127.0.0.1:8000.", "The template says ${note.text}."):
            with self.subTest(cause=cause):
                self.assertEqual(cause, self.review().written({**self.GOOD, "cause": cause})["cause"])


class FormTests(unittest.TestCase):
    ACCOUNTS = {"other": ["TOKEN_B", "COOKIES_B"], "steps": [{"path": "/login", "save": {"TOKEN_A": "json:t", "TOKEN_B": "json:t", "COOKIES_B": "cookies"}}], "plant": [], "env": {"APP_KEY": "ours"}}
    KEY = {"value": "please-change-me", "file": "config.py", "line": 6, "setting": "APP_KEY", "claims": {"sub": "1"}}

    def test_every_kind_has_a_form_that_the_real_rules_accept(self):
        self.assertEqual(set(challenge.FORMS), set(confirm.KINDS))
        for kind, (attacker, steps) in challenge.FORMS.items():
            with self.subTest(kind):
                proof = {"kind": kind, "attacker": attacker, "steps": steps, "needs": {}, **({"key": self.KEY} if kind == "default_key" else {})}
                self.assertTrue(steps[confirm.check(proof, self.ACCOUNTS)]["decides"])
                self.assertEqual(confirm.tidy(proof, self.ACCOUNTS), (proof, []))
                self.assertFalse([field for step in steps for field in step if field not in challenge.STEP["properties"]])

    def test_the_forms_are_in_the_instructions(self):
        text = challenge.opening([finding(1)], {"notes": "", "names": []})[0]["content"]
        for kind in confirm.KINDS:
            self.assertEqual(text.count(challenge.form(kind)), 1, kind)
        self.assertNotIn("[[", text)
        self.assertIn("  a GET /notes/${NOTE} | login ${TOKEN_A} | hides control\n", text)
        self.assertIn('| login ${TOKEN_A} | times 5\n', text)


class ChallengeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "repo").mkdir()
        (self.root / "repo/app.py").write_text("def page(user):\ncheck(user)\n")
        snapshot.create(self.root / "repo", self.root / "snap")
        self.files = challenge.FileTools(self.root / "snap")
        self.answer = {"ok": True, "text": "status 401"}

    def review(self, count=2):
        return challenge.Review(self.files, [finding(n) for n in range(count)], lambda requests: self.answer)

    def refused(self, words, function, *arguments, **named):
        with self.assertRaisesRegex(challenge.ToolError, words):
            function(*arguments, **named)

    def test_wrong_needs_a_test_or_the_exact_line(self):
        review = self.review()
        self.refused("wrong needs", review.judge, 1, "wrong", "I doubt it", "none")
        self.refused("does not say that", review.judge, 1, "wrong", "stopped", "none", [{**LINE, "code": "invented()"}])
        self.assertIn("claim 2", review.judge(1, "wrong", "stopped", "none", [dict(LINE)]))
        self.refused("wrong needs", review.judge, 2, "wrong", "tested claim 1 only", "none")
        review.try_requests(2, [{"path": "/"}])
        self.assertIn("All claims are judged", review.judge(2, "wrong", "refused", "none"))

    def test_a_copy_that_did_not_answer_is_not_a_test(self):
        review, self.answer = self.review(1), {"ok": False, "text": "crashed"}
        self.assertEqual(review.try_requests(1, [{"path": "/"}]), "crashed")
        self.refused("wrong needs", review.judge, 1, "wrong", "it crashed", "none")

    def test_tests_and_requests_are_limited(self):
        review = self.review(1)
        self.refused("send 1 to", review.try_requests, 1, [{"path": "/"}] * 16)
        for _ in range(challenge.TESTS_PER_FINDING):
            review.try_requests(1, [{"path": "/"}])
        self.refused("judge it now", review.try_requests, 1, [{"path": "/"}])
        self.refused("no claim", review.judge, 5, "holds", "r", "low")

    def test_a_plan_that_failed_while_preparing_says_so(self):
        steps = [{"as": "b", "path": "/guessed/1"}, {"as": "b", "method": "POST", "path": "/notes"}, {"as": "a", "path": "/notes/1", "control": True}, {"as": "a", "path": "/export", "decides": True}]
        for reason, words in (("Copy 1, request 1 as b: B_CSRF was not in the answer (status 404)", "/guessed/1 does not exist, or b may not see it"), ("Copy 1, request 2 as b: NOTE was not in the answer (status 302)", "b has to sign in for /notes"),
                              ("Copy 1, request 1 as b: B_CSRF was not in the answer (status 200)", "/guessed/1 opened, but"), ("Copy 2, request 2 as b: the app answered 500, and a crash proves nothing here", "the app crashed on /notes"),
                              ("Copy 1, request 3 as a: NOTE was not in the answer (status 404)", ""), ("Copy 1, request 4 as a: the mark is not in the answer (status 200)", ""), ("Copy 1, request 1 as b: the mark is not in the answer (status 200)", "")):
            with self.subTest(reason):
                review = self.review(1)
                self.answer = {"proven": False, "reason": reason, "answers": "{}"}
                told = review.prove(1, "read", "a", steps)
                self.assertIn("3 tries left", told)  # It still counts as a try.
                self.assertEqual("the bug was not tested yet" in told, bool(words))
                self.assertIn(words, told)

    def test_a_plan_that_is_refused_again_gets_more_help(self):
        review = self.review(1)
        self.answer = {"refused": "exactly one request needs decides"}
        def words(path):
            with self.assertRaises(challenge.ToolError) as caught:
                review.prove(1, "other_site", "visitor", [{"path": path}])
            return str(caught.exception)
        first, second, other, third = words("/a"), words("/a"), words("/b"), words("/a")
        self.assertNotIn("The form of this kind", first)
        self.assertIn("The form of this kind again:\n- `other_site`", second)
        self.assertIn("the very plan that was refused before", second)
        self.assertNotIn("the very plan", other)
        self.assertIn("judge the claim without a proof", third)
        for kind in confirm.KINDS:
            self.assertTrue(challenge.form(kind), kind)
        self.assertEqual(challenge.form("made-up"), "")

    def test_only_the_program_outside_can_prove_a_claim(self):
        review = self.review(1)
        self.answer = {"refused": "exactly one request needs decides"}
        for _ in range(9):  # A proof that was never started costs no try.
            self.refused("exactly one", review.prove, 1, "read", "a", [])
        self.answer = {"proven": False, "reason": "Copy 1, no mark", "answers": "{}"}
        self.assertIn("3 tries left", review.prove(1, "read", "a", []))
        self.answer = {"proven": True, "reason": "", "answers": "", "number": 7}
        self.assertIn("PROVEN", review.prove(1, "read", "a", []))
        self.refused("you proved this claim", review.judge, 1, "wrong", "r", "none", [dict(LINE)])
        review.judge(1, "holds", "r", "low")
        self.assertEqual(review.verdicts[1]["proof"], 7)
        review.prove(1, "read", "a", []), review.prove(1, "read", "a", [])
        self.refused("judge it now", review.prove, 1, "read", "a", [])

    def test_a_shipped_key_must_stand_in_the_project(self):
        review, sent = self.review(1), []
        review.live = lambda message: sent.append(message) or {"proven": True, "reason": "", "answers": "", "number": 0}
        key = {"value": "check", "file": "app.py", "line": 40, "claims": {"sub": "b"}}
        self.assertIn("PROVEN", review.prove(1, "default_key", "visitor", [{"path": "/", "headers": {"X-Key": "{token}"}}], key=key))
        self.assertEqual(sent[0]["prove"]["key"], {**key, "line": 2})  # The number is put right.
        self.assertEqual(challenge.examples(review.worked), "")
        self.refused("does not contain that key", review.prove, 1, "default_key", "visitor", [], key={**key, "value": "chec"})  # Only part of a word.
        self.refused("needs \"key\"", review.prove, 1, "default_key", "visitor", [])
        self.refused("needs \"key\"", review.prove, 1, "default_key", "visitor", [], key={"value": "check"})
        (self.files.root / ".env.example").write_text("APP_KEY=check\n")
        self.refused("is a test or an example", review.prove, 1, "default_key", "visitor", [], key={**key, "file": ".env.example"})
        self.files.excluded = [*self.files.excluded, "app.py"]
        self.refused("is a test or an example", review.prove, 1, "default_key", "visitor", [], key=key)
        self.assertEqual(len(sent), 1)

    def test_a_proof_stays_when_the_reviewer_runs_out_of_turns(self):
        review = self.review(3)
        review.judge(1, "holds", "read it", "low")
        self.answer = {"proven": True, "reason": "", "answers": "", "number": 4}
        review.prove(2, "read", "a", [])
        review.keep_proven()
        self.assertEqual(sorted(review.verdicts), [1, 2])
        self.assertEqual((review.verdicts[1]["verdict"], review.verdicts[1]["proof"]), ("holds", None))
        self.assertEqual((review.verdicts[2]["verdict"], review.verdicts[2]["proof"]), ("unsure", 4))

    def test_the_reviewer_knows_the_guides(self):
        """They say what is meant to be that way. The code and its tests do not."""
        for name in ("README.md", "docs/guide.md", "docs/deep/api.rst", "LICENSE.md", "CONTRIBUTING.md", "CLAUDE.md", "node_modules/x/README.md", "tests/notes.md", "docs/logo.png"):
            path = self.root / "more" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("text\n")
        snapshot.create(self.root / "more", self.root / "more-snap")
        found = challenge.guides(challenge.FileTools(self.root / "more-snap"))
        self.assertEqual(found, ["README.md", "docs/guide.md", "docs/deep/api.rst"])
        self.assertIn("README.md, docs/guide.md", challenge.opening([finding(1)], None, found)[1]["content"])
        self.assertNotIn("own guides", challenge.opening([finding(1)])[1]["content"])
        self.assertTrue(challenge.listed([f"docs/{n}.md" for n in range(30)]).endswith("docs/24.md, and 5 more"))
        self.answer = {"proven": True, "reason": "", "answers": "", "number": 0}
        self.assertIn("search the project's guides", self.review(1).prove(1, "read", "a", []))

    def test_a_proven_finding_comes_first_and_says_how(self):
        proof = {"proven": True, "kind": "read", "copies": 2, "needs": {"FILE_B": "an old link"}, "notes": ["a visitor without an account sees it too"]}
        data = {"target": {}, "findings": [finding(1), finding(2, severity="low", proof=proof, missing="a test")]}
        combine.add_opinions(data, [None, {"verdict": "wrong", "severity": "low", "reason": "r", "tests": [], "trace": [], "model": "m"}])
        text = combine.render(data)
        self.assertEqual([f["id"] for f in data["findings"]], ["f2", "f1"])
        for words in ("1 proven, 1 unproven", "**State:** proven", "shown on 2 fresh copies; a visitor", "**The attacker must also know:** FILE"):
            self.assertIn(words, text)
        self.assertNotIn("Still to show", text)

    def talk(self, replies, findings, about, answers=()):
        replies, sent, config = list(replies), io.StringIO(), llm.load_config()
        client, asked = llm.Client(self.root / "cost.jsonl", config, sleep=lambda _: None), []

        def send(url, data, headers):
            asked.append(json.loads(data))
            return replies.pop(0)
        live = challenge.outside(sent, io.StringIO("".join(json.dumps(a) + "\n" for a in answers)))
        with mock.patch.dict("os.environ", {"OPENROUTER_API_KEY": "FAKE"}), mock.patch.object(client, "_send", send):
            return *challenge.run(client, self.root / "snap", self.root / "run", findings, about, live=live), asked, sent.getvalue()

    def test_another_model_tests_and_judges_every_finding(self):
        judge = [call("judge", n, claim=n + 1, verdict="holds", reason="r", severity="low") for n in range(4)]
        verdicts, summary, asked, sent = self.talk(
            [reply(calls=[call("try_requests", claim=1, requests=[{"path": "/admin"}])]), reply(calls=judge), reply(calls=judge[:1])],
            [finding(n) for n in range(5)], {"notes": "Two users.", "names": ["TOKEN_A"]}, [{"ok": True, "text": "status 401"}])
        self.assertEqual([v["verdict"] for v in verdicts], ["holds"] * 5)
        self.assertEqual((len(verdicts[0]["tests"]), len(verdicts[1]["tests"])), (1, 0))
        self.assertEqual({body["model"] for body in asked}, {"moonshotai/kimi-k3.1-pro"})
        self.assertEqual(len(asked), 3)  # Nothing is asked after the last verdict of a group.
        self.assertIn("${NAME}", asked[0]["messages"][0]["content"])
        self.assertIn("sends this whole conversation again", asked[0]["messages"][0]["content"])
        self.assertIn("onerror=alert('{mark}')", asked[0]["messages"][0]["content"])
        self.assertEqual(json.loads(sent), {"requests": [{"path": "/admin"}]})

    def test_every_group_has_its_own_budget_and_the_last_ones_are_not_rushed(self):
        for limit, groups in ((None, 3), (10, 3), (2.5, 2), (1.2, 1)):
            config = llm.load_config()
            client, seen = llm.Client(self.root / f"cost-{limit}.jsonl", config), []

            def spend(client, role, start, tools, folder, **more):
                settings = client.config["roles"][role]
                self.assertEqual(client.ledger.spent(settings["cap_group"]), 0)
                self.assertEqual(more["final"][0], ("judge",))
                left = (limit or 99) - client.ledger.spent()
                self.assertLessEqual(settings["cap_usd"] * challenge.loop.LAST_ROOM, left + 1e-9)  # There is always room for the verdicts.
                client.ledger.reserve(settings["cap_group"], 0.90, settings["cap_usd"], settings["max_requests"])
                seen.append(settings["cap_group"])
                return {"usd": 1.0, "turns": 5, "seconds": 9.0, "stopped": "cost limit"}
            with self.subTest(limit=limit), mock.patch.object(challenge.loop, "run", spend):
                verdicts, summary = challenge.run(client, self.root / "snap", self.root / "run", [finding(n) for n in range(12)], limit=limit)
                self.assertEqual((len(set(seen)), summary["usd"], len(verdicts)), (groups, float(groups), 12))

    def test_without_a_copy_there_is_nothing_to_test_with(self):
        verdicts, _, asked, _ = self.talk([reply(calls=[call("judge", claim=1, verdict="unsure", reason="r", severity="low")])], [finding(1)], None)
        self.assertEqual(verdicts[0]["verdict"], "unsure")
        self.assertNotIn("try_requests", json.dumps(asked[0]["tools"]))

    def test_wrong_findings_go_last_but_never_a_proven_one(self):
        verdict = lambda kind, severity: {"verdict": kind, "severity": severity, "reason": "because", "tests": [], "trace": [], "model": "m"}
        data = {"target": {}, "findings": [finding(1), finding(2, severity="low"), finding(3), finding(4, state="REPRODUCED")]}
        combine.add_opinions(data, [verdict("wrong", "none"), verdict("holds", "medium"), None, verdict("wrong", "none")])
        self.assertEqual([f["id"] for f in data["findings"]], ["f4", "f3", "f2", "f1"])
        text = combine.render(data)
        self.assertLess(text.index("Bug 2"), text.index("# Probably wrong"))
        self.assertLess(text.index("# Probably wrong"), text.index("## 4. Bug 1"))
        self.assertEqual(text.count("# Probably wrong"), 1)

    def test_only_the_recognised_public_issue_stays(self):
        known = [{"kind": "issue", "id": f"#{n}", "title": f"Issue {n}", "state": "open", "date": "2026-01-01", "url": "u", "shared": ["x"]} for n in (1, 2)]
        review = challenge.Review(self.files, [finding(1, known=known)])
        self.assertIn('"id": "#2"', challenge.opening(review.findings)[1]["content"])
        self.assertEqual(challenge.shown(finding(1, known=[{**known[0], "turned_down": True}])), challenge.shown(finding(1, known=known[:1])))  # The reviewer judges for itself.
        self.refused("must be one of", review.judge, 1, "holds", "r", "low", known_as="#9")
        for answer, left in (("#2", ["#2"]), ("", [])):
            review.judge(1, "holds", "r", "low", known_as=answer)
            self.assertEqual([item["id"] for item in combine.maybe_known({**review.findings[0], "challenge": review.verdicts[1]})], left)
        self.assertEqual(len(combine.maybe_known(review.findings[0])), 2)

    def test_a_model_never_reviews_itself_under_another_name(self):
        config = json.loads((ROOT / "hunter/config.json").read_text())
        for name in ("deepseek-flash", "deepseek/deepseek-v4.1-flash-1214"):
            self.assertEqual(challenge.role_for([finding(1, model=name)], config), "challenge_other")
        self.assertEqual(challenge.role_for([finding(1, model="moonshotai/kimi-k3.1-pro")], config), "challenge")

    def test_the_reviewer_knows_whether_background_work_is_done(self):
        for workers, words in ((None, "No separate background worker runs"), ([["celery", "-A", "shop", "worker"]], "done by `celery -A shop worker`")):
            folder = self.root / f"app{bool(workers)}/tries"
            folder.mkdir(parents=True)
            accounts = {"steps": [{"save": {"TOKEN_A": "cookies"}}], "plant": [], **({"workers": workers} if workers else {})}
            (folder / "1.json").write_text(json.dumps({"ok": True, "accounts": accounts, "notes": "Notes. "}))
            known = second_opinion.about(folder.parent)[1]
            self.assertTrue(known["notes"].startswith("Notes.\n\n"))
            self.assertIn(words, known["notes"])
            self.assertEqual(known["names"], ["TOKEN_A"])
            self.assertIn("Email is not set up", known["notes"])
            (folder / "1.json").write_text(json.dumps({"ok": True, "accounts": {**accounts, "env": {"SMTP_PORT": "1025"}}, "notes": "Notes. "}))
            self.assertIn("/bughunter-mail/usera@example.com", second_opinion.about(folder.parent)[1]["notes"])
            self.assertNotIn("bughunter-signin", second_opinion.about(folder.parent)[1]["notes"])
            (folder / "1.json").write_text(json.dumps({"ok": True, "accounts": {**accounts, "env": {"OIDC_ISSUER": "http://127.0.0.1:1026"}}, "notes": "Notes. "}))
            self.assertIn("/bughunter-signin/usera@example.com", second_opinion.about(folder.parent)[1]["notes"])
            for number in range(2, 12):  # After a reminder, more than one setup can have passed. The last one counts.
                (folder / f"{number}.json").write_text(json.dumps({"ok": number != 11, "accounts": accounts, "notes": f"Try {number}. "}))
            self.assertTrue(second_opinion.about(folder.parent)[1]["notes"].startswith("Try 10."))

    def groups(self, findings, limit=None, role=None):
        """Which model got which claims, in order, without asking one."""
        seen, ids = [], {finding["title"]: n for n, finding in enumerate(findings)}

        def note(client, own, start, tools, folder, **more):
            text = start[1]["content"]
            seen.append((client.config["roles"][own]["model"].split("/")[-1].split("-")[0], [n for title, n in ids.items() if f'"title": "{title}"' in text]))
            return {"usd": 0.0, "turns": 1, "seconds": 1.0, "stopped": "finished"}
        with mock.patch.object(challenge.loop, "run", note):
            verdicts, _ = challenge.run(llm.Client(self.root / f"cost-{len(list(self.root.iterdir()))}.jsonl"), self.root / "snap", self.root / "run", findings, role=role, limit=limit)
        self.assertEqual(len(verdicts), len(findings))
        return seen

    def test_low_findings_come_last_and_go_to_the_cheap_model(self):
        self.assertEqual(second_opinion.waiting([finding(1, challenge={"verdict": "holds"}), finding(2, severity="low"), finding(3)]), [1, 2])
        self.assertEqual(second_opinion.waiting([{"id": "a"}, {"id": "b"}, {"id": "c", "challenge": {"verdict": "holds"}}], ["b", "c", "d"]), [1])  # Only what somebody chose.
        findings = [finding(1, severity="low"), finding(2), finding(3, severity="low", type="idor"), finding(4, severity="low")]
        self.assertEqual(self.groups(findings), [("kimi", [1]), ("deepseek", [0, 2, 3])])  # Also if it is about other people's data.
        self.assertEqual(self.groups(findings, limit=0.5), [("deepseek", [0, 2, 3])])  # Too little is left for the others.
        self.assertEqual(self.groups(findings, role="challenge_other"), [("kimi", [0, 1, 2, 3])])

    def test_a_verdict_goes_to_its_own_finding(self):
        judge = lambda claim, reason: reply(calls=[call("judge", claim=claim, verdict="holds", reason=reason, severity="low")])
        verdicts, *_ = self.talk([judge(1, "the serious one"), judge(1, "the low one")], [finding(1, severity="low"), finding(2)], None)
        self.assertEqual([(v["reason"], v["model"].split("/")[1][:4]) for v in verdicts], [("the low one", "deep"), ("the serious one", "kimi")])

    def test_claims_about_the_same_file_share_a_conversation(self):
        at = lambda n, name: finding(n, trace=[{**LINE, "file": name}])
        findings = [at(0, "a"), at(1, "b"), at(2, "b"), at(3, "a"), at(4, "b"), at(5, "a"), at(6, "c"), at(7, "a"), at(8, "b")]
        self.assertEqual(challenge.grouped(findings, range(9)), [[0, 3, 5, 7], [1, 2, 4, 8], [6]])
        far = [at(0, "a"), *(at(n, "b") for n in range(1, 12)), at(12, "a")]
        self.assertNotIn(12, challenge.grouped(far, range(13))[0])  # Nothing serious waits for a claim from the end of the list.

    def test_later_claims_see_the_requests_that_worked(self):
        self.assertEqual(challenge.examples([{"steps": [{"path": "/" + "x" * 6000}]}]), "")
        self.assertEqual(challenge.examples([{"steps": [{"path": path}]} for path in ("/long/one", "/a", "/bb", "/a")]), '[{"path": "/a"}]\n\n[{"path": "/bb"}]')
        review, self.answer = self.review(1), {"proven": True, "reason": "", "answers": "", "number": 0}
        review.prove(1, "read", "a", [{"path": "/sign-in"}])
        self.assertIn("/sign-in", challenge.opening([finding(2)], {"notes": "", "names": []}, (), challenge.examples(review.worked))[1]["content"])

    def test_only_marked_lines_count_as_answers(self):
        def tail(command, seconds, data, stop, size):
            mark = json.loads(data)["requests"]["mark"]
            return 0, f'{{"request": 1, "status": 200}}\nlog\n{mark}{{"request": 1, "status": 401}}\n'
        with mock.patch.object(second_opinion.auto_setup, "tail", tail):
            self.assertEqual(second_opinion.answers({}, [{"path": "/"}]), {"ok": True, "text": '{"request": 1, "status": 401}'})
            stopped = second_opinion.answers({}, [{"path": "/"}, {"path": "/"}])
            self.assertFalse(stopped["ok"])
            self.assertIn("stopped by itself (exit code 0) after 1 of 2 requests", stopped["text"])
            self.assertIn('{"request": 1, "status": 401}', stopped["text"])
        with mock.patch.object(second_opinion.auto_setup, "tail", lambda *_: (1, "SETUP: the app did not answer")):
            self.assertIn("did not answer any request", second_opinion.answers({}, [{"path": "/"}])["text"])


if __name__ == "__main__":
    unittest.main()

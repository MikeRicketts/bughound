"""Scoring against known answers, with the model, the keys and the containers replaced."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "setup")]
import known_answers as known


def finding(name):
    return {"id": name, "title": name, "severity": "medium", "challenge": {"verdict": "wrong"}, "proof": {"proven": True}, "hand": {"verdict": "no"}}


def call(number, tool, answer):
    return [{"role": "assistant", "tool_calls": [{"id": str(number), "function": {"name": tool, "arguments": "{}"}}]}, {"role": "tool", "tool_call_id": str(number), "content": answer}]


class KnownAnswerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.folder, self.sent, self.keys = self.root / "known", {}, []
        (self.root / "snap").mkdir()
        (self.root / "snap/snapshot.json").write_text(json.dumps({"repo": "r", "commit": "c"}))
        self.folder.mkdir()
        self.cases([{"answer": "real", "why": "w", "finding": finding("one"), "proof": {"kind": "read"}}, {"answer": "real", "why": "w", "finding": finding("two"), "proof": {"kind": "read"}},
                    {"answer": "no", "why": "w", "finding": finding("three")}, {"answer": "no", "why": "w", "finding": finding("four")}])
        for change in (mock.patch.object(known, "ROOT", self.root), mock.patch.object(known.scan, "run", self.fake), mock.patch.object(known.scan, "keys", self.keys.append), mock.patch.object(known.signal, "signal")):
            change.start()
            self.addCleanup(change.stop)

    def cases(self, claims, **more):
        (self.folder / "cases.json").write_text(json.dumps({"apps": [{"app": "demo", "snapshot": "snap", "claims": claims, **more}]}))

    def fake(self, *command, log=None):
        if command[0] == "pgrep":
            return 1, ""
        place, self.command = Path(command[3]), command
        self.sent = json.loads((place / "all.json").read_text())
        data = json.loads(json.dumps(self.sent))
        for item, verdict, proven in zip(data["findings"], ("holds", "holds", "holds", "wrong"), (True, False, False, False)):
            item["challenge"] = {"verdict": verdict}
            item.update({"proof": {"proven": True}} if proven else {})
        (place / "all.json").write_text(json.dumps(data))
        saved = place / "opinions/x"
        saved.mkdir(parents=True)
        rows = [*call(1, "try_requests", "{}"), *call(2, "prove", "[Refused: request 3: no login]"), *call(3, "prove", "[Data] NOT PROVEN. Copy 1, request 9 failed"), *call(4, "prove", "[Data] PROVEN on two fresh copies.")]
        (saved / "group-1-transcript.jsonl").write_text("".join(json.dumps({"message": row}) + "\n" for row in rows))
        (saved / "cost.jsonl").write_text('{"event": "reserve", "time": 0}\n{"event": "settle", "time": 120, "usd": 0.5}\n')
        return 0, "done"

    def go(self, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = known.main([str(self.folder), *arguments])
        return code, out.getvalue(), err.getvalue()

    def test_a_run_is_scored_and_the_answer_is_not_sent(self):
        code, out, _ = self.go("--run", "before")
        self.assertEqual(code, 0)
        self.assertEqual(self.keys, [True, False])
        self.assertTrue(all(set(item) == {"id", "title", "severity"} for item in self.sent["findings"]))
        self.assertNotIn("answer", json.dumps(self.sent))
        self.assertIn("| before | 1 of 2 | 2 of 2 | 1 of 2 | 1 | 1 | 1 | 4 | 2 | 0.5 |", out)
        self.assertIn("1 x request N: no login", out)
        self.assertIn("exists already", self.go("--run", "before")[2])
        self.assertIn("| before | 1 of 2 | 2 of 2 | 1 of 2 |", self.go("--show")[1])
        data = json.loads((self.folder / "cases.json").read_text())
        data["apps"][0]["claims"][2]["answer"] = "unclear"  # A corrected answer counts for the runs before it too.
        (self.folder / "cases.json").write_text(json.dumps(data))
        self.assertIn("| before | 1 of 2 | 2 of 2 | 0 of 1 |", self.go("--show")[1])

    def test_another_model_can_take_the_same_test(self):
        self.go("--run", "usual")
        self.assertNotIn("--role", self.command)
        self.assertEqual(self.go("--run", "cheap", "--role", "challenge")[0], 0)
        self.assertEqual(self.command[-2:], ("--role", "challenge"))
        roles = json.loads((ROOT / "hunter/config.json").read_text())["roles"]
        self.assertEqual({roles[name]["cap_usd"] for name in ("challenge", "challenge_other", "challenge_glm", "challenge_hy4", "challenge_ember")}, {roles["challenge"]["cap_usd"]})

    def test_the_fake_keys_come_back_after_a_failure(self):
        with mock.patch.object(known.scan, "run", side_effect=[(1, ""), OSError("gone")]):
            self.assertEqual(self.go("--run", "broken")[0], 1)
        self.assertEqual(self.keys, [True, False])

    def test_the_answers_are_checked_without_a_model(self):
        proofs = {"read": {"proven": True, "reason": "ok"}, "cheat": {"refused": "a borrowed login"}}
        with mock.patch.object(known, "build"), mock.patch.object(known.second_opinion, "about", return_value=({}, {})), mock.patch.object(known.second_opinion.auto_setup, "copy_kit"), \
                mock.patch.object(known.second_opinion.Proofs, "run", lambda _, proof: proofs[proof["kind"]]):
            real = {"answer": "real", "why": "w", "finding": finding("one"), "proof": {"kind": "read"}}
            self.cases([real], false_proofs=[{"why": "borrowed", "proof": {"kind": "cheat"}}])
            self.assertEqual(self.go("--check")[0], 0)
            self.cases([{**real, "proof": {"kind": "cheat"}}], false_proofs=[{"why": "borrowed", "proof": {"kind": "read"}}])
            code, out, _ = self.go("--check")
            self.assertEqual((code, out.count("BAD")), (1, 2))
        self.assertEqual(self.keys, [])

    def test_a_real_finding_needs_a_proof(self):
        self.cases([{"answer": "real", "why": "w", "finding": finding("one")}])
        self.assertIn("with a proof", self.go("--show")[2])


if __name__ == "__main__":
    unittest.main()

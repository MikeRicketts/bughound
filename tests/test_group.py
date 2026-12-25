"""Folding repeats, with a scripted model. Nothing leaves this machine."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "tests")]
import combine
import group
import llm
from test_challenge import finding
from test_loop import call, reply


class GroupTests(unittest.TestCase):
    def test_bad_sets_are_refused(self):
        groups = group.Groups(3)
        for claims in ([1], [1, 1], [0, 1], [3, 4]):
            with self.assertRaisesRegex(group.ToolError, "at least two"):
                groups.same_bug(claims, "one check")
        with self.assertRaisesRegex(group.ToolError, "which one change"):
            groups.same_bug([1, 2], " ")
        groups.same_bug([1, 2], "one check")
        with self.assertRaisesRegex(group.ToolError, "already in another set: 2"):
            groups.same_bug([2, 3], "one check")

    def test_the_strongest_stays_and_nothing_is_lost(self):
        findings = [finding(1, severity="low"), finding(2, severity="high", hunts=["two"], also=["Older"]), finding(3, severity="medium"), finding(4, severity="low", state="REPRODUCED")]
        data = {"target": {}, "findings": findings}
        group.fold(data, [{"claims": [1, 2], "fix": "one check"}, {"claims": [3, 4], "fix": "another"}])
        self.assertEqual([f["id"] for f in data["findings"]], ["f4", "f2"])
        self.assertEqual(data["findings"][1]["same_bug"][0]["id"], "f1")
        self.assertEqual((data["findings"][1]["hunts"], data["findings"][1]["also"]), (["one", "two"], ["Bug 1", "Older"]))
        self.assertIn("Bug 3", combine.render(data))

    def test_the_model_sees_the_whole_list_once(self):
        findings, asked = [finding(n) for n in range(3)], []
        replies = [reply(calls=[call("same_bug", claims=[1, 3], fix="one check")]), reply("Finished.")]
        with tempfile.TemporaryDirectory() as folder:
            client = llm.Client(Path(folder) / "cost.jsonl", llm.load_config(), sleep=lambda _: None)

            def send(url, data, headers):
                asked.append(json.loads(data))
                return replies.pop(0)
            with mock.patch.dict("os.environ", {"OPENROUTER_API_KEY": "FAKE"}), mock.patch.object(client, "_send", send):
                groups, summary = group.run(client, Path(folder) / "run", findings)
        self.assertTrue(summary["finished"])
        self.assertEqual(groups, [{"claims": [1, 3], "fix": "one check"}])
        self.assertIn("## Claim 3", asked[0]["messages"][1]["content"])
        self.assertIn("check(user)", asked[0]["messages"][1]["content"])


if __name__ == "__main__":
    unittest.main()

"""The list of ordinary requests, with a scripted model. Nothing leaves this machine."""
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "tests")]
import listing
import llm
import snapshot
from test_loop import reply

APP = "from flask import Flask\nimport store\napp = Flask(__name__)\n" + "".join(
    f'@app.route("/things{n}/<int:number>", methods=["GET", "POST"])\ndef thing{n}(number):\n    return store.load(number)\n' for n in range(18))
ABOUT = {"steps": [{"path": "/login"}], "names": ["TOKEN_A", "TOKEN_B"], "notes": "A shop.", "logins": {"main": {"X-Key": "${TOKEN_ME}"}}}


def step(route, method="GET", **more):
    return {"route": route, "method": method, "path": "/things/${THING_OWNER}", "login": "api", **more}


class ListingTests(unittest.TestCase):
    def go(self, *answers, more=None):
        """Runs with these answers of the model. Returns the list, the summary and what was sent."""
        answers, sent = [a if isinstance(a, str) else json.dumps(a) for a in answers], []
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "repo/tests").mkdir(parents=True)
            (root / "repo/app.py").write_text(APP)
            (root / "repo/store.py").write_text("def load(number):\n    return number\n")
            (root / "repo/unused.py").write_text("SPARE = 1\n")
            (root / "repo/tests/test_app.py").write_text('from app import app\n@app.route("/only-in-tests")\ndef fake():\n    pass\n')
            (root / "repo/page.js").write_text('api.get("/called").then(show);\n')
            for name, text in (more or {}).items():
                (root / "repo" / name).parent.mkdir(parents=True, exist_ok=True)
                (root / "repo" / name).write_text(text)
            snapshot.create(root / "repo", root / "snap")
            client = llm.Client(root / "cost.jsonl", llm.load_config(), sleep=lambda _: None)

            def send(url, data, headers):
                sent.append(json.loads(data))
                if not answers:
                    raise llm.LLMError("HTTP 402 no credit")
                return reply(answers.pop(0))
            with mock.patch.dict("os.environ", {"OPENROUTER_API_KEY": "FAKE"}), mock.patch.object(client, "_send", send):
                found, summary = listing.run(client, root / "snap", root / "run", ABOUT)
            self.assertTrue((root / "run/replies.jsonl").is_file())
        self.assertEqual(answers, [])
        return found, summary, sent

    def test_every_address_gets_a_request_or_a_reason(self):
        first = {"logins": {"web": {"Cookie": "${COOKIE_ME}"}, "main": {"X-Key": "wrong"}, "odd": 3}, "steps": [step(n, method) for n in range(1, 16) for method in ("GET", "POST")] + [step(16, "GET", last=True)]}
        found, summary, sent = self.go(first, {"steps": [{"route": 17, "skip": "needs an administrator"}]}, {"steps": [step(16, "POST"), step(18)]}, {"endings": [{"name": "sign out"}, "nonsense"], "no_ending": ["reset", 3]})
        self.assertTrue(summary["finished"])
        opening = sent[0]["messages"][1]["content"]
        for part in ("1. GET", "18. GET", "=== app.py", "=== store.py", "A shop.", "TOKEN_B", 'ready: {"main": ', "addresses 1 to 16."):
            self.assertIn(part, opening)
        for part in ("unused.py", "only-in-tests", "/called"):
            self.assertNotIn(part, opening)
        self.assertIn("addresses 17 to 18.", sent[1]["messages"][-1]["content"])
        self.assertIn("16 (POST); 18 (GET, POST)", sent[2]["messages"][-1]["content"])
        self.assertLess(sent[3]["max_tokens"], sent[2]["max_tokens"])
        self.assertEqual((found["forgotten"], found["skipped"]), (["18 (POST)"], {17: "needs an administrator"}))
        self.assertEqual((found["endings"], found["no_ending"], len(found["steps"]), len(found["addresses"])), ([{"name": "sign out"}], ["reset"], 33, 18))
        self.assertEqual(found["logins"], {"main": {"X-Key": "${TOKEN_ME}"}, "web": {"Cookie": "${COOKIE_ME}"}})
        self.assertTrue(found["steps"][-1]["last"])  # Deleting comes at the end, whenever it was written.
        self.assertEqual(found["addresses"][0]["file"], "app.py")

    def test_a_node_app_gets_its_whole_addresses_and_the_code_behind_them(self):
        found, summary, sent = self.go({"steps": [step(n, method) for n in range(1, 17) for method in ("GET", "POST")]}, {"steps": [step(n, method) for n in (17, 18) for method in ("GET", "POST")] + [step(19)]}, {"endings": []}, more={
            "server/index.js": 'const app = require("express")();\napp.use("/api", require("./notes"));\n',
            "server/notes.js": 'const { load } = require("./db");\nconst router = require("express").Router();\nrouter.get("/notes/:id", (req, res) => res.json(load(req.params.id)));\nmodule.exports = router;\n',
            "server/db.js": "exports.load = (id) => rows[id];\n", "server/mailer.js": "exports.send = () => {};\n"})
        self.assertTrue(summary["finished"])
        opening = sent[0]["messages"][1]["content"]
        for part in ("19. GET /api/notes/:id (server/notes.js:3)", "=== server/notes.js", "=== server/db.js", "=== server/index.js"):
            self.assertIn(part, opening)
        self.assertNotIn("server/mailer.js", opening)
        self.assertEqual((found["addresses"][18]["path"], found["forgotten"]), ("/api/notes/:id", []))

    def test_an_app_without_addresses_costs_nothing(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "repo").mkdir()
            (root / "repo/page.js").write_text('api.get("/called").then(show);\n')
            snapshot.create(root / "repo", root / "snap")
            client = llm.Client(root / "cost.jsonl", llm.load_config())
            with mock.patch.object(client, "_send", side_effect=AssertionError("asked a model")):
                found, summary = listing.run(client, root / "snap", root / "run", ABOUT)
        self.assertEqual((found["steps"], summary["finished"], summary["turns"], summary["usd"]), ([], False, 0, 0))
        self.assertIn("Node", summary["error"])

    def test_answers_that_make_no_sense_cost_only_themselves(self):
        odd = {"logins": "none", "steps": ["x", {"route": 1}, step(1, "BREW"), step(1, "get", save="ID", json=5, headers={"A": "b"}), {"path": "http://other/", "method": "GET"}]}
        found, summary, sent = self.go("I cannot", f"```json\n{json.dumps(odd)}\n```", "no", "no", {"steps": [{"route": [1], "skip": "?"}]}, "no", {"steps": "none"}, {"endings": None})
        self.assertEqual([re.search(r"addresses (\d+ to \d+)\.$", one["messages"][-1]["content"])[1] for one in sent[:6]], ["1 to 16", "1 to 8", "9 to 16", "9 to 12", "13 to 16", "17 to 18"])
        self.assertEqual([one["messages"][1]["content"].count("## The code") for one in sent], [1] * 8)
        self.assertTrue(summary["finished"])
        self.assertEqual(found["steps"], [{"route": 1, "method": "GET", "path": "/things/${THING_OWNER}", "login": "api", "headers": {"A": "b"}}])
        self.assertEqual((found["logins"], found["endings"], len(sent)), (ABOUT["logins"], [], 8))

    def test_what_was_written_before_a_failure_is_kept(self):
        found, summary, _ = self.go({"steps": [step(1)]})
        self.assertEqual((summary["finished"], len(found["steps"])), (False, 1))
        self.assertIn("402", summary["error"])
        self.assertIn("2 (GET, POST)", found["forgotten"])


if __name__ == "__main__":
    unittest.main()

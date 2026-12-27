"""The hunter's multi-request script against the real practice app, and the rules for hunting one area."""
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "tests")]
import cli
import coverage
import hunt
import llm
import loop
import proof_manifest
import prove
import snapshot
import tools
import verdict
from test_loop import call, reply
from test_manager_logs import load_manager

SECRET = "0123456789abcdef" * 4
BUNDLE = dict(method="POST", route="/bundle", json_body={"note_id": "{payload_number}"}, payload="2", status=201,
              after=[{"method": "GET", "route": "/bundle"}])


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PracticeAppTests(unittest.TestCase):
    def send(self, kind, bundle, payload):
        """Run the generated script against the app. Returns its output, the requests seen and the victim's note."""
        app, seen = load(f"docker/cases/notes/{kind}/server.py", f"notes_{kind}"), []
        with tempfile.TemporaryDirectory() as folder:
            database = Path(folder) / "notes.db"
            with sqlite3.connect(database) as connection:
                connection.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT, text TEXT)")
                connection.execute("CREATE TABLE bundle (owner TEXT, note_id INTEGER)")
                connection.execute("INSERT INTO notes VALUES (1, 'attacker', 'my own note'), (2, 'victim', ?)", (SECRET,))
            connection.close()

            class Handler(app.Handler):
                def reply(handler, status, value):
                    seen.append((handler.command, handler.path, status, SECRET in json.dumps(value)))
                    super().reply(status, value)

            Handler.database = str(database)
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                script = bundle["script"].replace('"app", 8080', f'"127.0.0.1", {server.server_port}')
                done = subprocess.run([sys.executable, "-I", "-c", script], env={**os.environ, "BUGHUNTER_PAYLOAD": payload},
                                      capture_output=True, text=True, timeout=30)
            finally:
                server.shutdown()
                server.server_close()
            connection = sqlite3.connect(database)
            note = connection.execute("SELECT text FROM notes WHERE id = 2").fetchone()[0]
            connection.close()
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout, seen, note

    def test_saving_then_reading_back_shows_the_secret_only_when_vulnerable(self):
        bundle = prove.build(**BUNDLE) | {"proof_family": "notes-a"}
        proof_manifest.validate_bundle(bundle, "notes-a")
        for kind, payload, shown, statuses in (("vulnerable", "2", True, [201, 200]), ("vulnerable", "1", False, [201, 200]), ("fixed", "2", False, [404, 200])):
            with self.subTest(kind=kind, payload=payload):
                output, seen, _ = self.send(kind, bundle, payload)
                wanted = proof_manifest.expected_sequence(bundle, payload)
                self.assertEqual([item[:2] for item in seen], [(step["method"], step["target"]) for step in wanted])
                self.assertEqual([item[2] for item in seen], statuses)
                self.assertEqual((SECRET in output, seen[0][3], seen[1][3]), (shown, False, shown))

    def test_changing_a_note_only_works_when_vulnerable(self):
        bundle = prove.build("PUT", "/notes/{payload}", "2", before=[{"method": "GET", "route": "/health"}],
                             after=[{"method": "PUT", "route": "/notes/1", "json_body": {"text": "é", "n": [1, None]}}])
        proof_manifest.validate_bundle(bundle | {"proof_family": "notes-a"}, "notes-a")
        for kind, payload, changed in (("vulnerable", "2", True), ("vulnerable", "1", False), ("fixed", "2", False)):
            with self.subTest(kind=kind, payload=payload):
                self.assertEqual(self.send(kind, bundle, payload)[2] != SECRET, changed)

    def test_an_edit_with_the_id_in_the_path_sends_its_fixed_body(self):
        bundle = prove.build("PUT", "/notes/{payload}", "2", json_body={"text": "hello"})
        for kind, payload, note in (("vulnerable", "2", "hello"), ("vulnerable", "1", SECRET), ("fixed", "2", SECRET)):
            with self.subTest(kind=kind, payload=payload):
                self.assertEqual(self.send(kind, bundle, payload)[2], note)

    def test_the_operators_check_program_matches_the_seeded_table(self):
        text = (ROOT / "docker/cases/notes/seed.py").read_text()
        self.assertIn("CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT, text TEXT)", text)
        cases = json.loads((ROOT / "docker/manager/cases.json").read_text())["cases"]
        for name, case in cases.items():
            if case["bug_type"] in ("data_change", "command_injection"):
                self.assertTrue(case.get("check_program"), name)

    def test_long_replies_still_show_a_value_far_down(self):
        script = prove.build(**BUNDLE)["script"]
        self.assertIn('re.findall("[0-9a-f]{64}"', script)


class DescribingRequestsTests(unittest.TestCase):
    def test_headers_are_shared_unless_given(self):
        steps = prove.build("GET", "/a/{payload}", "2", headers={"Authorization": "x"},
                            before=[{"method": "post", "route": "/b", "form": {"n": "1"}}, {"method": "GET", "route": "/c", "headers": {}}])["manifest"]["steps"]
        self.assertEqual([[h["name"] for h in step["headers"]] for step in steps], [["Authorization", "Content-Type"], [], ["Authorization"]])
        self.assertEqual(steps[0]["method"], "POST")

    def test_bad_descriptions_are_refused(self):
        plain = {"method": "GET", "route": "/b"}
        for change in (dict(after=[{"route": "/b"}]), dict(after=[{**plain, "query": {"x": "{payload}"}}]), dict(before=[plain] * 8), dict(after=["GET /b"]),
                       dict(after=[{**plain, "form": {}, "json_body": {}}]), dict(after=[{**plain, "query": ["x"]}]), dict(route="/{payload_path}", after=[plain])):
            with self.subTest(change=change), self.assertRaises(tools.ToolError):
                prove.build(**{"method": "GET", "route": "/a/{payload}", "payload": "2", **change})


class AreaBase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        repo = self.root / "repo"
        repo.mkdir()
        (repo / "a.js").write_text("app.get('/one', f);\napp.put('/two', g);\n")
        (repo / "b.js").write_text("app.use('/x', h);\napp.get('/three', f);\n")
        snapshot.create(repo, self.root / "snap")
        self.area = {"name": "first", "files": ["a.js"], "min_tests": 2, "min_rules": 0, "min_suspicions": 0, "fresh": False}
        self.replies = []
        self.proofs = prove.ProofTools({"idor": "case-a", "data_change": "case-b", "ssrf": "case-c"}, tools.FileTools(self.root / "snap"), self.root / "run",
                                       send=lambda path, value: self.replies.pop(0))

    def draft(self, idea="x", bug_type="idor", output="status 200\nhello", frozen="f" * 64, effect=None, **options):
        self.replies = [(200, {"freeze_id": frozen}), (200, {"output": output, "effect": effect, "hypothesis_drafts": 1, "hunt_drafts": 1})]
        return self.proofs.run_proof(idea, bug_type, **{"method": "GET", "route": "/a/{payload}", "payload": "2", **options})


class DraftReplyTests(AreaBase):
    def test_the_model_learns_what_a_draft_did(self):
        self.assertIn("The victim's data changed.", self.draft(bug_type="data_change", effect=True))
        self.assertIn("The victim's data did not change.", self.draft(bug_type="data_change", effect=False))
        self.assertIn("did request the test address", self.draft(bug_type="ssrf", effect=True))
        self.assertIn("not known", self.draft(bug_type="ssrf"))
        self.assertNotIn("not known", self.draft())

    def test_each_wrong_status_is_named(self):
        output = "request 1 status 200\n{}\nrequest 2 status 404\nrequest 1 status 500\n"
        text = self.draft(output=output, after=[{"method": "GET", "route": "/b"}])
        self.assertIn("Request 2 was answered 404, not 200", text)
        self.assertNotIn("Request 1 was", text)


class CoverageTests(AreaBase):
    def cover(self):
        return coverage.Coverage(self.area, hunt.entry_points(self.root / "snap")["entry_points"], self.proofs, self.root / "run")

    def test_every_entry_point_needs_a_test_or_a_real_line(self):
        covered = self.cover()
        self.assertEqual(len(covered.entries), 2)
        self.assertIn("1. GET /one (a.js:1)", covered.missing())
        good = dict(number=1, reason="The query is limited to the caller's own rows.")
        for bad in (dict(good, result="tested", idea="never-run"), dict(good, result="protected", file="a.js", line=1, code="nope"), dict(good, result="protected"),
                    dict(good, number=3, result="tested"), dict(good, reason="ok", result="tested"), dict(good, result="skipped")):
            with self.subTest(bad=bad), self.assertRaises(tools.ToolError):
                covered.close(**bad)
        covered.close(result="protected", file="a.js", line=1, code="app.get('/one', f);", **good)
        self.draft("two")
        covered.close(2, "tested", "Sent the other user's ID and got 404.", idea="two")
        self.assertNotIn("not closed", covered.missing())
        self.draft("two")  # The same request again does not count twice.
        self.assertIn("sent 1 different tests", covered.missing())
        self.draft("two", frozen="e" * 64)
        self.assertIsNone(covered.missing())
        self.assertIsNone(self.cover().missing())  # A restart keeps it.
        self.assertIn("2 of 2 entry points closed (1 tested, 1 protected, 0 not reachable), 2 different", covered.summary())

    def test_a_hunter_with_too_few_suspicions_is_behind(self):
        self.area["min_suspicions"] = 1
        covered = self.cover()
        self.assertIn("written down 0 suspicions and need at least 1", covered.behind())
        covered.note("a.js", 1, "app.get('/one', f);", "Nothing here checks who is asking.", "Ask for another user's record by its ID.")
        self.assertIsNone(covered.behind())
        self.area["min_suspicions"] = 0
        self.assertIsNone(self.cover().behind())

    def test_the_second_pass_needs_rules_and_new_tests_with_several_requests(self):
        self.area["min_rules"] = 2
        after = [{"method": "GET", "route": "/b"}]
        self.draft("old", after=after, frozen="0" * 64)
        self.draft("old", frozen="1" * 64)
        covered = self.cover()
        rule = dict(file="a.js", line=1, code="app.get('/one', f);", condition="A share row must exist; its owner makes it.", attempt="Made a record of my own that names theirs.")
        with self.assertRaisesRegex(tools.ToolError, "starts when you say"):
            covered.close_rule(**rule, idea="old")
        for number in (1, 2):
            covered.close(number, "tested", "Sent the other user's ID and got 404.", idea="old")
        self.assertIn("Now do a second pass", covered.missing())
        self.assertNotIn("Now do a second pass", covered.missing())  # The instructions are given once.
        other = {"file": "a.js", "line": 2, "code": "app.put('/two', g);"}
        for change in (dict(idea="old"), dict(idea="never-run"), {}, dict(blocked_by={**other, "code": "nope"}), dict(blocked_by={k: rule[k] for k in other}),
                       dict(idea="old", attempt="ok"), dict(idea="old", code="nope")):
            with self.subTest(change=change), self.assertRaises(tools.ToolError):
                covered.close_rule(**{**rule, **change})
        covered.close_rule(**rule, blocked_by=other)
        self.draft("new", frozen="2" * 64)
        covered.close_rule(**{**rule, **other}, idea="new")
        self.assertIn("recorded 2 rules", covered.missing())
        self.assertIn("sent 0 new tests with several", covered.missing())  # Neither the old one nor a single request counts.
        for number in range(3, 3 + coverage.SEVERAL_TESTS):
            self.assertIsNotNone(covered.missing())
            self.draft("new", frozen=str(number) * 64, after=after)
        self.assertIsNone(covered.missing())
        self.assertIsNone(self.cover().missing())  # A restart keeps it.
        self.assertIn("Second pass: 2 access rules checked, 4 new tests with several requests", covered.summary())

    def test_running_out_of_tests_ends_the_second_pass_and_is_reported(self):
        self.area.update(min_rules=2, min_tests=1)
        covered = self.cover()
        self.draft("x")
        self.assertIn("did not start", covered.summary())
        for number in (1, 2):
            covered.close(number, "tested", "Sent the other user's ID and got 404.", idea="x")
        self.assertIsNotNone(covered.missing())
        self.replies = [(200, {"freeze_id": "9" * 64}), (429, {"error": "HYPOTHESIS_DRAFT_LIMIT"})]
        again = dict(idea="x", bug_type="idor", method="GET", route="/a/{payload}", payload="2")
        with self.assertRaises(tools.ToolError):
            self.proofs.run_proof(**again)
        self.assertIsNotNone(covered.missing())  # Only this idea is used up.
        self.replies = [(200, {"freeze_id": "9" * 64}), (429, {"error": "HUNT_DRAFT_LIMIT"})]
        with self.assertRaises(tools.ToolError):
            self.proofs.run_proof(**again)
        self.assertIsNone(covered.missing())
        self.assertIn("It ran out of tests", covered.summary())

    def test_areas_hold_every_entry_point_once(self):
        entries = [{"file": f"r/{name}.js", "kind": kind, "line": 1, "method": "", "path": ""} for name, kind, count in (("a", "route", 5), ("b", "route", 20), ("c", "route", 4), ("d", "route", 8), ("e", "middleware", 3)) for _ in range(count)]
        entries = [{**entry, "line": number} for number, entry in enumerate(entries, 1)]
        areas = coverage.split(entries + [{**entries[0], "file": "s/f.js", "kind": "upload"}])
        self.assertEqual(areas, [{"files": ["r/a.js", "r/c.js"]}, {"files": ["r/b.js"], "lines": [1, 15]}, {"files": ["r/b.js"], "lines": [16, 10 ** 6]}, {"files": ["r/d.js", "s/f.js"]}])
        self.assertEqual([len(coverage.in_area(entries, area)) for area in areas], [9, 10, 10, 8])
        for area in areas:
            coverage.check_area({"name": "x", **area})
        full = coverage.split([{**entries[0], "file": f"{folder}/x.js", "line": n} for folder, count in (("p", 7), ("q", 6), ("s", 6)) for n in range(count)])
        self.assertEqual(full, [{"files": ["p/x.js"]}, {"files": ["q/x.js", "s/x.js"]}])  # Small neighbours are joined up to the usual size.
        self.assertEqual(coverage.split([{**entries[0], "line": 7} for _ in range(40)]), [{"files": ["r/a.js"], "lines": [1, 10 ** 6]}])

    def test_bad_areas_are_refused(self):
        for area in ({}, [], {"name": "x"}, {"name": "", "files": ["a"]}, {"name": "x", "files": []}, {"name": "x", "files": "a"}, {"name": "x", "files": ["a"], "min_tests": 0},
                     {"name": "x", "files": ["a"], "min_tests": True}, {"name": "x", "files": ["a"], "min_rules": 11}, {"name": "x", "files": ["a"], "min_rules": True}, {"name": "x", "files": ["a"], "min_suspicions": 16}, {"name": "x", "files": ["a"], "fresh": 1}, {"name": "x", "files": ["a"], "lines": [5, 2]}, {"name": "x", "files": ["a"], "lines": [1]}, {"name": "x", "files": ["a"], "extra": 1}):
            with self.subTest(area=area), self.assertRaises(ValueError):
                coverage.check_area(area)

    def test_the_command_writes_configs_that_load(self):
        config = self.root / "all.json"
        config.write_text(json.dumps({"cases": {"idor": "case-a"}, "notes": "n"}))
        with mock.patch("builtins.print"):
            self.assertEqual(cli.main(["areas", str(self.root / "snap"), str(config), str(self.root / "areas")]), 0)
        made = [hunt.load_config(path) for path in sorted((self.root / "areas").iterdir())]
        reading = self.root / "reading.json"
        reading.write_text(json.dumps({"cases": {}, "notes": "", "role": "read_cheap"}), encoding="utf-8")
        with mock.patch("builtins.print"):
            self.assertEqual(cli.main(["areas", str(self.root / "snap"), str(reading), str(self.root / "cheap")]), 0)
        self.assertEqual({hunt.load_config(path)["role"] for path in (self.root / "cheap").iterdir()}, {"read_cheap"})
        self.assertEqual([item["area"]["files"] for item in made], [["a.js", "b.js"]])
        (self.root / "snap/map.json").unlink(missing_ok=True)
        (self.root / "snap/source/broken.py").write_text("def f(:\n")
        with mock.patch("builtins.print"):
            self.assertEqual(cli.main(["areas", str(self.root / "snap"), str(reading), str(self.root / "gaps")]), 0)
        self.assertEqual(json.loads((self.root / "gaps/unread.json").read_text()), [{"file": "broken.py", "why": "SyntaxError"}])

    def go(self, turns, **options):
        client = llm.Client(self.root / "run/cost.jsonl")
        with mock.patch.object(client, "_send", side_effect=turns) as sent, mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": "fake"}):
            summary = hunt.run(client, self.root / "snap", self.root / "run", {"idor": "case-a"}, "notes", area=self.area,
                               send=lambda path, value: self.replies.pop(0), **options)
        self.assertLessEqual(sent.call_count, len(turns))
        return summary, [json.loads(line) for line in (self.root / "run/transcript.jsonl").read_text().splitlines()]

    def test_a_hunt_cannot_finish_early(self):
        self.replies = []
        for frozen in ("e" * 64, "f" * 64):
            self.replies += [(200, {"freeze_id": frozen}), (200, {"output": "status 200\n", "hypothesis_drafts": 1, "hunt_drafts": 1})]
        close = dict(result="tested", idea="x", reason="The other user's record was refused.")
        summary, log = self.go([
            reply("I read it. It looks safe."),
            reply(calls=[call("run_proof", n, idea="x", bug_type="idor", method="GET", route="/one/{payload}", payload=str(n)) for n in (2, 3)]),
            reply("Now I am done."),
            reply(calls=[{"id": f"c{n}", "type": "function", "function": {"name": "close_entry", "arguments": json.dumps({"number": n, **close})}} for n in (1, 2)]),
            reply("Covered both.")])
        self.assertTrue(summary["finished"], summary)
        self.assertIn("2 of 2 entry points closed", summary["coverage"])
        reminders = [item["message"]["content"] for item in log if item.get("reminder")]
        self.assertEqual(["0 different tests" in text for text in reminders], [True, False])
        opening = log[1]["message"]["content"]
        self.assertIn("2. PUT /two (a.js:2)", opening)
        self.assertNotIn("/three", opening)

    def test_a_hunt_gets_its_second_pass_before_it_can_finish(self):
        self.area.update(min_rules=1, min_tests=1)
        self.replies = []
        for number in range(1, 6):
            self.replies += [(200, {"freeze_id": str(number) * 64}), (200, {"output": "request 1 status 200\n", "hypothesis_drafts": 1, "hunt_drafts": number})]
        def use(name, **arguments):
            return {"id": f"{name}-{len(arguments)}-{arguments.get('number')}", "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}
        test = dict(idea="x", bug_type="idor", method="GET", route="/one/{payload}")
        close = dict(result="tested", idea="x", reason="The other user's record was refused.")
        summary, log = self.go([
            reply(calls=[use("run_proof", **test, payload="2")]),
            reply(calls=[use("close_entry", number=n, **close) for n in (1, 2)]),
            reply("Now I am done."),
            reply(calls=[call("run_proof", n, **test, payload=str(n), after=[{"method": "GET", "route": "/b"}]) for n in (3, 4, 5, 6)]),
            reply(calls=[use("close_rule", file="a.js", line=1, code="app.get('/one', f);", idea="x", condition="The caller must own the record.", attempt="Saved a record that names theirs.")]),
            reply("Both passes are done.")])
        self.assertTrue(summary["finished"], summary)
        self.assertIn("1 access rules checked, 4 new tests", summary["coverage"])
        self.assertEqual(sum("Now do a second pass" in item["message"]["content"] for item in log if item.get("reminder")), 1)
        self.assertIn("Keep about 12", log[1]["message"]["content"])

    def note(self, covered, line, file="a.js"):
        code = {("a.js", 1): "app.get('/one', f);", ("a.js", 2): "app.put('/two', g);", ("b.js", 1): "app.use('/x', h);", ("b.js", 2): "app.get('/three', f);"}[file, line]
        return covered.note(file, line, code, "It trusts the ID in the address.", "Send the other user's ID and read it.")

    def test_suspicions_come_before_tests_and_must_be_settled(self):
        self.area.update(min_suspicions=2, min_tests=1)
        covered = self.cover()
        with self.assertRaisesRegex(tools.ToolError, "at least 2 suspicions"):
            self.draft()
        self.assertIn("0 suspicions", covered.missing())
        self.note(covered, 1)
        for bad in (lambda: self.note(covered, 1), lambda: covered.note("a.js", 2, "nope", "d" * 30, "a" * 30), lambda: covered.note("a.js", 2, "app.put('/two', g);", "short", "a" * 30)):
            with self.assertRaises(tools.ToolError):
                bad()
        self.note(covered, 2)
        self.draft()
        for number in (1, 2):
            covered.close(number, "tested", "Sent the other user's ID and got 404.", idea="x")
        self.assertIn("1. a.js:1 It trusts", covered.missing())
        reason, other = "The other user's record was refused.", {"file": "a.js", "line": 2, "code": "app.put('/two', g);"}
        for bad in (dict(number=3, result="tested", idea="x"), dict(number=1, result="tested", idea="never"), dict(number=1, result="lead", idea="x"), dict(number=1, result="gone"),
                    dict(number=1, result="blocked"), dict(number=2, result="blocked", blocked_by=other), dict(number=1, result="blocked", blocked_by={**other, "code": "no"})):
            with self.subTest(bad=bad), self.assertRaises(tools.ToolError):
                covered.settle(**{"reason": reason, **bad})
        covered.settle(1, "blocked", reason, blocked_by=other)
        self.assertIsNotNone(covered.missing())
        self.proofs.data["findings"].append({"id": "odd", "title": "Odd", "state": "LEAD"})
        covered.settle(2, "lead", reason, idea="odd")
        self.assertIsNone(covered.missing())
        self.assertIsNone(self.cover().missing())  # A restart keeps it.
        self.assertIn("2 written down (0 tested, 1 blocked, 1 saved as leads, 0 open)", covered.summary())

    def test_tries_are_kept_for_the_fresh_hunter(self):
        self.area.update(fresh=True, min_tests=1)
        covered = self.cover()
        self.draft()
        self.proofs.data["tries"] = coverage.FIRST_TRIES
        with self.assertRaisesRegex(tools.ToolError, "kept for a fresh hunter"):
            self.draft()
        self.assertIn("did not start", covered.summary())
        for number in (1, 2):
            covered.close(number, "tested", "Sent the other user's ID and got 404.", idea="x")
        self.assertIsNone(covered.missing())
        covered.begin_fresh()
        with self.assertRaisesRegex(tools.ToolError, "at least 3 suspicions"):
            self.draft()
        for file, line in (("a.js", 1), ("b.js", 1), ("b.js", 2)):
            self.note(covered, line, file)
        with self.assertRaises(tools.ToolError):
            self.note(covered, 1)
        self.assertIn("0 new tests", covered.missing_fresh())
        for number in range(coverage.FRESH_TESTS):
            self.draft(frozen=f"{number:064}")
        self.assertIn("Settle these", covered.missing_fresh())
        for number in (1, 2, 3):
            covered.settle(number, "tested", "The other user's record was refused.", idea="x")
        self.assertIsNone(covered.missing_fresh())
        self.assertIsNone(self.cover().missing_fresh())
        self.assertIn("Fresh hunter: 8 new tests", covered.summary())

    def test_no_tests_left_ends_the_fresh_hunter_too(self):
        self.area.update(fresh=True)
        covered = self.cover()
        covered.begin_fresh()
        self.assertIsNotNone(covered.missing_fresh())
        self.proofs.data["out_of_tests"] = True
        self.assertIsNone(covered.missing_fresh())

    def test_a_fresh_hunter_starts_from_notes_and_a_resumed_run_costs_nothing(self):
        self.area.update(fresh=True, min_tests=1)
        def use(name, tag, **arguments):
            return {"id": f"{name}-{tag}", "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}
        self.replies = []
        for number in range(1, 10):
            self.replies += [(200, {"freeze_id": f"{number:064}"}), (200, {"output": "status 200\n", "hypothesis_drafts": 1, "hunt_drafts": number})]
        test = dict(idea="x", bug_type="idor", method="GET", route="/one/{payload}")
        lines = [("a.js", 1, "app.get('/one', f);"), ("b.js", 1, "app.use('/x', h);"), ("b.js", 2, "app.get('/three', f);")]
        turns = [
            reply(calls=[use("run_proof", 1, **test, payload="2")]),
            reply(calls=[use("close_entry", n, number=n, result="tested", idea="x", reason="FIRST NOTE about this route.") for n in (1, 2)]),
            reply("Done."),
            reply("Nothing more here."),
            reply(calls=[use("note_suspicion", n, file=f, line=l, code=c, doubt="It trusts the ID in the address.", attack="Send the other user's ID and read it.") for n, (f, l, c) in enumerate(lines)]),
            reply(calls=[use("run_proof", n, **test, payload=str(n)) for n in range(3, 11)]),
            reply(calls=[use("settle_suspicion", n, number=n, result="tested", idea="x", reason="The other user's record was refused.") for n in (1, 2, 3)]),
            reply("Now it is done.")]
        summary, log = self.go(turns)
        self.assertTrue(summary["finished"], summary)
        self.assertEqual((summary["turns"], summary["tools_used"]["run_proof"]), (8, 9))
        self.assertAlmostEqual(summary["usd"], 0.08)
        self.assertEqual(json.loads((self.root / "run/run.json").read_text())["turns"], 8)
        second = [json.loads(line) for line in (self.root / "run/fresh/transcript.jsonl").read_text().splitlines()]
        opening = second[1]["message"]["content"]
        self.assertIn("You are the fresh hunter", opening)
        self.assertIn("FIRST NOTE", opening)
        self.assertIn("You have 39 tries", opening)
        self.assertNotIn("fresh hunter", log[1]["message"]["content"])
        self.assertIn("30 tries in total", log[1]["message"]["content"])
        again, _ = self.go([])  # Nothing is sent again.
        self.assertEqual((again["finished"], again["turns"], again["coverage"]), (True, 8, summary["coverage"]))

    def test_giving_up_is_not_reported_as_finished(self):
        summary, log = self.go([reply(f"Done {n}.") for n in range(loop.MAX_REMINDERS + 1)])
        self.assertEqual((summary["finished"], summary["stopped"]), (False, "work left"))
        self.assertIn("GET /one", summary["error"])


class ManagerDataTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.manager = load_manager(Path(folder.name))
        self.manager.CASE = self.manager.CASES["notes-a-vulnerable"]
        self.app = {"State": {"Running": True}}

    def facts(self, before, after, app="running"):
        self.manager.DATA_BEFORE = before
        answer = mock.Mock(side_effect=[after] if not isinstance(after, Exception) else after)
        with mock.patch.object(self.manager.docker, "exec_with_input", answer):
            return self.manager.data_facts(self.app if app == "running" else None)

    def test_records_are_compared_and_problems_are_never_silent(self):
        state = lambda letter: json.dumps({"state": letter * 64})
        self.assertEqual(self.facts("a" * 64, state("a")), {"data_changed": False, "data_check_error": False})
        self.assertEqual(self.facts("a" * 64, state("b")), {"data_changed": True, "data_check_error": False})
        failed = {"data_changed": None, "data_check_error": True}
        for before, after, app in ((None, state("a"), "running"), ("a" * 64, state("a"), "gone"), ("a" * 64, "oops", "running"), ("a" * 64, '{"state":"x"}', "running"),
                                   ("a" * 64, "[]", "running"), ("a" * 64, ValueError("DATA_CHECK_FAILED"), "running")):
            with self.subTest(before=before, after=after, app=app):
                self.assertEqual(self.facts(before, after, app), failed)

    def test_programs_run_with_the_language_they_are_written_in(self):
        self.assertEqual(self.manager.program_command("/opt/bughunter/seed.py"), ["python3", "/opt/bughunter/seed.py"])
        self.assertEqual(self.manager.program_command("/opt/bughunter/seed.mjs"), ["node", "/opt/bughunter/seed.mjs"])

    def test_other_cases_report_nothing_and_old_state_is_cleared(self):
        self.manager.DATA_BEFORE = "a" * 64
        self.manager.clear_execution_state()
        self.assertIsNone(self.manager.DATA_BEFORE)
        self.manager.CASE = self.manager.CASES["linked-a-vulnerable"]
        self.assertEqual(self.manager.data_facts(self.app), {})


if __name__ == "__main__":
    unittest.main()

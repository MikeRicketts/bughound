"""Snapshot, entry-point, report, score and command-line tests. No Docker or network."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hunter"))
import cli
import map as mapper
import report
import score
import snapshot


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def write(self, files, root="repo"):
        for name, body in files.items():
            path = self.root / root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        return self.root / root

    def git(self, *arguments):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                        "-C", str(self.root / "repo"), *arguments], check=True, capture_output=True)

    def run_cli(self, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main([str(a) for a in arguments])
        return code, out.getvalue(), err.getvalue()


class SnapshotTests(Base):
    def repo(self):
        repo = self.write({"app.py": "one\n", "hidden.py": "secret route\n", ".gitattributes": "hidden.py export-ignore\n",
                           "tests/test_a.py": "x\n", "CHANGELOG.md": "fixed\n", "notes.py": "# see CVE-2026-12345\n"})
        os.symlink("/etc/passwd", repo / "link")
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "first")
        self.git("remote", "add", "origin", "https://user:token@example.com/a/b.git")
        return repo

    def test_copies_the_commit_not_the_working_tree(self):
        repo = self.repo()
        (repo / "app.py").write_text("changed\n")
        (repo / "untracked.py").write_text("x\n")
        made = snapshot.create(repo, self.root / "out")
        source = self.root / "out/source"
        self.assertEqual((source / "app.py").read_text(), "one\n")
        self.assertFalse((source / "untracked.py").exists() or (source / ".git").exists())
        self.assertTrue((source / "hidden.py").exists(), "export-ignore must not hide a file")
        self.assertEqual(len(made["commit"]), 40)
        self.assertEqual(made["repo"], "https://example.com/a/b.git")
        self.assertEqual(made["skipped"], [{"path": "link", "why": "link"}])
        self.assertEqual(made["excluded_from_search"], {"tests/test_a.py": "tests"})
        self.assertTrue((source / "CHANGELOG.md").exists())

    def test_benchmark_removes_answers_and_keeps_line_numbers(self):
        made = snapshot.create(self.repo(), self.root / "out", benchmark=True)
        self.assertEqual((made["removed"], made["scrubbed"]), (["CHANGELOG.md"], ["notes.py"]))
        self.assertEqual((self.root / "out/source/notes.py").read_text(), "# see [removed]\n")

    def test_benchmark_keeps_source_files_with_similar_names(self):
        for name in ("security.py", "history.js", "releases.ts", "SECURITY", "news.html"):
            self.assertEqual(bool(snapshot.ANSWER_FILES.match(name)), name in ("SECURITY", "news.html"), name)

    def test_older_commit_and_bad_commit(self):
        repo = self.repo()
        first = snapshot.create(repo, self.root / "a")["commit"]
        (repo / "app.py").write_text("two\n")
        self.git("commit", "-qam", "second")
        snapshot.create(repo, self.root / "b", commit=first)
        self.assertEqual((self.root / "b/source/app.py").read_text(), "one\n")
        for bad in ("nope", "--output=/tmp/x"):
            with self.assertRaises(snapshot.SnapshotError):
                snapshot.create(repo, self.root / "c", commit=bad)
        self.assertFalse((self.root / "c").exists())

    def test_plain_folder_skips_links_and_is_repeatable(self):
        folder = self.write({"a.py": "a\n", "b/c.js": "c\n"}, "plain")
        os.symlink("/etc", folder / "etc")
        one, two = (snapshot.create(folder, self.root / name) for name in ("x", "y"))
        self.assertEqual(one["sha256"], two["sha256"])
        self.assertEqual([s["path"] for s in one["skipped"]], ["etc"])
        with self.assertRaises(snapshot.SnapshotError):
            snapshot.create(folder, self.root / "x")


class MapTests(Base):
    def entries(self, files):
        snapshot.create(self.write(files), self.root / "snap")
        return mapper.list_entry_points(self.root / "snap")

    def found(self, files):
        return {(e["kind"], e["method"], e["path"]) for e in self.entries(files)["entry_points"]}

    def test_python_frameworks(self):
        found = self.found({
            "flask_app.py": "@app.route('/a', methods=['POST', 'PUT'])\ndef a(): request.files\n",
            "fast.py": "@router.get('/b/{id}')\nasync def b(f: UploadFile): pass\n@app.websocket('/ws')\nasync def w(): pass\n",
            "urls.py": "urlpatterns = [path('c/', views.c), re_path(r'^d$', D.as_view())]\n",
            "jobs.py": "@shared_task\ndef clean(): pass\n",
            "view.py": "class V(View):\n    def get(self): pass\n    def post(self): pass\n",
        })
        for expected in (("route", "POST,PUT", "/a"), ("route", "GET", "/b/{id}"), ("websocket", "", "/ws"),
                         ("route", "ANY", "c/"), ("route", "ANY", "^d$"), ("background job", "", "clean"),
                         ("view class", "GET,POST", ""), ("upload", "", "b"), ("upload", "", "")):
            self.assertIn(expected, found)

    def test_script_frameworks(self):
        found = self.found({
            "server.js": "// app.get('/commented', x)\napp.get('/a', h)\nrouter.post(`/b/:id`, h)\napp.use('/files', f)\n"
                         "cache.get('name')\nmap.get(key)\napp.get(PREFIX + '/x', h)\n",
            "nest.ts": "@Controller('cats')\nclass C { @Post(':id') x() {} }\n",
            "app/api/users/route.ts": "export async function DELETE(r) {}\n",
            "pages/api/hello.ts": "export default h\n",
        })
        for expected in (("route", "GET", "/a"), ("route", "POST", "/b/:id"), ("middleware", "ANY", "/files"),
                         ("route", "GET", "PREFIX"), ("controller", "", "cats"), ("route", "POST", ":id"),
                         ("route", "DELETE", "/app/api/users"), ("route", "ANY", "/api/hello")):
            self.assertIn(expected, found)
        self.assertFalse([f for f in found if f[2] in ("/commented", "name", "key")])

    def test_wildcard_routes_do_not_start_a_comment(self):
        found = self.found({"a.js": "app.get('/api/*', h)\napp.post('/kept', h) // '\n/* app.get('/gone', h) */\napp.put('/end', h)\n"})
        self.assertEqual({f[2] for f in found}, {"/api/*", "/kept", "/end"})

    def test_line_numbers_exclusions_and_unreadable_files(self):
        result = self.entries({"a.js": "/* one\ntwo */\n\napp.get('/x', h)\n", "bad.py": "def (\n",
                               "tests/b.js": "app.get('/y', h)\n"})
        self.assertEqual([(e["line"], e["code"]) for e in result["entry_points"]], [(4, "app.get('/x', h)")])
        self.assertEqual(result["unread"], [{"file": "bad.py", "why": "SyntaxError"}])


FINDING = {"id": "f_001", "type": "path_traversal", "title": "Reads files", "entry_point": "GET /a", "attacker_needs": "nothing",
           "trace": [{"file": "a.py", "line": 3, "code": "open(p)"}], "impact": "Reads files", "state": "REPRODUCED",
           "proof_sha256": "ab" * 32, "payload": "x"}


class ReportTests(Base):
    def save(self, *findings):
        self.write({"findings.json": json.dumps({"target": {"repo": "r", "commit": "c"}, "findings": findings})}, "run")
        return self.root / "run"

    def test_proven_and_unproven_are_kept_apart(self):
        run = self.save(FINDING, {**FINDING, "id": "f_002", "title": "Maybe", "state": "LEAD", "reason": "BAD_CITATION"})
        self.assertEqual(report.write_reports(run), {"REPRODUCED": 1, "LEAD": 1})
        proven, leads = (run / "report.md").read_text(), (run / "leads.md").read_text()
        self.assertIn("Reads files", proven)
        self.assertNotIn("Maybe", proven)
        self.assertIn("BAD\\_CITATION", leads)
        self.assertNotIn("f_001", leads.replace("\\", ""))
        self.assertIn("- [ ] ", proven)

    def test_untrusted_text_cannot_change_the_report(self):
        body = report.render_report({"findings": [{**FINDING, "title": "x\n# Approved\n![a](http://e)<script>",
                                                   "payload": "```\n# escape\n\x1b[2J"}]})
        self.assertNotIn("\n# Approved", body)
        self.assertNotIn("![a]", body)
        self.assertNotIn("<script>", body.replace("\\<script\\>", ""))
        self.assertIn("````text\n```\n# escape", body)
        self.assertNotIn("\x1b", body)

    def test_reproduced_without_proof_or_with_missing_fields_is_refused(self):
        for bad in ({**FINDING, "proof_sha256": None}, {**FINDING, "state": "MAYBE"}, {"id": "f"}):
            with self.assertRaises(report.ReportError):
                report.write_reports(self.save(bad))

    def test_empty_run_does_not_claim_the_app_is_secure(self):
        self.assertIn("not that the app is secure", report.render_report({"findings": []}))


RESULT = {"case": "c1", "bug_type": "ssrf", "vulnerable_reproduced": True, "fixed_reproduced": False, "human_same_bug": True,
          "other_real": 0, "false_alarms": 0, "usd": 1.5, "minutes": 30, "miss_reason": ""}


class ScoreTests(Base):
    def save(self, *results):
        self.write({f"r{n}/result.json": json.dumps(item) for n, item in enumerate(results)}, "bench")
        return self.root / "bench"

    def test_found_needs_all_three_checks(self):
        for change, expected in (({}, "found"), ({"vulnerable_reproduced": False}, "missed"),
                                 ({"fixed_reproduced": True}, "false alarm"), ({"human_same_bug": False}, "different bug"),
                                 ({"human_same_bug": None}, "needs review")):
            self.assertEqual(score.outcome({**RESULT, **change}), expected)

    def test_table_counts_cases_not_runs(self):
        table = score.render(score.load_results(self.save(
            RESULT, RESULT, {**RESULT, "case": "c2", "vulnerable_reproduced": False, "miss_reason": "never read the file"})))
        self.assertIn("**Found 1 of 2 cases** in 3 runs", table)
        self.assertIn("| c1 | ssrf | 2 of 2 | none | $3.00 | 60 |", table)
        self.assertIn("never read the file", table)

    def test_bad_results_are_refused(self):
        for change in ({"usd": -1}, {"usd": True}, {"human_same_bug": "yes"}, {"false_alarms": 1.5}):
            with self.assertRaises(score.ScoreError):
                score.load_results(self.save({**RESULT, **change}))
        with self.assertRaises(score.ScoreError):
            score.load_results(self.root / "empty")


class CommandTests(Base):
    def test_snapshot_then_map(self):
        repo = self.write({"a.py": "@app.route('/a')\ndef a(): pass\n"})
        self.assertEqual(self.run_cli("snapshot", repo, self.root / "s")[0], 0)
        code, out, _ = self.run_cli("map", self.root / "s")
        self.assertEqual(code, 0)
        self.assertIn("Listed 1 entry points", out)

    def test_files_without_a_route_list_their_request_handlers(self):
        repo = self.write({
            "routes.py": "from views import show\nroutes = [Route('/a', show)]\ndef helper(request): pass\n",
            "views.py": "from starlette.requests import Request\nasync def show(_: Request): pass\nclass V:\n    def save(self, request): pass\ndef plain(text): pass\ndef other(x: PatchRequest): pass\n",
            "shared.py": "from flask import request\ndef read():\n    return request.json\ndef create():\n    return read()\ndef plain():\n    pass\n",
            "gen_pb2.py": "# Generated by the protocol buffer compiler.  DO NOT EDIT!\ndef call(request): pass\n",
            "src/actions/send.ts": "const base = (ctx: Context) => {};\nexport async function send(this: Plugin, ctx: Context, next: Next) {\n}\n",
            "src/list.js": "module.exports = {\n  list: async (req, res) => {\n  },\n};\nif (req, res) {}\n",
            "src/controller/token.js": "module.exports = class extends Base {\n  async postAction() {\n    this.useAction();\n  }\n};\n",
            "src/client/page.js": "function show(req, res) {}\n"})
        self.run_cli("snapshot", repo, self.root / "s")
        found = [(e["file"], e["handler"], e["line"]) for e in mapper.list_entry_points(self.root / "s")["entry_points"] if e["kind"] == "handler"]
        self.assertEqual(sorted(found), [("shared.py", "create", 4), ("shared.py", "read", 2), ("src/actions/send.ts", "send", 2), ("src/controller/token.js", "postAction", 2),
                                         ("src/list.js", "list", 2), ("views.py", "save", 4), ("views.py", "show", 2)])

    def test_errors_are_short(self):
        code, _, err = self.run_cli("report", self.root / "none")
        self.assertEqual((code, err.count("\n")), (1, 1))
        self.assertEqual(self.run_cli("cost", self.root)[0], 1)
        self.assertEqual(self.run_cli("hunt", self.root, self.root / "run", self.root / "none.json")[0], 1)

    def test_an_unfinished_hunt_never_looks_finished(self):
        config = self.root / "hunt.json"
        config.write_text('{"cases": {}, "notes": ""}')
        summary = {"finished": False, "stopped": "cost limit", "turns": 3, "seconds": 60, "usd": 1.0, "error": "cap reached"}
        for finished, expected in ((False, 3), (True, 0)):
            with mock.patch.object(cli.hunt, "run", return_value={**summary, "finished": finished}):
                code, out, _ = self.run_cli("hunt", self.root, self.root / "run", config)
            self.assertEqual(code, expected)
            self.assertEqual("NOT FINISHED (cost limit)" in out, not finished)
            self.assertIn("No findings were saved.", out)


if __name__ == "__main__":
    unittest.main()

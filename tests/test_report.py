"""The report for the developers. The curl commands must send what the proof script sent."""
import http.server
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hunter"))
import cli
import prove
import report

TOKEN = "eyJhbGciOi.test-only.signature"
LOGIN = {"Authorization": f"Bearer {TOKEN}"}
ABOUT = {"name": "Notes", "version": "1.2", "settings": "sharing is on", "setup": ["Create accounts A and B."], "secrets": {TOKEN: "TOKEN_A"}}
FINDING = {"id": "note-read", "type": "idor", "title": "Any user can read notes", "entry_point": "GET /notes/:id", "attacker_needs": "an account",
           "trace": [{"file": "src/a b.js", "line": 3, "code": "  return note(id)"}], "impact": "Reads private notes", "fix": "Check the owner.",
           "state": "REPRODUCED", "proof_sha256": "ab" * 32, "summary": "The owner is not checked.", "severity": "medium",
           "reproduce": ["As B, create a private note."]}
DATA = {"target": {"repo": "https://github.com/o/r (v1.2)", "commit": "c" * 40}}


def finding(*arguments, **changes):
    bundle = prove.build(*arguments, **changes.pop("build", {}))
    return {**FINDING, "proof_script": bundle["script"], "payload": bundle["payload"], **changes}


class Recorder(http.server.BaseHTTPRequestHandler):
    def answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append((self.command, self.path, self.headers.get("Authorization"), self.headers.get("Content-Type"), self.headers.get("X-Odd"), body))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    do_GET = do_POST = do_PUT = do_DELETE = answer

    def log_message(self, *_):
        pass


@unittest.skipUnless(shutil.which("curl"), "needs curl")
class SameRequestTests(unittest.TestCase):
    def setUp(self):
        self.server = http.server.HTTPServer(("127.0.0.1", 0), Recorder)
        self.server.seen = []
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def sent(self, command, **environment):
        self.server.seen.clear()
        subprocess.run(command, check=True, capture_output=True, timeout=30, env={"PATH": "/usr/bin:/bin", **environment})
        return list(self.server.seen)

    def test_curl_sends_exactly_what_the_script_sent(self):
        port = self.server.server_port
        odd = "a'b \"c\" $HOME `id` \\ {x} [1] é&=?#!"
        cases = {
            "path": (("GET", "/notes/{payload}", "4"), {}),
            "path-odd": (("GET", "/notes/{payload}/x", odd), {}),
            "climb": (("GET", "/files/{payload_path}", "../../etc/a b"), {}),
            "query": (("GET", "/find", odd), {"query": {"q": "{payload}", "n": "1"}}),
            "form": (("POST", "/form", odd), {"form": {"a": "{payload}", "b": "x y"}}),
            "json": (("POST", "/json", odd), {"json_body": {"z": ["{payload}"], "a": {"n": None, "t": "it's $5"}}}),
            "number": (("PUT", "/json", "7"), {"json_body": {"id": "{payload_number}"}}),
            "edit": (("PUT", "/notes/{payload}", "4"), {"json_body": {"text": "new"}}),
            "delete": (("DELETE", "/notes/{payload}", "4"), {}),
            "steps": (("PUT", "/day", "2"), {"json_body": {"id": "{payload_number}"}, "before": [{"method": "POST", "route": "/meals", "json_body": {"id": 9}}],
                                              "after": [{"method": "GET", "route": "/day", "query": {"d": "a b"}, "headers": {}}]}),
        }
        for name, (arguments, extra) in cases.items():
            with self.subTest(name):
                made = finding(*arguments, build={**extra, "headers": {**LOGIN, "X-Odd": odd.replace("é", "e")}})
                script = made["proof_script"].replace('"app", 8080', f'"127.0.0.1", {port}')
                wanted = self.sent([sys.executable, "-c", script], BUGHUNTER_PAYLOAD=made["payload"])
                steps = report.requests(made)
                self.assertEqual(len(wanted), len(steps))
                commands = "\n".join(report.curl(step, made["payload"], ABOUT["secrets"]) for step in steps)
                self.assertNotIn(TOKEN, commands)
                self.assertEqual(self.sent(["bash", "-euc", commands], APP=f"http://127.0.0.1:{port}", TOKEN_A=TOKEN), wanted)


class BugReportTests(unittest.TestCase):
    def test_a_complete_report_needs_only_what_a_person_must_do(self):
        body = report.render_bug(finding("GET", "/notes/{payload}", "4", build={"headers": LOGIN}), DATA, {**ABOUT, "latest": "1.2 is the latest"})
        for expected in ("# Any user can read notes", "**Suggested severity:** Medium", "Notes 1.2, commit `cccc", "sharing is on", "1. Create accounts A and B.",
                         "2. As B, create a private note.", "3. Send this request.", 'curl -i "$APP"/notes/4', '-H "Authorization: Bearer ${TOKEN_A}"',
                         "TOKEN_A=...", f"(https://github.com/o/r/blob/{'c' * 40}/src/a%20b.js#L3)", "\nreturn note(id)\n", "Check the owner."):
            self.assertIn(expected, body)
        self.assertNotIn(TOKEN, body)
        self.assertEqual(report.left_to_do(body), ["once you have followed the steps yourself, say so here."])

    def test_missing_parts_and_our_own_wording_are_listed(self):
        old = {key: value for key, value in finding("GET", "/notes/{payload}", "4", build={"headers": LOGIN}).items() if key not in ("summary", "severity", "reproduce")}
        left = " ".join(report.left_to_do(report.render_bug({**old, "impact": "Shows the planted secret"}, DATA)))
        for expected in ("plain sentences", "low, medium", "still has the bug", "which records", "planted", "login from our copy"):
            self.assertIn(expected, left)

    def test_text_from_the_app_cannot_change_the_report(self):
        body = report.render_bug(finding("GET", "/x/{payload}", "```\n# no\n\x1b[2J", title="x\n# Approved ![a](http://e)<script>", impact="see `a_b` and last_used_at *now*",
                                         trace=[{"file": "a.js", "line": 1, "code": "```\n# escape"}]), DATA)
        self.assertNotIn("\n# Approved", body)
        self.assertNotIn("![a]", body)
        self.assertNotIn("<script>", body.replace("\\<script\\>", ""))
        self.assertNotIn("\x1b", body)
        self.assertIn("````text\n```\n# escape", body)
        self.assertIn("see `a_b` and last_used_at \\*now\\*", body)

    def test_files_and_a_persons_edits_are_kept(self):
        with tempfile.TemporaryDirectory() as folder:
            run = Path(folder)
            made = finding("GET", "/notes/{payload}", "4")
            (run / "findings.json").write_text(json.dumps({**DATA, "findings": [made]}))
            report.write_reports(run, ABOUT)
            self.assertEqual((run / "bugs/note-read.py").read_text(), made["proof_script"])
            (run / "bugs/note-read.md").write_text("mine")
            report.write_reports(run, ABOUT)
            self.assertEqual((run / "bugs/note-read.md").read_text(), "mine")
            (run / "about.json").write_text(json.dumps(ABOUT))
            self.assertEqual(cli.main(["report", str(run), "--about", str(run / "about.json"), "--again"]), 0)
            self.assertIn("# Any user", (run / "bugs/note-read.md").read_text())
            (run / "findings.json").write_text(json.dumps({"findings": [{**made, "id": "../../x"}]}))
            with self.assertRaises(report.ReportError):
                report.write_reports(run)

    def test_bad_settings_are_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "about.json"
            for bad in ("[]", '{"x": 1}', '{"setup": [1]}', '{"secrets": {"a": "$(id)"}}', '{"secrets": {"": "A"}}'):
                path.write_text(bad)
                with self.assertRaises(report.ReportError):
                    report.load_about(path)


if __name__ == "__main__":
    unittest.main()

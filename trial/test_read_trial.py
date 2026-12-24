#!/usr/bin/env python3
"""Tests for the reading-only trial; all model responses are fake and local."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from trial import read_trial as trial


def assistant(content="", calls=None, prompt=1, output=1):
    message = {"role": "assistant", "content": content}
    if calls is not None:
        message["tool_calls"] = calls
    return {
        "model": "fake-model",
        "message": message,
        "prompt_eval_count": prompt,
        "eval_count": output,
    }


def call(name, arguments):
    return {"type": "function", "function": {"name": name, "arguments": arguments}}


class FakeModelServer:
    def __init__(self, responses, delay=0):
        self.responses = list(responses)
        self.delay = delay
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers["Content-Length"])
                body = json.loads(self.rfile.read(length))
                outer.requests.append({"path": self.path, "body": body, "authorization": self.headers.get("Authorization")})
                if outer.delay:
                    time.sleep(outer.delay)
                if not outer.responses:
                    status, value = 500, {"error": "fake response queue empty"}
                else:
                    value = outer.responses.pop(0)
                    if isinstance(value, tuple) and value[0] == "delay":
                        time.sleep(value[1])
                        value = value[2]
                    if value == "disconnect":
                        self.close_connection = True
                        self.connection.close()
                        return
                    status = value if isinstance(value, int) else 200
                    if isinstance(value, int):
                        value = {"error": "intentional fake server error"}
                raw = json.dumps(value).encode("utf-8")
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class TrialTests(unittest.TestCase):
    def setUp(self):
        runs = Path(__file__).resolve().parents[1] / "runs"
        runs.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="trial-test-", dir=runs)
        self.root = Path(self.temp.name)
        self.run_counter = 0
        self.case = self.root / "tiny-harmless"
        self.case.mkdir()
        (self.case / "app.py").write_text("def handler():\n    return 'hello'\n", encoding="utf-8")
        (self.case / "long.py").write_text("".join(f"line {n} needle\n" for n in range(1, 101)), encoding="utf-8")
        (self.case / "binary.bin").write_bytes(b"BINARY\0needle")
        (self.case / ".git").mkdir()
        (self.case / ".git" / "config").write_text("needle-in-git\n", encoding="utf-8")
        (self.root / "outside.txt").write_text("OUTSIDE-CONTENT\n", encoding="utf-8")
        (self.case / "escape.py").symlink_to(self.root / "outside.txt")
        self.settings = trial.RunSettings(max_turns=5, max_seconds=30, max_input_tokens=10000, request_timeout=1, retry_base_seconds=0.001)
        self.limits = trial.ToolLimits(result_bytes=256, file_bytes=1024, list_entries=50, search_results=10)

    def tearDown(self):
        self.temp.cleanup()

    def tools(self):
        return trial.CaseTools(self.case, self.limits, trial.RunStats())

    def run_fake(self, responses, settings=None, limits=None, delay=0):
        server = FakeModelServer(responses, delay=delay)
        try:
            self.run_counter += 1
            run_dir = self.root / "runs" / "trial" / f"run-{self.run_counter}"
            summary = trial.run_once(
                self.case, trial.MODELS[0], run_dir, trial.OllamaClient(server.url),
                settings or self.settings, limits or self.limits,
            )
            return summary, run_dir, server.requests
        finally:
            server.close()

    def test_path_escape_symlink_and_git_are_refused(self):
        tools = self.tools()
        for path in ("../outside.txt", str(self.root / "outside.txt"), "escape.py"):
            result = tools.call("read_file", {"path": path, "start_line": 1, "end_line": 2})
            self.assertIn("REFUSED", result)
            self.assertNotIn("OUTSIDE-CONTENT", result)
        listing = tools.list_files(".")
        self.assertNotIn("escape.py", listing)
        self.assertNotIn(".git", listing)
        self.assertIn("TOOL REFUSED", tools.call("search", {"text": "needle", "path": ".git"}))

    def test_binary_files_are_skipped(self):
        tools = self.tools()
        listing = tools.list_files(".")
        self.assertNotIn("binary.bin", listing)
        self.assertNotIn(".git", listing)
        result = tools.read_file("binary.bin", 1, 2)
        self.assertIn("SKIPPED binary", result)
        self.assertNotIn("BINARY", result.replace("binary.bin", ""))
        search = tools.search("needle", ".")
        self.assertNotIn("binary.bin", search)
        self.assertNotIn("needle-in-git", search)

    def test_every_result_type_is_capped_and_marks_cuts(self):
        limits = trial.ToolLimits(result_bytes=256, file_bytes=1024, list_entries=2, search_results=2)
        tools = trial.CaseTools(self.case, limits, trial.RunStats())
        read = tools.read_file("long.py", 1, 100)
        self.assertLessEqual(len(read.encode("utf-8")), 256)
        self.assertIn("RESULT CUT", read)
        self.assertIn("1: line 1 needle", read)
        listing = tools.list_files(".")
        self.assertIn("RESULT CUT", listing)
        self.assertLessEqual(len(listing.encode("utf-8")), 256)
        search = tools.search("needle", "long.py")
        self.assertIn("RESULT CUT", search)
        self.assertLessEqual(len(search.encode("utf-8")), 256)

    def test_search_is_plain_text_not_regex(self):
        (self.case / "literal.txt").write_text("alpha\n.*\naxa\n", encoding="utf-8")
        result = self.tools().search(".*", "literal.txt")
        self.assertIn("2:.*", result)
        self.assertNotIn("alpha", result)
        self.assertNotIn("axa", result)

    def test_turn_limit_and_incomplete_report(self):
        responses = [
            assistant(calls=[call("list_files", {"path": "."})]),
            assistant(calls=[call("list_files", {"path": "."})]),
        ]
        settings = trial.RunSettings(max_turns=2, max_seconds=30, max_input_tokens=10000, request_timeout=1)
        summary, run_dir, requests = self.run_fake(responses, settings=settings)
        report = json.loads((run_dir / "report.json").read_text())
        self.assertEqual(summary["status"], "incomplete")
        self.assertEqual(summary["end_reason"], "turn-limit")
        self.assertEqual(summary["turns"], 2)
        self.assertTrue(summary["final_report_requested"])
        self.assertIsNone(report["findings"])
        self.assertNotEqual(report["findings"], [])
        final_messages = [m for m in requests[-1]["body"]["messages"] if m["role"] == "user"]
        self.assertEqual(final_messages[-1]["content"], trial.FINAL_REQUEST)

    def test_time_limit(self):
        settings = trial.RunSettings(max_turns=5, max_seconds=0.01, max_input_tokens=10000, request_timeout=1)
        summary, run_dir, _ = self.run_fake([assistant('{"findings":[]}')], settings=settings, delay=0.05)
        self.assertEqual(summary["status"], "incomplete")
        self.assertEqual(summary["end_reason"], "time-limit")
        self.assertEqual(summary["turns"], 0)
        self.assertIsNone(json.loads((run_dir / "report.json").read_text())["findings"])

    def test_input_token_limit(self):
        responses = [
            assistant(calls=[call("list_files", {"path": "."})], prompt=9),
            assistant(calls=[call("list_files", {"path": "."})], prompt=10),
        ]
        settings = trial.RunSettings(max_turns=5, max_seconds=30, max_input_tokens=10, request_timeout=1)
        summary, run_dir, _ = self.run_fake(responses, settings=settings)
        self.assertEqual(summary["status"], "incomplete")
        self.assertEqual(summary["end_reason"], "input-token-limit")
        self.assertEqual(summary["tokens_in"], 19)
        self.assertTrue(summary["final_report_requested"])
        self.assertIsNone(json.loads((run_dir / "report.json").read_text())["findings"])

    def test_malformed_report_gets_one_retry(self):
        responses = [assistant('{"findings":'), assistant('{"findings":[]}')]
        summary, run_dir, requests = self.run_fake(responses)
        self.assertEqual(summary["status"], "complete")
        self.assertTrue(summary["format_retry_used"])
        self.assertEqual(summary["turns"], 2)
        self.assertEqual(json.loads((run_dir / "report.json").read_text())["findings"], [])
        self.assertEqual(len(requests), 2)

    def test_second_malformed_report_is_incomplete(self):
        responses = [assistant('{"findings":'), assistant('{"findings":"bad"}')]
        summary, run_dir, _ = self.run_fake(responses)
        self.assertEqual(summary["status"], "incomplete")
        self.assertEqual(summary["end_reason"], "invalid-report")
        self.assertIsNone(json.loads((run_dir / "report.json").read_text())["findings"])

    def test_model_server_error(self):
        summary, run_dir, _ = self.run_fake([500])
        self.assertEqual(summary["status"], "incomplete")
        self.assertEqual(summary["end_reason"], "server-error")
        self.assertEqual(summary["server_retries"], 3)
        self.assertEqual(summary["http_attempts"], 4)
        self.assertIn("HTTPError", summary["why_run_ended"])
        self.assertIsNone(json.loads((run_dir / "report.json").read_text())["findings"])

    def test_successful_tool_loop_and_transcript(self):
        responses = [
            assistant(calls=[call("read_file", {"path": "app.py", "start_line": 1, "end_line": 2})], prompt=10, output=2),
            assistant('{"findings":[]}', prompt=20, output=3),
        ]
        summary, run_dir, requests = self.run_fake(responses)
        self.assertEqual(summary["status"], "complete")
        self.assertEqual(summary["reported_model"], "fake-model")
        self.assertEqual(summary["tokens_in"], 30)
        self.assertEqual(summary["tokens_out"], 5)
        self.assertEqual(summary["largest_prompt_tokens"], 20)
        self.assertEqual(summary["files_read"], ["app.py"])
        self.assertEqual(summary["turns"], 2)
        events = [json.loads(line)["event"] for line in (run_dir / "transcript.jsonl").read_text().splitlines()]
        self.assertIn("tool_call", events)
        self.assertIn("tool_result", events)
        self.assertIn("model_response", events)
        self.assertEqual({t["function"]["name"] for t in requests[0]["body"]["tools"]}, {"list_files", "read_file", "search"})
        self.assertIsNone(requests[0]["authorization"])
        serialized = json.dumps(requests[0]["body"]["messages"])
        self.assertNotIn(str(self.case), serialized)
        self.assertNotIn(self.case.name, serialized)
        self.assertNotIn("test", requests[0]["body"]["messages"][1]["content"].lower())

    def test_utf8_boundary_and_invalid_utf8_are_not_binary(self):
        boundary = self.case / "boundary.py"
        boundary.write_bytes(b"a" * 8191 + "é".encode("utf-8") + b"\n")
        invalid = self.case / "invalid.txt"
        invalid.write_bytes(b"prefix\xffneedle\n")
        limits = trial.ToolLimits(result_bytes=20000, file_bytes=20000)
        tools = trial.CaseTools(self.case, limits, trial.RunStats())
        self.assertFalse(tools.is_binary(boundary))
        self.assertIn("é", tools.read_file("boundary.py", 1, 1))
        self.assertFalse(tools.is_binary(invalid))
        self.assertIn("\ufffd", tools.read_file("invalid.txt", 1, 1))
        self.assertIn("needle", tools.search("needle", "invalid.txt"))

    def test_search_per_file_line_and_global_cuts(self):
        stats = trial.RunStats()
        limits = trial.ToolLimits(result_bytes=20000, search_results=100)
        tools = trial.CaseTools(self.case, limits, stats)
        (self.case / "many.py").write_text("".join(f"needle {'x' * 350}\n" for _ in range(8)), encoding="utf-8")
        (self.case / "other.py").write_text("needle one\nneedle two\n", encoding="utf-8")
        result = tools.search("needle", "many.py")
        shown = [line for line in result.splitlines() if line.startswith("many.py:") and ": [" not in line]
        self.assertEqual(len(shown), 5)
        self.assertIn("3 more matches in this file", result)
        self.assertIn("[LINE CUT]", result)
        self.assertLessEqual(max(len(line) for line in shown), len("many.py:1:") + 300 + len("[LINE CUT]"))
        self.assertEqual(stats.files_matched, {"many.py"})
        self.assertEqual(stats.files_read, set())

        for number in range(3):
            (self.case / f"g{number}.py").write_text("needle\n" * 5, encoding="utf-8")
        limited = trial.CaseTools(self.case, trial.ToolLimits(result_bytes=20000, search_results=7), trial.RunStats())
        global_result = limited.search("needle", ".")
        self.assertIn("global limit of 7", global_result)
        self.assertEqual(sum(line.startswith(("g0.py:", "g1.py:", "g2.py:")) and ": [" not in line for line in global_result.splitlines()), 7)
        self.assertEqual(trial.DEFAULT_MAX_SEARCH_RESULTS, 100)

    def test_nonreport_replies_allow_three_continuations_then_tools(self):
        responses = [
            assistant("I'll start with the routes"),
            assistant("I need more context"),
            assistant("Still reading"),
            assistant(calls=[call("list_files", {"path": "."})]),
            assistant('{"findings":[]}'),
        ]
        summary, _, requests = self.run_fake(responses)
        self.assertEqual(summary["status"], "complete")
        self.assertEqual(summary["nonreport_retries"], 3)
        self.assertFalse(summary["format_retry_used"])
        self.assertEqual(summary["tool_calls"], 1)
        continuation_count = sum(
            message["role"] == "user" and message["content"] == trial.CONTINUE_REQUEST
            for message in requests[-1]["body"]["messages"]
        )
        self.assertEqual(continuation_count, 3)

    def test_closed_tools_are_never_executed_and_get_two_retries(self):
        responses = [
            assistant(calls=[call("read_file", {"path": "app.py", "start_line": 1, "end_line": 2})], prompt=95),
            assistant(calls=[call("read_file", {"path": "long.py", "start_line": 1, "end_line": 2})]),
            assistant(calls=[call("list_files", {"path": "."})]),
            assistant('{"findings":[]}'),
        ]
        settings = trial.RunSettings(max_turns=4, max_seconds=30, max_input_tokens=100, request_timeout=1, retry_base_seconds=0.001)
        summary, run_dir, _ = self.run_fake(responses, settings=settings)
        self.assertEqual(summary["status"], "complete")
        self.assertEqual(summary["final_tool_retries"], 2)
        self.assertEqual(summary["files_read"], ["app.py"])
        self.assertNotIn("long.py", summary["files_read"])
        messages = (run_dir / "transcript.jsonl").read_text()
        self.assertEqual(messages.count(trial.TOOLS_CLOSED_REQUEST), 2)

    def test_final_report_and_format_retry_requests_omit_tools(self):
        responses = [
            assistant(calls=[call("list_files", {"path": "."})], prompt=95),
            assistant('{"findings":"bad"}'),
            assistant('{"findings":[]}'),
        ]
        settings = trial.RunSettings(max_turns=3, max_seconds=30, max_input_tokens=100, request_timeout=1, retry_base_seconds=0.001)
        summary, _, requests = self.run_fake(responses, settings=settings)
        self.assertEqual(summary["status"], "complete")
        self.assertTrue(summary["final_report_requested"])
        self.assertTrue(summary["format_retry_used"])
        self.assertEqual(len(requests), 3)
        self.assertIn("tools", requests[0]["body"])
        self.assertNotIn("tools", requests[1]["body"])
        self.assertNotIn("tools", requests[2]["body"])
        self.assertEqual(requests[1]["body"]["messages"][-1], {"role": "user", "content": trial.FINAL_REQUEST})
        self.assertEqual(requests[2]["body"]["messages"][-1], {"role": "user", "content": trial.FORMAT_RETRY})

    def test_format_retry_alone_closes_tools_and_replies_to_calls(self):
        responses = [
            assistant('{"findings":'),
            assistant(calls=[call("list_files", {"path": "."})]),
            assistant('{"findings":[]}'),
        ]
        summary, _, requests = self.run_fake(responses)
        self.assertEqual(summary["status"], "complete")
        self.assertTrue(summary["format_retry_used"])
        self.assertFalse(summary["final_report_requested"])
        self.assertEqual(summary["final_tool_retries"], 1)
        self.assertEqual(len(requests), 3)
        self.assertIn("tools", requests[0]["body"])
        self.assertNotIn("tools", requests[1]["body"])
        self.assertNotIn("tools", requests[2]["body"])
        messages = requests[2]["body"]["messages"]
        self.assertEqual(messages[-2]["role"], "tool")
        self.assertEqual(messages[-2]["tool_name"], "list_files")
        self.assertIn("closed", messages[-2]["content"].lower())
        self.assertEqual(messages[-1], {"role": "user", "content": trial.TOOLS_CLOSED_REQUEST})

    def test_closed_tool_calls_each_get_reply_before_reminder(self):
        responses = [
            assistant(calls=[call("read_file", {"path": "app.py", "start_line": 1, "end_line": 2})], prompt=95),
            assistant(calls=[call("list_files", {"path": "."}), call("search", {"text": "needle", "path": "."})]),
            assistant('{"findings":[]}'),
        ]
        settings = trial.RunSettings(max_turns=4, max_seconds=30, max_input_tokens=100, request_timeout=1, retry_base_seconds=0.001)
        summary, _, requests = self.run_fake(responses, settings=settings)
        self.assertEqual(summary["status"], "complete")
        self.assertEqual(summary["files_read"], ["app.py"])
        self.assertEqual(summary["files_matched"], [])
        self.assertEqual(summary["final_tool_retries"], 1)
        self.assertEqual(len(requests), 3)
        self.assertIn("tools", requests[0]["body"])
        self.assertNotIn("tools", requests[1]["body"])
        self.assertNotIn("tools", requests[2]["body"])
        messages = requests[2]["body"]["messages"]
        closed_index = next(
            index for index, message in enumerate(messages)
            if len(message.get("tool_calls") or []) == 2
        )
        self.assertEqual(
            [item["function"]["name"] for item in messages[closed_index]["tool_calls"]],
            ["list_files", "search"],
        )
        replies = messages[closed_index + 1:closed_index + 3]
        self.assertEqual([reply["role"] for reply in replies], ["tool", "tool"])
        self.assertEqual([reply["tool_name"] for reply in replies], ["list_files", "search"])
        for reply in replies:
            self.assertIn("closed", reply["content"].lower())
        self.assertEqual(messages[closed_index + 3], {"role": "user", "content": trial.TOOLS_CLOSED_REQUEST})

    def test_malformed_final_report_gets_one_format_retry(self):
        responses = [
            assistant(calls=[call("list_files", {"path": "."})], prompt=95),
            assistant('{"findings":"bad"}'),
            assistant('{"findings":[]}'),
        ]
        settings = trial.RunSettings(max_turns=3, max_seconds=30, max_input_tokens=100, request_timeout=1, retry_base_seconds=0.001)
        summary, _, _ = self.run_fake(responses, settings=settings)
        self.assertEqual(summary["status"], "complete")
        self.assertTrue(summary["final_report_requested"])
        self.assertTrue(summary["format_retry_used"])
        self.assertEqual(summary["turns"], 3)

    def test_http_retry_sequence_and_no_retry_for_400(self):
        responses = [500, 502, 429, assistant('{"findings":[]}')]
        summary, run_dir, requests = self.run_fake(responses)
        self.assertEqual(summary["status"], "complete")
        self.assertEqual(summary["server_retries"], 3)
        self.assertEqual(summary["http_attempts"], 4)
        waits = [event["wait_seconds"] for event in summary["retry_events"]]
        self.assertEqual(waits, sorted(waits))
        self.assertEqual(len(set(waits)), 3)
        self.assertEqual(len(requests), 4)
        events = (run_dir / "transcript.jsonl").read_text()
        self.assertEqual(events.count('"event": "model_retry"'), 3)

        failure, _, requests_400 = self.run_fake([400])
        self.assertEqual(failure["status"], "incomplete")
        self.assertEqual(failure["server_retries"], 0)
        self.assertEqual(failure["http_attempts"], 1)
        self.assertEqual(len(requests_400), 1)

    def test_timeout_is_retried(self):
        responses = [("delay", 0.05, assistant('{"findings":[]}')), assistant('{"findings":[]}')]
        settings = trial.RunSettings(max_turns=5, max_seconds=5, max_input_tokens=10000, request_timeout=0.01, retry_base_seconds=0.001)
        summary, _, requests = self.run_fake(responses, settings=settings)
        self.assertEqual(summary["status"], "complete")
        self.assertEqual(summary["server_retries"], 1)
        self.assertEqual(summary["http_attempts"], 2)
        self.assertEqual(len(requests), 2)

    def test_connection_error_is_retried(self):
        responses = ["disconnect", assistant('{"findings":[]}')]
        summary, _, requests = self.run_fake(responses)
        self.assertEqual(summary["status"], "complete")
        self.assertEqual(summary["server_retries"], 1)
        self.assertEqual(len(requests), 2)

    def test_read_and_matched_files_are_separate(self):
        responses = [
            assistant(calls=[call("read_file", {"path": "app.py", "start_line": 1, "end_line": 2})]),
            assistant(calls=[call("search", {"text": "needle", "path": "long.py"})]),
            assistant('{"findings":[]}'),
        ]
        summary, _, _ = self.run_fake(responses)
        self.assertEqual(summary["files_read"], ["app.py"])
        self.assertEqual(summary["files_matched"], ["long.py"])

    def test_fenced_report_and_default_input_limit(self):
        summary, _, _ = self.run_fake([assistant('```json\n{"findings":[]}\n```')])
        self.assertEqual(summary["status"], "complete")
        self.assertFalse(summary["format_retry_used"])
        args = trial.parse_args(["--case", "unused", "--model", trial.MODELS[0]])
        self.assertEqual(args.max_input_tokens, 4_000_000)

    def test_report_schema_and_confidence_order(self):
        finding = {
            "type": "path_traversal",
            "file": "app.py",
            "line_range": [1, 2],
            "entry_point": "GET /file",
            "attacker_input_path": "name reaches the file read",
            "checks_considered": "the existing basename check is absent here",
            "confidence": 0.9,
        }
        self.assertEqual(trial.validate_report({"findings": [finding]})[0]["file"], "app.py")
        ordered = trial.validate_report({"findings": [dict(finding, confidence=0.2), dict(finding, confidence=0.8)]})
        self.assertEqual([item["confidence"] for item in ordered], [0.8, 0.2])
        for invalid in (
            {"findings": [dict(finding, extra=True)]},
            {"findings": [finding] * 6},
        ):
            with self.assertRaises(ValueError):
                trial.validate_report(invalid)

    def test_repeat_uses_fresh_conversations(self):
        server = FakeModelServer([assistant('{"findings":[]}'), assistant('{"findings":[]}')])
        previous = Path.cwd()
        try:
            os.chdir(self.root)
            with mock.patch.object(trial, "OllamaClient", return_value=trial.OllamaClient(server.url)):
                result = trial.main(["--case", str(self.case), "--model", trial.MODELS[0], "--repeat", "2"])
        finally:
            os.chdir(previous)
            server.close()
        self.assertEqual(result, 0)
        folders = list((self.root / "runs" / "trial").iterdir())
        self.assertEqual(len(folders), 2)
        self.assertEqual(len(server.requests), 2)
        first_messages = server.requests[0]["body"]["messages"]
        second_messages = server.requests[1]["body"]["messages"]
        self.assertEqual(first_messages, second_messages)
        self.assertEqual([m["role"] for m in first_messages], ["system", "user"])
        for folder in folders:
            self.assertEqual(json.loads((folder / "summary.json").read_text())["status"], "complete")


if __name__ == "__main__":
    unittest.main(verbosity=2)

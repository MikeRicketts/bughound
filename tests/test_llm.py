"""Model-client tests against a fake local server. No real model is called."""
import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hunter"))
import llm

KEY = "FAKE_KEY_FOR_TESTS"
OK = {"model": "kimi-k3.1-pro-0101",
      "choices": [{"message": {"role": "assistant", "content": "hi", "reasoning_content": "why"},
                   "finish_reason": "stop"}],
      "usage": {"prompt_tokens": 1000, "completion_tokens": 100, "cached_tokens": 900}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append((self.path, dict(self.headers), json.loads(raw)))
        replies = self.server.replies
        status, headers, body = replies.pop(0) if len(replies) > 1 else replies[0]
        if status == "hang":
            time.sleep(1)
            return
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.seen, self.server.replies = [], [(200, {}, OK)]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "cost.jsonl"
        environment = mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": KEY, "DEEPSEEK_API_KEY": KEY})
        environment.start()
        self.addCleanup(environment.stop)
        self.config = copy.deepcopy(llm.load_config())
        for provider in self.config["providers"].values():
            provider["url"] = f"http://127.0.0.1:{self.server.server_port}/chat"
        self.waits = []

    def client(self, **options):
        return llm.Client(self.path, self.config, sleep=self.waits.append, **options)

    def ask(self, role="hunt", **options):
        return self.client(**options).chat(role, [{"role": "user", "content": "hello"}])

    def test_reply_is_unchanged_and_actual_cost_is_recorded(self):
        result = self.ask()
        self.assertEqual(result["message"], OK["choices"][0]["message"])
        self.assertAlmostEqual(result["usd"], (100 * 2.00 + 900 * 0.20 + 100 * 10.00) / 1e6)
        self.assertAlmostEqual(self.client().ledger.spent("hunt"), result["usd"])
        self.assertEqual(result["model"], "kimi-k3.1-pro-0101")
        self.assertNotIn("temperature", self.server.seen[0][2])

    def test_openrouter_is_limited_to_named_hosts_and_our_price(self):
        self.config["roles"]["challenge"].update(provider="deepseek", model="deepseek-flash")
        client = self.client()
        for _ in range(2):
            client.chat("hunt", [{"role": "user", "content": "hello"}])
        self.client().chat("challenge", [{"role": "user", "content": "hello"}])
        first, second, deepseek = (body for _, _, body in self.server.seen)
        self.assertEqual(first["provider"]["max_price"], {"prompt": 2.00, "completion": 10.00})
        self.assertEqual(first["provider"]["data_collection"], "deny")
        self.assertIn("moonshotai", first["provider"]["only"])
        self.assertEqual(first["session_id"], second["session_id"])
        self.assertFalse({"provider", "session_id"} & set(deepseek))

    def test_a_role_with_its_own_hosts_keeps_the_other_limits(self):
        self.ask("challenge_hy4")
        self.ask("hunt")
        own, usual = (body["provider"] for _, _, body in self.server.seen)
        self.assertEqual(own["only"], ["deepinfra", "tencent"])
        self.assertEqual((own["data_collection"], own["max_price"]), ("deny", {"prompt": 0.06, "completion": 0.25}))
        self.assertIn("moonshotai", usual["only"])

    def test_the_cheaper_host_comes_first_and_the_others_stay_allowed(self):
        self.ask("challenge_other")
        self.ask("read_cheap")
        kimi, deepseek = (body["provider"] for _, _, body in self.server.seen)
        self.assertEqual(kimi["order"][0], "fireworks/us/spot")
        self.assertTrue({slug.split("/")[0] for slug in kimi["order"]} < set(kimi["only"]))
        self.assertNotIn("allow_fallbacks", kimi)
        self.assertEqual(deepseek["order"][0], "together/spot")
        self.assertTrue({slug.split("/")[0] for slug in deepseek["order"]} < set(deepseek["only"]))
        # Together and BaseTen ask $0.24 and more at full price. Such a request must find another host.
        self.assertLess(deepseek["max_price"]["prompt"], 0.24)
        self.assertGreaterEqual(deepseek["max_price"]["prompt"], 0.15)  # Fireworks, which always has room.

    def test_reported_cost_is_used_only_when_it_makes_sense(self):
        ours = (100 * 2.00 + 900 * 0.20 + 100 * 10.00) / 1e6
        for reported, expected in ((0.0123, 0.0123), (0, 0), (-1, ours), ("free", ours), (True, ours), (None, ours)):
            self.server.replies = [(200, {}, {**OK, "provider": "Host", "usage": {**OK["usage"], "cost": reported}})]
            self.assertAlmostEqual(self.ask()["usd"], expected)
        self.assertIn('"host": "Host"', self.path.read_text())

    def test_empty_account_is_not_retried(self):
        self.server.replies = [(402, {}, {"error": {"message": "no credit"}})]
        with self.assertRaises(llm.LLMError):
            self.ask()
        self.assertEqual(len(self.server.seen), 1)

    def test_stage_cap_refuses_before_sending(self):
        self.config["roles"]["hunt"]["cap_usd"] = 0.01
        with self.assertRaises(llm.BudgetError):
            self.ask()
        self.assertEqual(self.server.seen, [])

    def test_repo_cap_covers_all_stages_and_survives_restart(self):
        self.config["repo_cap_usd"] = 0.25
        self.client().ledger.reserve("hunt", 0.2, 3.0, 10)
        with self.assertRaisesRegex(llm.BudgetError, "repo cap"):
            self.ask("escalate")
        self.assertEqual(self.server.seen, [])

    def test_request_limit_stops_a_runaway_loop(self):
        self.config["roles"]["hunt"]["max_requests"] = 5
        with self.assertRaisesRegex(llm.BudgetError, "request limit"):
            for _ in range(100):
                self.ask()
        self.assertEqual(len(self.server.seen), 5)

    def test_repeated_tool_calls_stop_before_another_paid_request(self):
        def turns(*calls):
            return [{"role": "assistant", "tool_calls": [{"function": {"name": n, "arguments": a}}]} for n, a in calls]
        same, other = ("read_logs", "{}"), ("read_file", '{"path": "a"}')
        for calls in ([same] * 4, [same, other] * 3, [("x", '{"a":1,"b":2}'), ("x", '{"b":2, "a":1}')] * 2):
            with self.assertRaises(llm.RepeatError):
                self.client().chat("hunt", turns(*calls))
        self.assertEqual(self.server.seen, [])
        progress = [c for n in range(6) for c in (("run_proof", json.dumps({"n": n})), same)]
        self.client().chat("hunt", turns(*progress))
        self.assertEqual(len(self.server.seen), 1)

    def test_both_challenge_models_share_one_cap(self):
        role = self.config["roles"]["challenge"]
        self.assertEqual(role["cap_usd"], self.config["roles"]["challenge_other"]["cap_usd"])
        self.client().ledger.reserve("challenge", role["cap_usd"] - 0.01, role["cap_usd"], role["max_requests"])
        with self.assertRaises(llm.BudgetError):
            self.ask("challenge_other")

    def test_missing_usage_is_charged_at_worst_case(self):
        self.server.replies = [(200, {}, {**OK, "usage": None})]
        self.assertGreater(self.ask()["usd"], 0.16)

    def test_rate_limit_retries_then_succeeds_without_extra_cost(self):
        self.server.replies = [(429, {"Retry-After": "7"}, {}), (200, {}, OK)]
        result = self.ask()
        self.assertEqual(self.waits, [7.0])
        self.assertAlmostEqual(self.client().ledger.spent(), result["usd"])

    def test_retries_are_limited(self):
        self.server.replies = [(500, {}, {})]
        with self.assertRaises(llm.LLMError):
            self.ask()
        self.assertEqual(len(self.server.seen), 4)

    def test_bad_request_is_not_retried_and_hides_the_key(self):
        self.server.replies = [(400, {}, f"bad key {KEY}".encode())]
        with self.assertRaises(llm.LLMError) as caught:
            self.ask()
        self.assertEqual(len(self.server.seen), 1)
        self.assertNotIn(KEY, str(caught.exception))
        self.assertNotIn(KEY, self.path.read_text())

    def test_timeout_keeps_the_worst_case_cost(self):
        self.server.replies = [("hang", {}, b"")]
        with self.assertRaises(llm.LLMError):
            self.ask(timeout=0.2, retries=0)
        self.assertGreater(self.client().ledger.spent(), 0.16)

    def test_request_that_may_have_been_billed_is_retried_only_once(self):
        self.server.replies = [("hang", {}, b"")]
        with self.assertRaises(llm.LLMError):
            self.ask(timeout=0.2)
        self.assertEqual(len(self.server.seen), 2)

    def test_proxy_waits_longer_than_the_client(self):
        proxy = (Path(__file__).resolve().parents[1] / "docker/egress/proxy.py").read_text()
        idle = int(re.search(r"^IDLE_SECONDS = (\d+)$", proxy, re.M)[1])
        self.assertGreater(idle, self.client().timeout)
        self.assertIn("select.select(sockets, [], sockets, IDLE_SECONDS)", proxy)

    def test_redirect_is_not_followed(self):
        self.server.replies = [(302, {"Location": f"http://127.0.0.1:{self.server.server_port}/other"}, b"")]
        with self.assertRaises(llm.LLMError):
            self.ask()
        self.assertEqual(len(self.server.seen), 1)

    def test_damaged_ledger_refuses_to_spend(self):
        self.path.write_text('{"event": "reserve"\n')
        with self.assertRaisesRegex(llm.BudgetError, "damaged"):
            self.ask()
        self.assertEqual(self.server.seen, [])

    def test_parallel_requests_cannot_pass_the_cap_together(self):
        ledger, refused = self.client().ledger, []

        def spend():
            try:
                ledger.reserve("hunt", 1.0, 3.0, 100)
            except llm.BudgetError:
                refused.append(1)
        threads = [threading.Thread(target=spend) for _ in range(10)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual((ledger.spent("hunt"), len(refused)), (3.0, 7))

    def test_local_model_is_free_and_sets_context(self):
        self.server.replies = [(200, {}, {"message": {"role": "assistant", "content": "x"}, "eval_count": 5})]
        self.assertEqual(self.ask("map")["usd"], 0.0)
        _, headers, body = self.server.seen[0]
        self.assertEqual(body["options"]["num_ctx"], 16384)
        self.assertNotIn("Authorization", headers)

    def test_switched_off_role_and_missing_key_are_refused(self):
        with self.assertRaisesRegex(llm.LLMError, "switched off"):
            self.ask("second_look")
        with mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": ""}), self.assertRaises(llm.LLMError):
            self.ask()
        self.assertEqual(self.server.seen, [])

    def test_config_rejects_unpriced_and_paid_models_marked_free(self):
        for role, model in (("hunt", "unknown-model"), ("map", "kimi-k3.1-pro:cloud")):
            config = json.loads(llm.CONFIG_PATH.read_text())
            config["roles"][role]["model"] = model
            target = self.path.with_name("config.json")
            target.write_text(json.dumps(config))
            with self.assertRaises(ValueError):
                llm.load_config(target)


if __name__ == "__main__":
    unittest.main()

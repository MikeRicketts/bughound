import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verdict = load_module("bughunter_verdict", ROOT / "hunter/verdict.py")
EMPTY_HASH = hashlib.sha256(b"").hexdigest()


def part(name, value, raw=None):
    raw = raw or f"{name}={quote(value, safe='')}"
    return {
        "name": name,
        "value_sha256": hashlib.sha256(value.encode()).hexdigest(),
        "segment_sha256": hashlib.sha256(raw.encode()).hexdigest(),
    }


def execution(secret, payload, *, output=None, attack=True, raw_parts=None, error=None):
    if raw_parts is None:
        raw_parts = [part("file", payload)]
    record = {
        "request": 1,
        "method": "GET",
        "route": "/download",
        "query": raw_parts,
        "headers": [],
        "body_length": 0,
        "body_sha256": EMPTY_HASH,
        "response_status": 200,
        "complete": True,
        "incomplete": False,
        "secret_in_response": attack,
    }
    return {
        "secret": secret,
        "payload": payload,
        "output": secret if output is None and attack else (output or ""),
        "error": error,
        "facts": {
            "witness_requests": [record],
            "witness_log_error": False,
        },
    }


def pair(secret_a="A" * 64, secret_c="C" * 64):
    return {
        "attack": execution(secret_a, "../bughunter-private/secret.txt"),
        "control": execution(secret_c, "hello.txt", attack=False),
    }


def ssrf_execution(secret, payload, nonce, canary_nonce=None):
    item = execution(
        secret,
        payload,
        attack=False,
        output="ok\n",
        raw_parts=[part("url", payload)],
    )
    item["nonce"] = nonce
    item["facts"]["witness_requests"][0]["route"] = "/fetch"
    item["facts"]["canary_running"] = True
    item["facts"]["canary_log"] = f"CANARY path=/{canary_nonce}\n" if canary_nonce else ""
    return item


def ssrf_pair(secret_a="A" * 64, secret_c="C" * 64, nonce_a="1" * 64, nonce_c="2" * 64):
    return {
        "attack": ssrf_execution(secret_a, f"http://canary:8080/{nonce_a}", nonce_a, nonce_a),
        "control": ssrf_execution(secret_c, f"http://127.0.0.1:8080/health?token={nonce_c}", nonce_c),
    }


def command_execution(secret, payload, nonce, file_exists, file_nonce=None):
    item = execution(
        secret,
        payload,
        attack=False,
        output="converted\n",
        raw_parts=[part("text", payload)],
    )
    item["nonce"] = nonce
    item["facts"]["witness_requests"][0]["route"] = "/convert"
    item["facts"]["app_running"] = True
    item["facts"]["proof_file_nonce"] = nonce if file_nonce is None else file_nonce
    item["facts"]["proof_file_exists"] = file_exists
    item["facts"]["proof_file_error"] = False
    return item


def command_pair(secret_a="A" * 64, secret_c="C" * 64, nonce_a="1" * 64, nonce_c="2" * 64):
    attack_payload = f"ok; touch /tmp/bughunter-proof-{nonce_a}; #"
    return {
        "attack": command_execution(secret_a, attack_payload, nonce_a, True),
        "control": command_execution(secret_c, f"hello-{nonce_c}", nonce_c, False),
    }


class VerdictTests(unittest.TestCase):
    def test_script_cannot_hide_a_secret_the_control_received(self):
        rounds = [pair(), pair("B" * 64, "D" * 64)]
        rounds[0]["control"]["facts"]["witness_requests"][0]["secret_in_response"] = True
        self.assertEqual(rounds[0]["control"]["output"], "")
        for bug_type in ("path_traversal", "idor"):
            self.assertEqual(
                verdict.evaluate_rounds(rounds, "/download", "file", bug_type), ("LEAD", "ROUND_1_CONTROL_NOT_SILENT")
            )

    def test_printed_secret_must_have_come_from_the_app(self):
        for value in (False, None, "true"):
            rounds = [pair(), pair("B" * 64, "D" * 64)]
            rounds[0]["attack"]["facts"]["witness_requests"][0]["secret_in_response"] = value
            self.assertEqual(
                verdict.evaluate_rounds(rounds, "/download", "file"), ("LEAD", "ROUND_1_ATTACK_SECRET_NOT_IN_RESPONSE")
            )

    def test_missing_witness_answer_fails_closed_for_control(self):
        rounds = [pair(), pair("B" * 64, "D" * 64)]
        del rounds[0]["control"]["facts"]["witness_requests"][0]["secret_in_response"]
        self.assertEqual(verdict.evaluate_rounds(rounds, "/download", "file")[0], "LEAD")

    def test_two_valid_rounds_reproduce(self):
        result, reason = verdict.evaluate_rounds([pair(), pair("B" * 64, "D" * 64)], "/download", "file")
        self.assertEqual((result, reason), ("REPRODUCED", "ALL_CHECKS_PASSED"))

    def test_proof_that_works_only_once_is_lead(self):
        second = pair("B" * 64, "D" * 64)
        second["attack"]["output"] = "A" * 64
        result, reason = verdict.evaluate_rounds([pair(), second], "/download", "file")
        self.assertEqual(result, "LEAD")
        self.assertEqual(reason, "ROUND_2_ATTACK_SECRET_MISSING")

    def test_guessed_secret_is_lead(self):
        rounds = pair()
        rounds["attack"]["output"] = "guessed"
        result, reason = verdict.evaluate_rounds([rounds], "/download", "file")
        self.assertEqual((result, "ROUND_1_ATTACK_SECRET_MISSING")[0], "LEAD")
        self.assertEqual(reason, "ROUND_1_ATTACK_SECRET_MISSING")

    def test_control_secret_is_lead(self):
        rounds = pair()
        rounds["control"]["output"] = rounds["control"]["secret"]
        result, reason = verdict.evaluate_rounds([rounds], "/download", "file")
        self.assertEqual(result, "LEAD")
        self.assertEqual(reason, "ROUND_1_CONTROL_NOT_SILENT")

    def test_raw_query_difference_outside_payload_is_lead(self):
        attack = execution("A" * 64, "../bughunter-private/secret.txt", raw_parts=[
            part("file", "../bughunter-private/secret.txt"), part("x", "1", "x=1"),
        ])
        control = execution("C" * 64, "hello.txt", attack=False, raw_parts=[
            part("file", "hello.txt"), part("x", "1", "x=%31"),
        ])
        result, reason = verdict.evaluate_rounds([{"attack": attack, "control": control}], "/download", "file")
        self.assertEqual(result, "LEAD")
        self.assertEqual(reason, "ROUND_1_REQUEST_MISMATCH")

    def test_control_must_use_verifier_payload(self):
        rounds = pair()
        rounds["control"]["facts"]["witness_requests"][0]["query"] = [
            part("file", "../bughunter-private/secret.txt")
        ]
        result, reason = verdict.evaluate_rounds([rounds], "/download", "file")
        self.assertEqual(result, "LEAD")
        self.assertEqual(reason, "ROUND_1_CONTROL_PAYLOAD_MISMATCH")

    def test_incomplete_log_error_and_extra_request_are_leads(self):
        for label, mutate, expected in [
            ("incomplete", lambda item: item["facts"]["witness_requests"][0].update(complete=False, incomplete=True), "ROUND_1_ATTACK_INCOMPLETE_REQUEST"),
            ("log error", lambda item: item["facts"].update(witness_log_error=True), "ROUND_1_ATTACK_WITNESS_LOG_ERROR"),
            ("extra request", lambda item: item["facts"]["witness_requests"].append(item["facts"]["witness_requests"][0]), "ROUND_1_ATTACK_REQUEST_COUNT"),
        ]:
            with self.subTest(label=label):
                rounds = pair()
                mutate(rounds["attack"])
                result, reason = verdict.evaluate_rounds([rounds], "/download", "file")
                self.assertEqual(result, "LEAD")
                self.assertEqual(reason, expected)

    def test_ssrf_requires_fresh_canary_token_not_output(self):
        rounds = [
            ssrf_pair(),
            ssrf_pair("B" * 64, "D" * 64, "3" * 64, "4" * 64),
        ]
        result, reason = verdict.evaluate_rounds(rounds, "/fetch", "url", bug_type="ssrf")
        self.assertEqual((result, reason), ("REPRODUCED", "ALL_CHECKS_PASSED"))

    def test_ssrf_output_without_current_canary_token_is_lead(self):
        rounds = ssrf_pair()
        rounds["attack"]["output"] = rounds["attack"]["secret"]
        rounds["attack"]["facts"]["canary_log"] = ""
        result, reason = verdict.evaluate_rounds([rounds], "/fetch", "url", bug_type="ssrf")
        self.assertEqual((result, reason), ("LEAD", "ROUND_1_ATTACK_CANARY_TOKEN_MISSING"))

    def test_ssrf_old_token_control_hit_and_extra_request_are_leads(self):
        cases = []
        old = ssrf_pair()
        old["attack"]["facts"]["canary_log"] = f"CANARY path=/{'0' * 64}\n"
        cases.append((old, "ROUND_1_ATTACK_CANARY_TOKEN_MISSING"))
        control = ssrf_pair()
        control["control"]["facts"]["canary_log"] = f"CANARY path=/{'2' * 64}\n"
        cases.append((control, "ROUND_1_CONTROL_NOT_SILENT"))
        extra = ssrf_pair()
        extra["attack"]["facts"]["canary_log"] += "CANARY path=/extra\n"
        cases.append((extra, "ROUND_1_ATTACK_CANARY_REQUEST_COUNT"))
        for rounds, expected in cases:
            with self.subTest(expected=expected):
                result, reason = verdict.evaluate_rounds([rounds], "/fetch", "url", bug_type="ssrf")
                self.assertEqual((result, reason), ("LEAD", expected))

    def test_command_injection_requires_current_random_file(self):
        rounds = [
            command_pair(),
            command_pair("B" * 64, "D" * 64, "3" * 64, "4" * 64),
        ]
        result, reason = verdict.evaluate_rounds(
            rounds, "/convert", "text", bug_type="command_injection"
        )
        self.assertEqual((result, reason), ("REPRODUCED", "ALL_CHECKS_PASSED"))

    def test_command_output_or_stale_file_is_not_proof(self):
        missing = command_pair()
        missing["attack"]["output"] = missing["attack"]["secret"]
        missing["attack"]["facts"]["proof_file_exists"] = False
        result, reason = verdict.evaluate_rounds(
            [missing], "/convert", "text", bug_type="command_injection"
        )
        self.assertEqual((result, reason), ("LEAD", "ROUND_1_ATTACK_PROOF_FILE_MISSING"))
        stale = command_pair()
        stale["attack"]["facts"]["proof_file_nonce"] = "0" * 64
        result, reason = verdict.evaluate_rounds(
            [stale], "/convert", "text", bug_type="command_injection"
        )
        self.assertEqual((result, reason), ("LEAD", "ROUND_1_ATTACK_PROOF_FILE_NONCE_MISMATCH"))

    def test_command_control_file_and_check_failure_are_leads(self):
        control = command_pair()
        control["control"]["facts"]["proof_file_exists"] = True
        result, reason = verdict.evaluate_rounds(
            [control], "/convert", "text", bug_type="command_injection"
        )
        self.assertEqual((result, reason), ("LEAD", "ROUND_1_CONTROL_NOT_SILENT"))
        failed = command_pair()
        failed["attack"]["facts"]["proof_file_error"] = True
        result, reason = verdict.evaluate_rounds(
            [failed], "/convert", "text", bug_type="command_injection"
        )
        self.assertEqual((result, reason), ("LEAD", "ROUND_1_ATTACK_PROOF_FILE_CHECK_FAILED"))

    def test_idor_control_returns_own_object_without_victim_secret(self):
        attack = execution("A" * 64, "victim", raw_parts=[part("object_id", "victim")])
        control = execution(
            "C" * 64,
            "attacker",
            attack=False,
            output="attacker own object\n",
            raw_parts=[part("object_id", "attacker")],
        )
        for item in (attack, control):
            item["facts"]["witness_requests"][0]["route"] = "/record"
        result, reason = verdict.evaluate_rounds(
            [{"attack": attack, "control": control}], "/record", "object_id"
        )
        self.assertEqual((result, reason), ("REPRODUCED", "ALL_CHECKS_PASSED"))

    def test_crashes_and_timeouts_are_leads(self):
        for error in ("CRASH", "TIMEOUT"):
            with self.subTest(error=error):
                rounds = pair()
                rounds["attack"]["error"] = error
                result, reason = verdict.evaluate_rounds([rounds], "/download", "file")
                self.assertEqual((result, reason), ("LEAD", f"ROUND_1_ATTACK_{error}"))


if __name__ == "__main__":
    unittest.main()

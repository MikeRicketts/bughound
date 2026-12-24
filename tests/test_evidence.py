import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hunter"))
sys.path.insert(0, str(ROOT / "docker/common"))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


evidence = load_module("bughunter_evidence", ROOT / "docker/common/evidence.py")
witness = load_module("bughunter_witness_schema2", ROOT / "docker/witness/server.py")
witness_log = load_module("bughunter_witness_log_schema2", ROOT / "hunter/witness_log.py")
final_check = load_module("bughunter_final_check_evidence", ROOT / "hunter/final_check.py")
proof_manifest = load_module("bughunter_proof_manifest_evidence", ROOT / "hunter/proof_manifest.py")

CONFIG = {
    "schema": 1,
    "proof_family": "path-a",
    "executor": "python-single-get-query-v1",
    "mode": "attack",
    "payload_sha256": "1" * 64,
    "nonce_sha256": "2" * 64,
    "planted_sha256": hashlib.sha256(b"5" * 64).hexdigest(),
}


def completed_log(output=None, config=None):
    output = output or io.StringIO()
    log = evidence.EvidenceLog("witness", require_arm=True, output=output)
    log.arm(config or CONFIG)
    assert log.enter()
    request = log.next_request()
    log.emit("received", request=request, method="GET", route_sha256="3" * 64, path_segments=[], query=[], headers=[], cookies=[])
    log.emit(
        "completed", request=request, response_status=200, body_length=0,
        body_sha256=hashlib.sha256(b"").hexdigest(), response_body_length=2,
        response_body_sha256=hashlib.sha256(b"ok").hexdigest(), response_headers=[], set_cookies=[],
        content_type="", form=[], json=[], secret_in_response=False,
    )
    log.exit()
    ack = log.seal()
    return output, log, ack


class EvidenceStateTests(unittest.TestCase):
    def test_secret_is_found_anywhere_in_a_response_and_never_logged(self):
        output = io.StringIO()
        log = evidence.EvidenceLog("witness", require_arm=True, output=output)
        self.assertFalse(log.secret_in_response(b"5" * 64, []))
        log.arm(CONFIG)
        secret = "5" * 64
        self.assertTrue(log.secret_in_response(b'{"notes":[{"text":"' + secret.encode() + b'"}]}', []))
        self.assertTrue(log.secret_in_response(b"", [("Location", "/x?" + secret)]))
        self.assertTrue(log.secret_in_response(b"abc" + secret.encode() + b"0f", []))
        self.assertFalse(log.secret_in_response(b"5" * 63, [("X-Other", "5")]))
        started = time.monotonic()
        self.assertFalse(log.secret_in_response(b"a1" * (512 * 1024), []))
        self.assertLess(time.monotonic() - started, 4)
        self.assertFalse(log.error_state)
        log.secret_in_response(b"packed", [("Content-Encoding", "gzip")])
        self.assertTrue(log.error_state)
        self.assertNotIn(secret, output.getvalue())

    def test_bad_or_missing_secret_is_refused(self):
        for value in (None, "", "5" * 63, 5):
            with self.assertRaises(ValueError):
                evidence.validate_config({**CONFIG, "planted_sha256": value})
        with self.assertRaises(ValueError):
            evidence.validate_config({key: value for key, value in CONFIG.items() if key != "planted_sha256"})

    def test_long_pages_are_an_error_only_for_login_proofs(self):
        for schema, expected in ((3, False), (4, True)):
            log = evidence.EvidenceLog("witness", output=io.StringIO())
            log.schema = schema
            log.response_lines(1, b"line\n" * 500)
            self.assertEqual(log.error_state, expected)

    def test_arm_begin_seal_ack_and_complete_parser(self):
        output, log, ack = completed_log()
        details = witness_log.parse_witness_log_details(output.getvalue())
        self.assertFalse(details["error"])
        self.assertTrue(details["sealed"])
        self.assertTrue(details["armed"])
        self.assertEqual(details["request_count"], 1)
        self.assertEqual(details["event_count"], 4)
        self.assertTrue(witness_log.evidence_ack_matches(details, ack))
        self.assertEqual(details["config_sha256"], hashlib.sha256(evidence.canonical_config(CONFIG)).hexdigest())
        self.assertNotIn("victim", output.getvalue())

    def test_identical_arm_retry_is_idempotent_and_different_is_rejected(self):
        output = io.StringIO()
        log = evidence.EvidenceLog("witness", require_arm=True, output=output)
        first = log.arm(CONFIG)
        second = log.arm(CONFIG)
        self.assertEqual(first, second)
        with self.assertRaises(ValueError):
            log.arm({**CONFIG, "mode": "control"})
        self.assertEqual(output.getvalue().count('"event":"begin"'), 1)

    def test_overlap_and_post_seal_records_are_errors(self):
        output = io.StringIO()
        log = evidence.EvidenceLog("canary", output=output)
        log.start()
        self.assertTrue(log.enter())
        self.assertFalse(log.enter())
        log.exit()
        log.seal()
        self.assertFalse(log.enter())
        details = witness_log.parse_canary_log_details(output.getvalue())
        self.assertTrue(details["error"])
        self.assertTrue(details["sealed"])

    def test_seal_timeout_is_bounded_and_unsealed(self):
        output = io.StringIO()
        log = evidence.EvidenceLog("witness", output=output)
        log.start()
        log.enter()
        ack = log.seal(timeout=0.001)
        self.assertFalse(ack["ok"])
        log.exit()
        details = witness_log.parse_witness_log_details(output.getvalue())
        self.assertTrue(details["error"])
        self.assertFalse(details["sealed"])

    def test_ack_count_mismatch_and_missing_seal_fail(self):
        output, log, ack = completed_log()
        details = witness_log.parse_witness_log_details(output.getvalue())
        self.assertFalse(witness_log.evidence_ack_matches(details, {**ack, "request_count": 2}))
        unsealed = io.StringIO()
        log = evidence.EvidenceLog("witness", output=unsealed)
        log.start()
        details = witness_log.parse_witness_log_details(unsealed.getvalue())
        self.assertFalse(details["sealed"])
        self.assertFalse(details["error"])


    def test_admitted_request_can_record_while_seal_drains(self):
        for role in ("witness", "canary"):
            with self.subTest(role=role):
                output = io.StringIO()
                log = evidence.EvidenceLog(role, output=output)
                log.start()
                log.enter()
                result = []
                thread = threading.Thread(target=lambda: result.append(log.seal(timeout=1)))
                thread.start()
                time.sleep(0.01)
                self.assertEqual(log.next_request(), 1)
                log.exit()
                thread.join(1)
                self.assertFalse(thread.is_alive())
                self.assertTrue(result[0]["ok"])
                self.assertEqual(result[0]["request_count"], 1)

    def test_error_evidence_cannot_have_a_valid_final_ack(self):
        output = io.StringIO()
        log = evidence.EvidenceLog("canary", output=output)
        log.start()
        log.enter()
        log.exit()
        log.error("overlap")
        ack = log.seal()
        details = witness_log.parse_canary_log_details(output.getvalue())
        self.assertFalse(witness_log.evidence_ack_matches(details, ack))

    def test_control_rejects_unknown_fields_and_unarmed_or_bad_config(self):
        log = evidence.EvidenceLog("witness", require_arm=True, output=io.StringIO())
        with self.assertRaises(ValueError):
            log.start()
        self.assertFalse(log.enter())
        for config in [
            {**CONFIG, "schema": True},
            {**CONFIG, "schema": 1.0},
            {**CONFIG, "executor": []},
            {**CONFIG, "executor": "unknown"},
            {**CONFIG, "proof_family": "BAD Family"},
            {**CONFIG, "extra": "x"},
        ]:
            with self.subTest(config=config), self.assertRaises(ValueError):
                log.arm(config)
        self.assertFalse(log.enter())


class StructuredValueTests(unittest.TestCase):
    def test_path_hashes_preserve_segments_and_reject_bad_decoding(self):
        parsed = witness.parse_request_target("/a/%2E%2E/?x=1")
        self.assertEqual(parsed["route_sha256"], hashlib.sha256(b"/a/%2E%2E/").hexdigest())
        self.assertEqual(len(parsed["path_segments"]), 4)
        self.assertNotIn("/a/%2E%2E/", json.dumps(parsed))
        for target in ["/a/%00", "/a/%ZZ", "/a/%FF"]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                witness.parse_request_target(target)

    def test_query_form_json_and_cookie_ambiguity_fails(self):
        with self.assertRaises(ValueError):
            witness.parse_query("a=1&a=2")
        with self.assertRaises(ValueError):
            witness.parse_form(b"a=1&a=2")
        with self.assertRaises(ValueError):
            witness.parse_json_values(b'{"a":1,"a":2}')
        with self.assertRaises(ValueError):
            witness.parse_cookies("sid=a; sid=b")
        values = witness.parse_json_values(b'{"outer":{"token":"abc"},"n":1}')
        self.assertEqual(len(values), 2)
        self.assertNotIn("abc", json.dumps(values))

    def test_cookie_and_set_cookie_values_are_hashed(self):
        cookies = witness.parse_cookies('sid="abc"; csrf=xyz')
        self.assertEqual([item["name"] for item in cookies], ["sid", "csrf"])
        self.assertNotIn("abc", json.dumps(cookies))
        parsed = witness.parse_set_cookie(
            'sid="abc"; Path=/; HttpOnly; Expires=Wed, 09 Jun 2027 10:18:14 GMT'
        )
        self.assertEqual(parsed["name"], "sid")
        self.assertNotIn("abc", json.dumps(parsed))
        self.assertEqual([item["name"] for item in parsed["attributes"]], ["path", "httponly", "expires"])

    def test_malformed_cookie_and_deep_json_raise_bounded_value_errors(self):
        with self.assertRaises(ValueError):
            witness.parse_set_cookie("sid=x; Partitioned")
        with self.assertRaises(ValueError):
            witness.parse_cookies("not-a-cookie")
        with self.assertRaises((ValueError, RecursionError)):
            witness.parse_json_values(b"[" * 2000 + b"0" + b"]" * 2000)
        with self.assertRaises(ValueError):
            witness.parse_request_target("/" + "a/" * 200)

    def test_schema_detection_uses_actual_first_record(self):
        output, log, ack = completed_log()
        text = output.getvalue().replace('"method":"GET"', '"method":"GET \\"schema\\":1"')
        details = witness_log.parse_witness_log_details(text)
        self.assertEqual(details["request_count"], 1)
        self.assertTrue(details["sealed"])

    def test_stdin_reader_waits_for_eof_and_enforces_cap(self):
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b'{"a":')
        os.write(write_fd, b"1}")
        os.close(write_fd)
        self.assertEqual(evidence.read_stdin(read_fd, 16), b'{"a":1}')
        os.close(read_fd)

    def test_control_dispatch_rejects_unknown_actions_and_fields(self):
        server = evidence.ControlServer(evidence.EvidenceLog("canary", output=io.StringIO()))
        for request in [{"action": "exec"}, {"action": "seal", "config": {}}, {"action": "arm"}]:
            with self.subTest(request=request), self.assertRaises(ValueError):
                server.dispatch(request)

    def test_strict_demux_rejects_partial_and_overflow(self):
        frame = b"\x01\0\0\0\0\0\0\x04" + b"test"
        text, error = witness_log.demux_docker_log(frame, 16)
        self.assertEqual((text, error), ("test", False))
        for raw, limit in [(frame[:-1], 16), (frame + b"x", 16), (frame, 3), (b"\x03\0\0\0\0\0\0\0", 16)]:
            with self.subTest(raw=raw, limit=limit):
                _, error = witness_log.demux_docker_log(raw, limit)
                self.assertTrue(error)


class ArmVerdictTests(unittest.TestCase):
    def test_verifier_recomputes_arm_hash_and_rejects_tamper(self):
        bundle = {"script": "print(1)", "payload": "x-{nonce}", "route": "/x", "payload_field": "x"}
        case = {"proof_family": "path-a", "bug_type": "path_traversal"}
        config = proof_manifest.arm_config(bundle, case, "attack", "x-" + "a" * 64, "a" * 64, secret="a" * 64)
        self.assertNotIn("secret", json.dumps(config))
        facts = {
            "witness_sealed": True,
            "canary_sealed": True,
            "witness_ack_valid": True,
            "canary_ack_valid": True,
            "witness_armed": True,
            "witness_config_sha256": hashlib.sha256(evidence.canonical_config(config)).hexdigest(),
            "app_stopped": True,
            "finalization_error": None,
        }
        execution = {"payload": "x-" + "a" * 64, "nonce": "a" * 64, "secret": "a" * 64, "facts": facts}
        self.assertIsNone(final_check.finalization_problem(execution, bundle, case, "attack"))
        facts["witness_config_sha256"] = "0" * 64
        self.assertEqual(final_check.finalization_problem(execution, bundle, case, "attack"), "ARM_CONFIG_MISMATCH")
        facts["witness_config_sha256"] = hashlib.sha256(evidence.canonical_config(config)).hexdigest()
        facts["app_stopped"] = False
        self.assertEqual(final_check.finalization_problem(execution, bundle, case, "attack"), "APP_NOT_STOPPED")

    def test_any_log_error_fails_every_final_type(self):
        bundle = {"script": "print(1)", "payload": "x", "route": "/x", "payload_field": "x"}
        case = {"proof_family": "path-a", "bug_type": "path_traversal"}
        config = proof_manifest.arm_config(bundle, case, "attack", "x", None, secret="a" * 64)
        for field in ("witness_log_error", "canary_log_error"):
            facts = {
                "witness_sealed": True, "canary_sealed": True,
                "witness_ack_valid": True, "canary_ack_valid": True,
                "witness_armed": True, "app_stopped": True, "finalization_error": None,
                "witness_config_sha256": hashlib.sha256(evidence.canonical_config(config)).hexdigest(),
                "witness_log_error": False, "canary_log_error": False,
            }
            facts[field] = True
            execution = {"payload": "x", "nonce": "n", "facts": facts}
            with self.subTest(field=field):
                self.assertEqual(final_check.finalization_problem(execution, bundle, case, "attack"), "EVIDENCE_LOG_ERROR")


if __name__ == "__main__":
    unittest.main()

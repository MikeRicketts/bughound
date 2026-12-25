import base64
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hunter"))
sys.path.insert(0, str(ROOT / "docker/common"))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manifest = load_module("bughunter_sequence_manifest", ROOT / "hunter/proof_manifest.py")
verdict = load_module("bughunter_sequence_verdict", ROOT / "hunter/verdict.py")
evidence = load_module("bughunter_sequence_evidence", ROOT / "docker/common/evidence.py")
witness_log = load_module("bughunter_sequence_logs", ROOT / "hunter/witness_log.py")
final_check = load_module("bughunter_sequence_final", ROOT / "hunter/final_check.py")


def make_bundle(kind="form"):
    exploit = {
        "method": "POST", "route": "/download", "query": [],
        "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
        "body": [{"name": "file"}], "response_status": 200,
    }
    if kind == "query":
        exploit = {"method": "GET", "route": "/fetch", "query": [{"name": "url"}], "headers": [], "body": "", "response_status": 200}
    elif kind == "json":
        exploit["headers"][0]["value"] = "application/json"
        exploit["body"] = {"file": {"$payload": True}}
    elif kind == "path":
        exploit = {"method": "GET", "route": "/download-path/{payload}", "query": [], "headers": [], "body": "", "response_status": 200}
    return {
        "schema": 2, "executor": "python-sequence-v1", "proof_family": "path-a",
        "script": "print('ok')\n", "payload": "a-{nonce}",
        "manifest": {
            "payload_selector": {"step": 1, "kind": kind},
            "steps": [
                {"method": "GET", "route": "/health", "query": [], "headers": [], "body": "", "response_status": 200},
                exploit,
            ],
        },
    }


def occurrence(kind, field, payload="a-" + "1" * 64):
    if kind == "query":
        location = "query:" + field
    elif kind == "form":
        location = "form:" + field
    elif kind == "json":
        location = "json:" + field
    else:
        location = "path:" + field
    return [
        {"id": "payload", "encoding": "raw", "location": location, "count": 1},
        {"id": "nonce", "encoding": "raw", "location": location, "count": 1},
    ]


def sequence_execution(bundle, secret, payload, mode, bug_type="path_traversal"):
    expected = manifest.expected_sequence(bundle, payload)
    selector = bundle["manifest"]["payload_selector"]
    kind = selector["kind"]
    selected_expected = expected[selector["step"]]
    records = []
    for index, item in enumerate(expected):
        records.append({
            "request": index + 1, "method": item["method"], "route_sha256": item["route_sha256"],
            "path_segments": item["path_segments"], "query": item["query"], "headers": item["headers"],
            "body_length": len(item["body"]), "body_sha256": hashlib.sha256(item["body"]).hexdigest(),
            "response_status": 200, "complete": True, "incomplete": False,
            "content_type": item["content_type"], "form": item["form"], "json": item["json"],
            "response_headers": [], "set_cookies": [], "response_body_length": 1, "response_body_sha256": "0" * 64,
            "occurrences": occurrence(kind, selected_expected["field"], payload) if index == selector["step"] else [],
            "response_lines": [],
            "secret_in_response": index == selector["step"] and mode == "attack" and bug_type in {"path_traversal", "idor"},
        })
    nonce = "1" * 64
    facts = {"witness_requests": records, "witness_log_error": False}
    if bug_type == "ssrf":
        facts.update(canary_running=True, canary_log_error=False, canary_requests=[{
            "method": "GET", "path_sha256": hashlib.sha256(("/" + nonce).encode()).hexdigest(), "complete": True, "incomplete": False,
        }] if mode == "attack" else [])
    elif bug_type == "data_change":
        facts.update(app_running=True, data_check_error=False, data_changed=mode == "attack")
    elif bug_type == "command_injection":
        facts.update(app_running=True, proof_file_error=False, proof_file_nonce=nonce, proof_file_exists=mode == "attack")
    return {"secret": secret, "nonce": nonce, "payload": payload, "output": secret if mode == "attack" else "", "error": None, "facts": facts}


class SequenceValidationTests(unittest.TestCase):
    def test_expected_sequence_and_executor_configs(self):
        bundle = make_bundle()
        manifest.validate_bundle(bundle, "path-a")
        expected = manifest.expected_sequence(bundle, "a-" + "1" * 64)
        self.assertEqual(len(expected), 2)
        self.assertEqual(expected[0]["route"], "/health")
        self.assertEqual(expected[1]["form"][0]["name"], "file")
        case = {"proof_family": "path-a", "control_payload": "hello"}
        config = manifest.arm_config(bundle, case, "attack", "a-" + "1" * 64, "1" * 64, secret="a" * 64)
        self.assertEqual(config["evidence_schema"], 3)
        self.assertEqual(config["forbidden"][0]["value"], "a-" + "1" * 64)
        self.assertLess(len(manifest.canonical(config)), 65536)
        legacy = manifest.arm_config({"payload": "x"}, case, "attack", "x", None, secret="a" * 64)
        self.assertNotIn("forbidden", legacy)
        self.assertNotIn("evidence_schema", legacy)

    def test_a_payload_with_slashes_is_refused(self):
        bundle = make_bundle("path")
        bundle["manifest"]["steps"][1]["route"] = "/get/{payload_path}"
        with self.assertRaises(ValueError):
            manifest.validate_bundle(bundle, "path-a")

    def test_a_short_id_may_be_part_of_other_text_but_not_repeated(self):
        for route, fine in (("/api/v2/day/2026-12-02", True), ("/api/v2/items/2", False)):
            bundle = make_bundle("path")
            bundle["payload"] = "2"
            bundle["manifest"]["steps"][0]["route"] = route
            with self.subTest(route=route):
                if fine:
                    manifest.validate_bundle(bundle, "path-a")
                    config = manifest.arm_config(bundle, {"proof_family": "path-a"}, "attack", "2", None, secret="a" * 64)
                    self.assertEqual(config["forbidden"], [])
                    evidence.validate_config(config)
                else:
                    self.assertRaises(ValueError, manifest.validate_bundle, bundle, "path-a")
        # The attacker's own record may appear anywhere, because the control uses its ID too.
        bundle["manifest"]["steps"][0]["route"] = "/api/items/1"
        self.assertEqual(manifest.expected_sequence(bundle, "1")[1]["route"], "/download-path/1")

    def test_setup_steps_may_redirect_or_use_other_methods(self):
        bundle = make_bundle()
        bundle["manifest"]["steps"][0].update(method="DELETE", response_status=302)
        manifest.validate_bundle(bundle, "path-a")
        self.assertEqual(manifest.expected_sequence(bundle, "a-x")[0]["response_status"], 302)

    def test_malformed_step_and_selector_shapes_are_bad_requests(self):
        for mutation in ("missing_method", "selector_kind", "header_name"):
            bundle = make_bundle()
            if mutation == "missing_method":
                del bundle["manifest"]["steps"][0]["method"]
            elif mutation == "selector_kind":
                bundle["manifest"]["payload_selector"]["kind"] = []
            else:
                bundle["manifest"]["steps"][0].update(
                    method="POST", headers=[{"name": 1, "value": "x"}], body=[],
                )
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, "BAD_REQUEST"):
                manifest.validate_bundle(bundle, "path-a")
            raw = manifest.canonical(bundle)
            with self.subTest(mutation=mutation, frozen=True), self.assertRaisesRegex(ValueError, "BAD_REQUEST"):
                manifest.validate_frozen(raw, bundle["script"].encode(), hashlib.sha256(raw).hexdigest(), "path-a")

    def test_step_count_aggregate_and_control_occurrence_limits(self):
        single = make_bundle()
        single["manifest"]["steps"] = [copy.deepcopy(single["manifest"]["steps"][1])]
        single["manifest"]["payload_selector"]["step"] = 0
        with self.assertRaises(ValueError):
            manifest.validate_bundle(single, "path-a")
        nine = make_bundle()
        nine["manifest"]["steps"] = [copy.deepcopy(nine["manifest"]["steps"][0]) for _ in range(8)] + [copy.deepcopy(nine["manifest"]["steps"][1])]
        nine["manifest"]["payload_selector"]["step"] = 8
        with self.assertRaises(ValueError):
            manifest.validate_bundle(nine, "path-a")
        bundle = make_bundle()
        bundle["manifest"]["steps"][0]["headers"] = [{"name": "X-Large", "value": "x" * 9000}]
        with self.assertRaises(ValueError):
            manifest.validate_bundle(bundle, "path-a")
        bundle = make_bundle()
        bundle["manifest"]["steps"][0]["query"] = [{"name": "x", "value": "hello.txt"}]
        case = {"case_id": "path-a", "proof_family": "path-a", "bug_type": "path_traversal", "control_payload": "hello.txt"}
        result = final_check.perform_final(lambda *args: None, case, bundle, "/download", "file")
        self.assertEqual(result, ("LEAD", "INVALID_REQUEST"))

    def test_each_aggregate_boundary_is_enforced(self):
        for boundary in ("targets", "bodies", "headers", "nodes", "estimate"):
            bundle = make_bundle()
            setup = bundle["manifest"]["steps"][0]
            if boundary == "targets":
                setup["route"] = "/" + "a" * 1200
            elif boundary in {"bodies", "estimate"}:
                setup.update(method="POST", headers=[{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}], body=[{"name": "x", "value": "x" * (6000 if boundary == "estimate" else 17000)}])
            elif boundary == "headers":
                setup["headers"] = [{"name": f"X-H-{index}", "value": "x" * 1200} for index in range(6)]
            else:
                setup.update(method="POST", headers=[{"name": "Content-Type", "value": "application/json"}], body=[0] * 63)
            setup_count = 4 if boundary == "bodies" else 7
            bundle["manifest"]["steps"] = [copy.deepcopy(setup) for _ in range(setup_count)] + [copy.deepcopy(bundle["manifest"]["steps"][1])]
            bundle["manifest"]["payload_selector"]["step"] = setup_count
            with self.subTest(boundary=boundary), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")
            with self.subTest(boundary=boundary, direct=True), self.assertRaises(ValueError):
                manifest.expected_sequence(bundle, "a-" + "1" * 64)

    def test_empty_oversize_and_repeated_nonce_configs_fail_before_execution(self):
        for payload in ("", "\x01" * 12000, "\x01" * 10880, "a-{nonce}-{nonce}", "a" * 16330 + "{nonce}"):
            bundle = make_bundle()
            bundle["payload"] = payload
            case = {"case_id": "path-a", "proof_family": "path-a", "bug_type": "path_traversal", "control_payload": "hello"}
            with self.subTest(payload=payload):
                result = final_check.perform_final(lambda *args: None, case, bundle, "/download", "file")
                self.assertEqual(result, ("LEAD", "INVALID_REQUEST"))

    def test_markers_and_payloads_fail_in_nonselected_steps(self):
        bundle = make_bundle()
        bundle["manifest"]["steps"][0]["query"] = [{"name": "x", "value": "a-{nonce}"}]
        with self.assertRaises(ValueError):
            manifest.validate_bundle(bundle, "path-a")
        bundle = make_bundle()
        bundle["manifest"]["steps"][0]["query"] = [{"name": "x", "value": "{payload}"}]
        with self.assertRaises(ValueError):
            manifest.validate_bundle(bundle, "path-a")

    def test_double_url_encodings_cover_spaces(self):
        log = evidence.EvidenceLog("witness", require_arm=True, output=io.StringIO())
        bundle = make_bundle()
        bundle["payload"] = "aaaa bbbb"
        case = {"proof_family": "path-a", "control_payload": "hello"}
        log.arm(manifest.arm_config(bundle, case, "attack", "aaaa bbbb", None, secret="a" * 64))
        patterns = log.occurrence_patterns()
        values = {(identifier, encoding): value for identifier, encoding, value in patterns}
        self.assertEqual(values[("payload", "double_url")], b"aaaa%2520bbbb")
        self.assertEqual(values[("payload", "double_form")], b"aaaa%2Bbbbb")

    def test_schema_three_requires_occurrence_and_line_events(self):
        bundle = make_bundle()
        case = {"proof_family": "path-a", "control_payload": "hello"}
        output = io.StringIO()
        log = evidence.EvidenceLog("witness", require_arm=True, output=output)
        log.arm(manifest.arm_config(bundle, case, "attack", "a-" + "1" * 64, "1" * 64, secret="a" * 64))
        log.enter()
        request = log.next_request()
        log.emit("received", request=request, method="POST", route_sha256="3" * 64, path_segments=[], query=[], headers=[], cookies=[])
        log.emit("completed", request=request, response_status=200, body_length=0, body_sha256="0" * 64, response_body_length=0, response_body_sha256="0" * 64, response_headers=[], set_cookies=[], content_type="", form=[], json=[], secret_in_response=False)
        log.exit()
        details = witness_log.parse_witness_log_details(output.getvalue())
        self.assertTrue(details["error"])

    def test_zero_request_schema_three_log_is_an_error(self):
        bundle = make_bundle()
        case = {"proof_family": "path-a", "control_payload": "hello"}
        output = io.StringIO()
        log = evidence.EvidenceLog("witness", require_arm=True, output=output)
        log.arm(manifest.arm_config(bundle, case, "attack", "a-" + "1" * 64, "1" * 64, secret="a" * 64))
        log.seal()
        self.assertTrue(witness_log.parse_witness_log_details(output.getvalue())["error"])

    def test_v3_occurrences_and_response_lines_have_schema_three_parser(self):
        bundle = make_bundle()
        case = {"proof_family": "path-a", "control_payload": "hello"}
        config = manifest.arm_config(bundle, case, "attack", "a-" + "1" * 64, "1" * 64, secret="a" * 64)
        output = io.StringIO()
        log = evidence.EvidenceLog("witness", require_arm=True, output=output)
        log.arm(config)
        log.enter()
        request = log.next_request()
        log.emit("received", request=request, method="POST", route_sha256="3" * 64, path_segments=[], query=[], headers=[], cookies=[])
        log.occurrences(request, [("body", base64.b64encode(b"a-" + b"1" * 64))], [("form:file", b"a-" + b"1" * 64)])
        log.emit(
            "completed", request=request, response_status=200, body_length=0, body_sha256="0" * 64,
            response_body_length=3, response_body_sha256="1" * 64, response_headers=[], set_cookies=[],
            content_type="", form=[], json=[], secret_in_response=False,
        )
        log.occurrences(request, [], [])
        log.response_lines(request, b"first\r\nsecond\n")
        log.exit()
        log.seal()
        details = witness_log.parse_witness_log_details(output.getvalue())
        self.assertFalse(details["error"])
        record = details["requests"][0]
        self.assertEqual(record["response_lines"], [hashlib.sha256(b"first").hexdigest(), hashlib.sha256(b"second").hexdigest()])
        self.assertTrue(any(item["encoding"] == "base64" for item in record["occurrences"]))
        self.assertTrue(all(item["value"] if "value" in item else "x" for item in record["occurrences"]))


class SequenceVerdictTests(unittest.TestCase):
    def test_script_cannot_hide_a_secret_returned_to_the_control(self):
        bundle = make_bundle()
        for step in range(len(bundle["manifest"]["steps"])):
            attack = sequence_execution(bundle, "A" * 64, "a-" + "1" * 64, "attack")
            control = sequence_execution(bundle, "C" * 64, "a-" + "1" * 64, "control")
            control["facts"]["witness_requests"][step]["secret_in_response"] = True
            self.assertNotIn("C" * 64, control["output"] or "")
            state, reason = verdict.evaluate_sequence_rounds([{"attack": attack, "control": control}], {"bug_type": "path_traversal"}, bundle)
            self.assertEqual((state, reason), ("LEAD", "ROUND_1_CONTROL_NOT_SILENT"))

    def evaluate(self, bundle, bug_type="path_traversal"):
        payload = "a-" + "1" * 64
        pairs = [{
            "attack": sequence_execution(bundle, "A" * 64, payload, "attack", bug_type),
            "control": sequence_execution(bundle, "C" * 64, payload, "control", bug_type),
        }]
        return verdict.evaluate_sequence_rounds(pairs, {"bug_type": bug_type}, bundle)

    def test_form_json_path_query_and_side_effect_sequences_reproduce(self):
        for kind, bug_type in (("form", "path_traversal"), ("json", "path_traversal"), ("path", "path_traversal"), ("query", "ssrf"), ("query", "command_injection")):
            with self.subTest(kind=kind, bug_type=bug_type):
                self.assertEqual(self.evaluate(make_bundle(kind), bug_type), ("REPRODUCED", "ALL_CHECKS_PASSED"))

    def test_partial_reordered_and_nonselected_occurrences_fail(self):
        bundle = make_bundle()
        for mutation in ("partial", "reorder", "base64", "control_secret"):
            attack = sequence_execution(bundle, "A" * 64, "a-" + "1" * 64, "attack")
            control = sequence_execution(bundle, "C" * 64, "a-" + "1" * 64, "control")
            if mutation == "partial":
                attack["facts"]["witness_requests"].pop()
            elif mutation == "reorder":
                attack["facts"]["witness_requests"].reverse()
            elif mutation == "base64":
                attack["facts"]["witness_requests"][0]["occurrences"] = [{
                    "id": "payload", "encoding": "base64", "location": "target", "count": 1,
                }]
            else:
                control["facts"]["witness_requests"][0]["response_lines"] = [hashlib.sha256(b"A" * 64).hexdigest()]
            with self.subTest(mutation=mutation):
                state, _ = verdict.evaluate_sequence_rounds([{"attack": attack, "control": control}], {"bug_type": "path_traversal"}, bundle)
                self.assertEqual(state, "LEAD")

    def test_secret_may_come_back_in_a_later_reply_only_after_the_payload(self):
        bundle = make_bundle()
        bundle["manifest"]["steps"].append(copy.deepcopy(bundle["manifest"]["steps"][0]))
        payload = "a-" + "1" * 64
        for shown_in, control_shows, wanted in (
                ({2}, set(), "ALL_CHECKS_PASSED"), ({1, 2}, set(), "ALL_CHECKS_PASSED"),
                (set(), set(), "ROUND_1_ATTACK_SECRET_NOT_IN_RESPONSE"), ({0, 2}, set(), "ROUND_1_ATTACK_SECRET_BEFORE_PAYLOAD"),
                ({2}, {2}, "ROUND_1_CONTROL_NOT_SILENT"), ({2}, {0}, "ROUND_1_CONTROL_NOT_SILENT")):
            attack = sequence_execution(bundle, "A" * 64, payload, "attack")
            control = sequence_execution(bundle, "C" * 64, payload, "control")
            for index in range(3):
                attack["facts"]["witness_requests"][index]["secret_in_response"] = index in shown_in
                control["facts"]["witness_requests"][index]["secret_in_response"] = index in control_shows
            with self.subTest(shown_in=shown_in, control_shows=control_shows):
                _, reason = verdict.evaluate_sequence_rounds([{"attack": attack, "control": control}], {"bug_type": "path_traversal"}, bundle)
                self.assertEqual(reason, wanted)

    def test_a_short_id_proof_still_needs_every_request_to_match(self):
        bundle = make_bundle("path")
        bundle["payload"] = "2"
        for change, wanted in (("none", "ALL_CHECKS_PASSED"), ("route", "ROUND_1_ATTACK_MANIFEST_ROUTE_SHA256"), ("extra", "ROUND_1_ATTACK_REQUEST_COUNT")):
            attack = sequence_execution(bundle, "A" * 64, "2", "attack")
            control = sequence_execution(bundle, "C" * 64, "1", "control")
            records = attack["facts"]["witness_requests"]
            for record in records + control["facts"]["witness_requests"]:
                record["occurrences"] = []
            if change == "route":
                records[0]["route_sha256"] = "0" * 64
            elif change == "extra":
                records.append(copy.deepcopy(records[0]))
            with self.subTest(change=change):
                _, reason = verdict.evaluate_sequence_rounds([{"attack": attack, "control": control}], {"bug_type": "path_traversal"}, bundle)
                self.assertEqual(reason, wanted)

    def test_the_control_status_applies_to_the_payload_request_only(self):
        bundle = make_bundle()
        payload = "a-" + "1" * 64
        attack = sequence_execution(bundle, "A" * 64, payload, "attack")
        control = sequence_execution(bundle, "C" * 64, payload, "control")
        control["facts"]["witness_requests"][1]["response_status"] = 404
        rounds = [{"attack": attack, "control": control}]
        for case, wanted in (({"control_status": 404}, "REPRODUCED"), ({}, "LEAD")):
            self.assertEqual(verdict.evaluate_sequence_rounds(rounds, {"bug_type": "path_traversal", **case}, bundle)[0], wanted)

    def test_a_data_change_needs_the_attack_to_change_it_and_the_control_not_to(self):
        bundle = make_bundle("query")
        payload = "a-" + "1" * 64
        self.assertEqual(self.evaluate(bundle, "data_change"), ("REPRODUCED", "ALL_CHECKS_PASSED"))
        for mode, facts, wanted in (("attack", {"data_changed": False}, "ATTACK_DATA_UNCHANGED"), ("control", {"data_changed": True}, "CONTROL_NOT_SILENT"),
                                    ("attack", {"data_changed": None}, "ATTACK_DATA_CHECK_FAILED"), ("control", {"data_check_error": True}, "CONTROL_DATA_CHECK_FAILED"),
                                    ("control", {"app_running": False}, "CONTROL_APP_NOT_RUNNING")):
            pair = {name: sequence_execution(bundle, letter * 64, payload, name, "data_change") for name, letter in (("attack", "A"), ("control", "C"))}
            pair[mode]["facts"].update(facts)
            with self.subTest(mode=mode, facts=facts):
                self.assertEqual(verdict.evaluate_sequence_rounds([pair], {"bug_type": "data_change"}, bundle), ("LEAD", f"ROUND_1_{wanted}"))

    def test_control_secret_lines_fail_for_ssrf_and_command(self):
        for bug_type in ("ssrf", "command_injection"):
            bundle = make_bundle("query")
            attack = sequence_execution(bundle, "A" * 64, "a-" + "1" * 64, "attack", bug_type)
            control = sequence_execution(bundle, "C" * 64, "a-" + "1" * 64, "control", bug_type)
            control["facts"]["witness_requests"][0]["secret_in_response"] = True
            with self.subTest(bug_type=bug_type):
                state, _ = verdict.evaluate_sequence_rounds([{"attack": attack, "control": control}], {"bug_type": bug_type}, bundle)
                self.assertEqual(state, "LEAD")

    def test_secret_outside_selector_and_missing_occurrence_fail(self):
        bundle = make_bundle()
        attack = sequence_execution(bundle, "A" * 64, "a-" + "1" * 64, "attack")
        control = sequence_execution(bundle, "C" * 64, "a-" + "1" * 64, "control")
        attack["facts"]["witness_requests"][0]["secret_in_response"] = True
        state, _ = verdict.evaluate_sequence_rounds([{"attack": attack, "control": control}], {"bug_type": "path_traversal"}, bundle)
        self.assertEqual(state, "LEAD")
        attack["facts"]["witness_requests"][0]["secret_in_response"] = False
        attack["facts"]["witness_requests"][1]["occurrences"] = []
        state, _ = verdict.evaluate_sequence_rounds([{"attack": attack, "control": control}], {"bug_type": "path_traversal"}, bundle)
        self.assertEqual(state, "LEAD")


if __name__ == "__main__":
    unittest.main()

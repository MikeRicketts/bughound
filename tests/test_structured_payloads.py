import copy
import hashlib
import importlib.util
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


manifest = load_module("bughunter_structured_manifest", ROOT / "hunter/proof_manifest.py")
verdict = load_module("bughunter_structured_verdict", ROOT / "hunter/verdict.py")
witness = load_module("bughunter_structured_witness", ROOT / "docker/witness/server.py")
final_check = load_module("bughunter_structured_final", ROOT / "hunter/final_check.py")


def make_bundle(kind="form"):
    step = {
        "method": "POST", "route": "/download", "query": [],
        "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
        "body": [{"name": "file"}, {"name": "x", "value": "1"}], "response_status": 200,
    }
    if kind == "json":
        step["headers"][0]["value"] = "application/json"
        step["body"] = {"file": {"$payload": True}, "nested": {"x": "static"}}
    elif kind == "path":
        step.update(method="GET", route="/download-path/{payload}", headers=[], body="")
    elif kind == "query":
        step.update(method="GET", headers=[], body="")
        step["query"] = [{"name": "file"}]
        step["body"] = ""
    return {
        "schema": 2, "executor": "python-single-request-v2", "proof_family": "path-a",
        "script": "print('ok')\n", "payload": ".." if kind == "path" else "../secret-{nonce}",
        "manifest": {"payload_selector": {"step": 0, "kind": kind}, "steps": [step]},
    }


def execution(expected, secret, payload, attack):
    record = {
        "request": 1, "method": expected["method"], "route_sha256": expected["route_sha256"],
        "path_segments": expected["path_segments"], "query": expected["query"],
        "headers": expected["headers"], "body_length": len(expected["body"]),
        "body_sha256": hashlib.sha256(expected["body"]).hexdigest(),
        "response_status": 200, "complete": True, "incomplete": False,
        "content_type": expected["content_type"], "form": expected["form"], "json": expected["json"],
        "response_body_length": 1, "response_body_sha256": "0" * 64,
        "response_headers": [], "set_cookies": [], "secret_in_response": attack,
    }
    return {
        "secret": secret, "nonce": "1" * 64, "payload": payload,
        "output": secret if attack else "", "error": None,
        "facts": {"witness_requests": [record], "witness_log_error": False},
    }


class ExpectedRequestTests(unittest.TestCase):
    def test_form_json_path_and_query_builders_match_witness_parsers(self):
        for kind in ("form", "json", "path", "query"):
            with self.subTest(kind=kind):
                bundle = make_bundle(kind)
                manifest.validate_bundle(bundle, "path-a")
                expected = manifest.expected_request(bundle, "a\"b\\c✓")
                if kind == "json":
                    self.assertEqual(expected["json"], witness.parse_json_values(expected["body"]))
                    self.assertEqual(expected["content_type"], "application/json")
                elif kind == "form":
                    self.assertEqual(expected["form"], witness.parse_form(expected["body"]))
                target = witness.parse_request_target(expected["target"])
                self.assertEqual(expected["route_sha256"], target["route_sha256"])
                self.assertEqual(expected["path_segments"], target["path_segments"])
                self.assertEqual(expected["query"], target["query"])

    def test_json_special_payloads_and_selected_string_type(self):
        for payload in ['"', "\\", "✓", "$payload", "{payload}", "payload", ""]:
            with self.subTest(payload=payload):
                expected = manifest.expected_request(make_bundle("json"), payload)
                selected = [item for item in expected["json"] if item["selector"] == "/file"]
                self.assertEqual(len(selected), 1)
                self.assertEqual(selected[0]["type"], "string")
                self.assertEqual(selected[0]["value_sha256"], hashlib.sha256(json.dumps(payload, ensure_ascii=False).encode()).hexdigest())

    def test_marker_shape_count_and_pointer_are_validated(self):
        mutations = [
            lambda b: b["manifest"]["steps"][0]["body"].update(file={"$payload": True, "extra": 1}),
            lambda b: b["manifest"]["steps"][0]["body"].update(file={"$payload": 1}),
            lambda b: b["manifest"]["steps"][0]["body"].update(other={"$payload": True}),
            lambda b: b["manifest"]["steps"][0]["body"].update(file={"$payload": True}, nested={"$payload": True}),
            lambda b: b["manifest"].update(payload_selector={"step": 0, "kind": "json", "pointer": "/file"}),
        ]
        for mutate in mutations:
            bundle = make_bundle("json")
            mutate(bundle)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")

    def test_form_query_and_path_marker_rules(self):
        for kind in ("form", "query", "path"):
            bundle = make_bundle(kind)
            if kind == "form":
                bundle["manifest"]["steps"][0]["body"].append({"name": "second"})
            elif kind == "query":
                bundle["manifest"]["steps"][0]["query"].append({"name": "second"})
            else:
                bundle["manifest"]["steps"][0]["route"] = "/{payload}/x/{payload}"
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")

    def test_path_payload_and_static_route_limits(self):
        for payload in ("a\x00b",):
            bundle = make_bundle("path")
            bundle["payload"] = payload
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")
        for route in ("/a/%ZZ/{payload}", "/a/%2F/{payload}", "/é/{payload}"):
            bundle = make_bundle("path")
            bundle["manifest"]["steps"][0]["route"] = route
            with self.subTest(route=route), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")

    def test_slashes_in_the_path_match_the_witness(self):
        address = "http://canary:9000/a b/%2e?x=1"
        for mark, target in (("{payload}", "/get/http%3A%2F%2Fcanary%3A9000%2Fa%20b%2F%252e%3Fx%3D1/end"),
                             ("{payload_path}", "/get/http://canary:9000/a%20b/%252e%3Fx%3D1/end")):
            bundle = make_bundle("path")
            bundle["manifest"]["steps"][0]["route"] = f"/get/{mark}/end"
            bundle["payload"] = address
            with self.subTest(mark=mark):
                manifest.validate_bundle(bundle, "path-a")
                expected = manifest.expected_request(bundle, address)
                self.assertEqual(expected["target"], target)
                seen = witness.parse_request_target(target)
                self.assertEqual(seen["path_segments"], expected["path_segments"])
                self.assertEqual(seen["route_sha256"], expected["route_sha256"])
        for route, payload in (("/{payload_path}", "/x"), ("/a/{payload_path}", "a/" * 128), ("/{payload_path}/{payload}", "x"), ("/a{payload_path}", "x")):
            bundle = make_bundle("path")
            bundle["manifest"]["steps"][0]["route"] = route
            bundle["payload"] = payload
            with self.subTest(route=route), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")

    def test_short_ids_may_be_part_of_another_word_but_not_repeated(self):
        bundle = make_bundle("query")
        step = bundle["manifest"]["steps"][0]
        step["route"], bundle["payload"] = "/api/v2/notes", "2"
        manifest.validate_bundle(bundle, "path-a")
        step["route"] = "/api/2/notes"
        with self.assertRaises(ValueError):
            manifest.validate_bundle(bundle, "path-a")
        step["route"], bundle["payload"] = "/api/long-secret-x/notes", "long-secret"
        with self.assertRaises(ValueError):
            manifest.validate_bundle(bundle, "path-a")

    def test_numbers_are_sent_as_json_numbers(self):
        bundle = make_bundle("json")
        bundle["manifest"]["steps"][0]["body"] = {"id": {"$payload": "number"}, "x": "y"}
        bundle["payload"] = "77"
        manifest.validate_bundle(bundle, "path-a")
        expected = manifest.expected_request(bundle, "77")
        self.assertEqual(expected["body"], b'{"id":77,"x":"y"}')
        self.assertEqual(expected["json"], witness.parse_json_values(expected["body"]))
        for payload in ("7.5", "07", "x", "", "9" * 17, "7\n"):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                manifest.expected_request(bundle, payload)
        bundle["manifest"]["steps"][0]["body"]["id"] = {"$payload": "text"}
        with self.assertRaises(ValueError):
            manifest.validate_bundle(bundle, "path-a")

    def test_methods_and_statuses(self):
        for kind, methods in (("query", "GET POST PUT PATCH DELETE"), ("json", "POST PUT PATCH DELETE")):
            for method in methods.split():
                bundle = make_bundle(kind)
                bundle["manifest"]["steps"][0]["method"] = method
                manifest.validate_bundle(bundle, "path-a")
        for kind, method in (("json", "GET"), ("query", "HEAD"), ("query", "CONNECT"), ("query", "get"), ("query", ["GET"])):
            bundle = make_bundle(kind)
            bundle["manifest"]["steps"][0]["method"] = method
            with self.subTest(kind=kind, method=method), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")
        for status, fine in ((201, True), (404, True), (500, True), (502, False), (101, False), (600, False), (True, False), ("200", False)):
            bundle = make_bundle("query")
            bundle["manifest"]["steps"][0]["response_status"] = status
            with self.subTest(status=status):
                if fine:
                    manifest.validate_bundle(bundle, "path-a")
                else:
                    self.assertRaises(ValueError, manifest.validate_bundle, bundle, "path-a")

    def test_content_type_method_and_header_rules(self):
        mutations = [
            lambda b: b["manifest"]["steps"][0].update(headers=[]),
            lambda b: b["manifest"]["steps"][0]["headers"].append({"name": "Content-Type", "value": "application/json"}),
            lambda b: b["manifest"]["steps"][0]["headers"][0].update(value="application/json; charset=utf-8"),
            lambda b: b["manifest"]["steps"][0].update(method="GET"),
            lambda b: b["manifest"]["steps"][0]["headers"].append({"name": "Content-Length", "value": "5"}),
        ]
        for mutate in mutations:
            bundle = make_bundle("form")
            mutate(bundle)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")

    def test_non_string_selector_kind_is_bad_request(self):
        bundle = make_bundle()
        bundle["manifest"]["payload_selector"]["kind"] = []
        with self.assertRaisesRegex(ValueError, "BAD_REQUEST"):
            manifest.validate_bundle(bundle, "path-a")
        raw = manifest.canonical(bundle)
        with self.assertRaisesRegex(ValueError, "BAD_REQUEST"):
            manifest.validate_frozen(raw, bundle["script"].encode(), hashlib.sha256(raw).hexdigest(), "path-a")

    def test_body_and_target_caps_are_checked_after_substitution(self):
        bundle = make_bundle("json")
        bundle["manifest"]["steps"][0]["body"]["large"] = "x" * 65530
        with self.assertRaises(ValueError):
            manifest.expected_request(bundle, "payload")
        bundle = make_bundle("path")
        bundle["manifest"]["steps"][0]["route"] = "/" + "a" * 8100 + "/{payload}"
        with self.assertRaises(ValueError):
            manifest.expected_request(bundle, "x" * 100)


    def test_reserved_payload_marker_is_rejected_in_every_static_location(self):
        mutations = []
        for kind in ("query", "form", "json", "path"):
            def mutate(bundle, kind=kind):
                step = bundle["manifest"]["steps"][0]
                if kind == "query":
                    step["query"].append({"name": "x", "value": "{payload}"})
                elif kind == "form":
                    step["body"][1]["value"] = "%7Bpayload%7D"
                elif kind == "json":
                    step["body"]["nested"]["x"] = "{payload}"
                else:
                    step["route"] = "/download-path/x{payload}/{payload}"
            mutations.append((kind, mutate))
        mutations.append(("header", lambda b: b["manifest"]["steps"][0]["headers"].append({"name": "X-Test", "value": "{payload}"})))
        for kind, mutate in mutations:
            bundle = make_bundle("form" if kind == "header" else kind)
            mutate(bundle)
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")

    def test_literal_invalid_utf8_percent_bytes_are_not_marker_syntax(self):
        bundle = make_bundle("query")
        bundle["manifest"]["steps"][0]["query"].append({"name": "x", "value": "%FF"})
        manifest.validate_bundle(bundle, "path-a")
        expected = manifest.expected_request(bundle, "attack")
        self.assertIn("x=%25FF", expected["target"])

    def test_encoded_payload_and_nonce_literals_fail_in_static_path(self):
        for segment in ("%2E%2E", "%7Bnonce%7D"):
            bundle = make_bundle("path")
            bundle["manifest"]["steps"][0]["route"] = f"/download-path/{segment}/{{payload}}"
            with self.subTest(segment=segment), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")

    def test_reversed_json_manifest_keys_match_serialized_witness_order(self):
        bundle = make_bundle("json")
        body = bundle["manifest"]["steps"][0]["body"]
        bundle["manifest"]["steps"][0]["body"] = {"nested": body["nested"], "file": body["file"]}
        expected = manifest.expected_request(bundle, "x")
        self.assertEqual(expected["json"], witness.parse_json_values(expected["body"]))

    def test_hop_by_hop_headers_are_rejected(self):
        for name in ("TE", "Trailer", "Upgrade", "Keep-Alive", "Proxy-Authorization"):
            bundle = make_bundle("form")
            bundle["manifest"]["steps"][0]["headers"].append({"name": name, "value": "x"})
            with self.subTest(name=name), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")


class StructuredVerdictTests(unittest.TestCase):
    def evaluate(self, kind, attack="a", control="bbbb"):
        bundle = make_bundle(kind)
        pairs = []
        for index in range(2):
            pairs.append({
                "attack": execution(manifest.expected_request(bundle, attack), "A" * 64, attack, True),
                "control": execution(manifest.expected_request(bundle, control), "C" * 64, control, False),
            })
        return verdict.evaluate_manifest_rounds(pairs, {"bug_type": "path_traversal", "control_payload": control}, bundle)

    def test_unequal_length_form_json_path_and_query_reproduce(self):
        for kind in ("form", "json", "path", "query"):
            with self.subTest(kind=kind):
                self.assertEqual(self.evaluate(kind), ("REPRODUCED", "ALL_CHECKS_PASSED"))

    def test_only_the_operator_can_expect_a_different_control_status(self):
        bundle = make_bundle("query")
        bundle["manifest"]["steps"][0]["response_status"] = 201

        def judge(attack_seen, control_seen, **case):
            pair = {}
            for mode, payload, status in (("attack", "a", attack_seen), ("control", "bbbb", control_seen)):
                pair[mode] = execution(manifest.expected_request(bundle, payload), mode[0] * 64, payload, mode == "attack")
                pair[mode]["facts"]["witness_requests"][0]["response_status"] = status
            return verdict.evaluate_manifest_rounds([pair, pair], {"bug_type": "path_traversal", **case}, bundle)

        self.assertEqual(judge(201, 201)[0], "REPRODUCED")
        self.assertEqual(judge(200, 201), ("LEAD", "ROUND_1_ATTACK_STATUS"))
        self.assertEqual(judge(201, 404), ("LEAD", "ROUND_1_CONTROL_STATUS"))
        self.assertEqual(judge(201, 404, control_status=404)[0], "REPRODUCED")
        self.assertEqual(judge(404, 404, control_status=404), ("LEAD", "ROUND_1_ATTACK_STATUS"))

    def test_header_body_and_structured_mismatches_are_leads(self):
        for kind, field in (("form", "headers"), ("form", "form"), ("json", "json"), ("path", "path_segments"), ("query", "query")):
            bundle = make_bundle(kind)
            expected_a = manifest.expected_request(bundle, "a")
            expected_c = manifest.expected_request(bundle, "bbbb")
            attack = execution(expected_a, "A" * 64, "a", True)
            control = execution(expected_c, "C" * 64, "bbbb", False)
            attack["facts"]["witness_requests"][0][field] = []
            with self.subTest(kind=kind, field=field):
                state, reason = verdict.evaluate_manifest_rounds(
                    [{"attack": attack, "control": control}], {"bug_type": "path_traversal"}, bundle
                )
                self.assertEqual(state, "LEAD")
                self.assertIn("MANIFEST", reason)

    def test_derived_content_length_is_exact_not_equal_across_modes(self):
        bundle = make_bundle("form")
        expected_a = manifest.expected_request(bundle, "a")
        expected_c = manifest.expected_request(bundle, "bbbb")
        attack = execution(expected_a, "A" * 64, "a", True)
        control = execution(expected_c, "C" * 64, "bbbb", False)
        lengths = [item for item in attack["facts"]["witness_requests"][0]["headers"] if item["name"] == "content-length"]
        self.assertEqual(lengths[0]["value_sha256"], hashlib.sha256(str(len(expected_a["body"])).encode()).hexdigest())
        attack["facts"]["witness_requests"][0]["headers"] = [
            {**item, "value_sha256": hashlib.sha256(b"0005").hexdigest()} if item["name"] == "content-length" else item
            for item in attack["facts"]["witness_requests"][0]["headers"]
        ]
        state, reason = verdict.evaluate_manifest_rounds(
            [{"attack": attack, "control": control}], {"bug_type": "path_traversal"}, bundle
        )
        self.assertEqual(state, "LEAD")


class FinalStructuredTests(unittest.TestCase):
    def test_nonce_attack_with_plain_control_reproduces(self):
        bundle = make_bundle("form")
        bundle["payload"] = "a-{nonce}"
        case = {"case_id": "path-a-vulnerable", "proof_family": "path-a", "bug_type": "path_traversal", "control_payload": "bbbb"}
        tokens = iter(f"{index:064x}" for index in range(1, 9))
        calls = []

        def manager(case_id, secret, nonce, payload, mode):
            calls.append((payload, mode))
            observation = execution(manifest.expected_request(bundle, payload), secret, payload, mode == "attack")
            config = manifest.arm_config(bundle, case, mode, payload, nonce, secret=secret)
            observation["facts"].update({
                "witness_sealed": True, "canary_sealed": True,
                "witness_ack_valid": True, "canary_ack_valid": True,
                "witness_armed": True, "witness_config_sha256": hashlib.sha256(manifest.canonical(config)).hexdigest(),
                "app_stopped": True, "finalization_error": None,
            })
            return observation

        result = final_check.perform_final(
            manager, case, bundle, "/download", "file", token_factory=lambda length: next(tokens)
        )
        self.assertEqual(result, ("REPRODUCED", "ALL_CHECKS_PASSED"))
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[1], ("bbbb", "control"))

    def test_invalid_path_control_stops_before_any_execution(self):
        bundle = make_bundle("path")
        case = {"case_id": "path-a-vulnerable", "proof_family": "path-a", "bug_type": "path_traversal", "control_payload": "bad\x00name"}
        calls = []
        result = final_check.perform_final(
            lambda *args: calls.append(args), case, bundle, "/download-path/..", "1"
        )
        self.assertEqual(result[0], "LEAD")
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()

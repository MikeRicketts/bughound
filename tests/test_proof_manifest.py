import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from urllib.parse import quote_plus

ROOT = Path(__file__).resolve().parents[1]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manifest = load_module("bughunter_proof_manifest", ROOT / "hunter/proof_manifest.py")
verdict = load_module("bughunter_verdict", ROOT / "hunter/verdict.py")
EMPTY_HASH = hashlib.sha256(b"").hexdigest()


def make_bundle():
    return {
        "schema": 2,
        "executor": "python-single-get-query-v1",
        "proof_family": "path-a",
        "script": "print('ok')\n",
        "payload": "../secret-{nonce}",
        "manifest": {
            "payload_selector": {"step": 0, "query": 0},
            "steps": [{
                "method": "GET",
                "route": "/download",
                "query": [{"name": "file"}, {"name": "x", "value": "1"}],
                "headers": [{"name": "X-Proof", "value": "fixed"}],
                "body": "",
                "response_status": 200,
            }],
        },
    }


def part(name, value):
    raw = f"{quote_plus(name)}={quote_plus(value)}"
    return {
        "name": name,
        "name_sha256": hashlib.sha256(name.encode()).hexdigest(),
        "value_sha256": hashlib.sha256(value.encode()).hexdigest(),
        "segment_sha256": hashlib.sha256(raw.encode()).hexdigest(),
    }


def header(name, value):
    return {"name": name.lower(), "value_sha256": hashlib.sha256(value.encode()).hexdigest()}


def execution(secret, payload, attack):
    return {
        "secret": secret,
        "nonce": "1" * 64,
        "payload": payload,
        "output": secret if attack else "",
        "error": None,
        "facts": {
            "witness_log_error": False,
            "witness_requests": [{
                "request": 1,
                "method": "GET",
                "route": "/download",
                "query": [part("file", payload), part("x", "1")],
                "headers": [header("Host", "app:8080"), header("Accept-Encoding", "identity"), header("X-Proof", "fixed")],
                "body_length": 0,
                "body_sha256": EMPTY_HASH,
                "response_status": 200,
                "complete": True,
                "incomplete": False,
                "secret_in_response": attack,
            }],
        },
    }


def rounds():
    result = []
    for index in range(2):
        attack_payload = f"../secret-{index}"
        result.append({
            "attack": execution(chr(65 + index) * 64, attack_payload, True),
            "control": execution(chr(67 + index) * 64, "hello.txt", False),
        })
    return result


class ManifestValidationTests(unittest.TestCase):
    def test_valid_legacy_and_schema_two_bundles(self):
        legacy = {"script": "print(1)", "payload": "x", "route": "/", "payload_field": ""}
        manifest.validate_bundle(legacy)
        manifest.validate_bundle(make_bundle(), "path-a")

    def test_canonical_frozen_pair_and_strict_parser(self):
        bundle = make_bundle()
        raw = manifest.canonical(bundle)
        loaded = manifest.validate_frozen(raw, bundle["script"].encode(), hashlib.sha256(raw).hexdigest(), "path-a")
        self.assertEqual(loaded, bundle)
        self.assertEqual(manifest.parse_json(raw), bundle)
        self.assertEqual(manifest.canonical({"b": 1, "a": 2}), b'{"a":2,"b":1}')

    def test_duplicate_constants_floats_depth_and_surrogates_fail(self):
        samples = [
            b'{"script":"x","script":"y"}',
            b'{"x":NaN}',
            b'{"x":1.5}',
            json.dumps({"x": [[[[[[[[[[[[[1]]]]]]]]]]]]]}).encode(),
            b'{"x":"\\ud800"}',
        ]
        for raw in samples:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                manifest.parse_json(raw)

    def test_unknown_fields_agent_control_and_family_are_rejected(self):
        for key, value in [("control_payload", "x"), ("mode", "attack"), ("proof_family", "other")]:
            request = make_bundle()
            request[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                manifest.validate_bundle(request, "path-a")
        with self.assertRaises(ValueError):
            manifest.validate_bundle(make_bundle(), "idor-a")

    def test_executor_and_schema_are_allowlisted(self):
        for key, value in [("executor", "python-future"), ("executor", []), ("schema", 3), ("schema", True)]:
            bundle = make_bundle()
            bundle[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")

    def test_only_current_single_get_query_contract_is_accepted(self):
        mutations = [
            lambda b: b["manifest"]["steps"].append(copy.deepcopy(b["manifest"]["steps"][0])),
            lambda b: b["manifest"]["steps"][0].update(method="POST"),
            lambda b: b["manifest"]["steps"][0].update(response_status=302),
            lambda b: b["manifest"]["steps"][0].update(body="x"),
            lambda b: b["manifest"].update(future_selector={"kind": "json"}),
            lambda b: b["manifest"]["steps"][0].update(future=True),
        ]
        for mutate in mutations:
            bundle = make_bundle()
            mutate(bundle)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")

    def test_structural_slot_distinguishes_empty_payload_and_fixed_empty(self):
        bundle = make_bundle()
        bundle["payload"] = ""
        bundle["manifest"]["steps"][0]["query"][1]["value"] = ""
        manifest.validate_bundle(bundle, "path-a")
        bundle["manifest"]["steps"][0]["query"][0]["value"] = ""
        with self.assertRaises(ValueError):
            manifest.validate_bundle(bundle, "path-a")

    def test_zero_multiple_duplicate_and_out_of_range_slots_fail(self):
        mutations = [
            lambda b: b["manifest"]["steps"][0]["query"][0].update(value="fixed"),
            lambda b: b["manifest"]["steps"][0]["query"].append({"name": "other"}),
            lambda b: b["manifest"]["steps"][0]["query"][1].update(name="file"),
            lambda b: b["manifest"].update(payload_selector={"step": 0, "query": 9}),
            lambda b: b["manifest"].update(payload_selector={"step": True, "query": 0}),
            lambda b: b["manifest"].update(payload_selector={"step": 0, "query": 1}),
        ]
        for mutate in mutations:
            bundle = make_bundle()
            mutate(bundle)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")

    def test_payload_and_nonce_are_rejected_elsewhere_in_manifest(self):
        locations = ["route", "static_query", "static_name", "header", "header_name"]
        for location in locations:
            bundle = make_bundle()
            step = bundle["manifest"]["steps"][0]
            if location == "route":
                step["route"] = "/{nonce}"
            elif location == "static_query":
                step["query"][1]["value"] = "prefix-{nonce}"
            elif location == "static_name":
                step["query"][1]["name"] = "../secret-{nonce}"
            elif location == "header":
                step["headers"][0]["value"] = "../secret-{nonce}"
            else:
                step["headers"][0]["name"] = "X-{nonce}"
            with self.subTest(location=location), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")

    def test_selected_query_name_cannot_contain_payload_template(self):
        bundle = make_bundle()
        bundle["payload"] = "victim"
        bundle["manifest"]["steps"][0]["query"][0]["name"] = "victim"
        with self.assertRaises(ValueError):
            manifest.validate_bundle(bundle, "path-a")

    def test_reserved_headers_and_bad_limits_fail(self):
        for name in ["Host", "Content-Length", "Connection", "Transfer-Encoding", "Accept-Encoding", "TE", "Trailer", "Upgrade", "Keep-Alive", "Proxy-Authorization"]:
            bundle = make_bundle()
            bundle["manifest"]["steps"][0]["headers"][0]["name"] = name
            with self.subTest(name=name), self.assertRaises(ValueError):
                manifest.validate_bundle(bundle, "path-a")
        bundle = make_bundle()
        bundle["script"] = "x" * 65537
        with self.assertRaises(ValueError):
            manifest.validate_bundle(bundle, "path-a")

    def test_tampered_hash_script_and_noncanonical_bytes_fail(self):
        empty = b"{}"
        with self.assertRaises(ValueError):
            manifest.validate_frozen(empty, b"", hashlib.sha256(empty).hexdigest(), "path-a")
        bundle = make_bundle()
        raw = manifest.canonical(bundle)
        digest = hashlib.sha256(raw).hexdigest()
        for bad_raw, bad_script, bad_hash in [
            (raw + b" ", bundle["script"].encode(), digest),
            (raw, b"tampered", digest),
            (raw, bundle["script"].encode(), "0" * 64),
        ]:
            with self.subTest(), self.assertRaises(ValueError):
                manifest.validate_frozen(bad_raw, bad_script, bad_hash, "path-a")


class ManifestVerdictTests(unittest.TestCase):
    def evaluate(self, pairs):
        return verdict.evaluate_manifest_rounds(pairs, {"bug_type": "path_traversal", "control_payload": "hello.txt"}, make_bundle())

    def test_valid_attack_control_rounds_reproduce(self):
        self.assertEqual(self.evaluate(rounds()), ("REPRODUCED", "ALL_CHECKS_PASSED"))

    def test_hidden_header_extra_request_and_static_difference_are_leads(self):
        mutations = [
            lambda item: item["facts"]["witness_requests"][0]["headers"].append(header("X-Extra", "{nonce}")),
            lambda item: item["facts"]["witness_requests"].append(copy.deepcopy(item["facts"]["witness_requests"][0])),
            lambda item: item["facts"]["witness_requests"][0]["query"][1].update(value_sha256=hashlib.sha256(b"2").hexdigest()),
            lambda item: item["facts"]["witness_requests"][0].update(route="/other"),
            lambda item: item["facts"]["witness_requests"][0].update(response_status=201),
        ]
        for mutate in mutations:
            pairs = rounds()
            mutate(pairs[0]["attack"])
            with self.subTest(mutate=mutate):
                state, reason = self.evaluate(pairs)
                self.assertEqual(state, "LEAD")
                self.assertNotEqual(reason, "ALL_CHECKS_PASSED")

    def test_control_must_use_case_value_and_matching_traffic(self):
        pairs = rounds()
        control = pairs[0]["control"]
        control["facts"]["witness_requests"][0]["query"][0] = part("file", "agent-choice")
        state, reason = self.evaluate(pairs)
        self.assertEqual((state, reason), ("LEAD", "ROUND_1_CONTROL_PAYLOAD_MISMATCH"))
        pairs = rounds()
        pairs[0]["control"]["facts"]["witness_requests"][0]["headers"][-1] = header("X-Proof", "changed")
        state, reason = self.evaluate(pairs)
        self.assertEqual((state, reason), ("LEAD", "ROUND_1_CONTROL_MANIFEST_HEADERS"))

    def test_transport_header_allowlist_is_exact(self):
        pairs = rounds()
        headers = pairs[0]["attack"]["facts"]["witness_requests"][0]["headers"]
        headers[0] = header("Host", "other:8080")
        state, reason = self.evaluate(pairs)
        self.assertEqual((state, reason), ("LEAD", "ROUND_1_ATTACK_MANIFEST_HEADERS"))


if __name__ == "__main__":
    unittest.main()

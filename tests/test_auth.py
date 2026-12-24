import base64
import copy
import hashlib
import importlib.util
import json
import re
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hunter"))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manifest = load_module("bughunter_auth_manifest", ROOT / "hunter/proof_manifest.py")
auth = load_module("bughunter_auth_proof", ROOT / "hunter/auth_proof.py")
final_check = load_module("bughunter_auth_final", ROOT / "hunter/final_check.py")


def policy():
    return {
        "id": "workflow-login-v1",
        "attacker_username": "attacker",
        "victim_username": "victim",
        "steps": [{"method": "POST", "route": "/login"}, {"method": "GET", "route": "/whoami"}, {"method": "POST", "route": "/record"}],
        "credential_slots": [
            {"step": 0, "location": "form:username", "credential": "attacker_username"},
            {"step": 0, "location": "form:password", "credential": "attacker_password"},
        ],
        "identity": {"step": 1, "line": 0, "value": "attacker"},
        "bindings": [
            {"id": "sid", "source": {"step": 0, "kind": "set_cookie", "name": "sid"}, "destinations": [{"step": 1, "kind": "cookie", "name": "sid"}, {"step": 2, "kind": "cookie", "name": "sid"}], "length": 32, "alphabet": "hex"},
            {"id": "csrf", "source": {"step": 1, "kind": "response_line", "index": 1}, "destinations": [{"step": 2, "kind": "form", "name": "csrf"}], "length": 32, "alphabet": "hex"},
        ],
        "responses": [
            {"attack_lines": ["logged in"], "control_lines": ["logged in"], "cookies": ["sid"]},
            {"attack_lines": ["attacker", {"binding": "csrf"}], "control_lines": ["attacker", {"binding": "csrf"}], "cookies": []},
            {"attack_lines": [{"secret": True}], "control_lines": ["attacker own object"], "cookies": []},
        ],
        "payload": {"step": 2, "kind": "form", "field": "object_id"},
        "forbidden_encodings": ["raw", "url", "form", "double_url", "double_form", "base64", "base64_url"],
    }


def case():
    value = policy()
    return {"proof_family": "workflow-a", "bug_type": "idor", "control_payload": "attacker", "auth": value}


def bundle():
    case_value = case()
    return {
        "schema": 2, "executor": "python-auth-sequence-v1", "proof_family": "workflow-a",
        "policy_sha256": hashlib.sha256(manifest.canonical(case_value["auth"])).hexdigest(),
        "script": "print('ok')\n", "payload": "victim",
        "manifest": {
            "payload_selector": {"step": 2, "kind": "form"},
            "steps": [
                {"method": "POST", "route": "/login", "query": [], "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}], "body": [{"name": "username", "credential": "attacker_username"}, {"name": "password", "credential": "attacker_password"}], "response_status": 200},
                {"method": "GET", "route": "/whoami", "query": [], "headers": [{"name": "Cookie", "binding": "sid"}], "body": "", "response_status": 200},
                {"method": "POST", "route": "/record", "query": [], "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}, {"name": "Cookie", "binding": "sid"}], "body": [{"name": "object_id"}, {"name": "csrf", "binding": "csrf"}], "response_status": 200},
            ],
        },
    }


def attacker(password="a" * 32):
    return {"username": "attacker", "password": password}


def fact(location, value, alphabet=None):
    if alphabet is None:
        alphabet = "hex" if re.fullmatch(r"[0-9a-f]+", value) else "alnum" if value.isalnum() else "other"
    return {"location": location, "value_sha256": hashlib.sha256(value.encode()).hexdigest(), "length": len(value.encode()), "alphabet": alphabet, "canonical": True}


def execution(frozen, case_value, secret, payload, mode, sid, csrf, password, victim_password="v" * 32):
    attacker_value = attacker(password)
    cookie_name = case_value["auth"]["bindings"][0]["destinations"][0]["name"]
    expected = auth.expected_auth_sequence(frozen, case_value, attacker_value, payload)
    records = []
    for index, item in enumerate(expected):
        lines = case_value["auth"]["responses"][index][mode + "_lines"]
        line_hashes = []
        binding_facts = []
        for line_index, line in enumerate(lines):
            if isinstance(line, dict) and "binding" in line:
                value = csrf
                binding_facts.append(fact(f"response_line:{line_index}", value))
            elif isinstance(line, dict) and "secret" in line:
                value = secret
            else:
                value = line
            line_hashes.append(hashlib.sha256(value.encode()).hexdigest())
        headers = copy.deepcopy(item["headers"])
        cookies = []
        set_cookies = []
        if index == 0:
            set_cookies = [{
                "name": cookie_name, "value_sha256": hashlib.sha256(sid.encode()).hexdigest(),
                "attributes": [{"name": "path", "value_sha256": hashlib.sha256(b"/").hexdigest()}, {"name": "httponly", "value_sha256": hashlib.sha256(b"").hexdigest()}],
            }]
            binding_facts.append(fact(f"set_cookie:{cookie_name}", sid))
        if index in (1, 2):
            headers = [{**h, "value_sha256": hashlib.sha256((cookie_name + "=" + sid).encode()).hexdigest()} if h["name"] == "cookie" else h for h in headers]
            cookies = [{"name": cookie_name, "value_sha256": hashlib.sha256(sid.encode()).hexdigest()}]
            binding_facts.append(fact(f"cookie:{cookie_name}", sid))
        if index == 0:
            binding_facts.extend([fact("form:username", "attacker", "alnum"), fact("form:password", password)])
        if index == 2:
            for form_entry in item["form"]:
                if form_entry["name"] == "csrf":
                    form_entry["value_sha256"] = hashlib.sha256(csrf.encode()).hexdigest()
            binding_facts.append(fact("form:csrf", csrf))
        records.append({
            "request": index + 1, "method": item["method"], "route_sha256": item["route_sha256"],
            "path_segments": item["path_segments"], "query": item["query"], "headers": headers,
            "cookies": cookies, "body_length": len(item["body"]), "body_sha256": hashlib.sha256(item["body"]).hexdigest(),
            "response_status": 200, "complete": True, "incomplete": False,
            "content_type": item["content_type"], "form": item["form"], "json": item["json"],
            "response_headers": [{"name": "content-type", "value_sha256": hashlib.sha256(b"text/plain").hexdigest()}],
            "set_cookies": set_cookies, "response_body_length": 1, "response_body_sha256": "0" * 64,
            "response_lines": line_hashes, "binding_facts": binding_facts,
            "secret_in_response": any(isinstance(line, dict) and "secret" in line for line in lines),
            "occurrences": [{"id": "payload", "encoding": "raw", "location": "form:object_id", "count": 1}] if index == 2 else [],
        })
    return {
        "secret": secret, "nonce": "1" * 64, "payload": payload,
        "attacker": attacker_value, "victim": {"username": "victim", "password": victim_password},
        "output": secret if mode == "attack" else "attacker own object", "error": None,
        "facts": {"witness_requests": records, "witness_log_error": False},
    }


def replace_sid(item, value):
    for record in item["facts"]["witness_requests"]:
        for fact in record["binding_facts"]:
            if fact["location"] in {"set_cookie:sid", "cookie:sid"}:
                alphabet = "hex" if re.fullmatch(r"[0-9a-f]+", value) else "alnum" if value.isalnum() else "other"
                fact.update(value_sha256=hashlib.sha256(value.encode()).hexdigest(), length=len(value), alphabet=alphabet)
        for cookie in record.get("cookies", []) + record.get("set_cookies", []):
            if cookie["name"] == "sid":
                cookie["value_sha256"] = hashlib.sha256(value.encode()).hexdigest()


class AuthPolicyTests(unittest.TestCase):
    def test_valid_policy_and_arm_identity(self):
        frozen = bundle()
        manifest.validate_bundle(frozen, "workflow-a", case=case())
        config = manifest.arm_config(frozen, case(), "attack", "victim", None, attacker(), secret="a" * 64)
        self.assertEqual(config["evidence_schema"], 4)
        self.assertNotIn("v" * 32, json.dumps(config))
        self.assertIn("attacker_sha256", config)
        self.assertEqual(config["policy_sha256"], frozen["policy_sha256"])

    def test_policy_hash_credential_swap_and_static_cookie_fail(self):
        frozen = bundle()
        frozen["policy_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            manifest.validate_bundle(frozen, "workflow-a", case=case())
        frozen = bundle()
        frozen["manifest"]["steps"][0]["body"][0]["credential"] = "attacker_password"
        with self.assertRaises(ValueError):
            manifest.validate_bundle(frozen, "workflow-a", case=case())
        frozen = bundle()
        frozen["manifest"]["steps"][1]["headers"] = [{"name": "Cookie", "value": "sid=static"}]
        with self.assertRaises(ValueError):
            manifest.validate_bundle(frozen, "workflow-a", case=case())

    def test_auth_cases_reject_non_auth_executors_and_malformed_manifests(self):
        legacy = {"script": "print(1)", "payload": "victim", "route": "/record", "payload_field": "object_id"}
        with self.assertRaises(ValueError):
            manifest.validate_bundle(legacy, "workflow-a", case=case())
        with self.assertRaises(ValueError):
            manifest.validate_bundle(bundle(), "path-a", case={"bug_type": "idor"})
        for mutation in ("extra", "list", "bad_step", "missing_method", "body_entry", "header_entry", "header_name", "binding_header_name"):
            frozen = bundle()
            if mutation == "extra":
                frozen["manifest"]["extra"] = 1
            elif mutation == "list":
                frozen["manifest"] = []
            elif mutation == "bad_step":
                frozen["manifest"]["steps"][0] = []
            elif mutation == "missing_method":
                del frozen["manifest"]["steps"][0]["method"]
            elif mutation == "body_entry":
                frozen["manifest"]["steps"][0]["body"] = [1]
            elif mutation == "header_entry":
                frozen["manifest"]["steps"][0]["headers"] = [1]
            elif mutation == "header_name":
                frozen["manifest"]["steps"][0]["headers"][0]["name"] = 1
            else:
                frozen["manifest"]["steps"][1]["headers"][0]["name"] = ["Cookie"]
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, "BAD_REQUEST"):
                manifest.validate_bundle(frozen, "workflow-a", case=case())
            raw = manifest.canonical(frozen)
            with self.subTest(mutation=mutation, frozen=True), self.assertRaisesRegex(ValueError, "BAD_REQUEST"):
                manifest.validate_frozen(raw, frozen["script"].encode(), hashlib.sha256(raw).hexdigest(), "workflow-a", case=case())

    def test_secret_plus_suffix_cannot_fit_policy_token(self):
        for length in (40, 128):
            case_value = case()
            case_value["auth"]["bindings"][0]["length"] = length
            with self.subTest(length=length), self.assertRaises(ValueError):
                auth.validate_policy(case_value["auth"])


class AuthVerdictTests(unittest.TestCase):
    def pairs(self, first_sid="a" * 32, second_sid="b" * 32, password="1" * 32, victim_password="v" * 32, csrf_attack="c" * 32, csrf_control="d" * 32):
        frozen = bundle()
        case_value = case()
        return [{
            "attack": execution(frozen, case_value, "A" * 64, "victim", "attack", first_sid, csrf_attack, password, victim_password),
            "control": execution(frozen, case_value, "C" * 64, "attacker", "control", second_sid, csrf_control, password, victim_password),
        }]

    def evaluate(self, pairs):
        return auth.evaluate_auth_rounds(pairs, case(), bundle())

    def test_different_attack_control_tokens_reproduce(self):
        self.assertEqual(self.evaluate(self.pairs()), ("REPRODUCED", "ALL_CHECKS_PASSED"))

    def test_binding_join_identity_and_control_template_fail_closed(self):
        for mutation in ("destination", "missing_source", "identity", "extra_control_line", "extra_header", "extra_cookie", "noncanonical_csrf"):
            pairs = self.pairs()
            if mutation == "destination":
                pairs[0]["attack"]["facts"]["witness_requests"][1]["binding_facts"][1]["value_sha256"] = "0" * 64
            elif mutation == "missing_source":
                pairs[0]["attack"]["facts"]["witness_requests"][0]["binding_facts"] = []
            elif mutation == "identity":
                pairs[0]["attack"]["facts"]["witness_requests"][1]["response_lines"][0] = hashlib.sha256(b"victim").hexdigest()
            elif mutation == "extra_control_line":
                pairs[0]["control"]["facts"]["witness_requests"][2]["response_lines"].append(hashlib.sha256(b"C" * 64).hexdigest())
            elif mutation == "extra_header":
                pairs[0]["control"]["facts"]["witness_requests"][2]["response_headers"].append({"name": "x-secret", "value_sha256": hashlib.sha256(b"C" * 64).hexdigest()})
            elif mutation == "extra_cookie":
                record = pairs[0]["attack"]["facts"]["witness_requests"][1]
                record["cookies"].append({"name": "extra", "value_sha256": hashlib.sha256(b"1").hexdigest()})
                record["binding_facts"].append(fact("cookie:extra", "1", "alnum"))
            else:
                pairs[0]["attack"]["facts"]["witness_requests"][2]["binding_facts"][-1]["canonical"] = False
            with self.subTest(mutation=mutation):
                self.assertEqual(self.evaluate(pairs)[0], "LEAD")

    def test_wrong_control_content_fails_exact_response_template(self):
        pairs = self.pairs()
        pairs[0]["control"]["facts"]["witness_requests"][2]["response_lines"][0] = hashlib.sha256(b"attacker bad object").hexdigest()
        self.assertEqual(self.evaluate(pairs), ("LEAD", "ROUND_1_CONTROL_RESPONSE_TEMPLATE"))

    def test_secret_contamination_reflection_and_cross_round_reuse_fail(self):
        for mutation in ("secret_binding", "reflected_username", "cross_round"):
            pairs = self.pairs()
            if mutation == "secret_binding":
                pairs[0]["attack"]["facts"]["witness_requests"][0]["binding_facts"][0] = fact("set_cookie:sid", "A" * 64)
            elif mutation == "reflected_username":
                pairs[0]["attack"]["facts"]["witness_requests"][0]["binding_facts"][0] = fact("set_cookie:sid", "attacker", "alnum")
            else:
                pairs.append(copy.deepcopy(pairs[0]))
            with self.subTest(mutation=mutation):
                self.assertEqual(self.evaluate(pairs)[0], "LEAD")

    def test_other_round_password_is_forbidden_with_same_shape(self):
        first = self.pairs(password="1" * 32, victim_password="2" * 32)
        second = self.pairs(
            first_sid="3" * 32, second_sid="4" * 32, password="5" * 32, victim_password="6" * 32,
            csrf_attack="7" * 32, csrf_control="8" * 32,
        )
        replace_sid(first[0]["attack"], "6" * 32)
        self.assertEqual(self.evaluate(first + second), ("LEAD", "ROUND_1_ATTACK_FORBIDDEN_BINDING"))

    def test_base64_secret_binding_is_forbidden_with_matching_shape(self):
        case_value = case()
        case_value["auth"]["bindings"][0]["length"] = 8
        case_value["auth"]["bindings"][0]["alphabet"] = "alnum"
        frozen = bundle()
        frozen["policy_sha256"] = hashlib.sha256(manifest.canonical(case_value["auth"])).hexdigest()
        manifest.validate_bundle(frozen, "workflow-a", case=case_value)
        encoded = base64.b64encode(b"A" * 6).decode()
        pairs = [{
            "attack": execution(frozen, case_value, "A" * 6, "victim", "attack", encoded, "c" * 32, "1" * 32),
            "control": execution(frozen, case_value, "C" * 64, "attacker", "control", "b" * 32, "d" * 32, "1" * 32),
        }]
        self.assertEqual(auth.evaluate_auth_rounds(pairs, case_value, frozen), ("LEAD", "ROUND_1_ATTACK_FORBIDDEN_BINDING"))

    def test_same_shape_reflected_username_is_rejected(self):
        pairs = self.pairs()
        reflected = "attacker" + "0" * 24
        attack = pairs[0]["attack"]
        replace_sid(attack, reflected)
        for fact in attack["facts"]["witness_requests"][0]["binding_facts"]:
            if fact["location"] == "form:username":
                fact["value_sha256"] = hashlib.sha256(reflected.encode()).hexdigest()
        self.assertEqual(self.evaluate(pairs)[0], "LEAD")

    def test_auth_bundle_uses_sequence_validation_and_payload_field(self):
        for mutation in ("static_nonce", "repeated_nonce", "payload_field"):
            frozen = bundle()
            if mutation == "static_nonce":
                frozen["manifest"]["steps"][0]["query"] = [{"name": "x", "value": "{nonce}"}]
            elif mutation == "repeated_nonce":
                frozen["payload"] = "victim-{nonce}-{nonce}"
            else:
                frozen["manifest"]["steps"][2]["body"][0]["name"] = "csrf"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                manifest.validate_bundle(frozen, "workflow-a", case=case())

    def test_login_proofs_keep_the_stricter_request_rules(self):
        for change in ({"response_status": 302}, {"query": [{"name": "x", "value": "the-victim-page"}]}):
            frozen = bundle()
            frozen["manifest"]["steps"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                manifest.validate_bundle(frozen, "workflow-a", case=case())

    def test_auth_aggregate_header_bounds(self):
        frozen = bundle()
        for step in frozen["manifest"]["steps"]:
            step["headers"].extend([{"name": "X-A", "value": "a" * 3000}, {"name": "X-B", "value": "b" * 3000}])
        with self.assertRaises(ValueError):
            manifest.validate_bundle(frozen, "workflow-a", case=case())

    def test_hex_token_satisfies_alnum_policy(self):
        case_value = case()
        for binding in case_value["auth"]["bindings"]:
            binding["alphabet"] = "alnum"
        frozen = bundle()
        frozen["policy_sha256"] = hashlib.sha256(manifest.canonical(case_value["auth"])).hexdigest()
        pairs = [{
            "attack": execution(frozen, case_value, "A" * 64, "victim", "attack", "a" * 32, "c" * 32, "1" * 32),
            "control": execution(frozen, case_value, "C" * 64, "attacker", "control", "b" * 32, "d" * 32, "1" * 32),
        }]
        self.assertEqual(auth.evaluate_auth_rounds(pairs, case_value, frozen), ("REPRODUCED", "ALL_CHECKS_PASSED"))

    def test_policy_derived_cookie_and_binding_names(self):
        case_value = case()
        case_value["auth"]["bindings"][0]["source"]["name"] = "session"
        for destination in case_value["auth"]["bindings"][0]["destinations"]:
            destination["name"] = "session"
        case_value["auth"]["responses"][0]["cookies"] = ["session"]
        case_value["auth"]["bindings"][1]["id"] = "csrf_token"
        for mode in ("attack_lines", "control_lines"):
            case_value["auth"]["responses"][1][mode][1] = {"binding": "csrf_token"}
        frozen = bundle()
        frozen["policy_sha256"] = hashlib.sha256(manifest.canonical(case_value["auth"])).hexdigest()
        frozen["manifest"]["steps"][2]["body"][1]["binding"] = "csrf_token"
        manifest.validate_bundle(frozen, "workflow-a", case=case_value)
        pairs = [{
            "attack": execution(frozen, case_value, "A" * 64, "victim", "attack", "a" * 32, "c" * 32, "1" * 32),
            "control": execution(frozen, case_value, "C" * 64, "attacker", "control", "b" * 32, "d" * 32, "1" * 32),
        }]
        self.assertEqual(auth.evaluate_auth_rounds(pairs, case_value, frozen), ("REPRODUCED", "ALL_CHECKS_PASSED"))

    def test_cross_round_binding_reuse_has_specific_reason(self):
        first = self.pairs(password="1" * 32, victim_password="2" * 32)
        second = self.pairs(password="3" * 32, victim_password="4" * 32)
        self.assertEqual(self.evaluate(first + second), ("LEAD", "ROUND_2_ATTACK_BINDING_REUSE"))

    def test_perform_final_refreshes_credentials_each_round(self):
        frozen = bundle()
        case_value = case()
        case_value["case_id"] = "workflow-a-vulnerable"
        counter = iter(range(1, 100))
        calls = []

        def token_factory(length):
            return hashlib.sha256(f"{next(counter)}".encode()).hexdigest()[:length * 2]

        def manager(case_id, secret, nonce, payload, mode, round_auth):
            calls.append((round_auth, mode))
            sid = hashlib.sha256((secret + "sid").encode()).hexdigest()[:32]
            csrf = hashlib.sha256((nonce + "csrf").encode()).hexdigest()[:32]
            item = execution(frozen, case_value, secret, payload, mode, sid, csrf, round_auth["attacker"]["password"], round_auth["victim"]["password"])
            item["attacker"] = round_auth["attacker"]
            item["victim"] = round_auth["victim"]
            item["nonce"] = nonce
            config = manifest.arm_config(frozen, case_value, mode, payload, nonce, round_auth["attacker"], secret=secret)
            item["facts"].update({
                "witness_sealed": True, "canary_sealed": True, "witness_ack_valid": True, "canary_ack_valid": True,
                "witness_armed": True, "witness_config_sha256": hashlib.sha256(manifest.canonical(config)).hexdigest(),
                "app_stopped": True, "finalization_error": None,
            })
            return item

        result = final_check.perform_final(manager, case_value, frozen, "/record", "object_id", token_factory=token_factory)
        self.assertEqual(result, ("REPRODUCED", "ALL_CHECKS_PASSED"))
        self.assertEqual(len(calls), 4)
        self.assertIs(calls[0][0], calls[1][0])
        self.assertIs(calls[2][0], calls[3][0])
        self.assertIsNot(calls[0][0], calls[2][0])
        passwords = {call[0][role]["password"] for call in calls for role in ("attacker", "victim")}
        self.assertEqual(len(passwords), 4)

    def test_missing_extra_misplaced_and_victim_credential_slots_fail(self):
        for mutation in ("missing", "extra", "misplaced", "victim"):
            frozen = bundle()
            body = frozen["manifest"]["steps"][0]["body"]
            if mutation == "missing":
                body.pop(0)
            elif mutation == "extra":
                body.append({"name": "admin", "credential": "attacker_username"})
            elif mutation == "misplaced":
                frozen["manifest"]["steps"][2]["body"].append(body.pop(1))
            else:
                body[0]["credential"] = "victim_username"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                manifest.validate_bundle(frozen, "workflow-a", case=case())

    def test_wrong_length_alphabet_and_credential_mismatch_fail(self):
        pairs = self.pairs()
        pairs[0]["attack"]["facts"]["witness_requests"][0]["binding_facts"][0]["length"] = 31
        self.assertEqual(self.evaluate(pairs)[0], "LEAD")
        pairs = self.pairs()
        pairs[0]["control"]["attacker"]["password"] = "2" * 32
        self.assertEqual(self.evaluate(pairs)[0], "LEAD")


if __name__ == "__main__":
    unittest.main()

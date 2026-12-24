"""Case-owned authenticated sequence validation and evidence judgement."""
import base64
import copy
import hashlib
import re
from urllib.parse import quote, quote_plus

from proof_manifest import canonical, expected_request
from verdict import sequence_occurrence_problem, sequence_secret_problem, v2_request_problem

POLICY_FIELDS = {
    "id", "attacker_username", "victim_username", "steps", "credential_slots", "identity",
    "bindings", "responses", "payload", "forbidden_encodings",
}
ALPHABETS = {
    "hex": re.compile(r"[0-9a-f]+\Z"),
    "alnum": re.compile(r"[A-Za-z0-9]+\Z"),
}


def value_hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def encoded_values(value):
    raw = value.encode("utf-8")
    return {
        "raw": raw,
        "url": quote(value, safe="").encode("ascii"),
        "form": quote_plus(value).encode("ascii"),
        "double_url": quote(quote(value, safe=""), safe="").encode("ascii"),
        "double_form": quote_plus(quote_plus(value)).encode("ascii"),
        "base64": base64.b64encode(raw),
        "base64_url": base64.urlsafe_b64encode(raw),
    }


def alphabet_valid(alphabet, raw):
    if alphabet == "hex":
        return re.fullmatch(b"[0-9a-f]+", raw) is not None
    if alphabet == "alnum":
        return re.fullmatch(b"[A-Za-z0-9]+", raw) is not None
    return False


def validate_policy(policy):
    if not isinstance(policy, dict) or set(policy) != POLICY_FIELDS:
        raise ValueError("BAD_POLICY")
    if not isinstance(policy["id"], str) or not re.fullmatch(r"[a-z0-9-]{1,64}", policy["id"]):
        raise ValueError("BAD_POLICY")
    if not isinstance(policy["steps"], list) or len(policy["steps"]) != 3:
        raise ValueError("BAD_POLICY")
    if len(policy["responses"]) != 3 or not isinstance(policy["bindings"], list) or len(policy["bindings"]) != 2:
        raise ValueError("BAD_POLICY")
    ids = set()
    for binding in policy["bindings"]:
        if not isinstance(binding, dict) or set(binding) != {"id", "source", "destinations", "length", "alphabet"}:
            raise ValueError("BAD_POLICY")
        if binding["id"] in ids or binding["alphabet"] not in ALPHABETS or type(binding["length"]) is not int:
            raise ValueError("BAD_POLICY")
        ids.add(binding["id"])
        for encoding in policy["forbidden_encodings"]:
            for size in (32, 64):
                samples = encoded_values("a" * size)
                if encoding not in samples:
                    raise ValueError("BAD_POLICY")
                sample = samples[encoding]
                if binding["length"] > len(sample) and alphabet_valid(binding["alphabet"], sample):
                    raise ValueError("BAD_POLICY")
    if policy["payload"] != {"step": 2, "kind": "form", "field": "object_id"}:
        raise ValueError("BAD_POLICY")


def binding_destinations(policy):
    result = []
    for binding in policy["bindings"]:
        for destination in binding["destinations"]:
            kind = destination["kind"]
            location = f"{kind}:{destination.get('name', destination.get('index'))}"
            result.append({"step": destination["step"], "location": location, "id": binding["id"]})
    return result


def source_location(binding):
    source = binding["source"]
    return f"{source['kind']}:{source.get('name', source.get('index'))}"


def sanitize_step(step, attacker_value, cookie_names=None):
    result = copy.deepcopy(step)
    for entry in result["body"] if isinstance(result["body"], list) else []:
        if "credential" in entry:
            name = entry["name"]
            credential = entry["credential"]
            value = attacker_value["username"] if credential == "attacker_username" else attacker_value["password"]
            entry.clear()
            entry.update(name=name, value=value)
        elif "binding" in entry:
            name = entry["name"]
            entry.clear()
            entry.update(name=name, value="")
    headers = []
    cookie_names = cookie_names or {}
    for header in result["headers"]:
        if "binding" in header:
            if header["binding"] not in cookie_names:
                raise ValueError("BAD_REQUEST")
            headers.append({"name": header["name"], "value": cookie_names[header["binding"]] + "="})
        else:
            headers.append(header)
    result["headers"] = headers
    return result


def expected_auth_sequence(bundle, case, attacker_value, payload=None):
    if not isinstance(attacker_value, dict) or set(attacker_value) not in (
        {"username", "password"}, {"username", "password", "_payload"}
    ):
        raise ValueError("BAD_CREDENTIALS")
    selector = bundle["manifest"]["payload_selector"]
    cookie_names = {}
    for binding in case["auth"]["bindings"]:
        for destination in binding["destinations"]:
            if destination["kind"] == "cookie":
                cookie_names[binding["id"]] = destination["name"]
    expected = []
    for index, original in enumerate(bundle["manifest"]["steps"]):
        step = sanitize_step(original, attacker_value, cookie_names)
        if step["method"] == "GET":
            kind = "query"
        else:
            kind = "form" if isinstance(step["body"], list) else "json"
        if index == selector["step"]:
            kind = selector["kind"]
        single = {
            "executor": "python-single-request-v2", "payload": bundle["payload"],
            "manifest": {"payload_selector": {"step": 0, "kind": kind}, "steps": [step]},
        }
        actual_payload = payload if payload is not None else attacker_value.get("_payload", bundle["payload"])
        item = expected_request(single, actual_payload)
        item["_dynamic_form"] = [entry["name"] for entry in original["body"] if "binding" in entry] if isinstance(original["body"], list) else []
        item["_dynamic_cookie"] = any("binding" in header and header["name"].lower() == "cookie" for header in original["headers"])
        item["_cookie_names"] = sorted({cookie_names[header["binding"]] for header in original["headers"] if "binding" in header and header["name"].lower() == "cookie"})
        expected.append(item)
    return expected


def _validate_auth_bundle(bundle, case):
    policy = case.get("auth")
    validate_policy(policy)
    if bundle.get("policy_sha256") != hashlib.sha256(canonical(policy)).hexdigest():
        raise ValueError("BAD_REQUEST")
    manifest = bundle.get("manifest")
    if not isinstance(manifest, dict) or set(manifest) != {"steps", "payload_selector"}:
        raise ValueError("BAD_REQUEST")
    if not isinstance(manifest["steps"], list) or len(manifest["steps"]) != 3 or any(not isinstance(step, dict) for step in manifest["steps"]):
        raise ValueError("BAD_REQUEST")
    if not isinstance(manifest["payload_selector"], dict):
        raise ValueError("BAD_REQUEST")
    steps = manifest["steps"]
    if len(steps) != len(policy["steps"]):
        raise ValueError("BAD_REQUEST")
    for index, expected in enumerate(policy["steps"]):
        if steps[index]["method"] != expected["method"] or steps[index]["route"] != expected["route"]:
            raise ValueError("BAD_REQUEST")
    if bundle["manifest"]["payload_selector"] != {"step": 2, "kind": "form"}:
        raise ValueError("BAD_REQUEST")
    credentials = []
    bindings = []
    for index, step in enumerate(steps):
        for entry in step["body"] if isinstance(step["body"], list) else []:
            if "credential" in entry:
                if set(entry) != {"name", "credential"}:
                    raise ValueError("BAD_REQUEST")
                credentials.append({"step": index, "location": f"form:{entry['name']}", "credential": entry["credential"]})
            if "binding" in entry:
                if set(entry) != {"name", "binding"}:
                    raise ValueError("BAD_REQUEST")
                bindings.append({"step": index, "location": f"form:{entry['name']}", "id": entry["binding"]})
        for header in step["headers"]:
            if not isinstance(header, dict) or not isinstance(header.get("name"), str):
                raise ValueError("BAD_REQUEST")
            if "binding" in header:
                if set(header) != {"name", "binding"} or header["name"].lower() != "cookie":
                    raise ValueError("BAD_REQUEST")
                matching = [
                    destination for binding in policy["bindings"] if binding["id"] == header["binding"]
                    for destination in binding["destinations"]
                    if destination["kind"] == "cookie" and destination["step"] == index
                ]
                if len(matching) != 1:
                    raise ValueError("BAD_REQUEST")
                bindings.append({"step": index, "location": f"cookie:{matching[0]['name']}", "id": header["binding"]})
            elif header["name"].lower() in {"cookie", "authorization"}:
                raise ValueError("BAD_REQUEST")
    binding_key = lambda item: (item["step"], item["location"], item["id"])
    if credentials != policy["credential_slots"] or sorted(bindings, key=binding_key) != sorted(binding_destinations(policy), key=binding_key):
        raise ValueError("BAD_REQUEST")
    if bundle["payload"].count("{nonce}") > 1:
        raise ValueError("BAD_REQUEST")
    selected_body = steps[2]["body"]
    selected_names = [entry["name"] for entry in selected_body if "value" not in entry and "binding" not in entry and "credential" not in entry]
    if selected_names != [policy["payload"]["field"]]:
        raise ValueError("BAD_REQUEST")
    dummy = {"username": "attacker", "password": "x" * 32, "_payload": bundle["payload"].replace("{nonce}", "0" * 64)}
    cookie_names = {}
    for binding in policy["bindings"]:
        for destination in binding["destinations"]:
            if destination["kind"] == "cookie":
                cookie_names[binding["id"]] = destination["name"]
    for index, original in enumerate(steps):
        step = sanitize_step(original, dummy, cookie_names)
        kind = "query" if step["method"] == "GET" else "form"
        single = {
            "executor": "python-single-request-v2",
            "payload": bundle["payload"],
            "manifest": {"payload_selector": {"step": 0, "kind": kind}, "steps": [step]},
        }
        from proof_manifest import _validate_single_request_v2
        _validate_single_request_v2(single, require_marker=index == 2, login=True)
    expected = expected_auth_sequence(bundle, case, dummy)
    total_bodies = sum(len(item["body"]) for item in expected)
    total_targets = sum(len(item["target"]) for item in expected)
    total_nodes = sum(len(item["query"]) + len(item["form"]) + len(item["json"]) + len(item["path_segments"]) for item in expected)
    total_headers = sum(len(item["headers"]) for item in expected)
    total_header_values = sum(len(header["value"]) for step in steps for header in step["headers"] if "value" in header)
    if total_bodies > 65536 or total_targets > 8192 or total_nodes > 256 or total_headers > 40 or total_header_values > 8192 or sum(len(item["target"]) + len(item["body"]) + 20480 for item in expected) > 200000:
        raise ValueError("BAD_REQUEST")


def validate_auth_bundle(bundle, case):
    try:
        _validate_auth_bundle(bundle, case)
    except (KeyError, TypeError, IndexError) as error:
        raise ValueError("BAD_REQUEST") from error


def facts_at(execution, step, location):
    records = execution["facts"]["witness_requests"]
    facts = [item for item in records[step].get("binding_facts", []) if item.get("location") == location]
    if len(facts) != 1:
        raise ValueError("BINDING_FACT_COUNT")
    fact = facts[0]
    if set(fact) != {"location", "value_sha256", "length", "alphabet", "canonical"} or not re.fullmatch(r"[a-f0-9]{64}", fact["value_sha256"]):
        raise ValueError("BAD_BINDING_FACT")
    if type(fact["canonical"]) is not bool:
        raise ValueError("BAD_BINDING_FACT")
    return fact


def actual_binding_hash(execution, step, kind, key):
    record = execution["facts"]["witness_requests"][step]
    if kind == "set_cookie":
        values = [item for item in record.get("set_cookies", []) if item["name"] == key]
    elif kind == "cookie":
        values = [item for item in record.get("cookies", []) if item["name"] == key]
    elif kind == "form":
        values = [item for item in record.get("form", []) if item["name"] == key]
    elif kind == "response_line":
        lines = record.get("response_lines", [])
        return lines[key] if type(key) is int and 0 <= key < len(lines) else None
    else:
        return None
    if len(values) != 1:
        raise ValueError("BINDING_VALUE_COUNT")
    return values[0]["value_sha256"]


def valid_binding_shape(fact, binding):
    if fact["length"] != binding["length"] or fact["canonical"] is not True:
        return False
    if fact["alphabet"] == binding["alphabet"]:
        return True
    return binding["alphabet"] == "alnum" and fact["alphabet"] == "hex"


def binding_problem(execution, policy, used_hashes):
    try:
        for binding in policy["bindings"]:
            source_step = binding["source"]["step"]
            source = facts_at(execution, source_step, source_location(binding))
            if actual_binding_hash(execution, source_step, binding["source"]["kind"], binding["source"].get("name", binding["source"].get("index"))) != source["value_sha256"]:
                return "BINDING_FACT_MISMATCH"
            if not valid_binding_shape(source, binding):
                return "BINDING_SHAPE"
            for destination in binding["destinations"]:
                location = f"{destination['kind']}:{destination.get('name', destination.get('index'))}"
                target = facts_at(execution, destination["step"], location)
                if actual_binding_hash(execution, destination["step"], destination["kind"], destination.get("name", destination.get("index"))) != target["value_sha256"]:
                    return "BINDING_FACT_MISMATCH"
                if target["value_sha256"] != source["value_sha256"]:
                    return "BINDING_MISMATCH"
                if not valid_binding_shape(target, binding):
                    return "BINDING_SHAPE"
            for fact in execution["facts"]["witness_requests"][source_step].get("binding_facts", []):
                if fact["location"].startswith(("form:", "cookie:", "query:", "path:")) and fact["value_sha256"] == source["value_sha256"]:
                    return "REFLECTED_BINDING"
            for fact in (source,):
                if fact["value_sha256"] in used_hashes:
                    return "BINDING_REUSE"
                used_hashes.add(fact["value_sha256"])
    except (ValueError, KeyError, IndexError):
        return "BINDING_FACT_COUNT"
    return None


def request_problem(execution, expected, prefix):
    records = execution["facts"]["witness_requests"]
    for index, item in enumerate(expected):
        record = records[index]
        dynamic_form = item["_dynamic_form"]
        dynamic_cookie = item["_dynamic_cookie"]
        cookie_names = sorted(cookie["name"] for cookie in record.get("cookies", []))
        if cookie_names != item["_cookie_names"]:
            return f"{prefix}_COOKIE_ALLOWLIST"
        for key in ("method", "route_sha256", "path_segments", "query", "json", "content_type", "response_status"):
            if record.get(key) != item[key]:
                return f"{prefix}_MANIFEST_{key.upper()}"
        if not dynamic_form and (record.get("body_length") != len(item["body"]) or record.get("body_sha256") != hashlib.sha256(item["body"]).hexdigest()):
            return f"{prefix}_MANIFEST_BODY"
        actual_form = record.get("form", [])
        expected_form = item["form"]
        if len(actual_form) != len(expected_form):
            return f"{prefix}_MANIFEST_FORM"
        for field_index, (actual, wanted) in enumerate(zip(actual_form, expected_form)):
            if wanted["name"] in dynamic_form:
                if actual["name"] != wanted["name"]:
                    return f"{prefix}_MANIFEST_FORM"
            elif actual != wanted:
                return f"{prefix}_MANIFEST_FORM"
        actual_headers = record.get("headers", [])
        wanted_headers = item["headers"]
        if len(actual_headers) != len(wanted_headers):
            return f"{prefix}_MANIFEST_HEADERS"
        for actual, wanted in zip(actual_headers, wanted_headers):
            if actual["name"] != wanted["name"]:
                return f"{prefix}_MANIFEST_HEADERS"
            if dynamic_cookie and actual["name"] == "cookie":
                continue
            if dynamic_form and actual["name"] == "content-length":
                expected_length = hashlib.sha256(str(record["body_length"]).encode("ascii")).hexdigest()
                if actual["value_sha256"] != expected_length:
                    return f"{prefix}_MANIFEST_HEADERS"
            elif actual != wanted:
                return f"{prefix}_MANIFEST_HEADERS"
    return None


def response_problem(execution, policy, mode):
    records = execution["facts"]["witness_requests"]
    expected_header = [{"name": "content-type", "value_sha256": value_hash("text/plain")}]
    for index, template in enumerate(policy["responses"]):
        record = records[index]
        lines = template[mode + "_lines"]
        if len(record.get("response_lines", [])) != len(lines):
            return "RESPONSE_TEMPLATE"
        for line_index, line in enumerate(lines):
            actual = record["response_lines"][line_index]
            if isinstance(line, str) and actual != value_hash(line):
                return "RESPONSE_TEMPLATE"
            if isinstance(line, dict) and "secret" in line and actual != value_hash(execution["secret"]):
                return "RESPONSE_SECRET"
        ordinary_headers = [item for item in record.get("response_headers", []) if item["name"] != "set-cookie"]
        if ordinary_headers != expected_header:
            return "RESPONSE_HEADERS"
        cookies = record.get("set_cookies", [])
        if [item["name"] for item in cookies] != template["cookies"]:
            return "RESPONSE_COOKIES"
        for cookie in cookies:
            attributes = cookie.get("attributes", [])
            if [item["name"] for item in attributes] != ["path", "httponly"]:
                return "RESPONSE_COOKIES"
            if attributes[0]["value_sha256"] != value_hash("/") or attributes[1]["value_sha256"] != value_hash(""):
                return "RESPONSE_COOKIES"
    identity = policy["identity"]
    if records[identity["step"]]["response_lines"][identity["line"]] != value_hash(identity["value"]):
        return "IDENTITY_MISMATCH"
    return None


def evaluate_auth_rounds(rounds, case, frozen):
    policy = case["auth"]
    selector = frozen["manifest"]["payload_selector"]
    used_bindings = set()
    used_attacker = set()
    used_victim = set()
    all_secrets = [execution["secret"] for pair in rounds for execution in (pair["attack"], pair["control"])]
    all_forbidden_hashes = set()
    for pair in rounds:
        for execution in (pair["attack"], pair["control"]):
            values = [execution["secret"], execution["payload"], execution["nonce"], execution["attacker"]["password"]]
            if execution.get("victim"):
                values.append(execution["victim"]["password"])
            for value in values:
                for encoded in encoded_values(value).values():
                    all_forbidden_hashes.add(hashlib.sha256(encoded).hexdigest())
    for round_number, pair in enumerate(rounds, 1):
        if pair["attack"].get("attacker") != pair["control"].get("attacker"):
            return "LEAD", f"ROUND_{round_number}_CREDENTIAL_MISMATCH"
        attacker_hash = value_hash(canonical(pair["attack"]["attacker"]).decode("utf-8"))
        victim_hash = value_hash(canonical(pair["attack"].get("victim", {})).decode("utf-8"))
        if attacker_hash in used_attacker or victim_hash in used_victim:
            return "LEAD", f"ROUND_{round_number}_CREDENTIAL_REUSE"
        used_attacker.add(attacker_hash)
        used_victim.add(victim_hash)
        for mode in ("attack", "control"):
            execution = pair[mode]
            prefix = f"ROUND_{round_number}_{mode.upper()}"
            if execution.get("error"):
                return "LEAD", f"{prefix}_{execution['error']}"
            facts = execution.get("facts") or {}
            if facts.get("witness_log_error"):
                return "LEAD", f"{prefix}_WITNESS_LOG_ERROR"
            records = facts.get("witness_requests")
            if not isinstance(records, list) or len(records) != 3:
                return "LEAD", f"{prefix}_REQUEST_COUNT"
            if any(not record.get("complete") or record.get("incomplete") for record in records):
                return "LEAD", f"{prefix}_INCOMPLETE_REQUEST"
            expected = expected_auth_sequence(frozen, case, execution["attacker"], execution["payload"])
            problem = request_problem(execution, expected, prefix)
            if problem:
                return "LEAD", problem
            allowed_occurrences = set()
            if mode == "control" and execution["payload"] == policy["attacker_username"]:
                allowed_occurrences = {
                    (0, "form:username", "payload", "raw"),
                    (0, "body", "payload", "raw"),
                }
            problem = sequence_occurrence_problem(records, selector, expected, prefix, allowed_occurrences)
            if problem:
                return "LEAD", problem
            problem = binding_problem(execution, policy, used_bindings)
            if problem:
                return "LEAD", f"{prefix}_{problem}"
            problem = response_problem(execution, policy, mode)
            if problem:
                return "LEAD", f"{prefix}_{problem}"
            problem = sequence_secret_problem(execution, mode, selector, all_secrets, prefix)
            if problem:
                return "LEAD", problem
            output = execution.get("output") or ""
            if mode == "attack" and execution["secret"] not in output:
                return "LEAD", f"{prefix}_SECRET_MISSING"
            if mode == "control" and any(secret and secret in output for secret in all_secrets):
                return "LEAD", f"{prefix}_NOT_SILENT"
            binding_locations = set()
            for binding in policy["bindings"]:
                binding_locations.add((binding["source"]["step"], source_location(binding)))
                for destination in binding["destinations"]:
                    location = f"{destination['kind']}:{destination.get('name', destination.get('index'))}"
                    binding_locations.add((destination["step"], location))
            for index, record in enumerate(records):
                for fact in record.get("binding_facts", []):
                    if (index, fact["location"]) in binding_locations and fact["value_sha256"] in all_forbidden_hashes:
                        return "LEAD", f"{prefix}_FORBIDDEN_BINDING"
    return "REPRODUCED", "ALL_CHECKS_PASSED"

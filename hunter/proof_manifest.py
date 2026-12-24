"""Strict legacy and versioned proof-bundle validation shared by trust boundaries."""
import hashlib
import json
import re

MAX_JSON_BYTES = 1024 * 1024
MAX_DEPTH = 10
MAX_SCRIPT_BYTES = 65536
MAX_PAYLOAD_BYTES = 65536
SUPPORTED_EXECUTORS = {"python-single-get-query-v1": "single_get_query"}
FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
FAMILY = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,64}\Z")
HASH = re.compile(r"[a-f0-9]{64}\Z")
RESERVED_HEADERS = {"host", "accept-encoding", "content-length", "connection", "transfer-encoding"}


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("BAD_JSON")
        result[key] = value
    return result


def _check_json(value, depth=0):
    if depth > MAX_DEPTH:
        raise ValueError("BAD_JSON")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > 1000000:
            raise ValueError("BAD_JSON")
        return
    if isinstance(value, str):
        try:
            encoded = value.encode("utf-8")
        except UnicodeEncodeError as error:
            raise ValueError("BAD_JSON") from error
        if len(encoded) > MAX_PAYLOAD_BYTES:
            raise ValueError("BAD_JSON")
        return
    if isinstance(value, list):
        if len(value) > 1000:
            raise ValueError("BAD_JSON")
        for item in value:
            _check_json(item, depth + 1)
        return
    if isinstance(value, dict):
        if len(value) > 1000:
            raise ValueError("BAD_JSON")
        for key, item in value.items():
            _check_json(key, depth + 1)
            _check_json(item, depth + 1)
        return
    raise ValueError("BAD_JSON")


def parse_json(raw):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_JSON_BYTES:
        raise ValueError("BAD_JSON")
    try:
        value = json.loads(
            raw,
            object_pairs_hook=_no_duplicates,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError("BAD_JSON")),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise ValueError("BAD_JSON") from error
    if not isinstance(value, dict):
        raise ValueError("BAD_JSON")
    _check_json(value)
    return value


def canonical(bundle):
    _check_json(bundle)
    try:
        return json.dumps(
            bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
    except (UnicodeEncodeError, ValueError) as error:
        raise ValueError("BAD_JSON") from error


def valid_route(route):
    return (
        isinstance(route, str)
        and route.startswith("/")
        and "?" not in route
        and "#" not in route
        and len(route.encode("utf-8")) <= 2048
    )


def valid_field(field, legacy=False):
    if legacy and field == "":
        return True
    return isinstance(field, str) and FIELD.fullmatch(field) is not None


def _valid_script_payload(bundle):
    try:
        script_size = len(bundle["script"].encode("utf-8"))
        payload_size = len(bundle["payload"].encode("utf-8"))
    except (AttributeError, UnicodeEncodeError) as error:
        raise ValueError("BAD_REQUEST") from error
    if not isinstance(bundle["script"], str) or script_size > MAX_SCRIPT_BYTES:
        raise ValueError("SCRIPT_TOO_LARGE")
    if not isinstance(bundle["payload"], str) or payload_size > MAX_PAYLOAD_BYTES:
        raise ValueError("BAD_REQUEST")


def _valid_index(value):
    return type(value) is int and value >= 0


def _forbid_payload_elsewhere(bundle, selected_step, selected_query):
    payload = bundle["payload"]
    strings = []
    for step_index, step in enumerate(bundle["manifest"]["steps"]):
        strings.extend([step["route"], step["body"]])
        for query_index, entry in enumerate(step["query"]):
            if (step_index, query_index) != (selected_step, selected_query):
                strings.append(entry["name"])
                if "value" in entry:
                    strings.append(entry["value"])
        for header in step["headers"]:
            strings.extend([header["name"], header["value"]])
    strings.append(bundle["manifest"]["steps"][selected_step]["query"][selected_query]["name"])
    for value in strings:
        if "{nonce}" in value or payload and payload in value:
            raise ValueError("BAD_REQUEST")


def _validate_single_get_query(bundle):
    manifest = bundle["manifest"]
    if not isinstance(manifest, dict) or set(manifest) != {"steps", "payload_selector"}:
        raise ValueError("BAD_REQUEST")
    steps = manifest["steps"]
    if not isinstance(steps, list) or len(steps) != 1:
        raise ValueError("BAD_REQUEST")
    step = steps[0]
    required = {"method", "route", "query", "headers", "body", "response_status"}
    if not isinstance(step, dict) or set(step) != required:
        raise ValueError("BAD_REQUEST")
    if step["method"] != "GET" or not valid_route(step["route"]):
        raise ValueError("BAD_REQUEST")
    if step["body"] != "" or type(step["response_status"]) is not int or step["response_status"] != 200:
        raise ValueError("BAD_REQUEST")
    query = step["query"]
    if not isinstance(query, list) or not 1 <= len(query) <= 16:
        raise ValueError("BAD_REQUEST")
    names = set()
    unvalued = []
    for index, entry in enumerate(query):
        if not isinstance(entry, dict) or set(entry) not in ({"name"}, {"name", "value"}):
            raise ValueError("BAD_REQUEST")
        if not valid_field(entry["name"]) or entry["name"] in names:
            raise ValueError("BAD_REQUEST")
        names.add(entry["name"])
        if "value" not in entry:
            unvalued.append(index)
        elif not isinstance(entry["value"], str) or len(entry["value"].encode("utf-8")) > 4096:
            raise ValueError("BAD_REQUEST")
    headers = step["headers"]
    if not isinstance(headers, list) or len(headers) > 16:
        raise ValueError("BAD_REQUEST")
    header_names = set()
    for header in headers:
        if not isinstance(header, dict) or set(header) != {"name", "value"}:
            raise ValueError("BAD_REQUEST")
        name = header["name"]
        value = header["value"]
        if not isinstance(name, str) or HEADER_NAME.fullmatch(name) is None:
            raise ValueError("BAD_REQUEST")
        if name.lower() in RESERVED_HEADERS or name.lower() in header_names:
            raise ValueError("BAD_REQUEST")
        if not isinstance(value, str) or len(value) > 4096 or re.fullmatch(r"[\x20-\x7e]*", value) is None:
            raise ValueError("BAD_REQUEST")
        header_names.add(name.lower())
    selector = manifest["payload_selector"]
    if not isinstance(selector, dict) or set(selector) != {"step", "query"}:
        raise ValueError("BAD_REQUEST")
    if not _valid_index(selector["step"]) or not _valid_index(selector["query"]):
        raise ValueError("BAD_REQUEST")
    if selector["step"] != 0 or selector["query"] >= len(query):
        raise ValueError("BAD_REQUEST")
    if unvalued != [selector["query"]]:
        raise ValueError("BAD_REQUEST")
    _forbid_payload_elsewhere(bundle, 0, selector["query"])


def validate_bundle(bundle, expected_family=None):
    if not isinstance(bundle, dict):
        raise ValueError("BAD_REQUEST")
    if set(bundle) == {"script", "payload", "route", "payload_field"}:
        _valid_script_payload(bundle)
        if not valid_route(bundle["route"]) or not valid_field(bundle["payload_field"], bundle["route"] == "/"):
            raise ValueError("BAD_REQUEST")
        return
    required = {"schema", "executor", "proof_family", "script", "payload", "manifest"}
    if set(bundle) != required or type(bundle.get("schema")) is not int or bundle["schema"] != 2:
        raise ValueError("BAD_REQUEST")
    _valid_script_payload(bundle)
    if not isinstance(bundle["executor"], str) or bundle["executor"] not in SUPPORTED_EXECUTORS:
        raise ValueError("BAD_REQUEST")
    family = bundle["proof_family"]
    if not isinstance(family, str) or FAMILY.fullmatch(family) is None:
        raise ValueError("BAD_REQUEST")
    if expected_family is not None and family != expected_family:
        raise ValueError("FROZEN_CONTENT_MISMATCH")
    _validate_single_get_query(bundle)


def validate_frozen(raw, script_content, freeze_id, expected_family=None):
    if not isinstance(freeze_id, str) or HASH.fullmatch(freeze_id) is None:
        raise ValueError("FROZEN_CONTENT_MISMATCH")
    bundle = parse_json(raw)
    content = canonical(bundle)
    if raw != content or hashlib.sha256(content).hexdigest() != freeze_id:
        raise ValueError("FROZEN_CONTENT_MISMATCH")
    validate_bundle(bundle, expected_family)
    if not isinstance(script_content, bytes) or script_content != bundle["script"].encode("utf-8"):
        raise ValueError("FROZEN_CONTENT_MISMATCH")
    return bundle


def arm_config(bundle, case, mode, payload, nonce):
    if mode not in {"attack", "control", "draft"} or not isinstance(payload, str):
        raise ValueError("BAD_CONFIG")
    family = case.get("proof_family")
    if not isinstance(family, str) or FAMILY.fullmatch(family) is None:
        raise ValueError("BAD_CONFIG")
    template = bundle["payload"]
    nonce_hash = None
    if "{nonce}" in template:
        if not isinstance(nonce, str) or re.fullmatch(r"[a-f0-9]{64}", nonce) is None:
            raise ValueError("BAD_CONFIG")
        nonce_hash = hashlib.sha256(nonce.encode("ascii")).hexdigest()
    return {
        "schema": 1,
        "proof_family": family,
        "executor": bundle.get("executor", "legacy-python-v1"),
        "mode": mode,
        "payload_sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        "nonce_sha256": nonce_hash,
    }


def single_query_details(bundle):
    if bundle.get("schema") != 2 or bundle.get("executor") != "python-single-get-query-v1":
        raise ValueError("BAD_REQUEST")
    step = bundle["manifest"]["steps"][0]
    index = bundle["manifest"]["payload_selector"]["query"]
    return step["route"], step["query"][index]["name"]

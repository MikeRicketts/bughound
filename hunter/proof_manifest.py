"""Strict legacy and versioned proof-bundle validation shared by trust boundaries."""
import hashlib
import json
import re
from urllib.parse import quote, quote_plus, unquote_to_bytes

MAX_JSON_BYTES = 1024 * 1024
MAX_DEPTH = 10
MAX_SCRIPT_BYTES = 65536
MAX_PAYLOAD_BYTES = 65536
SHORT_PAYLOAD = 8  # Bytes. Anything shorter turns up in ordinary text by chance.
SUPPORTED_EXECUTORS = {
    "python-single-get-query-v1": "single_get_query",
    "python-single-request-v2": "single_request_v2",
    "python-sequence-v1": "sequence_v1",
    "python-auth-sequence-v1": "auth_sequence_v1",
}
FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
FAMILY = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,64}\Z")
HASH = re.compile(r"[a-f0-9]{64}\Z")
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
BODY_METHODS = {"POST", "PUT", "PATCH"}  # http.client sends Content-Length for these even without a body.
# One whole path segment, or text that keeps its slashes and fills several segments.
PATH_MARKS = {"{payload}": "", "{payload_path}": "/:"}
NUMBER = re.compile(r"-?(0|[1-9][0-9]{0,15})\Z")
RESERVED_HEADERS = {"host", "accept-encoding", "content-length", "connection", "transfer-encoding"}
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}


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


def valid_status(status):
    # The witness itself answers 502 when the app is unreachable, so 502 proves nothing.
    return type(status) is int and 200 <= status <= 599 and status != 502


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
        if name.lower() in RESERVED_HEADERS | HOP_BY_HOP or name.lower() in header_names:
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


def _strict_segment(value):
    if re.search(r"%(?![0-9A-Fa-f]{2})", value):
        raise ValueError("BAD_REQUEST")
    raw = unquote_to_bytes(value)
    text = raw.decode("utf-8")
    if "/" in text or "\x00" in text:
        raise ValueError("BAD_REQUEST")
    return raw


def _valid_route_template(route):
    if not valid_route(route) or len(route.encode("utf-8")) > 8192:
        raise ValueError("BAD_REQUEST")
    try:
        route.encode("ascii")
        segments = route.split("/")
        if len(segments) > 128:
            raise ValueError("BAD_REQUEST")
        for segment in segments:
            if segment not in PATH_MARKS:
                _strict_segment(segment)
    except (UnicodeError, ValueError) as error:
        raise ValueError("BAD_REQUEST") from error


def _query_records(entries, payload, selected=None):
    records = []
    for index, entry in enumerate(entries):
        value = payload if index == selected else entry["value"]
        raw = f"{quote_plus(entry['name'])}={quote_plus(value)}"
        records.append({
            "name": entry["name"],
            "name_sha256": hashlib.sha256(entry["name"].encode("utf-8")).hexdigest(),
            "value_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
            "segment_sha256": hashlib.sha256(raw.encode("ascii")).hexdigest(),
        })
    return records


def _path_records(route):
    records = []
    for raw in route.split("/"):
        decoded = unquote_to_bytes(raw)
        records.append({
            "raw_sha256": hashlib.sha256(raw.encode("ascii")).hexdigest(),
            "value_sha256": hashlib.sha256(decoded).hexdigest(),
        })
    return records


def _json_markers(value):
    markers = []
    nodes = 0

    def walk(item, pointer, depth):
        nonlocal nodes
        nodes += 1
        if nodes > 64 or depth > 8:
            raise ValueError("BAD_REQUEST")
        if isinstance(item, dict):
            if "$payload" in item:
                if set(item) != {"$payload"} or item["$payload"] is not True and item["$payload"] != "number":
                    raise ValueError("BAD_REQUEST")
                markers.append(pointer)
                return
            for key, child in item.items():
                walk(child, pointer + "/" + key.replace("~", "~0").replace("/", "~1"), depth + 1)
        elif isinstance(item, list):
            for index, child in enumerate(item):
                walk(child, pointer + "/" + str(index), depth + 1)
        elif isinstance(item, float):
            raise ValueError("BAD_REQUEST")

    walk(value, "", 0)
    return markers


def _json_replace(value, pointer, payload, current=""):
    if current == pointer:
        if value["$payload"] == "number":
            if NUMBER.fullmatch(payload) is None:
                raise ValueError("BAD_REQUEST")
            return int(payload)
        return payload
    if isinstance(value, dict):
        return {
            key: _json_replace(child, pointer, payload, current + "/" + key.replace("~", "~0").replace("/", "~1"))
            for key, child in value.items()
        }
    if isinstance(value, list):
        return [
            _json_replace(child, pointer, payload, current + "/" + str(index))
            for index, child in enumerate(value)
        ]
    return value


def _json_records(value):
    records = []
    nodes = 0

    def scalar(item, pointer):
        if isinstance(item, bool):
            kind = "boolean"
        elif item is None:
            kind = "null"
        elif isinstance(item, str):
            kind = "string"
        elif isinstance(item, (int, float)):
            kind = "number"
        elif isinstance(item, dict):
            kind = "object"
        elif isinstance(item, list):
            kind = "array"
        else:
            raise ValueError("BAD_REQUEST")
        raw = json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        return {"selector": pointer, "type": kind, "value_sha256": hashlib.sha256(raw).hexdigest()}

    def walk(item, pointer):
        nonlocal nodes
        nodes += 1
        if nodes > 64:
            raise ValueError("BAD_REQUEST")
        if isinstance(item, dict) and item:
            for key in sorted(item):
                walk(item[key], pointer + "/" + key.replace("~", "~0").replace("/", "~1"))
        elif isinstance(item, list) and item:
            for index, child in enumerate(item):
                walk(child, pointer + "/" + str(index))
        else:
            records.append(scalar(item, pointer))

    walk(value, "")
    return records


def _expected_header(name, value):
    return {"name": name.lower(), "value_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest()}


def _body_kind(step, kind):
    """A payload in the path may come with a fixed body, as in PUT /notes/{payload}."""
    return _sequence_kind(step) if kind == "path" else kind


def _v2_static_strings(bundle):
    step = bundle["manifest"]["steps"][0]
    kind = bundle["manifest"]["payload_selector"]["kind"]
    body_kind = _body_kind(step, kind)
    if kind == "path":
        strings = [segment for segment in step["route"].split("/") if segment not in PATH_MARKS]
    else:
        strings = [step["route"], *step["route"].split("/")]
    for entry in step["query"]:
        strings.append(entry["name"])
        if "value" in entry:
            strings.append(entry["value"])
    for header in step["headers"]:
        strings.extend([header["name"], header["value"]])
    if body_kind == "form":
        for entry in step["body"]:
            strings.append(entry["name"])
            if "value" in entry:
                strings.append(entry["value"])
    elif body_kind == "json":
        markers = _json_markers(step["body"])
        marker = markers[0] if markers else None
        def gather(value, current=""):
            if current == marker:
                return
            if isinstance(value, dict):
                for key, child in value.items():
                    strings.append(key)
                    gather(child, current + "/" + key.replace("~", "~0").replace("/", "~1"))
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    gather(child, current + "/" + str(index))
            elif isinstance(value, str):
                strings.append(value)
        gather(step["body"])
    return strings


def _repeats_payload(payload, value, strict):
    """The payload belongs in one place. A short ID may still be part of a longer word."""
    raw, decoded = payload.encode("utf-8"), unquote_to_bytes(value)
    if len(raw) < SHORT_PAYLOAD and not strict:
        return raw != b"" and (payload == value or raw == decoded)
    return raw != b"" and (payload in value or raw in decoded)


def _validate_single_request_v2(bundle, require_marker=True, login=False):
    manifest = bundle["manifest"]
    if not isinstance(manifest, dict) or set(manifest) != {"steps", "payload_selector"}:
        raise ValueError("BAD_REQUEST")
    if not isinstance(manifest["steps"], list) or len(manifest["steps"]) != 1:
        raise ValueError("BAD_REQUEST")
    step = manifest["steps"][0]
    required = {"method", "route", "query", "headers", "body", "response_status"}
    if not isinstance(step, dict) or set(step) != required:
        raise ValueError("BAD_REQUEST")
    _valid_route_template(step["route"])
    if not valid_status(step["response_status"]) or login and step["response_status"] != 200:
        raise ValueError("BAD_REQUEST")
    selector = manifest["payload_selector"]
    if not isinstance(selector, dict) or set(selector) != {"step", "kind"}:
        raise ValueError("BAD_REQUEST")
    if type(selector["step"]) is not int or selector["step"] != 0 or not isinstance(selector["kind"], str) or selector["kind"] not in {"query", "form", "json", "path"}:
        raise ValueError("BAD_REQUEST")
    kind = selector["kind"]
    query = step["query"]
    if not isinstance(query, list) or len(query) > 16:
        raise ValueError("BAD_REQUEST")
    query_markers = []
    names = set()
    for index, entry in enumerate(query):
        if not isinstance(entry, dict) or set(entry) not in ({"name"}, {"name", "value"}) or not valid_field(entry.get("name")):
            raise ValueError("BAD_REQUEST")
        if entry["name"] in names or "value" in entry and not isinstance(entry["value"], str):
            raise ValueError("BAD_REQUEST")
        names.add(entry["name"])
        if "value" not in entry:
            query_markers.append(index)
    headers = step["headers"]
    if not isinstance(headers, list) or len(headers) > 16:
        raise ValueError("BAD_REQUEST")
    header_names = set()
    for header in headers:
        if not isinstance(header, dict) or set(header) != {"name", "value"}:
            raise ValueError("BAD_REQUEST")
        name, value = header["name"], header["value"]
        if not isinstance(name, str) or HEADER_NAME.fullmatch(name) is None:
            raise ValueError("BAD_REQUEST")
        if name.lower() in RESERVED_HEADERS | HOP_BY_HOP or name.lower() in header_names:
            raise ValueError("BAD_REQUEST")
        if not isinstance(value, str) or len(value) > 4096 or re.fullmatch(r"[\x20-\x7e]*", value) is None:
            raise ValueError("BAD_REQUEST")
        header_names.add(name.lower())
    body_kind = _body_kind(step, kind)
    body_markers = 1 if require_marker and body_kind == kind else 0
    if not isinstance(step["method"], str) or step["method"] not in METHODS or body_kind in {"form", "json"} and step["method"] == "GET":
        raise ValueError("BAD_REQUEST")
    if body_kind == "query":
        if step["body"] != "" or header_names & {"content-type", "content-length"}:
            raise ValueError("BAD_REQUEST")
    content_types = [header["value"] for header in headers if header["name"].lower() == "content-type"]
    if body_kind in {"form", "json"}:
        expected_type = "application/x-www-form-urlencoded" if body_kind == "form" else "application/json"
        if content_types != [expected_type]:
            raise ValueError("BAD_REQUEST")
    if body_kind == "form":
        if not isinstance(step["body"], list) or not 1 <= len(step["body"]) <= 16:
            raise ValueError("BAD_REQUEST")
        markers = []
        names = set()
        for index, entry in enumerate(step["body"]):
            if not isinstance(entry, dict) or set(entry) not in ({"name"}, {"name", "value"}) or not valid_field(entry.get("name")):
                raise ValueError("BAD_REQUEST")
            if entry["name"] in names or "value" in entry and not isinstance(entry["value"], str):
                raise ValueError("BAD_REQUEST")
            names.add(entry["name"])
            if "value" not in entry:
                markers.append(index)
        if len(markers) != body_markers:
            raise ValueError("BAD_REQUEST")
    elif body_kind == "json":
        if len(_json_markers(step["body"])) != body_markers:
            raise ValueError("BAD_REQUEST")
    else:
        if not isinstance(step["body"], str):
            raise ValueError("BAD_REQUEST")
    if kind == "path":
        if sum(segment in PATH_MARKS for segment in step["route"].split("/")) != (1 if require_marker else 0):
            raise ValueError("BAD_REQUEST")
    elif any(mark in step["route"] for mark in PATH_MARKS):
        raise ValueError("BAD_REQUEST")
    expected_query_markers = (1 if kind == "query" else 0) if require_marker else 0
    if len(query_markers) != expected_query_markers:
        raise ValueError("BAD_REQUEST")
    for value in _v2_static_strings(bundle):
        decoded = unquote_to_bytes(value)
        if any(mark in value or mark.encode("ascii") in decoded for mark in PATH_MARKS):
            raise ValueError("BAD_REQUEST")
        if "{nonce}" in value or b"{nonce}" in decoded:
            raise ValueError("BAD_REQUEST")
        if _repeats_payload(bundle["payload"], value, login):
            raise ValueError("BAD_REQUEST")
    expected_request(bundle, bundle["payload"].replace("{nonce}", "x" * 64))


def expected_request(bundle, payload):
    if bundle.get("executor") != "python-single-request-v2" or not isinstance(payload, str):
        raise ValueError("BAD_REQUEST")
    step = bundle["manifest"]["steps"][0]
    kind = bundle["manifest"]["payload_selector"]["kind"]
    body_kind = _body_kind(step, kind)
    route = step["route"]
    selected = None
    body_values = []
    json_values = []
    body = b""
    field = ""
    if kind == "path":
        if "\x00" in payload:
            raise ValueError("BAD_REQUEST")
        segments = route.split("/")
        selected = next(index for index, segment in enumerate(segments) if segment in PATH_MARKS)
        segments[selected] = quote(payload, safe=PATH_MARKS[segments[selected]])
        route = "/".join(segments)
        # HTTP servers shorten a leading "//", so the witness would see a different path.
        if route.startswith("//") or route.count("/") > 127:
            raise ValueError("BAD_REQUEST")
        field = str(selected)
    if kind == "query":
        selected = next((index for index, entry in enumerate(step["query"]) if "value" not in entry), None)
        if selected is not None:
            field = step["query"][selected]["name"]
    query = _query_records(step["query"], payload, selected if kind == "query" else None)
    if body_kind == "form":
        in_form = next((index for index, entry in enumerate(step["body"]) if "value" not in entry), None)
        if in_form is not None:
            field = step["body"][in_form]["name"]
        body_values = _query_records(step["body"], payload, in_form)
        body = "&".join(
            f"{quote_plus(entry['name'])}={quote_plus(payload if index == in_form else entry['value'])}"
            for index, entry in enumerate(step["body"])
        ).encode("ascii")
    elif body_kind == "json":
        markers = _json_markers(step["body"])
        marker = markers[0] if markers else None
        field = marker or field
        replaced = _json_replace(step["body"], marker, payload) if marker is not None else step["body"]
        body = json.dumps(replaced, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        json_values = _json_records(replaced)
    if len(body) > 65536:
        raise ValueError("BAD_REQUEST")
    target = route
    if query:
        target += "?" + "&".join(
            f"{quote_plus(entry['name'])}={quote_plus(payload if index == selected and kind == 'query' else entry['value'])}"
            for index, entry in enumerate(step["query"])
        )
    if len(target.encode("ascii")) > 8192:
        raise ValueError("BAD_REQUEST")
    content_type = ""
    for header in step["headers"]:
        if header["name"].lower() == "content-type":
            content_type = header["value"]
    headers = [_expected_header("Host", "app:8080"), _expected_header("Accept-Encoding", "identity")]
    if step["method"] in BODY_METHODS or body:
        headers.append(_expected_header("Content-Length", str(len(body))))
    headers.extend(_expected_header(header["name"], header["value"]) for header in step["headers"])
    return {
        "method": step["method"], "target": target, "route": route,
        "route_sha256": hashlib.sha256(route.encode("ascii")).hexdigest(),
        "path_segments": _path_records(route), "query": query, "headers": headers,
        "body": body, "body_length": len(body), "body_sha256": hashlib.sha256(body).hexdigest(),
        "content_type": content_type, "form": body_values, "json": json_values,
        "response_status": step["response_status"], "selector_kind": kind, "field": field,
    }


def _sequence_kind(step):
    if not isinstance(step, dict) or not isinstance(step.get("method"), str) or not isinstance(step.get("headers"), list):
        raise ValueError("BAD_REQUEST")
    if step["method"] == "GET":
        return "query"
    has_type = False
    for header in step["headers"]:
        if not isinstance(header, dict) or not isinstance(header.get("name"), str):
            raise ValueError("BAD_REQUEST")
        if header["name"].lower() == "content-type":
            has_type = True
            if header.get("value") == "application/json":
                return "json"
            if header.get("value") == "application/x-www-form-urlencoded":
                return "form"
    if not has_type and step.get("body") == "":
        return "query"
    raise ValueError("BAD_REQUEST")


def _sequence_single(bundle, step, kind):
    return {
        "payload": bundle["payload"],
        "manifest": {"payload_selector": {"step": 0, "kind": kind}, "steps": [step]},
    }


def expected_sequence(bundle, payload):
    if bundle.get("executor") != "python-sequence-v1":
        raise ValueError("BAD_REQUEST")
    selector = bundle["manifest"]["payload_selector"]
    result = []
    for index, step in enumerate(bundle["manifest"]["steps"]):
        kind = selector["kind"] if index == selector["step"] else _sequence_kind(step)
        single = _sequence_single(bundle, step, kind)
        single["executor"] = "python-single-request-v2"
        single["payload"] = payload
        for value in _v2_static_strings(single):
            decoded = unquote_to_bytes(value)
            payload_bytes = payload.encode("utf-8")
            if "{payload}" in value or b"{payload}" in decoded or "{nonce}" in value or b"{nonce}" in decoded:
                raise ValueError("BAD_REQUEST")
            # A short ID such as 1 is also part of dates, versions and the attacker's own records.
            if len(payload_bytes) >= SHORT_PAYLOAD and (payload in value or payload_bytes in decoded):
                raise ValueError("BAD_REQUEST")
        result.append(expected_request(single, payload))
    if len(result) > 8:
        raise ValueError("BAD_REQUEST")
    total_targets = sum(len(item["target"].encode("ascii")) for item in result)
    total_bodies = sum(len(item["body"]) for item in result)
    total_headers = sum(len(item["headers"]) for item in result)
    total_header_values = sum(len(header["value"]) for item in bundle["manifest"]["steps"] for header in item["headers"])
    total_nodes = sum(len(item["query"]) + len(item["form"]) + len(item["json"]) + len(item["path_segments"]) for item in result)
    # Include response headers plus worst-case occurrence and response-line events.
    estimate = sum(len(item["target"]) + len(item["body"]) + 20480 for item in result)
    if total_targets > 8192 or total_bodies > 65536 or total_headers > 40 or total_header_values > 8192 or total_nodes > 256 or estimate > 200000:
        raise ValueError("BAD_REQUEST")
    return result


def _validate_sequence_v1(bundle):
    manifest = bundle["manifest"]
    if bundle["payload"].count("{nonce}") > 1:
        raise ValueError("BAD_REQUEST")
    if len(bundle["payload"].encode("utf-8")) > 16384:
        raise ValueError("BAD_REQUEST")
    if not isinstance(manifest, dict) or set(manifest) != {"steps", "payload_selector"}:
        raise ValueError("BAD_REQUEST")
    steps = manifest["steps"]
    if not isinstance(steps, list) or not 2 <= len(steps) <= 8:
        raise ValueError("BAD_REQUEST")
    selector = manifest["payload_selector"]
    if not isinstance(selector, dict) or set(selector) != {"step", "kind"}:
        raise ValueError("BAD_REQUEST")
    if type(selector["step"]) is not int or not 0 <= selector["step"] < len(steps) or not isinstance(selector["kind"], str) or selector["kind"] not in {"query", "form", "json", "path"}:
        raise ValueError("BAD_REQUEST")
    for index, step in enumerate(steps):
        kind = selector["kind"] if index == selector["step"] else _sequence_kind(step)
        single = _sequence_single(bundle, step, kind)
        # Sequence evidence looks for the payload inside one path segment.
        if isinstance(step.get("route"), str) and "{payload_path}" in step["route"]:
            raise ValueError("BAD_REQUEST")
        single["executor"] = "python-single-request-v2"
        _validate_single_request_v2(single, require_marker=index == selector["step"])
    payload = bundle["payload"].replace("{nonce}", "0" * 64)
    expected_sequence(bundle, payload)
    arm_config(bundle, {"proof_family": bundle["proof_family"]}, "attack", payload, "0" * 64, secret="0" * 64)


def validate_bundle(bundle, expected_family=None, case=None):
    if not isinstance(bundle, dict):
        raise ValueError("BAD_REQUEST")
    if case is not None:
        auth_executor = bundle.get("executor") == "python-auth-sequence-v1"
        auth_case = case.get("auth") is not None
        if auth_case != auth_executor:
            raise ValueError("BAD_REQUEST")
    if set(bundle) == {"script", "payload", "route", "payload_field"}:
        _valid_script_payload(bundle)
        if not valid_route(bundle["route"]) or not valid_field(bundle["payload_field"], bundle["route"] == "/"):
            raise ValueError("BAD_REQUEST")
        return
    required = {"schema", "executor", "proof_family", "script", "payload", "manifest"}
    if bundle.get("executor") == "python-auth-sequence-v1":
        required.add("policy_sha256")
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
    if bundle["executor"] == "python-single-get-query-v1":
        _validate_single_get_query(bundle)
    elif bundle["executor"] == "python-single-request-v2":
        _validate_single_request_v2(bundle)
    elif bundle["executor"] == "python-sequence-v1":
        _validate_sequence_v1(bundle)
    else:
        if case is None:
            raise ValueError("BAD_REQUEST")
        from auth_proof import validate_auth_bundle
        validate_auth_bundle(bundle, case)


def validate_frozen(raw, script_content, freeze_id, expected_family=None, case=None):
    if not isinstance(freeze_id, str) or HASH.fullmatch(freeze_id) is None:
        raise ValueError("FROZEN_CONTENT_MISMATCH")
    bundle = parse_json(raw)
    content = canonical(bundle)
    if raw != content or hashlib.sha256(content).hexdigest() != freeze_id:
        raise ValueError("FROZEN_CONTENT_MISMATCH")
    validate_bundle(bundle, expected_family, case=case)
    if not isinstance(script_content, bytes) or script_content != bundle["script"].encode("utf-8"):
        raise ValueError("FROZEN_CONTENT_MISMATCH")
    return bundle


def arm_config(bundle, case, mode, payload, nonce, attacker=None, *, secret):
    if mode not in {"attack", "control", "draft"} or not isinstance(payload, str):
        raise ValueError("BAD_CONFIG")
    if not isinstance(secret, str) or HASH.fullmatch(secret) is None:
        raise ValueError("BAD_CONFIG")
    if bundle.get("executor") == "python-sequence-v1" and not payload:
        raise ValueError("BAD_CONFIG")
    family = case.get("proof_family")
    if not isinstance(family, str) or FAMILY.fullmatch(family) is None:
        raise ValueError("BAD_CONFIG")
    template = case["control_payload"] if mode == "control" else bundle["payload"]
    nonce_hash = None
    if "{nonce}" in template:
        if not isinstance(nonce, str) or re.fullmatch(r"[a-f0-9]{64}", nonce) is None:
            raise ValueError("BAD_CONFIG")
        nonce_hash = hashlib.sha256(nonce.encode("ascii")).hexdigest()
    config = {
        "schema": 1,
        "proof_family": family,
        "executor": bundle.get("executor", "legacy-python-v1"),
        "mode": mode,
        "payload_sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        "nonce_sha256": nonce_hash,
        "planted_sha256": hashlib.sha256(secret.encode("ascii")).hexdigest(),
    }
    if bundle.get("executor") in {"python-sequence-v1", "python-auth-sequence-v1"}:
        forbidden = [{"id": "payload", "value": payload}]
        if bundle["executor"] == "python-sequence-v1" and len(payload.encode("utf-8")) < SHORT_PAYLOAD:
            forbidden = []  # Every request must still match the frozen list exactly.
        if nonce_hash is not None:
            forbidden.append({"id": "nonce", "value": nonce})
        if sum(len(item["value"].encode("utf-8")) for item in forbidden) > 16448:
            raise ValueError("BAD_CONFIG")
        config["evidence_schema"] = 4 if bundle["executor"] == "python-auth-sequence-v1" else 3
        config["forbidden"] = forbidden
    if bundle.get("executor") == "python-auth-sequence-v1":
        if not isinstance(attacker, dict) or set(attacker) != {"username", "password"}:
            raise ValueError("BAD_CONFIG")
        if attacker["username"] != case["auth"]["attacker_username"] or not isinstance(attacker["password"], str):
            raise ValueError("BAD_CONFIG")
        config["policy_sha256"] = bundle["policy_sha256"]
        config["attacker_sha256"] = hashlib.sha256(canonical(attacker)).hexdigest()
    control_request_size = len(canonical(config)) + len(b'{"action":"arm","config":') + 1
    if control_request_size > 65536:
        raise ValueError("BAD_CONFIG")
    return config


def single_query_details(bundle):
    if bundle.get("schema") != 2 or bundle.get("executor") != "python-single-get-query-v1":
        raise ValueError("BAD_REQUEST")
    step = bundle["manifest"]["steps"][0]
    index = bundle["manifest"]["payload_selector"]["query"]
    return step["route"], step["query"][index]["name"]


def manifest_details(bundle, case=None):
    if bundle.get("executor") == "python-single-get-query-v1":
        return single_query_details(bundle)
    payload = bundle["payload"].replace("{nonce}", "0" * 64)
    if bundle.get("executor") == "python-auth-sequence-v1":
        from auth_proof import expected_auth_sequence
        dummy = {"username": "attacker", "password": "0" * 32}
        if case is None:
            raise ValueError("BAD_REQUEST")
        expected = expected_auth_sequence(bundle, case, dummy, payload)[bundle["manifest"]["payload_selector"]["step"]]
    elif bundle.get("executor") == "python-sequence-v1":
        expected = expected_sequence(bundle, payload)[bundle["manifest"]["payload_selector"]["step"]]
    else:
        expected = expected_request(bundle, payload)
    return expected["route"], expected["field"]

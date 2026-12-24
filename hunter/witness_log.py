"""Strict aggregation of the witness's paired JSON request records."""
import json
import re

RECEIVED_FIELDS = {"schema", "event", "request", "method", "route", "query", "headers"}
COMPLETED_FIELDS = {"schema", "event", "request", "response_status", "body_length", "body_sha256"}
HASH = re.compile(r"[a-f0-9]{64}\Z")


def valid_number(value):
    return type(value) is int and value > 0


def valid_hash(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def valid_received(record):
    if set(record) != RECEIVED_FIELDS or record.get("schema") != 1:
        return False
    if not valid_number(record.get("request")):
        return False
    if not isinstance(record.get("method"), str) or not isinstance(record.get("route"), str):
        return False
    if not isinstance(record.get("query"), list) or not isinstance(record.get("headers"), list):
        return False
    for part in record["query"]:
        if not isinstance(part, dict) or set(part) != {"name", "value_sha256", "segment_sha256"}:
            return False
        if not isinstance(part["name"], str) or not valid_hash(part["value_sha256"]) or not valid_hash(part["segment_sha256"]):
            return False
    for header in record["headers"]:
        if not isinstance(header, dict) or set(header) != {"name", "value_sha256"}:
            return False
        if not isinstance(header["name"], str) or not valid_hash(header["value_sha256"]):
            return False
    return True


def valid_completed(record):
    return (
        set(record) == COMPLETED_FIELDS
        and record.get("schema") == 1
        and valid_number(record.get("request"))
        and type(record.get("response_status")) is int
        and 100 <= record["response_status"] <= 599
        and type(record.get("body_length")) is int
        and 0 <= record["body_length"] <= 65536
        and valid_hash(record.get("body_sha256"))
    )


def parse_witness_log(text):
    requests = []
    by_number = {}
    error = False
    for line in text.splitlines():
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            error = True
            continue
        if not isinstance(record, dict):
            error = True
            continue
        event = record.get("event")
        number = record.get("request")
        if event == "received":
            if not valid_received(record) or number in by_number:
                error = True
                continue
            combined = {key: value for key, value in record.items() if key not in {"schema", "event"}}
            combined["complete"] = False
            combined["incomplete"] = True
            requests.append(combined)
            by_number[number] = combined
        elif event == "completed":
            if not valid_completed(record) or number not in by_number or by_number[number]["complete"]:
                error = True
                continue
            combined = by_number[number]
            combined["response_status"] = record["response_status"]
            combined["body_length"] = record["body_length"]
            combined["body_sha256"] = record["body_sha256"]
            combined["complete"] = True
            combined["incomplete"] = False
        else:
            error = True
    return requests, error


SCHEMA2_HASH = re.compile(r"[a-f0-9]{64}\Z")
BEGIN_FIELDS = {"schema", "event", "seq", "role", "config_sha256"}
SEAL_FIELDS = {"schema", "event", "seq", "role", "request_count", "config_sha256"}
ERROR_FIELDS = {"schema", "event", "seq", "error", "post_seal"}
WITNESS_RECEIVED = {"schema", "event", "seq", "request", "method", "route_sha256", "path_segments", "query", "headers", "cookies"}
WITNESS_COMPLETED = {
    "schema", "event", "seq", "request", "response_status", "body_length", "body_sha256",
    "response_body_length", "response_body_sha256", "response_headers", "set_cookies", "content_type", "form", "json",
    "secret_in_response",
}
CANARY_RECEIVED = {"schema", "event", "seq", "request", "method", "path_sha256", "target_sha256"}
CANARY_COMPLETED = {"schema", "event", "seq", "request", "response_status"}
ACK_FIELDS = {"ok", "armed", "sealed", "config_sha256", "request_count", "event_count", "error"}


def hash2(value, empty=False):
    return isinstance(value, str) and (empty and value == "" or SCHEMA2_HASH.fullmatch(value) is not None)


def hashed_items(items, fields, cap=64):
    if not isinstance(items, list) or len(items) > cap:
        return False
    return all(isinstance(item, dict) and set(item) == fields and all(hash2(item[field]) for field in fields if field.endswith("sha256")) for item in items)


def valid_schema2_received(record, kind):
    if kind == "canary":
        return (
            set(record) == CANARY_RECEIVED and valid_number(record.get("request"))
            and isinstance(record.get("method"), str) and hash2(record.get("path_sha256")) and hash2(record.get("target_sha256"))
        )
    if set(record) != WITNESS_RECEIVED or not valid_number(record.get("request")):
        return False
    if not isinstance(record.get("method"), str) or not hash2(record.get("route_sha256")):
        return False
    if not hashed_items(record.get("path_segments"), {"raw_sha256", "value_sha256"}, 128):
        return False
    if not hashed_items(record.get("query"), {"name", "name_sha256", "value_sha256", "segment_sha256"}):
        return False
    if not all(isinstance(item.get("name"), str) for item in record["query"]):
        return False
    if not hashed_items(record.get("headers"), {"name", "value_sha256"}):
        return False
    if not all(isinstance(item.get("name"), str) for item in record["headers"]):
        return False
    return hashed_items(record.get("cookies"), {"name", "value_sha256"}) and all(
        isinstance(item.get("name"), str) for item in record["cookies"]
    )


def valid_schema2_completed(record, kind):
    if kind == "canary":
        return set(record) == CANARY_COMPLETED and valid_number(record.get("request")) and type(record.get("response_status")) is int
    if set(record) != WITNESS_COMPLETED or not valid_number(record.get("request")):
        return False
    for key in ("response_status", "body_length", "response_body_length"):
        if type(record.get(key)) is not int or record[key] < 0:
            return False
    if not hash2(record.get("body_sha256")) or not hash2(record.get("response_body_sha256")):
        return False
    if not isinstance(record.get("content_type"), str) or type(record.get("secret_in_response")) is not bool:
        return False
    if not hashed_items(record.get("response_headers"), {"name", "value_sha256"}, 64):
        return False
    cookies = record.get("set_cookies")
    if not isinstance(cookies, list) or len(cookies) > 4:
        return False
    for cookie in cookies:
        if not isinstance(cookie, dict) or set(cookie) != {"name", "value_sha256", "attributes"}:
            return False
        if not isinstance(cookie["name"], str) or not hash2(cookie["value_sha256"]):
            return False
        if not hashed_items(cookie["attributes"], {"name", "value_sha256"}, 8):
            return False
    if not hashed_items(record.get("form"), {"name", "name_sha256", "value_sha256", "segment_sha256"}):
        return False
    values = record.get("json")
    if not isinstance(values, list) or len(values) > 64:
        return False
    for item in values:
        if not isinstance(item, dict) or set(item) != {"selector", "type", "value_sha256"}:
            return False
        if not isinstance(item["selector"], str) or not isinstance(item["type"], str) or not hash2(item["value_sha256"]):
            return False
    return True


def no_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_RECORD_KEY")
        result[key] = value
    return result


def parse_schema2_details(text, kind):
    requests = []
    by_number = {}
    error = False
    sealed = False
    started = False
    config_sha256 = ""
    current = None
    expected_seq = 1
    record_schema = None
    event_count = 0
    lines = text.splitlines()
    if not lines:
        return {"requests": [], "error": True, "sealed": False, "armed": False, "request_count": 0, "event_count": 0, "config_sha256": ""}
    for line in lines:
        try:
            record = json.loads(line, object_pairs_hook=no_duplicate_pairs)
            if not isinstance(record, dict) or record.get("seq") != expected_seq:
                raise ValueError("BAD_RECORD")
            if record_schema is None:
                if record.get("schema") not in {2, 3, 4} or record.get("event") != "begin":
                    raise ValueError("BAD_RECORD")
                record_schema = record["schema"]
            if record.get("schema") != record_schema:
                raise ValueError("BAD_RECORD")
            expected_seq += 1
            event_count += 1
            event = record.get("event")
            if sealed and not (event == "error" and record.get("post_seal") is True):
                raise ValueError("AFTER_SEAL")
            if event == "begin":
                if started or set(record) != BEGIN_FIELDS or record.get("role") != kind or not hash2(record.get("config_sha256"), empty=True):
                    raise ValueError("BAD_BEGIN")
                started = True
                config_sha256 = record["config_sha256"]
            elif not started:
                raise ValueError("NO_BEGIN")
            elif event == "received":
                if sealed or current is not None or not valid_schema2_received(record, kind):
                    raise ValueError("BAD_RECEIVED")
                number = record["request"]
                if number != len(requests) + 1:
                    raise ValueError("REQUEST_SEQUENCE")
                combined = {key: value for key, value in record.items() if key not in {"schema", "event"}}
                combined["complete"] = False
                combined["incomplete"] = True
                combined["occurrences"] = []
                combined["response_lines"] = []
                combined["_occurrence_events"] = 0
                combined["_line_events"] = 0
                combined["_binding_events"] = 0
                combined["binding_facts"] = []
                requests.append(combined)
                by_number[number] = combined
                current = number
            elif event == "completed":
                if sealed or current != record.get("request") or not valid_schema2_completed(record, kind):
                    raise ValueError("BAD_COMPLETED")
                combined = by_number[current]
                for key, value in record.items():
                    if key not in {"schema", "event", "request"}:
                        combined[key] = value
                combined["complete"] = True
                combined["incomplete"] = False
                current = None
            elif event == "occurrences":
                if record_schema not in {3, 4} or set(record) != {"schema", "event", "seq", "request", "matches"}:
                    raise ValueError("BAD_OCCURRENCES")
                number = record.get("request")
                matches = record.get("matches")
                if number not in by_number or not isinstance(matches, list) or len(matches) > 32:
                    raise ValueError("BAD_OCCURRENCES")
                for match in matches:
                    if not isinstance(match, dict) or set(match) != {"id", "encoding", "location", "count"}:
                        raise ValueError("BAD_OCCURRENCES")
                    if match["id"] not in {"payload", "nonce"} or match["encoding"] not in {"raw", "url", "form", "double_url", "double_form", "base64", "base64_url"}:
                        raise ValueError("BAD_OCCURRENCES")
                    if not isinstance(match["location"], str) or len(match["location"]) > 128 or type(match["count"]) is not int or not 1 <= match["count"] <= 64:
                        raise ValueError("BAD_OCCURRENCES")
                by_number[number]["occurrences"].extend(matches)
                by_number[number]["_occurrence_events"] += 1
            elif event == "response_lines":
                if record_schema not in {3, 4} or set(record) != {"schema", "event", "seq", "request", "lines"}:
                    raise ValueError("BAD_RESPONSE_LINES")
                number = record.get("request")
                lines = record.get("lines")
                if number not in by_number or not isinstance(lines, list) or len(lines) > 64 or any(not hash2(line) for line in lines):
                    raise ValueError("BAD_RESPONSE_LINES")
                by_number[number]["response_lines"] = lines
                by_number[number]["_line_events"] += 1
            elif event == "binding_facts":
                if record_schema != 4 or set(record) != {"schema", "event", "seq", "request", "facts"}:
                    raise ValueError("BAD_BINDING_FACTS")
                number = record.get("request")
                facts = record.get("facts")
                if number not in by_number or not isinstance(facts, list) or len(facts) > 128:
                    raise ValueError("BAD_BINDING_FACTS")
                for fact in facts:
                    if not isinstance(fact, dict) or set(fact) != {"location", "value_sha256", "length", "alphabet", "canonical"}:
                        raise ValueError("BAD_BINDING_FACTS")
                    if not isinstance(fact["location"], str) or len(fact["location"]) > 128 or not hash2(fact["value_sha256"]):
                        raise ValueError("BAD_BINDING_FACTS")
                    if type(fact["canonical"]) is not bool:
                        raise ValueError("BAD_BINDING_FACTS")
                    if type(fact["length"]) is not int or not 0 <= fact["length"] <= 65536 or fact["alphabet"] not in {"hex", "alnum", "other"}:
                        raise ValueError("BAD_BINDING_FACTS")
                by_number[number]["binding_facts"].extend(facts)
                by_number[number]["_binding_events"] += 1
            elif event == "error":
                if set(record) != ERROR_FIELDS or not isinstance(record.get("error"), str) or type(record.get("post_seal")) is not bool:
                    raise ValueError("BAD_ERROR")
                error = True
            elif event == "seal_end":
                if sealed or current is not None or set(record) != SEAL_FIELDS:
                    raise ValueError("BAD_SEAL")
                if record.get("role") != kind or record.get("request_count") != len(requests) or record.get("config_sha256") != config_sha256:
                    raise ValueError("SEAL_COUNT")
                if record_schema in {3, 4} and any(
                    item["_occurrence_events"] != 2 or item["_line_events"] != 1
                    or record_schema == 4 and item["_binding_events"] != 2 for item in requests
                ):
                    raise ValueError("MISSING_SCHEMA_EVENTS")
                sealed = True
            elif event == "overflow":
                if set(record) != {"schema", "event", "seq"}:
                    raise ValueError("BAD_OVERFLOW")
                error = True
            else:
                raise ValueError("UNKNOWN_EVENT")
        except (ValueError, TypeError, json.JSONDecodeError):
            error = True
            event_count += 0
    if record_schema in {3, 4} and (
        not requests or any(
            item["_occurrence_events"] != 2 or item["_line_events"] != 1
            or record_schema == 4 and item["_binding_events"] != 2 for item in requests
        )
    ):
        error = True
    for item in requests:
        item.pop("_occurrence_events", None)
        item.pop("_line_events", None)
        item.pop("_binding_events", None)
    return {
        "requests": requests,
        "error": error,
        "sealed": sealed,
        "armed": bool(config_sha256),
        "request_count": len(requests),
        "event_count": event_count,
        "config_sha256": config_sha256,
    }


def parse_witness_log_details(text):
    lines = text.splitlines()
    if lines:
        try:
            first = json.loads(lines[0], object_pairs_hook=no_duplicate_pairs)
        except (ValueError, TypeError, json.JSONDecodeError):
            first = None
        if isinstance(first, dict) and first.get("schema") == 1:
            requests, error = parse_witness_log(text)
            return {"requests": requests, "error": error, "sealed": False, "armed": False, "request_count": len(requests), "event_count": len(requests) * 2, "config_sha256": ""}
    return parse_schema2_details(text, "witness")


def parse_canary_log_details(text):
    return parse_schema2_details(text, "canary")


def evidence_ack_matches(details, ack):
    if not isinstance(ack, dict) or set(ack) != ACK_FIELDS:
        return False
    return (
        ack.get("ok") is True and ack.get("sealed") is True and details.get("sealed") is True
        and ack.get("error") is False and details.get("error") is False
        and ack.get("armed") == details.get("armed")
        and ack.get("config_sha256") == details.get("config_sha256")
        and ack.get("request_count") == details.get("request_count")
        and ack.get("event_count") == details.get("event_count")
        and ack.get("error") == details.get("error")
    )


def demux_docker_log(raw, limit):
    if not isinstance(raw, bytes) or limit < 1:
        return "", True
    output = bytearray()
    offset = 0
    error = False
    while offset < len(raw):
        if len(raw) - offset < 8 or raw[offset] not in (0, 1, 2) or raw[offset + 1:offset + 4] != b"\0\0\0":
            return "", True
        length = int.from_bytes(raw[offset + 4:offset + 8], "big")
        offset += 8
        if length > len(raw) - offset:
            return "", True
        output.extend(raw[offset:offset + length])
        offset += length
        if len(output) > limit:
            error = True
            break
    try:
        text = bytes(output).decode("utf-8")
    except UnicodeDecodeError:
        return "", True
    return text, error

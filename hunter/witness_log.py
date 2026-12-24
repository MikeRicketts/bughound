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

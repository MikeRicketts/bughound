#!/usr/bin/env python3
"""Generic bounded HTTP smoke runner; target expectations come from run state."""
import hashlib
import http.client
import json
import os


def request(path, expected_status=200):
    connection = http.client.HTTPConnection("app", 8080, timeout=5)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        body = response.read(65537)
        if len(body) > 65536:
            raise RuntimeError("response too large")
        if response.status != expected_status:
            raise RuntimeError(f"unexpected status {response.status}")
        print(f"SMOKE status={response.status} sha256={hashlib.sha256(body).hexdigest()} bytes={len(body)}")
        return body
    finally:
        connection.close()


def load_config():
    raw = os.environ.get("REAL_A_SMOKE_CONFIG", "")
    if not raw or len(raw.encode("utf-8")) > 16384:
        raise ValueError("missing or oversized smoke config")
    config = json.loads(raw)
    if not isinstance(config, list) or not 1 <= len(config) <= 8:
        raise ValueError("smoke config must contain 1..8 requests")
    return config


def check_json(body, expectations):
    value = json.loads(body)
    if not isinstance(value, dict) or not isinstance(expectations, dict) or len(expectations) > 16:
        raise RuntimeError("JSON smoke shape mismatch")
    for key, expectation in expectations.items():
        if not isinstance(key, str) or not isinstance(expectation, dict) or set(expectation) not in ({"type"}, {"value"}):
            raise RuntimeError("invalid JSON smoke expectation")
        actual = value.get(key)
        if "type" in expectation:
            types = {"string": str, "boolean": bool, "number": (int, float), "object": dict, "array": list}
            expected_type = types.get(expectation["type"])
            if expected_type is None or not isinstance(actual, expected_type) or (expectation["type"] == "number" and isinstance(actual, bool)):
                raise RuntimeError("JSON type mismatch")
        elif actual != expectation["value"] or type(actual) is not type(expectation["value"]):
            raise RuntimeError("JSON value mismatch")


def main():
    for item in load_config():
        if not isinstance(item, dict) or not {"path", "status"} <= set(item):
            raise ValueError("invalid smoke request")
        if set(item) - {"path", "status", "body_sha256", "contains", "json"}:
            raise ValueError("unknown smoke expectation")
        path = item["path"]
        status = item["status"]
        if not isinstance(path, str) or not path.startswith("/") or len(path) > 512:
            raise ValueError("invalid smoke path")
        if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
            raise ValueError("invalid smoke status")
        body = request(path, status)
        if "body_sha256" in item and hashlib.sha256(body).hexdigest() != item["body_sha256"]:
            raise RuntimeError("body hash mismatch")
        if "contains" in item:
            marker = item["contains"]
            if not isinstance(marker, str) or not marker or len(marker.encode("utf-8")) > 256:
                raise ValueError("invalid smoke marker")
            if marker.encode("utf-8") not in body:
                raise RuntimeError("body marker mismatch")
        if "json" in item:
            check_json(body, item["json"])
    print("SMOKE PASSED: configured normal read-only requests")


if __name__ == "__main__":
    main()

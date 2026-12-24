#!/usr/bin/env python3
"""Validate the fixed manager response after normal real-a smoke."""
import json
import sys


def validate(raw):
    if len(raw.encode("utf-8")) > 1024 * 1024:
        raise ValueError("manager response too large")
    lines = raw.strip().splitlines()
    if not lines or lines[0] != "HTTP 200":
        raise ValueError("manager HTTP failure")
    facts = json.loads("\n".join(lines[1:]))
    if facts.get("case_id") != "real-a":
        raise ValueError("wrong case")
    for key in ("app_running", "probe_running", "witness_running", "canary_running"):
        if facts.get(key) is not True:
            raise ValueError(f"target not running: {key}")
    if facts.get("canary_requests") != []:
        raise ValueError("unexpected canary request")
    if facts.get("witness_log_error") is not False or facts.get("canary_log_error") is not False:
        raise ValueError("evidence log error")
    if facts.get("ttl_seconds") != 3600:
        raise ValueError("wrong target lifetime")
    return facts


if __name__ == "__main__":
    validate(sys.stdin.read(1024 * 1024 + 1))
    print("PASS: manager confirms running real-a targets, clean logs and empty canary")

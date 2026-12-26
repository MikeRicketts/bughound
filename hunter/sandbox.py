#!/usr/bin/env python3
"""Verifier's fixed-request manager client."""
import http.client
import json
from pathlib import Path
import sys


def request_manager(payload, timeout=15):
    connection = http.client.HTTPConnection("manager", 8080, timeout=timeout)
    try:
        connection.request("POST", "/request", json.dumps(payload), {
            "Content-Type": "application/json",
            "X-Bughunter-Verifier": Path("/run/bughunter-auth/token").read_text(encoding="utf-8").strip(),
        })
        response = connection.getresponse()
        content = response.read(1024 * 1024 + 1)
        if len(content) > 1024 * 1024:
            raise ValueError("MANAGER_RESPONSE_TOO_LARGE")
        return response.status, content.decode("utf-8", "replace")
    finally:
        connection.close()


def main():
    if len(sys.argv) != 3 or sys.argv[1] != "--request":
        print("usage: sandbox.py --request '<fixed-json-request>'", file=sys.stderr)
        return 64
    try:
        payload = json.loads(sys.argv[2])
        status, body = request_manager(payload, timeout=90)
    except Exception as error:
        print(f"CLIENT_ERROR: {type(error).__name__}: {error}")
        return 1
    print(f"HTTP {status}")
    print(body)
    return 0 if status == 200 else 1


if __name__ == "__main__":
    raise SystemExit(main())

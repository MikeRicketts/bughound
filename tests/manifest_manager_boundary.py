import hashlib
from pathlib import Path
import sys

sys.path.insert(0, "/opt/bughunter/hunter")
from proof_manifest import canonical
from sandbox import request_manager

FROZEN = Path("/var/lib/bughunter/frozen")
created = []


def bundle(method="GET"):
    return {
        "schema": 2,
        "executor": "python-single-get-query-v1",
        "proof_family": "path-traversal-a",
        "script": "print('manager-only')\n",
        "payload": "../bughunter-private/secret.txt",
        "manifest": {
            "payload_selector": {"step": 0, "query": 0},
            "steps": [{
                "method": method,
                "route": "/download",
                "query": [{"name": "file"}],
                "headers": [],
                "body": "",
                "response_status": 200,
            }],
        },
    }


def install(value):
    raw = canonical(value)
    digest = hashlib.sha256(raw).hexdigest()
    json_path = FROZEN / f"{digest}.json"
    script_path = FROZEN / f"{digest}.py"
    for path in (json_path, script_path):
        path.unlink(missing_ok=True)
    json_path.write_bytes(raw)
    script = value.get("script", "")
    script_path.write_bytes(script.encode() if isinstance(script, str) else b"")
    created.extend((json_path, script_path))
    return digest


def run(case_id, digest, value):
    script = value.get("script", "")
    return request_manager({
        "action": "run_proof",
        "case_id": case_id,
        "script": script if isinstance(script, str) else "",
        "sha256": digest,
        "payload": value.get("payload", ""),
        "mode": "draft",
        "stop_witness": False,
    })


try:
    invalid = bundle("POST")
    invalid_id = install(invalid)
    status, body = request_manager({"action": "reset", "case_id": "path-traversal-a-vulnerable", "secret": "1" * 64}, timeout=30)
    assert status == 200, (status, body)
    status, body = run("path-traversal-a-vulnerable", invalid_id, invalid)
    assert status == 400 and "FROZEN_CONTENT_MISMATCH" in body, (status, body)
    print("PASS: manager independently rejects a canonical invalid schema-two pair")

    wrong_family = bundle()
    wrong_id = install(wrong_family)
    status, body = request_manager({"action": "reset", "case_id": "idor-a-vulnerable", "secret": "2" * 64}, timeout=30)
    assert status == 200, (status, body)
    status, body = run("idor-a-vulnerable", wrong_id, wrong_family)
    assert status == 400 and "FROZEN_CONTENT_MISMATCH" in body, (status, body)
    print("PASS: manager independently rejects an unrelated proof family")

    malformed = {}
    malformed_id = install(malformed)
    status, body = run("hello-world-a", malformed_id, malformed)
    assert status == 400 and "FROZEN_CONTENT_MISMATCH" in body, (status, body)
    print("PASS: manager rejects a canonical malformed frozen bundle without an internal error")

    for request in ({"action": [], "case_id": "hello-world-a"}, {"action": "check", "case_id": []}):
        status, body = request_manager(request)
        assert status == 400 and "BAD_REQUEST" in body, (status, body)
    print("PASS: manager rejects non-string action and case identifiers")

    for field in ("sha256", "mode"):
        request = {
            "action": "run_proof", "case_id": "path-traversal-a-vulnerable",
            "script": wrong_family["script"], "sha256": wrong_id,
            "payload": wrong_family["payload"], "mode": "draft", "stop_witness": False,
        }
        request[field] = []
        status, body = request_manager(request)
        assert status == 400 and "BAD_PROOF" in body, (status, body)
    print("PASS: manager rejects non-string proof hashes and modes")
finally:
    for path in created:
        path.unlink(missing_ok=True)
    request_manager({"action": "reset", "case_id": "hello-world-a"}, timeout=30)

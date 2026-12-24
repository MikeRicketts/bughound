import secrets
import sys

sys.path.insert(0, "/opt/bughunter/hunter")
from sandbox import request_manager

freeze_id = sys.argv[1]
script = open(f"/var/lib/bughunter/frozen/{freeze_id}.py").read()
try:
    for index in range(50):
        status, body = request_manager({
            "action": "reset", "case_id": "path-traversal-a-vulnerable", "secret": secrets.token_hex(32),
        }, timeout=30)
        assert status == 200, (index, status, body)
        status, body = request_manager({
            "action": "run_proof", "case_id": "path-traversal-a-vulnerable",
            "script": script, "sha256": freeze_id,
            "payload": "../bughunter-private/secret.txt", "route": "/download",
            "payload_field": "file", "mode": "attack", "stop_witness": False,
        }, timeout=90)
        assert status == 200, (index, status, body)
    print("PASS: 50 immediate reset/arm cycles completed without readiness failures")
finally:
    request_manager({"action": "reset", "case_id": "hello-world-a"}, timeout=30)

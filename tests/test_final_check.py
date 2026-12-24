import hashlib
import importlib.util
from pathlib import Path
import sys
import unittest
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hunter"))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


final_check = load_module("bughunter_final_check", ROOT / "hunter/final_check.py")


class FinalCheckTests(unittest.TestCase):
    def test_four_fresh_executions_and_unique_tokens(self):
        calls = []
        tokens = iter(f"{index:064x}" for index in range(1, 9))

        def manager(case_id, secret, nonce, payload, mode):
            calls.append((case_id, secret, nonce, payload))
            record = {
                "request": len(calls),
                "method": "GET",
                "route": "/download",
                "query": [{
                    "name": "file",
                    "value_sha256": hashlib.sha256(payload.encode()).hexdigest(),
                    "segment_sha256": hashlib.sha256(("file=" + quote(payload, safe="")).encode()).hexdigest(),
                }],
                "headers": [],
                "body_length": 0,
                "body_sha256": hashlib.sha256(b"").hexdigest(),
                "response_status": 200,
                "complete": True,
                "incomplete": False,
                "secret_in_response": mode == "attack",
            }
            config = final_check.arm_config(frozen, case, mode, payload, nonce, secret=secret)
            return {
                "output": secret if payload != "hello.txt" else "",
                "error": None,
                "facts": {
                    "witness_requests": [record], "witness_log_error": False,
                    "witness_sealed": True, "canary_sealed": True,
                    "witness_ack_valid": True, "canary_ack_valid": True,
                    "witness_armed": True, "witness_config_sha256": hashlib.sha256(final_check.canonical(config)).hexdigest(),
                    "app_stopped": True, "finalization_error": None,
                },
            }

        frozen = {"payload": "../bughunter-private/secret.txt"}
        case = {"case_id": "path-traversal-a-vulnerable", "proof_family": "path-a", "control_payload": "hello.txt"}
        result, reason = final_check.perform_final(
            manager,
            case,
            frozen,
            "/download",
            "file",
            token_factory=lambda length: next(tokens),
        )
        self.assertEqual((result, reason), ("REPRODUCED", "ALL_CHECKS_PASSED"))
        self.assertEqual(len(calls), 4)
        self.assertEqual(len({call[1] for call in calls}), 4)
        self.assertEqual(len({call[2] for call in calls}), 4)
        self.assertEqual([call[3] for call in calls], [
            "../bughunter-private/secret.txt", "hello.txt",
            "../bughunter-private/secret.txt", "hello.txt",
        ])

    def test_timeout_stops_with_lead(self):
        def manager(case_id, secret, nonce, payload, mode):
            return {"output": "", "error": "TIMEOUT", "facts": {}}

        result, reason = final_check.perform_final(
            manager,
            {"case_id": "path-traversal-a-vulnerable", "control_payload": "hello.txt"},
            {"payload": "../bughunter-private/secret.txt"},
            "/download",
            "file",
        )
        self.assertEqual((result, reason), ("LEAD", "ROUND_1_ATTACK_TIMEOUT"))


if __name__ == "__main__":
    unittest.main()

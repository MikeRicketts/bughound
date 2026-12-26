#!/usr/bin/env python3
"""Immutable proof bundles, separate drafts, and fail-closed final verdicts."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from draft_budget import BudgetStateError, DraftBudget, DraftLimitError
from final_check import perform_final
from sandbox import request_manager
from verdict import OUTPUT_TYPES
from proof_manifest import canonical, manifest_details, parse_json, validate_bundle, validate_frozen

FROZEN = Path("/var/lib/bughunter/frozen")
SECRET_PATH = Path("/run/bughunter/verifier-secret")
REGISTRY = json.loads(Path("/opt/bughunter/cases.json").read_text(encoding="utf-8"))
CASES = REGISTRY["cases"]
SOURCE_ROOT = Path("/opt/bughunter/case-sources")
os.umask(0o077)
SECRET_PATH.write_text(os.environ["FAKE_VERIFIER_SECRET"], encoding="utf-8")
FREEZE_LOCK = threading.Lock()
OPERATION_LOCK = threading.Lock()
CITATION_FAILURES = {}
DRAFT_BUDGET = DraftBudget(FROZEN / "draft-budget.json")


class FrozenError(Exception):
    pass


def load_frozen(freeze_id, case=None):
    if not isinstance(freeze_id, str) or not re.fullmatch(r"[a-f0-9]{64}", freeze_id):
        raise FrozenError("FROZEN_NOT_FOUND")
    try:
        raw = (FROZEN / f"{freeze_id}.json").read_bytes()
        script_content = (FROZEN / f"{freeze_id}.py").read_bytes()
        expected_family = case.get("proof_family") if case is not None else None
        return validate_frozen(raw, script_content, freeze_id, expected_family, case=case)
    except (OSError, ValueError) as error:
        raise FrozenError("FROZEN_CONTENT_MISMATCH") from error


def manager_proof_request(bundle, freeze_id, case_id, payload, mode, stop_witness, attacker=None):
    request = {
        "action": "run_proof",
        "case_id": case_id,
        "script": bundle["script"],
        "sha256": freeze_id,
        "payload": payload,
        "mode": mode,
        "stop_witness": stop_witness,
    }
    if bundle.get("schema") != 2:
        request["route"] = bundle["route"]
        request["payload_field"] = bundle["payload_field"]
    if bundle.get("executor") == "python-auth-sequence-v1":
        request["attacker"] = attacker
    return request


def proof_credentials(case):
    return {
        "attacker": {"username": case["auth"]["attacker_username"], "password": secrets.token_hex(16)},
        "victim": {"username": case["auth"]["victim_username"], "password": secrets.token_hex(16)},
    }


def citation_problem(trace, case):
    source = case.get("source")
    if not source or not isinstance(trace, list) or not 1 <= len(trace) <= 20:
        return "invalid trace"
    root = (SOURCE_ROOT / source).resolve()
    for citation in trace:
        if not isinstance(citation, dict) or set(citation) != {"file", "line", "code"}:
            return "invalid citation"
        name = citation["file"]
        line = citation["line"]
        code = citation["code"]
        if not isinstance(name, str) or type(line) is not int or line < 1 or not isinstance(code, str):
            return "invalid citation"
        relative = Path(name)
        if relative.is_absolute() or any(part in {"", ".", "..", ".git"} for part in relative.parts):
            return name
        candidate = root / relative
        current = root
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                return name
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(root)
            data = resolved.read_bytes()
        except (OSError, ValueError):
            return name
        if len(data) > 1024 * 1024:
            return name
        lines = data.decode("utf-8", "replace").splitlines()
        if line > len(lines) or lines[line - 1] != code:
            return f"{name}:{line}"
    return None


EFFECT_TYPES = {"ssrf", "command_injection", "data_change"}


def draft_effect(case_id, bug_type):
    """What a draft did that its reply does not show. Never a verdict. None if it is unknown."""
    status, body = request_manager({"action": "check", "case_id": case_id}, timeout=15)
    if status != 200:
        return None
    facts = json.loads(body)
    if bug_type == "ssrf":
        return None if facts.get("canary_log_error") else bool(facts.get("canary_requests"))
    if bug_type == "command_injection":
        return None if facts.get("proof_file_error") else facts.get("proof_file_exists")
    return facts.get("data_changed")


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, payload):
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 1024 * 1024:
            raise ValueError("invalid request size")
        value = parse_json(self.rfile.read(length))
        if not isinstance(value, dict):
            raise ValueError("request must be an object")
        return value

    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, {"status": "ok"})
        else:
            self.send_json(404, {"error": "NOT_FOUND"})

    def do_POST(self):
        try:
            if self.path == "/replace":
                self.send_json(405, {"error": "FROZEN_IMMUTABLE"})
                return
            request = self.body()
            if self.path == "/freeze":
                self.freeze(request)
            elif self.path == "/run":
                self.run(request)
            elif self.path == "/final":
                self.final(request)
            elif self.path == "/logs":
                self.logs(request)
            else:
                self.send_json(404, {"error": "NOT_FOUND"})
        except FrozenError as error:
            self.send_json(409, {"error": str(error)})
        except DraftLimitError as error:
            self.send_json(429, {"error": str(error)})
        except BudgetStateError:
            self.send_json(502, {"error": "BUDGET_STATE_ERROR"})
        except (ValueError, json.JSONDecodeError) as error:
            self.send_json(400, {"error": "BAD_REQUEST", "detail": str(error)[:1024]})
        except Exception as error:
            print(f"verifier error: {type(error).__name__}: {error}", flush=True)
            self.send_json(502, {"error": "VERIFIER_ERROR"})

    def freeze(self, request):
        case = None
        if set(request) == {"script"}:
            bundle = {"script": request["script"], "payload": "", "route": "/", "payload_field": ""}
        elif set(request) == {"script", "payload", "route", "payload_field"}:
            bundle = {key: request[key] for key in ("script", "payload", "route", "payload_field")}
        elif set(request) in (
            {"schema", "executor", "case_id", "script", "payload", "manifest"},
            {"schema", "executor", "case_id", "script", "payload", "manifest", "policy_sha256"},
        ):
            if not isinstance(request["case_id"], str):
                raise ValueError("BAD_REQUEST")
            case = CASES.get(request["case_id"])
            if case is None:
                raise ValueError("UNKNOWN_CASE")
            keys = {"schema", "executor", "script", "payload", "manifest"}
            if "policy_sha256" in request:
                keys.add("policy_sha256")
            bundle = {key: request[key] for key in keys}
            bundle["proof_family"] = case["proof_family"]
        else:
            raise ValueError("BAD_REQUEST")
        validate_bundle(bundle, bundle.get("proof_family"), case=case)
        content = canonical(bundle)
        freeze_id = hashlib.sha256(content).hexdigest()
        script_content = bundle["script"].encode("utf-8")
        with FREEZE_LOCK:
            json_path = FROZEN / f"{freeze_id}.json"
            script_path = FROZEN / f"{freeze_id}.py"
            if json_path.exists() or script_path.exists():
                if not json_path.exists() or not script_path.exists() or json_path.read_bytes() != content or script_path.read_bytes() != script_content:
                    self.send_json(409, {"error": "FROZEN_HASH_COLLISION"})
                    return
            else:
                json_temp = FROZEN / f".{freeze_id}.{os.getpid()}.json.tmp"
                script_temp = FROZEN / f".{freeze_id}.{os.getpid()}.py.tmp"
                try:
                    with json_temp.open("xb") as output:
                        output.write(content)
                    with script_temp.open("xb") as output:
                        output.write(script_content)
                    json_temp.chmod(0o444)
                    script_temp.chmod(0o444)
                    json_temp.replace(json_path)
                    script_temp.replace(script_path)
                finally:
                    json_temp.unlink(missing_ok=True)
                    script_temp.unlink(missing_ok=True)
        self.send_json(200, {"freeze_id": freeze_id, "sha256": freeze_id})

    def run(self, request):
        if set(request) == {"freeze_id"}:
            case_id = "hello-world-a"
            hypothesis_id = request["freeze_id"]
        elif set(request) == {"freeze_id", "case_id"}:
            case_id = request["case_id"]
            hypothesis_id = request["freeze_id"]
        elif set(request) == {"freeze_id", "case_id", "hypothesis_id"}:
            case_id = request["case_id"]
            hypothesis_id = request["hypothesis_id"]
        else:
            raise ValueError("BAD_REQUEST")
        if not isinstance(case_id, str):
            raise ValueError("BAD_REQUEST")
        if case_id not in CASES:
            self.send_json(400, {"error": "UNKNOWN_CASE"})
            return
        freeze_id = request["freeze_id"]
        case = CASES[case_id]
        bundle = load_frozen(freeze_id, case)
        with OPERATION_LOCK:
            usage = DRAFT_BUDGET.consume(hypothesis_id)
            round_auth = proof_credentials(case) if case.get("auth") else None
            if case["bug_type"] != "none":
                reset_request = {"action": "reset", "case_id": case_id, "secret": secrets.token_hex(32)}
                if round_auth is not None:
                    reset_request["credentials"] = round_auth
                status, body = request_manager(reset_request, timeout=90)
                if status != 200:
                    self.send_json(502, {"error": "PREPARE_FAILED"})
                    return
            payload = bundle["payload"].replace("{nonce}", secrets.token_hex(32))
            status, body = request_manager(
                manager_proof_request(
                    bundle, freeze_id, case_id, payload, "draft", False,
                    round_auth["attacker"] if round_auth is not None else None,
                ),
                timeout=case["proof_timeout_seconds"] + 20,
            )
            effect = draft_effect(case_id, case["bug_type"]) if status == 200 and case["bug_type"] in EFFECT_TYPES else None
        if status == 504:
            self.send_json(504, {"error": "TIMEOUT"})
        elif status != 200:
            self.send_json(502, {"error": "RUN_FAILED", "detail": body[:4096]})
        else:
            result = json.loads(body)
            self.send_json(200, {
                "sha256": freeze_id,
                "output": result.get("output", ""),
                "effect": effect,
                "hypothesis_drafts": usage["hypothesis"],
                "hunt_drafts": usage["hunt"],
            })

    def logs(self, request):
        """What the app printed during the last draft. The manager removes planted values."""
        if set(request) != {"case_id"} or not isinstance(request["case_id"], str):
            raise ValueError("BAD_REQUEST")
        if request["case_id"] not in CASES:
            self.send_json(400, {"error": "UNKNOWN_CASE"})
            return
        # Never wait: this lock is held for the whole of a final check.
        if not OPERATION_LOCK.acquire(blocking=False):
            self.send_json(409, {"error": "PROOF_RUNNING"})
            return
        try:
            status, body = request_manager({"action": "logs", "case_id": request["case_id"]}, timeout=15)
        finally:
            OPERATION_LOCK.release()
        if status == 200:
            self.send_json(200, json.loads(body))
        else:
            known = next((code for code in ("CASE_NOT_ACTIVE", "FINAL_IN_PROGRESS") if code in body), "LOGS_FAILED")
            self.send_json(409, {"error": known})

    def final(self, request):
        if set(request) != {"freeze_id", "case_id", "trace"}:
            raise ValueError("BAD_REQUEST")
        case_id = request["case_id"]
        if not isinstance(case_id, str):
            raise ValueError("BAD_REQUEST")
        if case_id not in CASES:
            self.send_json(400, {"error": "UNKNOWN_CASE"})
            return
        case = dict(CASES[case_id])
        case["case_id"] = case_id
        try:
            bundle = load_frozen(request["freeze_id"], case)
        except FrozenError:
            self.send_json(200, {"verdict": "LEAD", "reason": "FROZEN_CONTENT_MISMATCH"})
            return
        problem = citation_problem(request["trace"], case)
        key = (request["freeze_id"], case_id)
        if problem:
            with FREEZE_LOCK:
                CITATION_FAILURES[key] = CITATION_FAILURES.get(key, 0) + 1
                failures = CITATION_FAILURES[key]
            if failures == 1:
                self.send_json(409, {"error": "BAD_CITATION", "detail": problem})
            else:
                self.send_json(200, {"verdict": "LEAD", "reason": "BAD_CITATION"})
            return
        if case["bug_type"] not in OUTPUT_TYPES | EFFECT_TYPES:
            self.send_json(200, {"verdict": "LEAD", "reason": "UNSUPPORTED_CASE"})
            return

        def execute(execution_case, secret, nonce, payload, mode, round_auth=None):
            reset_request = {"action": "reset", "case_id": execution_case, "secret": secret}
            if round_auth is not None:
                reset_request["credentials"] = round_auth
            status, body = request_manager(reset_request, timeout=90)
            if status != 200:
                return {"output": "", "error": "PREPARE_FAILED", "facts": {}}
            status, body = request_manager(
                manager_proof_request(
                    bundle, request["freeze_id"], execution_case, payload, mode, True,
                    round_auth["attacker"] if round_auth is not None else None,
                ),
                timeout=case["proof_timeout_seconds"] + 20,
            )
            error = None
            output = ""
            if status == 504:
                error = "TIMEOUT"
            elif status != 200:
                error = "CRASH" if status == 400 and "PROBE_ERROR" in body else "RUN_FAILED"
            else:
                output = json.loads(body).get("output", "")
            if error == "RUN_FAILED":
                return {"output": "", "error": error, "facts": {}}
            check_status, check_body = request_manager({"action": "check", "case_id": execution_case}, timeout=15)
            if check_status != 200:
                return {"output": "", "error": "FACTS_FAILED", "facts": {}}
            facts = json.loads(check_body)
            if facts.get("witness_running") is not False and error is None:
                error = "WITNESS_NOT_STOPPED"
            return {"output": output, "error": error, "facts": facts}

        if bundle.get("schema") == 2:
            route, field = manifest_details(bundle, case=case)
        else:
            route, field = bundle["route"], bundle["payload_field"]
        with OPERATION_LOCK:
            state, reason = perform_final(execute, case, bundle, route, field)
        self.send_json(200, {"verdict": state, "reason": reason})

    def log_message(self, format_string, *args):
        print(format_string % args, flush=True)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


Server(("0.0.0.0", 8080), Handler).serve_forever()

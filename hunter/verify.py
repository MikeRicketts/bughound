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


def canonical(bundle):
    return json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def valid_route(route):
    return isinstance(route, str) and route.startswith("/") and "?" not in route and "#" not in route and len(route) <= 2048


def valid_field(field, legacy=False):
    if legacy and field == "":
        return True
    return isinstance(field, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", field) is not None


def validate_bundle(bundle):
    if set(bundle) != {"script", "payload", "route", "payload_field"}:
        raise ValueError("BAD_REQUEST")
    if not isinstance(bundle["script"], str) or len(bundle["script"].encode("utf-8")) > 65536:
        raise ValueError("SCRIPT_TOO_LARGE")
    if not isinstance(bundle["payload"], str) or len(bundle["payload"].encode("utf-8")) > 65536:
        raise ValueError("BAD_REQUEST")
    if not valid_route(bundle["route"]) or not valid_field(bundle["payload_field"], bundle["route"] == "/"):
        raise ValueError("BAD_REQUEST")


def load_frozen(freeze_id):
    if not re.fullmatch(r"[a-f0-9]{64}", freeze_id):
        raise FrozenError("FROZEN_NOT_FOUND")
    try:
        raw = (FROZEN / f"{freeze_id}.json").read_bytes()
        bundle = json.loads(raw)
        if not isinstance(bundle, dict):
            raise FrozenError("FROZEN_CONTENT_MISMATCH")
        validate_bundle(bundle)
        content = canonical(bundle)
        if raw != content or hashlib.sha256(content).hexdigest() != freeze_id:
            raise FrozenError("FROZEN_CONTENT_MISMATCH")
        if (FROZEN / f"{freeze_id}.py").read_bytes() != bundle["script"].encode("utf-8"):
            raise FrozenError("FROZEN_CONTENT_MISMATCH")
        return bundle
    except (OSError, json.JSONDecodeError, ValueError) as error:
        raise FrozenError("FROZEN_CONTENT_MISMATCH") from error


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
        value = json.loads(self.rfile.read(length))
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
        if set(request) == {"script"}:
            bundle = {"script": request["script"], "payload": "", "route": "/", "payload_field": ""}
        elif set(request) == {"script", "payload", "route", "payload_field"}:
            bundle = {key: request[key] for key in ("script", "payload", "route", "payload_field")}
        else:
            raise ValueError("BAD_REQUEST")
        validate_bundle(bundle)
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
        if case_id not in CASES:
            self.send_json(400, {"error": "UNKNOWN_CASE"})
            return
        freeze_id = request["freeze_id"]
        bundle = load_frozen(freeze_id)
        case = CASES[case_id]
        with OPERATION_LOCK:
            usage = DRAFT_BUDGET.consume(hypothesis_id)
            if case["bug_type"] != "none":
                status, body = request_manager({"action": "reset", "case_id": case_id, "secret": secrets.token_hex(32)}, timeout=30)
                if status != 200:
                    self.send_json(502, {"error": "PREPARE_FAILED"})
                    return
            payload = bundle["payload"].replace("{nonce}", secrets.token_hex(32))
            status, body = request_manager({
                "action": "run_proof",
                "case_id": case_id,
                "script": bundle["script"],
                "sha256": freeze_id,
                "payload": payload,
                "route": bundle["route"],
                "payload_field": bundle["payload_field"],
                "mode": "draft",
                "stop_witness": False,
            }, timeout=case["proof_timeout_seconds"] + 20)
        if status == 504:
            self.send_json(504, {"error": "TIMEOUT"})
        elif status != 200:
            self.send_json(502, {"error": "RUN_FAILED", "detail": body[:4096]})
        else:
            result = json.loads(body)
            self.send_json(200, {
                "sha256": freeze_id,
                "output": result.get("output", ""),
                "hypothesis_drafts": usage["hypothesis"],
                "hunt_drafts": usage["hunt"],
            })

    def final(self, request):
        if set(request) != {"freeze_id", "case_id", "trace"}:
            raise ValueError("BAD_REQUEST")
        case_id = request["case_id"]
        if case_id not in CASES:
            self.send_json(400, {"error": "UNKNOWN_CASE"})
            return
        try:
            bundle = load_frozen(request["freeze_id"])
        except FrozenError:
            self.send_json(200, {"verdict": "LEAD", "reason": "FROZEN_CONTENT_MISMATCH"})
            return
        case = dict(CASES[case_id])
        case["case_id"] = case_id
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
        if case["bug_type"] not in {"path_traversal", "idor", "ssrf", "command_injection"}:
            self.send_json(200, {"verdict": "LEAD", "reason": "UNSUPPORTED_CASE"})
            return

        def execute(execution_case, secret, nonce, payload, mode):
            status, body = request_manager({"action": "reset", "case_id": execution_case, "secret": secret}, timeout=30)
            if status != 200:
                return {"output": "", "error": "PREPARE_FAILED", "facts": {}}
            status, body = request_manager({
                "action": "run_proof",
                "case_id": execution_case,
                "script": bundle["script"],
                "sha256": request["freeze_id"],
                "payload": payload,
                "route": bundle["route"],
                "payload_field": bundle["payload_field"],
                "mode": mode,
                "stop_witness": True,
            }, timeout=case["proof_timeout_seconds"] + 20)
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

        with OPERATION_LOCK:
            state, reason = perform_final(execute, case, bundle, bundle["route"], bundle["payload_field"])
        self.send_json(200, {"verdict": state, "reason": reason})

    def log_message(self, format_string, *args):
        print(format_string % args, flush=True)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


Server(("0.0.0.0", 8080), Handler).serve_forever()

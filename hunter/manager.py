#!/usr/bin/env python3
"""Fixed-request target manager. Docker API access stays in this container."""
from datetime import datetime
import hashlib
import http.client
import json
import os
import re
import secrets
from pathlib import Path
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote

from witness_log import parse_witness_log

API_VERSION = "v1.57"
REGISTRY = json.loads(Path("/opt/bughunter/cases.json").read_text(encoding="utf-8"))
CASES = REGISTRY["cases"]
CASE_ID = REGISTRY["approved_case"]
CASE = CASES[CASE_ID]
IMAGES = {}
NAMES = {}
TTL_SECONDS = 3600
PROBE_TIMEOUT_SECONDS = 2.0
TARGET_RUNTIME = os.environ.get("TARGET_RUNTIME", "runc")
AUTH_TOKEN_PATH = Path("/run/bughunter-auth/token")
FROZEN_DIR = "/var/lib/bughunter/frozen"
PROOF_NONCE = None


def select_images_and_names():
    global IMAGES, NAMES, PROBE_TIMEOUT_SECONDS
    IMAGES = {
        "app": CASE["app_image"],
        "probe": "bughunter/probe:1.0.0",
        "witness": "bughunter/witness:1.0.0",
        "canary": "bughunter/canary:1.0.0",
    }
    NAMES = {role: f"bughunter-{CASE_ID}-{role}" for role in IMAGES}
    PROBE_TIMEOUT_SECONDS = float(CASE["proof_timeout_seconds"])


select_images_and_names()


def finished_payload_matches(template, payload):
    if template == payload:
        return True
    parts = template.split("{nonce}")
    if len(parts) == 1:
        return False
    pattern = r"([a-f0-9]{64})".join(re.escape(part) for part in parts)
    match = re.fullmatch(pattern, payload)
    return bool(match and len(set(match.groups())) == 1)


def finished_payload_nonce(template, payload):
    parts = template.split("{nonce}")
    if len(parts) == 1:
        return None
    pattern = r"([a-f0-9]{64})".join(re.escape(part) for part in parts)
    match = re.fullmatch(pattern, payload)
    if not match or len(set(match.groups())) != 1:
        return None
    return match.group(1)


def create_manager_token():
    token = secrets.token_hex(32)
    temporary = AUTH_TOKEN_PATH.with_name(f".{os.getpid()}.tmp")
    temporary.write_text(token, encoding="utf-8")
    temporary.chmod(0o644)  # Verifier UID 10001 reads through its read-only mount.
    temporary.replace(AUTH_TOKEN_PATH)
    return token


MANAGER_TOKEN = create_manager_token()


class DockerError(Exception):
    def __init__(self, status, body):
        self.status = status
        self.body = body.decode("utf-8", "replace")[:4096]
        super().__init__(f"Docker HTTP {status}: {self.body}")


class ProofTimeout(Exception):
    pass


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, timeout):
        super().__init__("localhost", timeout=timeout)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/var/run/docker.sock")


class Docker:
    def request(self, method, path, body=None, timeout=10):
        connection = UnixConnection(timeout)
        try:
            data = json.dumps(body) if body is not None else None
            headers = {"Content-Type": "application/json"}
            connection.request(method, f"/{API_VERSION}{path}", data, headers)
            response = connection.getresponse()
            content = response.read(1024 * 1024)
            if response.status >= 400:
                raise DockerError(response.status, content)
            return content
        finally:
            connection.close()

    def inspect(self, name):
        try:
            return json.loads(self.request("GET", f"/containers/{quote(name)}/json"))
        except DockerError as error:
            if error.status == 404:
                return None
            raise

    def remove(self, name):
        try:
            self.request("DELETE", f"/containers/{quote(name)}?force=true&v=true")
        except DockerError as error:
            if error.status != 404:
                raise

    def start_existing(self, name):
        state = self.inspect(name)
        if state is not None and not state["State"]["Running"]:
            self.request("POST", f"/containers/{quote(name)}/start", {})
        return state is not None

    def create(self, role, started):
        name = NAMES[role]
        network = {
            "app": "bughunter_target_a_app",
            "probe": "bughunter_target_a_probe",
            "witness": "bughunter_target_a_app",
            "canary": "bughunter_target_a_canary",
        }[role]
        address = {
            "app": "172.31.10.2",
            "probe": "172.31.12.3",
            "witness": "172.31.10.4",
            "canary": "172.31.11.3",
        }[role]
        host_config = {
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "ReadonlyRootfs": True,
            "Privileged": False,
            "NetworkMode": network,
            "RestartPolicy": {"Name": "no"},
            "Init": True,
            "NanoCPUs": 500000000,
            "Memory": 268435456,
            "PidsLimit": 64,
            "Tmpfs": {"/tmp": "rw,noexec,nosuid,size=67108864"},
            "Dns": ["127.0.0.1"],
            "ExtraHosts": {
                "app": ["canary:172.31.11.3"],
                "probe": ["app:172.31.12.2"],
                "witness": [],
                "canary": [],
            }[role],
            "PublishAllPorts": False,
            "PortBindings": {},
            "Runtime": TARGET_RUNTIME,
            "LogConfig": {"Type": "json-file", "Config": {"max-size": "4m", "max-file": "2"}},
        }
        if role == "probe":
            host_config["Mounts"] = [{
                "Type": "volume", "Source": "bughunter_proof_store",
                "Target": FROZEN_DIR, "ReadOnly": True,
            }]
        endpoint = {"IPAMConfig": {"IPv4Address": address}, "Aliases": [role]}
        body = {
            "Image": IMAGES[role],
            "User": "10001:10001",
            "Env": ["PYTHONDONTWRITEBYTECODE=1"],
            "Labels": {
                "bughunter.ttl-seconds": str(TTL_SECONDS),
                "bughunter.started-at": str(started),
                "bughunter.case-id": CASE_ID,
            },
            "ExposedPorts": {"8080/tcp": {}},
            "HostConfig": host_config,
            "NetworkingConfig": {"EndpointsConfig": {network: endpoint}},
        }
        self.request("POST", f"/containers/create?name={quote(name)}", body)
        if role == "app":
            self.request("POST", "/networks/bughunter_target_a_canary/connect", {
                "Container": name,
                "EndpointConfig": {"IPAMConfig": {"IPv4Address": "172.31.11.2"}, "Aliases": ["app"]},
            })
        elif role == "witness":
            self.request("POST", "/networks/bughunter_target_a_probe/connect", {
                "Container": name,
                "EndpointConfig": {"IPAMConfig": {"IPv4Address": "172.31.12.2"}, "Aliases": ["app"]},
            })
        self.request("POST", f"/containers/{quote(name)}/start", {})

    def wait_app_ready(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            state = self.inspect(NAMES["app"])
            if state is None or not state["State"]["Running"]:
                raise ValueError("TARGET_NOT_READY")
            health = state["State"].get("Health")
            if health is None or health.get("Status") == "healthy":
                return
            if health.get("Status") == "unhealthy":
                raise ValueError("TARGET_NOT_READY")
            time.sleep(0.1)
        raise ValueError("TARGET_NOT_READY")

    def exec_with_input(self, name, command, input_data, timeout=10):
        body = self.request("POST", f"/containers/{quote(name)}/exec", {
            "AttachStdout": True,
            "AttachStderr": True,
            "AttachStdin": True,
            "OpenStdin": True,
            "StdinOnce": True,
            "Tty": False,
            "Cmd": command,
            "WorkingDir": "/tmp",
        })
        exec_id = json.loads(body)["Id"]
        payload = json.dumps({"Detach": False, "Tty": False}).encode("utf-8")
        request = (
            f"POST /{API_VERSION}/exec/{exec_id}/start HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            "Connection: Upgrade\r\n"
            "Upgrade: tcp\r\n\r\n"
        ).encode("ascii") + payload
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect("/var/run/docker.sock")
            sock.sendall(request)
            received = b""
            while b"\r\n\r\n" not in received:
                chunk = sock.recv(4096)
                if not chunk or len(received) > 16384:
                    raise ValueError("SEED_FAILED")
                received += chunk
            headers, output = received.split(b"\r\n\r\n", 1)
            status = int(headers.split(b" ", 2)[1])
            if status != 101:
                raise ValueError("SEED_FAILED")
            sock.sendall(input_data)
            sock.shutdown(socket.SHUT_WR)
            while len(output) <= 65536:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                output += chunk
            result = json.loads(self.request("GET", f"/exec/{exec_id}/json"))
            if result.get("ExitCode") != 0:
                raise ValueError("SEED_FAILED")
            return self.demux(output)
        except (OSError, KeyError, IndexError, json.JSONDecodeError) as error:
            raise ValueError("SEED_FAILED") from error
        finally:
            sock.close()

    def seed(self, secret):
        if not re.fullmatch(r"[a-f0-9]{64}", secret):
            raise ValueError("BAD_SECRET")
        program = CASE.get("seed_program")
        if not program:
            raise ValueError("SEED_FAILED")
        input_data = json.dumps({"secret": secret}, separators=(",", ":")).encode("utf-8")
        self.exec_with_input(NAMES["app"], ["python3", program], input_data)

    def start(self, secret=None):
        global PROOF_NONCE
        PROOF_NONCE = None
        started = int(time.time())
        try:
            if CASE["bug_type"] != "none":
                if self.inspect(NAMES["app"]) is not None:
                    raise ValueError("TARGET_ALREADY_RUNNING")
                self.create("app", started)
                self.wait_app_ready()
                self.seed(secret or "")
                for role in ("canary", "witness", "probe"):
                    self.create(role, started)
            else:
                for role in ("app", "canary", "witness", "probe"):
                    if not self.start_existing(NAMES[role]):
                        self.create(role, started)
        except Exception:
            self.stop()
            raise

    def stop(self):
        for role in ("probe", "witness", "app", "canary"):
            self.remove(NAMES[role])

    def stop_witness(self):
        state = self.inspect(NAMES["witness"])
        if state is not None and state["State"]["Running"]:
            self.request("POST", f"/containers/{quote(NAMES['witness'])}/stop?t=1", {})

    @staticmethod
    def demux(data):
        output = bytearray()
        offset = 0
        while len(data) - offset >= 8 and data[offset] in (0, 1, 2) and data[offset + 1:offset + 4] == b"\0\0\0":
            length = struct.unpack(">I", data[offset + 4:offset + 8])[0]
            offset += 8
            output.extend(data[offset:offset + length])
            offset += length
            if len(output) > 65536:
                break
        if offset == 0:
            output.extend(data[:65536])
        return bytes(output[:65536]).decode("utf-8", "replace")

    def replace_probe(self):
        self.remove(NAMES["probe"])
        self.create("probe", int(time.time()))

    def run_proof(self, script, sha256, payload, route, field, mode, stop_after=False):
        global PROOF_NONCE
        PROOF_NONCE = None
        try:
            frozen_path = os.path.join(FROZEN_DIR, f"{sha256}.json")
            frozen_bytes = open(frozen_path, "rb").read()
            bundle = json.loads(frozen_bytes)
            canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            if hashlib.sha256(canonical).hexdigest() != sha256 or frozen_bytes != canonical:
                raise ValueError("FROZEN_CONTENT_MISMATCH")
            if set(bundle) != {"script", "payload", "route", "payload_field"}:
                raise ValueError("FROZEN_CONTENT_MISMATCH")
            if bundle["script"] != script or bundle["route"] != route or bundle["payload_field"] != field:
                raise ValueError("FROZEN_CONTENT_MISMATCH")
            template = CASE["control_payload"] if mode == "control" else bundle["payload"]
            if not finished_payload_matches(template, payload):
                raise ValueError("FROZEN_CONTENT_MISMATCH")
            if CASE["bug_type"] == "command_injection":
                PROOF_NONCE = finished_payload_nonce(template, payload)
                if PROOF_NONCE is None:
                    raise ValueError("FROZEN_CONTENT_MISMATCH")
            frozen_script = os.path.join(FROZEN_DIR, f"{sha256}.py")
            if open(frozen_script, "rb").read() != script.encode("utf-8"):
                raise ValueError("FROZEN_CONTENT_MISMATCH")
        except (OSError, json.JSONDecodeError, TypeError) as error:
            raise ValueError("FROZEN_CONTENT_MISMATCH") from error
        state = self.inspect(NAMES["probe"])
        if state is None or not state["State"]["Running"]:
            raise ValueError("TARGET_NOT_RUNNING")
        try:
            body = self.request("POST", f"/containers/{quote(NAMES['probe'])}/exec", {
                "AttachStdout": True,
                "AttachStderr": True,
                "Tty": False,
                "Cmd": ["python3", f"{FROZEN_DIR}/{sha256}.py"],
                "WorkingDir": "/tmp",
                "Env": [f"BUGHUNTER_PAYLOAD={payload}"],
            })
            exec_id = json.loads(body)["Id"]
            try:
                output = self.request("POST", f"/exec/{exec_id}/start", {"Detach": False, "Tty": False}, timeout=PROBE_TIMEOUT_SECONDS)
            except (TimeoutError, socket.timeout) as error:
                self.replace_probe()
                raise ProofTimeout("TIMEOUT") from error
            result = json.loads(self.request("GET", f"/exec/{exec_id}/json"))
            text = self.demux(output)
            if result.get("ExitCode") != 0:
                raise ValueError(f"PROBE_ERROR:{text}")
            return text
        finally:
            if stop_after:
                self.stop_witness()


docker = Docker()
manager_lock = threading.Lock()


def activate_case(case_id):
    global CASE_ID, CASE
    if case_id not in CASES:
        raise ValueError("UNKNOWN_CASE")
    if case_id != CASE_ID:
        docker.stop()
        CASE_ID = case_id
        CASE = CASES[case_id]
        select_images_and_names()


def started_at(state):
    labels = state["Config"].get("Labels") or {}
    if labels.get("bughunter.started-at"):
        return int(labels["bughunter.started-at"])
    value = state["State"].get("StartedAt", "")
    try:
        return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return 0


def facts():
    states = {role: docker.inspect(name) for role, name in NAMES.items()}
    app = states["app"]
    expires = started_at(app) + TTL_SECONDS if app else 0
    log_text = ""
    canary = states["canary"]
    if canary is not None:
        try:
            log_text = docker.demux(docker.request("GET", f"/containers/{quote(NAMES['canary'])}/logs?stdout=true&stderr=true&tail=100"))
        except DockerError:
            log_text = ""
    witness_requests = []
    witness_log_error = False
    witness = states["witness"]
    if witness is not None:
        try:
            witness_log = docker.demux(docker.request("GET", f"/containers/{quote(NAMES['witness'])}/logs?stdout=true&stderr=true&tail=100"))
            witness_requests, witness_log_error = parse_witness_log(witness_log)
        except DockerError:
            witness_log_error = True
    proof_file_exists = False
    proof_file_error = False
    proof_file_nonce = None
    if CASE["bug_type"] == "command_injection":
        proof_file_nonce = PROOF_NONCE
        program = CASE.get("check_program")
        if app is not None and PROOF_NONCE is not None and program:
            try:
                request = json.dumps({"nonce": PROOF_NONCE}, separators=(",", ":")).encode("utf-8")
                raw_result = docker.exec_with_input(NAMES["app"], ["python3", program], request)
                result = json.loads(raw_result)
                if set(result) != {"exists"} or type(result["exists"]) is not bool:
                    raise ValueError("PROOF_CHECK_FAILED")
                proof_file_exists = result["exists"]
            except (ValueError, json.JSONDecodeError):
                proof_file_error = True
        else:
            proof_file_error = True
    return {
        "case_id": CASE_ID,
        "app_running": bool(app and app["State"]["Running"]),
        "probe_running": bool(states["probe"] and states["probe"]["State"]["Running"]),
        "witness_running": bool(witness and witness["State"]["Running"]),
        "witness_requests": witness_requests[-100:],
        "witness_log_error": witness_log_error,
        "canary_running": bool(canary and canary["State"]["Running"]),
        "ttl_seconds": TTL_SECONDS,
        "expires_at": expires or None,
        "canary_log": log_text[-16384:],
        "proof_file_nonce": proof_file_nonce,
        "proof_file_exists": proof_file_exists,
        "proof_file_error": proof_file_error,
    }


def reap_expired():
    while True:
        time.sleep(1)
        try:
            with manager_lock:
                app = docker.inspect(NAMES["app"])
                if app and app["State"]["Running"] and started_at(app) and started_at(app) + TTL_SECONDS <= int(time.time()):
                    docker.stop()
        except Exception as error:
            print(f"reaper error: {error}", flush=True)


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, payload):
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.send_json(404, {"error": "NOT_FOUND"})

    def do_POST(self):
        if self.path != "/request":
            self.send_json(404, {"error": "NOT_FOUND"})
            return
        if self.headers.get("X-Bughunter-Verifier") != MANAGER_TOKEN:
            self.send_json(403, {"error": "FORBIDDEN"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 1024 * 1024:
                raise ValueError("BAD_REQUEST")
            request = json.loads(self.rfile.read(length))
            if not isinstance(request, dict):
                raise ValueError("BAD_REQUEST")
            action = request.get("action")
            if action not in {"start", "run_proof", "check", "reset", "stop"}:
                raise ValueError("UNKNOWN_ACTION")
            case_id = request.get("case_id")
            if case_id not in CASES:
                raise ValueError("UNKNOWN_CASE")
            case = CASES[case_id]
            if action == "run_proof":
                full = {"action", "case_id", "script", "sha256", "payload", "route", "payload_field", "mode", "stop_witness"}
                legacy = {"action", "case_id", "script", "sha256"}
                if set(request) not in (full, legacy):
                    raise ValueError("UNKNOWN_FIELD")
            elif action in {"start", "reset"} and case["bug_type"] != "none":
                if set(request) != {"action", "case_id", "secret"}:
                    raise ValueError("UNKNOWN_FIELD")
            elif set(request) != {"action", "case_id"}:
                raise ValueError("UNKNOWN_FIELD")
            with manager_lock:
                activate_case(case_id)
                if action == "start":
                    docker.start(request.get("secret"))
                    result = {"started": True}
                elif action == "stop":
                    docker.stop()
                    result = {"stopped": True}
                elif action == "reset":
                    docker.stop()
                    docker.start(request.get("secret"))
                    result = facts()
                elif action == "check":
                    result = facts()
                else:
                    script = request["script"]
                    sha256 = request["sha256"]
                    payload = request.get("payload", "")
                    route = request.get("route", "/")
                    field = request.get("payload_field", "")
                    mode = request.get("mode", "draft")
                    stop_after = request.get("stop_witness", False)
                    if not isinstance(script, str) or len(script.encode("utf-8")) > 65536 or not re.fullmatch(r"[a-f0-9]{64}", sha256 or ""):
                        raise ValueError("BAD_PROOF")
                    if not isinstance(payload, str) or len(payload.encode("utf-8")) > 65536:
                        raise ValueError("BAD_PROOF")
                    if not isinstance(route, str) or not route.startswith("/") or "?" in route or "#" in route or len(route) > 2048:
                        raise ValueError("BAD_PROOF")
                    if not isinstance(field, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", field) and CASE["bug_type"] != "none":
                        raise ValueError("BAD_PROOF")
                    if mode not in {"attack", "control", "draft"} or not isinstance(stop_after, bool):
                        raise ValueError("BAD_PROOF")
                    output = docker.run_proof(script, sha256, payload, route, field, mode, stop_after)
                    result = {"sha256": sha256, "output": output}
            self.send_json(200, result)
        except ProofTimeout:
            self.send_json(504, {"error": "TIMEOUT"})
        except json.JSONDecodeError:
            self.send_json(400, {"error": "BAD_REQUEST"})
        except ValueError as error:
            code = str(error).split(":", 1)[0]
            known = {
                "UNKNOWN_ACTION", "UNKNOWN_CASE", "UNKNOWN_FIELD", "BAD_REQUEST", "BAD_PROOF", "BAD_SECRET",
                "FROZEN_CONTENT_MISMATCH", "TARGET_NOT_RUNNING", "TARGET_NOT_READY", "TARGET_ALREADY_RUNNING",
                "SEED_FAILED", "PROBE_ERROR",
            }
            detail = "" if code in {"BAD_SECRET", "SEED_FAILED"} else str(error)[:4096]
            self.send_json(400, {"error": code if code in known else "BAD_REQUEST", "detail": detail})
        except Exception as error:
            print(f"manager error: {type(error).__name__}: {error}", flush=True)
            self.send_json(502, {"error": "DOCKER_ERROR", "detail": str(error)[:4096]})

    def log_message(self, format_string, *args):
        print(format_string % args, flush=True)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


threading.Thread(target=reap_expired, daemon=True).start()
Server(("0.0.0.0", 8080), Handler).serve_forever()

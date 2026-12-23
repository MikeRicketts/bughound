#!/usr/bin/env python3
"""Fixed-request target manager. Docker API access stays in this container."""
from datetime import datetime, timezone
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

API_VERSION = "v1.57"
CASE_ID = "hello-world-a"
IMAGES = {
    "app": "bughunter/app:1.0.0",
    "probe": "bughunter/probe:1.0.0",
    "canary": "bughunter/canary:1.0.0",
}
NAMES = {role: f"bughunter-{CASE_ID}-{role}" for role in IMAGES}
TTL_SECONDS = 3600
PROBE_TIMEOUT_SECONDS = 2.0
TARGET_RUNTIME = os.environ.get("TARGET_RUNTIME", "runc")
AUTH_TOKEN_PATH = Path("/run/bughunter-auth/token")


def create_manager_token():
    token = secrets.token_hex(32)
    temporary = AUTH_TOKEN_PATH.with_name(f".{os.getpid()}.tmp")
    temporary.write_text(token, encoding="utf-8")
    temporary.chmod(0o644)  # Verifier UID 10001 reads through its read-only mount.
    temporary.replace(AUTH_TOKEN_PATH)
    return token


MANAGER_TOKEN = create_manager_token()
FROZEN_DIR = "/var/lib/bughunter/frozen"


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
        network = "bughunter_target_a_canary" if role == "canary" else "bughunter_target_a_app"
        address = {"app": "172.31.10.2", "probe": "172.31.10.3", "canary": "172.31.11.3"}[role]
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
                "probe": ["app:172.31.10.2"],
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
        self.request("POST", f"/containers/{quote(name)}/start", {})

    def start(self):
        started = int(time.time())
        try:
            for role in ("app", "canary", "probe"):
                if not self.start_existing(NAMES[role]):
                    self.create(role, started)
        except Exception:
            self.stop()
            raise

    def stop(self):
        for role in ("probe", "app", "canary"):
            self.remove(NAMES[role])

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

    def run_proof(self, script, sha256):
        if hashlib.sha256(script.encode("utf-8")).hexdigest() != sha256:
            raise ValueError("SCRIPT_HASH_MISMATCH")
        frozen = os.path.join(FROZEN_DIR, f"{sha256}.py")
        if open(frozen, "rb").read() != script.encode("utf-8"):
            raise ValueError("FROZEN_CONTENT_MISMATCH")
        state = self.inspect(NAMES["probe"])
        if state is None or not state["State"]["Running"]:
            raise ValueError("TARGET_NOT_RUNNING")
        body = self.request("POST", f"/containers/{quote(NAMES['probe'])}/exec", {
            "AttachStdout": True,
            "AttachStderr": True,
            "Tty": False,
            "Cmd": ["python3", f"{FROZEN_DIR}/{sha256}.py"],
            "WorkingDir": "/tmp",
        })
        exec_id = json.loads(body)["Id"]
        try:
            output = self.request("POST", f"/exec/{exec_id}/start", {"Detach": False, "Tty": False}, timeout=PROBE_TIMEOUT_SECONDS)
        except (TimeoutError, socket.timeout) as error:
            try:
                self.request("POST", f"/containers/{quote(NAMES['probe'])}/stop?t=1", {})
                self.request("POST", f"/containers/{quote(NAMES['probe'])}/start", {})
            finally:
                raise ProofTimeout("TIMEOUT") from error
        result = json.loads(self.request("GET", f"/exec/{exec_id}/json"))
        text = self.demux(output)
        if result.get("ExitCode") != 0:
            raise ValueError(f"PROBE_ERROR:{text}")
        return text


docker = Docker()
manager_lock = threading.Lock()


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
    return {
        "case_id": CASE_ID,
        "app_running": bool(app and app["State"]["Running"]),
        "probe_running": bool(states["probe"] and states["probe"]["State"]["Running"]),
        "canary_running": bool(canary and canary["State"]["Running"]),
        "ttl_seconds": TTL_SECONDS,
        "expires_at": expires or None,
        "canary_log": log_text[-16384:],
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
            if request.get("case_id") != CASE_ID:
                raise ValueError("UNKNOWN_CASE")
            allowed = {"action", "case_id", "script", "sha256"} if action == "run_proof" else {"action", "case_id"}
            if set(request) != allowed:
                raise ValueError("UNKNOWN_FIELD")
            with manager_lock:
                if action == "start":
                    docker.start()
                    result = {"started": True}
                elif action == "stop":
                    docker.stop()
                    result = {"stopped": True}
                elif action == "reset":
                    docker.stop()
                    docker.start()
                    result = facts()
                elif action == "check":
                    result = facts()
                else:
                    script = request["script"]
                    sha256 = request["sha256"]
                    if not isinstance(script, str) or len(script.encode("utf-8")) > 65536 or not re.fullmatch(r"[a-f0-9]{64}", sha256 or ""):
                        raise ValueError("BAD_PROOF")
                    output = docker.run_proof(script, sha256)
                    result = {"sha256": sha256, "output": output}
            self.send_json(200, result)
        except ProofTimeout:
            self.send_json(504, {"error": "TIMEOUT"})
        except json.JSONDecodeError:
            self.send_json(400, {"error": "BAD_REQUEST"})
        except ValueError as error:
            code = str(error).split(":", 1)[0]
            known = {"UNKNOWN_ACTION", "UNKNOWN_CASE", "UNKNOWN_FIELD", "BAD_REQUEST", "BAD_PROOF", "SCRIPT_HASH_MISMATCH", "FROZEN_CONTENT_MISMATCH", "TARGET_NOT_RUNNING", "PROBE_ERROR"}
            self.send_json(400, {"error": code if code in known else "BAD_REQUEST", "detail": str(error)[:4096]})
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

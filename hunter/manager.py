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

import app_log
from witness_log import (
    demux_docker_log, evidence_ack_matches, parse_canary_log_details, parse_witness_log_details,
)
from proof_manifest import arm_config, canonical, manifest_details, parse_json, validate_frozen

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
FINAL_PENDING = False
FINAL_SNAPSHOT = None
FINALIZATION_ERROR = None
WITNESS_ACK = None
CANARY_ACK = None
ROUND_AUTH_HASH = None
ROUND_VALUES = ()  # Planted this round; never returned in an app log.
DATA_BEFORE = None  # What the victim's records looked like before any request.
MAX_LOG_BYTES = 256 * 1024
MAX_FACTS_BYTES = 1024 * 1024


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


def clear_execution_state():
    global PROOF_NONCE, FINAL_PENDING, FINAL_SNAPSHOT, FINALIZATION_ERROR, WITNESS_ACK, CANARY_ACK, ROUND_AUTH_HASH, ROUND_VALUES, DATA_BEFORE
    DATA_BEFORE = None
    PROOF_NONCE = None
    ROUND_AUTH_HASH = None
    ROUND_VALUES = ()
    FINAL_PENDING = False
    FINAL_SNAPSHOT = None
    FINALIZATION_ERROR = None
    WITNESS_ACK = None
    CANARY_ACK = None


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
REMOVE_SECONDS = 25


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
    def request(self, method, path, body=None, timeout=10, max_bytes=1024 * 1024):
        connection = UnixConnection(timeout)
        try:
            data = json.dumps(body) if body is not None else None
            headers = {"Content-Type": "application/json"}
            connection.request(method, f"/{API_VERSION}{path}", data, headers)
            response = connection.getresponse()
            content = response.read(max_bytes + 1)
            if len(content) > max_bytes:
                raise ValueError("DOCKER_RESPONSE_TOO_LARGE")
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
        """Return only once the container is gone.

        Docker sometimes misses that a container has ended. It then needs longer than one request may
        take, and answers 409 (already being removed) or 500 until it is done.
        """
        deadline = time.monotonic() + REMOVE_SECONDS
        while True:
            try:
                self.request("DELETE", f"/containers/{quote(name)}?force=true&v=true")
                return
            except DockerError as error:
                if error.status == 404:
                    return
                if error.status not in (409, 500) or time.monotonic() >= deadline:
                    raise
            except TimeoutError:
                if time.monotonic() >= deadline:
                    raise
            time.sleep(0.5)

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
        # A large app needs more to start in time, and more processes: the sandbox itself takes about 32, and it stops the whole
        # copy when an app, its database and a worker reach the limit together. Only the operator can mark a case as heavy.
        heavy = role == "app" and CASE.get("heavy") is True
        host_config = {
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "ReadonlyRootfs": True,
            "Privileged": False,
            "NetworkMode": network,
            "RestartPolicy": {"Name": "no"},
            "Init": True,
            "NanoCPUs": 2000000000 if heavy else 500000000,
            "Memory": 1610612736 if heavy else 268435456,
            "PidsLimit": 128 if heavy else 64,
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
        if role == "witness" and CASE["bug_type"] != "none":
            body["Env"].append("BUGHUNTER_REQUIRE_ARM=1")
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
        deadline = time.monotonic() + (35 if CASE.get("heavy") is True else 10)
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

    def exec_with_input(self, name, command, input_data, timeout=10, failure="SEED_FAILED"):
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
                    raise ValueError(failure)
                received += chunk
            headers, output = received.split(b"\r\n\r\n", 1)
            status = int(headers.split(b" ", 2)[1])
            if status != 101:
                raise ValueError(failure)
            sock.sendall(input_data)
            sock.shutdown(socket.SHUT_WR)
            while len(output) <= 65536:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                output += chunk
            result = json.loads(self.request("GET", f"/exec/{exec_id}/json"))
            if result.get("ExitCode") != 0:
                raise ValueError(failure)
            return self.demux(output)
        except (OSError, KeyError, IndexError, json.JSONDecodeError) as error:
            raise ValueError(failure) from error
        finally:
            sock.close()

    def seed(self, secret, credentials=None):
        global ROUND_VALUES
        if not re.fullmatch(r"[a-f0-9]{64}", secret):
            raise ValueError("BAD_SECRET")
        program = CASE.get("seed_program")
        if not program:
            raise ValueError("SEED_FAILED")
        input_value = {"secret": secret}
        if CASE.get("auth"):
            if not isinstance(credentials, dict) or set(credentials) != {"attacker", "victim"}:
                raise ValueError("BAD_CREDENTIALS")
            for role, username_key in (("attacker", "attacker_username"), ("victim", "victim_username")):
                person = credentials[role]
                if not isinstance(person, dict) or set(person) != {"username", "password"}:
                    raise ValueError("BAD_CREDENTIALS")
                if person["username"] != CASE["auth"][username_key] or not isinstance(person["password"], str) or not 16 <= len(person["password"]) <= 128:
                    raise ValueError("BAD_CREDENTIALS")
            input_value["credentials"] = credentials
        elif credentials is not None:
            raise ValueError("BAD_CREDENTIALS")
        ROUND_VALUES = (secret, *(person["password"] for person in (credentials or {}).values()))
        input_data = json.dumps(input_value, separators=(",", ":")).encode("utf-8")
        self.exec_with_input(NAMES["app"], program_command(program), input_data)

    def control(self, role, action, config=None):
        if action not in {"arm", "seal"} or (action == "arm") != (config is not None):
            raise ValueError("CONTROL_FAILED")
        input_data = canonical(config) if config is not None else b""
        command = ["python3", "/opt/bughunter/evidence.py", action]
        for attempt in range(20):
            try:
                output = self.exec_with_input(
                    NAMES[role], command, input_data, timeout=12, failure="CONTROL_FAILED"
                )
            except (ValueError, DockerError):
                if attempt == 19:
                    raise ValueError("CONTROL_FAILED")
                time.sleep(0.1)
                continue
            try:
                ack = json.loads(output)
            except json.JSONDecodeError as error:
                raise ValueError("CONTROL_FAILED") from error
            if not isinstance(ack, dict):
                raise ValueError("CONTROL_FAILED")
            if ack.get("ok") is not True:
                raise ValueError("CONTROL_REJECTED")
            return ack
        raise ValueError("CONTROL_FAILED")

    def start(self, secret=None, credentials=None):
        global ROUND_AUTH_HASH, DATA_BEFORE
        clear_execution_state()
        started = int(time.time())
        try:
            if CASE["bug_type"] != "none":
                if self.inspect(NAMES["app"]) is not None:
                    raise ValueError("TARGET_ALREADY_RUNNING")
                self.create("app", started)
                self.wait_app_ready()
                self.seed(secret or "", credentials)
                if CASE.get("auth"):
                    ROUND_AUTH_HASH = hashlib.sha256(canonical(credentials["attacker"])).hexdigest()
                for role in ("canary", "witness", "probe"):
                    self.create(role, started)
                if CASE["bug_type"] == "data_change":
                    DATA_BEFORE = data_state()
            else:
                for role in ("app", "canary", "witness", "probe"):
                    if not self.start_existing(NAMES[role]):
                        self.create(role, started)
        except Exception:
            self.stop()
            raise

    def stop(self):
        clear_execution_state()
        for role in ("probe", "witness", "app", "canary"):
            self.remove(NAMES[role])

    def stop_witness(self):
        global WITNESS_ACK, FINALIZATION_ERROR
        WITNESS_ACK = None
        state = self.inspect(NAMES["witness"])
        if state is None or not state["State"]["Running"]:
            FINALIZATION_ERROR = "WITNESS_NOT_RUNNING"
            return
        try:
            WITNESS_ACK = self.control("witness", "seal")
        except ValueError:
            FINALIZATION_ERROR = "WITNESS_SEAL_FAILED"
        try:
            self.request("POST", f"/containers/{quote(NAMES['witness'])}/stop?t=1", {})
            state = self.inspect(NAMES["witness"])
            if state is None or state["State"]["Running"]:
                raise ValueError("WITNESS_STOP_FAILED")
        except (DockerError, ValueError):
            FINALIZATION_ERROR = "WITNESS_STOP_FAILED"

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

    def app_log(self):
        state = self.inspect(NAMES["app"])
        if state is None:
            raise ValueError("TARGET_NOT_RUNNING")
        connection = UnixConnection(10)
        try:
            connection.request(
                "GET", f"/{API_VERSION}/containers/{quote(NAMES['app'])}/logs?stdout=true&stderr=true"
            )
            response = connection.getresponse()
            if response.status >= 400:
                raise DockerError(response.status, response.read(4096))
            text, truncated = app_log.tail(response, ROUND_VALUES)
        finally:
            connection.close()
        return {"log": text, "truncated": truncated, "app_running": bool(state["State"]["Running"])}

    def replace_probe(self):
        self.remove(NAMES["probe"])
        self.create("probe", int(time.time()))

    def run_proof(self, script, sha256, payload, route, field, mode, stop_after=False, versioned=False, attacker=None):
        global PROOF_NONCE, FINAL_PENDING, FINAL_SNAPSHOT, FINALIZATION_ERROR, WITNESS_ACK
        PROOF_NONCE = None
        if stop_after:
            FINAL_PENDING = True
            FINAL_SNAPSHOT = None
            FINALIZATION_ERROR = None
            WITNESS_ACK = None
        try:
            frozen_path = os.path.join(FROZEN_DIR, f"{sha256}.json")
            frozen_bytes = open(frozen_path, "rb").read()
            frozen_script = os.path.join(FROZEN_DIR, f"{sha256}.py")
            script_content = open(frozen_script, "rb").read()
            bundle = validate_frozen(frozen_bytes, script_content, sha256, CASE["proof_family"], case=CASE)
            if bundle["script"] != script or (bundle.get("schema") == 2) != versioned:
                raise ValueError("FROZEN_CONTENT_MISMATCH")
            if bundle.get("schema") == 2:
                route, field = manifest_details(bundle, case=CASE)
            elif bundle["route"] != route or bundle["payload_field"] != field:
                raise ValueError("FROZEN_CONTENT_MISMATCH")
            template = CASE["control_payload"] if mode == "control" else bundle["payload"]
            if not finished_payload_matches(template, payload):
                raise ValueError("FROZEN_CONTENT_MISMATCH")
            if "{nonce}" in template:
                PROOF_NONCE = finished_payload_nonce(template, payload)
                if PROOF_NONCE is None:
                    raise ValueError("FROZEN_CONTENT_MISMATCH")
        except (OSError, TypeError, ValueError) as error:
            raise ValueError("FROZEN_CONTENT_MISMATCH") from error
        state = self.inspect(NAMES["probe"])
        if state is None or not state["State"]["Running"]:
            raise ValueError("TARGET_NOT_RUNNING")
        try:
            if bundle.get("executor") == "python-auth-sequence-v1":
                if not isinstance(attacker, dict) or set(attacker) != {"username", "password"}:
                    raise ValueError("BAD_CREDENTIALS")
                if ROUND_AUTH_HASH is None or hashlib.sha256(canonical(attacker)).hexdigest() != ROUND_AUTH_HASH:
                    raise ValueError("BAD_CREDENTIALS")
            elif attacker is not None:
                raise ValueError("BAD_CREDENTIALS")
            if CASE["bug_type"] != "none":
                WITNESS_ACK = self.control(
                    "witness", "arm", arm_config(
                        bundle, CASE, mode, payload, PROOF_NONCE, attacker, secret=ROUND_VALUES[0] if ROUND_VALUES else None
                    )
                )
            environment = [f"BUGHUNTER_PAYLOAD={payload}"]
            if bundle.get("executor") == "python-auth-sequence-v1":
                environment.extend([
                    f"BUGHUNTER_ATTACKER_USERNAME={attacker['username']}",
                    f"BUGHUNTER_ATTACKER_PASSWORD={attacker['password']}",
                ])
            body = self.request("POST", f"/containers/{quote(NAMES['probe'])}/exec", {
                "AttachStdout": True,
                "AttachStderr": True,
                "Tty": False,
                "Cmd": ["python3", f"{FROZEN_DIR}/{sha256}.py"],
                "WorkingDir": "/tmp",
                "Env": environment,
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
                try:
                    self.stop_witness()
                except Exception:
                    FINALIZATION_ERROR = "WITNESS_FINALIZATION_FAILED"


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


def empty_evidence():
    return {
        "requests": [], "error": True, "sealed": False, "armed": False,
        "request_count": 0, "event_count": 0, "config_sha256": "",
    }


def read_evidence(role):
    try:
        raw = docker.request(
            "GET", f"/containers/{quote(NAMES[role])}/logs?stdout=true&stderr=true",
            max_bytes=MAX_LOG_BYTES + 65536,
        )
        text, demux_error = demux_docker_log(raw, MAX_LOG_BYTES)
        if role == "witness":
            details = parse_witness_log_details(text)
            ack = WITNESS_ACK
        else:
            details = parse_canary_log_details(text)
            ack = CANARY_ACK
        details["error"] = details["error"] or demux_error
        details["ack_valid"] = evidence_ack_matches(details, ack) if ack is not None else False
        return details
    except (DockerError, ValueError, OSError):
        details = empty_evidence()
        details["ack_valid"] = False
        return details


def program_command(program):
    """Seed and check programs are Python. An app image with only Node can bring them as .mjs."""
    return ["node" if program.endswith(".mjs") else "python3", program]


def data_state():
    """A hash of the victim's records, worked out by the operator's fixed program."""
    program = CASE.get("check_program")
    if not program:
        raise ValueError("DATA_CHECK_FAILED")
    checked = json.loads(docker.exec_with_input(NAMES["app"], program_command(program), b"{}", failure="DATA_CHECK_FAILED"))
    if not isinstance(checked, dict) or set(checked) != {"state"} or not isinstance(checked["state"], str) \
            or re.fullmatch(r"[a-f0-9]{64}", checked["state"]) is None:
        raise ValueError("DATA_CHECK_FAILED")
    return checked["state"]


def data_facts(app):
    if CASE["bug_type"] != "data_change":
        return {}
    if app is None or not app["State"]["Running"] or DATA_BEFORE is None:
        return {"data_changed": None, "data_check_error": True}
    try:
        return {"data_changed": data_state() != DATA_BEFORE, "data_check_error": False}
    except (DockerError, ValueError):
        return {"data_changed": None, "data_check_error": True}


def proof_file_facts(app):
    result = {"proof_file_exists": False, "proof_file_error": False, "proof_file_nonce": None}
    if CASE["bug_type"] != "command_injection":
        return result
    result["proof_file_nonce"] = PROOF_NONCE
    program = CASE.get("check_program")
    if app is None or not app["State"]["Running"] or PROOF_NONCE is None or not program:
        result["proof_file_error"] = True
        return result
    try:
        request = json.dumps({"nonce": PROOF_NONCE}, separators=(",", ":")).encode("utf-8")
        raw_result = docker.exec_with_input(NAMES["app"], program_command(program), request)
        checked = json.loads(raw_result)
        if set(checked) != {"exists"} or type(checked["exists"]) is not bool:
            raise ValueError("PROOF_CHECK_FAILED")
        result["proof_file_exists"] = checked["exists"]
    except (ValueError, json.JSONDecodeError):
        result["proof_file_error"] = True
    return result


def snapshot_facts(states, app_running, app_stopped, finalization_error, proof_file):
    witness = read_evidence("witness")
    canary = read_evidence("canary")
    app = states["app"]
    expires = started_at(app) + TTL_SECONDS if app else 0
    return {
        "case_id": CASE_ID,
        "app_running": app_running,
        "app_stopped": app_stopped,
        "probe_running": bool(states["probe"] and states["probe"]["State"]["Running"]),
        "witness_running": bool(states["witness"] and states["witness"]["State"]["Running"]),
        "witness_requests": witness["requests"],
        "witness_log_error": witness["error"],
        "witness_sealed": witness["sealed"],
        "witness_ack_valid": witness["ack_valid"],
        "witness_armed": witness["armed"],
        "witness_config_sha256": witness["config_sha256"],
        "canary_running": bool(states["canary"] and states["canary"]["State"]["Running"]),
        "canary_requests": canary["requests"],
        "canary_log": "",
        "canary_log_error": canary["error"],
        "canary_sealed": canary["sealed"],
        "canary_ack_valid": canary["ack_valid"],
        "ttl_seconds": TTL_SECONDS,
        "expires_at": expires or None,
        "finalization_error": finalization_error,
        **proof_file,
    }


def facts():
    global CANARY_ACK, FINAL_SNAPSHOT, FINALIZATION_ERROR
    if FINAL_SNAPSHOT is not None:
        return dict(FINAL_SNAPSHOT)
    states = {role: docker.inspect(name) for role, name in NAMES.items()}
    app = states["app"]
    app_running = bool(app and app["State"]["Running"])
    if not FINAL_PENDING:
        proof_file = {**proof_file_facts(app), **data_facts(app)}
        return snapshot_facts(states, app_running, False, None, proof_file)

    proof_file = {**proof_file_facts(app), **data_facts(app)}
    app_stopped = bool(app and not app["State"]["Running"])
    if app_running:
        try:
            docker.request("POST", f"/containers/{quote(NAMES['app'])}/stop?t=1", {})
            app = docker.inspect(NAMES["app"])
            app_stopped = bool(app and not app["State"]["Running"])
        except (DockerError, ValueError):
            app_stopped = False
        if not app_stopped:
            FINALIZATION_ERROR = "APP_STOP_FAILED"
    if app_stopped:
        try:
            CANARY_ACK = docker.control("canary", "seal")
        except ValueError:
            FINALIZATION_ERROR = "CANARY_SEAL_FAILED"
    elif FINALIZATION_ERROR is None:
        FINALIZATION_ERROR = "APP_NOT_RUNNING"
    states = {role: docker.inspect(name) for role, name in NAMES.items()}
    if not states["canary"] or not states["canary"]["State"]["Running"]:
        FINALIZATION_ERROR = "CANARY_NOT_RUNNING"
    FINAL_SNAPSHOT = snapshot_facts(states, app_running, app_stopped, FINALIZATION_ERROR, proof_file)
    return dict(FINAL_SNAPSHOT)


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
        if len(data) > MAX_FACTS_BYTES:
            status = 500
            data = b'{"error":"FACTS_TOO_LARGE"}'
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
            request = parse_json(self.rfile.read(length))
            if not isinstance(request, dict):
                raise ValueError("BAD_REQUEST")
            action = request.get("action")
            if not isinstance(action, str):
                raise ValueError("BAD_REQUEST")
            if action not in {"start", "run_proof", "check", "reset", "stop", "logs"}:
                raise ValueError("UNKNOWN_ACTION")
            case_id = request.get("case_id")
            if not isinstance(case_id, str):
                raise ValueError("BAD_REQUEST")
            if case_id not in CASES:
                raise ValueError("UNKNOWN_CASE")
            case = CASES[case_id]
            if action == "run_proof":
                full = {"action", "case_id", "script", "sha256", "payload", "route", "payload_field", "mode", "stop_witness"}
                manifest = {"action", "case_id", "script", "sha256", "payload", "mode", "stop_witness"}
                auth_manifest = manifest | {"attacker"}
                legacy = {"action", "case_id", "script", "sha256"}
                if set(request) not in (full, manifest, auth_manifest, legacy):
                    raise ValueError("UNKNOWN_FIELD")
            elif action in {"start", "reset"} and case["bug_type"] != "none":
                allowed = {"action", "case_id", "secret"}
                if case.get("auth"):
                    allowed.add("credentials")
                if set(request) != allowed:
                    raise ValueError("UNKNOWN_FIELD")
            elif set(request) != {"action", "case_id"}:
                raise ValueError("UNKNOWN_FIELD")
            with manager_lock:
                # Checked before activate_case, which would stop the current case.
                if action == "logs" and case_id != CASE_ID:
                    raise ValueError("CASE_NOT_ACTIVE")
                if action == "logs" and FINAL_PENDING:
                    raise ValueError("FINAL_IN_PROGRESS")
                activate_case(case_id)
                if action == "start":
                    docker.start(request.get("secret"), request.get("credentials"))
                    result = {"started": True}
                elif action == "stop":
                    docker.stop()
                    result = {"stopped": True}
                elif action == "reset":
                    docker.stop()
                    docker.start(request.get("secret"), request.get("credentials"))
                    result = facts()
                elif action == "check":
                    result = facts()
                elif action == "logs":
                    result = docker.app_log()
                else:
                    script = request["script"]
                    sha256 = request["sha256"]
                    payload = request.get("payload", "")
                    route = request.get("route", "/")
                    field = request.get("payload_field", "")
                    versioned_request = set(request) in (manifest, auth_manifest)
                    attacker = request.get("attacker")
                    mode = request.get("mode", "draft")
                    stop_after = request.get("stop_witness", False)
                    if not isinstance(script, str) or len(script.encode("utf-8")) > 65536:
                        raise ValueError("BAD_PROOF")
                    if not isinstance(sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", sha256):
                        raise ValueError("BAD_PROOF")
                    if not isinstance(payload, str) or len(payload.encode("utf-8")) > 65536:
                        raise ValueError("BAD_PROOF")
                    if not isinstance(route, str) or not route.startswith("/") or "?" in route or "#" in route or len(route) > 2048:
                        raise ValueError("BAD_PROOF")
                    if not versioned_request and (
                        not isinstance(field, str)
                        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", field) and CASE["bug_type"] != "none"
                    ):
                        raise ValueError("BAD_PROOF")
                    if not isinstance(mode, str) or mode not in {"attack", "control", "draft"} or not isinstance(stop_after, bool):
                        raise ValueError("BAD_PROOF")
                    output = docker.run_proof(
                        script, sha256, payload, route, field, mode, stop_after, versioned_request, attacker
                    )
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
                "SEED_FAILED", "PROBE_ERROR", "BAD_CREDENTIALS", "CASE_NOT_ACTIVE", "FINAL_IN_PROGRESS", "BAD_LOG",
            }
            detail = "" if code in {"BAD_SECRET", "SEED_FAILED", "BAD_CREDENTIALS"} else str(error)[:4096]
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

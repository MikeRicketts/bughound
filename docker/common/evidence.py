#!/usr/bin/env python3
"""Shared bounded evidence log and manager-only Unix control protocol."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import threading
import time
from urllib.parse import quote, quote_plus

SOCKET_PATH = "/tmp/bughunter-evidence.sock"
MAX_CONTROL_BYTES = 65536
MAX_LOG_BYTES = 256 * 1024
HASH = re.compile(r"[a-f0-9]{64}\Z")
HEX_RUN = re.compile(rb"[a-f0-9]{64,}")
CONFIG_FIELDS = {"schema", "proof_family", "executor", "mode", "payload_sha256", "nonce_sha256", "planted_sha256"}
FAMILY = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
EXECUTORS = {"legacy-python-v1", "python-single-get-query-v1", "python-single-request-v2", "python-sequence-v1", "python-auth-sequence-v1"}


def canonical_config(config):
    if not isinstance(config, dict):
        raise ValueError("BAD_CONFIG")
    return json.dumps(config, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def validate_config(config):
    if not isinstance(config, dict) or not CONFIG_FIELDS.issubset(config):
        raise ValueError("BAD_CONFIG")
    if type(config.get("schema")) is not int or config["schema"] != 1:
        raise ValueError("BAD_CONFIG")
    for key in ("proof_family", "executor", "mode"):
        if not isinstance(config[key], str) or not 1 <= len(config[key]) <= 64:
            raise ValueError("BAD_CONFIG")
    if FAMILY.fullmatch(config["proof_family"]) is None or config["executor"] not in EXECUTORS:
        raise ValueError("BAD_CONFIG")
    if config["mode"] not in {"attack", "control", "draft"}:
        raise ValueError("BAD_CONFIG")
    for key in ("payload_sha256", "nonce_sha256"):
        value = config[key]
        if value is not None and (not isinstance(value, str) or HASH.fullmatch(value) is None):
            raise ValueError("BAD_CONFIG")
    if not isinstance(config["planted_sha256"], str) or HASH.fullmatch(config["planted_sha256"]) is None:
        raise ValueError("BAD_CONFIG")
    extra = set(config) - CONFIG_FIELDS
    if config["executor"] in {"python-sequence-v1", "python-auth-sequence-v1"}:
        expected_extra = {"evidence_schema", "forbidden"}
        if config["executor"] == "python-auth-sequence-v1":
            expected_extra |= {"policy_sha256", "attacker_sha256"}
        if extra != expected_extra or type(config["evidence_schema"]) is not int:
            raise ValueError("BAD_CONFIG")
        expected_schema = 4 if config["executor"] == "python-auth-sequence-v1" else 3
        if config["evidence_schema"] != expected_schema:
            raise ValueError("BAD_CONFIG")
        if config["executor"] == "python-auth-sequence-v1" and (
            HASH.fullmatch(config["policy_sha256"]) is None or HASH.fullmatch(config["attacker_sha256"]) is None
        ):
            raise ValueError("BAD_CONFIG")
        forbidden = config["forbidden"]
        least = 1 if config["executor"] == "python-auth-sequence-v1" else 0  # Short payloads are not searched for.
        if not isinstance(forbidden, list) or not least <= len(forbidden) <= 2:
            raise ValueError("BAD_CONFIG")
        ids = set()
        total = 0
        for item in forbidden:
            if not isinstance(item, dict) or set(item) != {"id", "value"}:
                raise ValueError("BAD_CONFIG")
            if item["id"] not in {"payload", "nonce"} or item["id"] in ids or not isinstance(item["value"], str) or not item["value"]:
                raise ValueError("BAD_CONFIG")
            ids.add(item["id"])
            total += len(item["value"].encode("utf-8"))
        if total > 16448:
            raise ValueError("BAD_CONFIG")
    elif extra:
        raise ValueError("BAD_CONFIG")


class EvidenceLog:
    def __init__(self, role, require_arm=False, output=None, max_bytes=MAX_LOG_BYTES):
        import sys
        self.role = role
        self.schema = 2
        self.forbidden = []
        self.planted_sha256 = None
        self.require_arm = require_arm
        self.output = output or sys.stdout
        self.max_bytes = max_bytes
        self.condition = threading.Condition()
        self.seq = 0
        self.bytes = 0
        self.request_count = 0
        self.pending = 0
        self.armed = False
        self.config_sha256 = ""
        self.sealed = False
        self.seal_complete = False
        self.seal_ack = None
        self.error_state = False
        self.overflow = False
        self.started = False

    def _emit_locked(self, event, **fields):
        if self.overflow:
            return
        self.seq += 1
        record = {"schema": self.schema, "event": event, "seq": self.seq, **fields}
        line = json.dumps(record, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"
        if event == "error":
            self.error_state = True
        if self.bytes + len(line) > self.max_bytes - 512:
            self.overflow = True
            self.error_state = True
            self.seq += 1
            line = json.dumps(
                {"schema": self.schema, "event": "overflow", "seq": self.seq}, separators=(",", ":"), sort_keys=True
            ).encode("utf-8") + b"\n"
        self.output.write(line.decode("utf-8"))
        self.output.flush()
        self.bytes += len(line)

    def emit(self, event, **fields):
        with self.condition:
            self._emit_locked(event, **fields)

    def error(self, code, post_seal=False):
        self.emit("error", error=code, post_seal=post_seal)

    def start(self):
        with self.condition:
            if self.started:
                return
            if self.require_arm:
                raise ValueError("ARM_REQUIRED")
            self.started = True
            self._emit_locked("begin", role=self.role, config_sha256="")

    def arm(self, config):
        validate_config(config)
        raw = canonical_config(config)
        digest = hashlib.sha256(raw).hexdigest()
        with self.condition:
            if self.sealed:
                raise ValueError("ALREADY_SEALED")
            if self.armed:
                if digest != self.config_sha256:
                    raise ValueError("CONFIG_MISMATCH")
                return self._ack_locked(True)
            if config.get("evidence_schema") in {3, 4}:
                self.schema = config["evidence_schema"]
                self.forbidden = config["forbidden"]
            self.planted_sha256 = config["planted_sha256"]
            self.config_sha256 = digest
            self.armed = True
            self.started = True
            self._emit_locked("begin", role=self.role, config_sha256=digest)
            return self._ack_locked(True)

    def enter(self):
        with self.condition:
            if self.sealed:
                self._emit_locked("error", error="post_seal", post_seal=True)
                return False
            if self.pending:
                self._emit_locked("error", error="overlap", post_seal=False)
                return False
            if self.require_arm and not self.armed:
                self._emit_locked("error", error="unarmed", post_seal=False)
                return False
            self.pending = 1
            return True

    def next_request(self):
        with self.condition:
            if self.pending != 1:
                raise ValueError("REQUEST_NOT_ACTIVE")
            self.request_count += 1
            return self.request_count

    def exit(self):
        with self.condition:
            if self.pending:
                self.pending = 0
            self.condition.notify_all()

    def occurrence_patterns(self):
        patterns = []
        for item in self.forbidden:
            raw = item["value"].encode("utf-8")
            forms = {
                "raw": raw,
                "url": quote(item["value"], safe="").encode("ascii"),
                "form": quote_plus(item["value"]).encode("ascii"),
                "double_url": quote(quote(item["value"], safe=""), safe="").encode("ascii"),
                "double_form": quote_plus(quote_plus(item["value"])).encode("ascii"),
                "base64": base64.b64encode(raw),
                "base64_url": base64.urlsafe_b64encode(raw),
            }
            for encoding, value in forms.items():
                if encoding != "raw" and value == raw:
                    continue
                patterns.append((item["id"], encoding, value))
        return patterns

    def occurrences(self, request, raw_parts, structured_parts):
        matches = []
        for location, content in list(raw_parts) + list(structured_parts):
            if not isinstance(location, str) or len(location) > 128 or not isinstance(content, bytes):
                self.error("occurrence_error")
                continue
            for identifier, encoding, needle in self.occurrence_patterns():
                count = content.count(needle)
                if count:
                    matches.append({"id": identifier, "encoding": encoding, "location": location, "count": count})
        if len(matches) > 32:
            self.error("occurrence_overflow")
            matches = []
        self.emit("occurrences", request=request, matches=matches)

    def secret_in_response(self, body, headers):
        """Report the planted secret ourselves; a proof script chooses what it prints.

        Only its hash is known here, so hash every 64-character window of hex text.
        """
        if self.planted_sha256 is None:
            return False
        if any(name.lower() == "content-encoding" and value.strip().lower() not in {"", "identity"} for name, value in headers):
            self.error("encoded_response")
        for content in [body, *(value.encode("latin-1", "replace") for _, value in headers)]:
            for run in HEX_RUN.findall(content):
                for start in range(len(run) - 63):
                    if hashlib.sha256(run[start:start + 64]).hexdigest() == self.planted_sha256:
                        return True
        return False

    def response_lines(self, request, body):
        raw_lines = body.split(b"\n")
        if raw_lines and raw_lines[-1] == b"":
            raw_lines.pop()
        if len(raw_lines) > 64 or sum(len(line) for line in raw_lines) > 65536 or any(len(line) > 4096 for line in raw_lines):
            # Only login proofs compare whole lines; other pages may be any length.
            if self.schema == 4:
                self.error("response_line_overflow")
            lines = []
        else:
            lines = [hashlib.sha256(line[:-1] if line.endswith(b"\r") else line).hexdigest() for line in raw_lines]
        self.emit("response_lines", request=request, lines=lines)

    def binding_facts(self, request, facts):
        if not isinstance(facts, list) or len(facts) > 128:
            self.error("binding_fact_overflow")
            facts = []
        self.emit("binding_facts", request=request, facts=facts)

    def _ack_locked(self, ok):
        return {
            "ok": ok,
            "armed": self.armed,
            "sealed": self.seal_complete,
            "config_sha256": self.config_sha256,
            "request_count": self.request_count,
            "event_count": self.seq,
            "error": self.error_state,
        }

    def seal(self, timeout=8.0):
        deadline = time.monotonic() + timeout
        with self.condition:
            if self.seal_ack is not None:
                return self.seal_ack
            self.sealed = True
            while self.pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._emit_locked("error", error="seal_timeout", post_seal=False)
                    return self._ack_locked(False)
                self.condition.wait(remaining)
            self._emit_locked(
                "seal_end", role=self.role, request_count=self.request_count, config_sha256=self.config_sha256
            )
            self.seal_complete = True
            self.seal_ack = self._ack_locked(True)
            return self.seal_ack


class ControlServer:
    def __init__(self, log, path=SOCKET_PATH):
        self.log = log
        self.path = path
        self.socket = None
        self.thread = None

    def start(self):
        path = Path(self.path)
        path.unlink(missing_ok=True)
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.bind(self.path)
        os.chmod(self.path, 0o600)
        self.socket.listen(8)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def dispatch(self, request):
        if not isinstance(request, dict) or not isinstance(request.get("action"), str):
            raise ValueError("BAD_CONTROL")
        expected = {"action", "config"} if request["action"] == "arm" else {"action"}
        if set(request) != expected:
            raise ValueError("BAD_CONTROL")
        if request["action"] == "arm":
            return self.log.arm(request["config"])
        if request["action"] == "seal":
            return self.log.seal()
        raise ValueError("BAD_CONTROL")

    def serve(self):
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            with connection:
                try:
                    connection.settimeout(10)
                    data = b""
                    while len(data) <= MAX_CONTROL_BYTES:
                        chunk = connection.recv(8192)
                        if not chunk:
                            break
                        data += chunk
                    if len(data) > MAX_CONTROL_BYTES:
                        raise ValueError("CONTROL_TOO_LARGE")
                    request = json.loads(data)
                    reply = self.dispatch(request)
                except Exception as error:
                    reply = {"ok": False, "error": type(error).__name__}
                connection.sendall(json.dumps(reply, separators=(",", ":")).encode("utf-8"))


def read_stdin(descriptor, limit=MAX_CONTROL_BYTES):
    data = bytearray()
    while True:
        chunk = os.read(descriptor, min(8192, limit + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
        if len(data) > limit:
            raise ValueError("CONTROL_TOO_LARGE")
    return bytes(data)


def control_client(action):
    if action not in {"arm", "seal"}:
        raise ValueError("BAD_CONTROL")
    raw = read_stdin(0)
    if action == "arm":
        config = json.loads(raw)
        request = {"action": "arm", "config": config}
    else:
        if raw:
            raise ValueError("BAD_CONTROL")
        request = {"action": "seal"}
    data = json.dumps(request, separators=(",", ":")).encode("utf-8")
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.settimeout(10)
        connection.connect(SOCKET_PATH)
        connection.sendall(data)
        connection.shutdown(socket.SHUT_WR)
        reply = b""
        while len(reply) <= MAX_CONTROL_BYTES:
            chunk = connection.recv(8192)
            if not chunk:
                break
            reply += chunk
        if len(reply) > MAX_CONTROL_BYTES:
            raise ValueError("CONTROL_TOO_LARGE")
        result = json.loads(reply)
        if not isinstance(result, dict) or type(result.get("ok")) is not bool:
            raise ValueError("CONTROL_PROTOCOL_ERROR")
        print(json.dumps(result, separators=(",", ":"), sort_keys=True))
    finally:
        connection.close()


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        raise SystemExit(64)
    try:
        control_client(sys.argv[1])
    except Exception:
        raise SystemExit(2)

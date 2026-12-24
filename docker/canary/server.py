#!/usr/bin/env python3
"""Sealed canary evidence for every request method; never initiate network calls."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from evidence import ControlServer, EvidenceLog, SOCKET_PATH

EVIDENCE = None
MAX_BODY_BYTES = 65536


def value_hash(value):
    return hashlib.sha256(value).hexdigest()


class Handler(BaseHTTPRequestHandler):
    server_version = "BughunterCanary/2"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(6)
        self.received = False
        self.completed = False
        self.admitted = False
        self.admission_attempted = False

    def log_message(self, format_string, *args):
        return

    def admit(self):
        if not self.admission_attempted:
            self.admission_attempted = True
            self.admitted = EVIDENCE.enter()
        return self.admitted

    def parse_failure(self):
        if not self.admit():
            self.close_connection = True
            return
        EVIDENCE.error("parse_error")
        self.record(400)
        self.close_connection = True

    def handle_one_request(self):
        try:
            super().handle_one_request()
            if not self.admitted and getattr(self, "raw_requestline", b""):
                self.parse_failure()
        except (OSError, TimeoutError, BrokenPipeError, ConnectionResetError):
            EVIDENCE.error("connection_error")
            if self.admitted:
                self.write_received()
                self.write_completed(400)
            self.close_connection = True

    def finish(self):
        try:
            super().finish()
        except (OSError, BrokenPipeError, ConnectionResetError):
            EVIDENCE.error("connection_error")
        finally:
            if self.admitted:
                EVIDENCE.exit()

    def write_received(self):
        if self.received:
            return
        self.received = True
        self.request_number = EVIDENCE.next_request()
        target = getattr(self, "path", "") or ""
        path = target.partition("?")[0]
        try:
            target.encode("ascii")
            if len(target) > 8192:
                raise ValueError("TARGET_TOO_LARGE")
        except (ValueError, UnicodeError):
            EVIDENCE.error("parse_error")
        EVIDENCE.emit(
            "received", request=self.request_number, method=getattr(self, "command", "") or "",
            path_sha256=value_hash(path.encode("utf-8")), target_sha256=value_hash(target.encode("utf-8")),
        )

    def write_completed(self, status):
        self.write_received()
        if self.completed:
            return
        self.completed = True
        EVIDENCE.emit("completed", request=self.request_number, response_status=status)

    def record(self, status):
        self.write_received()
        self.write_completed(status)

    def send_error(self, code, message=None, explain=None):
        if not self.admit():
            self.close_connection = True
            return
        EVIDENCE.error("http_error")
        self.record(code)
        super().send_error(code, message, explain)

    def handle_request(self):
        self.received = False
        self.completed = False
        if not self.admit():
            self.close_connection = True
            return
        self.write_received()
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY_BYTES or self.headers.get("Transfer-Encoding"):
            EVIDENCE.error("bad_framing")
            self.record(400)
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        try:
            body = self.rfile.read(length) if length else b""
        except (OSError, TimeoutError, BrokenPipeError, ConnectionResetError):
            EVIDENCE.error("incomplete_body")
            self.write_completed(400)
            self.close_connection = True
            return
        if len(body) != length:
            EVIDENCE.error("incomplete_body")
        status = 200 if self.command == "GET" and length >= 0 else 405
        self.record(status)
        self.send_response(status)
        body = b"ok\n" if status == 200 else b""
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

    do_GET = handle_request
    do_HEAD = handle_request
    do_POST = handle_request
    do_PUT = handle_request
    do_PATCH = handle_request
    do_DELETE = handle_request
    do_OPTIONS = handle_request
    do_TRACE = handle_request
    do_CONNECT = handle_request


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    EVIDENCE = EvidenceLog("canary")
    EVIDENCE.start()
    ControlServer(EVIDENCE, SOCKET_PATH).start()
    Server(("0.0.0.0", 8080), Handler).serve_forever()

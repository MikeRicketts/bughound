#!/usr/bin/env python3
"""Fixed-upstream HTTP witness with paired, numbered request records."""
import hashlib
import http.client
import itertools
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

UPSTREAM_ADDRESS = "172.31.10.2"
UPSTREAM_PORT = 8080
MAX_TARGET_LENGTH = 8192
MAX_BODY_BYTES = 65536
MAX_RESPONSE_BYTES = 1024 * 1024
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}
REQUEST_LOCK = threading.Lock()
REQUEST_COUNTER = itertools.count(1)


def emit(record):
    print(json.dumps(record, separators=(",", ":"), sort_keys=True), flush=True)


def value_hash(value):
    return hashlib.sha256(value).hexdigest()


class Handler(BaseHTTPRequestHandler):
    server_version = "BughunterWitness/1"
    sys_version = ""

    def log_message(self, format_string, *args):
        # Access logs could duplicate request data in a non-JSON format.
        return

    def write_received(self):
        if self.received:
            return
        route, separator, query = self.path.partition("?")
        raw_segments = query.split("&") if separator else []
        query_records = []
        for segment in raw_segments:
            raw_name, equals, raw_value = segment.partition("=")
            value = unquote_plus(raw_value) if equals else ""
            query_records.append({
                "name": unquote_plus(raw_name),
                "value_sha256": value_hash(value.encode("utf-8")),
                "segment_sha256": value_hash(segment.encode("utf-8")),
            })
        header_records = [
            {"name": name.lower(), "value_sha256": value_hash(value.encode("utf-8"))}
            for name, value in self.headers.items()
        ]
        with REQUEST_LOCK:
            self.request_number = next(REQUEST_COUNTER)
            self.received = True
            emit({
                "schema": 1,
                "event": "received",
                "request": self.request_number,
                "method": self.command,
                "route": route,
                "query": query_records,
                "headers": header_records,
            })

    def write_completed(self, status, request_body):
        if not self.received:
            self.write_received()
        if self.completed:
            return
        with REQUEST_LOCK:
            self.completed = True
            emit({
                "schema": 1,
                "event": "completed",
                "request": self.request_number,
                "response_status": status,
                "body_length": len(request_body),
                "body_sha256": value_hash(request_body),
            })

    def reply(self, status, response_body, response_headers, request_body):
        # Completion must reach the trusted log before the client can exit.
        self.write_completed(status, request_body)
        self.close_connection = True
        self.send_response(status)
        for name, value in response_headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(response_body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(response_body)

    def refuse(self, status, request_body):
        self.reply(
            status,
            b"witness request rejected\n",
            [("Content-Type", "text/plain")],
            request_body,
        )

    def proxy(self):
        self.received = False
        self.completed = False
        self.request_number = None
        body = b""
        self.write_received()
        try:
            if not self.path.startswith("/") or len(self.path.encode("utf-8")) > MAX_TARGET_LENGTH:
                self.refuse(400, body)
                return
            if self.headers.get("Transfer-Encoding"):
                self.refuse(400, body)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY_BYTES:
                self.refuse(413, body)
                return
            body = self.rfile.read(length) if length else b""
            if len(body) != length:
                self.refuse(400, body)
                return

            headers = {
                name: value for name, value in self.headers.items()
                if name.lower() not in HOP_BY_HOP and name.lower() not in {"host", "content-length"}
            }
            headers["Host"] = "app:8080"
            headers["Connection"] = "close"
            if length:
                headers["Content-Length"] = str(length)
            connection = http.client.HTTPConnection(UPSTREAM_ADDRESS, UPSTREAM_PORT, timeout=5)
            try:
                connection.request(self.command, self.path, body=body, headers=headers)
                response = connection.getresponse()
                response_body = response.read(MAX_RESPONSE_BYTES + 1)
                if len(response_body) > MAX_RESPONSE_BYTES:
                    self.refuse(502, body)
                    return
                response_headers = [
                    (name, value) for name, value in response.getheaders()
                    if name.lower() not in HOP_BY_HOP and name.lower() != "content-length"
                ]
                self.reply(response.status, response_body, response_headers, body)
            finally:
                connection.close()
        except (BrokenPipeError, ConnectionResetError):
            return
        except (OSError, http.client.HTTPException):
            if not self.completed:
                try:
                    self.refuse(502, body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

    do_GET = proxy
    do_HEAD = proxy
    do_POST = proxy
    do_PUT = proxy
    do_PATCH = proxy
    do_DELETE = proxy


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    Server(("0.0.0.0", 8080), Handler).serve_forever()

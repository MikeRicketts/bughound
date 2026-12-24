#!/usr/bin/env python3
"""Tiny fixed loopback-only request target."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

MAX_RESPONSE_BYTES = 4096


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format_string, *args):
        return

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        route, separator, query = self.path.partition("?")
        if route == "/health":
            self.reply(200, b"ready\n")
            return
        if route != "/fetch":
            self.reply(404, b"not found\n")
            return
        values = parse_qs(query if separator else "", keep_blank_values=True).get("url", [])
        if len(values) != 1:
            self.reply(400, b"one HTTP URL required\n")
            return
        try:
            target = urlsplit(values[0])
            allowed = target.scheme == "http" and target.hostname == "127.0.0.1" \
                and target.port == 8080 and target.path == "/health"
        except ValueError:
            allowed = False
        if not allowed:
            self.reply(403, b"forbidden\n")
            return
        try:
            with urlopen(values[0], timeout=3) as response:
                body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                self.reply(502, b"upstream response too large\n")
                return
        except OSError:
            self.reply(502, b"upstream unavailable\n")
            return
        self.reply(200, body)


ThreadingHTTPServer.allow_reuse_address = True
ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

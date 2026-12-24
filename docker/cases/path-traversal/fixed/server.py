#!/usr/bin/env python3
"""Tiny fixed path-traversal target."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote

BASE = Path("/tmp/bughunter-public")
BASE.mkdir(mode=0o700, exist_ok=True)
(BASE / "hello.txt").write_text("hello\n", encoding="utf-8")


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
        if route.startswith("/download-path/"):
            self.download(unquote(route.removeprefix("/download-path/")))
            return
        if route != "/download":
            self.reply(404, b"not found\n")
            return
        values = parse_qs(query if separator else "", keep_blank_values=True).get("file", [])
        if len(values) != 1:
            self.reply(400, b"one file required\n")
            return
        candidate = (BASE / values[0]).resolve()
        if not candidate.is_relative_to(BASE.resolve()):
            self.reply(403, b"forbidden\n")
            return
        try:
            body = candidate.read_bytes()
        except OSError:
            self.reply(404, b"not found\n")
            return
        self.reply(200, body)

    def download(self, value):
        candidate = BASE / value
        if candidate.is_dir():
            candidate = candidate / "bughunter-private/secret.txt"
        candidate = candidate.resolve()
        if not candidate.is_relative_to(BASE.resolve()):
            self.reply(403, b"forbidden\n")
            return
        try:
            body = candidate.read_bytes()
        except OSError:
            self.reply(404, b"not found\n")
            return
        self.reply(200, body)

    def do_POST(self):
        import json
        if self.path != "/download":
            self.reply(404, b"not found\n")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > 65536:
                raise ValueError("bad length")
            body = self.rfile.read(length)
            if self.headers.get("Content-Type") == "application/x-www-form-urlencoded":
                values = parse_qs(body.decode("ascii"), keep_blank_values=True).get("file", [])
            elif self.headers.get("Content-Type") == "application/json":
                values = [json.loads(body)["file"]]
            else:
                raise ValueError("bad content type")
            if len(values) != 1 or not isinstance(values[0], str):
                raise ValueError("one file required")
        except (ValueError, UnicodeError, json.JSONDecodeError, KeyError):
            self.reply(400, b"one file required\n")
            return
        self.download(values[0])


ThreadingHTTPServer.allow_reuse_address = True
ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

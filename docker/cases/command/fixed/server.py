#!/usr/bin/env python3
"""Tiny fixed argument-vector command target."""
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

MAX_INPUT_BYTES = 512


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
        if route != "/convert":
            self.reply(404, b"not found\n")
            return
        values = parse_qs(query if separator else "", keep_blank_values=True).get("text", [])
        if len(values) != 1 or len(values[0].encode("utf-8")) > MAX_INPUT_BYTES:
            self.reply(400, b"one bounded text value required\n")
            return
        result = subprocess.run(["/bin/echo", values[0]], stdout=subprocess.DEVNULL, check=False)
        self.reply(200 if result.returncode == 0 else 500, b"converted\n" if result.returncode == 0 else b"command failed\n")


ThreadingHTTPServer.allow_reuse_address = True
ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

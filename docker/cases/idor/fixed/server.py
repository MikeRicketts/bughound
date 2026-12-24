#!/usr/bin/env python3
"""Tiny fixed object-ownership target."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

RECORDS = Path("/tmp/bughunter-records")
OBJECT_IDS = {"attacker", "victim"}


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
        if route != "/record":
            self.reply(404, b"not found\n")
            return
        values = parse_qs(query if separator else "", keep_blank_values=True).get("object_id", [])
        if len(values) != 1 or values[0] not in OBJECT_IDS:
            self.reply(400, b"one known object ID required\n")
            return
        if values[0] != "attacker":
            self.reply(403, b"forbidden\n")
            return
        try:
            body = (RECORDS / f"{values[0]}.txt").read_bytes()
        except OSError:
            self.reply(404, b"not found\n")
            return
        self.reply(200, body)


ThreadingHTTPServer.allow_reuse_address = True
ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

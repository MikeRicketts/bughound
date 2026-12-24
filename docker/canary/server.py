#!/usr/bin/env python3
"""Record harmless incoming requests on stdout; never initiate network calls."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format_string, *args):
        # Keep only structured CANARY records in the evidence log.
        return

    def do_GET(self):
        print(f"CANARY path={self.path}", flush=True)
        body = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


ThreadingHTTPServer.allow_reuse_address = True
ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

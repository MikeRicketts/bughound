#!/usr/bin/env python3
"""Tiny intentionally vulnerable product search. The planted secret is in another table."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
from urllib.parse import parse_qs, urlsplit

DATABASE = "/tmp/bughunter-shop.db"


def find_products(connection, name):
    query = f"SELECT name FROM products WHERE name = '{name}'"
    return [row[0] for row in connection.execute(query)]


class Handler(BaseHTTPRequestHandler):
    database = DATABASE

    def log_message(self, format_string, *args):
        return

    def reply(self, status, value):
        body = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/health":
            self.reply(200, {"status": "ready"})
            return
        names = parse_qs(parts.query).get("name", [])
        if parts.path != "/products" or len(names) != 1:
            self.reply(404, {"error": "not found"})
            return
        connection = sqlite3.connect(self.database)
        try:
            self.reply(200, {"products": find_products(connection, names[0])})
        except sqlite3.Error:
            self.reply(500, {"error": "database error"})
        finally:
            connection.close()


if __name__ == "__main__":
    ThreadingHTTPServer.allow_reuse_address = True
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

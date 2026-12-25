#!/usr/bin/env python3
"""Tiny fixed notes app. Every visitor is the user "attacker"."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3

DATABASE = "/tmp/bughunter-notes.db"
ME = "attacker"


def change_note(connection, number, text):
    return connection.execute("UPDATE notes SET text = ? WHERE id = ? AND owner = ?", (text, number, ME)).rowcount


def add_to_bundle(connection, number):
    return connection.execute("INSERT INTO bundle SELECT ?, id FROM notes WHERE id = ? AND owner = ?", (ME, number, ME)).rowcount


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

    def answer(self):
        kind, _, number = self.path.strip("/").partition("/")
        length = int(self.headers.get("Content-Length") or 0)
        value = json.loads(self.rfile.read(length)) if length else {}
        if self.command == "GET" and kind == "health":
            return 200, {"status": "ready"}  # Before the seeder makes the database.
        connection = sqlite3.connect(self.database, timeout=5)
        try:
            with connection:
                if self.command == "GET" and kind == "notes" and number.isdigit():
                    row = connection.execute("SELECT text FROM notes WHERE id = ? AND owner = ?", (int(number), ME)).fetchone()
                    return (200, {"text": row[0]}) if row else (404, {"error": "not found"})
                if self.command == "PUT" and kind == "notes" and number.isdigit():
                    done = change_note(connection, int(number), str(value.get("text")))
                    return (200, {"changed": done}) if done else (404, {"error": "not found"})
                if self.command == "POST" and kind == "bundle":
                    done = add_to_bundle(connection, int(value.get("note_id")))
                    return (201, {"added": done}) if done else (404, {"error": "not found"})
                if self.command == "GET" and kind == "bundle":
                    rows = connection.execute("SELECT text FROM notes JOIN bundle ON note_id = id WHERE bundle.owner = ?", (ME,))
                    return 200, {"notes": [row[0] for row in rows]}
                return 404, {"error": "not found"}
        except (sqlite3.Error, TypeError, ValueError, AttributeError):
            return 400, {"error": "bad request"}
        finally:
            connection.close()

    def handle_request_line(self):
        self.reply(*self.answer())

    do_GET = do_PUT = do_POST = handle_request_line


if __name__ == "__main__":
    ThreadingHTTPServer.allow_reuse_address = True
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

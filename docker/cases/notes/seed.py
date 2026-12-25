#!/usr/bin/env python3
"""Fixed stdin seeder: one note for each user, with the secret in the victim's."""
import json
import os
import re
import sqlite3
import sys

if len(sys.argv) != 1:
    raise SystemExit(64)
data = sys.stdin.buffer.read(4097)
if len(data) > 4096:
    raise SystemExit(64)
try:
    request = json.loads(data)
except (UnicodeDecodeError, json.JSONDecodeError):
    raise SystemExit(64)
if set(request) != {"secret"} or not isinstance(request["secret"], str) or not re.fullmatch(r"[a-f0-9]{64}", request["secret"]):
    raise SystemExit(64)

DATABASE = "/tmp/bughunter-notes.db"


def seed(path, secret):
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    connection = sqlite3.connect(path)
    with connection:
        connection.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT, text TEXT)")
        connection.execute("CREATE TABLE bundle (owner TEXT, note_id INTEGER)")
        connection.execute("INSERT INTO notes VALUES (1, 'attacker', 'my own note'), (2, 'victim', ?)", (secret,))
    connection.close()


if __name__ == "__main__":
    seed(DATABASE, request["secret"])

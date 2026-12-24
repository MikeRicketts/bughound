#!/usr/bin/env python3
"""Fixed stdin seeder: one public product, and the secret in a table no route reads."""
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

DATABASE = "/tmp/bughunter-shop.db"


def seed(path, secret):
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    connection = sqlite3.connect(path)
    with connection:
        connection.execute("CREATE TABLE products (name TEXT)")
        connection.execute("CREATE TABLE private_notes (note TEXT)")
        connection.execute("INSERT INTO products VALUES ('apple')")
        connection.execute("INSERT INTO private_notes VALUES (?)", (secret,))
    connection.close()


seed(DATABASE, request["secret"])

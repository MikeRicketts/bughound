#!/usr/bin/env python3
"""Print a hash of the victim's notes. The manager compares it before and after a proof."""
import hashlib
import json
import sqlite3
import sys

if len(sys.argv) != 1 or json.loads(sys.stdin.buffer.read(4097)) != {}:
    raise SystemExit(64)
connection = sqlite3.connect("file:/tmp/bughunter-notes.db?mode=ro", uri=True, timeout=5)
rows = connection.execute("SELECT id, owner, text FROM notes WHERE owner = 'victim' OR id = 2 ORDER BY id").fetchall()
connection.close()
print(json.dumps({"state": hashlib.sha256(json.dumps(rows).encode("utf-8")).hexdigest()}))

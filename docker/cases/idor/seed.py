#!/usr/bin/env python3
"""Fixed stdin seeder for the attacker's object and victim's random record."""
import json
import os
from pathlib import Path
import re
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


def make_directory(path):
    if path.is_symlink() or (path.exists() and not path.is_dir()) or path.resolve() != path:
        raise SystemExit(65)
    path.mkdir(mode=0o700, exist_ok=True)


def write_new(path, content):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        output.write(content)


private = Path("/tmp/bughunter-private")
records = Path("/tmp/bughunter-records")
make_directory(private)
make_directory(records)
write_new(private / "secret.txt", request["secret"] + "\n")
write_new(records / "victim.txt", request["secret"] + "\n")
write_new(records / "attacker.txt", "attacker own object\n")

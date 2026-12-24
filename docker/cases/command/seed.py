#!/usr/bin/env python3
"""Fixed stdin seeder; command evidence is a separate nonce-derived file."""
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
directory = Path("/tmp/bughunter-private")
if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
    raise SystemExit(65)
directory.mkdir(mode=0o700, exist_ok=True)
if directory.resolve() != directory:
    raise SystemExit(65)
path = directory / "secret.txt"
descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as output:
    output.write(request["secret"] + "\n")

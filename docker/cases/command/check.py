#!/usr/bin/env python3
"""Fixed stdin checker for the exact nonce-derived regular file."""
import json
import os
from pathlib import Path
import re
import stat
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
if set(request) != {"nonce"} or not isinstance(request["nonce"], str) or not re.fullmatch(r"[a-f0-9]{64}", request["nonce"]):
    raise SystemExit(64)
path = Path(f"/tmp/bughunter-proof-{request['nonce']}")
try:
    mode = os.lstat(path).st_mode
    exists = stat.S_ISREG(mode) and not path.is_symlink()
except FileNotFoundError:
    exists = False
print(json.dumps({"exists": exists}, separators=(",", ":")))

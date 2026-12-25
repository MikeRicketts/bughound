#!/usr/bin/env python3
"""Hand this run's secret to start.py, which saves it as the other user through the app itself."""
import json
import os
import re
import socket
import sys

request = json.loads(sys.stdin.buffer.read(4097))
if set(request) != {"secret"} or not re.fullmatch(r"[a-f0-9]{64}", request["secret"]):
    raise SystemExit(64)
with socket.socket(socket.AF_UNIX) as control:
    control.settimeout(30)
    control.connect(os.environ.get("BUGHUNTER_CONTROL", "/tmp/bughunter-plant.sock"))
    control.sendall(request["secret"].encode())
    if control.recv(20) != b"ok":
        raise SystemExit(65)

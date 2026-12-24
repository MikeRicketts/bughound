#!/usr/bin/env python3
import json
import re
import sys

raw = sys.stdin.buffer.read(8193)
if len(raw) > 8192:
    raise SystemExit(64)
try:
    request = json.loads(raw)
except (UnicodeDecodeError, json.JSONDecodeError):
    raise SystemExit(64)
if set(request) != {"secret", "credentials"} or not re.fullmatch(r"[a-f0-9]{64}", request.get("secret", "")):
    raise SystemExit(64)
if set(request["credentials"]) != {"attacker", "victim"}:
    raise SystemExit(64)
users = {}
for role in ("attacker", "victim"):
    person = request["credentials"][role]
    if set(person) != {"username", "password"} or person["username"] != role or not re.fullmatch(r"[a-f0-9]{32}", person["password"]):
        raise SystemExit(64)
    users[role] = {"password": person["password"]}
document = {
    "users": users,
    "records": {"attacker": "attacker own object", "victim": request["secret"]},
}
with open("/tmp/bughunter-users.json", "x", encoding="utf-8") as output:
    json.dump(document, output, separators=(",", ":"))

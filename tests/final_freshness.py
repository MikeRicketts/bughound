#!/usr/bin/env python3
"""Validate and print container IDs from all four successful final executions."""
import json
from pathlib import Path
import sys

ROLES = ("app", "canary", "witness", "probe")
DISPLAY_ROLES = ("app", "probe", "witness", "canary")


def fresh_executions(events, case_id):
    names = {f"bughunter-{case_id}-{role}": role for role in ROLES}
    selected = []
    for event in events:
        if not isinstance(event, dict) or event.get("Action") != "create":
            continue
        actor = event.get("Actor") or {}
        attributes = actor.get("Attributes") or {}
        role = names.get(attributes.get("name"))
        if role is None:
            continue
        container_id = event.get("id") or actor.get("ID")
        if not isinstance(container_id, str) or not container_id:
            raise ValueError("container create event has no ID")
        selected.append((role, container_id))
    if len(selected) != 16:
        raise ValueError(f"expected 16 target container creates, found {len(selected)}")
    identifiers = [container_id for _, container_id in selected]
    if len(set(identifiers)) != 16:
        raise ValueError("a container ID was reused between final executions")
    records = []
    for execution in range(4):
        group = selected[execution * 4:(execution + 1) * 4]
        if [role for role, _ in group] != list(ROLES):
            raise ValueError(f"execution {execution + 1} has wrong container role order")
        by_role = dict(group)
        records.append({role: by_role[role] for role in DISPLAY_ROLES})
    return records


def main(arguments):
    if len(arguments) != 3:
        print("usage: final_freshness.py EVENTS.jsonl CASE_ID", file=sys.stderr)
        return 64
    try:
        events = [json.loads(line) for line in Path(arguments[1]).read_text(encoding="utf-8").splitlines() if line]
        records = fresh_executions(events, arguments[2])
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"freshness audit failed: {error}", file=sys.stderr)
        return 1
    for number, record in enumerate(records, 1):
        values = " ".join(f"{role}={record[role]}" for role in DISPLAY_ROLES)
        print(f"FINAL_EXECUTION_{number} {values}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

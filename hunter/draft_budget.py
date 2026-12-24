"""Persistent, verifier-owned draft limits for one internally identified hunt."""
import json
import os
from pathlib import Path
import re
import secrets
import threading

HYPOTHESIS_LIMIT = 15
HUNT_LIMIT = 40
HYPOTHESIS_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")


class DraftLimitError(Exception):
    pass


class BudgetStateError(Exception):
    pass


def canonical(state):
    return json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")


def valid_state(state):
    if not isinstance(state, dict) or set(state) != {"schema", "hunt_id", "hunt", "hypotheses"}:
        return False
    if state["schema"] != 1 or not isinstance(state["hunt_id"], str) or not re.fullmatch(r"[a-f0-9]{64}", state["hunt_id"]):
        return False
    if type(state["hunt"]) is not int or not 0 <= state["hunt"] <= HUNT_LIMIT:
        return False
    hypotheses = state["hypotheses"]
    if not isinstance(hypotheses, dict) or len(hypotheses) > HUNT_LIMIT:
        return False
    for name, count in hypotheses.items():
        if not isinstance(name, str) or not HYPOTHESIS_PATTERN.fullmatch(name):
            return False
        if type(count) is not int or not 1 <= count <= HYPOTHESIS_LIMIT:
            return False
    return sum(hypotheses.values()) == state["hunt"]


class DraftBudget:
    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.Lock()
        if self.path.exists():
            self.state = self.load()
        else:
            self.state = {"schema": 1, "hunt_id": secrets.token_hex(32), "hunt": 0, "hypotheses": {}}
            try:
                self.save(self.state, exclusive=True)
            except BudgetStateError:
                if not self.path.exists():
                    raise
                self.state = self.load()

    def load(self):
        try:
            raw = self.path.read_bytes()
            if len(raw) > 1024 * 1024:
                raise BudgetStateError("draft budget state is too large")
            state = json.loads(raw)
        except BudgetStateError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise BudgetStateError("draft budget state is unreadable") from error
        if not valid_state(state) or raw != canonical(state):
            raise BudgetStateError("draft budget state is invalid")
        return state

    def save(self, state, exclusive=False):
        temporary = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
        try:
            with temporary.open("xb" if exclusive else "wb") as output:
                output.write(canonical(state))
                output.flush()
                os.fsync(output.fileno())
            temporary.chmod(0o600)
            temporary.replace(self.path)
        except OSError as error:
            raise BudgetStateError("draft budget state cannot be written") from error
        finally:
            temporary.unlink(missing_ok=True)

    def consume(self, hypothesis_id):
        if not isinstance(hypothesis_id, str) or not HYPOTHESIS_PATTERN.fullmatch(hypothesis_id):
            raise ValueError("invalid hypothesis ID")
        with self.lock:
            if self.state["hunt"] >= HUNT_LIMIT:
                raise DraftLimitError("HUNT_DRAFT_LIMIT")
            hypotheses = self.state["hypotheses"]
            if hypotheses.get(hypothesis_id, 0) >= HYPOTHESIS_LIMIT:
                raise DraftLimitError("HYPOTHESIS_DRAFT_LIMIT")
            updated = dict(self.state)
            updated["hypotheses"] = dict(hypotheses)
            updated["hypotheses"][hypothesis_id] = hypotheses.get(hypothesis_id, 0) + 1
            updated["hunt"] += 1
            self.save(updated)
            self.state = updated
            return {"hypothesis": updated["hypotheses"][hypothesis_id], "hunt": updated["hunt"]}

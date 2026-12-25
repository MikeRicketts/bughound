"""One hunt, one area: which entry points it must deal with, and whether it has.

A model that only reads tends to stop early. Here "finished" means that every entry point
in the area was tested, or the line that makes it safe was quoted and checked.

Then comes a second pass. The first one mostly sends one direct request per route, which
misses bugs where the attacker must first make an access rule true. So the model must
list the rules that grant access and try to meet their conditions itself.
"""
from __future__ import annotations

import json
from pathlib import Path

from tools import Tool, ToolError

SKIP = {"middleware", "controller"}  # These hold routes; they are not requests themselves.
DEFAULT_TESTS = 8
AREA_SIZE = 12
RESULTS = ("tested", "protected", "not_reachable")
DEFAULT_RULES = 3
SEVERAL_TESTS = 4  # Tests with several requests that the second pass needs.
SECOND_PASS = """The direct requests are done. Now do a second pass over the same area, because the bugs that are left usually need a step first.

Go back to the code and find the rules that decide whether someone may read or change a record. Include the ones in shared helper files, and conditions inside database queries. Look closely at every OR, and at rules that depend on another record: a share, a membership, a parent, a list of IDs, a name, a token or a default.

For each rule, ask which facts make it true and who controls each fact. Then try to make it true yourself with ordinary requests from your own account, for example by creating, editing, sharing, copying, importing or syncing a record of your own that names the other user's record. After that, make the request the rule should have refused. Some rules need two or three steps before the last one. Put them in `before` and `after`.

Record each rule with `close_rule`."""


def check_area(area):
    """Raise ValueError unless this is a usable "area" from a hunt config."""
    if not isinstance(area, dict) or not {"name", "files"} <= set(area) <= {"name", "files", "focus", "min_tests", "min_rules"}:
        raise ValueError('an area needs "name" and "files", and may have "focus", "min_tests" and "min_rules"')
    if not all(isinstance(area.get(key, ""), str) for key in ("name", "focus")) or not area["name"]:
        raise ValueError("the area's name and focus must be text")
    if not isinstance(area["files"], list) or not area["files"] or not all(isinstance(name, str) for name in area["files"]):
        raise ValueError("the area's files must be a list of paths inside the app")
    if type(area.get("min_tests", DEFAULT_TESTS)) is not int or not 1 <= area.get("min_tests", DEFAULT_TESTS) <= 30:
        raise ValueError("min_tests must be a whole number from 1 to 30")
    if type(area.get("min_rules", DEFAULT_RULES)) is not int or not 0 <= area.get("min_rules", DEFAULT_RULES) <= 10:
        raise ValueError("min_rules must be a whole number from 0 to 10; 0 leaves out the second pass")
    return area


def in_area(entries, area):
    """The area's entry points in a fixed order, so their numbers survive a restart."""
    return sorted((e for e in entries if e["file"] in area["files"] and e["kind"] not in SKIP),
                  key=lambda e: (e["file"], e["line"], e["method"], e["path"]))


def split(entries, size=AREA_SIZE):
    """Group files into areas of about this many entry points. Files are never split."""
    counts = {}
    for entry in entries:
        if entry["kind"] not in SKIP:
            counts[entry["file"]] = counts.get(entry["file"], 0) + 1
    areas, total = [], 0
    for name in sorted(counts):
        if not areas or total + counts[name] > size or Path(name).parent != Path(areas[-1][-1]).parent:
            areas.append([])
            total = 0
        areas[-1].append(name)
        total += counts[name]
    return areas


class Coverage:
    def __init__(self, area, entries, proofs, folder):
        self.area, self.proofs, self.path = area, proofs, Path(folder) / "coverage.json"
        self.entries = in_area(entries, area)
        self.need = area.get("min_tests", DEFAULT_TESTS)
        self.need_rules = area.get("min_rules", DEFAULT_RULES)
        saved = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}
        self.closed, self.second = saved.get("closed", {}), saved.get("second_pass")

    def describe(self, number):
        entry = self.entries[number - 1]
        return f"{number}. {entry['method'] or entry['kind']} {entry['path']} ({entry['file']}:{entry['line']})"

    def tools(self):
        words = {"type": "string"}
        return [Tool("close_entry", "Say how one entry point in your area ended. The hunt can only finish when all are closed.", self.close, {
            "number": {"type": "integer", "description": "Its number in the list of your area"},
            "result": {"type": "string", "enum": list(RESULTS), "description": "tested: you sent a run_proof against it. "
                       "protected: a check stops every attack you could think of. not_reachable: an attacker cannot use it"},
            "reason": {"type": "string", "description": "What you tried, or how the check works and why it cannot be got around"},
            "idea": {"type": "string", "description": "For tested: the idea name you used in run_proof"},
            "file": words, "line": {"type": "integer"},
            "code": {"type": "string", "description": "For the other two: the exact line that protects it or makes it unreachable"},
        }, ("number", "result", "reason"))] + ([Tool("close_rule", "Second pass only: record one rule that grants access, and what happened when you tried to make it true yourself.", self.close_rule, {
            "file": words, "line": {"type": "integer"}, "code": {"type": "string", "description": "The exact line of the rule"},
            "condition": {"type": "string", "description": "What makes the rule true, and who controls it"},
            "attempt": {"type": "string", "description": "How you tried to make it true from your own account, and what happened"},
            "idea": {"type": "string", "description": "The idea name of the run_proof you sent for this during the second pass"},
            "blocked_by": {"type": "object", "description": "Only if no test is possible: the line that stops an attacker from meeting the condition",
                           "properties": {"file": words, "line": {"type": "integer"}, "code": words}, "required": ["file", "line", "code"]},
        }, ("file", "line", "code", "condition", "attempt"))] if self.need_rules else [])

    def close(self, number, result, reason, idea="", file="", line=0, code=""):
        if not 1 <= number <= len(self.entries):
            raise ToolError(f"choose a number from 1 to {len(self.entries)}")
        if result not in RESULTS:
            raise ToolError(f"result must be one of: {', '.join(RESULTS)}")
        if len(reason.strip()) < 20:
            raise ToolError("give the reason in a full sentence")
        record = {"entry": self.describe(number), "result": result, "reason": reason}
        if result == "tested":
            if idea not in self.proofs.data["drafts"]:
                raise ToolError("tested needs the name of an idea that run_proof has already run")
            record["idea"] = idea
        else:
            step = {"file": file, "line": line, "code": code}
            self.proofs._check_trace([step])
            record["check"] = step
        self.closed[str(number)] = record
        self.save()
        left = len(self.entries) - len(self.closed)
        return f"Closed. {left} left in this area, {self.tests()} of at least {self.need} different tests sent."

    def close_rule(self, file, line, code, condition, attempt, idea="", blocked_by=None):
        if self.second is None:
            raise ToolError("close every entry point and send enough tests first; the second pass starts when you say you are finished")
        if min(len(condition.strip()), len(attempt.strip())) < 20:
            raise ToolError("give the condition and the attempt in full sentences")
        rule = {"file": file, "line": line, "code": code}
        self.proofs._check_trace([rule])
        record = {**rule, "condition": condition, "attempt": attempt}
        if idea:
            if self.proofs.data["drafts"].get(idea, [None, None])[1] not in self._new():
                raise ToolError("idea must name a different test that run_proof sent during this second pass")
            record["idea"] = idea
        elif blocked_by:
            if (blocked_by.get("file"), blocked_by.get("line")) == (file, line):
                raise ToolError("blocked_by must be another line than the rule itself")
            self.proofs._check_trace([blocked_by])
            record["blocked_by"] = blocked_by
        else:
            raise ToolError("give the idea you tested it with, or the line that blocks every attempt")
        self.second["rules"][f"{file}:{line}"] = record
        self.save()
        return f"Recorded. {len(self.second['rules'])} of at least {self.need_rules} rules, {self._several()} of at least {SEVERAL_TESTS} tests with several requests."

    def _new(self):
        """The tests sent since the second pass began."""
        return self.proofs.data["tested"][self.second["began_at"]:]

    def _several(self):
        return len(set(self._new()) & set(self.proofs.data["several"]))

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps({"area": self.area["name"], "entry_points": len(self.entries), "tests": self.tests(),
                                         "min_tests": self.need, "closed": self.closed, "second_pass": self.second}, indent=2) + "\n", encoding="utf-8")

    def tests(self):
        return len(self.proofs.data["tested"])

    def missing(self):
        """What still has to be done before this hunt may finish, or None."""
        parts = []
        still_open = [n for n in range(1, len(self.entries) + 1) if str(n) not in self.closed]
        if still_open:
            parts.append("These entry points are not closed yet:\n" + "\n".join(self.describe(n) for n in still_open))
        if self.tests() < self.need:
            parts.append(f"You have sent {self.tests()} different tests and this area needs at least {self.need}. "
                         "Test the assumptions you are least sure of, including checks that look right.")
        if parts or not self.need_rules:
            return "\n\n".join(parts) or None
        began = self.second is None
        if began:
            self.second = {"began_at": self.tests(), "rules": {}}
            self.save()
        if self.proofs.data["out_of_tests"]:
            return None  # More work is not possible. The summary says so.
        rules, several = len(self.second["rules"]), self._several()
        if rules >= self.need_rules and several >= SEVERAL_TESTS:
            return None
        return ((SECOND_PASS + "\n\n" if began else "The second pass is not done. ")
                + f"You have recorded {rules} rules and need at least {self.need_rules}. You have sent {several} new tests with several requests and need at least {SEVERAL_TESTS}.")

    def summary(self):
        self.save()
        counts = {name: sum(item["result"] == name for item in self.closed.values()) for name in RESULTS}
        return (f"Area {self.area['name']}: {len(self.closed)} of {len(self.entries)} entry points closed "
                f"({counts['tested']} tested, {counts['protected']} protected, {counts['not_reachable']} not reachable), {self.tests()} different tests sent" + self._second_summary())

    def _second_summary(self):
        if not self.need_rules:
            return ""
        if self.second is None:
            return ". The second pass did not start"
        return (f". Second pass: {len(self.second['rules'])} access rules checked, {self._several()} new tests with several requests"
                + (". It ran out of tests" if self.proofs.data["out_of_tests"] else ""))

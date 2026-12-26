"""One hunt, one area: which entry points it must deal with, and whether it has.

A model that only reads tends to stop early. Here "finished" means that every entry point
in the area was tested, or the line that makes it safe was quoted and checked.

Then comes a second pass. The first one mostly sends one direct request per route, which
misses bugs where the attacker must first make an access rule true. So the model must
list the rules that grant access and try to meet their conditions itself.

A model also stops as soon as it has done what was asked, even when it still has doubts.
So it must write down its suspicions before it may test, and settle each one. When it is
finished, a fresh hunter with no memory of the first one gets the notes and the tries that
were kept back, and must look for something else.
"""
from __future__ import annotations

import json
from pathlib import Path

from prove import MAX_DRAFTS
from prove import check_trace
from tools import Tool, ToolError

SKIP = {"middleware", "controller"}  # These hold routes; they are not requests themselves.
SLOW_KEYS = {"file", "line", "kind", "method", "path", "handler", "code"}
DEFAULT_TESTS = 8
AREA_SIZE = 12
RESULTS = ("tested", "protected", "not_reachable")
READ_RESULTS = ("lead", "protected", "not_reachable")  # When there is no running copy to test.
DEFAULT_RULES = 3
SEVERAL_TESTS = 4  # Tests with several requests that the second pass needs.
DEFAULT_SUSPICIONS = 6
OUTCOMES = ("tested", "blocked", "lead")
FRESH_TRIES = 10  # Kept back from the first hunter.
FIRST_READS, READS_PER_ANSWER = 30, 6  # How much a second look may read before it has to answer something.
FRESH_TESTS, FRESH_SUSPICIONS = 8, 3
FIRST_TRIES = MAX_DRAFTS - FRESH_TRIES
SECOND_PASS = """The direct requests are done. Now do a second pass over the same area, because the bugs that are left usually need a step first.

Go back to the code and find the rules that decide whether someone may read or change a record. Include the ones in shared helper files, and conditions inside database queries. Look closely at every OR, and at rules that depend on another record: a share, a membership, a parent, a list of IDs, a name, a token or a default.

For each rule, ask which facts make it true and who controls each fact. Then try to make it true yourself with ordinary requests from your own account, for example by creating, editing, sharing, copying, importing or syncing a record of your own that names the other user's record. After that, make the request the rule should have refused. Some rules need two or three steps before the last one. Put them in `before` and `after`.

Record each rule with `close_rule`."""


def check_area(area):
    """Raise ValueError unless this is a usable "area" from a hunt config."""
    if not isinstance(area, dict) or not {"name", "files"} <= set(area) <= {"name", "files", "lines", "focus", "slow", "min_tests", "min_rules", "min_suspicions", "fresh", "recheck"}:
        raise ValueError('an area needs "name" and "files", and may have "lines", "focus", "slow", "min_tests", "min_rules", "min_suspicions", "fresh" and "recheck"')
    if not all(isinstance(area.get(key, ""), str) for key in ("name", "focus")) or not area["name"]:
        raise ValueError("the area's name and focus must be text")
    if not isinstance(area["files"], list) or not area["files"] or not all(isinstance(name, str) for name in area["files"]):
        raise ValueError("the area's files must be a list of paths inside the app")
    slow = area.get("slow", [])  # Written by slow.py. Saved with the area, so that the numbers stay the same after a restart.
    if not isinstance(slow, list) or not all(isinstance(item, dict) and set(item) == SLOW_KEYS and type(item["line"]) is int and all(isinstance(item[key], str) for key in SLOW_KEYS - {"line"}) for item in slow):
        raise ValueError("slow must be a list of slow patterns, as the areas command writes them")
    if "lines" in area and not (isinstance(area["lines"], list) and len(area["lines"]) == 2 and all(type(n) is int for n in area["lines"]) and 1 <= area["lines"][0] <= area["lines"][1]):
        raise ValueError("lines must be the first and last line of the area")
    if type(area.get("min_tests", DEFAULT_TESTS)) is not int or not 1 <= area.get("min_tests", DEFAULT_TESTS) <= 30:
        raise ValueError("min_tests must be a whole number from 1 to 30")
    if type(area.get("min_rules", DEFAULT_RULES)) is not int or not 0 <= area.get("min_rules", DEFAULT_RULES) <= 10:
        raise ValueError("min_rules must be a whole number from 0 to 10; 0 leaves out the second pass")
    if type(area.get("min_suspicions", DEFAULT_SUSPICIONS)) is not int or not 0 <= area.get("min_suspicions", DEFAULT_SUSPICIONS) <= 15:
        raise ValueError("min_suspicions must be a whole number from 0 to 15; 0 leaves them out")
    if type(area.get("fresh", True)) is not bool:
        raise ValueError("fresh must be true or false; false leaves out the fresh hunter")
    if type(area.get("recheck", True)) is not bool:
        raise ValueError("recheck must be true or false; false leaves out the second look at what a reader dismissed")
    return area


def in_area(entries, area):
    """The area's entry points in a fixed order, so their numbers survive a restart. Its slow patterns come last."""
    first, last = area.get("lines") or (0, float("inf"))
    return sorted((e for e in entries if e["file"] in area["files"] and e["kind"] not in SKIP and first <= e["line"] <= last),
                  key=lambda e: (e["file"], e["line"], e["method"], e["path"])) + area.get("slow", [])


def split(entries, size=AREA_SIZE):
    """Group files into areas of about this many entry points. Only a very large file is split, by line."""
    counts, areas, total, large = {}, [], 0, []
    for entry in entries:
        if entry["kind"] not in SKIP:
            counts.setdefault(entry["file"], []).append(entry["line"])
    for name in sorted(counts):
        lines, parts = sorted(counts[name]), round(len(counts[name]) / size)
        if parts > 1:
            starts = sorted({lines[len(lines) * part // parts] for part in range(parts)}) + [10 ** 6 + 1]
            starts[0] = 1
            large += [{"files": [name], "lines": [first, after - 1]} for first, after in zip(starts, starts[1:])]
    counts = {name: len(lines) for name, lines in counts.items() if round(len(lines) / size) <= 1}
    for name in sorted(counts):
        if not areas or total + counts[name] > size or Path(name).parent != Path(areas[-1][-1]).parent:
            areas.append([])
            total = 0
        areas[-1].append(name)
        total += counts[name]
    # Reading an area costs about the same with 2 entry points as with 12, so small neighbours are read together.
    joined = []
    for names in areas:
        if joined and sum(counts[name] for name in joined[-1] + names) <= size:
            joined[-1] += names
        else:
            joined.append(names)
    return sorted([{"files": names} for names in joined] + large, key=lambda area: (area["files"][0], area.get("lines", [0])[0]))


class Coverage:
    def __init__(self, area, entries, proofs, folder, reading=False):
        self.reading, self.results = reading, READ_RESULTS if reading else RESULTS
        self.outcomes = tuple(name for name in OUTCOMES if name != "tested" or not reading)
        self.area, self.proofs, self.path = area, proofs, Path(folder) / "coverage.json"
        self.entries = in_area(entries, area)
        self.need = 0 if reading else area.get("min_tests", DEFAULT_TESTS)
        self.need_rules = 0 if reading else area.get("min_rules", DEFAULT_RULES)
        saved = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}
        self.closed, self.second = saved.get("closed", {}), saved.get("second_pass")
        self.need_suspicions = area.get("min_suspicions", DEFAULT_SUSPICIONS)
        self.suspicions, self.fresh, self.recheck = saved.get("suspicions", []), saved.get("fresh"), saved.get("recheck")
        proofs.gate = self.gate

    def describe(self, number):
        entry = self.entries[number - 1]
        return f"{number}. {entry['method'] or entry['kind']} {entry['path']} ({entry['file']}:{entry['line']})"

    def tools(self):
        words = {"type": "string"}
        return [Tool("close_entry", "Say how one entry point in your area ended. The hunt can only finish when all are closed.", self.close, {
            "number": {"type": "integer", "description": "Its number in the list of your area"},
            "result": {"type": "string", "enum": list(self.results), "description": ("lead: you saved a bug in it with record_finding. " if self.reading else "tested: you sent a run_proof against it. ") +
                       "protected: a check stops every attack you could think of. not_reachable: an attacker cannot use it"},
            "reason": {"type": "string", "description": "What you tried, or how the check works and why it cannot be got around"},
            "idea": {"type": "string", "description": f"For {self.results[0]}: the idea name you used"},
            "file": words, "line": {"type": "integer"},
            "code": {"type": "string", "description": "For the other two: the exact line that protects it or makes it unreachable"},
        }, ("number", "result", "reason"))] + ([Tool("close_rule", "Second pass only: record one rule that grants access, and what happened when you tried to make it true yourself.", self.close_rule, {
            "file": words, "line": {"type": "integer"}, "code": {"type": "string", "description": "The exact line of the rule"},
            "condition": {"type": "string", "description": "What makes the rule true, and who controls it"},
            "attempt": {"type": "string", "description": "How you tried to make it true from your own account, and what happened"},
            "idea": {"type": "string", "description": "The idea name of the run_proof you sent for this during the second pass"},
            "blocked_by": {"type": "object", "description": "Only if no test is possible: the line that stops an attacker from meeting the condition",
                           "properties": {"file": words, "line": {"type": "integer"}, "code": words}, "required": ["file", "line", "code"]},
        }, ("file", "line", "code", "condition", "attempt"))] if self.need_rules else []) + self.suspicion_tools()

    def suspicion_tools(self):
        words = {"type": "string"}
        return [Tool("note_suspicion", "Write down one place in the code that might be wrong, before you test it.", self.note, {
            "file": words, "line": {"type": "integer"}, "code": {"type": "string", "description": "The exact line"},
            "doubt": {"type": "string", "description": "What the code takes for granted here, and why that might not hold"},
            "attack": {"type": "string", "description": "What an attacker would send, and what they would gain"},
        }, ("file", "line", "code", "doubt", "attack")), Tool("settle_suspicion", "Say how one of your suspicions ended.", self.settle, {
            "number": {"type": "integer", "description": "The number note_suspicion gave it"},
            "result": {"type": "string", "enum": list(self.outcomes), "description": ("" if self.reading else "tested: a run_proof answered it. ") + "blocked: another line stops all of the harm. If it only stops part of it, so that one protection is still lost, that is a lead. "
                       "lead: you could not settle it, or only part of it is stopped, and you saved it with record_finding"},
            "reason": {"type": "string", "description": "What happened, in a full sentence"},
            "idea": {"type": "string", "description": "For tested and lead: the idea name"},
            "blocked_by": {"type": "object", "description": "For blocked: the line that stops it. It is never the line of the suspicion itself: if that one looks safe because of what it calls, give the line there",
                           "properties": {"file": words, "line": {"type": "integer"}, "code": words}, "required": ["file", "line", "code"]},
        }, ("number", "result", "reason"))]

    def _round(self):
        return "fresh" if self.fresh else "first"

    def _mine(self):
        return [item for item in self.suspicions if item["by"] == self._round()]

    def _need_noted(self):
        return FRESH_SUSPICIONS if self.fresh else self.need_suspicions

    def note(self, file, line, code, doubt, attack):
        if min(len(doubt.strip()), len(attack.strip())) < 20:
            raise ToolError("give the doubt and the attack in full sentences")
        step = {"file": file, "line": line, "code": code}
        check_trace(self.proofs.files, [step])
        if any((item["file"], item["line"]) == (file, step["line"]) for item in self.suspicions):
            raise ToolError("this line was already written down; look for something else")
        self.suspicions.append({"number": len(self.suspicions) + 1, "by": self._round(), **step, "doubt": doubt, "attack": attack})
        self.save()
        return f"Suspicion {len(self.suspicions)} saved. You have {len(self._mine())} of at least {self._need_noted()}."

    def settle(self, number, result, reason, idea="", blocked_by=None):
        item = next((item for item in self._mine() if item["number"] == number), None)
        if item is None:
            raise ToolError("that is not the number of one of your suspicions")
        if result not in self.outcomes:
            raise ToolError(f"result must be one of: {', '.join(self.outcomes)}")
        if len(reason.strip()) < 20:
            raise ToolError("give the reason in a full sentence")
        settled = {"result": result, "reason": reason}
        if result == "blocked":
            if not isinstance(blocked_by, dict):
                raise ToolError("blocked needs blocked_by: the line that stops it")
            check_trace(self.proofs.files, [blocked_by])
            if (blocked_by["file"], blocked_by["line"]) == (item["file"], item["line"]):
                raise ToolError("blocked_by must be another line than the suspicion itself")
            settled["blocked_by"] = blocked_by
        elif result == "tested" and idea not in self.proofs.data["drafts"]:
            raise ToolError("tested needs the name of an idea that run_proof has already run")
        elif result == "lead" and idea not in [finding["id"] for finding in self.proofs.data["findings"]]:
            raise ToolError("save it with record_finding first, then give that idea name")
        else:
            settled["idea"] = idea
        item["settled"] = settled
        self.save()
        return f"Settled. {len(self._unsettled())} of your suspicions are still open."

    def _unsettled(self):
        return [item for item in self._mine() if "settled" not in item]

    def _open_suspicions(self):
        """What is left to do about suspicions, as a list of texts."""
        parts, noted = [], len(self._mine())
        if noted < self._need_noted() and not self.used_up():
            parts.append(f"You have written down {noted} suspicions and need at least {self._need_noted()}.")
        if self._unsettled():
            parts.append("Settle these suspicions with settle_suspicion:\n" + "\n".join(f"{i['number']}. {i['file']}:{i['line']} {i['doubt'][:200]}" for i in self._unsettled()))
        return parts

    def behind(self):
        """What to say early in the run when too few suspicions are written down, or None."""
        noted, need = len(self._mine()), self._need_noted()
        if noted >= need or self.used_up():
            return None
        return (f"You have written down {noted} suspicions and need at least {need}. Stop opening new files for now. Go through what you have already read and "
                "write down the places that take something for granted, one note_suspicion call each. They do not have to be certain. Then go on.")

    def used_up(self):
        """No more tests are possible in this round."""
        return self.proofs.data["out_of_tests"] or (not self.reading and self.fresh is None and self.area.get("fresh", True) and self.proofs.data["tries"] >= FIRST_TRIES)

    def gate(self):
        """Why run_proof may not run now, or None."""
        noted = len(self._mine())
        if noted < self._need_noted():
            return (f"read the code first and write down at least {self._need_noted()} suspicions with note_suspicion; you have {noted}. "
                    "Look for what the code takes for granted, not only for missing checks")
        if self.used_up() and not self.proofs.data["out_of_tests"]:
            return "no tries left for you; the others are kept for a fresh hunter. Close what is open and save unproven ideas as leads"
        return None

    def begin_fresh(self):
        if self.fresh is None:
            self.fresh = {"began_at": self.tests()}
            self.save()

    def notes(self):
        """What the first hunter did, for the fresh one."""
        lines = ["Entry points:"]
        lines += [f"- {item['entry']}: {item['result']}. {item['reason'][:300]}" for _, item in sorted(self.closed.items(), key=lambda pair: int(pair[0]))]
        lines += ["", "Suspicions:"] + [f"- {i['file']}:{i['line']} {i['doubt'][:300]} Outcome: {i['settled']['result']}. {i['settled']['reason'][:300]}"
                                        for i in self.suspicions if i["by"] == "first" and "settled" in i]
        lines += ["", "Access rules:"] + [f"- {where} {rule['attempt'][:300]}" for where, rule in ((self.second or {}).get("rules") or {}).items()]
        lines += ["", "Findings already saved:"] + [f"- {item['title']} ({item['state']})" for item in self.proofs.data["findings"]]
        return "\n".join(lines)

    def missing_fresh(self):
        """What the fresh hunter still has to do, or None."""
        parts, sent = self._open_suspicions(), self.tests() - self.fresh["began_at"]
        if sent < FRESH_TESTS and not self.used_up():
            parts.append(f"You have sent {sent} new tests and need at least {FRESH_TESTS}. Try what nobody has tried yet.")
        return "\n\n".join(parts) or None

    def begin_recheck(self):
        """Fix the list of what the reader dismissed or left open. Returns whether there is anything to look at."""
        if self.recheck is None:
            items = []
            for item in self.suspicions:
                settled = item.get("settled")
                if settled is None or settled["result"] == "blocked":
                    line = (settled or {}).get("blocked_by")
                    items.append({"about": f"Suspicion at {item['file']}:{item['line']} `{item['code'].strip()[:200]}`\n   {item['doubt'][:500]}\n   Attack: {item['attack'][:300]}",
                                  "reason": settled["reason"][:600] if settled else "", "line": line})
            for _, item in sorted(self.closed.items(), key=lambda pair: int(pair[0])):
                if item["result"] == "protected":
                    items.append({"about": f"Entry point {item['entry'].split('. ', 1)[1]}", "reason": item["reason"][:600], "line": item["check"]})
            self.recheck = {"items": items, "answers": {}}
            self.save()
        return bool(self.recheck["items"])

    def dismissed(self):
        """The list for the second reader."""
        lines = []
        for number, item in enumerate(self.recheck["items"], 1):
            lines += [f"{number}. {item['about']}", f"   Dismissed because: {item['reason']}" if item["reason"] else "   Never settled."]
            if item["line"]:
                lines.append(f"   Line given: {item['line']['file']}:{item['line']['line']} `{item['line']['code'].strip()[:200]}`")
        return "\n".join(lines + ["", "Findings already saved:"] + [f"- {item['title']}" for item in self.proofs.data["findings"]])

    def recheck_tools(self):
        words = {"type": "string"}
        return [Tool("answer_dismissal", "Say whether one dismissal on the list is right.", self.answer, {
            "number": {"type": "integer", "description": "Its number in the list"},
            "result": {"type": "string", "enum": ["right", "wrong"], "description": "right: you followed the code to the end and nothing gets through. wrong: something does, and you saved it with record_finding"},
            "reason": {"type": "string", "description": "What you followed, from the request to the last use, in full sentences"},
            "file": words, "line": {"type": "integer"},
            "code": {"type": "string", "description": "For right: the exact line where the value or the access is used for the last time, after every check and every change"},
            "idea": {"type": "string", "description": "For wrong: the idea name of the finding"},
        }, ("number", "result", "reason"))]

    def answer(self, number, result, reason, file="", line=0, code="", idea=""):
        if not 1 <= number <= len(self.recheck["items"]):
            raise ToolError(f"choose a number from 1 to {len(self.recheck['items'])}")
        if result not in ("right", "wrong"):
            raise ToolError("result must be right or wrong")
        if len(reason.strip()) < 20:
            raise ToolError("give the reason in a full sentence")
        record = {"result": result, "reason": reason}
        if result == "wrong":
            if idea not in [finding["id"] for finding in self.proofs.data["findings"]]:
                raise ToolError("save it with record_finding first, then give that idea name")
            record["idea"] = idea
        else:
            step = {"file": file, "line": line, "code": code}
            check_trace(self.proofs.files, [step])
            record["used_at"] = step
        self.recheck["answers"][str(number)] = record
        self.save()
        return f"Saved. {len(self.recheck['items']) - len(self.recheck['answers'])} left."

    def missing_recheck(self):
        left = [str(number) for number in range(1, len(self.recheck["items"]) + 1) if str(number) not in self.recheck["answers"]]
        return f"Answer these numbers of the list with answer_dismissal: {', '.join(left)}." if left else None

    def read_in_recheck(self):
        """Count one look at the code in the second look, and refuse it while too few answers were sent.

        Asking did not help: most second looks read until their last turns, and then answered everything in a hurry or not at all."""
        answers, reads = len(self.recheck["answers"]), self.recheck.get("reads", 0)
        if answers < len(self.recheck["items"]) and reads >= FIRST_READS + READS_PER_ANSWER * answers:
            raise ToolError("answer at least one number with answer_dismissal before you read more. Take one you have read enough about. "
                            "You can answer the same number again later if you find that it was not right")
        self.recheck["reads"] = reads + 1
        self.save()

    def behind_recheck(self):
        """What to say early in the second look when no answer was sent yet, or None."""
        return None if self.recheck["answers"] else "You have not answered any number yet. Send the answers you already have with answer_dismissal, then go on."

    def close(self, number, result, reason, idea="", file="", line=0, code=""):
        if not 1 <= number <= len(self.entries):
            raise ToolError(f"choose a number from 1 to {len(self.entries)}")
        if result not in self.results:
            raise ToolError(f"result must be one of: {', '.join(self.results)}")
        if len(reason.strip()) < 20:
            raise ToolError("give the reason in a full sentence")
        record = {"entry": self.describe(number), "result": result, "reason": reason}
        if result == "tested":
            if idea not in self.proofs.data["drafts"]:
                raise ToolError("tested needs the name of an idea that run_proof has already run")
            record["idea"] = idea
        elif result == "lead":
            if idea not in [finding["id"] for finding in self.proofs.data["findings"]]:
                raise ToolError("save it with record_finding first, then give that idea name")
            record["idea"] = idea
        else:
            step = {"file": file, "line": line, "code": code}
            check_trace(self.proofs.files, [step])
            record["check"] = step
        self.closed[str(number)] = record
        self.save()
        left = len(self.entries) - len(self.closed)
        if self.reading:
            return f"Closed. {left} left in this area."
        return f"Closed. {left} left in this area, {self.tests()} of at least {self.need} different tests sent."

    def close_rule(self, file, line, code, condition, attempt, idea="", blocked_by=None):
        if self.second is None:
            raise ToolError("close every entry point and send enough tests first; the second pass starts when you say you are finished")
        if min(len(condition.strip()), len(attempt.strip())) < 20:
            raise ToolError("give the condition and the attempt in full sentences")
        rule = {"file": file, "line": line, "code": code}
        check_trace(self.proofs.files, [rule])
        record = {**rule, "condition": condition, "attempt": attempt}
        if idea:
            if self.proofs.data["drafts"].get(idea, [None, None])[1] not in self._new():
                raise ToolError("idea must name a different test that run_proof sent during this second pass")
            record["idea"] = idea
        elif blocked_by:
            check_trace(self.proofs.files, [blocked_by])
            if (blocked_by["file"], blocked_by["line"]) == (file, rule["line"]):
                raise ToolError("blocked_by must be another line than the rule itself")
            record["blocked_by"] = blocked_by
        else:
            raise ToolError("give the idea you tested it with, or the line that blocks every attempt")
        self.second["rules"][f"{file}:{rule['line']}"] = record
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
                                         "min_tests": self.need, "closed": self.closed, "second_pass": self.second,
                                         "suspicions": self.suspicions, "fresh": self.fresh, "recheck": self.recheck}, indent=2) + "\n", encoding="utf-8")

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
        parts += self._open_suspicions()
        if parts or not self.need_rules:
            return "\n\n".join(parts) or None
        began = self.second is None
        if began:
            self.second = {"began_at": self.tests(), "rules": {}}
            self.save()
        if self.used_up():
            return None  # More work is not possible. The summary says so.
        rules, several = len(self.second["rules"]), self._several()
        if rules >= self.need_rules and several >= SEVERAL_TESTS:
            return None
        return ((SECOND_PASS + "\n\n" if began else "The second pass is not done. ")
                + f"You have recorded {rules} rules and need at least {self.need_rules}. You have sent {several} new tests with several requests and need at least {SEVERAL_TESTS}.")

    def summary(self):
        self.save()
        counts = {name: sum(item["result"] == name for item in self.closed.values()) for name in self.results}
        return (f"Area {self.area['name']}: {len(self.closed)} of {len(self.entries)} entry points closed "
                f"({', '.join(f'{number} ' + name.replace('_', ' ') for name, number in counts.items())}), {'read only' if self.reading else f'{self.tests()} different tests sent'}" + self._second_summary() + self._fresh_summary())

    def _fresh_summary(self):
        text = ""
        if self.suspicions:
            done = [item["settled"]["result"] for item in self.suspicions if "settled" in item]
            text = f". Suspicions: {len(self.suspicions)} written down ({done.count('tested')} tested, {done.count('blocked')} blocked, {done.count('lead')} saved as leads, {len(self.suspicions) - len(done)} open)"
        if self.recheck:
            wrong = sum(item["result"] == "wrong" for item in self.recheck["answers"].values())
            text += f". Second look: {len(self.recheck['answers'])} of {len(self.recheck['items'])} dismissals checked, {wrong} were wrong"
        if self.fresh:
            return text + f". Fresh hunter: {self.tests() - self.fresh['began_at']} new tests"
        return text + (". The fresh hunter did not start" if self.area.get("fresh", True) and not self.reading else "")

    def _second_summary(self):
        if not self.need_rules:
            return ""
        if self.second is None:
            return ". The second pass did not start"
        return (f". Second pass: {len(self.second['rules'])} access rules checked, {self._several()} new tests with several requests"
                + (". It ran out of tests" if self.proofs.data["out_of_tests"] and not self.fresh else ""))

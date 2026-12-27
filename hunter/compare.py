"""After every part of an app was read: compare the places that do the same job.

Each reader sees one part of the app, so nobody notices that one of two places skips a step the other one takes.
The readers did write down which line protects each entry point. This conversation starts from that list."""
from __future__ import annotations

import json
from pathlib import Path

import hunt
import loop
from prove import ProofTools, check_trace
from tools import FileTools, Tool, ToolError

LIMITS = {"max_turns": 120, "max_seconds": 3600}
FEWEST, MOST = 5, 20  # Pairs it has to compare. In between it is one for every six entry points.
MAX_LIST = 100_000
TASK = """

## You compare

Other readers went through this app, each through one part of it. Below is every entry point with the line that is said to protect it. Nobody has compared the parts with each other, and that is your job: find places that do the same job in different ways, and see whether one of them leaves out a step that the other one takes.

Places that often do the same job:

- signing up, logging in, logging in another way, resetting a password, accepting an invitation
- the page and the API for the same data, and an old and a new version of either
- creating, editing, editing many at once, copying, importing
- showing one record, the list, the search, the export, the count, the notification
- the owner's page and what an admin or a guest sees of the same saved text
- sending a file and having the server fetch it
- a request from a person and the same work done by a webhook, a command or a background job

Work like this:

1. Pick pairs from the list where a difference would matter to somebody's data or account. Start with every way to get a session or a login, then take the pairs that are protected by different lines. Take many kinds of jobs: after two safe pairs of one kind, such as editing against deleting, go on to another kind.
2. Open both, down to the line that reads, changes or shows the data. Write down for each what is checked, what is changed and what is reset before and after that line.
3. Send each pair with `compare_places` as soon as you know it. If one side leaves out a step and somebody can use that, save it with `record_finding` first.

A difference is not a bug by itself. Say who could do what with it. One kind always counts: one place refuses a value and the other saves it. Save that as a lead of `low` severity, even if people can only do it to their own records. Do not save what is on the list as a lead already, but the same place can have another bug that is not on it. The list can have gaps where a reader ran out of room, so use `search` for a place that should exist and is not on it.

"""


class Compare:
    def __init__(self, files, proofs, folder, entries):
        self.files, self.proofs, self.path = files, proofs, Path(folder) / "compare.json"
        self.need = max(FEWEST, min(MOST, entries // 6))
        self.pairs = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else []

    def tools(self):
        words = {"type": "string"}
        place = {"type": "object", "description": "The line that reads, changes or shows the data: file, line and the exact code",
                 "properties": {"file": words, "line": {"type": "integer"}, "code": words}, "required": ["file", "line", "code"]}
        return [Tool("compare_places", "Write down one pair of places that do the same job, and how they differ.", self.compare, {
            "job": {"type": "string", "description": "What both of them do, in one sentence"},
            "first": place, "second": place,
            "difference": {"type": "string", "description": "Which checks, changes or resets one has and the other does not, in full sentences"},
            "result": {"type": "string", "enum": ["safe", "lead"], "description": "safe: nobody gains anything from the difference. lead: somebody does, or one place saves a value that the other refuses, and you saved it with record_finding"},
            "idea": {"type": "string", "description": "For lead: the idea name of the finding"},
        }, ("job", "first", "second", "difference", "result"))]

    def compare(self, job, first, second, difference, result, idea=""):
        if len(job.strip()) < 10 or len(difference.strip()) < 40:
            raise ToolError("give the job in a sentence and the difference in full sentences")
        if result not in ("safe", "lead"):
            raise ToolError("result must be safe or lead")
        check_trace(self.files, [first, second])
        places = sorted((step["file"], step["line"]) for step in (first, second))
        if places[0] == places[1]:
            raise ToolError("first and second must be two different places")
        if any(pair["places"] == [list(place) for place in places] for pair in self.pairs):
            raise ToolError("this pair was already sent; take another one")
        if result == "lead" and idea not in [finding["id"] for finding in self.proofs.data["findings"]]:
            raise ToolError("save it with record_finding first, then give that idea name")
        self.pairs.append({"job": job, "first": first, "second": second, "places": [list(place) for place in places], "difference": difference, "result": result, "idea": idea if result == "lead" else ""})
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.pairs, indent=1) + "\n", encoding="utf-8")
        temporary.replace(self.path)
        return f"Saved. {len(self.pairs)} of at least {self.need} pairs."

    def missing(self):
        return f"You have compared {len(self.pairs)} pairs and need at least {self.need}." if len(self.pairs) < self.need else None

    def behind(self):
        return None if self.pairs else "You have not sent a pair yet. Send what you already know with compare_places, then go on."


def listing(coverages):
    """The list for the opening, from the coverage files of the readers."""
    lines = []
    for data in coverages:
        for _, item in sorted((data.get("closed") or {}).items(), key=lambda pair: int(pair[0])):
            entry, check = item["entry"].split(". ", 1)[-1], item.get("check") or {}
            if item["result"] == "lead":
                lines.append(f"- {entry}: saved as a lead already ({item.get('idea')})")
            elif item["result"] == "protected" and check:
                lines.append(f"- {entry}: {check['file']}:{check['line']} `{check['code'].strip()[:100]}`")
    return lines


def run(client, snapshot, folder, notes, lines, role="compare", **options):
    files = FileTools(snapshot)
    details = json.loads((Path(snapshot) / "snapshot.json").read_text(encoding="utf-8"))
    proofs = ProofTools({}, files, folder, {"repo": details.get("repo"), "commit": details.get("commit")}, model=client.config["roles"][role]["model"])
    pairs, shown = Compare(files, proofs, folder, len(lines)), "\n".join(lines)
    if len(shown) > MAX_LIST:
        shown = shown[:MAX_LIST].rsplit("\n", 1)[0] + "\n- The list goes on. Look for the rest with search."
    task = "\n".join(["## Notes about this app", "", hunt.READING, "", notes]) + TASK + loop.UNTRUSTED + shown
    start = [{"role": "system", "content": hunt.PROMPT.read_text(encoding="utf-8")}, {"role": "user", "content": task}]
    summary = loop.run(client, role, start, files.tools() + proofs.tools() + pairs.tools(), folder, missing=pairs.missing, behind=pairs.behind, **{**LIMITS, **options})
    return {**summary, "coverage": f"Compared {len(pairs.pairs)} pairs of places that do the same job. {sum(pair['result'] == 'lead' for pair in pairs.pairs)} of them became leads."}

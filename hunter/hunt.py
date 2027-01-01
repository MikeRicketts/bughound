"""Start one hunt: the instructions, the map and the tools, then the shared loop."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

import coverage
import loop
import map as mapper
from prove import BUG_TYPES, MAX_DRAFTS, ProofTools
from tools import FileTools

PROMPTS = Path(__file__).resolve().parents[1] / "prompts"
MAX_ENTRIES, MAX_README, MAX_TREE = 300, 8000, 200
AREA_LIMITS = {"max_turns": 120, "max_seconds": 5400}  # Room to test everything; the cost cap still applies.
FRESH_LIMITS = {"max_turns": 80, "max_seconds": 2700}
FRESH = """

## You are the fresh hunter

Another hunter has already been through this area. Its notes are below. It did what it was asked and stopped, so assume that it missed something. Its notes can be wrong: a refused request only shows that this one request was refused.

Do not repeat its tests. Read the code yourself, look where it did not look, and doubt what it took for granted. Good places are helper files it did not mention, two features that handle the same record differently, what happens after something is deleted, ended or unshared, unusual types and missing fields, and lists that hold someone else's IDs.

First write down at least {suspicions} suspicions of your own with `note_suspicion`. Then send at least {tests} new tests with `run_proof`, and settle each suspicion with `settle_suspicion`. You have {tries} tries.

{notes}"""
RECHECK = """

## You are the second reader

Another reader went through this area and dismissed what is on the list below. Some of these dismissals are wrong, and a bug that is dismissed is lost, because nobody looks again. Answer every number with `answer_dismissal`. You do not have to close entry points or write down suspicions.

Take them one at a time, and send each answer as soon as you have it. Answers that you keep for the end are lost if you run out of room.

Do not start from the reason that is given. Open the code and follow the value yourself, from the request to the last place that uses it.

- A check only covers what comes after it if nothing changes the value in between. Read every line between the check and the use, and look for decoding, joining, replacing and changed settings.
- Read the function that does the checking. Do not trust its name or its comments.
- Look at which right is checked, and at everything the answer contains. A check for one kind of data does not cover another kind.
- Compare with other code in the app that does the same job. A protective step that is there and missing here is a bug.
- A test in the project shows what the code does. It does not show that the people whose data it is agreed to it.
- The reason can belong to another item. Then nobody has answered this one.

Save what gets through with `record_finding`, unless it is saved already, and then answer `wrong` with its idea name. If it is right, say so and go on: most of them are.

{listed}"""
RECHECK_LIMITS = {"max_turns": 80, "max_seconds": 2400}
READ_LIMITS = {"max_turns": 160, "max_seconds": 3600}  # A cheap model takes many small turns; the cost cap still applies.
ROLES = ("hunt", "read", "read_cheap", "compare")
RANKS = {"high": 0, "medium": 1, "low": 2, "unranked": 3}


def instructions(reading=False):
    """The same bugs for everybody, and then how to test, or how to work without a running copy. A reader never hears about tests it cannot run."""
    return "\n".join((PROMPTS / name).read_text(encoding="utf-8") for name in ("bugs.md", "read.md" if reading else "hunt.md"))


def load_config(path):
    """Written by a person: which bug types can be proved on this app, and how it is set up."""
    config = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(config, dict) or set(config) - {"area", "role", "compare"} != {"cases", "notes"} or not isinstance(config["notes"], str):
        raise ValueError("the hunt config needs \"cases\" and \"notes\", and may have \"area\", \"role\" and \"compare\"")
    if not isinstance(config["cases"], dict) or not all(k in BUG_TYPES and isinstance(v, str) for k, v in config["cases"].items()):
        raise ValueError(f"cases must map a bug type to a case ID; the types are {', '.join(BUG_TYPES)}")
    if "area" in config:
        coverage.check_area(config["area"])
    if "role" in config and (config["role"] not in ROLES or (config["role"] != "hunt") != (not config["cases"])):
        raise ValueError("role must be hunt with cases, or read or read_cheap without any")
    lines = config.get("compare")
    if (config.get("role") == "compare") != bool(lines) or lines and not (isinstance(lines, list) and all(isinstance(line, str) for line in lines)):
        raise ValueError("the role compare needs \"compare\", a list of lines, and no other role may have it")
    return config


def entry_points(snapshot):
    saved = Path(snapshot) / "map.json"
    return json.loads(saved.read_text(encoding="utf-8")) if saved.exists() else mapper.list_entry_points(snapshot)


def handler(code, entries, entry):
    """The function behind an address, for lists of addresses such as urls.py. Empty if the entry is in that function itself."""
    part = code.at(entry["file"], entry["line"])
    if not part or part.kind != "value":
        return ""
    later = [e["line"] for e in entries if e["file"] == entry["file"] and e["line"] > entry["line"]]
    found = [p for p in code.leads_to(part, (entry["line"], min([*later, entry["line"] + 8]) - 1)) if p.kind != "value"]
    return " -> " + ", ".join(f"{p.file}:{p.name}" for p in found[:3]) if found else ""


def area_lines(found, area, reading=False, code=None):
    """The numbered entry points this hunt must close, and a short note about the rest."""
    mine = coverage.in_area(found["entry_points"], area)
    lines = [f"## Your area: {area['name']}", "", "Hunt here only. Read other files when the path leads there. Other hunts cover the rest of the app.", "",
             "Files: " + ", ".join(area["files"]) + (f", lines {area['lines'][0]} to {area['lines'][1]}" if "lines" in area else ""), ""]
    if area.get("focus"):
        lines += [area["focus"], ""]
    noted, tries = area.get("min_suspicions", coverage.DEFAULT_SUSPICIONS), coverage.FIRST_TRIES if area.get("fresh", True) else MAX_DRAFTS
    if noted:
        lines += [f"First read the code and write down at least {noted} suspicions with `note_suspicion`: places where the code takes something for granted that an attacker might control. "
                  + ("" if reading else "You cannot test before that. ") + "Settle each one with `settle_suspicion`. If you cannot settle a suspicion, save it as a lead instead of dropping it.", ""]
    if reading:
        lines += ["Close every entry point below with `close_entry`, as you go and not at the end. Quote the line that protects it, or name the finding you saved for it. "
                  "A login check does not protect against another logged-in user. You cannot finish before all are closed.", ""]
    else:
        lines += [f"Send at least {area.get('min_tests', coverage.DEFAULT_TESTS)} different tests with `run_proof`, and close every entry point below with `close_entry`. "
              f"You cannot finish before that. In this area you have {tries} tries in total."
              + (" When you say you are finished, you get a second pass about access rules. Keep about 12 of your tries for it."
                 if area.get("min_rules", coverage.DEFAULT_RULES) else ""), ""]
    if area.get("slow"):
        lines += ["A `slow pattern` below is not a page. Plain code timed that text pattern, and a short text like the one shown keeps it busy, twice as long for every few letters more. "
                  "Find out whether somebody can send such a text to it, and whether anything limits its length before that line. A limit after it does not help. "
                  "If nothing does, one small request can stop the app for everybody: save it as `other`, with who can send it.", ""]
    listed = [f"{number}. {e['method'] or e['kind']} {e['path']} ({e['file']}:{e['line']}) {e['code']}{handler(code, found['entry_points'], e) if code else ''}" for number, e in enumerate(mine, 1)]
    return lines + (listed or ["The script found no entry points in these files. Find out which routes lead into them."])


def opening(snapshot, notes="", area=None, extra="", reading=False):
    """The first two messages. They depend only on saved files, so a stopped run can resume."""
    snapshot = Path(snapshot)
    found = entry_points(snapshot)
    entries = sorted(found["entry_points"], key=lambda entry: RANKS.get(entry["rank"], 3))
    lines = [f"- [{e['rank']}] {e['method'] or e['kind']} {e['path']} ({e['file']}:{e['line']}) {e['code']}" for e in entries[:MAX_ENTRIES]]
    if len(entries) > MAX_ENTRIES:
        lines.append(f"- {len(entries) - MAX_ENTRIES} more are not shown. Use search to find them.")
    lines += [f"- Not checked for entry points: {item['file']} ({item['why']})" for item in found["unread"][:50]]
    root = snapshot / "source"
    tree = sorted(p.relative_to(root).as_posix() + ("/" if p.is_dir() else "") for p in root.iterdir())[:MAX_TREE]
    readme = next((p for p in sorted(root.iterdir()) if p.is_file() and p.name.lower().startswith("readme")), None)
    about = readme.read_text(encoding="utf-8", errors="replace")[:MAX_README] if readme else "There is no README."
    task = "\n".join([
        "Review this app.", "", "## Notes about this app" if reading else "## Notes for testing this app", "", notes or "None. Proofs are not set up, so record leads only.",
        "", loop.UNTRUSTED.strip(), "", *(area_lines(found, area, reading, FileTools(snapshot).code()) if area else
                                          ["## Entry points", "", *(lines or ["None were found by the script. Look for them yourself."])]),
        "", "## Top folder", "", *tree, "", "## README", "", about]) + extra
    return [{"role": "system", "content": instructions(reading)}, {"role": "user", "content": task}]


def run(client, snapshot, folder, cases=None, notes="", role="hunt", area=None, **options):
    files = FileTools(snapshot)
    details = json.loads((Path(snapshot) / "snapshot.json").read_text(encoding="utf-8"))
    target = {"repo": details.get("repo"), "commit": details.get("commit")}
    proofs = ProofTools(cases or {}, files, folder, target, model=client.config["roles"][role]["model"], **({"send": options.pop("send")} if "send" in options else {}))
    if area is None:
        return loop.run(client, role, opening(snapshot, notes, reading=not cases), files.tools() + proofs.tools(), folder, **options)
    for name in area["files"]:
        if not files.resolve(name).is_file():
            raise ValueError(f"the area names {name}, which is not a file")
    reading = not cases
    covered = coverage.Coverage(area, entry_points(snapshot)["entry_points"], proofs, folder, reading)
    if reading:
        summary = loop.run(client, role, opening(snapshot, notes, area, reading=True), files.tools() + proofs.tools() + covered.tools(), folder,
                           missing=covered.missing, behind=covered.behind, **{**READ_LIMITS, **options})
        if area.get("recheck", True) and summary["stopped"] not in ("model error", "repeating") and covered.begin_recheck():
            summary = recheck(client, snapshot, folder, notes, area, [paced(tool, covered) for tool in files.tools()] + proofs.tools() + covered.recheck_tools(), covered, summary, options)
        return {**summary, "coverage": covered.summary()}
    settings = {**AREA_LIMITS, **options}
    summary = loop.run(client, role, opening(snapshot, notes, area), files.tools() + proofs.tools() + covered.tools(), folder, missing=covered.missing, behind=covered.behind, **settings)
    if summary["finished"] and area.get("fresh", True):
        summary = fresh(client, role, snapshot, folder, notes, area, files.tools() + proofs.tools() + covered.suspicion_tools(), covered, summary, options)
    return {**summary, "coverage": covered.summary()}


def paced(tool, covered):
    """The same tool, but it only works while the second look keeps answering."""
    def run(**arguments):
        covered.read_in_recheck()
        return tool.run(**arguments)
    return replace(tool, run=run)


def recheck(client, snapshot, folder, notes, area, tools, covered, first, options):
    """A second conversation about what the reader dismissed. It has its own small spending cap."""
    folder = Path(folder) / "recheck"
    saved = folder / "opening.json"
    if not saved.exists():
        task = "\n".join(["## Notes about this app", "", notes, "", f"The area is {', '.join(area['files'])}."]) + RECHECK.format(listed=loop.UNTRUSTED + covered.dismissed())
        folder.mkdir(parents=True, exist_ok=True)
        temporary = saved.with_suffix(".tmp")
        temporary.write_text(json.dumps([{"role": "system", "content": instructions(reading=True)}, {"role": "user", "content": task}]), encoding="utf-8")
        temporary.replace(saved)
    second = loop.run(client, "recheck", json.loads(saved.read_text(encoding="utf-8")), tools, folder, missing=covered.missing_recheck, behind=covered.behind_recheck, **{**RECHECK_LIMITS, **options})
    # A second look that stops at a limit is worth less, but the first reading still counts. A refusal by the account must be seen.
    broken = {"finished": False, "stopped": second["stopped"], "error": second["error"]} if second["stopped"] == "model error" else {}
    return joined(first, second, {**first, **broken, "usd": round(first["usd"] + second["usd"], 6)}, folder)


def joined(first, second, base, folder):
    """One summary of two conversations."""
    used = {name: first["tools_used"].get(name, 0) + second["tools_used"].get(name, 0) for name in {**first["tools_used"], **second["tools_used"]}}
    summary = {**base, "turns": first["turns"] + second["turns"], "seconds": round(first["seconds"] + second["seconds"], 1), "tools_used": used,
               **{key: sorted({*first[key], *second[key]}) for key in ("models", "files_read")}}
    (folder.parent / "run.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def fresh(client, role, snapshot, folder, notes, area, tools, covered, first, options):
    """A second conversation that starts from the first one's notes. The spending cap covers both."""
    folder = Path(folder) / "fresh"
    saved = folder / "opening.json"
    covered.begin_fresh()
    if not saved.exists():  # The notes change later, and a resumed run needs the same opening.
        tries = MAX_DRAFTS - covered.proofs.data["tries"]
        extra = FRESH.format(suspicions=coverage.FRESH_SUSPICIONS, tests=min(coverage.FRESH_TESTS, tries), tries=tries, notes=loop.UNTRUSTED + covered.notes())
        folder.mkdir(parents=True, exist_ok=True)
        temporary = saved.with_suffix(".tmp")
        temporary.write_text(json.dumps(opening(snapshot, notes, {**area, "min_suspicions": 0}, extra)), encoding="utf-8")
        temporary.replace(saved)
    second = loop.run(client, role, json.loads(saved.read_text(encoding="utf-8")), tools, folder, missing=covered.missing_fresh, behind=covered.behind, **{**FRESH_LIMITS, **options})
    return joined(first, second, second, folder)

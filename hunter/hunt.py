"""Start one hunt: the instructions, the map and the tools, then the shared loop."""
from __future__ import annotations

import json
from pathlib import Path

import coverage
import loop
import map as mapper
from prove import BUG_TYPES, ProofTools
from tools import FileTools

PROMPT = Path(__file__).resolve().parents[1] / "prompts/hunt.md"
MAX_ENTRIES, MAX_README, MAX_TREE = 300, 8000, 200
AREA_LIMITS = {"max_turns": 120, "max_seconds": 5400}  # Room to test everything; the cost cap still applies.
RANKS = {"high": 0, "medium": 1, "low": 2, "unranked": 3}


def load_config(path):
    """Written by a person: which bug types can be proved on this app, and how it is set up."""
    config = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(config, dict) or set(config) - {"area"} != {"cases", "notes"} or not isinstance(config["notes"], str):
        raise ValueError("the hunt config needs \"cases\" and \"notes\", and may have \"area\"")
    if not isinstance(config["cases"], dict) or not all(k in BUG_TYPES and isinstance(v, str) for k, v in config["cases"].items()):
        raise ValueError(f"cases must map a bug type to a case ID; the types are {', '.join(BUG_TYPES)}")
    if "area" in config:
        coverage.check_area(config["area"])
    return config


def entry_points(snapshot):
    saved = Path(snapshot) / "map.json"
    return json.loads(saved.read_text(encoding="utf-8")) if saved.exists() else mapper.list_entry_points(snapshot)


def area_lines(found, area):
    """The numbered entry points this hunt must close, and a short note about the rest."""
    mine = coverage.in_area(found["entry_points"], area)
    lines = [f"## Your area: {area['name']}", "", "Hunt here only. Read other files when the path leads there. Other hunts cover the rest of the app.", "",
             "Files: " + ", ".join(area["files"]), ""]
    if area.get("focus"):
        lines += [area["focus"], ""]
    lines += [f"Send at least {area.get('min_tests', coverage.DEFAULT_TESTS)} different tests with `run_proof`, and close every entry point below with `close_entry`. "
              "You cannot finish before that."
              + (" When you say you are finished, you get a second pass about access rules. Keep about 12 of your 40 tries for it."
                 if area.get("min_rules", coverage.DEFAULT_RULES) else ""), ""]
    listed = [f"{number}. {e['method'] or e['kind']} {e['path']} ({e['file']}:{e['line']}) {e['code']}" for number, e in enumerate(mine, 1)]
    return lines + (listed or ["The script found no entry points in these files. Find out which routes lead into them."])


def opening(snapshot, notes="", area=None):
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
        "Review this app.", "", "## Notes for testing this app", "", notes or "None. Proofs are not set up, so record leads only.",
        "", loop.UNTRUSTED.strip(), "", *(area_lines(found, area) if area else
                                          ["## Entry points", "", *(lines or ["None were found by the script. Look for them yourself."])]),
        "", "## Top folder", "", *tree, "", "## README", "", about])
    return [{"role": "system", "content": PROMPT.read_text(encoding="utf-8")}, {"role": "user", "content": task}]


def run(client, snapshot, folder, cases=None, notes="", role="hunt", area=None, **options):
    files = FileTools(snapshot)
    details = json.loads((Path(snapshot) / "snapshot.json").read_text(encoding="utf-8"))
    target = {"repo": details.get("repo"), "commit": details.get("commit")}
    proofs = ProofTools(cases or {}, files, folder, target, model=client.config["roles"][role]["model"], **({"send": options.pop("send")} if "send" in options else {}))
    if area is None:
        return loop.run(client, role, opening(snapshot, notes), files.tools() + proofs.tools(), folder, **options)
    for name in area["files"]:
        if not files.resolve(name).is_file():
            raise ValueError(f"the area names {name}, which is not a file")
    covered = coverage.Coverage(area, entry_points(snapshot)["entry_points"], proofs, folder)
    summary = loop.run(client, role, opening(snapshot, notes, area), files.tools() + proofs.tools() + covered.tools(), folder,
                       missing=covered.missing, **{**AREA_LIMITS, **options})
    return {**summary, "coverage": covered.summary()}

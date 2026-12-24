"""Start one hunt: the instructions, the map and the tools, then the shared loop."""
from __future__ import annotations

import json
from pathlib import Path

import loop
import map as mapper
from prove import BUG_TYPES, ProofTools
from tools import FileTools

PROMPT = Path(__file__).resolve().parents[1] / "prompts/hunt.md"
MAX_ENTRIES, MAX_README, MAX_TREE = 300, 8000, 200
RANKS = {"high": 0, "medium": 1, "low": 2, "unranked": 3}


def load_config(path):
    """Written by a person: which bug types can be proved on this app, and how it is set up."""
    config = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(config, dict) or set(config) != {"cases", "notes"} or not isinstance(config["notes"], str):
        raise ValueError("the hunt config needs exactly \"cases\" and \"notes\"")
    if not isinstance(config["cases"], dict) or not all(k in BUG_TYPES and isinstance(v, str) for k, v in config["cases"].items()):
        raise ValueError(f"cases must map a bug type to a case ID; the types are {', '.join(BUG_TYPES)}")
    return config


def opening(snapshot, notes=""):
    """The first two messages. They depend only on saved files, so a stopped run can resume."""
    snapshot = Path(snapshot)
    saved = snapshot / "map.json"
    found = json.loads(saved.read_text(encoding="utf-8")) if saved.exists() else mapper.list_entry_points(snapshot)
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
        "", loop.UNTRUSTED.strip(), "", "## Entry points", "", *(lines or ["None were found by the script. Look for them yourself."]),
        "", "## Top folder", "", *tree, "", "## README", "", about])
    return [{"role": "system", "content": PROMPT.read_text(encoding="utf-8")}, {"role": "user", "content": task}]


def run(client, snapshot, folder, cases=None, notes="", role="hunt", **options):
    files = FileTools(snapshot)
    details = json.loads((Path(snapshot) / "snapshot.json").read_text(encoding="utf-8"))
    target = {"repo": details.get("repo"), "commit": details.get("commit")}
    proofs = ProofTools(cases or {}, files, folder, target, model=client.config["roles"][role]["model"], **({"send": options.pop("send")} if "send" in options else {}))
    return loop.run(client, role, opening(snapshot, notes), files.tools() + proofs.tools(), folder, **options)

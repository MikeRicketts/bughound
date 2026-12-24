"""Turn saved benchmark results into one table.

A case counts as found only when the proof worked on the vulnerable version, failed
on the fixed one, and a person confirmed it is the same bug.
"""
from __future__ import annotations

from collections import defaultdict
import json
from pathlib import Path

FIELDS = {"case": str, "bug_type": str, "vulnerable_reproduced": bool, "fixed_reproduced": bool,
          "human_same_bug": (bool, type(None)), "other_real": int, "false_alarms": int, "usd": (int, float),
          "minutes": (int, float), "miss_reason": str}


class ScoreError(Exception):
    pass


def load_results(folder):
    results = []
    for path in sorted(Path(folder).glob("*/result.json")):
        try:
            item = json.loads(path.read_text(encoding="utf-8"))
            for name, kind in FIELDS.items():
                value = item[name]
                if not isinstance(value, kind) or (isinstance(value, bool) and bool not in (kind if isinstance(kind, tuple) else (kind,))):
                    raise ValueError(f"{name} has the wrong type")
                if not isinstance(value, (bool, str, type(None))) and value < 0:
                    raise ValueError(f"{name} is negative")
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise ScoreError(f"{path}: {error}") from error
        results.append(item)
    if not results:
        raise ScoreError("no */result.json files were found")
    return results


def outcome(item):
    if not item["vulnerable_reproduced"]:
        return "missed"
    if item["fixed_reproduced"]:
        return "false alarm"  # It also "works" on the fixed version, so it proves nothing.
    return {True: "found", False: "different bug", None: "needs review"}[item["human_same_bug"]]


def render(results):
    cases, types = defaultdict(list), {}
    for item in results:
        if types.setdefault(item["case"], item["bug_type"]) != item["bug_type"]:
            raise ScoreError(f"{item['case']} has two different bug types")
        cases[item["case"]].append(item)

    def cell(value):
        return " ".join(str(value).split()).replace("|", "\\|")

    lines = ["| Case | Bug type | Runs that found it | Other results | Cost | Minutes |", "|---|---|---|---|---|---|"]
    by_type = defaultdict(lambda: [0, 0])
    for case, runs in sorted(cases.items()):
        outcomes = [outcome(r) for r in runs]
        hit = "found" in outcomes
        by_type[types[case]][0] += hit
        by_type[types[case]][1] += 1
        others = ", ".join(f"{outcomes.count(o)} {o}" for o in sorted(set(outcomes) - {"found"})) or "none"
        lines.append(f"| {cell(case)} | {cell(types[case])} | {outcomes.count('found')} of {len(runs)} | {others} | "
                     f"${sum(r['usd'] for r in runs):.2f} | {sum(r['minutes'] for r in runs):.0f} |")
    lines += ["", "| Bug type | Cases found |", "|---|---|"]
    lines += [f"| {cell(name)} | {hit} of {total} |" for name, (hit, total) in sorted(by_type.items())]
    found = sum(hit for hit, _ in by_type.values())
    alarms = sum(r["false_alarms"] + (outcome(r) == "false alarm") for r in results)
    lines += ["", f"**Found {found} of {len(cases)} cases** in {len(results)} runs. "
              f"{alarms} false alarms, {sum(r['other_real'] for r in results)} other real bugs, "
              f"${sum(r['usd'] for r in results):.2f} total."]
    waiting = sum(outcome(r) == "needs review" for r in results)
    if waiting:
        lines.append(f"\n{waiting} runs still need a person to confirm the bug, and are not counted as found.")
    misses = [r for r in results if outcome(r) != "found"]
    if misses:
        lines += ["", "## Misses", ""] + [
            f"- **{cell(r['case'])}** ({outcome(r)}): {cell(r['miss_reason']) or 'cause not written yet'}" for r in misses]
    return "\n".join(lines) + "\n"

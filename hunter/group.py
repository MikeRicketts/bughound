"""Find findings that one fix would solve, so that each bug is checked and reported once.

combine.py already merges findings that share most of their lines. This asks a cheap model about the
rest. It only sees the list, and nothing is dropped: the others are kept whole under the first one.
"""
from __future__ import annotations

import json
from pathlib import Path

import combine
import loop
from tools import Tool, ToolError

PROMPT = Path(__file__).resolve().parents[1] / "prompts/group.md"
SHOWN = ("type", "title", "entry_point", "impact")
MAX_TEXT, MAX_LINES = 300, 8


class Groups:
    def __init__(self, count):
        self.count, self.groups = count, []

    def same_bug(self, claims, fix):
        claims = sorted(set(claims))
        if len(claims) < 2 or not all(1 <= claim <= self.count for claim in claims):
            raise ToolError(f"name at least two different claims from 1 to {self.count}")
        if not fix.strip():
            raise ToolError("say which one change would fix all of them")
        if taken := [claim for claim in claims if any(claim in group["claims"] for group in self.groups)]:
            raise ToolError(f"already in another set: {', '.join(map(str, taken))}")
        self.groups.append({"claims": claims, "fix": fix.strip()[:500]})
        return "Saved."

    def tools(self):
        return [Tool("same_bug", "Save one set of claims that are the same bug.", self.same_bug,
                     {"claims": {"type": "array", "items": {"type": "integer"}, "description": "Numbers of the claims"},
                      "fix": {"type": "string", "description": "The one change, and the place, that fixes all of them"}}, ("claims", "fix"))]


def opening(findings):
    lines = []
    for number, finding in enumerate(findings, 1):
        lines += [f"## Claim {number}", *(f"{key}: {str(finding.get(key) or '')[:MAX_TEXT]}" for key in SHOWN),
                  *(f"  {step['file']}:{step['line']}: {str(step.get('code') or '').strip()[:160]}" for step in finding["trace"][:MAX_LINES]), ""]
    return [{"role": "system", "content": PROMPT.read_text(encoding="utf-8")}, {"role": "user", "content": loop.UNTRUSTED + "\n".join(lines)}]


def run(client, folder, findings, role="group"):
    groups = Groups(len(findings))
    summary = loop.run(client, role, opening(findings), groups.tools(), folder, max_turns=30)
    return groups.groups, summary


def fold(data, groups):
    """Keep the strongest finding of each set in the list, with the others whole inside it."""
    findings, inside = data["findings"], set()
    for group in groups:
        members = [findings[claim - 1] for claim in group["claims"]]
        best = min(members, key=combine.rank)
        others = [finding for finding in members if finding is not best]
        best["same_bug"] = [*best.get("same_bug", []), *others]
        best["one_fix"] = group["fix"]
        best.update(combine.with_replay(best, others))
        best["hunts"] = sorted({name for finding in members for name in finding["hunts"]})
        best["also"] = sorted({title for finding in members for title in (finding["title"], *finding["also"])} - {best["title"]})
        inside |= {id(finding) for finding in others}
    data["findings"] = sorted((finding for finding in findings if id(finding) not in inside), key=combine.rank)
    data["grouped"] = True

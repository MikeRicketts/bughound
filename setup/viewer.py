#!/usr/bin/env python3
"""A page for every project that shows each finding next to the code it is about.

    python3 setup/viewer.py [--hunts runs/hunts] [--out runs/overview/viewer]

Open index.html in a browser. Each page holds everything it needs, so it also works in another folder. No model
and no cost. The pages show unpublished findings, so keep them private.

The code and the findings come from strangers and from models. A page only ever shows them as text, and it tells the
browser to run no script but its own and to load nothing from anywhere.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
from pathlib import Path
import re
import sys
from urllib.parse import quote

import drafts
import overview

import combine  # These two come from hunter/, which drafts puts on the path.
import tools

ROOT = Path(__file__).resolve().parents[1]
COPIES = ("scans/*/snapshot", "downloads/*/snap", "apps/*")
WHOLE, WHOLE_SIZE, AROUND, LONG = 8_000, 600_000, 60, 2_000  # A larger file is only shown around the lines that matter.
HIDDEN = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")  # Characters that can make code look different from what it is.


def clean(value):
    return HIDDEN.sub("\ufffd", str(value or ""))


def copies(runs):
    """The saved code of every version that was read, as {commit: folder}."""
    found = {}
    for place in COPIES:
        for path in sorted(runs.glob(f"{place}/snapshot.json")):
            if (path.parent / "source").is_dir():
                found.setdefault(json.loads(path.read_text(encoding="utf-8")).get("commit"), path.parent)
    return found


def lines_of(files, name):
    """The lines of one saved file, or None. A finding may name anything, so this goes through the readers' own checks."""
    try:
        path = files.resolve(str(name))
        text = files.text(path) if path.is_file() else None
    except (tools.ToolError, OSError):
        return None
    return None if text is None else [line.rstrip("\r") for line in text.split("\n")]


def find(lines, step):
    """The line that a step means. Its code decides, because older lists can be a few lines off. None if it is not there."""
    wanted = " ".join(next((line for line in str(step.get("code") or "").splitlines() if line.strip()), "").split())
    number = step["line"] if isinstance(step.get("line"), int) else 0
    if not wanted:
        return number if 0 < number <= len(lines) else None
    same = [n for n, line in enumerate(lines, 1) if wanted in " ".join(line.split())]
    return min(same, key=lambda n: abs(n - number)) if same else None


def excerpt(lines, wanted):
    """The file as [[first line, text], ...]: whole, or only the parts around the lines that matter."""
    spans = [[1, len(lines)]]
    if len(lines) > WHOLE or sum(map(len, lines)) > WHOLE_SIZE:
        spans = []
        for number in sorted(wanted):
            start, end = max(1, number - AROUND), min(len(lines), number + AROUND)
            if spans and start <= spans[-1][1] + 1:
                spans[-1][1] = end
            else:
                spans.append([start, end])
    return [[start, "\n".join(clean(line[:LONG]) for line in lines[start - 1:end])] for start, end in spans]


class Files:
    """The files that the findings of one project point at."""
    def __init__(self, copy):
        self.tools, self.lines, self.wanted = tools.FileTools(copy) if copy else None, {}, {}

    def place(self, step):
        """One step for the page. `line` is None when the saved code does not have it."""
        name = str(step.get("file"))
        if name not in self.lines:
            self.lines[name] = lines_of(self.tools, name) if self.tools else None
        line = find(self.lines[name], step) if self.lines[name] else None
        if line:
            self.wanted.setdefault(name, set()).add(line)
        return {"file": clean(name), "line": line, "said": step.get("line"), "code": clean(step.get("code")).strip("\n")[:LONG]}

    def shown(self):
        return {clean(name): excerpt(self.lines[name], wanted) for name, wanted in sorted(self.wanted.items())}


def steps(finding, files):
    """The reader's lines in its order, then the ones that only the checking model named."""
    found = {}
    for by, trace in (("reader", finding.get("trace")), ("checker", (finding.get("challenge") or {}).get("trace"))):
        for step in trace or []:
            placed = files.place(step)
            found.setdefault((placed["file"], placed["line"] or placed["code"]), {**placed, "by": by})
    return list(found.values())


def shown_by(finding):
    """How our code showed the bug, in the words of the draft reports."""
    result = finding.get("proof") or {}
    proof = result.get("proof") or {}
    if not combine.proven(finding) or not proof.get("steps"):
        return ""
    lines = [*drafts.preparation(proof), *drafts.meaning(proof), *drafts.request_lines(proof), ""]
    if proof["kind"] in drafts.RESULTS:
        lines.append(" ".join(drafts.RESULTS[proof["kind"]]))
    return clean("\n".join(lines))


def entry(finding, folder, files):
    """Everything the page says about one finding."""
    opinion, proof, draft = finding.get("challenge") or {}, finding.get("proof") or {}, finding.get("draft")
    can_try = combine.proven(finding) and proof.get("proof") and proof.get("app")
    notes = Path(draft).with_suffix(".notes.md") if draft else None
    return {
        "id": finding["id"], "title": clean(finding["title"]), "level": overview.level(finding), "state": overview.state(finding), "group": overview.group(finding),
        "type": overview.TYPES.get(finding.get("type"), clean(finding.get("type")).replace("_", " ")),
        **{name: clean(finding.get(source)) for name, source in (("where", "entry_point"), ("needs", "attacker_needs"), ("harm", "impact"), ("summary", "summary"), ("fix", "fix"), ("missing", "missing"), ("one_fix", "one_fix"))},
        "why": clean(overview.why(finding)), "opinion": clean(opinion.get("reason")), "steps": steps(finding, files),
        "same": [{"title": clean(other.get("title")), "where": clean(other.get("entry_point")), "at": next(iter(files.place(step) for step in other.get("trace") or []), None)} for other in finding.get("same_bug") or []],
        "known": [{"title": clean(f"{item.get('kind')} {item.get('id')}: {item.get('title')}"), "state": clean(item.get("state")), "url": str(item.get("url") or "")} for item in finding.get("known") or []],
        "check": [clean(step) for step in finding.get("reproduce") or []], "proven": combine.proven(finding), "proof": shown_by(finding), "try": drafts.see_it(f"{folder.name.removesuffix('-all')}/{finding['id']}") if can_try else "",
        "draft": clean(Path(draft).read_text(encoding="utf-8")) if draft else "", "notes": clean(notes.read_text(encoding="utf-8")) if notes and notes.is_file() else ""}


def project(app, copy):
    """Everything on the page of one project."""
    files, repo = Files(copy), combine.REPO.match(app["repo"])
    findings = [entry(finding, app["folder"], files) for finding in app["findings"]]
    github = f"https://github.com/{repo[1]}/{repo[2]}/blob/{app['full_commit']}/" if repo and re.fullmatch(r"[a-f0-9]{40}", app["full_commit"]) else ""
    shown = files.shown()
    return {"name": clean(app["name"]), "home": github.replace("/blob/", "/tree/"), "commit": app["commit"], "day": str(app["day"]), "usd": round(app["usd"], 2), "test": app["test"], "groups": overview.GROUPS, "findings": findings,
            "files": shown, "links": {name: github + quote(name) for name in shown} if github else {}, "unread": [clean(f"{item['file']} ({item['why']})") for item in app["unread"]], "code": bool(copy)}


def render(title, data):
    """One file with everything in it. The two marks stand for exactly the script and the style below, so nothing else can run."""
    page = Path(__file__).with_name("viewer.html").read_text(encoding="utf-8")

    def mark(tag):
        inside = re.search(rf"<{tag}>(.*?)</{tag}>", page, re.S)[1]
        return base64.b64encode(hashlib.sha256(inside.encode()).digest()).decode()
    # Without these three characters, no text can end the block that it is in.
    text = json.dumps(data, ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    parts = {"SCRIPT": mark("script"), "STYLE": mark("style"), "TITLE": html.escape(title), "DATA": text}
    return re.sub(r"\{\{(SCRIPT|STYLE|TITLE|DATA)\}\}", lambda found: parts[found[1]], page)


def projects(hunts):
    """Every project with its findings, the tests of the tool on older versions last."""
    apps = [{**app, "test": False} for app in overview.load(hunts)]
    names = {app["name"] for app in apps}
    for app in overview.load(hunts, blind=True):  # A test of the tool on an older version. It always shows which one.
        label = app["name"] if app["name"].endswith(app["commit"][:7]) else f"{app['name']} {app['commit'][:7]}"
        if label not in names:
            apps.append({**app, "name": label, "file": overview.file_name(label), "test": True})
    return [{**app, "list": app["folder"].name.removesuffix("-all")} for app in apps]


def write(hunts, folder):
    """A page for every project, and one that lists them. Returns their names and files."""
    code, rows = copies(hunts.parent), []
    folder.mkdir(parents=True, exist_ok=True)
    for app in projects(hunts):
        name = Path(app["file"]).with_suffix(".html").name
        (folder / name).write_text(render(f"{app['name']} - Bughound", project(app, code.get(app["full_commit"]))), encoding="utf-8")
        rows.append({"name": clean(app["name"]), "file": name, "list": app["list"], "test": app["test"], "next": clean(app["next"]), "day": str(app["day"]), "levels": overview.counts(app)[:4], "check": sum(overview.counts(app, overview.GROUPS[1])),
                     "seen": sum(overview.state(finding) in overview.SHOWN for finding in app["findings"])})
    (folder / "index.html").write_text(render("Bughound", {"projects": rows}), encoding="utf-8")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--hunts", type=Path, default=ROOT / "runs/hunts")
    parser.add_argument("--out", type=Path, default=ROOT / "runs/overview/viewer", help="folder for the pages")
    options = parser.parse_args()
    rows = write(options.hunts, options.out)
    print(f"{len(rows)} pages. Open {options.out / 'index.html'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

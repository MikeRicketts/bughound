"""Turn the findings of many hunts on one project into one ranked list, and mark what looks known.

Nothing about a finding leaves this machine. The project's public issues, pull requests and
advisories are downloaded as a whole, and compared here.
"""
from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re
import urllib.error
import urllib.request

import report

LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SURE = {"high": 0, "medium": 1, "low": 2}
MAX_PAGES = 10  # Of 100 items each. GitHub allows 60 requests an hour without an account.
MAX_REPLY = 32 * 1024 * 1024
REPO = re.compile(r"^(?:https://github\.com/|git@github\.com:)([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$")
COMMON = {"index", "main", "app", "server", "api", "utils", "views", "models", "init", "admin", "routes", "types", "common", "helpers", "login", "features", "actions", "internals"}


def repo_name(url):
    found = REPO.match(url or "")
    if not found or found[2] in (".", ".."):
        raise report.ReportError("the project's address is not a GitHub repo")
    return f"{found[1]}/{found[2]}"


def _get(path):
    request = urllib.request.Request("https://api.github.com" + path, headers={"Accept": "application/vnd.github+json", "User-Agent": "bughunter"})
    with urllib.request.urlopen(request, timeout=30) as reply:
        return json.loads(reply.read(MAX_REPLY))


def fetch_known(url, get=_get, pages=MAX_PAGES):
    """The newest public issues, pull requests and advisories of a project."""
    name, items, complete = repo_name(url), [], False
    try:
        for page in range(1, pages + 1):
            found = get(f"/repos/{name}/issues?state=all&sort=created&direction=desc&per_page=100&page={page}")
            items += [{"kind": "pull request" if "pull_request" in i else "issue", "id": f"#{i['number']}", "title": i["title"] or "",
                       "state": i["state"], "date": i["created_at"][:10], "url": i["html_url"], "body": (i.get("body") or "")[:20000]} for i in found]
            if len(found) < 100:
                complete = True
                break
        items += [{"kind": "advisory", "id": i["ghsa_id"], "title": i["summary"] or "", "state": i["state"], "date": (i["published_at"] or "")[:10],
                   "url": i["html_url"], "body": (i.get("description") or "")[:20000]} for i in get(f"/repos/{name}/security-advisories?per_page=100")]
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError) as error:
        raise report.ReportError(f"GitHub could not be read: {error}") from error
    return {"repo": name, "complete": complete, "items": items}


def terms(finding):
    """Names from the code that a report about the same bug would probably use."""
    words = set()
    for step in finding["trace"]:
        name = Path(str(step["file"]))
        words |= {name.name, name.stem, *(part for part in name.parts[:-1] if len(part) > 7)}
    text = " ".join(str(finding.get(key) or "") for key in ("title", "entry_point"))
    words |= set(re.findall(r"[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+|[a-z]+(?:[A-Z][a-z0-9]+)+", text))
    words |= {part for route in re.findall(r"/[\w/<>{}:.-]+", text) for part in re.split(r"[/<>{}:]", route) if len(part) > 4}
    return {word.lower() for word in words if len(word) > 3 and word.lower() not in COMMON}


def different(words, finding):
    """How many separate things these shared names are. "users" and "users.py" are one file, and its folder adds nothing."""
    files = [Path(str(step["file"])) for step in finding["trace"]]
    names = {name.lower(): path.stem.lower() for path in files for name in (path.name, path.stem)}
    folders = {part.lower() for path in files for part in path.parts[:-1]} - set(names)
    shared = {names[word] for word in words if word in names}
    return len([word for word in words if word not in names and word not in folders]) + (len(shared) or len(folders & set(words)))


def look_up(findings, known, limit=5):
    """For each finding, the public items that share its rarest names. A name in a title counts more, and so does work that is still open."""
    texts = [f"{item['title']}\n{item['body']}".lower() for item in known["items"]]
    titles = [item["title"].lower() for item in known["items"]]
    wanted = [terms(finding) for finding in findings]
    has = {word: {n for n, body in enumerate(texts) if re.search(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", body)} for word in set().union(*wanted)}
    found = []
    for finding, words in zip(findings, wanted):
        score, shared = Counter(), {}
        for word in words:
            if has[word] and len(has[word]) <= max(3, len(texts) // 20):  # A name that is everywhere says nothing.
                for n in has[word]:
                    score[n] += (3 if word in titles[n] else 1) * (2 if known["items"][n]["state"] == "open" else 1) / len(has[word]) ** 0.5
                    shared.setdefault(n, []).append(word)
        best = sorted((n for n in score if different(shared[n], finding) > 1 or known["items"][n]["kind"] == "advisory" or shared[n][0] in titles[n]), key=lambda n: (-score[n], n))[:limit]
        found.append([{**{key: known["items"][n][key] for key in ("kind", "id", "title", "state", "date", "url")}, "shared": sorted(shared[n])} for n in best])
    return found


def same(one, other):
    """Two hunts described the same bug: most of the shorter path through the code is shared.
    A model that is unsure picks "other", so that may match another type when more of the path is shared."""
    if one["type"] != other["type"] and "other" not in (one["type"], other["type"]):
        return False
    paths = [{(step["file"], step["line"]) for step in finding["trace"]} for finding in (one, other)]
    shared, shorter = len(paths[0] & paths[1]), min(map(len, paths))
    return shared >= (min(2, shorter) if one["type"] == other["type"] else 2) and shared * 2 >= shorter


def rank(finding):
    return (finding["state"] != "REPRODUCED", LEVELS.get(finding.get("severity"), 4), SURE.get(finding.get("confidence"), 3), -len(finding["hunts"]), finding["title"])


def combine(runs):
    """Merge findings into one list. The best version of each bug is kept, with the other titles next to it."""
    groups, target = [], None
    for run in runs:
        if not (Path(run) / "findings.json").is_file():
            continue
        data = report.load_findings(run)
        where = {key: (data.get("target") or {}).get(key) for key in ("repo", "commit")}
        if target not in (None, where):
            raise report.ReportError("these hunts are not about the same version of one project")
        target = where
        for finding in data["findings"]:
            finding = {**finding, "hunts": [Path(run).name]}
            group = next((group for group in groups if 2 * sum(same(finding, other) for other in group) >= len(group)), None)  # Not only one of them, or different bugs get chained together.
            groups.append([finding]) if group is None else group.append(finding)
    merged = []
    for group in groups:
        best = min(group, key=rank)
        merged.append({**best, "hunts": sorted({name for f in group for name in f["hunts"]}), "also": sorted({f["title"] for f in group} - {best["title"]})})
    return {"target": target or {}, "findings": sorted(merged, key=rank)}


def render(data, known=None):
    text, found = report.text, data["findings"]
    proven = sum(f["state"] == "REPRODUCED" for f in found)
    lines = ["# Everything found in this project", "", "Private. Only bugs marked **proven** were shown on a running copy. The rest come from reading the code and can be wrong.", "",
             *report._source(data), f"- **Found:** {proven} proven, {len(found) - proven} unproven"]
    if known:
        lines.append(f"- **Checked against:** {len(known['items'])} public issues, pull requests and advisories" + ("" if known["complete"] else ". Older ones were not checked"))
    else:
        lines.append("- **Duplicates:** not checked")
    for number, finding in enumerate(found, 1):
        lines += ["", f"## {number}. {text(finding['title'])}", "",
                  f"- **State:** {'proven' if finding['state'] == 'REPRODUCED' else 'unproven'}; severity {text(finding.get('severity') or 'not given')}, confidence {text(finding.get('confidence') or 'not given')}",
                  f"- **Type:** {text(finding['type'])}", f"- **Where:** {text(finding['entry_point'])}", f"- **An attacker needs:** {text(finding['attacker_needs'])}",
                  f"- **Harm:** {text(finding['impact'])}", f"- **Seen by:** {', '.join(map(text, finding['hunts']))}"]
        if finding.get("missing"):
            lines.append(f"- **Still to show:** {text(finding['missing'])}")
        lines += [f"- **Similar, probably the same bug:** {text(title)}" for title in finding["also"]]
        lines += [f"- **May be known:** {item['kind']} {text(item['id'])} ({text(item['state'])}, {text(item['date'])}): {text(item['title'])}. Shares {', '.join(map(text, item['shared']))}" for item in finding.get("known", [])]
        lines += ["", "Code: " + "; ".join(f"{text(step['file'])}:{text(step['line'])}" for step in finding["trace"])]
    return "\n".join(lines) + "\n"


def write(runs, folder, known=None):
    data = combine(runs)
    if known and data["findings"]:
        for finding, items in zip(data["findings"], look_up(data["findings"], known)):
            finding["known"] = items
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "all.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    (folder / "all.md").write_text(render(data, known), encoding="utf-8")
    return data

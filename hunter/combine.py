"""Turn the findings of many hunts on one project into one ranked list, and mark what looks known.

Nothing about a finding leaves this machine. The project's public issues, pull requests and
advisories are downloaded as a whole, and compared here.
"""
from __future__ import annotations

import base64
from collections import Counter
import json
from pathlib import Path
import re
import urllib.error
import urllib.request

import confirm
import report

LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 5}
OPINION = {"holds": 0, None: 1, "unsure": 2}
SURE = {"high": 0, "medium": 1, "low": 2}
MAX_PAGES = 10  # Of 100 items each. GitHub allows 60 requests an hour without an account.
MAX_REPLY = 32 * 1024 * 1024
DOC_WORDS = {"doc", "docs", "documentation", "guide", "guides", "handbook", "manual", "wiki"}
MAX_DOCS_KB = 200_000  # Of a whole repo, pictures included.
REPO = re.compile(r"^(?:https://github\.com/|git@github\.com:)([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$")
NOT_ANSWERED = re.compile(r"(?i)stale|inactiv|abandon|duplicate|no[ -]response|need\w*[ -](more[ -])?info")  # Labels of reports that nobody turned down.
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


def _turned_down(item):
    """The project closed this issue as "not planned". Programs that close old issues say the same, and usually add a label."""
    return "pull_request" not in item and item["state"] == "closed" and item.get("state_reason") == "not_planned" and not any(NOT_ANSWERED.search(label.get("name") or "") for label in item.get("labels") or [])


def fetch_known(url, get=_get, pages=MAX_PAGES):
    """The newest public issues, pull requests and advisories of a project."""
    name, items, complete = repo_name(url), [], False
    try:
        for page in range(1, pages + 1):
            found = get(f"/repos/{name}/issues?state=all&sort=created&direction=desc&per_page=100&page={page}")
            items += [{"kind": "pull request" if "pull_request" in i else "issue", "id": f"#{i['number']}", "title": i["title"] or "",
                       "state": "merged" if (i.get("pull_request") or {}).get("merged_at") else i["state"], "date": i["created_at"][:10], "url": i["html_url"], "body": (i.get("body") or "")[:20000],
                       **({"turned_down": True} if _turned_down(i) else {})} for i in found]
            if len(found) < 100:
                complete = True
                break
        items += [{"kind": "advisory", "id": i["ghsa_id"], "title": i["summary"] or "", "state": i["state"], "date": (i["published_at"] or "")[:10],
                   "fixed_in": ", ".join(sorted({v["patched_versions"] for v in i.get("vulnerabilities") or [] if v.get("patched_versions")})),
                   "url": i["html_url"], "body": (i.get("description") or "")[:20000]} for i in get(f"/repos/{name}/security-advisories?per_page=100")]
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError) as error:
        raise report.ReportError(f"GitHub could not be read: {error}") from error
    return {"repo": name, "complete": complete, "items": items}


def fetch_project(url, commit, get=_get):
    """How the project wants bugs reported, and what it changed after our copy. None means that GitHub did not say.
    Only a clear "not found" counts as having no rules: GitHub also refuses to answer above its hourly limit."""
    name, refused = repo_name(url), []

    def ask(path):
        try:
            return get(f"/repos/{name}/{path}")
        except (urllib.error.URLError, OSError, ValueError) as error:
            if getattr(error, "code", None) != 404:
                refused.append(path)
            return None
    policy = None
    for path in (".github/SECURITY.md", "SECURITY.md", "docs/SECURITY.md"):
        if isinstance(found := ask(f"contents/{path}"), dict) and found.get("content"):
            policy = {"path": path, "text": base64.b64decode(found["content"]).decode("utf-8", "replace")[:50_000]}
            break
    checked = bool(policy) or not refused
    newer = ask(f"compare/{commit}...HEAD") if re.fullmatch(r"[0-9a-f]{40}", commit or "") else None
    private = ask("private-vulnerability-reporting")
    return {"policy": policy, "policy_checked": checked, "private_reports": private.get("enabled") if isinstance(private, dict) else None,
            "newer": {"commits": newer["ahead_by"], "files": sorted({name for item in newer.get("files", []) for name in (item["filename"], item.get("previous_filename")) if name})} if isinstance(newer, dict) and "ahead_by" in newer else None}


def docs_repo(url, get=_get):
    """Where the same owner keeps this project's documentation, if it has a repo of its own. None if there is none.
    A repo that is only called "docs" can belong to another project, or be an app itself, so its description or website must name this one."""
    owner, name = repo_name(url).split("/")
    words = re.findall(r"[a-z0-9]+", name.lower())
    named, general = [], []
    try:
        for item in get(f"/users/{owner}/repos?per_page=100&sort=pushed"):
            parts = re.findall(r"[a-z0-9]+", item["name"].lower())
            if item["fork"] or item["archived"] or item["size"] > MAX_DOCS_KB or item["name"].lower() == name.lower() or not DOC_WORDS & set(parts):
                continue
            rest = "".join(part for part in parts if part not in DOC_WORDS | {"site", "website"})
            about = f"{item.get('description') or ''} {item.get('homepage') or ''}".lower()
            if rest == "".join(words):
                named.append(item["name"])
            elif not rest and re.search(rf"(?<![a-z0-9]){'[^a-z0-9]*'.join(words)}(?![a-z0-9])", about):
                general.append(item["name"])
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError) as error:
        raise report.ReportError(f"GitHub could not be read: {error}") from error
    return next((f"https://github.com/{repo_name(f'https://github.com/{owner}/{found}')}" for found in named + general), None)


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
        found.append([{**{key: known["items"][n][key] for key in ("kind", "id", "title", "state", "date", "url", "fixed_in", "turned_down") if key in known["items"][n]}, "shared": sorted(shared[n])} for n in best])
    return found


def same(one, other):
    """Two hunts described the same bug: the type is the same, and most of the shorter path through the code is shared.
    Two different mistakes can sit in the same lines, so another type stays apart. The model that folds repeats decides about those."""
    if one["type"] != other["type"] or one.get("replay") and other.get("replay"):  # Two requests, even if one line of code lists both addresses.
        return False
    paths = [{(step["file"], step["line"]) for step in finding["trace"]} for finding in (one, other)]
    shared, shorter = len(paths[0] & paths[1]), min(map(len, paths))
    return shorter > 0 and shared >= min(2, shorter) and shared * 2 >= shorter


def severity(finding):
    """The second opinion's, if there is one: the first reviewer tends to rate its own finding too high."""
    return (finding.get("challenge") or finding).get("severity")


def maybe_known(finding):
    """All loose matches, or only the one that the second opinion recognised."""
    items, opinion = finding.get("known", []), finding.get("challenge")
    return items if not opinion or "known_as" not in opinion else [item for item in items if item["id"] == opinion["known_as"]]


def proven(finding):
    """By the verifier in a hunt, or by hunter/confirm.py during the second opinion."""
    return finding["state"] == "REPRODUCED" or bool((finding.get("proof") or {}).get("proven"))


def recognised(finding):
    """The public item that the second opinion says is about this same bug."""
    same_as = (finding.get("challenge") or {}).get("known_as")
    return next((item for item in finding.get("known") or [] if item["id"] == same_as), None) if same_as else None


def turned_down(finding):
    """The public report of this bug, if the project closed it without wanting a fix."""
    item = recognised(finding)
    return item if item and item.get("turned_down") else None


def missed(finding):
    """The closed report or merged fix that this finding was recognised as, although our proof still works. The fix then missed a case."""
    item = recognised(finding)
    return item if item and item["state"] != "open" and not item.get("turned_down") and proven(finding) else None


def doubted(finding):
    """The second opinion says it is wrong. A proof on a running copy outweighs that."""
    return not proven(finding) and (finding.get("challenge") or {}).get("verdict") == "wrong"


def rank(finding):
    return (not proven(finding), doubted(finding), LEVELS.get(severity(finding), 4), OPINION.get((finding.get("challenge") or {}).get("verdict"), 1), SURE.get(finding.get("confidence"), 3), -len(finding["hunts"]), finding["title"])


def with_replay(best, others):
    """The requests that setup/replay.py saw working stay with a bug, whoever described it best."""
    found = next((finding["replay"] for finding in (best, *others) if finding.get("replay")), None)
    return {"replay": found} if found else {}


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
        merged.append({**best, **with_replay(best, group), "hunts": sorted({name for f in group for name in f["hunts"]}), "also": sorted({f["title"] for f in group} - {best["title"]})})
    return {"target": target or {}, "findings": sorted(merged, key=rank)}


def render(data):
    text, found, known = report.text, data["findings"], data.get("checked")
    shown = sum(map(proven, found))
    lines = ["# Everything found in this project", "", "Private. Only bugs marked **proven** were shown on a running copy. The rest come from reading the code and can be wrong.", "",
             *report._source(data), f"- **Found:** {shown} proven, {len(found) - shown} unproven"]
    if known:
        lines.append(f"- **Checked against:** {known['items']} public issues, pull requests and advisories" + ("" if known["complete"] else ". Older ones were not checked"))
        if known.get("newer") is not None:
            lines.append(f"- **Newest code:** {known['newer']} commits after this copy" + (". Show a bug again on the newest code before you report it" if known["newer"] else ""))
        if known.get("policy"):
            lines.append(f"- **Reporting rules:** the project has some, in {text(known['policy'])}. Read them before you write a report")
    else:
        lines.append("- **Duplicates:** not checked")
    if any(f.get("challenge") for f in found):
        lines.append(f"- **Second opinion:** {sum(bool(f.get('challenge')) for f in found)} checked, {sum(map(doubted, found))} probably wrong and listed last")
    for number, finding in enumerate(found, 1):
        if doubted(finding) and not doubted(found[number - 2] if number > 1 else {"state": "LEAD"}):
            lines += ["", "# Probably wrong", "", "A second reviewer showed a step that fails. Check the reason before you drop one."]
        lines += ["", f"## {number}. {text(finding['title'])}", "",
                  f"- **State:** {'proven' if proven(finding) else 'unproven'}; severity {text(severity(finding) or 'not given')}, confidence {text(finding.get('confidence') or 'not given')}",
                  f"- **Type:** {text(finding['type'])}", f"- **Where:** {text(finding['entry_point'])}", f"- **An attacker needs:** {text(finding['attacker_needs'])}",
                  f"- **Harm:** {text(finding['impact'])}", f"- **Seen by:** {', '.join(map(text, finding['hunts']))}"]
        if finding.get("challenge"):
            opinion = finding["challenge"]
            lines.append(f"- **Second opinion:** {text(opinion['verdict'])}, {'tested on a running copy' if opinion['tests'] else 'from reading only'}, by {text(opinion['model'])}. {text(opinion['reason'])}")
        if finding.get("proof"):
            proof = finding["proof"]
            lines.append(f"- **Proof:** {confirm.KINDS[proof['kind']]}, shown on {proof['copies']} fresh copies" + "".join(f"; {text(note)}" for note in proof["notes"]))
            lines += [f"- **The attacker must also know:** {text(name)}: {text(how)}" for name, how in proof["needs"].items()]
        elif finding.get("replay"):
            lines.append(f"- **Seen on a running copy:** {text(finding['replay']['shown'])}. The second opinion still has to say whether it is a bug")
        elif finding.get("missing"):
            lines.append(f"- **Still to show:** {text(finding['missing'])}")
        lines += [f"- **Similar, probably the same bug:** {text(title)}" for title in finding["also"]]
        if missed(finding):
            lines.append(f"- **Reported before, but it still works here.** The fix may have missed this case, or our copy is older than the fix")
        if item := turned_down(finding):
            lines.append(f"- **Turned down:** the project closed {item['kind']} {text(item['id'])} about this as not planned. Read why before you report it again")
        lines += [f"- **May be known:** {item['kind']} {text(item['id'])} ({text(item['state'])}, {text(item['date'])}): {text(item['title'])}. Shares {', '.join(map(text, item['shared']))}" for item in maybe_known(finding)]
        if finding.get("changed"):
            lines.append(f"- **May be fixed:** the project changed {', '.join(map(text, finding['changed']))} after this copy")
        lines += ["", "Code: " + "; ".join(f"{text(step['file'])}:{text(step['line'])}" for step in finding["trace"])]
    return "\n".join(lines) + "\n"


def write(runs, folder, known=None):
    data = combine(runs)
    if known and data["findings"]:
        for finding, items in zip(data["findings"], look_up(data["findings"], known)):
            finding["known"] = items
        data["checked"] = {"items": len(known["items"]), "complete": known["complete"], "newer": (known.get("newer") or {}).get("commits"), "policy": (known.get("policy") or {}).get("path")}
        changed = set((known.get("newer") or {}).get("files", []))
        for finding in data["findings"]:
            finding["changed"] = sorted({str(step["file"]) for step in finding["trace"]} & changed)
    save(data, folder)
    return data


def add_opinions(data, verdicts):
    """Put the second opinions next to their findings and sort again."""
    for finding, verdict in zip(data["findings"], verdicts, strict=True):
        if verdict:
            finding["challenge"] = verdict
    data["findings"].sort(key=rank)


def save(data, folder):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "all.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    (folder / "all.md").write_text(render(data), encoding="utf-8")

"""Write the reports from saved findings.

bugs/ID.md    one report per proven bug, written for the app's developers
bugs/ID.py    the exact script the verifier ran, for our own records
report.md     private: what was proven and what is left to do before sending
leads.md      private: what was not proven

The requests, the state and the code lines come from the saved proof. The wording comes
from the model, so a person checks it.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import shlex
from urllib.parse import quote, quote_plus

REQUIRED = ("id", "type", "title", "entry_point", "attacker_needs", "trace", "impact", "state")
CHECKLIST = (
    "The project accepts private reports, and its rules cover this version and bug type.",
    "Its rules allow AI-assisted research, and any required disclosure is included.",
    "The bug still reproduces on the latest release.",
    "Existing advisories and issues were checked for duplicates.",
    "I reproduced it myself and can answer questions about it.",
    "It will be reported privately, through the project's stated channel.",
    "Nothing about it is made public until it is fixed and disclosure is allowed.",
)


SEVERITIES = ("low", "medium", "high", "critical")
ABOUT = {"name": str, "version": str, "latest": str, "settings": str, "setup": list, "secrets": dict}
RESULTS = {
    "idor": ("A reply contains the other user's private data.", "The request is refused, or the private data is left out."),
    "data_change": ("The other user's data changes. Compare it before and after.", "The request is refused and the other user's data stays the same."),
    "path_traversal": ("The reply contains a file from outside the folder the app should serve.", "The request is refused."),
    "sql_injection": ("The reply contains data that this route should never return.", "The value is treated as plain text."),
    "ssrf": ("The server sends a request to the chosen address.", "The server refuses the address."),
    "command_injection": ("The server runs the command.", "The value is treated as plain text."),
    "deserialization": ("The server runs the code in the value.", "The value is refused or read as plain data."),
}
# Words that only mean something in our test setup.
INSIDE = re.compile(r"planted|bughunter|\{nonce\}|172\.31\.\d+\.\d+|app:8080|harmless value|final check|test copy|the verifier", re.I)


class ReportError(Exception):
    pass


def load_findings(run):
    try:
        data = json.loads((Path(run) / "findings.json").read_text(encoding="utf-8"))
        findings = data["findings"]
        for finding in findings:
            missing = [name for name in REQUIRED if name not in finding]
            if missing:
                raise ReportError(f"finding {finding.get('id', '?')} is missing: {', '.join(missing)}")
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", str(finding["id"])):
                raise ReportError("a finding has an ID that cannot be a file name")
            if finding["state"] not in ("REPRODUCED", "LEAD"):
                raise ReportError(f"finding {finding['id']} has an unknown state")
            if finding["state"] == "REPRODUCED" and not finding.get("proof_sha256"):
                raise ReportError(f"finding {finding['id']} is marked reproduced without a proof hash")
            for step in finding["trace"]:
                step["file"], step["line"], step["code"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise ReportError(f"findings.json could not be used: {error}") from error
    return data


def text(value):
    """One safe line: model and repo text must not add headings, links, HTML or control codes."""
    line = " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", str(value)).split())
    return re.sub(r"([\\`*_\[\]<>#|!])", r"\\\1", line)


def block(value):
    body = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "", str(value))
    fence = "`" * max(3, 1 + max((len(run) for run in re.findall(r"`+", body)), default=0))
    return f"{fence}text\n{body}\n{fence}"


def _trace(finding):
    lines = []
    for number, step in enumerate(finding["trace"], 1):
        lines += [f"{number}. {text(step['file'])}, line {text(step['line'])}", "", block(step["code"]), ""]
    return lines


def _source(data):
    target = data.get("target") or {}
    return [f"- **Project:** {text(target.get('repo') or 'not recorded')}",
            f"- **Commit tested:** {text(target.get('commit') or 'not recorded')}",
            f"- **Affected versions:** {text(target.get('versions') or 'not checked')}"]


def load_about(path):
    """What a developer needs to know about our copy. Written by a person; see setup/README.md."""
    try:
        about = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ReportError(f"{path} could not be used: {error}") from error
    if not isinstance(about, dict) or not all(key in ABOUT and isinstance(value, ABOUT[key]) for key, value in about.items()):
        raise ReportError(f"{path} may only have: " + ", ".join(f"{key} ({kind.__name__})" for key, kind in ABOUT.items()))
    if not all(isinstance(step, str) for step in about.get("setup", [])):
        raise ReportError(f"{path}: setup must be a list of sentences")
    if not all(value and isinstance(name, str) and re.fullmatch(r"[A-Z][A-Z0-9_]*", name) for value, name in about.get("secrets", {}).items()):
        raise ReportError(f"{path}: secrets must map each value to a name such as TOKEN_A")
    return about


def prose(value):
    """One safe line that stays easy to edit: `code` survives, other markup does not."""
    line = " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", str(value)).split())
    parts = re.split(r"(`[^`]+`)", line)
    return "".join(part if number % 2 else re.sub(r"(?<!\w)_|_(?!\w)|[\\`*\[\]<>#|!]", lambda found: "\\" + found[0], part)
                   for number, part in enumerate(parts))


def requests(finding):
    """The requests inside the saved proof script, so the report shows what was really sent."""
    try:
        for node in ast.walk(ast.parse(finding.get("proof_script") or "")):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "loads" and node.args and isinstance(node.args[0], ast.Constant):
                found = json.loads(node.args[0].value)
                return found if isinstance(found, list) else [found]
    except (SyntaxError, ValueError):
        pass
    return []


def _shell(value, secrets):
    """Quote text for bash, with each login of ours replaced by a variable."""
    parts = re.split("(" + "|".join(map(re.escape, secrets)) + ")", value) if secrets else [value]
    if len(parts) == 1:
        return shlex.quote(value)
    if not re.search(r'["$`\\!]', "".join(parts[::2])):
        return '"' + "".join(f"${{{secrets[part]}}}" if number % 2 else part for number, part in enumerate(parts)) + '"'
    return "".join(f'"${{{secrets[part]}}}"' if number % 2 else shlex.quote(part) for number, part in enumerate(parts) if part)


def curl(step, payload, secrets=None):
    """The same request as the proof script sends, as a curl command."""
    secrets = secrets or {}

    def pairs(entries):
        return "&".join(quote_plus(e["name"]) + "=" + quote_plus(e.get("value", payload)) for e in entries)

    def fill(value):
        if isinstance(value, dict):
            if set(value) == {"$payload"}:
                return int(payload) if value["$payload"] == "number" else payload
            return {key: fill(item) for key, item in value.items()}
        return [fill(item) for item in value] if isinstance(value, list) else value

    safe = {"{payload}": "", "{payload_path}": "/:"}
    target = "/".join(quote(payload, safe=safe[part]) if part in safe else part for part in step["route"].split("/"))
    if step["query"]:
        target += "?" + pairs(step["query"])
    kind = step.get("body_kind", step.get("kind"))
    body = pairs(step["body"]) if kind == "form" else None
    if kind == "json":
        body = json.dumps(fill(step["body"]), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    options = ["curl -i"]
    if "/." in target:
        options.append("--path-as-is")
    if re.search(r"[\[\]{}]", target):
        options.append("--globoff")
    if step["method"] == "HEAD":
        options.append("--head")
    elif step["method"] != "GET" or body is not None:
        options.append(f"-X {shlex.quote(step['method'])}")
    lines = [" ".join(options) + ' "$APP"' + _shell(target, secrets)]
    lines += ["-H " + _shell(f"{h['name']}: {h['value']}", secrets) for h in step["headers"]]
    if body is not None:
        if not any(h["name"].lower() == "content-type" for h in step["headers"]):
            lines.append("-H 'Content-Type:'")
        lines.append("--data-raw " + _shell(body, secrets))
    return " \\\n  ".join(lines)


def _link(data, step):
    """A link to the exact line on GitHub, or just its name."""
    target = data.get("target") or {}
    end = step.get("end")
    where = f"{step['file']}, lines {step['line']} to {end}" if end else f"{step['file']}, line {step['line']}"
    repo = re.match(r"https://github\.com/[\w.-]+/[\w.-]+", str(target.get("repo") or ""))
    if not repo or not re.fullmatch(r"[a-f0-9]{40}", str(target.get("commit") or "")) or not str(step["line"]).isdigit():
        return f"`{where}`" if "`" not in where else text(where)
    return f"[{text(where)}]({repo[0].removesuffix('.git')}/blob/{target['commit']}/{quote(str(step['file']))}#L{step['line']}{f'-L{end}' if end else ''})"


def render_bug(finding, data, about=None):
    """One report for the app's developers. Whatever a person still has to do is marked TODO."""
    about, target = about or {}, data.get("target") or {}
    secrets, payload, kind = about.get("secrets", {}), str(finding.get("payload") or ""), finding["type"]
    severity, summary, written = finding.get("severity"), finding.get("summary"), finding.get("reproduce") or []
    where = " ".join(filter(None, (about.get("name"), about.get("version")))) or str(target.get("repo") or "")
    lines = [f"# {prose(finding['title'])}", "", prose(summary) if summary else "TODO: say in two or three plain sentences what is wrong and why it matters.", "",
             f"- **Suggested severity:** {severity.capitalize() if severity in SEVERITIES else 'TODO: low, medium, high or critical'}",
             f"- **Tested version:** {prose(where or 'TODO')}" + (f", commit `{target['commit']}`" if re.fullmatch(r"[a-f0-9]{40}", str(target.get("commit") or "")) else ""),
             f"- **Latest release:** {prose(about['latest']) if about.get('latest') else 'TODO: check whether it still has the bug'}",
             f"- **Where:** {prose(finding['entry_point'])}", f"- **What an attacker needs:** {prose(finding['attacker_needs'])}"]
    if about.get("settings"):
        lines.append(f"- **Settings changed from the defaults:** {prose(about['settings'])}")
    lines += ["", "## Impact", "", prose(finding["impact"]), "", "## Steps to reproduce", ""]
    steps = [*about.get("setup", []), *written]
    if not written:
        steps.append("TODO: say which records to create first, and for whom.")
    sent = requests(finding)
    if sent:
        steps.append("Send " + ("this request." if len(sent) == 1 else f"these {len(sent)} requests, in this order."))
    lines += [f"{number}. {step if step.startswith('TODO') else prose(step)}" for number, step in enumerate(steps, 1)] + [""]
    if sent:
        commands = [curl(step, payload, secrets) for step in sent]
        used = [name for name in dict.fromkeys(secrets.values()) if any(f"${{{name}}}" in command for command in commands)]
        shell = ["APP=http://localhost:8080  # the address of your copy", *(f"{name}=...  # from signing in to your copy" for name in used)]
        for number, (step, command) in enumerate(zip(sent, commands), 1):
            shell += ["", f"# {f'Request {number}, answered' if len(sent) > 1 else 'Answered'} with status {step['response_status']} in our test", command]
        lines += [block("\n".join(shell)).replace("text\n", "bash\n", 1), ""]
        if kind in ("idor", "data_change") and payload:
            shown = f"`{payload}`" if re.fullmatch(r"[\w.@:/ -]{1,80}", payload) else "the value"
            lines += [f"In our copy, {shown} was the other user's record. Use the ID from your copy wherever it appears.", ""]
        elif kind == "ssrf":
            lines += ["Replace the address with one whose requests you can see.", ""]
    else:
        lines += ["TODO: add the request. The saved proof could not be read.", ""]
    actual, expected = RESULTS.get(kind, ("TODO", "TODO"))
    lines += [f"**What happens:** {actual}", "", f"**What should happen:** {expected}", "",
              "The tool reproduced this twice, each time on a fresh local copy. The same request with an ordinary value did not have this effect.", "",
              "## Cause", ""]
    for number, step in enumerate(finding["trace"], 1):
        lines += [f"{number}. {_link(data, step)}", "", block(str(step["code"]).strip()), ""]
    lines += ["## Suggested fix", "", prose(finding["fix"]) if finding.get("fix") else "TODO: suggest a fix, or remove this part.", "",
              "## How this was found", "",
              "An AI tool found this by reading the source code and testing a local copy. No live site was tested.", "",
              "TODO: once you have followed the steps yourself, say so here.", ""]
    body = "\n".join(lines)
    for value, name in secrets.items():
        body = body.replace(value, name)
    return body


def left_to_do(body):
    """What a person must still fix in one report, found by reading the finished text."""
    found = [line.split("TODO", 1)[1].lstrip(": ") or "fill in the part marked TODO" for line in body.splitlines() if "TODO" in line]
    inside = list(dict.fromkeys(match[0].lower() for match in INSIDE.finditer(body)))
    if inside:
        found.append("reword what only makes sense in our setup: " + ", ".join(inside))
    if re.search(r"(?im)^\s*-H ['\"](?:authorization|cookie|x-[\w-]*(?:key|token)):(?!.*\$\{)", body):
        found.append("replace the login from our copy; add it to \"secrets\" in about.json")
    return found


def render_report(data, about=None):
    """Private overview for the person who sends the reports."""
    reproduced = [f for f in data["findings"] if f["state"] == "REPRODUCED"]
    lines = ["# Proven bugs", "", "**Private. A person must reproduce and review each bug before sending it.**", ""]
    lines += _source(data) + [""]
    if not reproduced:
        lines += ["No finding was reproduced. This means nothing was proven in what was checked, not that the app is secure.", ""]
    for finding in reproduced:
        lines += [f"## {text(finding['title'])}", "", f"- **Report to send:** bugs/{finding['id']}.md",
                  f"- **Proof that was run:** bugs/{finding['id']}.py, SHA-256 {text(finding['proof_sha256'])}",
                  f"- **Bug type:** {text(finding['type'])}", f"- **Found by:** {text(finding.get('model') or 'not recorded')}", "",
                  "Input value for the proof (BUGHUNTER\\_PAYLOAD):", "", block(finding.get("payload") or ""), "", "Still to do in the report:", ""]
        lines += [f"- [ ] {text(item)}" for item in left_to_do(render_bug(finding, data, about))]
        lines += ["", "Objections raised in review:", ""]
        lines += [f"- {text(item)}" for item in finding.get("objections") or []] or ["- The challenge step has not been run."]
        lines.append("")
    if reproduced:
        lines += ["## Before sending", "", *(f"- [ ] {item}" for item in CHECKLIST), ""]
    return "\n".join(lines)


def render_leads(data):
    leads = [f for f in data["findings"] if f["state"] == "LEAD"]
    lines = ["# Unproven leads", "", "None of these were reproduced. Do not report them as bugs.", "", *_source(data), ""]
    if not leads:
        lines += ["No leads were recorded.", ""]
    for lead in leads:
        lines += [f"## {text(lead['title'])}", "", f"- **ID:** {text(lead['id'])}",
                  f"- **Bug type:** {text(lead['type'])}", f"- **Entry point:** {text(lead['entry_point'])}",
                  f"- **Why it is only a lead:** {text(lead.get('reason') or 'not recorded')}",
                  f"- **Still missing:** {text(lead.get('missing') or 'not recorded')}",
                  f"- **Model's confidence:** {text(lead.get('confidence') or 'not recorded')}",
                  "", *_trace(lead)]
    return "\n".join(lines)


def write_reports(run, about=None, again=False):
    """Write everything. A bug report that already exists may hold a person's edits, so it is kept."""
    run, data = Path(run), load_findings(run)
    for name, body in (("report.md", render_report(data, about)), ("leads.md", render_leads(data))):
        (run / name).write_text(body.rstrip() + "\n", encoding="utf-8")
    counts = {state: sum(f["state"] == state for f in data["findings"]) for state in ("REPRODUCED", "LEAD")}
    if counts["REPRODUCED"]:
        (run / "bugs").mkdir(exist_ok=True)
    for finding in data["findings"]:
        if finding["state"] == "REPRODUCED":
            (run / "bugs" / f"{finding['id']}.py").write_text(finding.get("proof_script") or "", encoding="utf-8")
            target = run / "bugs" / f"{finding['id']}.md"
            if again or not target.exists():
                target.write_text(render_bug(finding, data, about).rstrip() + "\n", encoding="utf-8")
    return counts

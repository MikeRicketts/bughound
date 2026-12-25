"""Write report.md and leads.md from saved findings. Every fact comes from the data."""
from __future__ import annotations

import json
from pathlib import Path
import re

REQUIRED = ("id", "type", "title", "entry_point", "attacker_needs", "trace", "impact", "state")
CHECKLIST = (
    "The program covers this project, version and bug type.",
    "Its rules allow AI-assisted research, and any required disclosure is included.",
    "The bug still reproduces on the latest release.",
    "Existing advisories and issues were checked for duplicates.",
    "I reproduced it myself and can answer questions about it.",
    "It will be reported privately, through the project's stated channel.",
    "Nothing about it goes in a public portfolio until it is fixed and disclosure is allowed.",
)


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


def render_report(data):
    reproduced = [f for f in data["findings"] if f["state"] == "REPRODUCED"]
    lines = ["# Draft security report", "", "**Private draft. A person must reproduce and review this before sending it.**", ""]
    lines += _source(data) + [""]
    if not reproduced:
        lines += ["No finding was reproduced. This means nothing was proven in what was checked, not that the app is secure.", ""]
    for finding in reproduced:
        lines += [f"## {text(finding['title'])}", "",
                  f"- **ID:** {text(finding['id'])}", f"- **Bug type:** {text(finding['type'])}",
                  f"- **Entry point:** {text(finding['entry_point'])}",
                  f"- **Attacker needs:** {text(finding['attacker_needs'])}",
                  f"- **Found by:** {text(finding.get('model') or 'not recorded')}", "",
                  "### Impact", "", text(finding["impact"]), "", "### Code path", "", *_trace(finding),
                  "### Steps to reproduce", ""]
        steps = finding.get("steps") or [
            "Start a local copy of this version so that it answers at app, port 8080.",
            "Set the environment variable BUGHUNTER_PAYLOAD to the input value below. If it contains {nonce}, put any random text there.",
            "Run the proof script with Python 3."] + (
            ["Compare the other user's record before and after."] if finding["type"] == "data_change" else [])
        lines += [f"{n}. {text(step)}" for n, step in enumerate(steps, 1)]
        lines += ["", f"SHA-256 of the saved proof: {text(finding['proof_sha256'])}", ""]
        if finding.get("payload") is not None:
            lines += ["Input value:", "", block(finding["payload"]), ""]
        lines += ["Proof script:", "", block(finding.get("proof_script") or "not recorded"), ""]
        lines += ["### Suggested fix", "", text(finding.get("fix") or "Not written yet."), ""]
        lines += ["### Objections raised in review", ""]
        lines += [f"- {text(item)}" for item in finding.get("objections") or []] or ["The challenge step has not been run."]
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
                  f"- **Escalated:** {'yes' if lead.get('escalated') else 'no'}", "", *_trace(lead)]
    return "\n".join(lines)


def write_reports(run):
    data = load_findings(run)
    for name, body in (("report.md", render_report(data)), ("leads.md", render_leads(data))):
        (Path(run) / name).write_text(body.rstrip() + "\n", encoding="utf-8")
    return {state: sum(f["state"] == state for f in data["findings"]) for state in ("REPRODUCED", "LEAD")}

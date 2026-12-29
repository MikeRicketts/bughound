#!/usr/bin/env python3
"""Write a draft report for every proven bug on a project's list, with a script that shows it.

    python3 setup/drafts.py runs/hunts/NAME-all

Each bug gets three files in LIST_FOLDER/reports: ID.md for the developers, ID.py, which sends the proof's
requests to a copy on this computer, and ID.notes.md with what only you need before you send it.
setup/scan.py does this at the end of a scan. It costs nothing. A report that exists is kept, because a person may have edited it; --again writes it anew.

Nothing is sent to anyone. Bugs that the project's own guides may describe as intended get no draft.
"""
import argparse
import html
import json
import os
from pathlib import Path
import re
import sys

import auto_setup

ROOT = auto_setup.ROOT
sys.path.insert(0, str(ROOT / "hunter"))
import challenge
import combine
import confirm
import poc
import report
import second_opinion

LOGIN = re.compile(r"(?i)cookie|authorization|csrf|xsrf|token|api-?key|session|referer|origin|content-type|hx-request|^accept$")
SIGNS_IN = re.compile(r"(?i)log-?in|sign-?in|sign-?up|register|csrf|auth/(session|token)")
RESULTS = {  # What happens, and what should happen.
    "read": ("The attacker gets data that is private to somebody else.", "The app should refuse the request, or leave that data out."),
    "ended": ("The old login or share still works after it should have ended.", "The app should refuse it from then on."),
    "write": ("The attacker's change is saved, and other people see it.", "The app should refuse the change."),
    "removed": ("The attacker's requests delete data of somebody else, although the app refuses this in the normal way.", "The app should refuse the request, or leave that data alone."),
    "other_site": ("Another website makes the browser of a signed-in person send this, and the app does it without asking.", "The app should only change data after checking a form token (CSRF token) or where the request comes from, and never because somebody opened a link."),
    "markup": ("The attacker's text becomes a live tag on a page that somebody else opens, so a script in it would run there.", "The page should show it as plain text."),
    "redirect": ("A link that starts with the app's own address sends people to another site.", "The app should only redirect within itself."),
    "file_read": ("The answer contains a file of the server that the app never offers.", "The app should only read files that belong to the feature."),
    "file_write": ("The server writes a file at the place that the attacker chose.", "The app should only write to its own folder, under a name it chose."),
    "server_opens": ("The server opens an address that only it can reach, because the attacker asked for it.", "The app should refuse addresses of its own machine and network."),
    "busy": ("One small request keeps the server working, so it cannot do that work for anybody else.", "The app should limit the value and refuse the request."),
    "at_once": ("Sent one after the other, the app keeps its limit. Sent at the same moment, more of the requests get through.", "The app should check the limit and save the change in one step that others wait for, such as a transaction with a lock or a unique constraint."),
    "default_key": ("A stranger makes a login token with the key that the project ships, and the app accepts it as somebody else's.", "The app should not start with a key that is public. It can make a random one on the first start and keep it."),
    "server_runs": ("The server calculates what the attacker sent, so it runs their input as code.", "The app should treat the input as plain text."),
}
SHOWN = {"redirect": "**The app redirects to the other site.**", "markup": "**The tag is live on this page.**", "file_read": "**The answer contains the server's file.**",
         "file_write": "**The file is there.**", "server_runs": "**The answer contains the calculated result.**", "server_opens": "**The server has opened the address.**", "busy": "**The server keeps working on this one request.**", "at_once": "**It contains that text more often than the app allows.**", "write": "**The attacker's text is on this page.**",
         "other_site": "**It worked: the answer now contains that text.**", "removed": "**It is gone: the answer does not contain that text any more.**", "read": "**The answer contains that private text.**", "ended": "**It still works: the answer contains that text.**", "default_key": "**The app accepts the token, and the answer contains that private text.**"}


def used(steps):
    """The saved values that these requests take from earlier ones."""
    own, needs = set(), set()
    for step in steps:
        needs |= set(confirm.USED.findall(json.dumps({key: value for key, value in step.items() if key != "save"}))) - own
        own |= set(step.get("save", {}))
    return needs


def claims(proof):
    return (proof.get("key") or {}).get("claims") or {}


def account_steps(proof, accounts):
    """The requests that create the practice accounts, or none if the proof makes its own."""
    text = json.dumps(proof["steps"])
    return [*accounts["steps"], *accounts["plant"]] if used([*proof["steps"], claims(proof)]) or any(word in text for word in ("{password_", "{secret}", auto_setup.kit.PASSWORD_A)) else []


def code(value):
    value = " ".join(str(value).split())
    return f"`{value}`" if "`" not in value else report.text(value)


def request_lines(proof):
    """Every request of the proof as one line that a person can read."""
    kind, lines = proof["kind"], []
    it = {"file_read": "the server's file", "file_write": "the file", "server_runs": "the calculated result", "server_opens": "that address"}.get(kind, "that text")
    people = {"visitor": "A visitor without an account", "admin": "The administrator"}
    people = {**people, **{letter: f"User {letter.upper()}" for letter in "abcdefgh"}, proof["attacker"]: "**The attacker**" + (" (no account)" if proof["attacker"] == "visitor" else f" (user {proof['attacker'].upper()})" if proof["attacker"] in "ab" else "")}
    for number, step in enumerate(proof["steps"], 1):
        body = step.get("json", step.get("form"))
        if confirm.mailbox(step):
            told = " **The email contains that text.**" if step.get("decides") else {"shows": " The email contains that text, as it should.", "hides": " No email contains that text."}.get(step.get("expect"), "")
            lines.append(f"{number}. {people[step['as']]} opens the emails that the app sent to {code(confirm.mailbox(step))}.{told}")
            continue
        if confirm.provider(step):
            lines.append(f"{number}. {people[step['as']]} signs in at the other service as {code(confirm.provider(step))}. The service tells the app that this address is **{'checked' if confirm.checked(step) else 'not checked'}** (`email_verified`: `{str(confirm.checked(step)).lower()}`).")
            continue
        who = f"{number}. {people[step['as']]} sends" if not step.get("other_site") else f"{number}. Another website makes the browser of {people[step['as']].replace('The', 'the')} send"
        line = f"{who} {code(step.get('method', 'POST' if body is not None else 'GET') + ' ' + step['path'])}"
        if body:
            line += f" with {code(json.dumps(body, ensure_ascii=False)[:600])}"
        if step.get("files"):
            line += (" and" if body else " with") + " a file: " + ", ".join(code(json.dumps(file, ensure_ascii=False)[:300]) for file in step["files"].values())
        other = {name: value for name, value in step.get("headers", {}).items() if not LOGIN.search(name)}
        if other:
            line += f", with the headers {code(json.dumps(other))}"
        if "token}" in json.dumps(step.get("headers", {})):
            line += ", with the token signed by a random key" if "{wrong_token}" in json.dumps(step["headers"]) else ", with the token signed by the shipped key"
        line += f", {step['times']} times at the same moment." if step.get("times") else "."
        if step.get("ends"):
            theirs = {name for earlier in proof["steps"][:number - 1] if earlier["as"] == proof["attacker"] for name in earlier.get("save", {})}
            same = theirs & set(confirm.USED.findall(json.dumps(step.get("headers", {}))))
            line += " This signs out the very login that the attacker has, so it should stop working." if same else " This should end the old access."
        if step.get("decides"):
            line += " " + SHOWN["removed" if kind == "other_site" and step["expect"] == "hides" else kind]
        elif step.get("control") and kind == "redirect":
            line += " The app does not go there, as it should be."
        elif step.get("control") and kind in ("busy", "server_opens"):
            line += " This is an ordinary request." + (" It is answered quickly." if kind == "busy" else "")
        elif step.get("expect") == "refused":
            line += " The app refuses this, as it should."
        elif step.get("expect") == "hides":
            line += f" The answer does not contain {it}."
        elif step.get("expect") == "shows":
            line += f" The answer contains {it}, as it should."
        lines.append(line)
    return lines


def outside_page(proof):
    """For other_site: what the other website needs. It is a plain link or a form with a button, so a person can try it in their own browser."""
    parts = []
    for step in (step for step in proof["steps"] if step.get("other_site")):
        address = html.escape("http://localhost:8080" + step["path"])
        if step.get("method", "POST" if "form" in step else "GET").upper() == "GET":
            parts.append(f'<a href="{address}">Click me</a>')
        else:
            parts += [f'<form method="post" action="{address}">', *(f'  <input type="hidden" name="{html.escape(str(name))}" value="{html.escape(str(value))}">' for name, value in step.get("form", {}).items()), "  <button>Click me</button>", "</form>"]
    return ["The other website only needs this, here for a copy on port 8080. To try it, sign in to the copy, put the values in, and open it as a file in the same browser:", "", report.block("\n".join(parts)), ""] if parts else []


def see_it(name):
    """The command that shows this bug on a fresh copy, for PowerShell if the tool runs in WSL."""
    command, distro = f"python3 setup/try_bug.py {name}", os.environ.get("WSL_DISTRO_NAME")
    return f"wsl -d {distro} --cd {ROOT} -- {command}" if distro else command


def linked(data, value):
    """Text of the model as one safe line, with a link for every place like app/export.py:12."""
    places = []

    def keep(found):
        places.append(report._link(data, {"file": found[2], "line": int(found[3]), **({"end": int(found[4])} if found[4] else {})}))
        return f"PLACE{len(places) - 1}PLACE"
    line = report.prose(re.sub(rf"(`?){challenge.PLACE.pattern}\1", keep, str(value)))
    return re.sub(r"PLACE(\d+)PLACE", lambda found: places[int(found[1])], line)


def severity_of(finding):
    checked = (finding.get("challenge") or {}).get("severity")
    return checked if checked in report.SEVERITIES else finding.get("severity")


def preparation(proof):
    """What a copy needs before the requests make sense: a default key, or a service to sign in with."""
    lines = []
    if proof["kind"] == "default_key":
        key = proof["key"]
        lines += [f"Start the copy without setting {code(key.get('setting') or 'a signing key')}, so that the app uses its default. The attacker makes a token (JWT, {key.get('algorithm', 'HS256')}) with these claims and a time limit, and signs it with the key from "
                  f"{code(key['file'])}, line {key['line']}: {code(json.dumps(key['claims'], ensure_ascii=False))}", ""]
    if any(confirm.provider(step) for step in proof["steps"]):
        lines += ["The app must be connected to a sign-in service (OpenID Connect)" + (" that lets people use an address without showing that it is theirs" if any(confirm.provider(step) and not confirm.checked(step) for step in proof["steps"]) else "")
                  + ". In our test a small service on the same machine played that part.", ""]
    return lines


def meaning(proof):
    words = {"{mark}": "a random test text", "{number}": "a random number", "{secret}": "a private text", "{inside_port}": "the port of a small web server on the app's own machine", "{outside_file}": "the full path of a file outside the app",
             "{made_file}": "the full path of a file that does not exist yet"}
    text = json.dumps([proof["steps"], claims(proof)])
    meant = [f"`{word}` is {means}" for word, means in words.items() if word in text] + (["`${NAME}` is a value from an earlier answer"] if "${" in text else [])
    return (["Users A and B are two separate accounts on a fresh copy.", ""] if account_steps(proof, {"steps": [1], "plant": []}) else []) + (["In the requests, " + ", and ".join(meant) + ".", ""] if meant else [])


def telling(proof):
    """The requests that show the bug, and whether any were left out: what comes before the first one that matters, and
    signing in. An old login that still works is the bug itself for "ended", so there the attacker's own sign-in stays."""
    steps, lines, kept = proof["steps"], request_lines(proof), []
    for n, step in enumerate(steps):
        marked = any(step.get(word) for word in ("expect", "decides", "control", "ends", "times", "other_site")) or confirm.provider(step) or confirm.mailbox(step) or any(word in json.dumps(step) for word in ("{mark}", "{number", "{made_file}", "{outside_file}", "{inside_port}"))
        signs_in = SIGNS_IN.search(step["path"])
        if marked or (kept and not signs_in) or (proof["kind"] == "ended" and step["as"] == proof["attacker"] and signs_in and step.get("method", "GET") != "GET"):
            kept.append(n)
    return [re.sub(r"^\d+", str(number), lines[n]) for number, n in enumerate(kept, 1)], len(kept) < len(steps)


def draft(finding, data, has_script):
    """The report for the developers: what is wrong, why, how to see it, who is at risk, and a fix. The checking model
    writes it when it has proven a bug. Without its text, such as for older lists, the parts come from the finding."""
    proof, target, written = finding["proof"]["proof"], data.get("target") or {}, (finding.get("challenge") or {}).get("report")
    before, say = combine.missed(finding), lambda value: linked(data, value)
    commit, repo = str(finding["proof"].get("commit") or target.get("commit") or ""), str(target.get("repo") or "TODO").removesuffix(".git")
    lines = [f"# {say(written['title'] if written else finding['title'])}", "", say(written["problem"] if written else finding.get("summary") or finding["impact"]), "",
             f"Tested on {report.prose(repo)}" + (f", commit `{commit}`" if re.fullmatch(r"[a-f0-9]{40}", commit) else "") + "."]
    if before:
        lines.append(f"This is related to {before['kind']} {before['id']} ({report.prose(before['title'])}), but the case below still works in the tested version.")
    lines += ["", "## Cause", ""]
    if written:
        lines += [say(written["cause"]), ""]
    else:
        lines += ["These lines let it through:", "", *(f"- {report._link(data, step)}: {code(step['code'])}" for step in finding["trace"]), ""]
    lines += ["## Steps to reproduce", ""]
    if written:
        lines += [*(f"{number}. {say(step)}" for number, step in enumerate(written["steps"], 1)), ""]
    else:
        shown, shorter = telling(proof)
        happens, should = RESULTS[proof["kind"]]
        lines += [*preparation(proof), *meaning(proof), *shown, "", *(["Signing in and other preparation are left out here." + (" The script does all of it." if has_script else ""), ""] if shorter else []), f"{happens} {should}", ""]
    lines += outside_page(proof)
    if has_script:
        lines += [f"The attached script shows it on a local test copy: `python3 {finding['id']}.py 8080`, with the port of your copy.", ""]
    lines += ["## Impact", ""]
    if written:
        lines += [say(written["impact"]), ""]
    else:
        lines += [say(finding["impact"]), "", f"What an attacker needs: {say(finding['attacker_needs'])}", "", *(f"How they get {code(name)}: {say(why)}\n" for name, why in (finding["proof"].get("needs") or {}).items())]
    lines += ["## Suggested fix", "", say(written["fix"] if written else finding.get("fix") or "TODO: suggest a fix, or remove this part."), "", "---", "",
              "An AI tool found this by reading the source code, and confirmed it on a local copy. No live site was tested.", ""]
    return "\n".join(lines)


def notes(finding, data, has_script, name):
    """What only a person needs: the things to do before sending it, and everything that was sent and read."""
    proof, target = finding["proof"]["proof"], data.get("target") or {}
    before, known, policy = combine.missed(finding), finding.get("known") or [], (data.get("checked") or {}).get("policy")
    commit, repo = str(finding["proof"].get("commit") or target.get("commit") or ""), str(target.get("repo") or "").removesuffix(".git")
    todo = [f"See the bug on a fresh copy. This takes about a minute, and several if the app must be built first: `{see_it(name)}`",
            "Read the code below, and check that you can explain the bug." + (" Follow the steps of the report by hand if you can: the script sends the requests, but nobody has clicked through the pages." if has_script else ""),
            "Right before you send it, check that the newest version still has it and that nobody was faster" + (f": {repo}/security/advisories" if repo.startswith("https://github.com/") else "") + "."]
    if policy:
        todo.append(f"Read the project's rules in {policy}. Some want a certain form, or have rules about AI.")
    if before:
        todo.insert(0, f"Read {before['kind']} {before['id']} first ({report.prose(before['title'])}{', fixed in ' + report.prose(before['fixed_in']) if before.get('fixed_in') else ''}). It is about the same problem, and the bug still works in the tested version. "
                       "Make sure that this version is newer than the fix, and name the case that the fix missed.")
    elif known:
        todo.append("Make sure it is not reported already. The closest public items are " + ", ".join(f"{item['kind']} {item['id']} ({report.prose(item['title'])})" for item in known[:3]) + ".")
    todo += [f"{note[0].upper()}{note[1:]}." for note in finding["proof"].get("notes") or [] if note.startswith(confirm.OURS)]
    todo.append("Read every sentence and put it in your own words where you can. An AI wrote it. Replace the last line with what you checked yourself.")
    lines = [f"# Notes: {report.prose(finding['title'])}", "", f"For you, not for the developers. The report is `{finding['id']}.md`" + (f", and the script to attach is `{finding['id']}.py`" if has_script else "") + ".", "", "## Before you send it", "", *(f"- [ ] {item}" for item in todo), "",
             f"If their form asks for a severity, the checking model would say **{severity_of(finding) or 'TODO'}**.", "", "## Everything that was sent", "", *preparation(proof), *meaning(proof), *request_lines(proof), ""]
    seen = "; ".join(finding["proof"].get("notes") or [])
    lines += [(f"In our test: {report.prose(seen.rstrip('.'))}. " if seen else "") + ("Each round used a fresh local copy." if proof["kind"] == "at_once" else f"This gave the same result on {'two' if finding['proof'].get('copies', 2) == 2 else finding['proof']['copies']} fresh local copies."), ""]
    lines += [f"How the attacker gets {code(word)}: {report.prose(why)}\n" for word, why in (finding["proof"].get("needs") or {}).items()]
    older = target.get("commit") if target.get("commit") and target["commit"] != commit else None  # The code was read in one version and the bug shown in another.
    lines += ["## The code", "", *([f"These lines are from commit `{older[:12]}`, and the proof ran on `{commit[:12]}`.", ""] if older else [])]
    for number, step in enumerate(finding["trace"], 1):
        lines += [f"{number}. {report._link(data, step)}", "", report.block(str(step["code"]).strip()), ""]
    return "\n".join(lines)


def ready(finding):
    """Proven by our own code, and nobody has a reason to think that it is intended or no bug."""
    proof = finding.get("proof") or {}
    return bool(combine.proven(finding) and proof.get("proof") and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,80}", str(finding.get("id")))
                and (finding.get("challenge") or {}).get("verdict") == "holds" and (not (finding.get("challenge") or {}).get("known_as") or combine.missed(finding))
                and (finding.get("hand") or {}).get("verdict") in (None, "", "real"))


def write(folder, again=False):
    """Write what is missing. Returns the reports, new and old."""
    data = json.loads((folder / "all.json").read_text(encoding="utf-8"))
    place, found, by_hand = folder / "reports", [], folder / "hand.json"
    by_hand = json.loads(by_hand.read_text(encoding="utf-8")) if by_hand.is_file() else {}
    for finding in data["findings"]:
        if not ready({**finding, "hand": by_hand.get(finding.get("id"))}):
            continue
        place.mkdir(exist_ok=True)
        target = place / f"{finding['id']}.md"
        found.append(target)
        if target.exists() and not again:
            continue
        accounts, _ = second_opinion.about(ROOT / "runs/apps" / finding["proof"]["app"])
        source = poc.script(finding, account_steps(finding["proof"]["proof"], accounts), f"{finding['id']}.py")
        if source:
            (place / f"{finding['id']}.py").write_text(source, encoding="utf-8")
        target.with_suffix(".notes.md").write_text(notes(finding, data, bool(source), f"{folder.name.removesuffix('-all')}/{finding['id']}").rstrip() + "\n", encoding="utf-8")
        target.write_text(draft(finding, data, bool(source)).rstrip() + "\n", encoding="utf-8")
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--again", action="store_true", help="replace reports that exist, with any edits in them")
    options = parser.parse_args()
    found = write(options.folder, options.again)
    print(f"{len(found)} draft reports" + (f" in {options.folder / 'reports'}" if found else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())

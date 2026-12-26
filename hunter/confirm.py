"""Decide with plain code whether a list of requests proves a bug.

A reviewer writes down who sends each request and which answer decides. This module checks that the
attacker never uses somebody else's login, and compares the answers of two fresh copies of the app.
Each copy gets its own random mark, so an answer cannot be right by luck or from memory.

It proves what the app did. Whether the project wants that is still a person's decision.
"""
from __future__ import annotations

import copy
import json
import re
from urllib.parse import unquote_plus, urlsplit

KINDS = {
    "read": "the attacker sees something private",
    "ended": "a login or a share that should have ended still works",
    "write": "the attacker changes or adds something that others see",
    "markup": "the attacker's markup becomes a live tag on somebody else's page",
    "redirect": "a link of this site sends people to another site",
    "file_read": "the attacker reads a file of the server that the app never offers",
    "file_write": "the attacker makes the server write a file at a place of their choice",
    "server_runs": "the server runs what the attacker sent",
}
SERVER = ("file_read", "file_write", "server_runs")
# Two random numbers that only the server multiplies. An app that adds up a price sends them apart, so they must stand together.
SUM = re.compile(r"""\{number\}[\s'"\\)(]*\*[\s'"\\)(]*\{number2\}|widthratio\s+\{number\}\s+1\s+\{number2\}""")
FIELDS = {"as", "method", "path", "headers", "json", "form", "files", "save", "expect", "decides", "control", "ends", "wait", "note"}
EXPECT = ("shows", "hides", "refused")
PEOPLE = re.compile(r"visitor|admin|[a-h]")
USED = re.compile(r"\$\{([^}]*)\}")
LOGIN = re.compile(r"TOKEN|COOKIE|SESSION|CSRF|JAR|PASS|KEY|SECRET|LOGIN|AUTH|REMEMBER")
OUTSIDE = "evil.example"
MARKS = ("{mark}", "{number}")


class ProofError(ValueError):
    pass


def owner(name, accounts):
    """Whose value a name from the prepared accounts is."""
    parts = [part for part in name.split("_") if part in ("A", "B", "C", "ADMIN")]
    return parts[-1].lower() if parts else "b" if name in accounts.get("other", ()) else None


def marked(step):
    return any(mark in json.dumps({key: step.get(key) for key in ("path", "headers", "json", "form", "files")}) for mark in MARKS)


def asked(step):
    """What a request asks for, whoever sends it. A login or a form token is only compared by its place, but every other saved name counts: another record is another question."""
    text = json.dumps([step.get("method", "GET"), step["path"], step.get("json"), step.get("form")], sort_keys=True)
    text = re.sub(r'(?i)("[^"]*(?:csrf|token)[^"]*": )"[^"]*"', r'\1"*"', text)
    return USED.sub(lambda found: "*" if LOGIN.search(found[1]) else found[0], text)


def records(step):
    """The saved names in a request that are neither logins nor form tokens."""
    return {name for name in USED.findall(asked(step)) if not LOGIN.search(name)}


def logins(step):
    """The saved logins that a request uses. A made-up one does not count, and neither does a form token."""
    found = set(USED.findall(json.dumps(step.get("headers", {})))) | {name for name in USED.findall(json.dumps([step["path"], step.get("json"), step.get("form")])) if LOGIN.search(name)}
    return {name for name in found if "CSRF" not in name}


def attacks(kind, step):
    text = json.dumps({key: step.get(key) for key in ("path", "headers", "json", "form", "files")})
    if kind == "server_runs":
        return bool(SUM.search(text) or SUM.search(unquote_plus(text)))  # Also inside an address.
    return "{outside_file}" in text if kind == "file_read" else "{made_file}" in text and "{mark}" in text


def loose(step):
    """Whether the second number is sent outside the sum too. Then a shop may have worked it out."""
    return "{number2}" in SUM.sub("", unquote_plus(json.dumps({key: step.get(key) for key in ("path", "headers", "json", "form", "files")})))


def seen(kind, answer):
    """Whether this answer, or the server after it, shows what the proof is about."""
    if kind == "file_read":
        return answer.get("kept", False)
    if kind == "file_write":
        return answer.get("made_mark", False)
    if kind == "server_runs":
        return answer.get("result", False) or answer.get("made_result", False)
    return answer.get("mark", False)


def passwords(step):
    waiting, found = [step.get("json"), step.get("form")], set()
    while waiting:
        value = waiting.pop()
        if isinstance(value, dict):
            found |= {item for key, item in value.items() if re.search("pass|pwd", key, re.I) and isinstance(item, str)}
            waiting += value.values()
        elif isinstance(value, list):
            waiting += value
    return found


def check(proof, accounts):
    """Everything that can be refused before a copy is started. Returns the position of the deciding request."""
    def need(good, words):
        if not good:
            raise ProofError(words)
    kind, attacker, steps, needs = (proof.get(key) for key in ("kind", "attacker", "steps", "needs"))
    need(kind in KINDS, f"kind must be one of {', '.join(KINDS)}")
    need(isinstance(attacker, str) and PEOPLE.fullmatch(attacker) and attacker != "admin", 'attacker must be "visitor", "a", "b", or a letter for somebody who signs up. An admin is no attacker')
    need(isinstance(steps, list) and 2 <= len(steps) <= 25 and all(isinstance(step, dict) for step in steps), "steps must be a list of 2 to 25 requests")
    need(isinstance(needs, dict) and all(isinstance(value, str) and value.strip() for value in needs.values()), "needs must map a saved NAME to how the attacker gets it")
    known = {name for part in ("steps", "plant") for step in accounts.get(part, []) for name in step.get("save", {})}
    prepared = {name: owner(name, accounts) for name in known}
    for number, step in enumerate(steps, 1):
        where = f"request {number}: "
        need(not set(step) - FIELDS, f"{where}unknown field {', '.join(sorted(set(step) - FIELDS))}")
        need(isinstance(step.get("as"), str) and PEOPLE.fullmatch(step["as"]), f'{where}"as" must say who sends it: visitor, a, b, admin or a letter up to h')
        need(isinstance(step.get("path"), str) and step["path"].startswith("/"), f"{where}path must start with /")
        need(step.get("expect") in (None, *EXPECT), f"{where}expect must be one of {', '.join(EXPECT)}")
        need(type(step.get("wait", 0)) in (int, float) and 0 <= step.get("wait", 0) <= 5, f"{where}wait is a number of seconds up to 5")
        need(isinstance(step.get("save", {}), dict), f"{where}save must map a NAME to where its value is")
        for name in USED.findall(json.dumps({key: value for key, value in step.items() if key != "note"})):
            need(name in known, f"{where}nothing saved {name} before")
        for name in step.get("save", {}):
            need(re.fullmatch(r"[A-Z][A-Z0-9_]{2,30}", name), f"{where}{name} must be a NAME in capitals")
            known.add(name)
        if step["as"] == "visitor":
            need(not passwords(step), f"{where}a visitor has no password. Use a letter for somebody who signs up")
    need(set(needs) <= known, "needs lists a name that nothing saves")
    stolen = sorted(name for name in needs if LOGIN.search(name) or name in accounts.get("other", ()))
    need(not stolen, f"an attacker cannot need somebody else's login: {', '.join(stolen)}")
    deciding = [n for n, step in enumerate(steps) if step.get("decides")]
    need(len(deciding) == 1, 'exactly one request needs "decides": true')
    at = deciding[0]
    last, mine = steps[at], [step for step in steps if step["as"] == attacker]
    controls = [n for n, step in enumerate(steps) if step.get("control")]
    holders = dict(prepared)
    for step in steps:
        holders.update({name: step["as"] for name in step.get("save", {})})
    for number, step in enumerate(steps, 1):
        borrowed = sorted(name for name in logins(step) if holders.get(name) == attacker) if step["as"] not in (attacker, "visitor") else []
        need(not borrowed, f"request {number} is sent as {step['as']}, but {', '.join(borrowed)} is a login of the attacker")
    if kind == "redirect":
        need(OUTSIDE in json.dumps(last), f"the deciding request must try to lead to {OUTSIDE}")
        need(any(f"https://{OUTSIDE}" in json.dumps([steps[n].get(key) for key in ("path", "headers", "json", "form")]).replace("%3A", ":").replace("%2F", "/").replace("%3a", ":").replace("%2f", "/") for n in controls),
             f'one request with "control": true must try the plain address https://{OUTSIDE}, which the app should refuse')
        return at
    if kind != "ended":
        others = set().union(*(passwords(step) for step in steps if step["as"] not in (attacker, "admin"))) - set().union(*(passwords(step) for step in steps if step["as"] == "admin"))
        need(not set().union(*(passwords(step) for step in mine)) & others, "the attacker uses a password that somebody else uses")
        own = {"a": ("{password_a}", "Practice-pass-A1"), "b": ("{password_b}",), "c": ("{password_c}",)}.get(attacker, ())
        need(not any(word in json.dumps(step) for word in own for step in steps if step["as"] not in (attacker, "admin")), "somebody else signs in with the attacker's password")
    if kind in ("write", "markup"):
        need(not any(marked(step) for step in steps[:at] if step["as"] != attacker), "only the attacker may send the mark: otherwise somebody else may have saved it")
    if kind in SERVER:
        need(not any(attacks(kind, step) for step in steps if step["as"] != attacker), "only the attacker may send the attack")

    def works(step, *others):
        """The attacker's comparison is only fair with a login that works: a prepared one, or the one of the attack itself."""
        good = {name for name, who in prepared.items() if who == attacker}.union(*map(logins, others))
        return attacker == "visitor" or bool(logins(step) & good)

    made_up = "the control must use a login of the attacker that works, not a made-up one or none: a prepared login, or the same one as in the attack"
    allowed = {"a": "{password_a}", "b": "{password_b}", "c": "{password_c}"}.get(attacker)
    if kind != "ended":
        need(not [word for word in ("{password_b}", "{password_c}", "{password_admin}") if word != allowed and word in json.dumps(mine)], "the attacker uses somebody else's password")
    if kind in SERVER:
        sent = [n for n, step in enumerate(steps[:at + 1]) if step["as"] == attacker and attacks(kind, step)]
        need(sent, {"file_read": "the attacker must ask for {outside_file}",
                    "file_write": "one request of the attacker must carry both {made_file} as the place and {mark} as the contents",
                    "server_runs": "the attacker must send {number}*{number2}, or {% widthratio {number} 1 {number2} %}, for the server to work out"}[kind])
        need(kind != "server_runs" or not any(map(loose, steps)), "{number2} may only stand in the sum: an app may multiply two fields that it is given")
        need(last.get("expect") == "shows", 'the deciding request needs "expect": "shows"')
        need(kind != "file_read" or last["as"] == attacker, "the attacker must be the one who sees the file")
        fair = [n for n in controls if n < sent[0] and steps[n]["as"] == attacker and steps[n].get("expect") == "hides" and steps[n].get("method", "GET") == steps[sent[0]].get("method", "GET")]
        need(fair, 'before the attack, one request with "control": true and "expect": "hides" must use the same feature as the attacker, with harmless input')
        need(any(works(steps[n], steps[sent[0]]) for n in fair), made_up)
    if kind in ("read", "ended"):
        need(last["as"] == attacker and last.get("expect") == "shows", 'the deciding request must be the attacker\'s, with "expect": "shows"')
        need(not any(marked(step) for step in mine), "the attacker must not send the mark: somebody else puts it in their private data")
        planted = [n for n, step in enumerate(steps[:at]) if marked(step) and step["as"] != attacker]
        need(planted, "before the deciding request, somebody else must save {mark} or {number} in their private data")
        need(kind == "ended" or any(n > planted[0] and steps[n]["as"] == attacker and steps[n].get("expect") in ("hides", "refused") for n in controls),
             'after the mark is saved, one request with "control": true must show the attacker being refused where the app does protect this, with "expect": "hides" or "refused"')
    if kind == "read":
        fair = [n for n in controls if n > planted[0] and steps[n]["as"] == attacker and steps[n].get("expect") in ("hides", "refused")]
        need(any(works(steps[n], last) for n in fair), made_up)
        need(any(works(steps[n], last) and asked(steps[n]) == asked(step) for n in fair for step in steps[planted[0] + 1:] if step["as"] not in (attacker, "visitor") and step.get("expect") == "shows"),
             'somebody who may see the data must send the very same request as the control after the mark is saved, with "expect": "shows". That shows that the app keeps this from the attacker, and not something else')
    if kind == "ended":
        ends = [n for n, step in enumerate(steps[:at]) if step.get("ends")]
        need(ends and steps[ends[0]]["as"] != attacker, 'before the deciding request, somebody else must send the request with "ends": true that should end the access')
        need(any(step["as"] == attacker for step in steps[:ends[0]]), "the attacker must have the access before it ends")
        need(planted[0] > ends[0], "the mark must be saved after the access should have ended")
        fresh = {name for step in steps[ends[0]:] if step["as"] == attacker for name in step.get("save", {})}
        need(not fresh & set(USED.findall(json.dumps(last))), "the deciding request must use what the attacker had before the access ended")
        busy = {attacker, *(steps[n]["as"] for n in ends + planted)}
        need(any(n > ends[0] and asked(steps[n]) == asked(last) and steps[n].get("expect") in ("hides", "refused")
                 and (steps[n]["as"] == attacker and logins(steps[n]) == logins(last) != set()
                      or n > planted[0] and steps[n]["as"] not in busy and any(prepared.get(name) == steps[n]["as"] for name in logins(steps[n]))) for n in controls),
             'one request with "control": true must ask for the same thing as the deciding request after the access ended, and not get the mark: either a or b with their prepared login, if they are neither the attacker nor the one who ends the access or saves the mark, or the attacker with exactly the login of the deciding request at a moment when it is refused')
    if kind == "write":
        sent = [n for n, step in enumerate(steps[:at]) if step["as"] == attacker and marked(step)]
        need(sent, "the attacker must send {mark} or {number} before the deciding request")
        need(last["as"] != attacker and last.get("expect") == "shows", 'the deciding request must be somebody else\'s, with "expect": "shows"')
        need(any(n < sent[0] and step["as"] == last["as"] and step.get("expect") == "hides" and asked(step) == asked(last) for n, step in enumerate(steps)),
             'the same request as the deciding one must come before the attack too, with "expect": "hides"')
        need(any(steps[n]["as"] == attacker and steps[n].get("expect") == "refused" for n in controls), 'one request with "control": true must show the attacker being refused where the app does protect this, with "expect": "refused"')
        need(any(steps[n]["as"] == attacker and steps[n].get("expect") == "refused" and works(steps[n], *(steps[n] for n in sent)) for n in controls), made_up)
        about = records(last).union(*(records(steps[n]) for n in sent))
        need(any(steps[n]["as"] == attacker and steps[n].get("expect") == "refused" and works(steps[n], *(steps[n] for n in sent))
                 and (asked(steps[n]) == asked(last) or records(steps[n]) & about or steps[n]["path"].split("?")[0] in {step["path"].split("?")[0] for step in [last, *(steps[m] for m in sent)]}) for n in controls),
             "the control must be about the same thing: the page of the deciding request, the address of the attack, or the same record")
    if kind == "markup":
        need(last["as"] != attacker, "the deciding request must open the page as somebody else")
        need(any(step["as"] == attacker and re.search(r"<img src=x onerror=[^>]*\{mark\}", json.dumps(step)) for step in steps[:at]), "the attacker must send <img src=x onerror=alert('{mark}')> before the deciding request")
    return at


def to_send(proof):
    """The same requests in the form that the starter in the copy understands."""
    sent = []
    for step in proof["steps"]:
        step = {key: value for key, value in step.items() if key in ("method", "path", "headers", "json", "form", "files", "save", "wait")}
        sent.append({**step, "look": True})
    return sent


def leads_to(location, scheme):
    """The other host that a browser on a page of this scheme goes to, or None if it stays."""
    location = re.sub(r"[\t\r\n]", "", location or "").strip("".join(map(chr, range(33)))).replace("\\", "/")
    found = re.match(r"(?i)(https?):(.*)", location)
    if found:
        # Browsers accept any number of slashes, but without two of them the scheme of the page itself means "same site".
        if found[1].lower() == scheme and not found[2].startswith("//"):
            return None
        rest = found[2]
    elif location.startswith("//"):
        rest = location
    else:
        return None
    return (urlsplit("//" + rest.lstrip("/")).hostname or "").lower() or None


def judge(proof, at, answers, accounts):
    """Returns (reason it is not proven or None, what the attacker needs, notes)."""
    kind, attacker, needs, notes = proof["kind"], proof["attacker"], {}, []
    first = next((n for n, step in enumerate(proof["steps"], 1) if kind in SERVER and attacks(kind, step)), len(answers) + 1)
    owners = {name: owner(name, accounts) for part in ("steps", "plant") for step in accounts.get(part, []) for name in step.get("save", {})}
    for number, (step, answer) in enumerate(zip(proof["steps"], answers, strict=True), 1):
        where = f"request {number} as {step['as']}"
        if "error" in answer:
            return f"{where}: {answer['error']}", needs, notes
        if answer["status"] >= 500 and (kind not in SERVER or step.get("control")):  # Code may well run before the app gives up.
            return f"{where}: the app answered {answer['status']}, and a crash proves nothing here", needs, notes
        if answer.get("not_saved"):
            return f"{where}: {answer['not_saved']} was not in the answer (status {answer['status']})", needs, notes
        if step["as"] == attacker or step["as"] == "visitor":
            for name in answer.get("carries", []):
                if owners.get(name) in (step["as"], attacker):
                    continue
                if name not in proof["needs"]:
                    return f"{where} contains {name}, which belongs to {owners.get(name) or 'nobody in particular'} and cannot be guessed. If the attacker can really get it, and it is not a login, explain how in needs", needs, notes
                needs[name] = proof["needs"][name]
        owners.update({name: step["as"] for name in step.get("save", {})})
        status, shown = answer["status"], seen(kind, answer)
        if kind in ("file_write", "server_runs") and number > first and not step.get("decides") and step.get("expect") != "shows":
            shown = kind == "server_runs" and answer.get("result", False)  # The file of an earlier attack is still there.
        if kind in SERVER and step.get("control") and step.get("expect") != "refused" and status >= 400:
            return f"{where}: the harmless request must work too, and the app answered {status}", needs, notes
        if kind == "redirect" and (step.get("decides") or step.get("control")):
            place = next((value for name, value in answer.get("headers", []) if name.lower() == "location"), None)
            out = [scheme for scheme in ("https", "http") if (leads_to(place, scheme) or "").endswith(OUTSIDE)]
            if step.get("control") and (out or not 300 <= status < 500):
                return f"{where}: the control should be a refusal or a redirect that stays on the site, and was {status} to {place}", needs, notes
            if step.get("decides"):
                if not out or not 300 <= status < 400:
                    return f"{where}: a browser would stay on the site ({status} to {place})", needs, notes
                if len(out) == 1:
                    notes.append(f"only when the site itself runs on {out[0]}")
        elif kind == "markup" and step.get("decides"):
            if not answer.get("tag"):
                return f"{where}: the page has no live tag from the attacker", needs, notes
        elif step.get("expect") == "shows" and not shown:
            return f"{where}: " + {"file_read": "the file is not in the answer", "file_write": "the server did not write the mark to {made_file}", "server_runs": "the result is neither in the answer nor in {made_file}"}.get(kind, "the mark is not in the answer") + f" (status {status})", needs, notes
        elif step.get("expect") in ("hides", "refused") and shown:
            return f"{where}: the {'evidence' if kind in SERVER else 'mark'} is in the answer, but it should not be", needs, notes
        elif step.get("expect") == "refused" and status not in (401, 403, 404) and not 300 <= status < 400:
            return f"{where}: expected a refusal, and the app answered {status}", needs, notes
    return None, needs, notes


def as_visitor(proof, at):
    """The deciding request again without any login, or None if that says nothing."""
    step = proof["steps"][at]
    if proof["kind"] not in ("read", "file_read") or proof["attacker"] == "visitor" or step.get("method", "GET") != "GET" or any(LOGIN.search(name) for name in USED.findall(step["path"])):
        return None
    return {"path": step["path"], "look": True}


def run(proof, accounts, ask, new_mark):
    """Returns the result. ask(requests, values) starts a fresh copy; new_mark() makes the random values of one copy."""
    proof = copy.deepcopy(proof)
    proof.setdefault("needs", {})
    at = check(proof, accounts)
    requests, extra, result = to_send(proof), as_visitor(proof, at), {"proven": False, "kind": proof["kind"], "copies": 0, "needs": {}, "notes": []}
    for number in (1, 2):
        sent = requests + ([extra] if extra and number == 2 else [])  # Last, so that it cannot change anything that counts.
        reply = ask(sent, new_mark())
        if not reply["ok"]:
            return {**result, "reason": reply["text"][-1500:], "answers": ""}
        answers = [json.loads(line) for line in reply["text"].splitlines()]
        reason, needs, notes = judge(proof, at, answers[:len(requests)], accounts)
        result.update(needs=needs, notes=sorted(set(result["notes"]) | set(notes)), answers=reply["text"])
        if reason:
            return {**result, "reason": f"Copy {number}, {reason}"}
        result["copies"] = number
        if extra and number == 2:
            result["notes"].append("a visitor without an account sees it too" if seen(proof["kind"], answers[-1]) else "a visitor without an account does not see it")
    return {**result, "proven": True, "reason": "Both copies answered as described."}

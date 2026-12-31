"""Turn a saved proof into a short script that a person can read: one line for each request of the report.

setup/drafts.py puts the script in the report, and setup/try_bug.py runs it against a fresh copy. It needs only
Python 3, sends the same requests as the proof, and holds only what this one proof needs.

A person runs it on their own computer, and a model that read a stranger's code wrote the values. So every value
goes in as a quoted text or a number, and none can become code.
"""
import ast
import inspect
import json
from pathlib import Path
import re
import sys
import textwrap

import auto_setup

sys.path.insert(0, str(auto_setup.ROOT / "hunter"))
import confirm
import report

PASSWORDS = {"password_a": "Practice-pass-A1", "password_b": "Practice-pass-B1", "password_c": "Practice-pass-C1", "password_admin": "Practice-pass-Admin1"}
ON_THE_SERVER = ("file_read", "file_write", "server_opens")  # These need a file or a port on the server itself.
WORDS = {"mark": "MARK", "secret": "SECRET", "number": "NUMBER", "number2": "NUMBER2", "token": "signed(CLAIMS, KEY)", "wrong_token": "signed(CLAIMS, WRONG_KEY)"}
TAKEN = {"MARK", "SECRET", "NUMBER", "NUMBER2", "CLAIMS", "KEY", "WRONG_KEY", "PORT", "SETTINGS"}  # Names of the script itself.
PART = re.compile(r"(?s)\$\{([A-Z]\w*)\}|\{(\w+)\}|\{b64:(.*?):b64\}|((?<=127\.0\.0\.1:)8081\b|(?<=localhost:)8081\b)")
WIDE, WIDEST = 110, 150
MODULES = ("base64", "hmac", "html.parser", "http.client", "io", "json", "re", "secrets", "sys", "threading", "time", "zipfile")
NAMES = {"ThreadPoolExecutor": "concurrent.futures", "urlencode": "urllib.parse", "urlsplit": "urllib.parse", "escape": "xml.sax.saxutils"}
KIT = auto_setup.ROOT / "docker/kit/start.py"


def look(answer, *words):
    """What there is to see in an answer: the text around one of these words, where it sends the browser, or how it starts."""
    status, headers, text = answer
    line = lambda text: " ".join("".join(letter if letter.isprintable() else " " for letter in text).split())
    if word := next((word for word in words if word in text), None):
        at = text.index(word)
        return line(("... " if at > 70 else "") + text[max(0, at - 70):at + len(word) + 50] + (" ..." if len(text) > at + len(word) + 50 else ""))
    if 300 <= status < 400 and headers.get("Location"):
        return "it sends the browser to " + line(headers["Location"])[:150]
    text = line(re.sub(r"(?s)<(script|style)\b.*?</\1>|<[^>]*>", " ", text))
    return text[:150] + (" ..." if len(text) > 150 else "") or "(empty)"


HELPERS = {
    "need": '''def need(answer, value, name):
    if value in (None, ""):
        sys.exit(f"{name} is not in the answer (status {answer[0]}). This says nothing about the bug.")
    return value''',
    "field": '''def field(answer, *keys):
    """A value from an answer in JSON."""
    try:
        value = json.loads(answer[2])
        for key in keys:
            value = value[str(key) if isinstance(value, dict) else key]
    except (ValueError, LookupError, TypeError):
        value = None
    return need(answer, value, keys[-1])''',
    "match": '''def match(answer, pattern):
    """What a pattern finds in an answer."""
    found = re.search(pattern, answer[2])
    return need(answer, found and found[1 if found.re.groups else 0], pattern)''',
    "cookies": '''def cookies(answer):
    """All cookies that an answer sets."""
    return need(answer, "; ".join(line.split(";")[0].strip() for line in answer[1].get_all("Set-Cookie") or []), "A cookie")''',
    "cookie": '''def cookie(answer, name):
    """The value of one cookie that an answer sets."""
    pairs = [line.split(";")[0].strip().partition("=") for line in answer[1].get_all("Set-Cookie") or []]
    return need(answer, next((value for key, _, value in pairs if key == name), None), f"The cookie {name}")''',
    "header": '''def header(answer, name):
    return need(answer, answer[1].get(name), f"The header {name}")''',
    "b64": '''def b64(text):
    return base64.b64encode(text.encode()).decode()''',
    "multipart": r'''def multipart(form, files):
    """A form with files, the way a browser sends it."""
    line = secrets.token_hex(12)
    parts = [f'--{line}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode() for name, value in form.items()]
    parts += [f'--{line}\r\nContent-Disposition: form-data; name="{name}"; filename="{file}"\r\nContent-Type: {kind}\r\n\r\n'.encode() + data + b"\r\n"
              for name, (file, kind, data) in files.items()]
    return b"".join(parts) + f"--{line}--\r\n".encode(), f"multipart/form-data; boundary={line}"''',
    "together": '''def together(times, *request, **more):
    """Send one request several times at the same moment. Returns an answer that worked, if there is one."""
    gate = threading.Barrier(times)

    def go(_):
        gate.wait(10)
        try:
            return send(*request, **more)
        except (OSError, http.client.HTTPException):
            return 0, {}, ""
    with ThreadPoolExecutor(times) as pool:
        answers = list(pool.map(go, range(times)))
    return next((answer for answer in answers if 200 <= answer[0] < 400), answers[0])''',
    "outside": '''def outside(cookies, post=False):
    """What a browser sends when a page of another website opens a link (GET) or sends a form (POST).
    It holds back the cookies that the app marked for its own pages only."""
    kept = []
    for cookie in filter(None, (part.strip() for part in cookies.split(";"))):
        settings = SETTINGS.get(cookie, "").lower()
        same = (re.search(r"samesite *= *(\\w+)", settings) or ["", ""])[1]
        if cookie in SETTINGS and not (same == "strict" or same == "lax" and post or same == "none" and "secure" not in settings):
            kept.append(cookie)
    headers = {"Accept": "text/html", "Referer": "https://evil.example/", "Sec-Fetch-Site": "cross-site",
               "Sec-Fetch-Mode": "navigate", "Sec-Fetch-User": "?1", "Sec-Fetch-Dest": "document"}
    return {**headers, **({"Origin": "https://evil.example"} if post else {}), **({"Cookie": "; ".join(kept)} if kept else {})}''',
    "look": inspect.getsource(look).rstrip(),
    "there": '''def there(text):
    """Whether the random number is in an answer, and not as a part of a longer number."""
    return bool(re.search(rf"(?<!\\d){NUMBER}(?!\\d)", text))''',
    "live": '''def live(text):
    """Whether a browser would build the test tag out of this page, rather than show it as text."""
    tags = Tags(MARK)
    tags.feed(text)
    return tags.found''',
    "leaves": '''def leaves(status, headers):
    """Whether a browser would go to the other website."""
    return 300 <= status < 400 and any((leads_to(headers.get("Location"), scheme) or "").endswith("%s") for scheme in ("https", "http"))''' % confirm.OUTSIDE,
}
HELPERS_USE = {"field": ("need",), "match": ("need",), "cookies": ("need",), "cookie": ("need",), "header": ("need",), "live": ("Tags",), "leaves": ("leads_to",), "sheet": ("pack",)}
ORDER = ("need", "field", "match", "cookies", "cookie", "header", "b64", "signed", "pack", "sheet", "multipart", "outside", "look", "there", "Tags", "live", "leads_to", "leaves", "together")
BUG = {  # What the last answer shows, in a few words.
    "read": "the attacker sees the private text", "ended": "the old access still works", "write": "the attacker's text is there", "removed": "the text is gone", "other_site": "the other website changed it",
    "markup": "the tag is live on this page", "redirect": "this goes to the other website", "busy": "the server keeps working on it", "at_once": "the text is there more often than allowed",
    "default_key": "the app accepts the token", "server_runs": "the server calculated it",
}


class Unsupported(Exception):
    """This proof uses something that a script on another computer cannot do."""


def kit_parts():
    """The parts of the kit that decide what a browser does or what a file looks like, so the script judges as the proof did."""
    parts = {}
    for path in (Path(confirm.__file__), KIT):
        source = path.read_text(encoding="utf-8")
        parts.update({node.name: ast.get_source_segment(source, node) for node in ast.parse(source).body if isinstance(node, (ast.FunctionDef, ast.ClassDef))})
    return parts


def variable(name):
    return f"{name}_SAVED" if name in TAKEN else name


def string(value):
    """Python code for a text with ${NAME}, {mark} and the like in it."""
    pieces, at = [], 0  # (is it code, text)
    for found in PART.finditer(value):
        if found[1]:
            code = variable(found[1])
        elif found[3] is not None:
            code = f"b64({string(found[3])})"
        elif found[4]:
            code = "PORT"  # The app's own address, for example in a Referer header.
        elif found[2] in PASSWORDS:
            code = None
        elif found[2] in WORDS:
            code = WORDS[found[2]]
        elif found[2] in ("outside_file", "made_file", "inside_port"):
            raise Unsupported(found[2])
        else:
            continue  # Ordinary text.
        pieces += [(False, value[at:found.start()]), (True, code) if code else (False, PASSWORDS[found[2]])]
        at = found.end()
    pieces.append((False, value[at:]))
    pieces = [piece for piece in pieces if piece[1]]
    if not any(code for code, _ in pieces):
        return repr("".join(text for _, text in pieces))
    if len(pieces) == 1:
        return "str(NUMBER2)" if pieces[0][1] == "NUMBER2" else pieces[0][1]  # A saved number and {number} stay numbers, as in the proof.
    if any(code and text.startswith("b64(") for code, text in pieces):
        return " + ".join((text if text.startswith("b64(") else f"str({text})") if code else repr(text) for code, text in pieces)
    return "f" + repr("".join("{%s}" % text if code else text.replace("{", "{{").replace("}", "}}") for code, text in pieces))


def python(value, deep=0):
    """Python code for a value, over several lines if it is long."""
    if isinstance(value, str):
        return string(value)
    if not isinstance(value, (dict, list)):
        return repr(value)
    items = [f"{python(key)}: {python(item, deep + 1)}" for key, item in value.items()] if isinstance(value, dict) else [python(item, deep + 1) for item in value]
    start, end = "{}" if isinstance(value, dict) else "[]"
    line = start + ", ".join(items) + end
    if len(line) <= WIDE and "\n" not in line or not items:
        return line
    room = "    " * deep
    return start + "".join(f"\n{room}    {item}," for item in items) + f"\n{room}{end}"


def file(value):
    name, kind = python(str(value["filename"])), python(str(value.get("type", "application/octet-stream")))
    if "rows" in value:
        return f"({name}, {kind}, sheet({python(value['rows'])}))"
    if "zip" in value:
        return f"({name}, {kind}, pack({python(value['zip'])}))"
    text = python(str(value["text"]))
    return f"({name}, {kind}, {text}.encode())" if re.match(r"f?['\"]", text) and "b64(" not in text else f"({name}, {kind}, str({text}).encode())"


def arguments(step):
    """The method, the path and the rest of one request."""
    if step.get("json", 0) is None:
        raise Unsupported("null")  # The script takes None for "no JSON".
    if confirm.mailbox(step):
        raise Unsupported("email")  # Only our own copies have this mailbox.
    if confirm.provider(step):
        raise Unsupported("sign-in service")  # The same goes for this one.
    method = step.get("method", "POST" if {"json", "files", "form"} & set(step) else "GET").upper()
    out, headers = [repr(method), python(step["path"])], step.get("headers") or {}
    if step.get("other_site"):
        cookie = next(value for name, value in headers.items() if name.lower() == "cookie")
        out.append(f"headers=outside({python(cookie)}{', post=True' if method == 'POST' else ''})")
    elif headers:
        out.append(f"headers={python(headers)}")
    if "json" in step:
        out.append(f"as_json={python(step['json'])}")
    else:
        out += [f"as_form={python(step['form'])}"] if "form" in step else []
        out += ["files={" + ", ".join(f"{python(name)}: {file(value)}" for name, value in step["files"].items()) + "}"] if "files" in step else []
    return out


def call(name, parts):
    """A call on one line, or with each named argument on a line of its own if that is too long."""
    line = f"{name}({', '.join(parts)})"
    first = [part for part in parts if not re.match(r"\w+=", part)]
    if len(first) == len(parts) or max(map(len, line.split("\n"))) <= WIDEST:
        return line
    return f"{name}({', '.join(first)}" + "".join(",\n    " + part.replace("\n", "\n    ") for part in parts[len(first):]) + ")"


def raw(pattern):
    """A pattern as a person would write it."""
    quote = next((quote for quote in "\"'" if quote not in pattern), None)
    return f"r{quote}{pattern}{quote}" if quote and pattern.isprintable() and not pattern.endswith("\\") else repr(pattern)


def saving(step):
    """One line for each value that later requests need."""
    for name, source in (step.get("save") or {}).items():
        kind, _, rest = source.partition(":")
        code = {"cookies": "cookies(answer)", "cookie": f"cookie(answer, {rest!r})", "header": f"header(answer, {rest!r})", "match": f"match(answer, {raw(rest)})"}.get(kind)
        yield f"{variable(name)} = " + (code or f"field(answer, {', '.join(key if key.isdigit() else repr(key) for key in rest.split('.'))})")


def person(step, attacker):
    names = {"visitor": "A visitor", "admin": "The administrator", **{letter: f"User {letter.upper()}" for letter in "abcdefgh"}}
    if step.get("other_site"):
        return f"Another website, in the browser of {names[step['as']].replace('The', 'the').replace('User', 'user')}"
    if step["as"] == attacker:
        return "The attacker, without an account" if attacker == "visitor" else f"The attacker, {names[attacker].replace('The', 'the').replace('User', 'user')}"
    return names[step["as"]]


def rules(kind, steps, limit):
    """For each thing that this proof expects of an answer: the check, and what to print if it is right."""
    shown = {"redirect": "leaves(status, headers)", "busy": "seconds >= 5", "server_runs": 'str(NUMBER * NUMBER2) in text.replace(",", "")'}.get(
        kind, "there(text)" if "{number}" in str(steps) else "MARK in text")
    hidden = {"MARK in text": "MARK not in text", "seconds >= 5": "seconds < 5"}.get(shown, f"not {shown}" if shown.startswith(("there(", "leaves(")) else f"not ({shown})")
    codes = "(400, 401, 403, 404, 422)" if kind == "default_key" else "(401, 403, 404)"
    it = {"redirect": "it stays on this website", "busy": "answered quickly"}.get(kind, "the text is not there")
    return {
        "ends": ("True", "this should end the old access"),
        "shows": (shown, "the text is there, as it should be"),
        "hides": (hidden, it),
        "refused": (f"{hidden} and (300 <= status < 400 or status in {codes})", "refused, as it should be"),
        "bug": ({"markup": "live(text)", "at_once": f"text.count(MARK) > {int(limit)}"}.get(kind, shown), f"{BUG[kind]}. THIS IS THE BUG"),
        "gone": (f"{hidden} and (200 <= status < 300 or status in (404, 410))", f"{BUG[kind]}. THIS IS THE BUG"),
    }


def expected(step, kind):
    """What the answer to this request should be like, or None if it does not matter."""
    expect = step.get("expect") or ("shows" if step.get("decides") else "hides" if step.get("control") and kind in ("redirect", "busy") else None)
    if step.get("decides"):
        return "gone" if expect == "hides" else "bug"
    return expect or ("ends" if step.get("ends") else None)


def matters(step):
    """Whether a request is part of showing the bug. What comes before the first of these only prepares it."""
    return bool(any(step.get(word) for word in ("expect", "decides", "control", "ends", "times", "other_site")) or confirm.provider(step) or confirm.mailbox(step)
                or any(word in json.dumps(step) for word in ("{mark}", "{number", "{made_file}", "{outside_file}", "{inside_port}")))


def script(finding, setup, name):
    """The whole script, or None if it needs something on the server itself. setup holds the requests that create the accounts."""
    proof = finding["proof"]["proof"]
    kind, steps, key = proof["kind"], proof["steps"], proof.get("key")
    if kind in ON_THE_SERVER:
        return None
    claimed = False
    try:
        body = ["# Ordinary requests, which create the accounts and their first records."] if setup else []
        for step in setup:
            body += [f"time.sleep({step['wait']!r})"] if step.get("wait") else []
            body += [("answer = " if step.get("save") else "") + call("send", arguments(step)), *saving(step)]
        body += ["", "# The requests of the report."] if setup else ["# The requests of the report."]
        first = next((number for number, step in enumerate(steps, 1) if matters(step)), 1)
        body += ['print("Getting ready:")'] if first > 1 else []
        for number, step in enumerate(steps, 1):
            body += ['print("\\nWhat shows the bug:")'] if number == first > 1 else []
            if key and not claimed and "token}" in str(step):
                body += [f"CLAIMS = {python(key['claims'])}  # What the token says. Times are added."]
                claimed = True
            body += [f"time.sleep({step['wait']!r})"] if step.get("wait") else []
            sent, expect = arguments(step), expected(step, kind)
            if kind == "busy" and step.get("control"):
                body += ["# The first use of a page can be slow, so this comes twice.", call("send", sent)]
            parts = [str(number), repr(person(step, proof["attacker"])), *sent[:2], *([repr(expect)] if expect else []), *sent[2:], *([f"times={step['times']!r}"] if step.get("times") else [])]
            body += [("answer = " if step.get("save") else "") + call("step", parts), *saving(step)]
    except (Unsupported, StopIteration):
        return None
    return assemble(finding, name, kind, key, "\n".join(body), steps, (finding["proof"].get("counts") or [1])[0])


def assemble(finding, name, kind, key, body, steps, limit):
    asked = {expect for step in steps if (expect := expected(step, kind))}
    words = ["MARK"] * ("{mark}" in str(steps)) + ["str(NUMBER)"] * ("{number}" in str(steps))  # What to look for in an answer.
    told = [f"test {what} of this run is {{{name}}}" for what, name in (("text", "MARK"), ("number", "NUMBER")) if name in " ".join(words)]
    if kind == "server_runs":
        words, told = ["str(NUMBER * NUMBER2)", 'f"{NUMBER * NUMBER2:,}"'], ["server is asked for {NUMBER} * {NUMBER2}, which is {NUMBER * NUMBER2}"]
    known = {expect: rule for expect, rule in rules(kind, steps, limit).items() if expect in asked}
    outside, busy, times = "outside(" in body, kind == "busy", "times=" in body
    sends = "send(method, path, **more)"
    judge = ["def step(number, who, method, path, expect=None, " + ("times=1, " if times else "") + "**more):", '    """Send one request of the report, and say whether the answer is as described there."""', "    global good"]
    judge += ["    began = time.monotonic()", "    try:", f"        answer = {sends}", "    except TimeoutError:", '        answer = 0, {}, ""  # No answer within 15 seconds.', "    seconds = time.monotonic() - began"] if busy else [
        f"    answer = together(times, method, path, **more) if times > 1 else {sends}" if times else f"    answer = {sends}"]
    judge += ["    status, headers, text = answer", "    right, words = {", '        None: (True, ""),', *(f"        {expect!r}: ({check}, {', ' + words!r})," for expect, (check, words) in known.items()), "    }[expect]", "    good = good and right",
              '    said = f"{status} {http.client.responses.get(status, \'\')}".strip()' + (' if status else "no answer"' if busy or times else ""),
              '    print(f"{number}. {who}: {method} {path[:120]} -> {said}" + (words if right else "  <- not as in the report"))']
    files, form, as_json = "files={" in body, "as_form=" in body or "files={" in body, "as_json=" in body
    parts = [name for name, there in (("as_json", as_json), ("as_form", form), ("files", files)) if there]
    if parts:
        inside = " or ".join(f"{word} in sent" for word in words if kind != "server_runs")  # Around the test text, if it is there.
        judge += [f"    sent = str([more[part] for part in {tuple(parts)!r} if part in more])[1:-1]", r'    sent = re.sub(r"[\w.+/=-]{40,}", lambda long: long[0][:6] + "...", sent)  # Long tokens say nothing to a person.', "    if sent:",
                  '        print("      sent:   " + ' + (f'(look((0, {{}}, sent), {", ".join(words)}) if {inside} else sent[:250]))' if inside else "sent[:250])")]
    judge += ["    if expect:"] + (['        print(f"      it took {seconds:.1f} seconds")'] if busy else [f'        print(f"      the text is there {{text.count(MARK)}} times")'] if kind == "at_once" else []) + [
              f'        print("      answer: " + look({", ".join(["answer", *words])}))', "    return answer"]
    told = [f'print(f"The {" and the ".join(told)}.\\n")'] if told else []
    sender = [f"def send(method, path, headers={{}}{', as_json=None' if as_json else ''}{', as_form=None' if form else ''}{', files=None' if files else ''}):",
              '    """Send one request to the copy. Returns the status, the headers and the text of the answer."""', '    body, headers = None, {"Accept": "*/*", **headers}']
    choices = [("as_json", 'body, headers["Content-Type"] = json.dumps(as_json).encode(), "application/json"')] if as_json else []
    choices += [("files", 'body, headers["Content-Type"] = multipart(as_form or {}, files)')] if files else []
    choices += [("as_form", 'body, headers["Content-Type"] = urlencode(as_form).encode(), "application/x-www-form-urlencoded"')] if form else []
    for number, (what, line) in enumerate(choices):
        sender += [f"    {'elif' if number else 'if'} {what} is not None:", f"        {line}"]
    sender += ['    connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)', "    connection.request(method, path, body, headers)", "    reply = connection.getresponse()", '    text = reply.read().decode("utf-8", "replace")', "    connection.close()"]
    if outside:
        sender += ['    for line in reply.headers.get_all("Set-Cookie") or []:', '        pair, _, settings = line.partition(";")', "        SETTINGS[pair.strip()] = settings"]
    sender += ["    return reply.status, reply.headers, text"]
    main = "\n".join([*sender, "", "", *judge])
    wanted, everything = set(), f"{main}\n{body}"
    source = {**kit_parts(), **HELPERS}
    if "{mark}" in str(steps):
        source["there"] = source["there"].replace("return ", "return MARK in text or ").replace("random number", "random text or number")
    if key:
        source["signed"] = source["signed"].replace('algorithm="HS256"', f'algorithm="{key.get("algorithm", "HS256")}"')
    while more := {helper for helper in ORDER if helper not in wanted and (re.search(rf"\b{helper}\(", everything) or any(helper in HELPERS_USE.get(one, ()) for one in wanted))}:
        wanted |= more
    helpers = [source[helper] for helper in ORDER if helper in wanted]
    everything = "\n".join([everything, *helpers])
    values = ["PORT = int(sys.argv[1])", "good = True"]
    uses = lambda word: re.search(rf"\b{word}\b", everything)
    values += ['MARK = "bh" + secrets.token_hex(8)  # A random text, to know it again in the answers.'] if uses("MARK") else []
    values += ["SECRET = secrets.token_hex(8)"] if uses("SECRET") else []
    values += [f"{word} = 100_000 + secrets.randbelow(900_000)" for word in ("NUMBER", "NUMBER2") if uses(word)]
    values += ["SETTINGS = {}  # For each cookie, the settings that the app gave it."] if outside else []
    if key:
        values += [f"KEY = {key['value']!r}  # The project ships this key: {' '.join(str(key['file']).split())}, line {int(key['line'])}."] + (["WRONG_KEY = secrets.token_hex(32)"] if uses("WRONG_KEY") else [])
    everything = "\n".join([*values, everything])
    imports = [f"import {module}" for module in MODULES if re.search(rf"(?<![\w.]){re.escape(module)}\.", everything)]
    imports += [f"from {module} import {', '.join(names)}" for module in dict.fromkeys(NAMES.values()) if (names := [word for word, place in NAMES.items() if place == module and re.search(rf"\b{word}\(", everything)])]
    imports.sort(key=lambda line: line.split()[1])
    note = ["It keeps the app busy, so restart the copy afterwards."] if busy else []
    note += ["Chance decides who comes first, so try again on another fresh copy if it does not work at once."] if kind == "at_once" else []
    note += [f"Start the copy without setting {key.get('setting') or 'a signing key'}, so that it uses the default."] if key else []
    note += ["If signing in fails, create the accounts by hand first, with the passwords in this script."] if "Practice-pass-" in body else []
    title = report.text(finding["title"]).replace("\\", "")
    top = [textwrap.fill(title, WIDE), "", f"Shows it on a test copy of the app on this computer: python3 {name} PORT", "Use a fresh copy without real data, because this creates accounts and records. Needs only Python 3.", *note]
    top = ['"""' + re.sub(r'["\\]', "'", "\n".join(top)), '"""']  # Nothing in it can end the introduction.
    whole = "\n".join([*top, *imports, "", "if len(sys.argv) != 2 or not sys.argv[1].isdigit():", "    sys.exit(__doc__)", *values, "", "", *"\n\n\n".join([*helpers, main]).split("\n"), "", "", *told, *body.split("\n"), "", 'print("\\nThe bug is there." if good else "\\nThe bug was not shown.")', "sys.exit(not good)", ""])
    try:
        compile(whole, name, "exec")
    except SyntaxError as error:
        raise ValueError(f"{name} would not be valid Python: {error}") from error
    return whole

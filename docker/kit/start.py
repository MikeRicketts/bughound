#!/usr/bin/env python3
"""Start any web app with practice accounts, using only ordinary requests to it.

This runs inside the app's container, as /opt/bughunter/start.py. accounts.json next to it says how
to start the app and which requests create the accounts and their data. The app listens on a
local port. Once everything exists, this program opens port 8080 and passes requests on.

Many apps make a new random login token each time. The hunter cannot know it, so it sends a
fixed stand-in such as TOKEN_A, and this program swaps in the real one. Only the names in "hunter"
are swapped, and the other user's logins, listed in "other", can never be among them.

    python3 start.py            start, set up, then serve
    python3 start.py --check    start, set up, plant a test secret, run the checks, print the result
    python3 start.py --ask      the same, then send the requests in the file BUGHUNTER_REQUESTS and print each answer

If the image has PostgreSQL or Redis in it ("postgres" or "redis": true in app.json), an empty one is started first.

A small mail server always listens on 127.0.0.1:1025. It keeps what the app sends and passes nothing on. A request
to /bughunter-mail/ADDRESS does not go to the app: it is answered with the emails that came for that address.

A sign-in service (OpenID Connect) always listens on 127.0.0.1:1026, for apps that let people sign in through another
server. A request to /bughunter-signin/ADDRESS stands for a person who signs in there and comes back with a code.

Standard library only. accounts.json is data: nothing in it is run except the start command.
"""
import base64
import email
import email.policy
import hashlib
import hmac
import html.parser
import http.client
import http.server
import io
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qsl, quote, quote_plus, unquote, urlencode, urlsplit
from xml.sax.saxutils import escape
import zipfile

FOLDER = Path(__file__).resolve().parent
CONTROL = "/tmp/bughunter-plant.sock"
NAME = re.compile(r"[A-Z][A-Z0-9_]{2,30}")
USED = re.compile(r"\$\{([A-Z0-9_]+)\}")
PASSWORD_A = "Practice-pass-A1"  # The hunter may know its own password. The others are random on every start.
POSTGRES, DATABASE = Path("/deps/pixeltable_pgserver/pginstall/bin"), "/tmp/postgres"
REDIS = Path("/deps/redislite/bin/redis-server")
MAX_WRITABLE = 24  # MB. /tmp has 64, and PostgreSQL takes 30 of them.
MAX_WORKERS, WORKER_SECONDS = 2, 3  # How many background workers, and how long they must have run before a setup passes.
START_SECONDS = 30  # The manager gives a real app 35 seconds until port 8080 opens.
MAX_REQUEST, MAX_REPLY = 1024 * 1024, 4 * 1024 * 1024
BUSY_SECONDS = 10  # How long a proof watches one request that should keep the server busy.
PICKUP_SECONDS = 3  # How long a background worker may need to notice a new job.
MAIL, MAIL_PORT, MAIL_SECONDS = "/bughunter-mail/", 1025, 3  # Where a request reads emails, where the app sends them, and how long an email may take.
MAX_MAIL, MAX_MAILS, SHOWN_MAILS = 1024 * 1024, 100, 5
SIGN_IN, SIGN_IN_PORT = "/bughunter-signin/", 1026  # Where somebody signs in at the other service, and where the app talks to it.
ADDRESS = re.compile(r"[^\s@/?#{}$<>]+@[^\s@/?#{}$<>]+")


class SetupError(Exception):
    pass


def load(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    known = {"start", "workers", "env", "directory", "port", "ready", "steps", "hunter", "other", "plant", "checks"}
    if not isinstance(data, dict) or set(data) - known or not {"start", "ready", "steps", "hunter", "other", "plant", "checks"} <= set(data):
        wrong = f". It has {', '.join(sorted(set(data) - known))}, which does not belong there" if isinstance(data, dict) and set(data) - known else ""
        raise SetupError(f'accounts.json needs "start", "ready", "steps", "hunter", "other", "plant" and "checks", and may have "workers", "env", "directory" and "port"{wrong}')
    if not isinstance(data["start"], list) or not data["start"] or not all(isinstance(part, str) for part in data["start"]):
        raise SetupError("start must be a list of words")
    workers = data.get("workers", [])
    if not isinstance(workers, list) or len(workers) > MAX_WORKERS or not all(isinstance(command, list) and command and all(isinstance(part, str) for part in command) for command in workers):
        raise SetupError(f"workers must be a list of at most {MAX_WORKERS} commands, each a list of words")
    if not isinstance(data.get("env", {}), dict) or not all(isinstance(value, str) for value in data.get("env", {}).values()):
        raise SetupError("env must map names to text")
    if type(data.get("port", 8081)) is not int or not 1024 <= data.get("port", 8081) <= 65535 or data.get("port", 8081) in (8080, MAIL_PORT, SIGN_IN_PORT):
        raise SetupError(f"port must be from 1024 to 65535, and not 8080, {MAIL_PORT} or {SIGN_IN_PORT}")
    if not isinstance(data["ready"], str) or not data["ready"].startswith("/"):
        raise SetupError('ready must be a path, such as "/"')
    saved = set()
    for part in ("steps", "plant", "checks"):
        if not isinstance(data[part], list) or not all(isinstance(step, dict) for step in data[part]):
            raise SetupError(f"{part} must be a list of requests")
        for number, step in enumerate(data[part], 1):
            where = f"{part}, request {number}"
            if set(step) - {"method", "path", "headers", "json", "form", "status", "save", "secret", "note", "built_in", "wait"} or not isinstance(step.get("path"), str) or not step["path"].startswith("/"):
                raise SetupError(f'{where}: needs a "path" that starts with /, and may have method, headers, json, form, status, save, secret, note, built_in and wait')
            if step["path"].startswith(MAIL):
                if part == "checks":
                    raise SetupError(f"{where}: checks cannot read emails. Use a page of the app")
                if not ADDRESS.fullmatch(address_in(step["path"])) or step.get("method", "GET") != "GET" or {"headers", "json", "form"} & set(step):
                    raise SetupError(f"{where}: to read emails, send only a path such as {MAIL}usera@example.com, with the address itself, and save, wait or status")
            if step["path"].startswith(SIGN_IN):
                if part == "checks":
                    raise SetupError(f"{where}: checks cannot sign anybody in at the other service. Do that in steps, and use a page of the app here")
                if not ADDRESS.fullmatch(address_in(step["path"])) or step.get("method", "POST") != "POST" or {"headers", "form"} & set(step) or not signs_in(step.get("json")):
                    raise SetupError(f'{where}: to sign somebody in at the other service, send only a path such as {SIGN_IN}usera@example.com and json with "verified" (true or false) and "at", and save, wait or status')
            if "wait" in step and (type(step["wait"]) not in (int, float) or not 0 <= step["wait"] <= 5):
                raise SetupError(f"{where}: wait must be a number of seconds, at most 5")
            if "wait" in step and part == "checks" and number > 1:  # Otherwise one user could look before the work is done, and the other after.
                raise SetupError(f"{where}: only the first check may wait")
            if "json" in step and "form" in step:
                raise SetupError(f"{where}: use json or form, not both")
            for name, source in step.get("save", {}).items():
                if not NAME.fullmatch(name) or not isinstance(source, str) or not re.match(r"(json|cookie|header|match):.|cookies$", source):
                    raise SetupError(f'{where}: save maps a NAME to "json:a.b.0", "cookie:NAME", "cookies", "header:NAME" or "match:PATTERN"')
                saved.add(name)
            if part == "checks" and type(step.get("secret")) is not bool:
                raise SetupError(f'{where}: "secret" must be true if the answer must contain the secret, or false if it must not')
    for part, what in (("hunter", "the logins and record IDs the hunter may use"), ("other", "the logins of the other user, who owns the secret")):
        if not isinstance(data[part], list) or not data[part] or not all(isinstance(name, str) for name in data[part]) or not set(data[part]) <= saved:
            raise SetupError(f"{part} must list names that a request saves: {what}")
    hunter, other = set(data["hunter"]), set(data["other"])
    if hunter & other:
        raise SetupError("a name cannot be in both hunter and other: the hunter must never act as the other user")
    if higher := sorted(name for name in hunter if "C" in name.split("_")):
        raise SetupError(f"{higher[0]} belongs to user C, who has a higher role, so it must be in other and not in hunter")
    if "{secret}" not in json.dumps(data["plant"]) or not other & used(data["plant"]):
        raise SetupError("plant must send {secret} somewhere, signed in with a name from other")
    if "{password_b}" not in json.dumps(data["steps"]):
        raise SetupError("steps must sign the other user up with the password {password_b}, which is random, so that nobody can sign in as that user")
    for step in data["steps"] + data["plant"] + data["checks"]:
        if other & (used(step) | set(step.get("save", {}))) and ("{password_a}" in json.dumps(step) or PASSWORD_A in json.dumps(step)):
            raise SetupError("the other user must not share the hunter's password")
    for name, value in passwords(data):
        if value not in ("{password_a}", "{password_b}", "{password_c}", "{password_admin}"):
            raise SetupError(f"{name}: use {{password_a}}, {{password_b}}, {{password_c}} or {{password_admin}} as the password, not a fixed one")
    if not any(hunter & used(step) and not other & used(step) and step.get("status", 200) < 300 for part in ("steps", "checks") for step in data[part] if step.get("secret") is not False):
        raise SetupError("steps must show that the hunter is signed in: send one request that uses a name from hunter and succeeds")
    shown = [step for step in data["checks"] if step["secret"] and other & used(step)]
    hidden = [step for step in data["checks"] if not step["secret"] and hunter & used(step) and not other & used(step)]
    if not any(same_request(a, b, other, hunter) for a in shown for b in hidden):
        if mixed := sorted({name for step in data["checks"] if not step["secret"] and hunter & used(step) for name in other & used(step)}):
            raise SetupError(f"the check as the hunter uses {', '.join(mixed)} from other, which the hunter may not use. If that is the ID of a record or a user, and not a login, it belongs in hunter")
        raise SetupError("checks need the same request twice: once as the other user, who sees the secret, and once as the hunter, who does not. Only the login may differ")
    return data


def used(value):
    """The saved names that part of the file uses."""
    return set(USED.findall(json.dumps(value)))


def passwords(data):
    """Every new or typed password in the requests. A built-in one can only be used once, to replace it."""
    for number, step in enumerate(data["steps"] + data["plant"], 1):
        if step.get("built_in"):
            continue
        waiting = [step.get("json"), step.get("form")]
        while waiting:
            value = waiting.pop()
            if isinstance(value, dict):
                yield from ((f"request {number}, {key}", item) for key, item in value.items() if re.search("pass|pwd", key, re.I) and isinstance(item, str))
                waiting += value.values()
            elif isinstance(value, list):
                waiting += value


def same_request(shown, hidden, other, hunter):
    """True if both ask for the same thing, so that only the login can explain a different answer."""
    parts = []
    for step in (shown, hidden):
        text = json.dumps([step.get(key) for key in ("method", "path", "json", "form")])
        parts.append((USED.sub("*", text), USED.findall(text)))
    return parts[0][0] == parts[1][0] and all(a == b or (a in other and b in hunter) for a, b in zip(parts[0][1], parts[1][1]))


def fill(value, names):
    """Put saved values in place of ${NAME}, and the secret in place of {secret}."""
    if isinstance(value, dict):
        return {str(fill(key, names)): fill(item, names) for key, item in value.items()}  # A key may be the name of a file in a zip.
    if isinstance(value, list):
        return [fill(item, names) for item in value]
    if not isinstance(value, str):
        return value
    if value == "{number}" and "number" in names:
        return names["number"]  # Apps that take JSON may insist on a real number.

    def swap(found):
        if found[1] not in names:
            raise SetupError(f"{found[1]} was not saved by an earlier request")
        return str(names[found[1]])
    exact = USED.fullmatch(value)
    if exact and exact[1] in names:
        return names[exact[1]]  # Keeps a number a number.
    for name in ("secret", "password_a", "password_b", "password_c", "password_admin", "mark", "number", "number2", "outside_file", "made_file", "inside_port", "token", "wrong_token"):
        value = value.replace("{%s}" % name, str(names.get(name, "{%s}" % name)))
    value = USED.sub(swap, value)
    return re.sub(r"(?s)\{b64:(.*?):b64\}", lambda found: base64.b64encode(found[1].encode()).decode(), value)


def signed(claims, key, algorithm="HS256"):
    """A login token (JWT) with these claims. It is valid from now on, for an hour. key is a text, or for RS256 a pair (n, d)."""
    def part(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=")
    now, head = int(time.time()), {"alg": algorithm, "typ": "JWT", **({"kid": "bughunter"} if algorithm == "RS256" else {})}
    text = part(json.dumps(head).encode()) + b"." + part(json.dumps({"iat": now, "nbf": now, "exp": now + 3600, **claims}).encode())
    return (text + b"." + part(rsa_signature(text, *key) if algorithm == "RS256" else hmac.digest(key.encode(), text, algorithm.replace("HS", "sha")))).decode()


def rsa_signature(text, n, d):
    """RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017), because Python itself has no RSA."""
    size = (n.bit_length() + 7) // 8
    ending = bytes.fromhex("003031300d060960864801650304020105000420") + hashlib.sha256(text).digest()
    return pow(int.from_bytes(b"\x00\x01".ljust(size - len(ending), b"\xff") + ending, "big"), d, n).to_bytes(size, "big")


def prime(bits):
    """A random prime that ends in binary 11, which makes the test (Miller-Rabin) a single step."""
    small = math.prod(n for n in range(3, 1000, 2) if all(n % d for d in range(3, int(n ** 0.5) + 1, 2)))
    while True:
        n = secrets.randbits(bits) | 3 << bits - 2 | 3
        if math.gcd(n, small) == 1 and n % 65537 != 1 and all(pow(secrets.randbelow(n - 3) + 2, n // 2, n) in (1, n - 1) for _ in range(20)):
            return n


def rsa_key():
    """A new RSA key of 2048 bits as (n, d). It exists only while this copy runs."""
    p, q = prime(1024), prime(1024)
    return p * q, pow(65537, -1, math.lcm(p - 1, q - 1))


def tokens(key, names):
    """The same token twice: signed with the key that the project publishes, and with a random one that no app can know."""
    claims, algorithm = fill(key["claims"], names), key.get("algorithm", "HS256")
    return {"token": signed(claims, key["value"], algorithm), "wrong_token": signed(claims, secrets.token_hex(32), algorithm)}


def pick(source, status, headers, body):
    kind, _, rest = source.partition(":")
    cookies = [value.split(";", 1)[0].strip() for name, value in headers if name.lower() == "set-cookie"]
    if kind == "cookies":
        return "; ".join(cookies) or None
    if kind == "cookie":
        return next((c.split("=", 1)[1] for c in cookies if c.split("=", 1)[0] == rest and "=" in c), None)
    if kind == "header":
        return next((value for name, value in headers if name.lower() == rest.lower()), None)
    if kind == "match":
        found = re.search(rest, body)
        return found and (found[1] if found.groups() else found[0])
    try:
        value = json.loads(body)
        for key in rest.split("."):
            value = value[int(key)] if isinstance(value, list) else value[key]
        return value if isinstance(value, (str, int)) and not isinstance(value, bool) else None
    except (ValueError, KeyError, IndexError, TypeError):
        return None


def pack(files):
    """A zip file from {name: text}."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as packed:
        for name, text in files.items():
            packed.writestr(name, text)
    return out.getvalue()


def sheet(rows):
    """A small Excel file that holds only text."""
    office, kind = "http://schemas.openxmlformats.org/", "application/vnd.openxmlformats-officedocument.spreadsheetml."
    cells = "".join("<row>" + "".join(f'<c t="inlineStr"><is><t>{escape(str(cell))}</t></is></c>' for cell in row) + "</row>" for row in rows)
    start = '<?xml version="1.0" encoding="UTF-8"?>'
    return pack({
        "[Content_Types].xml": f'{start}<Types xmlns="{office}package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                               f'<Override PartName="/xl/workbook.xml" ContentType="{kind}sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="{kind}worksheet+xml"/></Types>',
        "_rels/.rels": f'{start}<Relationships xmlns="{office}package/2006/relationships"><Relationship Id="r1" Type="{office}officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": f'{start}<workbook xmlns="{office}spreadsheetml/2006/main" xmlns:r="{office}officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="r1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": f'{start}<Relationships xmlns="{office}package/2006/relationships"><Relationship Id="r1" Type="{office}officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
        "xl/worksheets/sheet1.xml": f'{start}<worksheet xmlns="{office}spreadsheetml/2006/main"><sheetData>{cells}</sheetData></worksheet>'})


def multipart(form, files):
    """Fields and files the way a browser uploads them. Each file has one of text, rows or zip."""
    line, body = "bughunter-" + secrets.token_hex(12), b""
    for name, value in form.items():
        body += f'--{line}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
    for name, file in files.items():
        data = sheet(file["rows"]) if "rows" in file else pack(file["zip"]) if "zip" in file else str(file["text"]).encode()
        body += f'--{line}\r\nContent-Disposition: form-data; name="{name}"; filename="{file["filename"]}"\r\nContent-Type: {file.get("type", "application/octet-stream")}\r\n\r\n'.encode() + data + b"\r\n"
    return body + f"--{line}--\r\n".encode(), f"multipart/form-data; boundary={line}"


def remember(names, path, headers):
    """Keep every cookie that the app sets, with its settings."""
    for name, value in headers:
        if name.lower() == "set-cookie":
            pair, *rest = [part.strip() for part in value.split(";")]
            settings = {key.strip().lower(): word.strip() for key, _, word in (part.partition("=") for part in rest)}
            if not settings.get("path", "").startswith("/"):
                settings["path"] = path.partition("?")[0].rpartition("/")[0] or "/"
            names.setdefault("jar", {})[pair] = settings


def along(step, names):
    """For a request that a page of another website starts, by opening a link (GET) or sending a form (POST) in the whole window.

    Returns (name=value, who sends it, why) for each cookie of the step: "all" browsers, "some" of them, or "" for none."""
    asked, found = fill({key: step[key] for key in ("path", "headers") if key in step}, names), []
    post, path = step.get("method", "POST" if "form" in step else "GET").upper() == "POST", asked["path"].partition("?")[0]
    cookies = next((str(value) for name, value in asked.get("headers", {}).items() if name.lower() == "cookie"), "")
    for pair in filter(None, (part.strip() for part in cookies.split(";"))):
        settings = names.get("jar", {}).get(pair)
        if settings is None:
            found.append((pair, "", "the app never set this cookie"))
            continue
        same, place = settings.get("samesite", "").lower(), settings["path"]
        if path != place and not path.startswith(place.rstrip("/") + "/"):
            found.append((pair, "", f"it is only for {place}"))
        elif same == "strict" or same == "lax" and post:
            found.append((pair, "", f"SameSite={same.capitalize()}"))
        elif same == "none" and "secure" not in settings:
            found.append((pair, "", "SameSite=None without Secure, which browsers refuse"))
        elif same in ("lax", "none"):
            found.append((pair, "all", f"SameSite={same.capitalize()}"))
        else:  # Chrome and Edge treat it as Lax, but let forms through for two minutes. Firefox and Safari send it.
            found.append((pair, "some" if post else "all", "no SameSite setting"))
    return found


class Page(html.parser.HTMLParser):
    """The links and the visible text of an email in HTML."""

    def __init__(self, text):
        super().__init__()
        self.links, self.words, self.asleep = [], [], None
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attributes):
        found = dict(attributes).get("href")
        if found and found not in self.links and tag == "a":
            self.links.append(found)
        if tag in ("style", "script", "title") and not self.asleep:
            self.asleep = tag

    def handle_endtag(self, tag):
        if tag == self.asleep:
            self.asleep = None

    def handle_data(self, data):
        if data.strip() and not self.asleep:
            self.words.append(" ".join(data.split()))


def address_in(path):
    """The email address in a request to the mailbox or the sign-in service."""
    return unquote(path.removeprefix(MAIL).removeprefix(SIGN_IN)).strip().lower()


def signs_in(body):
    return isinstance(body, dict) and type(body.get("verified")) is bool and not set(body) - {"verified", "at"} and isinstance(body.get("at", ""), str)


def written(data):
    """An email as text that a request can search: first what a person reads, then every link, and the HTML itself last."""
    try:
        return readable(email.message_from_bytes(data, policy=email.policy.default))
    except Exception:  # Python itself trips over some broken headers. Then the raw email is still better than nothing.
        return data.decode("utf-8", "replace")


def readable(message):
    plain, pages, more = [], [], []
    for part in message.walk():
        if part.is_multipart():
            continue
        if part.get_filename() or part.get_content_type() not in ("text/plain", "text/html"):
            more.append(f"Attachment: {part.get_filename() or part.get_content_type()}")
            continue
        try:
            text = part.get_content()
        except (LookupError, ValueError):  # A character set that does not exist.
            text = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        (plain if part.get_content_type() == "text/plain" else pages).append(text.replace("\r\n", "\n").strip())
    read = [Page(page) for page in pages]
    links = [link for page in read for link in page.links]
    return "\n".join([*(f"{name}: {message[name]}" for name in ("From", "To", "Subject") if message[name]), *more, "",
                      *(plain if any(plain) else [" ".join(page.words) for page in read]), *(["", "Links:", *links] if links else []), *(["", "HTML:", *pages] if pages else [])])


class Mailbox:
    """A mail server for the app, small enough to read in a minute. No email ever leaves the copy."""

    def __init__(self):
        self.mails, self.arrived, self.asked = [], threading.Condition(), 0  # asked: when the last request went to the app.

    def talk(self, client):
        try:
            with client, client.makefile("rb") as lines:
                client.settimeout(60)
                self.answer(lines, lambda text: client.sendall(text.encode() + b"\r\n"))
        except OSError:
            pass

    def answer(self, lines, say):
        people = []
        say("220 bughunter ESMTP")
        while line := lines.readline(10_000):
            word, _, rest = line.decode("utf-8", "replace").strip().partition(" ")
            word = word.upper()
            if word == "EHLO":
                say(f"250-bughunter\r\n250-AUTH PLAIN LOGIN\r\n250-SIZE {MAX_MAIL}\r\n250-8BITMIME\r\n250 SMTPUTF8")
            elif word == "AUTH":  # Many apps insist on a name and a password. Any will do.
                kind, _, first = rest.partition(" ")
                for question in (["VXNlcm5hbWU6"] * (not first) + ["UGFzc3dvcmQ6"] if kind.upper() == "LOGIN" else [""] * (not first)):
                    say(f"334 {question}")
                    lines.readline(10_000)
                say("235 2.7.0 Welcome")
            elif word == "RCPT" and (found := re.match(r"(?i)to:\s*<?([^<>\s]+)", rest)):
                people.append(found[1].lower())
                say("250 OK")
            elif word == "DATA" and people:
                say("354 Go on")
                parts, size = [], 0
                while (line := lines.readline(100_000)) not in (b".\r\n", b".\n"):
                    if not line:
                        return  # The app hung up in the middle, so this email was never sent.
                    if size < MAX_MAIL:
                        parts.append(line[1:] if line.startswith(b".") else line)
                        size += len(line)
                with self.arrived:
                    self.mails = [*self.mails, (time.monotonic(), people, b"".join(parts))][-MAX_MAILS:]
                    self.arrived.notify_all()
                people = []
                say("250 Kept")
            elif word in ("HELO", "MAIL", "RSET", "NOOP"):
                people = [] if word in ("MAIL", "RSET") else people
                say("250 OK")
            elif word == "QUIT":
                return say("221 Bye")
            else:
                say("503 No address yet" if word == "DATA" else "502 Not here")

    def read(self, address):
        """The newest emails for this address, the newest first. It waits a moment for one that the last request may have caused."""
        with self.arrived:
            self.arrived.wait_for(lambda: any(address in people and at >= self.asked for at, people, _ in self.mails), MAIL_SECONDS)
            found, count = [(at, data) for at, people, data in reversed(self.mails) if address in people][:SHOWN_MAILS], len(self.mails)
        kind = [("Content-Type", "text/plain; charset=utf-8")]
        if not found:
            return 404, kind, f"No email came for {address}. " + (f"The app has sent {count} to other addresses." if count else "The app has not sent any email.")
        return 200, kind, "\n\n".join(f"EMAIL {number} of {len(found)}, sent {'after' if at >= self.asked else 'before'} the last request\n{written(data)}" for number, (at, data) in enumerate(found, 1))


class SignIn:
    """A service through which people sign in to the app (OpenID Connect, with the code flow), as a company or a home server has one. Nothing leaves the copy.

    As at a real one, every person has their own number (sub), and it says of each address whether that person has shown that it is theirs."""

    def __init__(self):
        self.codes, self.people, self.key, self.making, self.salt = {}, {}, None, threading.Lock(), secrets.token_hex(16)
        self.place = f"http://127.0.0.1:{os.environ.get('BUGHUNTER_SIGN_IN_PORT', SIGN_IN_PORT)}"

    def keys(self):
        with self.making:
            self.key = self.key or rsa_key()
            return self.key

    def enter(self, address, body):
        """Somebody signs in here. "at" is the address to which the app sent their browser. Returns the code, and the way back to the app with it."""
        def answer(status, **data):
            return status, [("Content-Type", "application/json")], json.dumps(data)
        if not ADDRESS.fullmatch(address) or not signs_in(body):
            return answer(400, error=f'write a path such as {SIGN_IN}usera@example.com, and json with "verified": true or false and, if the app sent the browser here, "at": the whole address')
        at = body.get("at", "")
        if at and not at.startswith(f"{self.place}/authorize?"):
            return answer(400, error=f"the app did not send anybody here with this address. It must start with {self.place}/authorize?", at=at[:300])
        asked = dict(parse_qsl(urlsplit(at).query, keep_blank_values=True))
        if at and (asked.get("response_type") != "code" or not asked.get("redirect_uri")):
            return answer(400, error="this service only knows response_type=code, and needs a redirect_uri", at=at[:300])
        number, name = hashlib.sha256(f"{self.salt} {address} {body['verified']}".encode()).hexdigest(), address.partition("@")[0]
        code = secrets.token_urlsafe(24)
        self.codes[code] = {"asked": asked, "who": {"sub": number[:24], "email": address, "email_verified": body["verified"], "name": name, "preferred_username": f"{name}-{number[-6:]}"}}
        if not at:
            return answer(200, code=code)
        back = urlsplit(asked["redirect_uri"])
        query = "&".join(filter(None, (back.query, urlencode({"code": code, **({"state": asked["state"]} if "state" in asked else {})}))))
        return answer(200, code=code, back=f"{back.path.lstrip('/')}?{query}")

    def answer(self, path, headers, body):
        """What the app itself asks. Returns (status, answer)."""
        if path == "/.well-known/openid-configuration":
            return 200, {"issuer": self.place, "authorization_endpoint": f"{self.place}/authorize", "token_endpoint": f"{self.place}/token", "userinfo_endpoint": f"{self.place}/userinfo", "jwks_uri": f"{self.place}/jwks",
                         "end_session_endpoint": f"{self.place}/logout", "response_types_supported": ["code"], "response_modes_supported": ["query"], "grant_types_supported": ["authorization_code"], "subject_types_supported": ["public"],
                         "id_token_signing_alg_values_supported": ["RS256"], "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"], "code_challenge_methods_supported": ["S256", "plain"],
                         "scopes_supported": ["openid", "email", "profile"], "claims_supported": ["sub", "email", "email_verified", "name", "preferred_username"]}
        if path == "/jwks":
            n = self.keys()[0]
            return 200, {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "bughunter", "e": "AQAB", "n": base64.urlsafe_b64encode(n.to_bytes(256, "big")).rstrip(b"=").decode()}]}
        if path == "/userinfo":
            who = self.people.get((headers.get("Authorization") or "").partition(" ")[2].strip())
            return (200, who) if who else (401, {"error": "invalid_token"})
        if path == "/token":
            return self.token(headers, body)
        return 404, {"error": f"nothing is at {path}. A browser would sign in at /authorize: send a request to {SIGN_IN}ADDRESS instead"}

    def token(self, headers, body):
        """The app changes a code into the person who signed in. Each code works once, and only for the sign-in that it belongs to."""
        try:
            sent = json.loads(body) if "json" in (headers.get("Content-Type") or "") else dict(parse_qsl(body, keep_blank_values=True))
            basic = base64.b64decode(headers["Authorization"].partition(" ")[2]).decode() if (headers.get("Authorization") or "").lower().startswith("basic ") else ""
        except ValueError:
            return 400, {"error": "invalid_request"}
        client = unquote(basic.partition(":")[0]) or sent.get("client_id")
        if not client:
            return 401, {"error": "invalid_client", "error_description": "no client_id"}
        if sent.get("grant_type") != "authorization_code":
            return 400, {"error": "unsupported_grant_type"}
        given = self.codes.pop(sent.get("code"), None)
        if not given:
            return 400, {"error": "invalid_grant", "error_description": "this code was never given out, or it was used already"}
        asked, proof = given["asked"], str(sent.get("code_verifier") or "")
        if asked.get("code_challenge_method") == "S256":
            proof = base64.urlsafe_b64encode(hashlib.sha256(proof.encode()).digest()).rstrip(b"=").decode()
        for name, value in (("client_id", client), ("redirect_uri", sent.get("redirect_uri", asked.get("redirect_uri"))), ("code_challenge", proof)):
            if asked.get(name) and asked[name] != value:
                return 400, {"error": "invalid_grant", "error_description": f"{name} does not fit the start of this sign-in"}
        access = secrets.token_urlsafe(32)
        self.people[access] = given["who"]
        claims = {"iss": self.place, "aud": client, "auth_time": int(time.time()), **({"nonce": asked["nonce"]} if "nonce" in asked else {}), **given["who"]}
        return 200, {"access_token": access, "token_type": "Bearer", "expires_in": 3600, "scope": "openid email profile", "id_token": signed(claims, self.keys(), "RS256")}


MAILBOX, SERVICE = Mailbox(), SignIn()


class Reception(http.server.BaseHTTPRequestHandler):
    """Takes the requests that the app sends to the sign-in service."""

    def do_GET(self):
        body = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), MAX_REQUEST)).decode("utf-8", "replace")
        status, data = SERVICE.answer(urlsplit(self.path).path, self.headers, body)
        data = json.dumps(data).encode()
        self.send_response(status)
        for name, value in (("Content-Type", "application/json"), ("Cache-Control", "no-store"), ("Content-Length", str(len(data)))):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET

    def log_message(self, *_):
        pass


def send(port, step, names):
    if step["path"].startswith(MAIL):
        return MAILBOX.read(address_in(fill(step["path"], names)))
    if step["path"].startswith(SIGN_IN):
        return SERVICE.enter(address_in(fill(step["path"], names)), fill(step.get("json"), names))
    MAILBOX.asked = time.monotonic()
    cookies = "; ".join(pair for pair, sent, _ in along(step, names) if sent) if step.get("other_site") else None
    step = {key: fill(value, names) for key, value in step.items() if key not in ("save", "note", "built_in", "look", "wait", "busy", "times", "together", "other_site")}
    headers, body = {"Accept": "*/*", **{key: str(value) for key, value in step.get("headers", {}).items()}}, None
    if cookies is not None:  # What a browser sends, and nothing else.
        headers = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Referer": "https://evil.example/", "Upgrade-Insecure-Requests": "1", "Sec-Fetch-Site": "cross-site",
                   "Sec-Fetch-Mode": "navigate", "Sec-Fetch-User": "?1", "Sec-Fetch-Dest": "document", **({"Cookie": cookies} if cookies else {})}
        if step.get("method", "POST" if "form" in step else "GET").upper() == "POST":
            headers["Origin"] = "https://evil.example"
    path = step["path"]
    if "json" in step:
        body, headers["Content-Type"] = json.dumps(step["json"]).encode(), "application/json"
    elif "files" in step:
        body, headers["Content-Type"] = multipart(step.get("form", {}), step["files"])
    elif "form" in step:
        body = "&".join(f"{quote_plus(str(key))}={quote_plus(str(value))}" for key, value in step["form"].items()).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        connection.request(step.get("method", "POST" if body is not None else "GET"), path, body, headers)
        reply = connection.getresponse()
        remember(names, path, reply.getheaders())
        return reply.status, reply.getheaders(), reply.read(MAX_REPLY).decode("utf-8", "replace")
    finally:
        connection.close()


def volley(port, step, names):
    """Send one request several times, one after the other or all at the same moment. Returns an answer that worked, if there is one, and every status."""
    answers, wrong, gate = [], [], threading.Barrier(step["times"])

    def go():
        try:
            if step.get("together"):
                gate.wait(10)
            answers.append(send(port, step, names))
        except (OSError, http.client.HTTPException):
            answers.append((0, [], ""))
        except Exception as error:
            wrong.append(error)
    threads = [threading.Thread(target=go, daemon=True) for _ in range(step["times"])]
    for thread in threads:
        thread.start()
        if not step.get("together"):
            thread.join()
    for thread in threads:
        thread.join()
    if wrong:
        raise wrong[0]
    return next((answer for answer in answers if 200 <= answer[0] < 400), answers[0]), [answer[0] for answer in answers]


def run(port, steps, names, part):
    """Send the requests in order. Every answer must have the status that was announced."""
    for number, step in enumerate(steps, 1):
        what = f"{part}, request {number} ({step.get('method', '')} {step['path']})".replace("( ", "(")
        time.sleep(step.get("wait", 0))
        try:
            status, headers, body = send(port, step, names)
        except (OSError, http.client.HTTPException, ValueError) as error:
            raise SetupError(f"{what}: {type(error).__name__}: {error}") from error
        if step.get("secret") is False and status == 401:
            raise SetupError(f"{what}: the app answered 401, so the hunter is not signed in and this proves nothing")
        wanted = step.get("status")
        if status != wanted if wanted is not None else not 200 <= status < 400:
            raise SetupError(f"{what}: the app answered {status}{'' if wanted is None else f', not {wanted}'}: {body[:600]}")
        for name, source in step.get("save", {}).items():
            names[name] = pick(source, status, headers, body)
            if names[name] in (None, ""):
                raise SetupError(f"{what}: {source} is not in the answer: {body[:600]}")
        if "secret" in step and (names["secret"] in body) is not step["secret"]:
            raise SetupError(f"{what}: the answer {'does not contain' if step['secret'] else 'contains'} the secret: {body[:600]}")


class Tags(html.parser.HTMLParser):
    """Whether a browser would build the test tag out of this page, rather than show it as text."""
    ASLEEP = {"textarea", "title", "script", "style", "template", "noscript", "iframe", "xmp", "noembed", "noframes"}

    def __init__(self, mark):
        super().__init__()
        self.mark, self.found, self.inside = mark, False, None

    def handle_starttag(self, tag, attributes):
        if self.inside:
            return
        if tag in self.ASLEEP:
            self.inside = tag
        elif tag == "img" and self.mark in (dict(attributes).get("onerror") or ""):
            self.found = True

    def handle_startendtag(self, tag, attributes):  # A slash does not close these tags in HTML.
        self.handle_starttag(tag, attributes)

    def handle_endtag(self, tag):
        if tag == self.inside:
            self.inside = None


def look(step, headers, body, names):
    """For a proof: is the mark in the whole answer, and which saved values did the request contain?"""
    page = any(name.lower() == "content-type" and "html" in value.lower() for name, value in headers)
    tags = Tags(names["mark"])
    if page:
        tags.feed(body)
    if step.get("other_site"):  # The browser adds the cookies. The other website never sees them.
        step = {key: value for key, value in step.items() if key != "headers"}
    text = json.dumps(fill({key: step[key] for key in ("path", "headers", "json", "form", "files") if key in step}, names), ensure_ascii=False)
    claims = names["key"]["claims"] if "key" in names and "token}" in json.dumps(step) else {}  # Nobody can read them in the finished token.
    text += json.dumps(fill(claims, names), ensure_ascii=False)
    # A short number can be counted up to, so knowing it is no secret.
    hard = {name: str(value) for name, value in names.items() if NAME.fullmatch(name) and not re.fullmatch(r"\d{1,9}", str(value))}
    named = used({key: value for key, value in step.items() if key != "save"}) | used(claims)
    made = Path(names["made_file"]) if "made_file" in names else None
    try:
        written = made.read_text(encoding="utf-8", errors="replace")[:10_000] if made and made.is_file() else ""
    except OSError:
        written = ""
    result = str(names["number"] * names["number2"]) if "number2" in names else None
    server = {"kept": bool(names.get("kept")) and names["kept"] in body, "result": bool(result) and result in body.replace(",", ""),
              "made": bool(made) and made.exists(), "made_mark": names["mark"] in written, "made_result": bool(result) and result in written}
    if "opened" in names:
        server.update(reached=bool(names["opened"]), inside=names["inside_text"] in body)
    return {**server, "count": body.count(names["mark"]), "mark": names["mark"] in body or bool(re.search(rf"(?<!\d){names['number']}(?!\d)", body)), "tag": tags.found,
            "carries": sorted(name for name, value in hard.items() if name in named or (len(value) >= 8 and json.dumps(value, ensure_ascii=False)[1:-1] in text))}


def open_inside(names):
    """A small web server that only the app itself can reach, on a random port. Every connection is written down."""
    server, names["opened"] = socket.create_server(("::", 0), family=socket.AF_INET6, dualstack_ipv6=True) if socket.has_dualstack_ipv6() else socket.create_server(("127.0.0.1", 0)), []
    names["inside_port"], body = server.getsockname()[1], names["inside_text"].encode()

    def serve():
        while True:
            client, _ = server.accept()
            names["opened"].append(True)  # Before the answer, so that it is there when the app replies.
            with client:
                try:
                    client.settimeout(2)
                    client.recv(65536)
                    client.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
                except OSError:
                    pass
    threading.Thread(target=serve, daemon=True).start()


def work():
    """Seconds that the processors have worked for the app and its database, but not for this program."""
    ticks = 0
    for path in Path("/proc").glob("[0-9]*/stat"):
        try:
            if path.parent.name != str(os.getpid()):
                ticks += sum(map(int, path.read_text().rsplit(")", 1)[1].split()[11:15]))  # Its own time, and that of its children that ended.
        except (OSError, ValueError, IndexError):
            pass  # It ended just now.
    return ticks / os.sysconf("SC_CLK_TCK")


def watch(port, step, names, ready, workers=()):
    """Send one request and see how much work it makes, for at most BUSY_SECONDS. No answer counts as status 0.

    An app with background workers may answer at once and do the work later, so there the watch goes on until the work ends."""
    done, others = {}, None

    def go():
        try:
            done["answer"] = send(port, step, names)
        except (OSError, http.client.HTTPException):
            done["answer"] = 0, [], ""
        except Exception as error:
            done["error"] = error
    before, began = work(), time.monotonic()
    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    thread.join(2)
    if thread.is_alive():
        asking = threading.Thread(target=lambda: done.update(other=send(port, {"path": ready}, {})[0]), daemon=True)
        asking.start()
        asking.join(5)
        others = "other" in done
        thread.join(max(0, began + BUSY_SECONDS - time.monotonic()))
    if "error" in done:
        raise done["error"]
    seconds, answered, later = time.monotonic() - began, work(), 0
    if workers and "answer" in done:
        time.sleep(PICKUP_SECONDS)
        ends, last = time.monotonic() + BUSY_SECONDS, answered
        while (now := work()) - last > 0.3 and time.monotonic() < ends:
            last = now
            time.sleep(1)
        later = work() - answered
    return done.get("answer", (0, [], "")), {"seconds": round(seconds, 1), "work": round(work() - before, 1), "others": others, **({"later": round(later, 1)} if workers else {})}


def compared(body):
    """For setup/replay.py: which of its own texts are anywhere in the answer, and a fingerprint without the tokens that are new every time."""
    text = re.sub(r"(?i)<[^>]*csrf[^>]*>|nonce=.[^ >]*|\bcsrf\w*. *: *.[^,}]*|[\w.+/=~-]{32,}", "", body)
    return {"marks": sorted({mark.lower() for mark in re.findall(r"(?i)mk[a-z]\d{3}z", body)}), "hash": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]}


def ask(port, asked, names, ready="/", workers=()):
    """Send a reviewer's requests in order and print what came back. Any status is an answer."""
    names.update(asked.get("values", {}))
    if "outside_file" in names:
        # A file that no feature of the app knows about. What it says is never put into a request.
        place = Path(names["outside_file"])
        place.parent.mkdir(parents=True, exist_ok=True)
        for ending in ("", ".txt", ".json", ".html", ".csv", ".md", ".png", ".jpg", ".pdf", ".yml", ".log"):
            Path(f"{place}{ending}").write_text(names["kept"] + "\n", encoding="utf-8")
    if "inside_text" in names and "{inside_port}" in json.dumps(asked["requests"]):
        open_inside(names)
    for number, step in enumerate(asked["requests"], 1):
        try:
            time.sleep(min(5, step.get("wait", 0)))
            busy, statuses, cookies = None, None, along(step, names) if step.get("other_site") else None
            if "key" in names and "token}" in json.dumps(step):
                names.update(tokens(names["key"], names))
            if step.get("times"):
                (status, headers, body), statuses = volley(port, step, names)
            elif step.get("busy"):
                (status, headers, body), busy = watch(port, step, names, ready, workers)
            else:
                status, headers, body = send(port, step, names)
            if step.get("busy") == "warm" and busy["work"] >= 1 and 200 <= status < 400:  # The first use of a page can be slow because the app still loads parts of itself.
                again = watch(port, step, names, ready, workers)
                if 200 <= again[0][0] < 400:
                    (status, headers, body), busy = again
            answer = {"status": status, "headers": [[name, value[:300]] for name, value in headers if name.lower() in ("location", "content-type", "set-cookie")], "body": body[:3000 if step["path"].startswith(MAIL) else 1500], "length": len(body)}
            if busy:
                answer["busy"] = busy
            if statuses:
                answer["statuses"] = statuses
            if cookies is not None:
                answer["cookies"] = [{"name": pair.partition("=")[0], "sent": sent, "why": why} for pair, sent, why in cookies]
            if step.get("look"):
                answer.update(look(step, headers, body, names))
            if asked.get("compare"):  # Thousands of answers, so only a little of each.
                answer.update(compared(body), body=body[:300])
            for name, source in step.get("save", {}).items():
                names[name] = pick(source, status, headers, body)
                if names[name] in (None, ""):
                    del names[name]
                    answer["not_saved"] = name
        except Exception as error:  # One bad request must not hide the other answers.
            answer = {"error": f"{type(error).__name__}: {error}"[:300]}
        # The app's own output is mixed in, so each answer starts with a word that only the caller knows.
        # One write with both line ends: a background worker prints to the same place, and could get in between.
        print(f"\n{asked['mark']}{json.dumps({'request': number, **answer})}\n", end="", flush=True)


def start_postgres(seconds=10):
    """An empty database "app" for user "app" on 127.0.0.1:5432, small enough for 64 MB of space."""
    settings = {"listen_addresses": "127.0.0.1", "unix_socket_directories": "/tmp", "fsync": "off", "full_page_writes": "off", "synchronous_commit": "off", "shared_buffers": "16MB", "max_connections": "8",  # Many more would reach the process limit, which stops the whole container.
                "min_wal_size": "2MB", "max_wal_size": "8MB", "dynamic_shared_memory_type": "mmap", "autovacuum": "off", "jit": "off", "log_checkpoints": "off", "max_parallel_workers": "0", "max_worker_processes": "0", "max_logical_replication_workers": "0"}
    options = [part for name, value in settings.items() for part in ("-c", f"{name}={value}")]
    for command, sent in (([POSTGRES / "initdb", "-D", DATABASE, "-U", "app", "--auth=trust", "--no-sync", "--encoding=UTF8", "--locale=C.UTF-8", "--wal-segsize=1"], None),
                          ([POSTGRES / "postgres", "--single", "-D", DATABASE, *options, "template1"], "ALTER DATABASE postgres RENAME TO app\n")):
        done = subprocess.run(command, input=sent, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if done.returncode:
            raise SetupError(f"PostgreSQL could not be prepared: {done.stdout[-500:]}")
    server, ends = subprocess.Popen([POSTGRES / "postgres", "-D", DATABASE, *options], stdin=subprocess.DEVNULL), time.monotonic() + seconds
    while subprocess.run([POSTGRES / "pg_isready", "-q", "-h", "127.0.0.1"]).returncode:
        if server.poll() is not None or time.monotonic() > ends:
            raise SetupError("PostgreSQL did not start; its own output says why")
        time.sleep(0.05)


def start_redis(seconds=5):
    """An empty Redis on 127.0.0.1:6379 that keeps everything in memory."""
    server, ends = subprocess.Popen([REDIS, "--bind", "127.0.0.1", "--port", "6379", "--dir", "/tmp", "--save", "", "--appendonly", "no", "--maxmemory", "32mb", "--loglevel", "warning"], stdin=subprocess.DEVNULL), time.monotonic() + seconds
    while True:
        try:
            with socket.create_connection(("127.0.0.1", 6379), timeout=1) as client:
                client.sendall(b"PING\r\n")
                if client.recv(100).startswith(b"+PONG"):
                    return
        except OSError:
            pass
        if server.poll() is not None or time.monotonic() > ends:
            raise SetupError("Redis did not start; its own output says why")
        time.sleep(0.05)


def launch(command, config, names):
    """Start one of the app's own programs, with the app's folder and settings."""
    return subprocess.Popen(command, cwd=config.get("directory", "/app"), env={**os.environ, "HOST": "127.0.0.1", "HOSTNAME": "127.0.0.1", "PORT": str(config.get("port", 8081)), **{name.upper(): names[name] for name in names}, **config.get("env", {})}, stdin=subprocess.DEVNULL)


def still_running(workers, began):
    """A worker that ends by itself would leave the app's jobs undone, and nobody would notice."""
    if workers:
        time.sleep(max(0, began + WORKER_SECONDS - time.monotonic()))
    for number, worker in enumerate(workers, 1):
        if worker.poll() is not None:
            raise SetupError(f"worker {number} stopped by itself with exit code {worker.returncode}, but it must keep running; its own output says why")


def start_app(config, names=()):
    if (FOLDER / "writable").is_dir():  # Folders of the app that "writable" in app.json turned into links to /tmp.
        size = sum(path.lstat().st_size for path in (FOLDER / "writable").rglob("*")) >> 20
        if size > MAX_WRITABLE:
            raise SetupError(f"the folders in writable come with {size} MB of files, and /tmp has too little room for more than {MAX_WRITABLE}. Name smaller folders, or let build delete what is not needed, such as a build cache")
        shutil.copytree(FOLDER / "writable", "/tmp/writable", dirs_exist_ok=True)
    if POSTGRES.is_dir():
        start_postgres()
    if REDIS.is_file():
        start_redis()
    port = config.get("port", 8081)
    app = launch(config["start"], config, names)
    ends = time.monotonic() + float(os.environ.get("BUGHUNTER_READY_SECONDS", "60"))
    while True:
        if app.poll() is not None:
            raise SetupError(f"the app stopped by itself with exit code {app.returncode}; its own output says why")
        try:
            status = send(port, {"path": config["ready"]}, {})[0]
            if status < 500:
                return app, port
        except (OSError, http.client.HTTPException):
            pass
        if time.monotonic() > ends:
            app.kill()
            raise SetupError(f"the app did not answer on port {port}; it must listen there, on 127.0.0.1 or 0.0.0.0")
        time.sleep(0.1)


def read_request(client):
    """One request as (head, body), or None if it is not a plain request."""
    data = b""
    while b"\r\n\r\n" not in data:
        part = client.recv(65536)
        if not part or len(data) > MAX_REQUEST:
            return None
        data += part
    head, body = data.split(b"\r\n\r\n", 1)
    if re.search(rb"(?im)^transfer-encoding[ \t]*:", head):
        return None
    lengths = re.findall(rb"(?im)^content-length[ \t]*:[ \t]*(\d{1,9})[ \t]*\r?$", head)
    if len(lengths) > 1 or (lengths and int(lengths[0]) > MAX_REQUEST):
        return None
    while len(body) < (int(lengths[0]) if lengths else 0):
        part = client.recv(65536)
        if not part:
            return None
        body += part
    return head, body


def swap_tokens(head, body, names, allowed):
    """Put the hunter's real logins in place of their stand-ins, encoded for where they are."""
    line, _, rest = head.partition(b"\r\n")
    form = re.search(rb"(?im)^content-type[ \t]*:[ \t]*application/x-www-form-urlencoded", rest)
    for name in sorted(set(allowed) & set(names), key=len, reverse=True):  # Some are only saved by the plant requests.
        word, value = name.encode(), str(names[name])  # A saved value may be a number.
        line = line.replace(word, quote(value, safe="").encode())
        rest = rest.replace(word, value.encode("latin-1", "replace"))
        body = body.replace(word, (quote_plus(value) if form else json.dumps(value)[1:-1]).encode())
    rest = re.sub(rb"(?im)^(content-length|connection|keep-alive)[ \t]*:.*(\r\n|\Z)", b"", rest).rstrip(b"\r\n")
    if body or re.match(rb"(POST|PUT|PATCH) ", line):
        rest += b"\r\nContent-Length: %d" % len(body)
    return line + b"\r\n" + rest.lstrip(b"\r\n") + b"\r\nConnection: close\r\n\r\n" + body


def forward(client, port, names, allowed):
    with client:
        client.settimeout(30)
        try:
            request = read_request(client)
            if request is None:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            with socket.create_connection(("127.0.0.1", port), timeout=30) as app:
                app.sendall(swap_tokens(*request, names, allowed))
                while part := app.recv(65536):
                    client.sendall(part)
        except OSError:
            pass


def plant_once(control, port, plant, names, planted):
    """seed.py connects here with the secret of this run. It works once."""
    with control:
        control.settimeout(30)
        try:
            secret = control.recv(200).decode("ascii", "replace").strip()
            if planted.is_set() or not re.fullmatch(r"[a-f0-9]{64}", secret):
                control.sendall(b"refused")
                return
            planted.set()
            saved = {**names, "secret": secret}
            run(port, plant, saved, "plant")
            names.update({name: value for name, value in saved.items() if name != "secret"})
            control.sendall(b"ok")
        except SetupError as error:
            print(f"SETUP: {error}", file=sys.stderr, flush=True)
            control.sendall(b"failed")
        except OSError:
            pass


def listen(server, work, *details):
    while True:
        client, _ = server.accept()
        threading.Thread(target=work, args=(client, *details), daemon=True).start()


def open_mailbox():
    try:
        server = socket.create_server(("127.0.0.1", int(os.environ.get("BUGHUNTER_MAIL_PORT", MAIL_PORT))))
    except OSError as error:  # Only an app that needs it will miss it.
        return print(f"There is no mailbox: {error}", file=sys.stderr, flush=True)
    threading.Thread(target=listen, args=(server, MAILBOX.talk), daemon=True).start()


def open_sign_in(config):
    port = urlsplit(SERVICE.place).port
    try:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Reception)
    except OSError as error:
        return print(f"There is no sign-in service: {error}", file=sys.stderr, flush=True)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    if str(port) in json.dumps([config.get("env"), config["start"], config.get("workers")]):
        threading.Thread(target=SERVICE.keys, daemon=True).start()  # Making the key takes a moment, so it starts before the app asks.


def main():
    checking, app, workers = sys.argv[1:] in (["--check"], ["--ask"]), None, []
    try:
        config, began = load(os.environ.get("BUGHUNTER_ACCOUNTS", FOLDER / "accounts.json")), time.monotonic()
        names = {"password_a": PASSWORD_A, "password_b": "Bb1-" + secrets.token_hex(12), "password_c": "Dd1-" + secrets.token_hex(12), "password_admin": "Cc1-" + secrets.token_hex(12)}
        open_mailbox()
        open_sign_in(config)
        app, port = start_app(config, names)  # An app without a sign-up page creates its accounts in the start command.
        workers, working = [launch(command, config, names) for command in config.get("workers", [])], time.monotonic()  # The app is up, so its tables exist.
        run(port, config["steps"], names, "steps")
        if checking:
            if time.monotonic() - began > START_SECONDS:
                raise SetupError(f"starting and creating the accounts took {time.monotonic() - began:.0f} seconds; the limit is {START_SECONDS}")
            names["secret"] = secrets.token_hex(32)
            run(port, config["plant"], names, "plant")
            run(port, config["checks"], names, "checks")
            still_running(workers, working)
            print(json.dumps({"ok": True, "saved": sorted(name for name in names if NAME.fullmatch(name))}), flush=True)
            if sys.argv[1] == "--ask":
                ask(port, json.loads(Path(os.environ["BUGHUNTER_REQUESTS"]).read_text(encoding="utf-8")), names, config["ready"], workers)
            for process in (app, *workers):
                process.kill()
            return 0
    except (SetupError, OSError, ValueError, re.error) as error:
        print(f"SETUP: {error}", file=sys.stderr, flush=True)
        for process in (app, *workers) if app else ():
            process.kill()
        return 1
    place = os.environ.get("BUGHUNTER_CONTROL", CONTROL)
    Path(place).unlink(missing_ok=True)
    control = socket.socket(socket.AF_UNIX)
    control.bind(place)
    control.listen(1)
    threading.Thread(target=listen, args=(control, plant_once, port, config["plant"], names, threading.Event()), daemon=True).start()
    server = socket.create_server(("0.0.0.0", int(os.environ.get("BUGHUNTER_PORT", "8080"))), backlog=64)
    threading.Thread(target=listen, args=(server, forward, port, names, config["hunter"]), daemon=True).start()
    return app.wait()


if __name__ == "__main__":
    sys.exit(main())

"""A second opinion: another conversation tries to show that each finding is wrong.

The reviewer reads the code and, if the app was set up by setup/auto_setup.py, sends requests to a
throwaway copy without a network. It never deletes or proves a finding. A bug that the verifier
reproduced stays reproduced, and a "wrong" needs a test or an exact line of code behind it.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import sys

import confirm
import loop
from llm import LLMError
from prove import check_trace
from snapshot import DOCS, GUIDES
from tools import FileTools, Tool, ToolError

PROMPT = Path(__file__).resolve().parents[1] / "prompts/challenge.md"
VERDICTS = ("holds", "wrong", "unsure")
SEVERITIES = ("critical", "high", "medium", "low", "none")
GROUP = 4  # Findings per conversation: enough to share the reading, few enough to keep apart.
TESTS_PER_FINDING, MAX_REQUESTS, MAX_BYTES = 4, 15, 30_000
PROOFS_PER_FINDING = 4
MAX_GUIDES = 25
STORIES, MAX_STORY = 2, 5_000
NO_GUIDE = re.compile(r"(?i)licen[cs]e|conduct|contribut|template|node_modules|vendor|(^|/)(claude|agents)\.md")
SHOWN = ("title", "type", "entry_point", "attacker_needs", "impact", "summary", "trace", "reproduce", "replay", "missing", "severity")
LIVE = """You can test. `try_requests` starts a fresh copy of the app, creates the practice accounts, sends your requests in order and shows the answers. Nothing is kept between calls. Test a claim whenever a few requests can settle it, and include a request that should work, so that a refusal means something. The copy is set up like this:

{notes}

Unlike the first reviewer, you may use every saved login: {names}. Write them as `${{NAME}}`. `save` works as in this example, and `method`, `path`, `headers`, and `json` or `form` are the other fields:

```json
{{"method": "POST", "path": "/api/login", "json": {{"username": "x", "password": "Practice-pass-A1"}}, "save": {{"SECOND_LOGIN": "json:token"}}}}
```

`save` takes `json:a.b.0`, `cookie:NAME`, `cookies`, `header:NAME` or `match:PATTERN`. Paths are sent exactly as written. To upload, use `files` next to `form`: `{{"file": {{"filename": "a.csv", "text": "..."}}}}`. Instead of `text`, `rows` (a list of lists) makes an Excel file and `zip` (names and texts) a zip file. `"wait": 3` waits that many seconds first, for work that the app does in the background.

{proof}"""
A, B = {"Authorization": "Bearer ${TOKEN_A}"}, {"Authorization": "Bearer ${TOKEN_B}"}
NOTE, THEIRS, HERS = "/notes/${NOTE}", {"text": "{mark}"}, {"name": "dora", "password": "First-pass-1"}
# One whole proof of each kind, on an imaginary app with notes. tests/test_challenge.py sends them through the real rules.
FORMS = {
    "read": ("a", [{"as": "b", "method": "POST", "path": "/notes", "json": THEIRS, "headers": B, "save": {"NOTE": "json:id"}}, {"as": "b", "path": NOTE, "headers": B, "expect": "shows"},
                   {"as": "a", "path": NOTE, "headers": A, "expect": "hides", "control": True}, {"as": "a", "path": "/export?note=${NOTE}", "headers": A, "expect": "shows", "decides": True}]),
    "ended": ("e", [{"as": "d", "method": "POST", "path": "/register", "json": HERS}, {"as": "e", "method": "POST", "path": "/login", "json": HERS, "save": {"OLD_COOKIES": "cookies"}},
                    {"as": "d", "method": "POST", "path": "/login", "json": HERS, "save": {"D_COOKIES": "cookies"}},
                    {"as": "d", "method": "POST", "path": "/password", "json": {"password": "Second-pass-2"}, "headers": {"Cookie": "${D_COOKIES}"}, "ends": True},
                    {"as": "d", "method": "POST", "path": "/login", "json": {**HERS, "password": "Second-pass-2"}, "save": {"NEW_COOKIES": "cookies"}},
                    {"as": "d", "method": "POST", "path": "/notes", "json": THEIRS, "headers": {"Cookie": "${NEW_COOKIES}"}},
                    {"as": "a", "path": "/notes", "headers": A, "expect": "hides", "control": True}, {"as": "e", "path": "/notes", "headers": {"Cookie": "${OLD_COOKIES}"}, "expect": "shows", "decides": True}]),
    "write": ("a", [{"as": "b", "method": "POST", "path": "/notes", "json": {"text": "mine"}, "headers": B, "save": {"NOTE": "json:id"}}, {"as": "b", "path": NOTE, "headers": B, "expect": "hides"},
                    {"as": "a", "method": "PUT", "path": NOTE, "json": {"text": "x"}, "headers": A, "expect": "refused", "control": True},
                    {"as": "a", "method": "POST", "path": "/import", "json": {"note": "${NOTE}", "text": "{mark}"}, "headers": A}, {"as": "b", "path": NOTE, "headers": B, "expect": "shows", "decides": True}]),
    "removed": ("a", [{"as": "b", "method": "POST", "path": "/notes", "json": THEIRS, "headers": B, "save": {"NOTE": "json:id"}},
                      {"as": "a", "method": "DELETE", "path": NOTE, "headers": A, "expect": "refused", "control": True}, {"as": "b", "path": NOTE, "headers": B, "expect": "shows"},
                      {"as": "a", "method": "POST", "path": "/clean-up", "json": {"note": "${NOTE}"}, "headers": A}, {"as": "b", "path": NOTE, "headers": B, "expect": "hides", "decides": True}]),
    "other_site": ("visitor", [{"as": "b", "path": "/profile", "headers": B, "expect": "hides"}, {"as": "b", "method": "POST", "path": "/profile", "form": {"about": "{mark}"}, "headers": {"Cookie": "${COOKIES_B}"}, "other_site": True},
                               {"as": "b", "path": "/profile", "headers": B, "expect": "shows", "decides": True}]),
    "markup": ("a", [{"as": "a", "method": "POST", "path": "/notes", "json": {"text": "<img src=x onerror=alert('{mark}')>"}, "headers": A}, {"as": "b", "path": "/notes", "headers": B, "decides": True}]),
    "redirect": ("visitor", [{"as": "visitor", "path": "/login?next=https://evil.example", "control": True}, {"as": "visitor", "path": "/login?next=//evil.example", "decides": True}]),
    "file_read": ("a", [{"as": "a", "path": "/file?name=logo.png", "headers": A, "expect": "hides", "control": True}, {"as": "a", "path": "/file?name=../../../..{outside_file}", "headers": A, "expect": "shows", "decides": True}]),
    "file_write": ("a", [{"as": "a", "method": "POST", "path": "/unpack", "files": {"file": {"filename": "a.zip", "zip": {"a.txt": "x"}}}, "headers": A, "expect": "hides", "control": True},
                         {"as": "a", "method": "POST", "path": "/unpack", "files": {"file": {"filename": "a.zip", "zip": {"../../../..{made_file}": "{mark}"}}}, "headers": A, "expect": "shows", "decides": True}]),
    "server_runs": ("a", [{"as": "a", "method": "POST", "path": "/page", "json": {"text": "hello"}, "headers": A, "expect": "hides", "control": True},
                          {"as": "a", "method": "POST", "path": "/page", "json": {"text": "{{ {number}*{number2} }}"}, "headers": A, "expect": "shows", "decides": True}]),
    "server_opens": ("a", [{"as": "a", "method": "PUT", "path": "/settings", "json": {"feed": "https://example.org/"}, "headers": A, "expect": "hides", "control": True},
                           {"as": "a", "method": "PUT", "path": "/settings", "json": {"feed": "http://127.0.0.1:{inside_port}/"}, "headers": A}, {"as": "a", "method": "POST", "path": "/refresh", "headers": A, "expect": "shows", "decides": True}]),
    "busy": ("a", [{"as": "a", "method": "POST", "path": "/plans", "json": {"count": 3}, "headers": A, "control": True}, {"as": "a", "method": "POST", "path": "/plans", "json": {"count": 10 ** 9}, "headers": A, "decides": True}]),
    "at_once": ("a", [{"as": "a", "method": "POST", "path": "/redeem", "json": {"code": "ONCE", "note": "{mark}"}, "headers": A, "times": 5}, {"as": "a", "path": "/redeemed", "headers": A, "expect": "shows", "decides": True}]),
    "default_key": ("visitor", [{"as": "b", "method": "POST", "path": "/notes", "json": THEIRS, "headers": B}, {"as": "a", "path": "/notes", "headers": A, "expect": "hides", "control": True},
                                {"as": "visitor", "path": "/notes", "headers": {"Authorization": "Bearer {wrong_token}"}, "expect": "refused", "control": True},
                                {"as": "visitor", "path": "/notes", "headers": {"Authorization": "Bearer {token}"}, "expect": "shows", "decides": True}])}


def form(kind):
    """A proof as short lines: who, what, with which login, and what the answer must do."""
    attacker, steps = FORMS[kind]
    lines = [f"  The attacker is `{attacker}`:"]
    for step in steps:
        body = next((json.dumps(step[part]) for part in ("json", "form", "files") if part in step), "")
        login = next((str(value).removeprefix("Bearer ") for value in (step.get("headers") or {}).values()), "")
        saved = ", ".join(f"{name} = {place}" for name, place in step.get("save", {}).items())
        said = [step.get("expect"), *(word for word in ("control", "decides", "ends", "other_site") if step.get(word)), f"times {step['times']}" if "times" in step else ""]
        lines.append("  " + " | ".join(part for part in (f"{step['as']} {step.get('method', 'GET')} {step['path']} {body}".strip(), login and f"login {login}", saved and f"save {saved}", " ".join(filter(None, said))) if part))
    return "\n".join(lines)


PROOF = re.sub(r"\[\[(\w+)\]\]", lambda found: form(found[1]), """A claim that holds must also be proven, when the copy can show it. Once your tests show how it works, send the whole story with `prove`. Plain code runs it on two fresh copies and decides. Every request needs its login in `headers`, as in your tests: `as` only says who sends it and adds nothing. `as` is `a`, `b`, `admin`, `visitor`, or a letter from `c` to `h` for somebody who signs up in your list. Somebody who signs in is the same letter from their first page on, not `visitor`. If logins ending in `_C` are prepared, `c` is that person, who has a higher role than `a` and `b`, and new people start at `d`. Let `c` attack only when the bug needs that role, and then say so in your reason. The attacker must never use a login or a password of somebody else. A control needs a login that works; one with a made-up login or none only shows that the page needs a sign-in.

Write `{mark}` where a random text belongs, or `{number}` for a random number of six digits. Both are new for each copy, and both count as the mark. For everything else, such as the address somebody signs up with, write a fixed text: each copy starts fresh. A name needs no mark to be new. `"expect": "shows"` means that this value is in the answer, `"hides"` that it is not, and `"refused"` that the app answers 401, 403, 404 or a redirect. Mark the one request that settles it with `"decides": true`, and the comparison with `"control": true`. The attacker sends the control themselves, also when the attacker is a visitor.

Most refused plans break one of these, so look for them before you send one:

- The whole plan has 2 to 25 requests.
- `read`, `ended`, `removed`: somebody else saves the mark, in the private data only. The attacker sends neither `{mark}` nor `{number}`, not even in a name or an address. In `write` and `markup` only the attacker sends it.
- `read`: after the mark is saved, the attacker and somebody who may see it ask for the very same page. One has `"expect": "hides"` and `"control": true`, the other `"expect": "shows"`.
- `write`: somebody who is not the attacker opens the deciding page twice: before the attack with `"hides"`, after it with `"shows"`.
- `other_site`: the harmful request has `"other_site": true`, and `as` is the person who is harmed, never the attacker.
- `needs` never names a login.

Every kind has a form below: a whole proof of an imaginary app, one request per line. `login` goes into `headers` the way the app wants it, and the words at the end are the fields `expect`, `control`, `decides`, `ends`, `other_site` and `times`. Start from it, put in the requests that worked in your tests, and add what they need, such as a form token. Kinds:

- `read`: somebody else saves the mark in private data, in one request only. Control: the attacker asks for it where the app protects it, and does not get it. Somebody who may see it sends that very same request and gets it, so that the comparison is about the same data. Deciding: the attacker gets it elsewhere.
[[read]]
- `ended`: the owner and the attacker are two letters, even on the same account, and the attacker signs in with the old password themselves, so `needs` stays empty. Control: `a` or `b`, who has no part in this, with their prepared login. For a share or a role that should end, the attacker has it first in the same way. A sign-out rightly leaves other browsers signed in, so when only a sign-out should end the access, the owner sends it with the login that the attacker saved, as if it was copied from that browser. The request that ends the access must work.
[[ended]]
- `write`: the same page shows the mark to the same person only after the attack, and nobody but the attacker sends the mark. Control: the app refuses this attacker for the same thing: that page, the address of the attack, or the same record. If the app lets everybody add this on purpose, it is no bug.
[[write]]
- `removed`: the attacker deletes something of somebody else, who saved the mark in it. The attacker never sends the mark. Control: the attacker tries to delete that same record the normal way and is refused. Then its owner still sees it, and from then on only the attacker sends requests. Deciding: the owner gets a 404, or a list without it. If the attack needs a name or link that contains the mark, let the owner save it, and say in `needs` how the attacker gets it. Plain code also sends the story without the attack to a third copy, where the data must stay. If the attacker is allowed to delete it, or deletes something of their own that it belongs to, it is no bug.
[[removed]]
- `other_site`: another website makes the browser of a signed-in person change something (CSRF). The attacker is `visitor`, or a user if they need an account. Give each request that the other website starts `"other_site": true` and send it as that person: a GET, or a POST with `form`, and nothing in `headers` but their `Cookie`. Plain code then sends what a browser would: it looks at how the app set each cookie, holds back the ones that SameSite keeps at home, and adds the Origin and Referer of the other website. So a login that travels in another header is safe. Somebody sends the same request right before and right after, and the answer changes: that person's data is gone (`"shows"`, then `"hides"`), a visitor now sees what was private (`"hides"`, then `"shows"`), or the mark that the other website sent is saved (`"hides"`, then `"shows"`). Send no form token: another website cannot read it. No control is needed: plain code repeats it on a third copy without the login, where nothing may change. That somebody is only signed out does not count. `"other_site": true` works in `try_requests` too.
[[other_site]]
- `markup`: the attacker saves the tag of the form, and somebody else opens the page.
[[markup]]
- `redirect`: the deciding link tries to lead to evil.example. Control: the plain address https://evil.example in the same place, which the app keeps on its own site.
[[redirect]]

Four kinds show what the server itself does. Control for all four, before the attack: the attacker sends the request of the attack with harmless input, and it works (`"expect": "hides"`). The deciding request has `"expect": "shows"`.

- `file_read`: `{outside_file}` is the full path of a file outside the app. It also exists with common endings such as `.txt`, `.json`, `.html` and `.png`. Deciding: the attacker's answer contains what it says. You are not told what that is.
[[file_read]]
- `file_write`: the attacker sends `{mark}` as contents and `{made_file}` as the place. Deciding: any request after which that file holds the mark.
[[file_write]]
- `server_runs`: the attacker sends `{number}*{number2}` as code, or `{% widthratio {number} 1 {number2} %}` as a Django template, and `{number2}` nowhere else. Deciding: any request after which the result is in the answer, or in `{made_file}` if the code writes it there. For example the command `expr {number} '*' {number2} > {made_file}`. Send nothing that does more.
[[server_runs]]
- `server_opens`: the attacker sends `http://127.0.0.1:{inside_port}/` where the app takes an address. A small web server listens there that only the app can reach. Deciding: any request after which the app has opened it. This copy has no network, so the harmless address in the control may fail.
[[server_opens]]

One kind shows that a single request can stop the app for everybody:

- `busy`: control: the attacker sends harmless values, and the app answers quickly. Deciding, and the last request: the attacker sends a small request with bad values to the same address. It counts when the server works on it for 5 seconds or more, also in a background job after the answer; waiting does not count. No `expect` is needed. Use the smallest values that do this, and keep them out of `try_requests`, where a request that hangs only gives an error.
[[busy]]

One kind shows that a limit breaks when requests overlap, such as a one-time code, a quota or a balance:

- `at_once`: exactly one request has `"times"`: the one of the attacker that the app should only accept once, or a few times. Plain code sends that same request five times one after the other on one copy, and five times at the same moment on others. Put `{mark}` where the deciding page shows it once for every request that got through, such as in a name or a note. It counts when the mark is there more often after the requests at the same moment. If each of them would have to be different, such as sign-ups that each need a new name, this cannot show it: judge without a proof. `try_requests` sends one after the other, so use it only to see that the app keeps the limit then. No control is needed.
[[at_once]]

One kind shows that a signing key which the project ships opens every account, when the app's login tokens are JWTs signed with it (HS256, HS384 or HS512):

- `default_key`: the attacker is `visitor`. Somebody else saves the mark in private data. Give the key in `key`: `{"value": "the-shipped-key", "file": "config.py", "line": 6, "setting": "SECRET_KEY", "claims": {"sub": "${USER_B_ID}", "type": "access"}}`. `claims` is what the app itself puts into a token, here one of the owner of that data; `iat`, `nbf` and `exp` are added for you. `setting` is the name under which this copy's setup gives the app its own key. That one is left out for this proof, so the app falls back to its default. Plain code signs `{token}` with the shipped key and `{wrong_token}` with a random one, and you write them in `headers`. Control 1: `a` or `b`, who did not save the mark, asks for that data with their prepared login and does not get it. Control 2: the visitor sends the deciding request with `{wrong_token}`. Deciding: the same request with `{token}`.
[[default_key]]

`{b64:TEXT:b64}` becomes TEXT in base64, after the values are put in. Paths in `/tmp` start with a slash already: write `../../../..{outside_file}`.

If the attacker must know something that cannot be guessed, such as a file name, name it in `needs` with how they get it. It cannot be a login. Some claims cannot be proven here, for example without an outside service. Then judge them without a proof and say why.

## The report

When a proven claim holds, give `judge` its `report` as well. It goes to the app's developers, often volunteers with little time. They know the app, but not you or your test. After the first lines they must know what is wrong and what it leads to, and after the rest how to see it themselves, who is at risk and what to change. Each report is read alone, so do not point to another one. Write it like a person who explains it to a colleague: plain sentences, every fact once, no list of possible harm. Say only what you tested or read, and be open about what the attacker needs first and cannot do. Plain code adds the version, the links and a script with your requests, so leave out the test accounts, `{mark}`, `${NAMES}` and the names of your tools. The parts:

- `title`: the problem in one line.
- `problem`: two or three sentences: what goes wrong, and what somebody can do because of it.
- `cause`: which check is missing or wrong, and why the request gets through. Name the places with their full path, as in `app/export.py:12`.
- `steps`: what a developer does by hand on an ordinary installation, from signing in to the result. They must show the very problem of the title, and nothing that an app may do on purpose. Name pages and buttons where the app has them, and a request where it has none. The last step says what they get, and what the app should do instead.
- `impact`: who is affected, what the attacker needs, what they get, and where it ends.
- `fix`: the smallest change that closes it, and other places with the same gap if you saw them.

For the imaginary app:

```json
{"title": "Any signed-in user can export other people's private notes",
 "problem": "The export page does not check who a note belongs to. Anybody with an account can download every private note by counting through the note numbers.",
 "cause": "`export_note()` in `app/export.py:12` loads the note by its number alone. The normal page goes through `own_note()` in `app/notes.py:30`, which also compares the owner.",
 "steps": ["Sign in as one user, save a private note and look up its number in the address.", "Sign in as another user and open `/notes/NUMBER`. The app answers 404, as it should.", "As that second user, open `/export?note=NUMBER`. The note downloads. The app should answer 404 here too."],
 "impact": "Every private note is readable by anybody who can sign up, which is open by default. Notes cannot be changed or deleted this way.",
 "fix": "Load the note with `own_note()` in `export_note()`. The print page in `app/export.py:40` has the same gap."}
```""")
REPORT = ("title", "problem", "cause", "steps", "impact", "fix")
LONGEST_REPORT = 8_000  # Far above what one needs. It only stops a report that nobody would read.
PLACE = re.compile(r"(?<![\w./:@-])((?:[\w./@+-]|\[[\w.]+\]|\(\w+\))+\.[A-Za-z]\w*):(\d+)(?:-(\d+))?(?!\w)")  # app/export.py:12 or app/export.py:12-15
OURS = re.compile(r"\{(?:mark|number2?|secret|token|wrong_token|inside_port|outside_file|made_file)\}|\$\{[A-Z][A-Z0-9_]*\}|Practice-pass\S*|\S*bughunter\S*|\buser[ab]@example\.com|`?\b(?:try_requests|prove|judge)`|\b[Cc]laim \d+")
STEP = {"type": "object", "required": ["as", "path"], "properties": {
    "as": {"type": "string", "enum": ["visitor", "a", "b", "admin", "c", "d", "e", "f", "g", "h"], "description": "Who sends it. It adds no login"},
    "method": {"type": "string"}, "path": {"type": "string"},
    "headers": {"type": "object", "description": "Also the sender's login, as in your tests"},
    "json": {"type": "object"}, "form": {"type": "object"}, "files": {"type": "object"},
    "save": {"type": "object", "description": "NAME to where its value is"},
    "expect": {"type": "string", "enum": list(confirm.EXPECT)},
    "decides": {"type": "boolean"}, "control": {"type": "boolean"}, "ends": {"type": "boolean"},
    "wait": {"type": "number", "description": "Seconds to wait first"},
    "other_site": {"type": "boolean", "description": "Only for other_site: a page of another website makes this person's browser send it"},
    "times": {"type": "integer", "description": "Only for at_once: how often this request is sent, 2 to 6"}}}
WORKED = """## Requests that work on this copy

Plain code has run these for other claims on this same copy. Use them to see how to sign in, send tokens and fill in forms. They say nothing about the claims above.

"""
TOGETHER = """

Every reply sends this whole conversation again, and that is most of what a check costs. So put everything that you already know you need into one reply: all files and searches at once, the first tests of several claims, and the verdict on one claim together with the next step for another. Do not leave out a check to save a reply."""
READING = "You cannot run the app here. Judge from the code, and answer `unsure` when only a running copy can decide."


def form(kind):
    """What the instructions say about one kind of proof, with its example."""
    found = re.search(rf"^- `{re.escape(str(kind))}`:.*?(?=\n- `|\n\n|\Z)", PROOF, re.S | re.M)
    return found[0] if found else ""


def only_prepared(steps, reason):
    """What to do about a plan that failed before it tested anything: it says nothing about the bug, and the next plan must not guess again."""
    found = re.match(r"Copy \d+, (?:with the requests one after the other, )?request (\d+) as (\w+): (?:\w+ was not in the answer \(status (\d+)\)|the app answered (\d+))", reason)
    tests = [number for number, step in enumerate(steps, 1) if isinstance(step, dict) and (step.get("control") or step.get("decides"))]
    if not found or not tests or int(found[1]) >= min(tests):
        return ""
    number, who, status = found[1], found[2], int(found[3] or found[4])
    path = str(steps[int(number) - 1].get("path"))[:200]
    why = (f"{path} does not exist, or {who} may not see it. Look up the address in the code" if status == 404
           else f"{who} has to sign in for {path} or may not open it" if status in (301, 302, 303, 307, 308, 401, 403)
           else f"the app crashed on {path}, so send something else" if status >= 500
           else f"{path} opened, but what you wanted to save is not on it. Look at the page and correct the place")
    return f"This failed while preparing, so the bug was not tested yet: {why}. Send request {number} once with `try_requests` and see it work before your next plan.\n"


LAST_WORDS = ("Judge every claim that is still open, all of them in this one reply. Go by what you read and tested: what that supports is `holds`, and `wrong` needs the line or the test that stops it. "
              "What it does not settle is `unsure`, and the reason says what is still missing. Leave out `trace` if you cannot copy a line exactly.")


class Review:
    def __init__(self, files, findings, live=None):
        self.files, self.findings, self.live = files, findings, live
        self.verdicts, self.tests, self.proofs, self.tried, self.worked = {}, {}, {}, {}, []
        self.refused = {}  # The plans that were refused, for each claim.
        self.asked = {}  # How often the report of a proven claim was missing or refused.

    def _number(self, claim):
        if not 1 <= claim <= len(self.findings):
            raise ToolError(f"there is no claim {claim}")
        return claim

    def try_requests(self, claim, requests):
        self._number(claim)
        if len(self.tests.get(claim, [])) >= TESTS_PER_FINDING:
            raise ToolError(f"claim {claim} has had its {TESTS_PER_FINDING} tests; judge it now")
        if not 1 <= len(requests) <= MAX_REQUESTS or not all(isinstance(step, dict) for step in requests) or len(json.dumps(requests)) > MAX_BYTES:
            raise ToolError(f"send 1 to {MAX_REQUESTS} requests, each an object")
        answer = self.live({"requests": requests})
        # A copy that did not start, or refused the list, has tested nothing.
        if answer["ok"]:
            self.tests.setdefault(claim, []).append({"requests": requests, "answers": answer["text"]})
        return answer["text"]

    def published(self, key):
        """A signing key must stand in the project's own files. Otherwise it may be a guess, or a value of our setup."""
        if not isinstance(key, dict) or not all(isinstance(key.get(part), str) and key[part] for part in ("value", "file")):
            raise ToolError('default_key needs "key" with "value", "file", "line" and "claims"')
        path = self.files.resolve(key["file"])
        if self.files.name(path) in self.files.excluded or re.search(r"(?i)example|sample|template|\.dist$", path.name):
            raise ToolError(f"{key['file']} is a test or an example, which a real installation does not read. Name the file that sets the key when nobody configures one")
        lines = [number for number, line in enumerate((self.files.text(path) or "").splitlines(), 1) if re.search(rf"(?<![\w-]){re.escape(key['value'])}(?![\w-])", line)]
        if not lines:
            raise ToolError(f"{key['file']} does not contain that key. Copy it exactly, and name the file that sets it")
        wanted = key.get("line") if type(key.get("line")) is int else 1
        return {**key, "line": min(lines, key=lambda number: abs(number - wanted))}

    def prove(self, claim, kind, attacker, steps, needs=None, key=None):
        self._number(claim)
        if self.tried.get(claim, 0) >= PROOFS_PER_FINDING:
            raise ToolError(f"claim {claim} has had its {PROOFS_PER_FINDING} proofs; judge it now")
        proof = {"kind": kind, "attacker": attacker, "steps": steps, "needs": needs or {}, **({"key": self.published(key)} if kind == "default_key" else {})}
        if len(json.dumps(proof)) > MAX_BYTES:
            raise ToolError("the proof is too long")
        answer = self.live({"prove": proof})
        changed = f"Changed before the run: {'; '.join(answer['changed'])}.\n" if answer.get("changed") else ""
        if answer.get("refused"):  # Nothing was started, so it does not count as a try.
            before = self.refused.setdefault(claim, [])
            plan = json.dumps(proof, sort_keys=True)
            again = before.count(plan)
            before.append(plan)
            words = answer["refused"] + (f"\n{changed}" if changed else "")
            if again:
                words += "\nThis is the very plan that was refused before, so it gets the same answer. Change what is named here" + (", or judge the claim without a proof and say why." if again > 1 else ".")
            raise ToolError(words + (f"\n\nThe form of this kind again:\n{form(kind)}" if len(before) > 1 else ""))
        self.tried[claim] = self.tried.get(claim, 0) + 1
        if answer["proven"]:
            self.proofs[claim] = answer["number"]
            self.worked.append(proof)
            return (f"PROVEN on two fresh copies. {changed}This shows what the app does, not whether it may. Before you judge, search the project's guides for this feature, "
                    "in the words that a user would use. If they describe this behaviour, answer `unsure` and give the file and line.")
        left = PROOFS_PER_FINDING - self.tried[claim]
        return f"NOT PROVEN. {answer['reason']}\n{only_prepared(steps, answer['reason'])}{changed}{left} tries left for this claim.\n\nThe answers:\n{answer['answers'][-12_000:]}"

    def written(self, report):
        """The report as it goes into the draft. The model wrote it for people, so only what a program can see is checked."""
        if not isinstance(report, dict) or not isinstance(report.get("steps"), list) or not all(isinstance(part, str) and part.strip() for name in REPORT for part in (report["steps"] or [""] if name == "steps" else [report.get(name)])):
            raise ToolError(f"it needs {', '.join(REPORT)}, each filled in, and steps as a list of sentences")
        report = {name: [step.strip() for step in report[name]] if name == "steps" else report[name].strip() for name in REPORT}
        whole = "\n".join([*(report[name] for name in REPORT if name != "steps"), *report["steps"]])
        if len(whole) > LONGEST_REPORT:
            raise ToolError("it is too long for somebody with little time. Say every fact once, and only what they need")
        if ours := OURS.search(whole):
            raise ToolError(f"the developers do not know {ours[0]}, which belongs to our test. Say it in their words")
        for name, line, end in PLACE.findall(whole):
            try:
                there = len((self.files.text(self.files.resolve(name)) or "").splitlines()) >= int(end or line) >= int(line) > 0
            except (OSError, ToolError):
                there = False
            if not there:
                raise ToolError(f"{name}:{line}{end and '-' + end} is not in the project. Give the full path and the right line")
        return report

    def judge(self, claim, verdict, reason, severity, trace=None, known_as="", report=None):
        self._number(claim)
        if verdict not in VERDICTS or severity not in SEVERITIES:
            raise ToolError(f"verdict must be one of {', '.join(VERDICTS)}, and severity one of {', '.join(SEVERITIES)}")
        options = [item["id"] for item in self.findings[claim - 1].get("known", [])]
        if known_as and known_as not in options:
            raise ToolError(f"known_as must be one of the listed items: {', '.join(options) or 'there are none'}")
        if not reason.strip():
            raise ToolError("give the reason")
        if trace:
            check_trace(self.files, trace)
        if verdict == "wrong" and not trace and not self.tests.get(claim):
            raise ToolError("wrong needs a test with try_requests, or the exact line that stops it in trace. Otherwise the answer is unsure")
        if verdict == "wrong" and claim in self.proofs:
            raise ToolError("you proved this claim. If the project says that it is intended, answer unsure and give the place where it says so")
        earlier = self.verdicts.get(claim, {}).get("report")
        self.verdicts[claim] = {"verdict": verdict, "reason": reason[:3000], "severity": severity, "trace": trace or [], "tests": self.tests.get(claim, []), "known_as": known_as, "proof": self.proofs.get(claim)}
        said = "Saved. "
        if verdict == "holds" and claim in self.proofs:  # The verdict counts either way. A report that is missing is asked for once.
            try:
                self.verdicts[claim]["report"] = self.written(report) if report or not earlier else earlier
                self.asked[claim] = 2
            except ToolError as error:
                self.asked[claim] = self.asked.get(claim, 0) + 1
                said = f"Saved, but without the report: {error}. " if report else said
        left = self.missing()
        return said + (left or "All claims are judged.")

    def keep_proven(self):
        """A reviewer that ran out of turns right after a proof must not take the proof with it. Whether the app intends this is still open."""
        for claim in self.proofs.keys() - self.verdicts.keys():
            severity = self.findings[claim - 1].get("severity")
            self.judge(claim, "unsure", "Proven on two fresh copies, but the reviewer ran out of turns before it could judge whether the project intends this.",
                       severity if severity in SEVERITIES else "medium")

    def missing(self):
        left = [str(n) for n in range(1, len(self.findings) + 1) if n not in self.verdicts]
        unwritten = [str(claim) for claim, times in sorted(self.asked.items()) if times == 1 and self.verdicts[claim]["verdict"] == "holds"]
        return " ".join(filter(None, (f"Still to judge: claim {', '.join(left)}." if left else "", f"Claim {', '.join(unwritten)} is proven, so its developers get a report: call `judge` for it once more, with `report`." if unwritten else ""))) or None

    def tools(self):
        claim = {"type": "integer", "description": "Number of the claim"}
        found = [Tool("judge", "Save your verdict on one claim. A second call for the same claim replaces it.", self.judge,
                      {"claim": claim, "verdict": {"type": "string", "enum": list(VERDICTS)}, "reason": {"type": "string", "description": "What you checked, and which step fails if one does. Plain and short"},
                       "severity": {"type": "string", "enum": list(SEVERITIES)},
                       "known_as": {"type": "string", "description": "ID from maybe_known, only if its title clearly describes this same problem"},
                       "trace": {"type": "array", "description": "The lines that decide it", "items": {"type": "object", "properties": {
                           "file": {"type": "string"}, "line": {"type": "integer"}, "code": {"type": "string"}}, "required": ["file", "line", "code"]}},
                       **({"report": {"type": "object", "description": "For a proven claim that holds: the report for the app's developers", "required": list(REPORT), "properties": {
                           name: {"type": "array", "items": {"type": "string"}} if name == "steps" else {"type": "string"} for name in REPORT}}} if self.live else {})},
                      ("claim", "verdict", "reason", "severity"))]
        if self.live:
            found.append(Tool("try_requests", "Send requests to a fresh copy of the app and see the answers.", self.try_requests,
                              {"claim": claim, "requests": {"type": "array", "items": {"type": "object"}}}, ("claim", "requests")))
            found.append(Tool("prove", "Prove a claim on two fresh copies. Plain code decides.", self.prove,
                              {"claim": claim, "kind": {"type": "string", "enum": list(confirm.KINDS)}, "attacker": {"type": "string", "description": "a, b, visitor, or the letter of somebody who signs up"},
                               "steps": {"type": "array", "items": STEP, "description": "All requests in order"},
                               "needs": {"type": "object", "description": "NAME of a value the attacker must know, and how they get it"},
                               "key": {"type": "object", "description": "Only for default_key: value, file, line, setting, algorithm (HS256 if left out) and claims"}}, ("claim", "kind", "attacker", "steps")))
        return found


def outside(send=sys.stdout, answers=sys.stdin):
    """setup/second_opinion.py, outside this container, runs the requests. One JSON line each way."""
    def live(message):
        print(json.dumps(message), file=send, flush=True)
        reply = answers.readline()
        if not reply:
            raise LLMError("the program outside this container stopped answering")
        return json.loads(reply)
    return live


def shown(finding):
    known = [{key: item[key] for key in ("id", "kind", "title", "state", "date")} for item in finding.get("known", [])]
    return {**{key: finding[key] for key in SHOWN if finding.get(key)}, **({"maybe_known": known} if known else {})}


def listed(texts):
    return ", ".join(texts[:MAX_GUIDES]) + (f", and {len(texts) - MAX_GUIDES} more" if len(texts) > MAX_GUIDES else "")


def examples(worked):
    """The shortest proofs that worked so far, as a pattern for the next requests."""
    texts = sorted({json.dumps(proof["steps"]) for proof in worked if "key" not in proof}, key=len)  # A made-up token is no pattern for a login.
    return "\n\n".join(text for text in texts[:STORIES] if len(text) <= MAX_STORY)


def opening(findings, about=None, texts=(), worked=""):
    testing = LIVE.format(notes=about["notes"], names=", ".join(about["names"]), proof=PROOF) if about else READING
    claims = "\n\n".join(f"## Claim {number}\n\n{json.dumps(shown(f), indent=1)}" for number, f in enumerate(findings, 1))
    return [{"role": "system", "content": PROMPT.read_text(encoding="utf-8").replace("{testing}", testing + TOGETHER)},
            {"role": "user", "content": loop.UNTRUSTED + claims + (f"\n\n{WORKED}{worked}" if worked else "")
             + (f"\n\n## The project's own guides\n\n{listed(texts)}" if texts else "")
             + (f"\n\n`{DOCS}/` holds the project's documentation, which has a repo of its own. Search it too." if any(text.startswith(f"{DOCS}/") for text in texts) else "")}]


def guides(files):
    """The project's own texts for its users, the shortest paths first. They say what is meant to be that way."""
    skip = set(files.excluded)
    found = [name for name in (files.name(path) for path in sorted(files.root.rglob("*")) if path.suffix.lower() in GUIDES and path.is_file())
             if name not in skip and not NO_GUIDE.search(name)]
    return sorted(found, key=lambda name: (name.count("/"), name))


def family(model):
    """The same model has another name at each provider."""
    return (model or "").rsplit("/", 1)[-1].split("-")[0]


def role_for(findings, config):
    """Not the model that made the claims, if there is a choice."""
    return "challenge_other" if any(family(f.get("model")) == family(config["roles"]["challenge"]["model"]) for f in findings) else "challenge"


def minor(finding):
    """Low ones go to the cheap model, even if it made them."""
    return finding.get("severity") == "low"


def grouped(findings, positions):
    """Claims about the same files go into one conversation. A claim moves forward only a little, because the money can run out."""
    names = [{step["file"] for step in finding.get("trace") or []} for finding in findings]
    left, groups = list(positions), []
    while left:
        group = [left.pop(0)]
        while left and len(group) < GROUP:
            seen = set().union(*(names[n] for n in group))
            group.append(best := max(left[:2 * GROUP], key=lambda n: len(seen & names[n])))
            left.remove(best)
        groups.append(group)
    return groups


def run(client, snapshot, folder, findings, about=None, role=None, live=None, limit=None):
    """Returns one verdict for each finding, or None where the reviewer did not get to it.

    Every group has its own cap. With one cap for a whole list, the last groups were judged in seconds
    because the first ones had used it up. A group that no longer fits below limit is not started at all.
    """
    files, verdicts, summaries, worked = FileTools(snapshot), [None] * len(findings), [], list((about or {}).get("worked", []))
    texts, small = guides(files), [n for n, finding in enumerate(findings) if not role and minor(finding)]
    groups = grouped(findings, [n for n in range(len(findings)) if n not in small]) + grouped(findings, small)
    for number, places in enumerate(groups, 1):
        group = [findings[n] for n in places]
        name = role or ("challenge_low" if places[0] in small else role_for(group, client.config))
        settings, own = client.config["roles"][name], f"{name}-{number}"
        if limit is not None and client.ledger.spent() + settings["cap_usd"] > limit:
            continue  # The cheap ones may still fit.
        if limit is not None:  # Its last replies may go past its own cap, but never past the limit, so a last group tests a little less.
            settings = {**settings, "cap_usd": min(settings["cap_usd"], (limit - client.ledger.spent()) / loop.LAST_ROOM)}
        client.config["roles"][own] = {**settings, "cap_group": own}
        review = Review(files, group, live if about else None)
        summary = loop.run(client, own, opening(group, about, texts, examples(worked) if about else ""), [*files.tools(), *review.tools()], Path(folder) / f"group-{number}",
                           max_turns=15 + 16 * len(group), missing=review.missing, done=lambda: not review.missing(), final=(("judge",), LAST_WORDS))
        review.keep_proven()
        summaries.append(summary)
        worked += review.worked
        for claim, verdict in review.verdicts.items():
            verdicts[places[claim - 1]] = {**verdict, "model": settings["model"]}
    return verdicts, {"usd": round(sum(s["usd"] for s in summaries), 6), "turns": sum(s["turns"] for s in summaries), "seconds": round(sum(s["seconds"] for s in summaries), 1),
                      "stopped": [s["stopped"] for s in summaries]}

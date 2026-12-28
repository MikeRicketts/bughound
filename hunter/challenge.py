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
PROOF = """A claim that holds must also be proven, when the copy can show it. Once your tests show how it works, send the whole story with `prove`. Plain code runs it on two fresh copies and decides. Every request needs its login in `headers`, as in your tests: `as` only says who sends it and adds nothing. `as` is `a`, `b`, `admin`, `visitor`, or a letter from `c` to `h` for somebody who signs up in your list. Somebody who signs in is the same letter from their first page on, not `visitor`. If logins ending in `_C` are prepared, `c` is that person, who has a higher role than `a` and `b`, and new people start at `d`. Let `c` attack only when the bug needs that role, and then say so in your reason. The attacker must never use a login or a password of somebody else. A control needs a login that works; one with a made-up login or none only shows that the page needs a sign-in.

Write `{mark}` where a random text belongs, or `{number}` for a random number of six digits. Both are new for each copy, and both count as the mark. For everything else, such as the address somebody signs up with, write a fixed text: each copy starts fresh. `"expect": "shows"` means that this value is in the answer, `"hides"` that it is not, and `"refused"` that the app answers 401, 403, 404 or a redirect. Mark the one request that settles it with `"decides": true`, and the comparison with `"control": true`. Kinds:

- `read`: somebody else saves the mark in private data, and nowhere else. Control: the attacker asks for it where the app protects it, and does not get it. Somebody who may see it sends that very same request and gets it (`"expect": "shows"`), so that the comparison is about the same data. Deciding: the attacker gets it elsewhere.
- `ended`: the owner and the attacker are two letters, even on the same account. For a login that should end: 1. `d` signs up. 2. `e`, the attacker, signs in to that account with the old password and saves `OLD`. 3. `d` signs in and saves another login. 4. `d` changes the password or signs out (`"ends": true`). 5. `d` signs in again and saves the mark in private data. 6. Control: `a` or `b`, who has no part in this, asks for that data with their prepared login and does not get it (`"expect": "hides"`). 7. Deciding: `e` sends the same request with `OLD`. The attacker never uses a login that somebody else saved, so `needs` stays empty. For a share or a role that should end, the attacker has it first in the same way.
- `write`: somebody else opens a page (`"expect": "hides"`). The attacker sends the mark. Deciding: the same page now shows it to the same person. Nobody else sends the mark. Control: the app refuses this attacker for the same thing: that page, the address of the attack, or the same record. If the app lets everybody add this on purpose, it is no bug.
- `removed`: the attacker deletes something of somebody else. Its owner saves the mark in it; the attacker never sends the mark. Control, before the attack: the attacker tries to delete that same record the normal way and is refused. Then its owner opens it, or a list with it, and it is still there (`"expect": "shows"`). From then on only the attacker sends requests. Deciding: the owner sends that same request again and it is gone (`"expect": "hides"`): a 404, or a list without it. If the attack needs a name or link that contains the mark, let the owner save it, and say in `needs` how the attacker gets it. Plain code also sends the story without the attack to a third copy, where the data must stay. If the attacker is allowed to delete it, or deletes something of their own that it belongs to, it is no bug.
- `other_site`: another website makes the browser of a signed-in person change something (CSRF). The attacker is `visitor`, or a user if they need an account. Give each request that the other website starts `"other_site": true` and send it as that person: a GET, or a POST with `form`, and nothing in `headers` but their `Cookie`. Plain code then sends what a browser would: it looks at how the app set each cookie, holds back the ones that SameSite keeps at home, and adds the Origin and Referer of the other website. So a login that travels in another header is safe. Somebody sends the same request right before and right after, and the answer changes: that person's data is gone (`"shows"`, then `"hides"`), a visitor now sees what was private (`"hides"`, then `"shows"`), or the mark that the other website sent is saved (`"hides"`, then `"shows"`). Send no form token: another website cannot read it. No control is needed: plain code repeats it on a third copy without the login, where nothing may change. That somebody is only signed out does not count. `"other_site": true` works in `try_requests` too.
- `markup`: the attacker saves `<img src=x onerror=alert('{mark}')>`. Deciding: somebody else opens the page.
- `redirect`: the deciding link tries to lead to evil.example. Control: the plain address https://evil.example in the same place, which the app keeps on its own site.

Four kinds show what the server itself does. Control for all four, before the attack: the attacker uses the same feature with harmless input, and it works (`"expect": "hides"`). The deciding request has `"expect": "shows"`.

- `file_read`: `{outside_file}` is the full path of a file outside the app. It also exists with common endings such as `.txt`, `.json`, `.html` and `.png`. Deciding: the attacker's answer contains what it says. You are not told what that is.
- `file_write`: the attacker sends `{mark}` as contents and `{made_file}` as the place. Deciding: any request after which that file holds the mark.
- `server_runs`: the attacker sends `{number}*{number2}` as code, or `{% widthratio {number} 1 {number2} %}` as a Django template, and `{number2}` nowhere else. Deciding: any request after which the result is in the answer, or in `{made_file}` if the code writes it there. For example the command `expr {number} '*' {number2} > {made_file}`. Send nothing that does more.
- `server_opens`: the attacker sends `http://127.0.0.1:{inside_port}/` where the app takes an address. A small web server listens there that only the app can reach. Deciding: any request after which the app has opened it. This copy has no network, so the harmless address in the control may fail.

One kind shows that a single request can stop the app for everybody:

- `busy`: control: the attacker sends harmless values, and the app answers quickly. Deciding, and the last request: the attacker sends a small request with bad values to the same address. It counts when the server works on it for 5 seconds or more, also in a background job after the answer; waiting does not count. No `expect` is needed. Use the smallest values that do this, and keep them out of `try_requests`, where a request that hangs only gives an error.

One kind shows that a limit breaks when requests overlap, such as a one-time code, a quota or a balance:

- `at_once`: write the story once, with `"times": 5` on the attacker's request that the app should only accept once, or a few times. Plain code sends it five times one after the other on one copy, and five times at the same moment on others. Put `{mark}` where the deciding page shows it once for every request that got through, such as in a name or a note. Deciding: that page or list, with `"expect": "shows"`. It counts when the mark is there more often after the requests at the same moment. `try_requests` sends one after the other, so use it only to see that the app keeps the limit then. No control is needed.

One kind shows that a signing key which the project ships opens every account, when the app's login tokens are JWTs signed with it (HS256, HS384 or HS512):

- `default_key`: the attacker is `visitor`. Somebody else saves the mark in private data. Give the key in `key`: `{"value": "the-shipped-key", "file": "config.py", "line": 6, "setting": "SECRET_KEY", "claims": {"sub": "${USER_B_ID}", "type": "access"}}`. `claims` is what the app itself puts into a token, here one of the owner of that data; `iat`, `nbf` and `exp` are added for you. `setting` is the name under which this copy's setup gives the app its own key. That one is left out for this proof, so the app falls back to its default. Plain code signs `{token}` with the shipped key and `{wrong_token}` with a random one, and you write them in `headers`. Control 1: `a` or `b`, who did not save the mark, asks for that data with their prepared login and does not get it. Control 2: the visitor sends the deciding request with `{wrong_token}`. Deciding: the same request with `{token}`.

`{b64:TEXT:b64}` becomes TEXT in base64, after the values are put in. Paths in `/tmp` start with a slash already: write `../../../..{outside_file}`.

If the attacker must know something that cannot be guessed, such as a file name, name it in `needs` with how they get it. It cannot be a login. Some claims cannot be proven here, for example without an outside service. Then judge them without a proof and say why."""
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


class Review:
    def __init__(self, files, findings, live=None):
        self.files, self.findings, self.live = files, findings, live
        self.verdicts, self.tests, self.proofs, self.tried, self.worked = {}, {}, {}, {}, []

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
            raise ToolError(answer["refused"] + (f"\n{changed}" if changed else ""))
        self.tried[claim] = self.tried.get(claim, 0) + 1
        if answer["proven"]:
            self.proofs[claim] = answer["number"]
            self.worked.append(proof)
            return (f"PROVEN on two fresh copies. {changed}This shows what the app does, not whether it may. Before you judge, search the project's guides for this feature, "
                    "in the words that a user would use. If they describe this behaviour, answer `unsure` and give the file and line.")
        left = PROOFS_PER_FINDING - self.tried[claim]
        return f"NOT PROVEN. {answer['reason']}\n{changed}{left} tries left for this claim.\n\nThe answers:\n{answer['answers'][-12_000:]}"

    def judge(self, claim, verdict, reason, severity, trace=None, known_as=""):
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
        self.verdicts[claim] = {"verdict": verdict, "reason": reason[:3000], "severity": severity, "trace": trace or [], "tests": self.tests.get(claim, []), "known_as": known_as, "proof": self.proofs.get(claim)}
        left = self.missing()
        return "Saved. " + (left or "All claims are judged.")

    def keep_proven(self):
        """A reviewer that ran out of turns right after a proof must not take the proof with it. Whether the app intends this is still open."""
        for claim in self.proofs.keys() - self.verdicts.keys():
            severity = self.findings[claim - 1].get("severity")
            self.judge(claim, "unsure", "Proven on two fresh copies, but the reviewer ran out of turns before it could judge whether the project intends this.",
                       severity if severity in SEVERITIES else "medium")

    def missing(self):
        left = [str(n) for n in range(1, len(self.findings) + 1) if n not in self.verdicts]
        return f"Still to judge: claim {', '.join(left)}." if left else None

    def tools(self):
        claim = {"type": "integer", "description": "Number of the claim"}
        found = [Tool("judge", "Save your verdict on one claim. A second call for the same claim replaces it.", self.judge,
                      {"claim": claim, "verdict": {"type": "string", "enum": list(VERDICTS)}, "reason": {"type": "string", "description": "What you checked, and which step fails if one does. Plain and short"},
                       "severity": {"type": "string", "enum": list(SEVERITIES)},
                       "known_as": {"type": "string", "description": "ID from maybe_known, only if its title clearly describes this same problem"},
                       "trace": {"type": "array", "description": "The lines that decide it", "items": {"type": "object", "properties": {
                           "file": {"type": "string"}, "line": {"type": "integer"}, "code": {"type": "string"}}, "required": ["file", "line", "code"]}}},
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
             + (f"\n\n## The project's own guides\n\n{listed(texts)}" if texts else "")}]


def guides(files):
    """The project's own texts for its users, the shortest paths first. They say what is meant to be that way."""
    skip = set(files.excluded)
    found = [name for name in (files.name(path) for path in sorted(files.root.rglob("*")) if path.suffix.lower() in (".md", ".mdx", ".rst", ".adoc") and path.is_file())
             if name not in skip and not NO_GUIDE.search(name)]
    return sorted(found, key=lambda name: (name.count("/"), name))


def family(model):
    """The same model has another name at each provider."""
    return (model or "").rsplit("/", 1)[-1].split("-")[0]


def role_for(findings, config):
    """Not the model that made the claims, if there is a choice."""
    return "challenge_other" if any(family(f.get("model")) == family(config["roles"]["challenge"]["model"]) for f in findings) else "challenge"


def minor(finding):
    """Low ones go to the cheap model, even if it made them. Before, nobody checked them. Other people's data always counts."""
    return finding.get("severity") == "low" and finding.get("type") != "idor"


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
        client.config["roles"][own] = {**settings, "cap_group": own}
        review = Review(files, group, live if about else None)
        summary = loop.run(client, own, opening(group, about, texts, examples(worked) if about else ""), [*files.tools(), *review.tools()], Path(folder) / f"group-{number}",
                           max_turns=15 + 16 * len(group), missing=review.missing, done=lambda: not review.missing())
        review.keep_proven()
        summaries.append(summary)
        worked += review.worked
        for claim, verdict in review.verdicts.items():
            verdicts[places[claim - 1]] = {**verdict, "model": settings["model"]}
    return verdicts, {"usd": round(sum(s["usd"] for s in summaries), 6), "turns": sum(s["turns"] for s in summaries), "seconds": round(sum(s["seconds"] for s in summaries), 1),
                      "stopped": [s["stopped"] for s in summaries]}

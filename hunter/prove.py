"""The hunter's proof tools. The model describes a request; this file writes the script.

The verifier alone decides whether a finding is reproduced. Nothing here can set that.
"""
from __future__ import annotations

from dataclasses import replace
import http.client
import json
import os
from pathlib import Path
import re
from urllib.parse import unquote

from report import SEVERITIES
from snapshot import DOCS
from tools import Tool, ToolError

BUG_TYPES = ("idor", "path_traversal", "ssrf", "sql_injection", "command_injection", "deserialization", "data_change")
LEAD_TYPES = ("login", "extra_fields", "unsafe_default", "file_upload", "race", "cross_site", "xss", "template_injection", "filter_leak", "open_redirect", "other")  # No proof exists for these yet, so they can only be leads.
EFFECTS = {"ssrf": ("The server did request the test address.", "The server did not request the test address."),
           "command_injection": ("The app did create the file.", "The app did not create the file."),
           "data_change": ("The victim's data changed.", "The victim's data did not change.")}
MAX_STEPS = 8
MARK, PATH_MARK, NUMBER_MARK = MARKS = ("{payload}", "{payload_path}", "{payload_number}")
MAX_DRAFTS = 40  # The verifier enforces this. Here it only says when no tests are left.
MAX_FINALS = 12
SCRIPT = '''import http.client, json, os
from urllib.parse import quote, quote_plus
payload = os.environ["BUGHUNTER_PAYLOAD"]
spec = json.loads({spec!r})
def pairs(entries):
    return "&".join(quote_plus(e["name"]) + "=" + quote_plus(e.get("value", payload)) for e in entries)
def fill(value):
    if isinstance(value, dict):
        if set(value) == {{"$payload"}}:
            return int(payload) if value["$payload"] == "number" else payload
        return {{k: fill(v) for k, v in value.items()}}
    return [fill(v) for v in value] if isinstance(value, list) else value
safe = {{"{{payload}}": "", "{{payload_path}}": "/:"}}
target = "/".join(quote(payload, safe=safe[part]) if part in safe else part for part in spec["route"].split("/"))
if spec["query"]:
    target += "?" + pairs(spec["query"])
body = None
if spec["body_kind"] == "form":
    body = pairs(spec["body"]).encode()
elif spec["body_kind"] == "json":
    body = json.dumps(fill(spec["body"]), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
connection = http.client.HTTPConnection("app", 8080, timeout=20)
connection.request(spec["method"], target, body=body, headers={{h["name"]: h["value"] for h in spec["headers"]}})
response = connection.getresponse()
print("status", response.status)
print(response.read(60000).decode("utf-8", "replace"))
'''

# Several requests in order. It prints any planted-looking value that falls outside the part it shows.
SEQUENCE_SCRIPT = '''import http.client, json, os, re
from urllib.parse import quote, quote_plus
payload = os.environ["BUGHUNTER_PAYLOAD"]
steps = json.loads({steps!r})
main = {main}
def pairs(entries):
    return "&".join(quote_plus(e["name"]) + "=" + quote_plus(e.get("value", payload)) for e in entries)
def fill(value):
    if isinstance(value, dict):
        if set(value) == {{"$payload"}}:
            return int(payload) if value["$payload"] == "number" else payload
        return {{k: fill(v) for k, v in value.items()}}
    return [fill(v) for v in value] if isinstance(value, list) else value
for number, step in enumerate(steps):
    target = "/".join(quote(payload, safe="") if part == "{{payload}}" else part for part in step["route"].split("/"))
    if step["query"]:
        target += "?" + pairs(step["query"])
    body = None
    if step["body_kind"] == "form":
        body = pairs(step["body"]).encode()
    elif step["body_kind"] == "json":
        body = json.dumps(fill(step["body"]), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    connection = http.client.HTTPConnection("app", 8080, timeout=20)
    connection.request(step["method"], target, body=body, headers={{h["name"]: h["value"] for h in step["headers"]}})
    closed = connection.sock.dup()
    response = connection.getresponse()
    text = response.read().decode("utf-8", "replace")
    try:
        closed.recv(1)  # Wait until the server is done with this request before sending the next.
    except OSError:
        pass
    closed.close()
    limit = 1000 if number < main else 48000 // (len(steps) - main)
    print("request", number + 1, "status", response.status)
    print(text[:limit])
    for value in re.findall("[0-9a-f]{{64}}", text[limit:])[:10] if number >= main else []:
        print("further down:", value)
'''


def verifier(path, value, timeout=400):
    connection = http.client.HTTPConnection("verifier", 8080, timeout=timeout)
    try:
        connection.request("POST", path, json.dumps(value), {"Content-Type": "application/json"})
        response = connection.getresponse()
        return response.status, json.loads(response.read(2 * 1024 * 1024))
    finally:
        connection.close()


def _entries(values, what):
    if not isinstance(values, dict) or not all(isinstance(value, str) for value in values.values()):
        raise ToolError(f"{what} must be an object of names and text values")
    return [{"name": name} if value == MARK else {"name": name, "value": value} for name, value in values.items()]


def _json_body(value):
    if value in (MARK, NUMBER_MARK):
        return {"$payload": True if value == MARK else "number"}
    if isinstance(value, dict):
        return {key: _json_body(item) for key, item in value.items()}
    return [_json_body(item) for item in value] if isinstance(value, list) else value


def _plain_step(value, headers):
    """One request before or after the main one. It never holds the payload."""
    allowed = {"method", "route", "query", "form", "json_body", "headers", "status"}
    if not isinstance(value, dict) or not {"method", "route"} <= set(value) <= allowed:
        raise ToolError("each request in before and after needs method and route, and may have query, form, json_body, headers and status")
    if any(mark in json.dumps(value) for mark in MARKS):
        raise ToolError(f"{MARK} belongs in the main request, not in before or after")
    if value.get("form") is not None and value.get("json_body") is not None:
        raise ToolError("use form or json_body, not both")
    for name in ("query", "form", "headers"):
        if not isinstance(value.get(name) or {}, dict):
            raise ToolError(f"{name} must be an object of names and text values")
    kind = "form" if value.get("form") is not None else "json" if value.get("json_body") is not None else "query"
    given = value["headers"] if value.get("headers") is not None else headers or {}
    listed = [{"name": name, "value": text} for name, text in given.items() if name.lower() != "content-type"]
    if kind != "query":
        listed.append({"name": "Content-Type", "value": "application/x-www-form-urlencoded" if kind == "form" else "application/json"})
    body = _entries(value["form"], "form") if kind == "form" else value["json_body"] if kind == "json" else ""
    return {"method": str(value["method"]).upper(), "route": value["route"], "query": _entries(value.get("query") or {}, "query"),
            "headers": listed, "body": body, "response_status": value.get("status", 200)}, kind


def build(method, route, payload, query=None, form=None, json_body=None, headers=None, status=200, before=None, after=None):
    """Turn the described requests into the script and manifest the verifier freezes."""
    if form is not None and json_body is not None:
        raise ToolError("use form or json_body, not both")
    text = json.dumps([route, query, form, json_body])
    marks = sum(text.count(mark) for mark in MARKS)
    if marks != 1:
        raise ToolError(f"put {MARK} in exactly one place; it appears {marks} times")
    if PATH_MARK in text and PATH_MARK not in route or NUMBER_MARK in text and NUMBER_MARK not in json.dumps(json_body):
        raise ToolError(f"{PATH_MARK} only works in the route, and {NUMBER_MARK} only in json_body")
    given = headers
    headers = [{"name": name, "value": value} for name, value in (headers or {}).items()
               if name.lower() != "content-type"]
    body_kind = "form" if form is not None else "json" if json_body is not None else "query"
    kind = "path" if MARK in route or PATH_MARK in route else body_kind
    if body_kind != "query":
        if any(mark in json.dumps(query or {}) for mark in MARKS):
            raise ToolError(f"with a body, {MARK} must be in the body or in the route")
        headers.append({"name": "Content-Type", "value": "application/x-www-form-urlencoded" if body_kind == "form" else "application/json"})
    body = _entries(form, "form") if body_kind == "form" else _json_body(json_body) if body_kind == "json" else ""
    step = {"method": method.upper(), "route": route, "query": _entries(query or {}, "query"), "headers": headers,
            "body": body, "response_status": status}
    spec = {**step, "body_kind": body_kind}
    if before or after:
        if PATH_MARK in route:
            raise ToolError(f"{PATH_MARK} does not work together with before or after")
        first, last = ([_plain_step(item, given) for item in group or []] for group in (before, after))
        if len(first) + len(last) + 1 > MAX_STEPS:
            raise ToolError(f"a proof can have at most {MAX_STEPS} requests")
        steps = [*first, (step, body_kind), *last]
        specs = json.dumps([{**item, "body_kind": name} for item, name in steps], ensure_ascii=False)
        return {"schema": 2, "executor": "python-sequence-v1", "script": SEQUENCE_SCRIPT.format(steps=specs, main=len(first)), "payload": payload,
                "manifest": {"steps": [item for item, _ in steps], "payload_selector": {"step": len(first), "kind": kind}}}
    return {"schema": 2, "executor": "python-single-request-v2", "script": SCRIPT.format(spec=json.dumps(spec, ensure_ascii=False)),
            "payload": payload, "manifest": {"steps": [step], "payload_selector": {"step": 0, "kind": kind}}}


def repeated(bundle):
    """Explain the most common refusal: the input value is also written somewhere as fixed text."""
    payload = bundle["payload"]

    def fixed(value):
        if isinstance(value, dict):
            return [] if set(value) == {"$payload"} else [text for key, item in value.items() for text in [key, *fixed(item)]]
        if isinstance(value, list):
            return [text for item in value for text in fixed(item)]
        return [value] if isinstance(value, str) else []

    for number, step in enumerate(bundle["manifest"]["steps"], 1):
        for place, texts in (("route", step["route"].split("/")), ("query", fixed(step["query"])), ("headers", fixed(step["headers"])), ("body", fixed(step["body"]))):
            if payload and any(payload == text or len(payload) >= 4 and payload in unquote(text) for text in texts):
                return (f"the input value {payload[:60]!r} is also written as fixed text in the {place} of request {number}. It may only be where {MARK} is, "
                        f"because the harmless check swaps that one place. Put {MARK} there instead, or change the other text")
    return None


def plain(code):
    """Code without spaces and line breaks, and without the comma that may stand before a closing bracket."""
    return re.sub(r",(?=[)\]}])", "", "".join(code.split()))


def find_quote(lines, line, code):
    """The number of the line where this text stands, or None. The text must be there word for word, as whole lines.

    Models often quote a statement of several lines as one, or give a number that is a few lines off."""
    if 1 <= line <= len(lines) and lines[line - 1].strip() == code.strip():
        return line
    wanted, found = plain(code), []
    if len(wanted) < 4:
        return None
    for first in range(len(lines)):
        text = ""
        for last in range(first, min(first + 30, len(lines))) if lines[first].strip() else ():
            text += lines[last]
            if plain(text) == wanted:
                found.append(first + 1)
                break
            if len(plain(text)) > len(wanted) + 1:
                break
    if len(found) == 1:
        return found[0]
    nearest = min(found, key=lambda number: abs(number - line), default=None)
    return nearest if nearest and abs(nearest - line) <= 40 else None


def without_remark(code):
    """Models like to add a comment of their own to a line they copy. The code itself must still be there word for word."""
    return re.sub(r"\s+(?:#|//)\s.*$", "", code) if "\n" not in code.strip() else code


def real_lines(lines, line, code):
    """What the file says instead, so that nobody has to open it again to copy one line."""
    wanted = plain(re.split(r"\.\.\.|…", without_remark(code.strip().split("\n")[0]))[0])
    holds = [n for n, text in enumerate(lines, 1) if len(wanted) >= 8 and wanted in plain(text)]
    near = min(holds, key=lambda n: abs(n - line), default=line)
    if not 1 <= near <= len(lines) or not lines[near - 1].strip():
        return f"The file has {len(lines)} lines, and no line like it. Use `search` to find the right place."
    return f"Line {near} says:\n{lines[near - 1].strip()[:400]}\nIf that is the line you mean, send it again with this text, whole and without a comment of your own. If it does not do what you thought, think again first."


def check_trace(files, trace):
    """Every step must quote code that is in the file. The number and the text of its first line are put right."""
    if not trace:
        raise ToolError("trace needs at least one step")
    for step in trace:
        if not isinstance(step, dict) or set(step) != {"file", "line", "code"} or type(step["line"]) is not int:
            raise ToolError("each trace step needs file, line and code")
        if str(step["file"]).startswith(f"{DOCS}/"):
            raise ToolError(f"{DOCS}/ is documentation. The trace is the path through the app's own code")
        try:
            lines = (files.text(files.resolve(str(step["file"]))) or "").splitlines()
        except OSError:
            raise ToolError(f"{step['file']} cannot be read") from None
        number = find_quote(lines, step["line"], str(step["code"])) or find_quote(lines, step["line"], without_remark(str(step["code"])))
        if number is None:
            raise ToolError(f"{step['file']}:{step['line']} does not say that. {real_lines(lines, step['line'], str(step['code']))}")
        step["line"], step["code"] = number, lines[number - 1]


class ProofTools:
    def __init__(self, cases, files, folder, target=None, send=verifier, model=None):
        """cases maps each bug type this app can be tested for to its approved case ID."""
        self.cases, self.files, self.folder, self.send, self.model = cases, files, Path(folder), send, model
        self.path = self.folder / "findings.json"
        self.data = {"target": target or {}, "findings": [], "drafts": {}, "finals": 0, "tested": [], "several": [], "out_of_tests": False, "tries": 0}
        self.gate = lambda: None  # An area can say why no test may be sent now.
        if self.path.exists():
            self.data = {**self.data, **json.loads(self.path.read_text(encoding="utf-8"))}

    def save(self):
        temporary = self.path.with_suffix(".tmp")
        self.folder.mkdir(parents=True, exist_ok=True)
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(self.data, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self.path)

    def tools(self):
        words = {"type": "string"}
        kind = {"type": "string", "enum": list(BUG_TYPES)}
        step = {"type": "object", "description": "A request without {payload}. Leave out headers to send the main request's.",
                "properties": {"method": words, "route": words, "query": {"type": "object"}, "form": {"type": "object"},
                               "json_body": {}, "headers": {"type": "object"}, "status": {"type": "integer"}}, "required": ["method", "route"]}
        idea = {"type": "string", "description": "Short name for this idea, such as notes-export. Reuse it for every try."}
        listed = [
            Tool("run_proof", "Send a request to a fresh copy of the app and see its reply. Add before and after if it "
                 "takes several requests. This is a draft and never counts as proof.", self.run_proof,
                 {"idea": idea, "bug_type": kind, "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
                  "route": {"type": "string", "description": "Path only, such as /files/{payload}. Use {payload_path} if the value fills several path parts and must keep its slashes"},
                  "payload": words, "query": {"type": "object"}, "form": {"type": "object"},
                  "json_body": {"type": "object"}, "headers": {"type": "object"},
                  "status": {"type": "integer", "description": "The status the app answers with when it works, if not 200"},
                  "before": {"type": "array", "items": step, "description": "Requests to send first, in order"},
                  "after": {"type": "array", "items": step, "description": "Requests to send afterwards, such as one that reads back what was saved"}},
                 ("idea", "bug_type", "method", "route", "payload")),
            Tool("read_logs", "Read the end of what the app printed during your last run_proof for this bug type. "
                 "Useful when the app answers with an error.", self.read_logs, {"bug_type": kind}, ("bug_type",)),
            Tool("record_finding", "Save a finding. If its idea has a working draft, the verifier now tests the last "
                 "one and decides. Otherwise it is saved as a lead.", self.record_finding,
                 {"idea": idea, "bug_type": {"type": "string", "enum": [*BUG_TYPES, *LEAD_TYPES]}, "title": words, "entry_point": words,
                  "attacker_needs": {"type": "string", "description": "What access the attacker needs first"},
                  "impact": words,
                  "trace": {"type": "array", "description": "The path from input to problem: file, line and the exact code on that line",
                            "items": {"type": "object", "properties": {"file": words, "line": {"type": "integer"}, "code": words},
                                      "required": ["file", "line", "code"]}},
                  "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
                  "missing": {"type": "string", "description": "For a lead: what is still unproven"}, "fix": words,
                  "summary": {"type": "string", "description": "Two or three plain sentences for the developers: what is wrong and why it matters"},
                  "severity": {"type": "string", "enum": list(SEVERITIES)},
                  "reproduce": {"type": "array", "items": words,
                                "description": "What a developer must set up on a new install before your requests: which accounts and records, owned by whom, shared how"}},
                 ("idea", "bug_type", "title", "entry_point", "attacker_needs", "impact", "trace", "confidence")),
        ]
        return listed if self.cases else [replace(listed[-1], description="Save a finding as soon as you can explain it. Use the same idea again to correct it.")]  # Without cases nothing can run, so only findings can be saved.

    @staticmethod
    def _idea(idea):
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", idea):
            raise ToolError("idea must be a short name in lower case, with letters, digits, - or _")

    def run_proof(self, idea, bug_type, method, route, payload, query=None, form=None, json_body=None, headers=None, status=200,
                  before=None, after=None):
        self._idea(idea)
        if bug_type not in self.cases:
            raise ToolError(f"this app is not set up to prove {bug_type}; record it as a lead")
        bundle = build(method, route, payload, query, form, json_body, headers, status, before, after)
        if problem := self.gate():
            raise ToolError(problem)
        case, expected = self.cases[bug_type], [step["response_status"] for step in bundle["manifest"]["steps"]]
        status, reply = self.send("/freeze", {**bundle, "case_id": case})
        if status != 200:
            raise ToolError("the verifier refused this request: " + (repeated(bundle) or f"{reply.get('error')} {reply.get('detail', '')}"))
        frozen = reply["freeze_id"]
        status, reply = self.send("/run", {"freeze_id": frozen, "case_id": case, "hypothesis_id": idea})
        if status == 429:
            if reply.get("error") == "HUNT_DRAFT_LIMIT":
                self.data["out_of_tests"] = True
                self.save()
            raise ToolError(f"no tries left ({reply.get('error')}); record what you have")
        if status != 200:
            return f"The request failed: {reply.get('error')}\n{str(reply.get('detail', ''))[:4000]}"
        self.data["drafts"][idea] = [bug_type, frozen, bundle["script"], bundle["payload"]]
        if frozen not in self.data["tested"]:
            self.data["tested"].append(frozen)
            if len(expected) > 1:
                self.data["several"].append(frozen)
        self.data["tries"] = reply.get("hunt_drafts") or 0
        self.data["out_of_tests"] = self.data["tries"] >= MAX_DRAFTS
        self.save()
        note = self._statuses(reply["output"], expected)
        if bug_type in EFFECTS:
            effect = reply.get("effect")
            note += (EFFECTS[bug_type][0] if effect else EFFECTS[bug_type][1] if effect is False else "It is not known whether this had an effect.") + "\n"
        return f"{note}Try {reply.get('hypothesis_drafts')} of 15 for this idea, {reply.get('hunt_drafts')} of 40 in total.\n{reply['output']}"

    @staticmethod
    def _statuses(output, expected):
        """The final check compares statuses, so say when one is not what the model gave."""
        if len(expected) == 1:
            seen = re.match(r"status (\d+)\n", output)
            return f"The app answered {seen[1]}, not {expected[0]}. If a working attack gets that answer, send status={seen[1]} next time, or the final check will fail.\n" \
                if seen and int(seen[1]) != expected[0] else ""
        seen = {int(number): int(status) for number, status in reversed(re.findall(r"^request (\d) status (\d{3})$", output, re.M))}
        return "".join(f"Request {number} was answered {seen[number]}, not {wanted}. If that is right for a working attack, give that request status={seen[number]} next time, or the final check will fail.\n"
                       for number, wanted in enumerate(expected, 1) if seen.get(number, wanted) != wanted)

    def read_logs(self, bug_type):
        if bug_type not in self.cases:
            raise ToolError(f"this app is not set up to prove {bug_type}")
        status, reply = self.send("/logs", {"case_id": self.cases[bug_type]})
        if status != 200:
            raise ToolError(f"no log right now ({reply.get('error')}); send a new run_proof first")
        state = "" if reply["app_running"] else "The app has stopped.\n"
        return state + ("[start cut]\n" if reply["truncated"] else "") + (reply["log"] or "The app printed nothing.")

    def record_finding(self, idea, bug_type, title, entry_point, attacker_needs, impact, trace, confidence, missing="", fix="",
                       summary="", severity="", reproduce=()):
        self._idea(idea)
        if bug_type not in BUG_TYPES + LEAD_TYPES:
            raise ToolError(f"bug_type must be one of: {', '.join(BUG_TYPES + LEAD_TYPES)}")
        if severity and severity not in SEVERITIES:
            raise ToolError(f"severity must be one of: {', '.join(SEVERITIES)}")
        if not isinstance(reproduce, (list, tuple)) or not all(isinstance(step, str) for step in reproduce):
            raise ToolError("reproduce must be a list of sentences")
        check_trace(self.files, trace)
        old = next((item for item in self.data["findings"] if item["id"] == idea), None)
        if old and old["state"] == "REPRODUCED":
            raise ToolError("this finding is already reproduced; use a new idea name for a different bug")
        finding = {"id": idea, "type": bug_type, "title": title, "entry_point": entry_point, "attacker_needs": attacker_needs,
                   "impact": impact, "trace": trace, "confidence": confidence, "missing": missing, "fix": fix,
                   "summary": summary, "severity": severity, "reproduce": list(reproduce),
                   "model": self.model, "state": "LEAD", "reason": "NO_PROOF_FOR_THIS_TYPE" if bug_type in LEAD_TYPES else "NO_WORKING_DRAFT"}
        proof = self.data["drafts"].get(idea)
        if proof and proof[0] == bug_type:
            if self.data["finals"] >= MAX_FINALS:
                finding["reason"] = "FINAL_CHECK_LIMIT"
            else:
                self.data["finals"] += 1
                status, reply = self.send("/final", {"freeze_id": proof[1], "case_id": self.cases[bug_type], "trace": trace})
                if status == 409:
                    self.data["finals"] -= 1
                    raise ToolError(f"the verifier did not accept a citation: {reply.get('detail')}")
                verdict = reply.get("verdict") if status == 200 else None
                finding["reason"] = str(reply.get("reason") or reply.get("error") or "VERIFIER_ERROR")
                if verdict == "REPRODUCED":
                    finding.update(state="REPRODUCED", proof_sha256=proof[1], proof_script=proof[2], payload=proof[3])
        self.data["findings"] = [item for item in self.data["findings"] if item["id"] != idea] + [finding]
        self.save()
        if finding["state"] == "REPRODUCED":
            return "The verifier reproduced it. Saved as REPRODUCED."
        return f"Saved as a lead. Reason: {finding['reason']}."

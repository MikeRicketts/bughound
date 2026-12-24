"""The hunter's proof tools. The model describes a request; this file writes the script.

The verifier alone decides whether a finding is reproduced. Nothing here can set that.
"""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re

from tools import Tool, ToolError

BUG_TYPES = ("idor", "path_traversal", "ssrf", "sql_injection", "command_injection", "deserialization")
MARK, PATH_MARK, NUMBER_MARK = MARKS = ("{payload}", "{payload_path}", "{payload_number}")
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
if spec["kind"] == "form":
    body = pairs(spec["body"]).encode()
elif spec["kind"] == "json":
    body = json.dumps(fill(spec["body"]), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
connection = http.client.HTTPConnection("app", 8080, timeout=20)
connection.request(spec["method"], target, body=body, headers={{h["name"]: h["value"] for h in spec["headers"]}})
response = connection.getresponse()
print("status", response.status)
print(response.read(60000).decode("utf-8", "replace"))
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


def build(method, route, payload, query=None, form=None, json_body=None, headers=None, status=200):
    """Turn a described request into the script and manifest the verifier freezes."""
    if form is not None and json_body is not None:
        raise ToolError("use form or json_body, not both")
    text = json.dumps([route, query, form, json_body])
    marks = sum(text.count(mark) for mark in MARKS)
    if marks != 1:
        raise ToolError(f"put {MARK} in exactly one place; it appears {marks} times")
    if PATH_MARK in text and PATH_MARK not in route or NUMBER_MARK in text and NUMBER_MARK not in json.dumps(json_body):
        raise ToolError(f"{PATH_MARK} only works in the route, and {NUMBER_MARK} only in json_body")
    headers = [{"name": name, "value": value} for name, value in (headers or {}).items()
               if name.lower() != "content-type"]
    kind = "form" if form is not None else "json" if json_body is not None else "path" if MARK in route or PATH_MARK in route else "query"
    if kind in ("form", "json"):
        if any(mark in route + json.dumps(query or {}) for mark in MARKS):
            raise ToolError(f"with a body, {MARK} must be in the body")
        headers.append({"name": "Content-Type", "value": "application/x-www-form-urlencoded" if kind == "form" else "application/json"})
    body = _entries(form, "form") if kind == "form" else _json_body(json_body) if kind == "json" else ""
    step = {"method": method.upper(), "route": route, "query": _entries(query or {}, "query"), "headers": headers,
            "body": body, "response_status": status}
    spec = {**step, "kind": kind}
    return {"schema": 2, "executor": "python-single-request-v2", "script": SCRIPT.format(spec=json.dumps(spec, ensure_ascii=False)),
            "payload": payload, "manifest": {"steps": [step], "payload_selector": {"step": 0, "kind": kind}}}


class ProofTools:
    def __init__(self, cases, files, folder, target=None, send=verifier, model=None):
        """cases maps each bug type this app can be tested for to its approved case ID."""
        self.cases, self.files, self.folder, self.send, self.model = cases, files, Path(folder), send, model
        self.path = self.folder / "findings.json"
        self.data = {"target": target or {}, "findings": [], "drafts": {}, "finals": 0}
        if self.path.exists():
            self.data = json.loads(self.path.read_text(encoding="utf-8"))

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
        idea = {"type": "string", "description": "Short name for this idea, such as notes-export. Reuse it for every try."}
        return [
            Tool("run_proof", "Send one request to a fresh copy of the app and see its reply. This is a draft and "
                 "never counts as proof.", self.run_proof,
                 {"idea": idea, "bug_type": kind, "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
                  "route": {"type": "string", "description": "Path only, such as /files/{payload}. Use {payload_path} if the value fills several path parts and must keep its slashes"},
                  "payload": words, "query": {"type": "object"}, "form": {"type": "object"},
                  "json_body": {"type": "object"}, "headers": {"type": "object"},
                  "status": {"type": "integer", "description": "The status the app answers with when it works, if not 200"}},
                 ("idea", "bug_type", "method", "route", "payload")),
            Tool("read_logs", "Read the end of what the app printed during your last run_proof for this bug type. "
                 "Useful when the app answers with an error.", self.read_logs, {"bug_type": kind}, ("bug_type",)),
            Tool("record_finding", "Save a finding. If its idea has a working draft, the verifier now tests the last "
                 "one and decides. Otherwise it is saved as a lead.", self.record_finding,
                 {"idea": idea, "bug_type": kind, "title": words, "entry_point": words,
                  "attacker_needs": {"type": "string", "description": "What access the attacker needs first"},
                  "impact": words,
                  "trace": {"type": "array", "description": "The path from input to problem: file, line and the exact code on that line",
                            "items": {"type": "object", "properties": {"file": words, "line": {"type": "integer"}, "code": words},
                                      "required": ["file", "line", "code"]}},
                  "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
                  "missing": {"type": "string", "description": "For a lead: what is still unproven"}, "fix": words},
                 ("idea", "bug_type", "title", "entry_point", "attacker_needs", "impact", "trace", "confidence")),
        ]

    @staticmethod
    def _idea(idea):
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", idea):
            raise ToolError("idea must be a short name in lower case, with letters, digits, - or _")

    def run_proof(self, idea, bug_type, method, route, payload, query=None, form=None, json_body=None, headers=None, status=200):
        self._idea(idea)
        if bug_type not in self.cases:
            raise ToolError(f"this app is not set up to prove {bug_type}; record it as a lead")
        bundle = build(method, route, payload, query, form, json_body, headers, status)
        case, expected = self.cases[bug_type], status
        status, reply = self.send("/freeze", {**bundle, "case_id": case})
        if status != 200:
            raise ToolError(f"the verifier refused this request format: {reply.get('error')} {reply.get('detail', '')}")
        frozen = reply["freeze_id"]
        status, reply = self.send("/run", {"freeze_id": frozen, "case_id": case, "hypothesis_id": idea})
        if status == 429:
            raise ToolError(f"no tries left ({reply.get('error')}); record what you have")
        if status != 200:
            return f"The request failed: {reply.get('error')}\n{str(reply.get('detail', ''))[:4000]}"
        self.data["drafts"][idea] = [bug_type, frozen, bundle["script"], bundle["payload"]]
        self.save()
        seen = re.match(r"status (\d+)\n", reply["output"])
        note = f"The app answered {seen[1]}, not {expected}. Send status={seen[1]} next time, or the final check will fail.\n" \
            if seen and int(seen[1]) != expected else ""
        return f"{note}Try {reply.get('hypothesis_drafts')} of 15 for this idea, {reply.get('hunt_drafts')} of 40 in total.\n{reply['output']}"

    def read_logs(self, bug_type):
        if bug_type not in self.cases:
            raise ToolError(f"this app is not set up to prove {bug_type}")
        status, reply = self.send("/logs", {"case_id": self.cases[bug_type]})
        if status != 200:
            raise ToolError(f"no log right now ({reply.get('error')}); send a new run_proof first")
        state = "" if reply["app_running"] else "The app has stopped.\n"
        return state + ("[start cut]\n" if reply["truncated"] else "") + (reply["log"] or "The app printed nothing.")

    def _check_trace(self, trace):
        if not trace:
            raise ToolError("trace needs at least one step")
        for step in trace:
            if not isinstance(step, dict) or set(step) != {"file", "line", "code"} or type(step["line"]) is not int:
                raise ToolError("each trace step needs file, line and code")
            try:
                lines = (self.files.text(self.files.resolve(str(step["file"]))) or "").splitlines()
            except OSError:
                raise ToolError(f"{step['file']} cannot be read") from None
            if not 1 <= step["line"] <= len(lines) or lines[step["line"] - 1].strip() != str(step["code"]).strip():
                raise ToolError(f"{step['file']}:{step['line']} does not say that; read the file and copy the line exactly")
            step["code"] = lines[step["line"] - 1]

    def record_finding(self, idea, bug_type, title, entry_point, attacker_needs, impact, trace, confidence, missing="", fix=""):
        self._idea(idea)
        if bug_type not in BUG_TYPES:
            raise ToolError(f"bug_type must be one of: {', '.join(BUG_TYPES)}")
        self._check_trace(trace)
        old = next((item for item in self.data["findings"] if item["id"] == idea), None)
        if old and old["state"] == "REPRODUCED":
            raise ToolError("this finding is already reproduced; use a new idea name for a different bug")
        finding = {"id": idea, "type": bug_type, "title": title, "entry_point": entry_point, "attacker_needs": attacker_needs,
                   "impact": impact, "trace": trace, "confidence": confidence, "missing": missing, "fix": fix,
                   "model": self.model, "state": "LEAD", "reason": "NO_WORKING_DRAFT"}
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

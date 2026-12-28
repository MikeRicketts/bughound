"""Write one ordinary request for every address of an app. setup/replay.py then repeats them as somebody else.

A cheap model writes the list, a few addresses at a time. Plain code checks that none was left out and
asks once for what is missing. A request that does not work is not repaired: the replay leaves it out.
"""
from __future__ import annotations

import json
from pathlib import Path
import re

import hunt
from llm import LLMError
import routes
from tools import FileTools

PROMPT = Path(__file__).resolve().parents[1] / "prompts/replay.md"
AT_ONCE = 16  # Addresses in one answer.
MAX_SOURCE = 1_500_000  # Characters of code, about 400,000 tokens. The files that hold the addresses come first.
MAX_STEPS = 999  # The marks have three digits.
ENDINGS_OUTPUT = 12_000  # This answer is short. With more room, the model sometimes went in circles until it ran out.
KINDS = ("route", "handler", "view class")
FIELDS = {"route": int, "method": str, "path": str, "login": str, "json": (dict, list), "form": dict, "files": dict, "headers": dict, "save": dict, "changes": bool, "last": bool, "wait": (int, float), "public": bool}
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
ENDINGS = """That was the last address. Now answer with {"endings": [...], "no_ending": [...]} only.

An ending is something after which a user expects that their old sign-in is worthless: signing out, withdrawing a token, changing the password, resetting it, switching the account off or deleting it. Write one for each that the app offers to an ordinary user, for each kind of sign-in. Include it also when the code shows that the old sign-in goes on working, because that is what the program checks. A changed name or e-mail address is not an ending. In "no_ending" name only what the app has no address for. Each ending has
- "name", such as "sign out, API token".
- "route": the number of the address that ends the sign-in.
- "sign_in": requests that create a new user of its own and sign that user in, saving the sign-in under names such as TOKEN_E. Use a different user in each ending. The password is "Ending-pass-1".
- "still": one request with that sign-in that only works while signed in and shows something of that user.
- "end": the requests that end the sign-in, as that user. If this needs a second sign-in, for example to change the password from another device, do that sign-in here first and save it under other names.

Each request has its own "headers", with the sign-in where it is needed. Do not use _OWNER or _ME here."""


def addresses(snapshot, files, node):
    """What the app answers to. Python code is read from the map. For Node apps the map often has only the last part of an address, and also calls that the app's own pages make, so those come from routes.py."""
    found, code, entries, seen = hunt.entry_points(snapshot)["entry_points"], files.code(), [], set()
    for entry in found:
        key = (entry["method"], entry["path"], entry["file"], entry["line"])
        if entry["file"].endswith(".py") and entry["kind"] in KINDS and entry["path"] and key not in seen and not re.search(r"(^|/)tests?(/|_)", entry["file"]):
            seen.add(key)
            entries.append({**entry, "leads": hunt.handler(code, found, entry)})
    return entries + node.addresses()


def source(files, entries, node, limit=MAX_SOURCE):
    """Every file with an address, and then the files that those lead to, as long as there is room."""
    code, names = files.code(), list(dict.fromkeys(entry["file"] for entry in entries))
    names += node.near([name for name in names if name in node.scripts])
    for entry in entries:
        part = code.at(entry["file"], entry["line"])
        for near in code.leads_to(part) if part else []:
            names += [near.file, *(far.file for far in code.leads_to(near))]
    shown, room = [], limit
    for name in dict.fromkeys(names):
        text = "" if re.search(r"/(migrations|tests?)/", f"/{name}") else files.text(files.root / name) or ""
        if text.strip() and len(text) <= room:
            shown.append(f"=== {name}\n{text}")
            room -= len(text)
    return "\n\n".join(shown)


def parse(text):
    """The JSON object in an answer. ValueError if there is none."""
    answer = json.loads(text[text.index("{"):text.rindex("}") + 1], strict=False)
    if not isinstance(answer, dict):
        raise ValueError("not an object")
    return answer


def usable(step):
    """Only the known fields, or None if the request makes no sense."""
    if not isinstance(step, dict) or not str(step.get("path", "")).startswith("/") or str(step.get("method") or "GET").upper() not in METHODS:
        return None
    kept = {key: step[key] for key, kind in FIELDS.items() if step.get(key) not in (None, "") and isinstance(step[key], kind)}
    return {**kept, "method": str(step.get("method") or "GET").upper()}


def forgotten(entries, steps, skipped):
    """Addresses, with their methods, that have neither a step nor a reason."""
    have = {}
    for step in steps:
        have.setdefault(step.get("route"), set()).add(step["method"])
    for number, entry in enumerate(entries, 1):
        methods = {part for part in re.split(r"[^A-Z]+", (entry["method"] or "ANY").upper()) if part} - {"HEAD", "OPTIONS"}
        left = set() if number in skipped else ({"ANY"} if number not in have else set()) if "ANY" in methods else methods - have.get(number, set())
        if left:
            yield f"{number} ({', '.join(sorted(left))})"


def run(client, snapshot, folder, about, role="requests"):
    """Returns (list, summary). An answer that cannot be used costs its addresses, not the whole list."""
    files = FileTools(snapshot)
    node = routes.of(files)
    entries = addresses(snapshot, files, node)
    lines = [f"{n}. {e['method'] or 'ANY'} {e['path']} ({e['file']}:{e['line']}){e['leads']}" for n, e in enumerate(entries, 1)]
    first = (f"## How the two users were created and signed in\n\n{json.dumps({'steps': about['steps']}, indent=1)}\n\nNames that exist from the start: {', '.join(about['names'])}\n\nKinds of sign-in that are ready: {json.dumps(about['logins'])}\n\n## About this copy\n\n{about['notes']}\n\n"
             f"## The code\n\n{source(files, entries, node)}\n\n## All addresses\n\n" + "\n".join(lines) + "\n\n")
    messages = [{"role": "system", "content": PROMPT.read_text(encoding="utf-8")}]
    listing = {"logins": dict(about["logins"]), "steps": [], "endings": [], "no_ending": [], "skipped": {}, "addresses": [{key: e[key] for key in ("method", "path", "file", "line", "code")} for e in entries]}
    replies, error = 0, None if entries else "No address was found. This step knows Python apps and the most common ways in which Node apps define theirs"
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    settings = client.config["roles"][role]

    def ask(words, output=settings["max_output"], tries=1):
        """The answer as an object, or None if there was no usable one. Then the question is taken back."""
        nonlocal replies
        messages.append({"role": "user", "content": (first if len(messages) == 1 else "") + words})
        client.config["roles"][role] = {**settings, "max_output": min(output, settings["max_output"])}
        for _ in range(tries):
            replies += 1
            reply = client.chat(role, messages)
            with (folder / "replies.jsonl").open("a", encoding="utf-8") as log:
                log.write(json.dumps({"asked": words, **reply}, ensure_ascii=False) + "\n")
            text = reply["message"].get("content") or ""
            try:
                answer = parse(text)
            except ValueError:
                continue
            messages.append({"role": "assistant", "content": text})
            return answer
        messages.pop()
        return None

    def add(answer):
        answer = answer or {}
        logins = answer.get("logins")
        listing["logins"].update({name: headers for name, headers in logins.items() if isinstance(headers, dict) and name not in about["logins"]} if isinstance(logins, dict) else {})
        for step in answer.get("steps") if isinstance(answer.get("steps"), list) else []:
            if isinstance(step, dict) and "skip" in step:
                if isinstance(step.get("route"), int):
                    listing["skipped"][step["route"]] = str(step["skip"])[:200]
            elif step := usable(step):
                listing["steps"].append(step)
    try:
        parts = [(start, min(len(entries), start + AT_ONCE)) for start in range(0, len(entries), AT_ONCE)]
        while parts:
            start, end = parts.pop(0)
            answer = ask(f"Now write the steps for the addresses {start + 1} to {end}.")
            if answer is None and end - start > 4:  # It ran out of room. A smaller question goes better than the same one again.
                parts[:0] = [(start, (start + end) // 2), ((start + end) // 2, end)]
            add(answer)
        if left := list(forgotten(entries, listing["steps"], listing["skipped"])):
            add(ask("You wrote no step and gave no reason for these: " + "; ".join(left) + ". Write the missing steps, or skip them with a reason.", tries=2))
        if listing["steps"]:
            answer = ask(ENDINGS, ENDINGS_OUTPUT, tries=2) or {}
            listing["endings"], listing["no_ending"] = ([item for item in answer.get(key) or [] if isinstance(item, kind)] if isinstance(answer.get(key), list) else [] for key, kind in (("endings", dict), ("no_ending", str)))
    except LLMError as problem:  # What is written already can still be used.
        error = str(problem)
    listing["forgotten"] = list(forgotten(entries, listing["steps"], listing["skipped"]))
    listing["steps"] = sorted(listing["steps"], key=lambda step: bool(step.get("last")))[:MAX_STEPS]
    return listing, {"finished": error is None, "stopped": "finished" if error is None else "model error", "error": error, "turns": replies, "usd": round(client.ledger.spent(), 6), "model": settings["model"]}

"""Find text patterns that a short, crafted text can keep busy for a very long time.

Plain code, no model. Every constant pattern in the Python files is tried on texts that fit its own
repeats and then fail at the end. This says nothing about who can send such a text: a reader checks that.
JavaScript is not covered, because its patterns would need its own engine.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
from re import _constants as names, _parser as parser
import signal
import time
import warnings

# How the pattern is used decides how slow it can get. A compiled one is tried like match.
CALLS = {"match": "match", "fullmatch": "fullmatch", "compile": "match", "search": "search", "findall": "search", "finditer": "search", "sub": "search", "subn": "search", "split": "search"}
VALIDATORS = {"Regexp": "match", "RegexValidator": "search", "RegexField": "search"}  # WTForms, marshmallow and Django.
LETTERS = "a0 ._-"
ENDS = ("!", "\n!", "\x00")
LENGTHS = (30, 60, 200, 5000)  # Many harmless patterns are slow for a longer text.
TOO_SLOW, PER_PATTERN, IN_ALL = 1.0, 6.0, 90.0  # Seconds of work.
MAX_PATTERN, MAX_BYTES = 2000, 2 * 1024 * 1024


class _Slow(Exception):
    pass


def _fits(kind, value, letter):
    if kind is names.LITERAL:
        return ord(letter) == value
    if kind is names.NOT_LITERAL:
        return ord(letter) != value
    if kind is names.ANY:
        return letter != "\n"
    if kind is names.RANGE:
        return value[0] <= ord(letter) <= value[1]
    if kind is names.CATEGORY:
        found = {"DIGIT": letter.isdigit(), "SPACE": letter.isspace(), "WORD": letter.isalnum() or letter == "_"}
        name = str(value).removeprefix("CATEGORY_")
        return not found.get(name[4:], True) if name.startswith("NOT_") else found.get(name, False)
    if kind is names.IN:
        negated = value[0][0] is names.NEGATE
        return negated != any(_fits(part, item, letter) for part, item in value[negated:])
    return False


def _sample(items):
    """A short text that these parts of a pattern match, as far as that is easy to say."""
    text = ""
    for kind, value in items:
        if kind is names.LITERAL:
            text += chr(value)
        elif kind in (names.MAX_REPEAT, names.MIN_REPEAT):
            text += _sample(value[2]) * min(value[0], 50)
        elif kind is names.SUBPATTERN:
            text += _sample(value[3])
        elif kind is names.BRANCH:
            text += _sample(value[1][0])
        else:
            text += next((letter for letter in LETTERS + "/@<\"'=\t,:;&(" if _fits(kind, value, letter)), "")
    return text


def _repeats(items, before=""):
    """(text that leads to it, text for one round) for every repeat without a small limit, also inside others."""
    for kind, value in items:
        if kind in (names.MAX_REPEAT, names.MIN_REPEAT):
            if value[1] > 20:
                rounds = [_sample(value[2])]
                if len(value[2]) == 1:  # The part after it may take the same letters.
                    rounds += [letter for letter in LETTERS if _fits(*value[2][0], letter)]
                yield from ((before, one) for one in dict.fromkeys(rounds) if one)
            yield from _repeats(value[2], before)
        elif kind is names.SUBPATTERN:
            yield from _repeats(value[3], before)
        elif kind is names.BRANCH:
            for branch in value[1]:
                yield from _repeats(branch, before)
        before += _sample([(kind, value)])


def _stop(*_):
    raise _Slow


def slow_text(pattern, how="match", flags=0):
    """A text that keeps the pattern busy for over a second, as (length, how it looks), or None. Main thread only."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            run, tries = getattr(re.compile(pattern, flags), how), list(dict.fromkeys(_repeats(parser.parse(pattern, flags))))
    except (re.error, OverflowError, RecursionError, ValueError):
        return None
    before, began = signal.signal(signal.SIGPROF, _stop), time.process_time()
    try:
        for length in LENGTHS:
            for lead, one in tries:
                for end in ENDS:
                    if time.process_time() - began > PER_PATTERN:
                        return None
                    text = lead + one * max(1, (length - len(lead)) // len(one)) + end
                    try:
                        signal.setitimer(signal.ITIMER_PROF, TOO_SLOW)
                        run(text)
                        signal.setitimer(signal.ITIMER_PROF, 0)
                    except _Slow:
                        return len(text), f"{lead + one * 3}...{end}"
                    finally:
                        signal.setitimer(signal.ITIMER_PROF, 0)
    finally:
        signal.signal(signal.SIGPROF, before)
    return None


def patterns(source):
    """(line, pattern, how it is used, flags) for every constant pattern in one Python file."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(source)
    fixed = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            fixed.update({target.id: node.value for target in node.targets if isinstance(target, ast.Name)})
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id if isinstance(node.func, ast.Name) else ""
        module = isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id in ("re", "regex")
        how = CALLS.get(name) if module else VALIDATORS.get(name)
        given = {item.arg: item.value for item in node.keywords}
        value = node.args[0] if node.args else given.get("pattern", given.get("regex"))
        value = fixed.get(value.id) if isinstance(value, ast.Name) else value
        if how and isinstance(value, ast.Constant) and isinstance(value.value, str):
            place = {"compile": 1, "match": 2, "fullmatch": 2, "search": 2, "findall": 2, "finditer": 2}.get(name) if module else None
            wanted = given.get("flags") or (node.args[place] if place and len(node.args) > place else None)
            flags = sum({getattr(re, part.attr, 0) for part in ast.walk(wanted) if isinstance(part, ast.Attribute)}) if wanted else 0
            yield value.lineno, value.value, how, int(flags)


def find(snapshot):
    """Slow patterns in the Python files of a copy, in the form of entry points, so that a reader has to answer for each."""
    snapshot, found, tried, began = Path(snapshot), [], {}, time.process_time()
    excluded, root = set(json.loads((snapshot / "snapshot.json").read_text(encoding="utf-8"))["excluded_from_search"]), snapshot / "source"
    for path in sorted(p for p in root.rglob("*.py") if p.is_file() and not p.is_symlink()):
        name = path.relative_to(root).as_posix()
        if name in excluded or path.stat().st_size > MAX_BYTES:
            continue
        source = path.read_text(encoding="utf-8", errors="replace")
        try:
            listed = sorted(set(patterns(source)))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        for line, pattern, how, flags in listed:
            key = (pattern, how, flags)
            if key not in tried:
                tried[key] = slow_text(*key) if len(pattern) <= MAX_PATTERN and time.process_time() - began < IN_ALL else None
            if tried[key]:
                length, text = tried[key]
                found.append({"file": name, "line": line, "kind": "slow pattern", "method": "", "handler": "",
                              "path": f"takes over a second for {length} characters like {json.dumps(text[:80])}", "code": source.split("\n")[line - 1].strip()[:200]})
    return found


def share(areas, found):
    """Give each slow pattern to the area that has its file, or else to one with a file close by."""
    def close(area, name):
        parts = name.split("/")
        return max(sum(1 for _ in _same(parts, other.split("/"))) for other in area["files"])
    for item in found:
        inside = [area for area in areas if item["file"] in area["files"] and (area.get("lines") or [0, item["line"]])[0] <= item["line"] <= (area.get("lines") or [0, item["line"]])[1]]
        if best := inside or sorted(areas, key=lambda area: -close(area, item["file"])):
            best[0].setdefault("slow", []).append(item)
    return areas


def _same(one, other):
    for left, right in zip(one, other):
        if left != right:
            return
        yield left

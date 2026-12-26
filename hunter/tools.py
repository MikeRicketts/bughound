"""Read-only file tools for the agent. Nothing outside the snapshot can be reached."""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
from typing import Callable

MAX_ENTRIES = 300
MAX_MATCHES = 100
MAX_MATCHES_PER_FILE = 8
MAX_LINE = 400
MAX_READ_LINES = 600
MAX_READ_BYTES = 30_000
SEARCH_SECONDS = 20
MAX_PARTS = 8  # Functions opened in one call.
MAX_SAME_NAMES = 3
MAX_LINKS = 10
MAX_RECORDS = 4
LONG = 80  # Lines. A longer class is shown without the code of its methods.
SKIP_FROM = 6  # Lines the model already has are left out when there are at least this many together.
PAGES = (".html", ".htm", ".jinja", ".jinja2", ".j2", ".txt", ".xml")
TYPES = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "array": list, "object": dict}


class ToolError(Exception):
    """The request cannot be done. The text is shown to the model."""


@dataclass
class Tool:
    name: str
    description: str
    run: Callable[..., str]
    properties: dict = field(default_factory=dict)
    required: tuple = ()
    forget: Callable[[], None] = None  # Called when the model no longer has earlier answers.

    def schema(self):
        return {"type": "function", "function": {
            "name": self.name, "description": self.description,
            "parameters": {"type": "object", "properties": self.properties,
                           "required": list(self.required), "additionalProperties": False}}}

    def call(self, arguments):
        """Check the model's JSON against the schema, then run the tool."""
        try:
            values = json.loads(arguments) if isinstance(arguments, str) else arguments
        except ValueError:
            raise ToolError("the arguments are not valid JSON") from None
        if not isinstance(values, dict):
            raise ToolError("the arguments must be a JSON object")
        unknown, missing = set(values) - set(self.properties), set(self.required) - set(values)
        if unknown or missing:
            raise ToolError("wrong arguments: " + ", ".join(
                [f"unknown {name[:40]!r}" for name in sorted(unknown)] + [f"missing {name!r}" for name in sorted(missing)]))
        for name, value in values.items():
            kind = self.properties[name].get("type")
            if kind and (not isinstance(value, TYPES[kind]) or isinstance(value, bool) != (kind == "boolean")):
                raise ToolError(f"{name} must be of type {kind}")
        return self.run(**values)


def shorten(line):
    line = line.rstrip("\r\n")
    return line if len(line) <= MAX_LINE else f"{line[:MAX_LINE]} [line cut, {len(line)} characters]"


class FileTools:
    def __init__(self, snapshot):
        """snapshot is a folder made by snapshot.py, holding source/ and snapshot.json."""
        snapshot = Path(snapshot)
        self.root = (snapshot / "source").resolve(strict=True)
        details = json.loads((snapshot / "snapshot.json").read_text(encoding="utf-8"))
        self.excluded = details["excluded_from_search"]
        self.had, self.skipped, self._code = {}, set(), None

    def forget(self):
        """The model lost its earlier answers, or this is a new conversation."""
        self.had, self.skipped = {}, set()

    def code(self):
        """The map of the Python code, made once."""
        if self._code is None:
            from calls import Code  # Not at the top: the search runs this file on its own.
            texts, pages, skip = {}, [], set(self.excluded)
            for base, _, names in os.walk(self.root, followlinks=False):
                for name in names:
                    file = Path(base, name)
                    if file.is_symlink() or not file.is_file() or self.name(file) in skip:
                        continue
                    if name.endswith(".py"):
                        texts[self.name(file)] = self.text(file) or ""
                    elif name.endswith(PAGES):
                        pages.append(self.name(file))
            self._code = Code(texts, pages)
        return self._code

    def tools(self):
        path = {"type": "string", "description": "Path inside the app, such as src/server.js"}
        return [
            Tool("list_files", "List one folder. Folders end with a slash.", self.list_files,
                 {"path": {"type": "string", "description": "Folder inside the app. Leave out for the top folder."}}),
            Tool("search", "Search the source with a Python regular expression, line by line. Tests, vendored code "
                 "and build output are left out unless you name one of those files.", self.search,
                 {"pattern": {"type": "string"},
                  "path": {"type": "string", "description": "File or folder to search. Leave out for everything."},
                  "ignore_case": {"type": "boolean"}}, ("pattern",)),
            Tool("read_file", f"Read part of a file with line numbers, up to {MAX_READ_LINES} lines at a time.",
                 self.read_file, {"path": path, "start": {"type": "integer", "description": "First line, from 1"},
                                  "end": {"type": "integer", "description": "Last line"}}, ("path",), self.forget),
            Tool("outline", "List the functions, classes and top-level names of a Python file, with their lines.", self.outline, {"path": path}, ("path",)),
            Tool("read_function", f"Open up to {MAX_PARTS} Python functions or classes at once. Under each one: what it leads to, what uses it, "
                 "and which other functions use the same saved data.", self.read_function,
                 {"names": {"type": "array", "items": {"type": "string"},
                            "description": "Such as save_note, Note.save, app/notes.py:save_note, or app/notes.py:40 for the function around line 40"}}, ("names",)),
        ]

    def resolve(self, path):
        pure = PurePosixPath(path)
        if "\0" in path or pure.is_absolute() or ".." in pure.parts:
            raise ToolError("the path must stay inside the app")
        try:
            real = (self.root / pure).resolve(strict=True)
        except (OSError, RuntimeError):
            raise ToolError(f"no such file or folder: {path[:200]}") from None
        # The snapshot has no links, so a different real path means something is wrong.
        if real != self.root / pure:
            raise ToolError("links are not followed")
        return real

    def name(self, path):
        return path.relative_to(self.root).as_posix()

    @staticmethod
    def text(path):
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(handle, "rb") as source:
            if not stat.S_ISREG(os.fstat(handle).st_mode):
                raise ToolError("not a regular file")
            data = source.read()
        return None if b"\0" in data[:8192] else data.decode("utf-8", "replace")

    def list_files(self, path="."):
        folder = self.resolve(path or ".")
        if not folder.is_dir():
            raise ToolError("not a folder; use read_file")
        entries = sorted(os.scandir(folder), key=lambda entry: entry.name)
        lines = [entry.name + "/" if entry.is_dir(follow_symlinks=False)
                 else f"{entry.name}  {entry.stat(follow_symlinks=False).st_size} bytes" for entry in entries[:MAX_ENTRIES]]
        if len(entries) > MAX_ENTRIES:
            lines.append(f"[{len(entries) - MAX_ENTRIES} more entries not shown]")
        return "\n".join(lines) or "[empty folder]"

    def read_file(self, path, start=1, end=None):
        file = self.resolve(path)
        if not file.is_file():
            raise ToolError("not a file; use list_files")
        text = self.text(file)
        if text is None:
            raise ToolError("this is a binary file")
        lines = text.split("\n")
        if lines[-1] == "":
            lines.pop()
        end = min(len(lines), end if end is not None else start + MAX_READ_LINES - 1, start + MAX_READ_LINES - 1)
        if not lines:
            return "[empty file]"
        if start < 1 or start > len(lines) or end < start:
            raise ToolError(f"choose lines between 1 and {len(lines)}")
        shown, last = self.numbered(self.name(file), lines, start, end, MAX_READ_BYTES)
        return "\n".join([*shown, f"[lines {start} to {last} of {len(lines)}]"])

    def numbered(self, name, lines, start, end, room, leave_out=()):
        """Lines with their numbers, and the last one that fitted.

        Lines from an earlier answer are named instead of sent again. Whoever asks a second time gets them.
        """
        had, key = self.had.setdefault(name, set()), (name, start, end)
        again, shown, size, number, skipped = key in self.skipped, [], 0, start, False
        while number <= end:
            if number in leave_out:
                number += 1
                continue
            run = number
            while not again and run <= end and run in had and run not in leave_out:
                run += 1
            if run - number >= SKIP_FROM:
                shown.append(f"[lines {number} to {run - 1}: in an earlier answer, look there. If you cannot find them, ask for exactly this again]")
                number, skipped = run, True
                continue
            line = f"{number}: {shorten(lines[number - 1])}"
            size += len(line.encode("utf-8")) + 1
            if size > room:
                break
            shown.append(line)
            had.add(number)
            number += 1
        (self.skipped.add if skipped else self.skipped.discard)(key)
        return shown, number - 1

    def outline(self, path):
        file = self.resolve(path)
        name, code = self.name(file), self.code()
        if not code.inside.get(name):
            raise ToolError("there is no outline for this file; use read_file")
        lines, out = self.text(file).split("\n"), []
        for part in code.inside[name]:
            if part.kind == "value":
                out.append(f"{part.line}: {lines[part.line - 1].strip()[:120]}")
                continue
            marks = " ".join(line.strip() for line in lines[part.start - 1:part.line - 1])[:200]
            out.append(f"{part.start}-{part.end}: {part.kind} {part.name}" + (f"  {marks}" if marks else ""))
        return "\n".join(out)

    def read_function(self, names):
        if not 1 <= len(names) <= MAX_PARTS or not all(isinstance(name, str) and name.strip() for name in names):
            raise ToolError(f"give 1 to {MAX_PARTS} names")
        code, out, room = self.code(), [], MAX_READ_BYTES
        for name in dict.fromkeys(name.strip().removesuffix("()")[:300] for name in names):
            found = code.find(name)
            if not found:
                out.append(f"== {name[:120]}\n[not in the Python code of this app. Use search]")
            elif len(found) > MAX_SAME_NAMES:
                out.append(f"== {name[:120]}\n[{len(found)} places have this name. Ask for one of them: " + ", ".join(f"{p.file}:{p.name}" for p in found[:15]) + "]")
            else:
                line = int(name.rpartition(":")[2]) if name.rpartition(":")[2].isdigit() else None
                for part in found:
                    text = self.part(part, line, room)
                    room -= len(text.encode("utf-8"))
                    out.append(text)
        return "\n\n".join(out)

    def part(self, part, line, room):
        code, lines = self.code(), self.text(self.root / part.file).split("\n")
        start, end, inner, near = part.start, part.end, (), None
        if end - start >= LONG and part.kind == "value" and line:  # Such as a long list of addresses.
            start, end = near = max(start, line - 15), min(end, line + 15)
        elif end - start >= LONG and part.kind == "class":
            inner = {n for p in code.inside[part.file] if p.kind == "function" and p.name.startswith(part.name + ".") for n in range(p.line + 1, p.end + 1)}
        head = f"== {part.file}:{part.name} (lines {start} to {end})"
        if room < 2_000:
            return head + "\n[the answer was full. Ask for this one again]"
        shown, last = self.numbered(part.file, lines, start, end, room - 1_500, inner)
        if last < end:
            shown.append(f"[cut. Use read_file from line {last + 1}]")
        if inner:
            shown.append("[the code inside its methods is left out. Ask for them by name]")
        return "\n".join([head, *shown, *self.links(part, near)])

    def links(self, part, near=None):
        code = self.code()

        def listed(parts, word=""):
            parts = [p for p in parts if p is not part]
            names = ", ".join(f"{p.name} ({'' if p.file == part.file else p.file + ':'}{p.line})" for p in parts[:MAX_LINKS])
            return names + (f" and {len(parts) - MAX_LINKS} more{word}" if len(parts) > MAX_LINKS else "")

        out = []
        if leads := code.leads_to(part, near):
            out.append("leads to: " + listed(leads))
        if pages := code.shows(part):
            out.append("shows: " + ", ".join(pages))
        if users := code.used_by(part):
            out.append("used by: " + listed(users))
        if part.kind == "function":
            for record, others in list(code.same_data(part).items())[:MAX_RECORDS]:
                if others:
                    out.append(f"also use {record}: " + listed(others))
        return ["--", *out] if out else []

    def search(self, pattern, path=".", ignore_case=False):
        target = self.resolve(path or ".")
        if not pattern or len(pattern) > 500:
            raise ToolError("the pattern must have 1 to 500 characters")
        try:
            re.compile(pattern)
        except (re.error, OverflowError, RecursionError) as error:
            raise ToolError(f"bad regular expression: {error}") from None
        # Some patterns never finish, so the search runs in a process that can be stopped.
        request = json.dumps({"root": str(self.root), "path": self.name(target), "pattern": pattern,
                              "ignore_case": ignore_case, "excluded": list(self.excluded)})
        try:
            done = subprocess.run([sys.executable, "-I", __file__], input=request, capture_output=True,
                                  text=True, encoding="utf-8", timeout=SEARCH_SECONDS)
        except subprocess.TimeoutExpired:
            raise ToolError("the search took too long; use a simpler pattern or a smaller folder") from None
        if done.returncode:
            raise ToolError("the search failed; use a simpler pattern")
        return re.sub(r"(?m)^([^\n:]+\.py):(\d+): ", self.where, done.stdout)

    def where(self, match):
        """Say which function a hit is in, so that it can be opened by name."""
        part = self.code().at(match[1], int(match[2]))
        return f"{match[1]}:{match[2]} in {part.name}: " if part and part.kind != "value" else match[0]


def search_files(root, path, pattern, ignore_case, excluded):
    root, excluded = Path(root), set(excluded)
    expression = re.compile(pattern, re.IGNORECASE if ignore_case else 0)
    target = root / path
    if target.is_file():
        files = [target]
    else:
        files, left_out = [], 0
        for base, folders, names in os.walk(target, followlinks=False):
            folders.sort()
            for name in sorted(names):
                file = Path(base, name)
                if file.is_symlink():
                    continue
                if file.relative_to(root).as_posix() in excluded:
                    left_out += 1
                else:
                    files.append(file)
        if left_out:
            print(f"[{left_out} test, vendored, build or example files were not searched]")
    shown = 0
    for file in files:
        text = FileTools.text(file)
        if text is None:
            continue
        name, here = file.relative_to(root).as_posix(), 0
        for number, line in enumerate(text.split("\n"), 1):
            if not expression.search(line):
                continue
            here += 1
            if here > MAX_MATCHES_PER_FILE:
                continue
            if shown == MAX_MATCHES:
                print(f"[stopped at {MAX_MATCHES} matches; search a smaller folder or use a narrower pattern]")
                return
            print(f"{name}:{number}: {shorten(line)}")
            shown += 1
        if here > MAX_MATCHES_PER_FILE:
            print(f"{name}: [{here - MAX_MATCHES_PER_FILE} more matches in this file]")
    if not shown:
        print("[no matches]")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    search_files(**json.load(sys.stdin))

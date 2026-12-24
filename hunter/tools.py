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
                                  "end": {"type": "integer", "description": "Last line"}}, ("path",)),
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
        shown, size, last = [], 0, start - 1
        for number in range(start, end + 1):
            line = f"{number}: {shorten(lines[number - 1])}"
            size += len(line.encode("utf-8")) + 1
            if size > MAX_READ_BYTES:
                break
            shown.append(line)
            last = number
        shown.append(f"[lines {start} to {last} of {len(lines)}]")
        return "\n".join(shown)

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
        return done.stdout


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

"""Make a clean, link-free copy of one commit (or plain folder) and describe it."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
from urllib.parse import urlsplit, urlunsplit

MAX_FILES = 100_000
MAX_BYTES = 512 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024
# The agent can still open these by name; they are only left out of search.
EXCLUDED_FOLDERS = {
    "test": "tests", "tests": "tests", "__tests__": "tests", "spec": "tests", "e2e": "tests",
    "vendor": "vendored", "node_modules": "vendored", "third_party": "vendored", "bower_components": "vendored",
    "dist": "build output", "build": "build output", "out": "build output", ".next": "build output",
    "example": "examples", "examples": "examples", "samples": "examples", "demo": "examples",
}
EXCLUDED_NAMES = re.compile(r"(\.min\.(js|css)|\.map|\.lock|-lock\.(json|yaml))$|(^test_.*|_test)\.py$|\.(test|spec)\.[cm]?[jt]sx?$")
DOCS = "separate-docs"  # Not from the app's repo: its documentation, if that has a repo of its own.
GUIDES = (".md", ".mdx", ".rst", ".adoc")
NO_DOCS = re.compile(r"(?i)(^|/)(i18n|locales?|translations?|versioned_docs|blog|node_modules|\.[^/]+)/")  # The same again in other languages, or about old versions.
MAX_DOCS, MAX_DOCS_BYTES = 1000, 10 * 1024 * 1024
ANSWER_FILES = re.compile(r"^(change(s|log)|history|news|releases?|release[-_]?notes|security)(\.(md|markdown|rst|txt|adoc|html))?$", re.I)
ANSWER_IDS = re.compile(rb"CVE-\d{4}-\d{4,}|GHSA(-[0-9a-z]{4}){3}", re.I)


class SnapshotError(Exception):
    pass


def excluded_from_search(path):
    parts = PurePosixPath(path).parts
    for part in parts[:-1]:
        if part.lower() in EXCLUDED_FOLDERS:
            return EXCLUDED_FOLDERS[part.lower()]
    return "generated or test file" if EXCLUDED_NAMES.search(parts[-1]) else None


def _git(repo, *arguments, **options):
    # The repo is untrusted: use no hooks, pager, replacement objects or network.
    environment = {"PATH": os.environ.get("PATH", ""), "HOME": "/nonexistent", "LC_ALL": "C",
                   "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
                   "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0"}
    command = ["git", "--no-pager", "--no-replace-objects", "-c", f"safe.directory={Path(repo).resolve()}",
               "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
               "-C", str(repo), *arguments]
    done = subprocess.run(command, env=environment, capture_output=True, timeout=120, **options)
    if done.returncode:
        raise SnapshotError(f"git {arguments[0]} failed: {done.stderr.decode('utf-8', 'replace')[:300]}")
    return done.stdout


def _clean_url(url):
    parts = urlsplit(url)
    if parts.scheme and parts.hostname:  # Never record a password or token from the URL.
        host = parts.hostname + (f":{parts.port}" if parts.port else "")
        return urlunsplit((parts.scheme, host, parts.path, "", ""))
    return url


def _git_files(repo, commit, skipped, wanted=lambda path: True):
    """Read blobs directly, so export-ignore rules and filters cannot hide or change files."""
    listing = []
    for entry in _git(repo, "ls-tree", "-r", "-z", "-l", "--full-tree", commit).split(b"\0"):
        if not entry:
            continue
        details, name = entry.split(b"\t", 1)
        mode, _, blob, size = details.split()
        try:
            path = name.decode("utf-8")
        except UnicodeDecodeError:
            skipped.append({"path": repr(name), "why": "name is not UTF-8"})
            continue
        if not wanted(path):
            continue
        if mode not in (b"100644", b"100755"):
            skipped.append({"path": path, "why": "link" if mode == b"120000" else "submodule"})
        elif int(size) > MAX_FILE_BYTES:
            skipped.append({"path": path, "why": "file too large"})
        else:
            listing.append((path, blob, int(size)))
    if len(listing) > MAX_FILES or sum(size for _, _, size in listing) > MAX_BYTES:
        raise SnapshotError("the repo is over the size limits")
    for start in range(0, len(listing), 500):
        batch = listing[start:start + 500]
        output = _git(repo, "cat-file", "--batch", input=b"\n".join(blob for _, blob, _ in batch) + b"\n")
        position = 0
        for path, _, size in batch:
            position = output.index(b"\n", position) + 1
            yield path, output[position:position + size]
            position += size + 1


def _folder_files(root, skipped):
    root, count, total = Path(root), 0, 0
    for base, folders, names in os.walk(root, followlinks=False):
        folders[:] = sorted(f for f in folders if f != ".git")
        for name in [f for f in folders if Path(base, f).is_symlink()] + sorted(names):
            path = Path(base, name)
            relative = path.relative_to(root).as_posix()
            details = path.lstat()
            if not stat.S_ISREG(details.st_mode):
                skipped.append({"path": relative, "why": "link or special file"})
                continue
            if details.st_size > MAX_FILE_BYTES:
                skipped.append({"path": relative, "why": "file too large"})
                continue
            count, total = count + 1, total + details.st_size
            if count > MAX_FILES or total > MAX_BYTES:
                raise SnapshotError("the folder is over the size limits")
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
                yield relative, handle.read(MAX_FILE_BYTES + 1)


def create(source, destination, commit=None, benchmark=False):
    """Copy to destination/source and write destination/snapshot.json."""
    source, destination = Path(source), Path(destination)
    if not source.is_dir():
        raise SnapshotError("the source folder does not exist")
    if destination.exists():
        raise SnapshotError("the destination already exists")
    skipped, removed, scrubbed, excluded = [], [], [], {}
    repo_url = None
    if (source / ".git").exists() or commit:
        commit = _git(source, "rev-parse", "--verify", "--end-of-options", f"{commit or 'HEAD'}^{{commit}}").decode().strip()
        try:
            repo_url = _clean_url(_git(source, "remote", "get-url", "origin").decode().strip())
        except SnapshotError:
            pass
        files = _git_files(source, commit, skipped)
    else:
        files = _folder_files(source, skipped)
    target = destination / "source"
    target.mkdir(parents=True)
    hashes, total = {}, 0
    try:
        for path, data in files:
            parts = PurePosixPath(path).parts
            if not parts or path.startswith("/") or any(p in ("..", ".git") for p in parts):
                raise SnapshotError(f"unsafe path in source: {path!r}")
            if benchmark:
                if ANSWER_FILES.match(parts[-1]):
                    removed.append(path)
                    continue
                cleaned = ANSWER_IDS.sub(b"[removed]", data)
                if cleaned != data:
                    scrubbed.append(path)
                    data = cleaned
            output = target / path
            output.parent.mkdir(parents=True, exist_ok=True)
            with open(output, "xb") as handle:
                handle.write(data)
            output.chmod(0o644)
            hashes[path] = hashlib.sha256(data).hexdigest()
            total += len(data)
            why = excluded_from_search(path)
            if why:
                excluded[path] = why
        details = {
            "repo": repo_url, "commit": commit, "benchmark": benchmark, "files": len(hashes), "bytes": total,
            "sha256": hashlib.sha256(json.dumps(sorted(hashes.items())).encode()).hexdigest(),
            "skipped": skipped, "removed": removed, "scrubbed": scrubbed, "excluded_from_search": excluded,
        }
        (destination / "snapshot.json").write_text(json.dumps(details, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except BaseException:
        shutil.rmtree(destination, ignore_errors=True)
        raise
    return details


def add_docs(snapshot, repo):
    """Put the texts of a separate documentation repo next to the code of a snapshot. Returns what snapshot.json says about them."""
    place, details = Path(snapshot) / "source" / DOCS, json.loads((Path(snapshot) / "snapshot.json").read_text(encoding="utf-8"))
    if place.exists():
        raise SnapshotError(f"there is a folder {DOCS} already")
    commit = _git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    texts = list(_git_files(repo, commit, [], lambda path: path.lower().endswith(GUIDES) and not NO_DOCS.search(path)))
    if len(texts) > MAX_DOCS or sum(len(data) for _, data in texts) > MAX_DOCS_BYTES:
        raise SnapshotError("the documentation is over the size limits")
    try:
        for path, data in texts:
            if path.startswith("/") or any(part in ("..", ".git") for part in PurePosixPath(path).parts):
                raise SnapshotError(f"unsafe path in source: {path!r}")
            output = place / path
            output.parent.mkdir(parents=True, exist_ok=True)
            with open(output, "xb") as handle:
                handle.write(data)
            output.chmod(0o644)
        details["docs"] = {"repo": _clean_url(_git(repo, "remote", "get-url", "origin").decode().strip()), "commit": commit, "files": len(texts)}
        (Path(snapshot) / "snapshot.json").write_text(json.dumps(details, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except BaseException:
        shutil.rmtree(place, ignore_errors=True)
        raise
    return details["docs"]

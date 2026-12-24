#!/usr/bin/env python3
"""Bounded Yarn-v1 production-lock validation using only the standard library."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

INTEGRITY = re.compile(r"sha512-[A-Za-z0-9+/]+={0,2}\Z")
NPM_ALIAS = re.compile(r"npm:(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+@[a-z0-9^~*<>=| .x-]+\Z", re.IGNORECASE)
SELECTOR_PARTS = ("dependencies", "devDependencies", "optionalDependencies", "resolutions")
UNSUPPORTED_INSTALL_SECTIONS = {"workspaces", "overrides", "pnpm", "linkDependencies", "portalDependencies", "installConfig"}


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key}")
        result[key] = value
    return result


def validate_range(value):
    if not isinstance(value, str) or not value:
        raise ValueError("non-version dependency selector")
    if NPM_ALIAS.fullmatch(value):
        return
    if re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", value):
        raise ValueError("non-version dependency selector")


def quoted_value(line, field):
    match = re.fullmatch(rf"  {field} \"([^\"]+)\"", line)
    if not match:
        raise ValueError(f"malformed {field}")
    return match.group(1)


def selectors(header):
    try:
        values = next(csv.reader([header], delimiter=",", quotechar='"', skipinitialspace=True))
    except csv.Error as error:
        raise ValueError("malformed lock selector") from error
    if not values or any(not value or value.strip() != value for value in values):
        raise ValueError("malformed lock selector")
    return values


def validate_lock(package_path, lock_path):
    package_bytes = Path(package_path).read_bytes()
    lock_bytes = Path(lock_path).read_bytes()
    if len(package_bytes) > 1024 * 1024 or len(lock_bytes) > 16 * 1024 * 1024:
        raise ValueError("package metadata exceeds limits")
    package = json.loads(package_bytes, object_pairs_hook=no_duplicates)
    if not isinstance(package, dict) or UNSUPPORTED_INSTALL_SECTIONS & set(package):
        raise ValueError("invalid or unsupported package metadata")
    scripts = package.get("scripts", {})
    if not isinstance(scripts, dict) or not isinstance(scripts.get("start"), str) or {"prestart", "poststart"} & set(scripts):
        raise ValueError("unsafe or missing start script")

    entries = []
    current = None
    nested = None
    for line in lock_bytes.decode("utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if not line[0].isspace():
            if not line.endswith(":"):
                raise ValueError("malformed lock entry")
            current = {"header": line[:-1], "fields": {}, "sections": set(), "required": set()}
            nested = None
            entries.append(current)
            continue
        if current is None:
            raise ValueError("lock field before first entry")
        if line.startswith("    "):
            if nested is None:
                raise ValueError("nested selector outside dependency map")
            match = re.fullmatch(r"    (\"[^\"]+\"|\S+) \"([^\"]+)\"", line)
            if not match:
                raise ValueError("malformed nested selector")
            name = match.group(1).strip('"')
            version_range = match.group(2)
            validate_range(version_range)
            selector = f"{name}@{version_range}"
            if selector in current["required"]:
                raise ValueError("duplicate nested selector")
            current["required"].add(selector)
            continue
        match = re.fullmatch(r"  ([A-Za-z]+)(?::)?(?: .*)?", line)
        if not match:
            raise ValueError("malformed lock field")
        field = match.group(1)
        if field in ("dependencies", "optionalDependencies"):
            if line != f"  {field}:" or field in current["sections"]:
                raise ValueError(f"duplicate or malformed {field}")
            current["sections"].add(field)
            nested = field
            continue
        nested = None
        if field not in ("version", "resolved", "integrity"):
            raise ValueError(f"unknown lock field {field}")
        if field in current["fields"]:
            raise ValueError(f"duplicate lock field {field}")
        if field == "integrity":
            match = re.fullmatch(r"  integrity ([^\s]+)", line)
            if not match:
                raise ValueError("malformed integrity")
            current["fields"][field] = match.group(1)
        else:
            current["fields"][field] = quoted_value(line, field)
    if not entries:
        raise ValueError("empty lockfile")

    locked = set()
    for entry in entries:
        fields = entry["fields"]
        if set(fields) != {"version", "resolved", "integrity"}:
            raise ValueError("missing lock metadata")
        resolved = urlsplit(fields["resolved"])
        if resolved.scheme != "https" or resolved.netloc != "registry.yarnpkg.com" or not resolved.path.endswith(".tgz"):
            raise ValueError("unapproved lock tarball")
        if not resolved.fragment or not INTEGRITY.fullmatch(fields["integrity"]):
            raise ValueError("missing lock integrity")
        entry_selectors = selectors(entry["header"])
        if any(value in locked for value in entry_selectors):
            raise ValueError("duplicate lock selector")
        locked.update(entry_selectors)

    required = set()
    for entry in entries:
        required.update(entry["required"])
    for section in SELECTOR_PARTS:
        values = package.get(section, {})
        if not isinstance(values, dict):
            raise ValueError(f"invalid {section}")
        for name, version_range in values.items():
            if not isinstance(name, str) or not name:
                raise ValueError(f"invalid {section} selector")
            validate_range(version_range)
            required.add(f"{name}@{version_range}")
    peers = package.get("peerDependencies", {})
    if not isinstance(peers, dict):
        raise ValueError("invalid peerDependencies")
    for name, version_range in peers.items():
        if not isinstance(name, str) or not name:
            raise ValueError("invalid peer selector")
        validate_range(version_range)
    for section in ("bundledDependencies", "bundleDependencies"):
        values = package.get(section, [])
        if not isinstance(values, list) or any(not isinstance(name, str) or not name for name in values):
            raise ValueError(f"invalid {section}")
        for name in values:
            if not any(value.startswith(f"{name}@") for value in locked):
                raise ValueError(f"missing bundled selector {name}")
    missing = sorted(required - locked)
    if missing:
        raise ValueError(f"missing package selector: {missing[0]}")
    return {"entries": len(entries), "tarballs": len(entries), "sha256": hashlib.sha256(lock_bytes).hexdigest()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("package")
    parser.add_argument("lock")
    args = parser.parse_args()
    print(json.dumps(validate_lock(args.package, args.lock), sort_keys=True))


if __name__ == "__main__":
    main()

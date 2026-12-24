#!/usr/bin/env python3
"""Hash and optionally copy a regular-file tree without following links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tarfile

MAX_FILES = 200_000
MAX_BYTES = 1024 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024


def scan_tree(source, destination=None, max_files=MAX_FILES, max_bytes=MAX_BYTES):
    source = Path(source)
    if source.is_symlink() or not source.is_dir():
        raise ValueError("source directory is missing, not a directory, or a symlink")
    if destination is not None:
        destination = Path(destination)
        if destination.exists() or destination.is_symlink():
            raise ValueError("destination already exists")
        destination.mkdir(parents=True)
        destination.chmod(0o755)
    manifest = hashlib.sha256()
    files = 0
    total = 0

    def walk_error(error):
        raise error

    try:
        for base, directories, filenames in os.walk(source, topdown=True, onerror=walk_error, followlinks=False):
            directories.sort()
            filenames.sort()
            for name in directories + filenames:
                path = Path(base, name)
                mode = path.lstat().st_mode
                relative = path.relative_to(source)
                if ".git" in relative.parts or stat.S_ISLNK(mode) or not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                    raise ValueError(f"unsupported source entry: {relative}")
                if destination is not None and stat.S_ISDIR(mode):
                    copied_directory = destination / relative
                    copied_directory.mkdir()
                    copied_directory.chmod(0o755)
            for name in filenames:
                path = Path(base, name)
                relative = path.relative_to(source)
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                descriptor = os.open(path, flags)
                with os.fdopen(descriptor, "rb") as handle:
                    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                        raise ValueError(f"unsupported source entry: {relative}")
                    data = handle.read(MAX_FILE_BYTES + 1)
                    if len(data) > MAX_FILE_BYTES or handle.read(1):
                        raise ValueError(f"source file exceeds limit: {relative}")
                files += 1
                total += len(data)
                if files > max_files or total > max_bytes:
                    raise ValueError("source tree exceeds limits")
                encoded = relative.as_posix().encode("utf-8")
                manifest.update(len(encoded).to_bytes(4, "big"))
                manifest.update(encoded)
                manifest.update(len(data).to_bytes(8, "big"))
                manifest.update(hashlib.sha256(data).digest())
                if destination is not None:
                    copied_path = destination / relative
                    copied_path.write_bytes(data)
                    copied_path.chmod(0o644)
    except Exception:
        if destination is not None:
            shutil.rmtree(destination, ignore_errors=True)
        raise
    result = {"files": files, "bytes": total, "sha256": manifest.hexdigest()}
    if destination is not None:
        copied = scan_tree(destination, max_files=max_files, max_bytes=max_bytes)
        if copied != result:
            raise ValueError("copied source hash mismatch")
    return result


def create_snapshot(source, destination):
    return scan_tree(source, destination, max_files=100_000, max_bytes=512 * 1024 * 1024)


def extract_stream(stream, destination, max_files=MAX_FILES):
    """Extract only bounded node_modules regular files/directories."""
    destination = Path(destination)
    if destination.is_symlink() or not destination.is_dir():
        raise ValueError("extraction destination is not a directory")
    output_root = destination / "node_modules"
    if output_root.is_symlink():
        raise ValueError("extraction root is a symlink")
    seen = set()
    total = 0
    try:
        with tarfile.open(fileobj=stream, mode="r|") as archive:
            for member in archive:
                path = Path(member.name)
                if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != "node_modules":
                    raise ValueError("archive path is outside node_modules")
                relative = path.as_posix()
                if relative in seen:
                    raise ValueError("duplicate archive path")
                seen.add(relative)
                if len(seen) > max_files:
                    raise ValueError("archive exceeds entry limit")
                target = destination / path
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    target.chmod(0o755)
                    continue
                if not member.isreg() or member.size > MAX_FILE_BYTES:
                    raise ValueError("archive contains a link, special file, or oversized file")
                total += member.size
                if total > MAX_BYTES:
                    raise ValueError("archive exceeds byte limit")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.parent.chmod(0o755)
                source = archive.extractfile(member)
                if source is None:
                    raise ValueError("missing archive file content")
                with source, target.open("xb") as output:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        output.write(chunk)
                target.chmod(0o644)
    except Exception:
        shutil.rmtree(output_root, ignore_errors=True)
        raise


def main():
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="action", required=True)
    copy_parser = subparsers.add_parser("copy")
    copy_parser.add_argument("source")
    copy_parser.add_argument("destination")
    hash_parser = subparsers.add_parser("hash")
    hash_parser.add_argument("source")
    extract_parser = subparsers.add_parser("extract")
    extract_parser.add_argument("destination")
    args = parser.parse_args()
    if args.action == "extract":
        extract_stream(sys.stdin.buffer, args.destination)
        result = scan_tree(args.destination)
    else:
        result = create_snapshot(args.source, args.destination) if args.action == "copy" else scan_tree(args.source)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()

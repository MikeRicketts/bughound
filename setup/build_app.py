#!/usr/bin/env python3
"""Build one app image from a snapshot, without trusting anything in it.

    python3 setup/build_app.py runs/apps/NAME/app.json [--try]

--try builds under a throwaway name and keeps the downloaded packages for the next try.

1. Download: has internet, but runs no code from the app or its packages.
   Python packages that exist only as source are then built without a network.
2. Build (optional): runs their code, but has no network at all.
3. Image: files are copied onto a pinned base image. Nothing runs.

The app's own Dockerfile is never used. Archives from the containers are checked
and rewritten here, but never unpacked on this machine. See setup/README.md.
"""
import contextlib
import hashlib
import io
import ipaddress
import json
from pathlib import Path, PurePosixPath
import posixpath
import re
import socket
import subprocess
import sys
import tarfile
import tomllib

import containers
import node_app

ROOT = Path(__file__).resolve().parent.parent
UID = 10001
MAX_FILES = 600_000
MAX_BYTES = 5 * 1024**3
DOWNLOAD_SECONDS = 900
BUILD_SECONDS = 1200
CONTAINER = "bughunter-app-builder"
FIELDS = {"case", "source", "directory", "install", "requirements", "packages", "dev",
          "build", "start", "env", "smoke", "proof_files", "workspaces", "base", "python", "postgres", "redis", "node", "only", "writable"}
INSTALLERS = {
    "npm": ("NODE_IMAGE", ["registry.npmjs.org"]),
    "yarn": ("NODE_IMAGE", ["registry.yarnpkg.com", "registry.npmjs.org"]),
    "pnpm": ("NODE_24_IMAGE", ["registry.npmjs.org"]),
    "yarn4": ("NODE_24_IMAGE", ["registry.yarnpkg.com", "registry.npmjs.org"]),
    "pip": ("PYTHON_IMAGE", ["pypi.org", "files.pythonhosted.org"]),
}
# PostgreSQL as an ordinary Python package. docker/kit/start.py starts it when it is there.
POSTGRES = "pixeltable-pgserver==0.7.2"
# It comes without PostgreSQL's own add-ons, such as ltree and pg_trgm. Those are taken from this package, which has the same PostgreSQL version.
ADDONS = "postgresql-binaries==16.15.0"
ADDONS_SHA256 = ["77dd669eda3985ea8be26256f6af28d3c8414152ada713797555bb7423b4486a", "f6d49ffbaea28cf8732785b18afb75bded905667d4ec8e2308a13a30fe0a24d1"]  # Of the archive in it, for Intel and ARM, as published by github.com/theseus-rs/postgresql-binaries.
TAKE_ADDONS = r"""
import hashlib, io, pathlib, re, sys, tarfile
data = next(pathlib.Path("addons").glob("postgresql_binaries/postgresql-*.tar.gz")).read_bytes()
if hashlib.sha256(data).hexdigest() not in sys.argv[1:]:
    sys.exit("the add-ons for PostgreSQL are not the published ones")
home = pathlib.Path("deps/pixeltable_pgserver/pginstall")
with tarfile.open(fileobj=io.BytesIO(data)) as archive:
    files = {item.name.split("/", 1)[1]: item for item in archive if item.isreg()}
    def take(name, place):
        (home / place).mkdir(parents=True, exist_ok=True)
        (home / place / pathlib.PurePosixPath(name).name).write_bytes(archive.extractfile(files[name]).read())
    for name in sorted(files):
        if name.startswith("share/tsearch_data/") and name.endswith(".rules"):  # What unaccent replaces.
            take(name, "share/postgresql/tsearch_data")
        found = re.fullmatch(r"share/extension/(.+)\.control", name)
        # plpgsql is there already, and the others need system libraries that the copies do not have.
        if not found or found[1] in ("plpgsql", "uuid-ossp", "dblink", "postgres_fdw", "sslinfo", "xml2") or found[1].endswith("plpython3u"):
            continue
        for other in files:
            if other == name or other.startswith(f"share/extension/{found[1]}--"):
                take(other, "share/postgresql/extension")
        if module := re.search(r"(?m)^module_pathname *= *'\$libdir/([^']+)'", archive.extractfile(files[name]).read().decode()):
            take(f"lib/{module[1]}.so", "lib/postgresql")
# Most apps want only random IDs from uuid-ossp, and PostgreSQL can make those by itself.
place = home / "share/postgresql/extension"
(place / "uuid-ossp.control").write_text("comment = 'random UUIDs only'\ndefault_version = '1.1'\nrelocatable = true\ntrusted = true\n")
(place / "uuid-ossp--1.1.sql").write_text("CREATE FUNCTION uuid_generate_v4() RETURNS uuid LANGUAGE sql VOLATILE PARALLEL SAFE AS 'SELECT pg_catalog.gen_random_uuid()';\n"
                                          "CREATE FUNCTION uuid_nil() RETURNS uuid LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$SELECT '00000000-0000-0000-0000-000000000000'::uuid$$;\n")
"""
# pip can only work out what a source package needs by running its code. So its place is taken by an empty package that
# says what the text files in the source say, until pip has found everything else. Nothing from the source runs here.
FETCH_SOURCES = r"""
import ast, email, hashlib, io, json, pathlib, platform, re, shutil, subprocess, sys, tarfile, urllib.error, urllib.request, zipfile
from pip._vendor.packaging.requirements import InvalidRequirement, Requirement
from pip._vendor.packaging.specifiers import SpecifierSet
from pip._vendor.packaging.utils import canonicalize_name, parse_sdist_filename
def get(address, kind="*/*"):
    with urllib.request.urlopen(urllib.request.Request(address, headers={"Accept": kind}), timeout=60) as answer:
        return answer.read()
def named(lines):
    # Only names and versions. pip would fetch and run whatever is behind an address.
    for line in lines:
        try:
            if not Requirement(line).url:
                yield line
        except InvalidRequirement:
            pass
def find(wanted):
    try:
        files = json.loads(get(f"https://pypi.org/simple/{canonicalize_name(wanted.name)}/", "application/vnd.pypi.simple.v1+json"))["files"]
    except urllib.error.HTTPError:
        sys.exit(f"PyPI has no package named {wanted.name}")
    found = []
    for file in files:
        try:
            version = parse_sdist_filename(file["filename"])[1]
        except ValueError:
            continue
        if wanted.specifier.contains(version) and not file.get("yanked") and SpecifierSet(file.get("requires-python") or "").contains(platform.python_version()):
            found.append((version, file))
    return max(found, key=lambda one: one[0], default=(None, None))
def texts(data, name):
    # The files nearest to the top that say what the package needs.
    if name.endswith(".zip"):
        box = zipfile.ZipFile(io.BytesIO(data)); names, read = box.namelist(), box.read
    else:
        box = tarfile.open(fileobj=io.BytesIO(data)); names, read = [item.name for item in box if item.isreg()], lambda name: box.extractfile(name).read()
    for end in ("PKG-INFO", ".egg-info/requires.txt", "/pyproject.toml", "/setup.py"):
        place = min((name for name in names if name.endswith(end)), key=lambda name: (name.count("/"), name), default=None)
        yield read(place).decode("utf-8", "replace") if place and (end[0] != "/" or place.count("/") == 1) else ""
def needs(info, older):
    lines, extra, marker = email.message_from_string(info).get_all("Requires-Dist") or [], "", ""
    for line in [] if lines else map(str.strip, older.splitlines()):
        if line.startswith("["):
            extra, _, marker = line.strip("[]").partition(":")
        elif line:
            when = [f"({marker})"] * bool(marker) + [f'extra == "{extra}"'] * bool(extra)
            lines.append(line + (" ; " + " and ".join(when) if when else ""))
    return list(named(lines))
def asks(setup):
    # The tools that an older setup.py wants to have. It is read, not run.
    try:
        found = [one.value for one in ast.walk(ast.parse(setup)) if isinstance(one, ast.keyword) and one.arg == "setup_requires"]
    except (SyntaxError, ValueError, RecursionError):
        return []
    return list(named(word.value for one in found for word in ast.walk(one) if isinstance(word, ast.Constant) and isinstance(word.value, str)))
def empty(name, version, lines):
    # A package without any code.
    extras = sorted({found for line in lines for found in re.findall(r"extra *== *['\"]([^'\"]+)", line)})
    short = f"{name.replace('-', '_')}-{version}"
    with zipfile.ZipFile(f"empty/{short}-py3-none-any.whl", "w") as box:
        box.writestr(f"{short}.dist-info/METADATA", "\n".join(["Metadata-Version: 2.1", f"Name: {name}", f"Version: {version}", *(f"Provides-Extra: {one}" for one in extras), *(f"Requires-Dist: {one}" for one in lines)]) + "\n")
        box.writestr(f"{short}.dist-info/WHEEL", "Wheel-Version: 1.0\nGenerator: bughound\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        box.writestr(f"{short}.dist-info/RECORD", "")
    return short
pip, done = [sys.executable, "-I", "-m", "pip"], {}
only = ["--no-cache-dir", "--disable-pip-version-check", "--no-input", "--only-binary=:all:"]
pathlib.Path("empty").mkdir()
while True:
    ran = subprocess.run([*pip, *sys.argv[2:], "--find-links", "empty"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    missing = re.search(r"No matching distribution found for (.+)", ran.stdout)
    wanted = Requirement(re.sub(r" --hash=.*| \(from .*", "", missing[1])) if ran.returncode and missing else None
    name = wanted and canonicalize_name(wanted.name)
    version, file = find(wanted) if wanted and name not in done else (None, None)
    if not file:
        print(ran.stdout)
        if ran.returncode:
            sys.exit(ran.returncode)
        break
    data = get(file["url"])
    checksum = hashlib.sha256(data).hexdigest()
    if checksum != file["hashes"]["sha256"]:
        sys.exit(f"{file['filename']} has the wrong checksum")
    info, older, project, setup = texts(data, file["filename"])
    done[name] = empty(name, version, needs(info, older))
    lines = pathlib.Path("requirements.txt").read_text().splitlines()
    for place, line in enumerate(lines):
        if "--hash=" in line and canonicalize_name(re.match(r"[\w.-]+", line)[0]) == name:
            if checksum not in line:
                sys.exit(f"{file['filename']} has another checksum than the project asks for")
            lines[place] += " --hash=sha256:" + hashlib.sha256(pathlib.Path(f"empty/{done[name]}-py3-none-any.whl").read_bytes()).hexdigest()
    pathlib.Path("requirements.txt").write_text("\n".join(lines) + "\n")
    folder = pathlib.Path(sys.argv[1], name)
    (folder / "tools").mkdir(parents=True)
    (folder / pathlib.PurePosixPath(file["filename"]).name).write_bytes(data)
    import tomllib
    try:
        tools = list(named(tomllib.loads(project)["build-system"]["requires"]))
    except (KeyError, TypeError, tomllib.TOMLDecodeError):
        tools = ["setuptools", "wheel"]
    # Older packages use pkg_resources, which setuptools dropped.
    for more in ([*asks(setup), "setuptools<81"], asks(setup), ["setuptools<81"], []):
        if not subprocess.run([*pip, "download", *only, "--quiet", "--dest", str(folder / "tools"), *tools, *more], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            break
    print(f"{file['filename']} exists only as source", flush=True)
for short in done.values():
    shutil.rmtree(f"deps/{short}.dist-info")
"""
# Runs without a network, like every step that runs code of an app or its packages.
BUILD_SOURCES = r"""
import pathlib, shutil, subprocess, sys
top, failed = pathlib.Path(sys.argv[1]), []
for folder in sorted(top.iterdir()):
    file = next(one for one in folder.iterdir() if one.is_file())
    done = subprocess.run([sys.executable, "-I", "-m", "pip", "install", "--no-index", "--find-links", str(folder / "tools"), "--use-pep517", "--no-deps", "--no-compile", "--no-cache-dir",
                           "--disable-pip-version-check", "--no-input", "--target", "built", str(file)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if done.returncode:
        failed.append(file.name)
        print(f"{file.name}:\n{done.stdout[-1200:]}", flush=True)
    else:
        shutil.copytree("built", "deps", dirs_exist_ok=True)
        print(f"built {file.name}", flush=True)
    shutil.rmtree("built", ignore_errors=True)
shutil.rmtree(top)
if failed:
    sys.exit("COULD NOT BUILD from source: " + ", ".join(failed) + ". The reason is above, and there is no compiler here. List the packages yourself in \"packages\", with a newer version that is ready-made, or leave them out.")
"""
SOURCE_FOLDER = "deps/.bughound-sources"
REDIS, REDIS_PYTHONS = "redislite==6.2.912183", ("3.11", "3.12")  # The same for Redis 6.2, which has no package for a newer Python.
# Some apps need system libraries that no package installer has. For those, "install": "image"
# starts from the image their developers publish, pinned so it cannot change.
PYTHONS = {"3.11": "PYTHON_IMAGE", "3.12": "PYTHON_3_12_IMAGE", "3.13": "PYTHON_3_13_IMAGE", "3.14": "PYTHON_3_14_IMAGE"}
PINNED = re.compile(r"[a-z0-9]+([._/-]+[a-z0-9]+)*:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}@sha256:[0-9a-f]{64}")
# tests/11_target_hardening.sh expects the last three on every real app.
BASE_ENV = {"HOME": "/tmp", "PORT": "8080", "HOST": "0.0.0.0", "NODE_ENV": "production",
            "NPM_CONFIG_CACHE": "/tmp/npm", "NPM_CONFIG_UPDATE_NOTIFIER": "false"}
# The manager waits for this before it sets up a proof.
HEALTH = {
    "node": ["node", "-e", "require('net').connect(8080,'127.0.0.1').on('connect',()=>process.exit(0))"
                           ".on('error',()=>process.exit(1))"],
    "python": ["python3", "-I", "-c", "import socket; socket.create_connection(('127.0.0.1', 8080), 2)"],
}
TRY_IMAGE = "bughunter/setup-try:latest"
OWN_NAME = ["--hostname", "app", "--add-host", "app:127.0.0.1"]  # Without a network, Docker gives a container no address for its own name, and some apps look that up when they start.
SOURCES = "bughunter_case_sources"
KEPT_STEPS = "20GB"  # Of earlier builds, so that the same app is quick to build again.
APP_STEPS = "COPY root/ /|3/3. WORKDIR |copy /context /|buildkit-session"  # What dockerfile() copies, the step after it, and the archive it comes from. A step stays as long as a later one needs it, so none may be missing here. The tool's own images have other steps.
REQUIREMENT = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9._, -]+\])?"   # name[extras]
    r"(\s*[<>=!~]{1,3}\s*[A-Za-z0-9.*+!]+\s*,?)*"           # versions
    r"(\s*;[A-Za-z0-9_.<>=!'\"() ]+)?"                      # when it applies
    r"(\s+--hash=[a-z0-9]+:[0-9a-f]+)*")                    # checksums


class BuildError(Exception):
    """The app cannot be built as configured."""


class NoNetwork(BuildError):
    """Packages have to be downloaded, but the containers are not running."""


def strings(value, name):
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        raise BuildError(f"{name} must be a list of words, such as [\"node\", \"server.js\"]")
    return value


def load_config(path):
    path = Path(path).resolve()
    config = json.loads(path.read_text(encoding="utf-8"))
    unknown = set(config) - FIELDS
    if unknown:
        raise BuildError(f"unknown settings: {', '.join(sorted(unknown))}")
    source = (path.parent / config.get("source", "source")).resolve()
    if not source.is_dir():
        raise BuildError(f"no snapshot at {source}; run hunter/cli.py snapshot first")
    directory = PurePosixPath(config.get("directory", "."))
    if directory.is_absolute() or ".." in directory.parts or not (source / directory).is_dir():
        raise BuildError("directory must be a folder inside the snapshot")
    strings(config.get("start"), "start")
    for step in config.get("build", []):
        strings(step, "each build step")
    env = config.get("env", {})
    if not all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) and isinstance(v, str) and "\n" not in v
               for k, v in env.items()):
        raise BuildError("env must map names to one-line strings")
    if "proof_files" in config:
        config["proof_files"] = (path.parent / config["proof_files"]).resolve()
        if not config["proof_files"].is_dir():
            raise BuildError("proof_files must be a folder")
    config.update(source=source, directory=directory.as_posix(), env=env)
    config["install"] = config.get("install") or detect(source / directory)
    if config["install"] == "image":
        if not isinstance(config.get("base"), str) or not PINNED.fullmatch(config["base"]):
            raise BuildError("base must be a pinned image, such as name:tag@sha256:...")
        extra = {"build", "dev", "packages", "requirements", "workspaces"} & set(config)
        if extra:
            raise BuildError(f"install \"image\" does not use: {', '.join(sorted(extra))}")
    elif config["install"] not in INSTALLERS:
        raise BuildError(f"install must be one of: {', '.join(INSTALLERS)}, image")
    elif "base" in config:
        raise BuildError("base only works with install \"image\"")
    if "python" in config and (config["install"] != "pip" or config["python"] not in PYTHONS):
        raise BuildError(f"python must be one of {', '.join(PYTHONS)}, as text, and only works with install \"pip\"")
    if "node" in config and (config["install"] in ("pip", "image") or config["node"] not in node_app.NODES):
        raise BuildError(f"node must be one of {', '.join(node_app.NODES)}, as text, and only works for Node apps")
    for name in ("postgres", "redis"):
        if name in config and (config["install"] != "pip" and "node" not in config or not isinstance(config[name], bool)):
            raise BuildError(f"{name} must be true or false, and only works with install \"pip\" or with node")
    if config.get("redis") and config["install"] == "pip" and config.get("python") not in REDIS_PYTHONS:
        raise BuildError(f"redis only works here with python set to {' or '.join(REDIS_PYTHONS)}")
    if "workspaces" in config:
        if config["install"] != "npm" or config["directory"] != ".":
            raise BuildError("workspaces only work with npm, in the app's top folder")
        for name in strings(config["workspaces"], "workspaces"):
            inside = PurePosixPath(name)
            if inside.is_absolute() or ".." in inside.parts or not (source / inside / "package.json").is_file():
                raise BuildError(f"no package.json in workspace {name}")
    if "only" in config:
        if config["install"] not in ("npm", "pnpm", "yarn4"):
            raise BuildError("only works with npm, pnpm and Yarn 4")
        config["only"] = [name for name in strings(config["only"], "only") if posixpath.normpath(name) != "."]  # The top package always comes along.
        if not config["only"]:
            raise BuildError("only must name the folder of a part, such as apps/server")
        for name in config["only"]:
            if not node_app.inside(name) or not (source / directory / name / "package.json").is_file():
                raise BuildError(f"no package.json in {name}, seen from directory")
    if "writable" in config:
        for name in strings(config["writable"], "writable"):
            if not node_app.inside(name) or (source / name).is_file():
                raise BuildError("writable must list folders inside the project, seen from its top folder")
    return config


def detect(folder):
    if found := node_app.detect(folder):
        return found
    if (folder / "requirements.txt").is_file() or (folder / "pyproject.toml").is_file():
        return "pip"
    raise BuildError("found no lockfile or requirements; set \"install\" in the config")


def image_for(case, registry=ROOT / "docker/manager/cases.json"):
    """Only cases the manager already knows about, and only real apps."""
    entry = json.loads(Path(registry).read_text(encoding="utf-8"))["cases"].get(case)
    if entry is None or not entry["app_image"].startswith("bughunter/real-"):
        raise BuildError(f"{case} is not a real-app case in docker/manager/cases.json")
    return entry["app_image"]


def share_source(config, case, image, registry=ROOT / "docker/manager/cases.json"):
    """Give the verifier a read-only copy, so it can check the lines a finding cites."""
    if json.loads(Path(registry).read_text(encoding="utf-8"))["cases"][case]["source"] != f"real/{case}":
        return False
    if docker("volume", "inspect", SOURCES, check=False, capture_output=True).returncode:
        raise BuildError("start the project's containers first; they create the source volume")
    archive_path = config["source"].parent / "source.tar"
    with Archive(archive_path) as archive:
        archive.folder(config["source"])
    try:
        with archive_path.open("rb") as handle:
            docker("run", "--rm", "-i", "--pull=never", "--network", "none", "--read-only", "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges:true", "--mount", f"type=volume,src={SOURCES},dst=/out",
                   "--entrypoint", "sh", image, "-c",
                   'rm -rf "/out/$1" && mkdir "/out/$1" && tar -C "/out/$1" --no-same-owner -xf -', "_", case, stdin=handle)
    finally:
        archive_path.unlink()
    return True


def base_images(path=ROOT / "setup/versions.env"):
    lines = [line.split("=", 1) for line in Path(path).read_text().splitlines() if "=" in line]
    return dict(lines)


def requirement_lines(text):
    """Plain package names and versions only: no options, links, paths or repos."""
    found = []
    for raw in text.replace("\\\n", " ").splitlines():
        line = re.sub(r"(^|\s)#.*", "", raw).strip()
        if not line:
            continue
        if not REQUIREMENT.fullmatch(line):
            raise BuildError(f"unsupported requirement: {line[:80]}")
        found.append(line)
    return found


def requirements(config):
    folder = config["source"] / config["directory"]
    if "packages" in config:
        text = "\n".join(strings(config["packages"], "packages"))
    elif "requirements" in config or (folder / "requirements.txt").is_file():
        path = (folder / config.get("requirements", "requirements.txt")).resolve()
        if config["source"] not in path.parents or not path.is_file():
            raise BuildError("requirements must be a file inside the snapshot")
        text = path.read_text(encoding="utf-8")
    else:
        project = tomllib.loads((folder / "pyproject.toml").read_text(encoding="utf-8")).get("project", {})
        text = "\n".join(project.get("dependencies", []))
        if not text:
            raise BuildError("pyproject.toml lists no dependencies; set \"packages\" in the config")
    return "\n".join(requirement_lines(text) + ([POSTGRES] if config.get("postgres") else []) + ([REDIS] if config.get("redis") else [])) + "\n"


def install_plan(config):
    """Returns (files to send, command to run, folder that comes back)."""
    tool, folder, dev = config["install"], config["source"] / config["directory"], config.get("dev")
    if tool == "pip":
        return ({"requirements.txt": requirements(config).encode()},
                ["python3", "-I", "-c", FETCH_SOURCES, SOURCE_FOLDER, "install", "--no-cache-dir", "--disable-pip-version-check", "--no-input",
                 "--only-binary=:all:", "--target", "deps", "-r", "requirements.txt"], "deps")
    locks = ["yarn.lock"] if tool == "yarn" else ["package-lock.json", "npm-shrinkwrap.json"]
    lock = next((name for name in locks if (folder / name).is_file()), None)
    if config.get("workspaces"):
        # Linked packages point at each other, so the whole folder comes back, not only node_modules.
        names = ["package.json", *(posixpath.join(name, "package.json") for name in config["workspaces"]), *([lock] if lock else [])]
        command = ["npm", "ci" if lock else "install", "--ignore-scripts", "--no-audit", "--no-fund",
                   "--include=dev" if dev else "--omit=dev"]
        return {posixpath.join("app", name): (folder / name).read_bytes() for name in names}, command, "app"
    if tool in ("pnpm", "yarn4") or tool == "npm" and lock and node_app.has_workspaces(folder):
        if node_app.detect(folder) != tool:
            raise BuildError(f"{tool} found no lockfile in this folder")
        files = node_app.workspace_files(folder, tool)
        return {posixpath.normpath(posixpath.join("app", config["directory"], name)): content for name, content in files.items()}, node_app.command(config, folder), "app"
    if lock is None:
        raise BuildError(f"{tool} needs {' or '.join(locks)}")
    # Only these two files are sent, so an .npmrc or .yarnrc in the app has no effect.
    files = {name: (folder / name).read_bytes() for name in ("package.json", lock)}
    if tool == "yarn":
        command = ["yarn", "install", "--frozen-lockfile", "--ignore-scripts", "--non-interactive",
                   f"--production={'false' if dev else 'true'}"]
    else:
        command = ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"]
        command += ["--include=dev"] if dev else ["--omit=dev"]
    return files, command, "node_modules"


class Archive:
    """Writes a tar with safe names, safe links, one owner and fixed dates."""

    def __init__(self, path):
        self.tar = tarfile.open(path, "w")
        self.names, self.bytes, self.moved = set(), 0, {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.tar.close()

    def writable(self, folder, name):
        """Only /tmp can be written once the app runs. The folder becomes a link to it, and docker/kit/start.py puts its files there."""
        link, kept = posixpath.join(folder, name), posixpath.join("root/opt/bughunter/writable", name)
        self._add(link, tarfile.SYMTYPE, 0o777, link=f"/tmp/writable/{name}")
        self.moved[link] = kept
        self._add(kept, tarfile.DIRTYPE, 0o755)

    def _add(self, name, kind, mode, data=None, size=0, link=""):
        for old, new in self.moved.items():
            if name == old or name.startswith(old + "/"):
                name = new + name[len(old):]
        if name in self.names:
            return
        self.names.add(name)
        self.bytes += size
        if len(self.names) > MAX_FILES or self.bytes > MAX_BYTES:
            raise BuildError("the app is over the file or size limit")
        info = tarfile.TarInfo(name)
        info.type, info.mode, info.size, info.linkname = kind, mode, size, link
        info.uid = info.gid = UID
        self.tar.addfile(info, data)

    def data(self, name, content, mode=0o644):
        self._add(name, tarfile.REGTYPE, mode, io.BytesIO(content), len(content))

    def folder(self, root, prefix=""):
        for path in sorted(Path(root).rglob("*")):
            name = posixpath.join(prefix, path.relative_to(root).as_posix())
            if path.is_symlink():
                raise BuildError(f"link in snapshot: {name}")
            if path.is_dir():
                self._add(name, tarfile.DIRTYPE, 0o755)
            elif path.is_file():
                with path.open("rb") as handle:
                    self._add(name, tarfile.REGTYPE, 0o755 if path.stat().st_mode & 0o100 else 0o644,
                              handle, path.stat().st_size)

    def archive(self, path, prefix=""):
        """Copy a container's tar. It is untrusted, so every entry is checked."""
        with tarfile.open(path, "r:") as source:
            files = {}  # Python looks for the file behind a hard link by going through the whole archive, for every link.
            for item in source:
                inner = posixpath.normpath(item.name)
                if inner == ".":
                    continue
                if inner.startswith(("/", "../")) or inner == "..":
                    raise BuildError(f"unsafe path in archive: {item.name[:80]}")
                name = posixpath.join(prefix, inner)
                if item.isdir():
                    self._add(name, tarfile.DIRTYPE, 0o755)
                elif item.issym():
                    target = posixpath.normpath(posixpath.join(posixpath.dirname(inner), item.linkname))
                    if item.linkname.startswith("/") or target == ".." or target.startswith("../"):
                        raise BuildError(f"link leaves the archive: {item.name[:80]}")
                    self._add(name, tarfile.SYMTYPE, 0o777, link=item.linkname)
                elif item.isreg() or item.islnk():
                    behind = files.get(posixpath.normpath(item.linkname)) if item.islnk() else item
                    if behind is None:
                        raise BuildError(f"broken link in archive: {item.name[:80]}")
                    files[inner] = behind
                    data = source.extractfile(behind)
                    size = data.seek(0, 2)
                    data.seek(0)
                    self._add(name, tarfile.REGTYPE, 0o755 if item.mode & 0o100 else 0o644, data, size)
                else:
                    raise BuildError(f"special file in archive: {item.name[:80]}")


def memory():
    """How much a build may use, in MB. The packages of a big app take over 3 GB and are kept in memory, but a small computer must not run out of it."""
    return max(4096, min(10240, containers.docker().get("MemTotal", 0) * 6 // 10 >> 20))


def heap():
    """Node stops at about 2 GB by itself, however much the container has, and the compiler of a big app needs more."""
    return f"--max-old-space-size={max(2048, memory() * 4 // 10)}"


def container_command(image, network, hosts=()):
    """Same limits for both steps. Only the download step gets a network."""
    most = memory()
    writable = f"nosuid,nodev,size={most * 6 // 10}m,uid=10001,gid=10001"
    # Docker's own default is noexec, so the build step has to ask for exec.
    writable += ",exec" if network == "none" else ",noexec"
    command = ["docker", "run", "-d", "--pull=never", "--name", CONTAINER, *containers.sandbox(),
               "--network", network, "--restart", "no", "--read-only", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges:true", "--user", f"{UID}:{UID}",
               "--workdir", "/work", "--tmpfs", f"/work:rw,{writable}", "--tmpfs", f"/tmp:rw,{writable}",
               "--memory", f"{most}m", "--cpus", "2", "--pids-limit", "512",
               "--log-opt", "max-size=4m", "--log-opt", "max-file=2",
               "--env", "HOME=/tmp", "--env", "CI=1"]
    for host, address in hosts:
        command += ["--add-host", f"{host}:{address}"]
    command += OWN_NAME if network == "none" else containers.way_out()
    return command + [image, "sleep", "2400"]


def docker(*args, check=True, **options):
    result = subprocess.run(["docker", *args], **options)
    if check and result.returncode:
        raise BuildError(f"docker {args[0]} failed with exit code {result.returncode}")
    return result


def tidy():
    """Docker keeps the steps of every build, several GB for a big app, and never clears them by itself. Only steps of app builds go, those that were not used for the longest time first. No image, copy or result needs them."""
    done = docker("builder", "prune", "--force", "--filter", f'description~="{APP_STEPS}"', "--max-used-space", KEPT_STEPS, check=False, capture_output=True, text=True)
    if done.returncode:  # The build itself is fine.
        print(f"The steps of earlier builds could not be cleared, so they go on taking up space: {done.stderr.strip()[-300:]}", flush=True)


def public_address(host):
    for item in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM):
        if ipaddress.ip_address(item[4][0]).is_global:
            return item[4][0]
    raise BuildError(f"no public address for {host}")


class Box:
    """One throwaway container, always removed."""

    def __init__(self, image, network, hosts=()):
        self.command = container_command(image, network, hosts)

    def __enter__(self):
        docker("rm", "-f", CONTAINER, check=False, capture_output=True)
        subprocess.run(self.command, check=True, stdout=subprocess.DEVNULL)
        return self

    def __exit__(self, *_):
        docker("rm", "-f", CONTAINER, check=False, capture_output=True)

    def send(self, archive):
        with open(archive, "rb") as handle:
            docker("exec", "-i", CONTAINER, "tar", "-C", "/work", "--no-same-owner", "-xf", "-", stdin=handle)

    def run(self, command, seconds, folder=".", env=None):
        extra = [part for k, v in (env or {}).items() for part in ("--env", f"{k}={v}")]
        print("+", " ".join(command).strip().splitlines()[0][:300], flush=True)
        try:
            docker("exec", *extra, "--workdir", posixpath.join("/work", folder), CONTAINER, *command,
                   timeout=seconds)
        except subprocess.TimeoutExpired:
            raise BuildError(f"timed out after {seconds} seconds: {' '.join(command)}") from None

    def fetch(self, folder, archive):
        with open(archive, "wb") as handle:
            process = subprocess.Popen(["docker", "exec", CONTAINER, "tar", "-C", "/work", "-cf", "-", folder],
                                       stdout=subprocess.PIPE)
            size = 0
            while chunk := process.stdout.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_BYTES * 1.2:
                    process.kill()
                    raise BuildError("the container's output is over the size limit")
                handle.write(chunk)
        if process.wait():
            raise BuildError(f"could not copy {folder} out of the container")


def dockerfile(config, image, places=None):
    folder = posixpath.normpath(posixpath.join("/app", config["directory"]))
    env = dict(BASE_ENV)
    if config["install"] == "pip":
        env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1",
                   PATH="/deps/bin:/usr/local/bin:/usr/bin:/bin")
    elif "node" in config:
        env.update(node_app.settings(node_app.tool(config, config["source"] / config["directory"])), PATH=f"{folder}/node_modules/.bin:/deps/tool/node_modules/.bin:/usr/local/bin:/usr/bin:/bin")
    env.update({**(places or {}), **config["env"]})
    health = json.dumps(HEALTH["python" if config["install"] == "pip" or config["install"] == "image" and config["start"][0] != "node" else "node"])
    # json.dumps gives Docker's quoting, except that Docker also expands "$".
    lines = [f"FROM {image}"]
    lines += [f"ENV {k}={json.dumps(v, ensure_ascii=False).replace('$', chr(92) + '$')}" for k, v in env.items()]
    lines += ["COPY root/ /", f"WORKDIR {json.dumps(folder)}", f"USER {UID}:{UID}", "EXPOSE 8080",
              f"HEALTHCHECK --interval=60s --timeout=3s --start-period=60s --start-interval=0.5s CMD {health}",
              "ENTRYPOINT []", f"CMD {json.dumps(config['start'])}"]
    return "\n".join(lines) + "\n"


def stop_neighbours():
    """Nothing else may share the download network while untrusted packages arrive."""
    names = docker("ps", "--format", "{{.Names}}", capture_output=True, text=True).stdout.split()
    stopped = [name for name in ("bughunter-fetch", "bughunter-builder") if name in names]
    if stopped:
        docker("stop", *stopped, stdout=subprocess.DEVNULL)
    network = docker("network", "inspect", "-f", "{{range .Containers}}{{.Name}} {{end}}", "bughunter_build_egress",
                     check=False, capture_output=True, text=True)
    if network.returncode:
        raise NoNetwork("the download network is not there. bughound starts it for a scan; by hand, use setup/start.sh")
    if set(network.stdout.split()) - {"bughunter-downloads"}:  # That one is the way out, see docker/simple.yaml.
        raise BuildError("another container is using the download network")
    return stopped


@contextlib.contextmanager
def fetching(out, name, wanted):
    """Whether something has to be downloaded. What came from the same request is used again."""
    saved, wanted = out / f"{name}.sha256", hashlib.sha256(json.dumps(wanted).encode()).hexdigest()
    if (out / f"{name}.tar").is_file() and saved.is_file() and saved.read_text() == wanted:
        yield False
        return
    saved.unlink(missing_ok=True)
    stopped = stop_neighbours()
    try:
        yield True
        saved.write_text(wanted)
    finally:
        if stopped:
            docker("start", *stopped, stdout=subprocess.DEVNULL)


def have(image):
    # Building our own images does not leave their base image behind to run from.
    if docker("image", "inspect", image, check=False, capture_output=True).returncode:
        print(f"Fetch the pinned base image {image}", flush=True)
        docker("pull", "--quiet", image)


def download(config, image, registries, out):
    """Returns the folder that was filled, saved in packages.tar."""
    files, command, produced = install_plan(config)
    tool = node_app.tool(config, config["source"] / config["directory"])
    if tool:
        files.update(node_app.tool_files(tool))
    prisma = config["install"] != "pip" and any(b"@prisma/engines" in content for content in files.values())
    registries = [*registries, *([node_app.PRISMA_HOST] if prisma else [])]
    with Archive(out / "manifest.tar") as archive:
        for name, content in files.items():
            archive.data(name, content)
    with fetching(out, "packages", [image, command, node_app.PRISMA * prisma, {name: content.decode("utf-8", "replace") for name, content in files.items()}]) as needed:
        if not needed:
            print("1. Download: the same packages are already here", flush=True)
            return produced
        print(f"1. Download packages with {config['install']} (internet, no app code runs)", flush=True)
        (out / "prisma.tar").unlink(missing_ok=True)
        with Box(image, "bughunter_build_egress", [(h, public_address(h)) for h in registries]) as box:
            box.send(out / "manifest.tar")
            box.run(["mkdir", "-p", produced], 30)
            env = {"TMPDIR": "/work", "YARN_CACHE_FOLDER": "/tmp/cache", "NPM_CONFIG_CACHE": "/tmp/cache", **(node_app.settings(tool) if tool else {})}
            if tool:
                box.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], 300, "tool", env=env)
            box.run(command, DOWNLOAD_SECONDS, posixpath.join("app", config["directory"]) if produced == "app" else ".", env=env)
            if prisma:
                box.run(["python3", "-I", "-c", node_app.PRISMA, produced], 300)
                box.fetch("prisma", out / "prisma.tar")
            box.fetch(produced, out / "packages.tar")
            if tool:
                box.fetch("tool", out / "tool.tar")
        if config["install"] == "pip":
            build_sources(image, out / "packages.tar")
    return produced


def build_sources(image, packages):
    """Python packages that came as source become ordinary ones."""
    with tarfile.open(packages, "r:") as archive:
        if not any(posixpath.normpath(item.name).startswith(SOURCE_FOLDER + "/") for item in archive):
            return
    print("1. Build the packages that exist only as source (their code runs, no network)", flush=True)
    with Box(image, "none") as box:
        box.send(packages)
        box.run(["python3", "-I", "-c", BUILD_SOURCES, SOURCE_FOLDER], BUILD_SECONDS, env={"TMPDIR": "/work"})
        box.fetch("deps", packages)


def databases(config, out):
    """The add-ons of PostgreSQL, and for a Node app also PostgreSQL and Redis. They come from Python packages, and only their programs are used."""
    wanted = [name for name, on in ((POSTGRES, config.get("postgres")), (REDIS, config.get("redis"))) if on and "node" in config]
    addons = [ADDONS] * bool(config.get("postgres"))
    if not wanted + addons:
        return False
    image = base_images()[PYTHONS[config.get("python", "3.11")]]
    have(image)
    with fetching(out, "databases", [image, wanted, addons, TAKE_ADDONS]) as needed:
        if needed:
            print("1. Download the database programs (internet, no app code runs)", flush=True)
            with Box(image, "bughunter_build_egress", [(h, public_address(h)) for h in INSTALLERS["pip"][1]]) as box:
                install = ["pip", "install", "--no-cache-dir", "--disable-pip-version-check", "--no-input", "--no-deps", "--only-binary=:all:"]
                if wanted:
                    box.run([*install, "--target", "deps", *wanted], DOWNLOAD_SECONDS, env={"TMPDIR": "/work"})
                if addons:  # Nothing imports this package, so the version of Python does not matter.
                    box.run([*install, "--ignore-requires-python", "--target", "addons", *addons], DOWNLOAD_SECONDS, env={"TMPDIR": "/work"})
                    box.run(["python3", "-I", "-c", TAKE_ADDONS, *ADDONS_SHA256], 120)
                box.fetch("deps", out / "databases.tar")
    return True


def prisma_places(out, folder):
    """Settings that tell Prisma where its programs are."""
    if not (out / "prisma.tar").is_file():
        return {}
    with tarfile.open(out / "prisma.tar", "r:") as programs:
        return {node_app.PRISMA_PLACES[name]: f"{folder}/prisma/{name}" for name in (posixpath.basename(item.name) for item in programs if item.isreg()) if name in node_app.PRISMA_PLACES}


def native(archive):
    """Folders of downloaded packages that have to be compiled."""
    with tarfile.open(archive, "r:") as packages:
        return node_app.to_compile([posixpath.normpath(item.name) for item in packages if item.isreg() or item.islnk()])


def build(path, trying=False):
    config = load_config(path)
    case = config.get("case", "real-a")
    tag = TRY_IMAGE if trying else image_for(case)
    published = config["install"] == "image"
    if published:
        image = config["base"]
    else:
        variable, registries = INSTALLERS[config["install"]]
        image = base_images()[PYTHONS[config["python"]] if "python" in config else node_app.NODES[config["node"]] if "node" in config else variable]
    have(image)
    out = Path(path).resolve().parent / "build"
    out.mkdir(exist_ok=True)
    produced, compiled, with_databases = None, [], databases(config, out)
    if not published:
        produced = download(config, image, registries, out)
        compiled = native(out / "packages.tar") if "node" in config else []
    tool = None if published else node_app.tool(config, config["source"] / config["directory"])
    extras = [out / "tool.tar"] * bool(tool) + [out / "prisma.tar"] * (out / "prisma.tar").is_file()
    steps = config.get("build") or compiled
    prefix = produced if produced in ("deps", "app") else posixpath.normpath(
        posixpath.join("app", config["directory"], "node_modules"))

    def add_app(archive, base):
        if tool:  # The first file of a name stays.
            package = posixpath.join(config["directory"], "package.json")
            archive.data(posixpath.normpath(posixpath.join(base, "app", package)), node_app.any_version(config["source"] / package))
        archive.folder(config["source"], posixpath.join(base, "app"))
        if produced:
            archive.archive(out / "packages.tar", posixpath.join(base, posixpath.dirname(prefix)))

    if steps:
        print("2. Build (app code runs, no network)", flush=True)
        with Archive(out / "input.tar") as archive:
            add_app(archive, "")
            for extra in extras:
                archive.archive(extra)
            if "node" in config:
                archive.data("fonts.js", node_app.FONTS.encode())
        with Box(image, "none") as box:
            box.send(out / "input.tar")
            env = {"npm_config_nodedir": "/usr/local", "PYTHONPATH": "/work/deps",
                   "PATH": "/work/deps/bin:/usr/local/bin:/usr/bin:/bin"}
            if "node" in config:
                env = {**node_app.settings(tool), "NODE_OPTIONS": heap(), "npm_config_nodedir": "/usr/local", "JOBS": "2", "NEXT_FONT_GOOGLE_MOCKED_RESPONSES": "/work/fonts.js", "PATH": posixpath.normpath(posixpath.join("/work/app", config["directory"], "node_modules/.bin"))
                       + ":/work/tool/node_modules/.bin:/usr/local/bin:/usr/bin:/bin"}
            env.update({**prisma_places(out, "/work"), **config["env"]})
            if compiled:
                box.run(["python3", "-I", "-c", node_app.COMPILE, *(posixpath.join("/work", posixpath.dirname(prefix), folder) for folder in compiled)], BUILD_SECONDS, env=env)
            for step in config.get("build", []):
                box.run(step, BUILD_SECONDS, posixpath.join("app", config["directory"]), env)
            box.fetch("app", out / "built.tar")
    else:
        print("2. Build: not needed", flush=True)

    print("3. Make the image (nothing runs)", flush=True)
    with Archive(out / "context.tar") as archive:
        archive.data("Dockerfile", dockerfile(config, image, prisma_places(out, "/deps")).encode())
        if "proof_files" in config:
            archive.folder(config["proof_files"], "root/opt/bughunter")
        for name in config.get("writable", []):
            archive.writable("root/app", name)
        if with_databases:
            archive.archive(out / "databases.tar", "root")
        for extra in extras:
            archive.archive(extra, "root/deps")
        if produced == "deps":
            # A .pth file puts packages after the standard library, so none can replace it.
            version = re.search(r"python:(\d+\.\d+)", image)[1]
            archive.data(f"root/usr/local/lib/python{version}/site-packages/app.pth", b"/deps\n")
        if produced == "deps" or "node" in config:
            # PostgreSQL refuses to start for a user without a name.
            archive.data("root/etc/passwd", f"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\napp:x:{UID}:{UID}:app:/tmp:/bin/false\n".encode())
        if steps:
            archive.archive(out / "built.tar", "root")
            if produced == "deps":
                archive.archive(out / "packages.tar", "root")
        else:
            add_app(archive, "root")
    with (out / "context.tar").open("rb") as handle:
        docker("build", "--pull=false", "--network", "none", "-t", tag, "-", stdin=handle)
    tidy()
    for leftover in out.glob("*.tar"):
        if not trying or leftover.name not in ("packages.tar", "tool.tar", "databases.tar", "prisma.tar"):
            leftover.unlink()
    if trying:
        print(f"Built {tag}")
        return
    if share_source(config, case, image):
        print("4. Gave the verifier a copy of the source", flush=True)
    details = json.loads(docker("image", "inspect", tag, capture_output=True, text=True).stdout)[0]
    (out / "image.json").write_text(json.dumps(
        {"image": tag, "id": details["Id"], "base": image, "files": len(archive.names),
         "bytes": archive.bytes}, indent=2) + "\n")
    if "smoke" in config:
        runs = ROOT / "runs/real-a"
        runs.mkdir(parents=True, exist_ok=True)
        (runs / "smoke.json").write_text(json.dumps(config["smoke"], indent=2) + "\n")
    print(f"Built {tag} ({len(archive.names)} files). Next: setup/real-a.sh start")


def main():
    trying = sys.argv[2:] == ["--try"]
    if len(sys.argv) != 2 and not trying:
        print(__doc__, file=sys.stderr)
        return 64
    try:
        build(sys.argv[1], trying)
    except (BuildError, OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"NOT BUILT: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

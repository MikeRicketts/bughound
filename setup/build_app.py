#!/usr/bin/env python3
"""Build one app image from a snapshot, without trusting anything in it.

    python3 setup/build_app.py runs/apps/NAME/app.json [--try]

--try builds under a throwaway name and keeps the downloaded packages for the next try.

1. Download: has internet, but runs no code from the app or its packages.
2. Build (optional): runs their code, but has no network at all.
3. Image: files are copied onto a pinned base image. Nothing runs.

The app's own Dockerfile is never used. Archives from the containers are checked
and rewritten here, but never unpacked on this machine. See setup/README.md.
"""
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

ROOT = Path(__file__).resolve().parent.parent
UID = 10001
MAX_FILES = 200_000
MAX_BYTES = 2 * 1024**3
DOWNLOAD_SECONDS = 900
BUILD_SECONDS = 1200
CONTAINER = "bughunter-app-builder"
FIELDS = {"case", "source", "directory", "install", "requirements", "packages", "dev",
          "build", "start", "env", "smoke", "proof_files", "workspaces", "base", "python", "postgres", "redis"}
INSTALLERS = {
    "npm": ("NODE_IMAGE", ["registry.npmjs.org"]),
    "yarn": ("NODE_IMAGE", ["registry.yarnpkg.com", "registry.npmjs.org"]),
    "pip": ("PYTHON_IMAGE", ["pypi.org", "files.pythonhosted.org"]),
}
# PostgreSQL as an ordinary Python package. docker/kit/start.py starts it when it is there.
POSTGRES = "pixeltable-pgserver==0.7.2"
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
SOURCES = "bughunter_case_sources"
REQUIREMENT = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9._, -]+\])?"   # name[extras]
    r"(\s*[<>=!~]{1,3}\s*[A-Za-z0-9.*+!]+\s*,?)*"           # versions
    r"(\s*;[A-Za-z0-9_.<>=!'\"() ]+)?"                      # when it applies
    r"(\s+--hash=[a-z0-9]+:[0-9a-f]+)*")                    # checksums


class BuildError(Exception):
    """The app cannot be built as configured."""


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
    if "postgres" in config and (config["install"] != "pip" or not isinstance(config["postgres"], bool)):
        raise BuildError("postgres must be true or false, and only works with install \"pip\"")
    if "redis" in config and (config["install"] != "pip" or not isinstance(config["redis"], bool)):
        raise BuildError("redis must be true or false, and only works with install \"pip\"")
    if config.get("redis") and config.get("python") not in REDIS_PYTHONS:
        raise BuildError(f"redis only works here with python set to {' or '.join(REDIS_PYTHONS)}")
    if "workspaces" in config:
        if config["install"] != "npm" or config["directory"] != ".":
            raise BuildError("workspaces only work with npm, in the app's top folder")
        for name in strings(config["workspaces"], "workspaces"):
            inside = PurePosixPath(name)
            if inside.is_absolute() or ".." in inside.parts or not (source / inside / "package.json").is_file():
                raise BuildError(f"no package.json in workspace {name}")
    return config


def detect(folder):
    if (folder / "pnpm-lock.yaml").is_file():
        raise BuildError("pnpm apps are not supported yet")
    for name, tool in (("package-lock.json", "npm"), ("npm-shrinkwrap.json", "npm"),
                       ("yarn.lock", "yarn"), ("requirements.txt", "pip"), ("pyproject.toml", "pip")):
        if (folder / name).is_file():
            return tool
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
                ["pip", "install", "--no-cache-dir", "--disable-pip-version-check", "--no-input",
                 "--only-binary=:all:", "--target", "deps", "-r", "requirements.txt"], "deps")
    locks = ["yarn.lock"] if tool == "yarn" else ["package-lock.json", "npm-shrinkwrap.json"]
    lock = next((name for name in locks if (folder / name).is_file()), None)
    if config.get("workspaces"):
        # Linked packages point at each other, so the whole folder comes back, not only node_modules.
        names = ["package.json", *(posixpath.join(name, "package.json") for name in config["workspaces"]), *([lock] if lock else [])]
        command = ["npm", "ci" if lock else "install", "--ignore-scripts", "--no-audit", "--no-fund",
                   "--include=dev" if dev else "--omit=dev"]
        return {posixpath.join("app", name): (folder / name).read_bytes() for name in names}, command, "app"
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
        self.names, self.bytes = set(), 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.tar.close()

    def _add(self, name, kind, mode, data=None, size=0, link=""):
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
                    try:
                        data = source.extractfile(item)
                    except KeyError:
                        data = None
                    if data is None:
                        raise BuildError(f"broken link in archive: {item.name[:80]}")
                    size = data.seek(0, 2)
                    data.seek(0)
                    self._add(name, tarfile.REGTYPE, 0o755 if item.mode & 0o100 else 0o644, data, size)
                else:
                    raise BuildError(f"special file in archive: {item.name[:80]}")


def container_command(image, network, hosts=()):
    """Same limits for both steps. Only the download step gets a network."""
    writable = "nosuid,nodev,size=2g,uid=10001,gid=10001"
    # Docker's own default is noexec, so the build step has to ask for exec.
    writable += ",exec" if network == "none" else ",noexec"
    command = ["docker", "run", "-d", "--pull=never", "--name", CONTAINER, "--runtime", "runsc",
               "--network", network, "--restart", "no", "--read-only", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges:true", "--user", f"{UID}:{UID}",
               "--workdir", "/work", "--tmpfs", f"/work:rw,{writable}", "--tmpfs", f"/tmp:rw,{writable}",
               "--memory", "4g", "--cpus", "2", "--pids-limit", "512",
               "--log-opt", "max-size=4m", "--log-opt", "max-file=2",
               "--env", "HOME=/tmp", "--env", "CI=1"]
    for host, address in hosts:
        command += ["--add-host", f"{host}:{address}"]
    return command + [image, "sleep", "2400"]


def docker(*args, check=True, **options):
    result = subprocess.run(["docker", *args], **options)
    if check and result.returncode:
        raise BuildError(f"docker {args[0]} failed with exit code {result.returncode}")
    return result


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
        print("+", " ".join(command), flush=True)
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


def dockerfile(config, image):
    folder = posixpath.normpath(posixpath.join("/app", config["directory"]))
    env = dict(BASE_ENV)
    if config["install"] == "pip":
        env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1",
                   PATH="/deps/bin:/usr/local/bin:/usr/bin:/bin")
    env.update(config["env"])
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
    left = docker("network", "inspect", "-f", "{{len .Containers}}", "bughunter_build_egress",
                  capture_output=True, text=True).stdout.strip()
    if left != "0":
        raise BuildError("another container is using the download network")
    return stopped


def download(config, image, registries, out):
    """Returns the folder that was filled, saved in packages.tar."""
    files, command, produced = install_plan(config)
    with Archive(out / "manifest.tar") as archive:
        for name, content in files.items():
            archive.data(name, content)
    wanted = hashlib.sha256(json.dumps([image, command, {name: content.decode("utf-8", "replace") for name, content in files.items()}]).encode()).hexdigest()
    saved = out / "packages.sha256"
    if (out / "packages.tar").is_file() and saved.is_file() and saved.read_text() == wanted:
        print("1. Download: the same packages are already here", flush=True)
        return produced
    saved.unlink(missing_ok=True)
    print(f"1. Download packages with {config['install']} (internet, no app code runs)", flush=True)
    stopped = stop_neighbours()
    try:
        with Box(image, "bughunter_build_egress", [(h, public_address(h)) for h in registries]) as box:
            box.send(out / "manifest.tar")
            box.run(["mkdir", "-p", produced], 30)
            box.run(command, DOWNLOAD_SECONDS, "app" if produced == "app" else ".", env={"TMPDIR": "/work", "YARN_CACHE_FOLDER": "/work/.cache",
                                                    "NPM_CONFIG_CACHE": "/work/.cache"})
            box.fetch(produced, out / "packages.tar")
        saved.write_text(wanted)
    finally:
        if stopped:
            docker("start", *stopped, stdout=subprocess.DEVNULL)
    return produced


def build(path, trying=False):
    config = load_config(path)
    case = config.get("case", "real-a")
    tag = TRY_IMAGE if trying else image_for(case)
    published = config["install"] == "image"
    if published:
        image = config["base"]
    else:
        variable, registries = INSTALLERS[config["install"]]
        image = base_images()[PYTHONS[config["python"]] if "python" in config else variable]
    # Building our own images does not leave their base image behind to run from.
    if docker("image", "inspect", image, check=False, capture_output=True).returncode:
        print(f"Fetch the pinned base image {image}", flush=True)
        docker("pull", "--quiet", image)
    out = Path(path).resolve().parent / "build"
    out.mkdir(exist_ok=True)
    produced = None
    if not published:
        produced = download(config, image, registries, out)
    prefix = produced if produced in ("deps", "app") else posixpath.normpath(
        posixpath.join("app", config["directory"], "node_modules"))

    def add_app(archive, base):
        archive.folder(config["source"], posixpath.join(base, "app"))
        if produced:
            archive.archive(out / "packages.tar", posixpath.join(base, posixpath.dirname(prefix)))

    if config.get("build"):
        print("2. Build (app code runs, no network)", flush=True)
        with Archive(out / "input.tar") as archive:
            add_app(archive, "")
        with Box(image, "none") as box:
            box.send(out / "input.tar")
            env = {"npm_config_nodedir": "/usr/local", "PYTHONPATH": "/work/deps",
                   "PATH": "/work/deps/bin:/usr/local/bin:/usr/bin:/bin", **config["env"]}
            for step in config["build"]:
                box.run(step, BUILD_SECONDS, posixpath.join("app", config["directory"]), env)
            box.fetch("app", out / "built.tar")
    else:
        print("2. Build: not needed", flush=True)

    print("3. Make the image (nothing runs)", flush=True)
    with Archive(out / "context.tar") as archive:
        archive.data("Dockerfile", dockerfile(config, image).encode())
        if "proof_files" in config:
            archive.folder(config["proof_files"], "root/opt/bughunter")
        if produced == "deps":
            # A .pth file puts packages after the standard library, so none can replace it.
            version = re.search(r"python:(\d+\.\d+)", image)[1]
            archive.data(f"root/usr/local/lib/python{version}/site-packages/app.pth", b"/deps\n")
            # PostgreSQL refuses to start for a user without a name.
            archive.data("root/etc/passwd", f"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\napp:x:{UID}:{UID}:app:/tmp:/bin/false\n".encode())
        if config.get("build"):
            archive.archive(out / "built.tar", "root")
            if produced == "deps":
                archive.archive(out / "packages.tar", "root")
        else:
            add_app(archive, "root")
    with (out / "context.tar").open("rb") as handle:
        docker("build", "--pull=false", "--network", "none", "-t", tag, "-", stdin=handle)
    for leftover in out.glob("*.tar"):
        if not trying or leftover.name != "packages.tar":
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

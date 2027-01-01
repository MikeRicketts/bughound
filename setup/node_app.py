"""What build_app.py needs to know about Node apps.

Each package manager downloads the packages of a lockfile and runs nothing: no install scripts, no
plugins, no hook files. What an install script would have done is made up for in two ways: packages with
C code are compiled in the build step, which has no network, and the database programs of Prisma are
fetched by plain code, because Prisma itself only fetches them in a script.
"""
import json
from pathlib import PurePosixPath
import posixpath
import re

NODES = {"22": "NODE_22_IMAGE", "24": "NODE_24_IMAGE", "26": "NODE_26_IMAGE"}
PRISMA_HOST = "binaries.prisma.sh"
# The official packages, by checksum. npm fetches them, and they are plain JavaScript.
TOOLS = {
    "pnpm10": ("pnpm", "10.34.10", "sha512-0/VP2B0ZRYbSINWus5ieYnqjzQrYomFiuuKkpuCkF41emQVtjTP2MDSwYz2pQsf1n4Q7q6Nxapg3qCbJqqAeSg==", "bin/pnpm.cjs", "pnpm"),
    "pnpm11": ("pnpm", "11.29.1", "sha512-wTrf2/a6mt25cUyk3JU4gZ1JwW7T8UL/HVCcJZ34JTePaISqbGc7DGfe1dCOfKXgUjk6TWOPcu85gUcpiYNscw==", "bin/pnpm.mjs", "pnpm"),
    "yarn4": ("@yarnpkg/cli-dist", "4.19.0", "sha512-jjv4NIPlz974CUxGIdQDuK7mRb1f26BFIdkCkuFcM/64LT9tTRVj7/UqEv9bcB8DKFvtUw680CVo71bEBsHjuA==", "bin/yarn.js", "yarn"),
}
# Settings of Yarn that only describe the packages. The others can load code or name another registry.
YARN_KEEPS = {"catalog", "catalogs", "packageExtensions", "nmHoistingLimits", "nmMode", "defaultSemverRangePrefix", "supportedArchitectures"}
SETTINGS = {
    "pnpm": {f"{start}_config_{name}": "false" for start in ("npm", "pnpm") for name in ("engine_strict", "verify_deps_before_run")},
    "yarn": {"YARN_IGNORE_PATH": "1", "YARN_NODE_LINKER": "node-modules", "YARN_ENABLE_SCRIPTS": "false", "YARN_ENABLE_TELEMETRY": "0", "YARN_ENABLE_GLOBAL_CACHE": "false", "YARN_ENABLE_MIRROR": "false"},
}

# Next.js fetches Google Fonts while it builds, and the build step has no internet. It takes ready answers from a file instead.
# Every font is then the browser's own. Its newer builder, Turbopack, only knows the addresses that are listed, so it still stops.
FONTS = """module.exports = new Proxy({}, {get: () => `/* latin */
@font-face {
  font-family: 'None';
  font-style: normal;
  font-weight: 400;
  src: url(https://fonts.gstatic.com/none.woff2) format('woff2');
}`});
"""

# Runs in the download step, on files that were just unpacked. It reads one version number, of the newest Prisma there is.
PRISMA = r'''
import gzip, hashlib, json, os, re, subprocess, sys
found = []
os.mkdir("prisma")
for folder, names, _ in os.walk(sys.argv[1]):
    if folder.endswith("/@prisma/engines"):
        names.clear()
        try:
            details = json.load(open(folder + "/../engines-version/package.json"))
            found.append(([int(part) for part in details["version"].split("-")[0].split(".")], str(details["prisma"]["enginesVersion"])))
        except (OSError, ValueError, KeyError, TypeError):
            pass
version = max(found)[1] if found else ""
def get(name):
    address = f"https://binaries.prisma.sh/all_commits/{version}/debian-openssl-3.0.x/{name}"
    return subprocess.run(["curl", "--silent", "--fail", "--max-time", "120", address], stdout=subprocess.PIPE).stdout
for name in ("schema-engine", "libquery_engine.so.node") if re.fullmatch("[0-9a-f]{40}", version) else ():
    data, wanted = get(name + ".gz"), get(name + ".sha256").decode().split()
    if not data or not wanted:  # Newer versions need only the first of the two.
        print(f"Prisma offers no {name} for this version")
        continue
    data = gzip.decompress(data)
    if hashlib.sha256(data).hexdigest() != wanted[0]:
        sys.exit("a Prisma program has the wrong checksum")
    open("prisma/" + name, "wb").write(data)
    os.chmod("prisma/" + name, 0o755)
    print(f"Prisma {name} {version[:8]}: {len(data) >> 20} MB")
'''
PRISMA_PLACES = {"schema-engine": "PRISMA_SCHEMA_ENGINE_BINARY", "libquery_engine.so.node": "PRISMA_QUERY_ENGINE_LIBRARY"}
# Runs in the build step. A package that cannot be compiled may be one that the app does without.
COMPILE = r'''
import json, subprocess, sys
for folder in sys.argv[1:]:
    script = json.load(open(folder + "/package.json")).get("scripts", {}).get("install")
    done = subprocess.run(["npm", "run", "install"] if script else ["node", "/usr/local/lib/node_modules/npm/node_modules/node-gyp/bin/node-gyp.js", "rebuild"],
                          cwd=folder, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    print(f"compiled {folder}" if done.returncode == 0 else f"COULD NOT COMPILE {folder}, so what needs it will not work:\n{done.stdout[-1500:]}", flush=True)
'''


def detect(folder):
    """The package manager of a folder, or None."""
    if (folder / "pnpm-lock.yaml").is_file():
        return "pnpm"
    if any((folder / name).is_file() for name in ("package-lock.json", "npm-shrinkwrap.json")):
        return "npm"
    if (folder / "yarn.lock").is_file():
        return "yarn4" if "__metadata:" in (folder / "yarn.lock").read_text(encoding="utf-8", errors="replace")[:2000] else "yarn"
    return None


def _details(path):
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def tool(config, folder):
    """The pinned program for pnpm or Yarn 4, or None. An older pnpm reads settings from places that a newer one ignores."""
    if config["install"] == "yarn4":
        return "yarn4"
    if config["install"] != "pnpm":
        return None
    asked = re.match(r"pnpm@(\d+)", str(_details(folder / "package.json").get("packageManager")))
    return "pnpm11" if asked and int(asked[1]) >= 11 else "pnpm10"


def settings(name):
    return {"NEXT_TELEMETRY_DISABLED": "1", **(SETTINGS[TOOLS[name][4]] if name else {})}


def any_version(path):
    """package.json without the exact version of pnpm or Yarn that the project asks for. The tool would refuse to work, or try to fetch it."""
    details = {key: value for key, value in _details(path).items() if key not in ("packageManager", "devEngines")}
    if isinstance(details.get("engines"), dict):
        details["engines"] = {key: value for key, value in details["engines"].items() if key == "node"}
    return json.dumps(details, indent=2).encode()


def tool_files(name):
    """A small project of its own, so that npm checks the pinned checksum."""
    package, version, checksum, program, command = TOOLS[name]
    lock = {"name": "tool", "lockfileVersion": 3, "packages": {"": {"dependencies": {package: version}}, f"node_modules/{package}": {
        "version": version, "bin": {command: program}, "resolved": f"https://registry.npmjs.org/{package}/-/{package.split('/')[-1]}-{version}.tgz", "integrity": checksum}}}
    return {"tool/package.json": json.dumps({"name": "tool", "dependencies": {package: version}}).encode(), "tool/package-lock.json": json.dumps(lock).encode()}


def yarn_settings(text):
    """Only the top-level blocks that describe packages."""
    kept, keep = [], False
    for line in text.splitlines():
        if line[:1] not in ("", " ", "\t", "#"):
            keep = line.split(":")[0].strip("\"' ") in YARN_KEEPS
        if keep:
            kept.append(line)
    return "\n".join(kept) + "\n"


def workspace_files(folder, install):
    """What describes the packages of a project with several: every package.json, the lockfile and the patches."""
    names = {}
    for path in sorted(folder.rglob("*")):
        relative = path.relative_to(folder)
        if "node_modules" not in relative.parts and path.is_file() and (path.name == "package.json" or path.suffix in (".patch", ".diff")):
            names[relative.as_posix()] = path.read_bytes()
    for name in {"pnpm": ("pnpm-lock.yaml", "pnpm-workspace.yaml"), "yarn4": ("yarn.lock",), "npm": ("package-lock.json", "npm-shrinkwrap.json")}[install]:
        if (folder / name).is_file():
            names[name] = (folder / name).read_bytes()
    if install != "npm":
        names["package.json"] = any_version(folder / "package.json")
    if install == "yarn4":
        # "yarn workspaces focus" has no option against the install scripts of the project itself, so they are not sent.
        for name in [name for name in names if name.endswith("package.json")]:
            names[name] = json.dumps({key: value for key, value in json.loads(names[name]).items() if key != "scripts"}).encode()
        settings = folder / ".yarnrc.yml"
        names[".yarnrc.yml"] = yarn_settings(settings.read_text(encoding="utf-8") if settings.is_file() else "").encode()
    return names


def injects(folder):
    """Whether the lockfile says that the project copies its own packages in. pnpm refuses it unless this setting is the same, and an .npmrc is never sent."""
    try:
        text = (folder / "pnpm-lock.yaml").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    block = re.search(r"^settings:[ \t]*\r?\n((?:[ \t].*\n?)*)", text, re.M)
    return bool(block and re.search(r"^[ \t]+injectWorkspacePackages:[ \t]*true[ \t]*\r?$", block[1], re.M))


def layout(folder):
    """The options for a project that wants its packages in one flat folder. Its code can then use packages that it does not list itself."""
    found = []
    for name, sign, flat, hoist in ((".npmrc", "=", "node-linker", "shamefully-hoist"), ("pnpm-workspace.yaml", ":", "nodeLinker", "shamefullyHoist")):
        try:
            text = (folder / name).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for key, value, option in ((flat, "hoisted", "--config.node-linker=hoisted"), (hoist, "true", "--config.shamefully-hoist=true")):
            if re.search(rf"^{key}[ \t]*{sign}[ \t]*[\"']?{value}[\"']?[ \t]*\r?$", text, re.M) and option not in found:
                found.append(option)
    return found


def has_workspaces(folder):
    return bool(_details(folder / "package.json").get("workspaces"))


def command(config, folder):
    """The install command of pnpm, Yarn 4, or npm with workspaces."""
    install, dev, only = config["install"], config.get("dev"), config.get("only", [])
    if install == "npm":
        return ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--include=dev" if dev else "--omit=dev",
                *(f"--workspace={name}" for name in only), *(["--include-workspace-root"] if only else [])]
    name = tool(config, folder)
    program = ["node", f"/work/tool/node_modules/{TOOLS[name][0]}/{TOOLS[name][3]}"]
    if install == "yarn4" and only:
        names = [str(_details(place / "package.json").get("name")) for place in (folder, *(folder / name for name in only))]
        if not all(re.fullmatch(r"(@\w[\w.-]*/)?\w[\w.-]*", name) for name in names):
            raise ValueError("only works with Yarn if every package has a name")
        return [*program, "workspaces", "focus", *names, *([] if dev else ["--production"])]
    if install == "yarn4":
        return [*program, "install", "--immutable", "--mode=skip-build"]
    # Some projects name their own packages only in the top package.json, although the parts use them.
    return [*program, *(part for name in only for part in ("--filter", f"./{name}...")), *(["--filter", "{.}..."] if only else []), "install", "--frozen-lockfile",
            "--ignore-scripts", "--ignore-pnpmfile", "--store-dir=/work/.store", *(["--config.inject-workspace-packages=true"] if injects(folder) else []), *layout(folder), *([] if dev else ["--prod"])]


def to_compile(names):
    """Folders of packages with C code and no ready-made program, from the names in the packages archive."""
    ready = {name.split("/prebuilds/")[0] for name in names if "/prebuilds/" in name}
    found = [posixpath.dirname(name) for name in names if name.endswith("/binding.gyp")]
    return sorted(folder for folder in found if folder not in ready and re.search(r"node_modules/(@[^/]+/)?[^/]+$", folder))


def inside(name):
    path = PurePosixPath(name)
    return bool(path.parts) and not path.is_absolute() and ".." not in path.parts

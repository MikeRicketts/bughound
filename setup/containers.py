"""The containers of the tool, started for as long as something needs them. bughound and setup/try_bug.py use this.

Docker is all it needs. Then it starts only what a scan uses, and runs the apps under gVisor if Docker has that. Where somebody
installed the firewall of setup/install-firewall.sh, it starts everything with setup/start.sh instead, and never runs an app
without gVisor."""
import contextlib
import functools
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NAMES = [f"bughunter-{name}" for name in ("agent", "egress", "manager", "verifier", "fetch", "builder")]
FEWER = [*NAMES[:2], "bughunter-downloads"]  # docker/simple.yaml
FIREWALL = Path("/usr/local/sbin/bughunter-firewall-verify")
SIMPLE = ["docker", "compose", "--env-file", ROOT / "setup/versions.env", "-f", ROOT / "docker/compose.yaml", "-f", ROOT / "docker/simple.yaml"]
DOWNLOADS = "bughunter_build_egress"  # Where setup/build_app.py downloads packages.
OLDEST_DOCKER = 28  # The first one that can keep an internal network away from this computer.
NO_ANSWER = """Docker does not answer. If it is not installed, see https://docs.docker.com/engine/install/. If it is, start it.
If it runs, your user may not use it yet: sudo usermod -aG docker $USER, and then sign in again."""
NO_GVISOR = """gVisor is not installed, so the app runs in an ordinary Docker container. It has no internet, no admin rights and a
read-only disk, but it shares the Linux kernel. For code you do not trust, use a virtual machine or install gVisor: setup/README.md"""


class NotStarted(Exception):
    """Docker or start.sh refused, for example because the firewall is missing. What it said is on the screen already."""

    def __init__(self, code):
        super().__init__("the containers did not start")
        self.code = code


def call(*command, quiet=False):
    """Run a part of the tool and return its exit code. Ctrl+C reaches that part too, and it must end by itself: a scan
    still has to put the fake key back. subprocess.run would kill it after a moment. With quiet, its output only shows when it fails."""
    with tempfile.TemporaryFile() as kept:
        process = subprocess.Popen([str(part) for part in command], cwd=ROOT, **({"stdout": kept, "stderr": subprocess.STDOUT} if quiet else {}))
        while True:
            try:
                code = process.wait()
                break
            except KeyboardInterrupt:
                continue
        if quiet and code:
            kept.seek(0)
            print(kept.read().decode("utf-8", "replace").strip(), file=sys.stderr)
        return code


def strict():
    """Whether the firewall is installed here. Then nothing may start without it, and no app without gVisor."""
    return FIREWALL.exists()


@functools.lru_cache(maxsize=None)
def docker():
    """What Docker says about itself. Empty if it does not answer."""
    try:
        done = subprocess.run(["docker", "info", "--format", "{{json .}}"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        found = json.loads(done.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {}
    return found if done.returncode == 0 and found.get("ServerVersion") else {}


def sandbox():
    """How docker run must start a container with somebody else's code: under gVisor, unless it is certain that there is none."""
    return [] if not strict() and docker() and "runsc" not in (docker().get("Runtimes") or {}) else ["--runtime", "runsc"]


def way_out():
    """How docker run must start a container that downloads packages. Without the firewall, its only way out is the proxy of docker/simple.yaml."""
    if strict():
        return []
    done = subprocess.run(["docker", "inspect", "-f", f'{{{{(index .NetworkSettings.Networks "{DOWNLOADS}").IPAddress}}}}', FEWER[2]], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    # Its address, because Docker's names do not work under gVisor. Every tool looks for its own setting.
    return [part for name in ("HTTPS_PROXY", "https_proxy", "YARN_HTTPS_PROXY") for part in ("--env", f"{name}=http://{done.stdout.strip()}:8080")]


def warn():
    """Say so when an app will run without gVisor."""
    if not sandbox():
        print(NO_GVISOR + "\n", flush=True)


def start():
    if strict():
        return call(ROOT / "setup/start.sh", quiet=True)
    version = str(docker().get("ServerVersion", ""))
    if not version or version.split(".")[0].isdecimal() and int(version.split(".")[0]) < OLDEST_DOCKER:
        print(f"Docker {version} is too old. Bughound needs version {OLDEST_DOCKER} or newer." if version else NO_ANSWER, file=sys.stderr)
        return 1
    print("The first time, this takes a few minutes.", flush=True)
    stop()  # Whatever a broken start left behind.
    if code := call(*SIMPLE, "up", "-d", "--build", "agent", "egress", "downloads", quiet=True):
        stop()
    return code


def stop():
    if strict():
        return call(ROOT / "setup/stop.sh", quiet=True)
    return call(*SIMPLE, "down", quiet=True)  # The volume with the results of the agent stays.


def up():
    """Whether they are running."""
    try:
        done = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", *(NAMES if strict() else FEWER)], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    except OSError:  # There is no Docker.
        return False
    return done.returncode == 0 and set(done.stdout.split()) == {"true"}


@contextlib.contextmanager
def running():
    """Start them, and stop them again afterwards. Containers that ran already stay."""
    if up():
        yield
        return
    print("Starting the containers.", flush=True)
    if code := start():
        raise NotStarted(code)
    try:
        yield
    finally:
        print("Stopping the containers.", flush=True)
        if stop():
            print("Some containers may still be running. See them with: docker ps", file=sys.stderr)

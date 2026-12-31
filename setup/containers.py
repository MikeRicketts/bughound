"""The containers of the tool, started for as long as something needs them. bughound and setup/try_bug.py use this."""
import contextlib
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NAMES = [f"bughunter-{name}" for name in ("agent", "egress", "manager", "verifier", "fetch", "builder")]


class NotStarted(Exception):
    """start.sh refused, for example because the firewall is missing. What it said is on the screen already."""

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


def up():
    """Whether they are running."""
    done = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", *NAMES], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    return done.returncode == 0 and set(done.stdout.split()) == {"true"}


@contextlib.contextmanager
def running():
    """Start them, and stop them again afterwards. Containers that ran already stay."""
    if up():
        yield
        return
    print("Starting the containers.", flush=True)
    if code := call(ROOT / "setup/start.sh", quiet=True):
        raise NotStarted(code)
    try:
        yield
    finally:
        print("Stopping the containers.", flush=True)
        if call(ROOT / "setup/stop.sh", quiet=True):
            print("Some containers may still be running. Stop them with setup/stop.sh.", file=sys.stderr)

#!/usr/bin/env python3
"""Set up a new Python or Node app with two practice accounts, with a cheap model filling in the details.

    ./setup/use-real-keys.sh
    python3 setup/auto_setup.py SNAPSHOT NAME
    ./setup/use-real-keys.sh off

The model, in the agent container, reads the project and suggests how to install and start it and
which requests create the accounts. This program checks each suggestion, builds it with
setup/build_app.py, and runs docker/kit/start.py --check in a container with no network. The model
only sees the output. It passes when the owner sees a test secret and the hunter does not.

If the project can let people sign in through another service and the setup leaves that out, this
program says so once, with the place in the code. The setup that passed is kept in any case.

Results: runs/apps/NAME/ with app.json, proof/ and hunt.json, like a setup made by hand.
"""
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import threading

import build_app
import containers

ROOT = Path(__file__).resolve().parent.parent
AGENT, CHECK = "bughunter-agent", "bughunter-setup-check"
CLI = "/opt/bughunter/hunter/cli.py"
CASE = "project-access"
MAX_TRIES, MAX_CHECKS = 8, 16  # Tries that were built, and suggestions in total.
CHECK_SECONDS, BUILD_SECONDS = 150, 1500
EXTRA_TRIES = 3  # To connect a sign-in service, once the app works without it.
MAX_LINE, SHOWN = 100_000, 5000
SHARED_FIELDS = {"directory", "build", "postgres", "redis", "writable"}
APP_FIELDS = {"pip": SHARED_FIELDS | {"packages", "requirements", "python"}, "node": SHARED_FIELDS | {"node", "dev", "only"}}

# The name of a setting for the address of such a service, such as OIDC_DISCOVERY_URL or KEYCLOAK_ISSUER. Google and the like have fixed addresses.
SIGN_IN = re.compile(r"\b(?=(?:[A-Z0-9]+_)*(?:OIDC|OPENID|OPEN_ID|OAUTH2?|SSO|KEYCLOAK|AUTHENTIK|AUTHELIA)_)(?![A-Z0-9_]*(?:REDIRECT|CALLBACK|LOGOUT|LOGIN_|LOGO|E2E|TEST|GOOGLE|GITHUB|DISCORD|FACEBOOK|SLACK|APPLE|TWITTER))"
                     r"[A-Z][A-Z0-9_]*(?:ISSUER|DISCOVERY|WELL_?KNOWN|AUTHORITY|SERVER|ENDPOINT|URL|URI)[A-Z0-9_]*\b")
CODE = {".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".jsx", ".tsx", ".yml", ".yaml", ".toml", ".ini", ".example"}
SKIPPED = {"node_modules", "tests", "test", "__tests__", "e2e", "docs", "doc", "dist", "vendor", ".github", ".git"}
REMINDER = """It passed, and this setup is kept, whatever happens next. One thing is missing. The project can let people sign in through another service: {places}. Connect the sign-in service at `http://127.0.0.1:1026` next to the ordinary sign-up, as your instructions describe, and leave the rest of the setup as it is.

Then show that it works. At the end of `steps`, sign in a third person through it, and save their login under a name that ends in `_D`, which belongs in `other`. A request `{{"method": "POST", "path": "/bughunter-signin/userd@example.com", "json": {{"verified": true}}, "save": {{"CODE_D": "json:code"}}}}` stands for that person signing in at the service. Then send the code to the address of the app that takes it. If a page of the app sends the browser to the service, request that page first, with `"save": {{"PAGE_D": "header:Location", "START_D": "cookies"}}`. In that case write `"json": {{"verified": true, "at": "${{PAGE_D}}"}}` and `"save": {{"BACK_D": "json:back"}}`, and then request `/${{BACK_D}}` with those cookies.

Call try_setup again with all of it. If the service cannot be connected, call give_up with the reason, and the setup that passed stays as it is."""

spec = importlib.util.spec_from_file_location("kit_start", ROOT / "docker/kit/start.py")
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)


def tail(command, seconds, data=None, stop=None, size=SHOWN):
    """Run a command and keep only the end of its output, however much there is."""
    process = subprocess.Popen(command, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    late = threading.Event()

    def end():
        late.set()
        if stop:
            subprocess.run(stop, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        process.kill()
    timer = threading.Timer(seconds, end)
    timer.start()
    kept = b""
    try:
        if data is not None:
            try:
                process.stdin.write(data)
                process.stdin.close()
            except BrokenPipeError:
                pass
        while part := process.stdout.read1(65536):
            kept = (kept + part)[-size:]
        code = process.wait()
        process.stdout.close()
    finally:
        timer.cancel()
    text = kept.decode("utf-8", "replace")
    return (1, text + f"\nStopped after {seconds} seconds.") if late.is_set() else (code, text)


def check_command(image, asking=False):
    """The limits hunter/manager.py gives a heavy app, but with no network at all."""
    copy = ('import json, os, sys; sent = json.load(sys.stdin); [open(f"/tmp/{name}.json", "w").write(json.dumps(sent[name])) for name in sent]; '
            f'os.execvp("python3", ["python3", "/opt/bughunter/start.py", "{"--ask" if asking else "--check"}"])')
    return ["docker", "run", "--rm", "-i", "--pull=never", "--name", CHECK, *containers.sandbox(), "--network", "none", *build_app.OWN_NAME, "--log-driver", "none",
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--user", f"{build_app.UID}:{build_app.UID}",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=67108864", "--init", "--memory", "1610612736", "--cpus", "2", "--pids-limit", "128",
            "--env", "BUGHUNTER_ACCOUNTS=/tmp/accounts.json", "--env", "BUGHUNTER_REQUESTS=/tmp/requests.json", image, "python3", "-c", copy]


def hunt_notes(accounts, notes):
    planted = "; ".join(f"{step.get('method', 'POST' if {'json', 'form'} & set(step) else 'GET')} {step['path']}" for step in accounts["plant"])
    return f"""The app runs on http://app:8080 with a fresh database and no internet access.

There are two ordinary users. You are user A and are already signed in. User B has private data that you must not reach.

{notes.strip()}

These names are stand-ins: {', '.join(f'`{name}`' for name in accounts['hunter'])}. Send them exactly as written, and the real value is filled in on the way. Leave the login out to act as a visitor with no account.

Only `idor` can be proved on this copy. Record every other bug type as a lead.

For `idor`, the secret was saved by user B with: {planted}. Your account must not be able to read it. The final check repeats your request with `1` as the input value, so put `{{payload}}` where the ID goes.

Nobody knows whether this version has a bug. Reporting nothing is a good result if you find nothing. Data that the code shares on purpose is not a bug."""


def connected(accounts):
    """Whether the setup points the app at the sign-in service of the copy."""
    return f":{kit.SIGN_IN_PORT}" in json.dumps([accounts.get("env"), accounts.get("start"), accounts.get("workers")])


def sign_in_settings(source):
    """The settings for the address of a sign-in service that the project names in its code, as {name: (file, line)}."""
    found = {}
    for folder, folders, files in os.walk(source):
        folders[:] = sorted(set(folders) - SKIPPED)
        for path in (Path(folder, name) for name in sorted(files)):
            if (path.suffix in CODE or path.name.startswith(".env")) and path.is_file() and not path.is_symlink() and path.stat().st_size < 500_000:
                for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    for match in SIGN_IN.finditer(line):
                        found.setdefault(match[0], (path.relative_to(source).as_posix(), number))
    return found


def copy_kit(folder):
    for name in ("start.py", "seed.py"):
        shutil.copyfile(ROOT / "docker/kit" / name, folder / "proof" / name)


class Setup:
    def __init__(self, snapshot, folder, tries=MAX_TRIES):
        self.source, self.folder, self.left = (snapshot / "source").resolve(strict=True), folder, tries
        self.number, self.built, self.used, self.kept = 0, None, True, None
        shutil.rmtree(folder / "tries", ignore_errors=True)
        (folder / "tries").mkdir(parents=True)
        (folder / "proof").mkdir(exist_ok=True)

    def write(self, app, accounts):
        saved = self.folder / "proof/accounts.json"
        saved.write_text(json.dumps(accounts, indent=1) + "\n", encoding="utf-8")
        config = {"case": CASE, "source": str(self.source), **({} if "node" in app else {"install": "pip"}), **app, "start": ["python3", "/opt/bughunter/start.py"], "proof_files": "proof"}
        (self.folder / "app.json").write_text(json.dumps(config, indent=1) + "\n", encoding="utf-8")
        copy_kit(self.folder)
        return saved

    def left_out(self, message):
        """Where the project names a sign-in service, if this setup neither connects it nor says why not."""
        if connected(message["accounts"]) or re.search(r"(?i)openid|oidc|single sign|sign-in service", message["notes"]):
            return ""
        places = [f"`{name}` in `{file}`, line {line}" for name, (file, line) in sign_in_settings(self.source).items() if re.fullmatch(r"[\w./@()\[\] -]{1,200}", file)]
        return "; ".join(places[:4])

    def attempt(self, message):
        """Try one suggestion. Returns (passed, text for the model)."""
        self.used = False  # A mistake that is found before anything runs does not cost a try.
        app, accounts, notes = message.get("app"), message.get("accounts"), message.get("notes")
        if not isinstance(app, dict) or not isinstance(accounts, dict) or not isinstance(notes, str):
            return False, "app and accounts must be objects, and notes must be text."
        fields = APP_FIELDS["node" if "node" in app else "pip"]
        if set(app) - fields:
            return False, f"app may only have: {', '.join(sorted(fields))}. Put the start command and settings in accounts."
        saved = self.write(app, accounts)
        try:
            kit.load(saved)
            build_app.load_config(self.folder / "app.json")
        except (kit.SetupError, build_app.BuildError, OSError, ValueError, TypeError, KeyError, AttributeError) as error:
            return False, f"Not tried: {error}"
        self.used, key = True, json.dumps(app, sort_keys=True)
        if self.built != key:
            self.built = None
            code, text = tail([sys.executable, str(ROOT / "setup/build_app.py"), str(self.folder / "app.json"), "--try"], BUILD_SECONDS)
            if code:
                return False, f"The install failed:\n{text}"
            self.built = key
        code, text = tail(check_command(build_app.TRY_IMAGE), CHECK_SECONDS, json.dumps({"accounts": accounts}).encode(), ["docker", "rm", "-f", CHECK])
        if code:
            ran = "; ".join(" ".join(command).split("\n")[0][:100] for command in app.get("build", []))
            return False, f"It was installed, but the setup failed. The commands of build that ran: {ran or 'none'}. The end of the output:\n{text}"
        (self.folder / "hunt.json").write_text(json.dumps({"cases": {"idor": CASE}, "notes": hunt_notes(accounts, notes)}, indent=1) + "\n", encoding="utf-8")
        return True, "It passed: the app runs, both users are signed in, B sees the secret and A does not. Finish now."

    def answer(self, message):
        self.number += 1
        ok, text = self.attempt(message)
        self.left = 0 if self.number >= MAX_CHECKS else self.left - self.used
        (self.folder / f"tries/{self.number}.json").write_text(json.dumps({**message, "ok": ok, "answer": text}, indent=1) + "\n", encoding="utf-8")
        print(f"Try {self.number}: {'passed' if ok else text.strip().splitlines()[-1][:200]}", flush=True)
        if ok:
            first, self.kept = self.kept is None, message
            if first and self.number < MAX_CHECKS and (places := self.left_out(message)):
                self.left = EXTRA_TRIES
                print(f"It can also use a sign-in service: {places}", flush=True)
                return {"ok": False, "kept": True, "text": REMINDER.format(places=places), "left": self.left}
        return {"ok": ok, "text": text, "left": self.left}

    def finish(self):
        """Leave the files of the last setup that passed, also if later tries did not."""
        if self.kept:
            self.write(self.kept["app"], self.kept["accounts"])


def agent(*command, **options):
    return subprocess.run(["docker", "exec", *(["-i"] if "stdin" in options or "input" in options else []), AGENT, *command], **options)


def send_snapshot(snapshot, place):
    agent("sh", "-c", 'rm -rf "$1" && mkdir -p "$1/snapshot" "$1/run"', "_", place, check=True)
    receive = subprocess.Popen(["docker", "exec", "-i", AGENT, "tar", "-C", f"{place}/snapshot", "--no-same-owner", "-xf", "-"], stdin=subprocess.PIPE)
    with tarfile.open(fileobj=receive.stdin, mode="w|") as archive:
        for name in ("snapshot.json", "source"):
            archive.add(snapshot / name, name)
    receive.stdin.close()
    if receive.wait():
        raise OSError("the snapshot could not be copied into the agent container")


def drop_snapshot(place):
    """Every step gets its own copy of the app's code. Once it is done, the copy only takes up space."""
    agent("rm", "-rf", f"{place}/snapshot")


def main():
    if len(sys.argv) != 3 or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", sys.argv[2]):
        print(__doc__, file=sys.stderr)
        return 64
    snapshot, name = Path(sys.argv[1]).resolve(), sys.argv[2]
    if not (snapshot / "snapshot.json").is_file():
        print(f"{snapshot} is not a snapshot; see cli.py snapshot", file=sys.stderr)
        return 1
    if agent("sh", "-c", 'case "${OPENROUTER_API_KEY:-FAKE_}" in FAKE_*) exit 1 ;; esac').returncode:
        print("The agent has no real OpenRouter key. Run ./setup/use-real-keys.sh first.", file=sys.stderr)
        return 1
    folder, place = ROOT / "runs/apps" / name, f"/work/setup-{name}"
    if folder.exists() and not (folder / "tries").is_dir():
        print(f"{folder} was made by hand. Use another name.", file=sys.stderr)
        return 1
    folder.mkdir(parents=True, exist_ok=True)
    lock = (folder.parent / ".auto-setup.lock").open("w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("Another setup is running.", file=sys.stderr)
        return 1
    setup, summary = Setup(snapshot, folder), None
    send_snapshot(snapshot, place)
    helper = subprocess.Popen(["docker", "exec", "-i", AGENT, "python3", CLI, "prepare", f"{place}/snapshot", f"{place}/run"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        while line := helper.stdout.readline(MAX_LINE):
            message = json.loads(line)
            if "summary" in message:
                summary = message["summary"]
                break
            helper.stdin.write(json.dumps(setup.answer(message)) + "\n")
            helper.stdin.flush()
    finally:
        helper.stdin.close()
        helper.wait(timeout=60)
        subprocess.run(["docker", "rm", "-f", CHECK], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for file in ("transcript.jsonl", "cost.jsonl", "run.json"):
            copied = agent("cat", f"{place}/run/{file}", capture_output=True)
            if copied.returncode == 0:
                (folder / "tries" / file).write_bytes(copied.stdout)
        drop_snapshot(place)
        setup.finish()
    if summary is None and setup.kept:
        summary = {"result": "passed", "turns": 0, "seconds": 0, "usd": 0, "left_out": "the model stopped early, so its turns and cost are not counted here"}
    if summary is None:
        print("The setup stopped early.", file=sys.stderr)
        return 1
    print(f"{summary['result']}: {setup.number} tries, {summary['turns']} turns, {summary['seconds'] / 60:.0f} minutes, ${summary['usd']:.2f}")
    if summary["result"] != "passed":
        return 3
    if connected(setup.kept["accounts"]):
        print("The sign-in service is connected.")
    elif "left_out" in summary:
        print(f"The sign-in service is not connected: {' '.join(summary['left_out'].split())[:300]}")
    print(f"Next: python3 setup/build_app.py runs/apps/{name}/app.json, then ./setup/hunt.sh {sys.argv[1]} {name}-1 runs/apps/{name}/hunt.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())

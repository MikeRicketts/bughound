#!/usr/bin/env python3
"""See a proven bug for yourself: start a fresh copy of the app, send it the requests of the report, and throw the copy away.

    python3 setup/try_bug.py                 list the bugs that can be shown
    python3 setup/try_bug.py PROJECT/ID      show one

This takes about a minute, or several if the app must be built first. It costs nothing and uses no model. The copy has no network, holds only practice
accounts, and has the same limits as every other copy. If the bug has a draft report, its own script runs,
with any changes you made to it. The few bugs that need something on the server itself have no script, so there
the saved proof runs again.
"""
import argparse
import datetime
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import textwrap

import auto_setup
import build_app
import containers
import drafts
import poc
import second_opinion

import combine  # These two come from hunter/, which drafts puts on the path.
import confirm

RUNS = auto_setup.ROOT / "runs"
SECONDS = 180
DATE = re.compile(r"(?<![\d-])20\d\d-[01]\d-[0-3]\d(?![\d-])")
NO_NETWORK = 75  # The exit code of a build that has to download something while the containers are not running.
BUSY = ("tests/run.sh", "full-run.sh", "hunt.sh", "setup/scan.py", "setup/auto_setup.py", "setup/second_opinion.py", "setup/replay.py", "setup/known_answers.py", "setup/try_bug.py")
OUR_OWN = {  # What our own test files and server saw, which the answer of the app does not always say.
    "file_read": "This answer holds the text of a file that we put on the server, outside the app.", "file_write": "The file is now on the server, with the text of the attacker.",
    "server_opens": "Our small web server, which only the app's own machine can reach, was opened.",
}
INSIDE = '''
import importlib.util, json, subprocess, sys
sent = json.load(sys.stdin)
spec = importlib.util.spec_from_file_location("start", sent["kit"])
start = importlib.util.module_from_spec(spec)
spec.loader.exec_module(start)
open(sent["place"], "w", encoding="utf-8").write(sent["script"])
running = []
try:
    app, port = start.start_app(sent["accounts"], sent["names"])
    running = [app, *(start.launch(command, sent["accounts"], sent["names"]) for command in sent["accounts"].get("workers", []))]
    done = subprocess.run([sys.executable, sent["place"], str(port)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=sent["seconds"])
    # The app prints to the same place, so each line starts with a word that only the caller knows.
    print("".join(f"\\n{sent['mark']}{line}" for line in [*done.stdout.splitlines(), f"EXIT {done.returncode}"]), flush=True)
finally:
    for process in running:
        process.kill()
'''


class TryError(Exception):
    pass


def bugs(runs):
    """Every proven bug with a proof that can run again, as {PROJECT/ID: (list folder, finding)}."""
    found = {}
    for path in sorted((runs / "hunts").glob("*-all/all.json")):
        for finding in json.loads(path.read_text(encoding="utf-8"))["findings"]:
            if combine.proven(finding) and (finding.get("proof") or {}).get("proof") and finding["proof"].get("app") and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,80}", str(finding["id"])):
                found[f"{path.parent.name.removesuffix('-all')}/{finding['id']}"] = (path.parent, finding)
    return found


def choose(name, found):
    """The full name of the bug that a person means. The project may be left out if only one has this ID."""
    wanted = name.removesuffix(".py").removesuffix(".md")
    fits = [full for full in found if full == wanted or full == wanted.replace("-all/", "/") or full.split("/", 1)[1] == wanted]
    if len(fits) != 1:
        raise TryError(f"{len(fits)} projects have a bug with this ID. Write one of: {', '.join(fits)}" if fits else f"no proven bug is called {name}. Without a name, this prints all of them")
    return fits[0]


def others(proc=Path("/proc"), own=None):
    """What is running now that uses the same container. Two at once would disturb each other."""
    for path in proc.glob("[0-9]*/cmdline"):
        try:
            words = path.read_bytes().decode("utf-8", "replace").split("\0")
        except OSError:
            continue  # It ended meanwhile.
        if path.parent.name != own and (hit := next((name for name in BUSY for word in words[:4] if word == name or word.endswith("/" + name)), None)):
            return hit
    return None


def run_script(accounts, script, image=build_app.TRY_IMAGE):
    """Run a report's script inside a fresh copy. Returns (exit code or None if the copy did not start, what it printed)."""
    mark = secrets.token_hex(12)
    sent = {"accounts": accounts, "script": script, "names": poc.PASSWORDS, "mark": mark, "kit": "/opt/bughunter/start.py", "place": "/tmp/report.py", "seconds": SECONDS - 60}
    command = auto_setup.check_command(image)[:-1] + [INSIDE]
    _, text = auto_setup.tail(command, SECONDS, json.dumps(sent).encode(), ["docker", "rm", "-f", auto_setup.CHECK], 200_000)
    return result(text, mark)


def result(text, mark):
    lines = [line[len(mark):] for line in text.splitlines() if line.startswith(mark)]
    if not lines or not re.fullmatch(r"EXIT -?\d+", lines[-1]):
        return None, text[-2000:]
    return int(lines[-1][5:]), "\n".join(lines[:-1]).strip()


def run_proof(accounts, proof, image=build_app.TRY_IMAGE):
    """Run a saved proof again, for bugs without a script."""
    done = second_opinion.Proofs(accounts, lambda *args, **more: second_opinion.answers(*args, image=image, **more)).run(proof)
    answers, lines = [json.loads(line) for line in (done.get("answers") or "").splitlines()], []
    for number, (step, line) in enumerate(zip(proof["steps"], drafts.request_lines(proof))):
        lines.append(re.sub(r"\*\*|`", "", line))
        if number < len(answers) and poc.matters(step):
            status, headers = answers[number]["status"], {name.title(): value for name, value in answers[number]["headers"]}
            lines.append(f"      answer: {status} {http.client.responses.get(status, '')}, {poc.look((status, headers, answers[number]['body']))}")
        if number < len(answers) and step.get("decides") and done.get("proven") and proof["kind"] in OUR_OWN:
            lines.append(f"      {OUR_OWN[proof['kind']]}")
    return 0 if done.get("proven") else 1, "\n".join([*lines, "", "The bug is there." if done.get("proven") else f"The bug was not shown: {done.get('refused') or done['reason']}"])


def make(path):
    """Make the image of the copy. Returns the exit code and pages of output, which only matter if it fails."""
    code = f"""import sys; sys.path.insert(0, sys.argv[1]); import build_app
try: build_app.build(sys.argv[2], trying=True)
except build_app.NoNetwork: sys.exit({NO_NETWORK})"""
    process = subprocess.Popen([sys.executable, "-c", code, str(auto_setup.ROOT / "setup"), str(path)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        text, _ = process.communicate()
    except KeyboardInterrupt:  # A download pauses two other containers. Give it the time to start them again.
        process.communicate()
        raise
    return process.returncode, text


def build(path):
    """Make the image of the copy. Only a download needs the containers, so they run just for that."""
    code, text = make(path)
    if code == NO_NETWORK:
        print("The packages of this app are not here yet. Downloading them can take a few minutes.", flush=True)
        try:
            with containers.running():
                code, text = make(path)
        except containers.NotStarted as error:
            raise TryError(f"{error}, so the app could not be built. This says nothing about the bug") from error
    if code:
        log = RUNS / "try-build.log"
        log.write_text(text, encoding="utf-8")
        why = next((line for line in reversed(text.splitlines()) if line.strip()), "no output").strip().removeprefix("build_app.BuildError: ")
        raise TryError(f"the copy could not be built, which says nothing about the bug. The last line was: {plain(why)[:300]}\nThe whole output is in {address(log)}")


def moved(steps, made, today):
    """New dates for a test that was made for that day or later, once one of them has passed: {old: new}.
    Each is as far from today as it was then. A date that had passed already stays, because the test may need that."""
    days = {}
    for text in DATE.findall(json.dumps(steps)):
        try:
            days[text] = datetime.date.fromisoformat(text)
        except ValueError:
            continue  # Such as 2026-02-31, which may be there on purpose.
    days = {text: day for text, day in days.items() if day >= made}
    return {text: (day + (today - made)).isoformat() for text, day in days.items()} if any(day < today for day in days.values()) else {}


def show(folder, finding, build=build):
    """Returns (exit code or None, what happened)."""
    proof = finding["proof"]
    utc = datetime.timezone.utc  # The copy has the same clock.
    made = datetime.date.fromisoformat(proof["day"]) if proof.get("day") else datetime.datetime.fromtimestamp((folder / "all.json").stat().st_mtime, utc).date()
    dates = moved(proof["proof"]["steps"], made, datetime.datetime.now(utc).date())
    current = lambda text: DATE.sub(lambda date: dates.get(date[0], date[0]), text)
    app = RUNS / "apps" / proof["app"]
    accounts, _ = second_opinion.about(app)
    auto_setup.copy_kit(app)
    build(app / "app.json")
    own = folder / "reports" / f"{finding['id']}.py"
    script = own.read_text(encoding="utf-8") if own.is_file() else poc.script(finding, drafts.account_steps(proof["proof"], accounts), own.name)
    if dates:
        print(f"\nThis test is from {made} and has dates that have passed, so this run uses {', '.join(f'{new} instead of {old}' for old, new in sorted(dates.items()))}.", flush=True)
    return run_script(confirm.on_its_own_key(proof["proof"], accounts), current(script)) if script else run_proof(accounts, json.loads(current(json.dumps(proof["proof"]))))


def plain(value):
    """Text of a model or of a stranger's app, without signs that steer a terminal."""
    return "".join(letter if letter.isprintable() or letter == "\n" else " " for letter in str(value or ""))


def start_of(value, room):
    """The first whole sentences that fit, or the start of the first one."""
    sentences, kept = re.split(r"(?<=[.!?]) +(?=[A-Z])", " ".join(plain(value).split())), ""
    for sentence in sentences:
        if len(kept) + len(sentence) > room:
            break
        kept = f"{kept} {sentence}".strip()
    return kept or textwrap.shorten(sentences[0], room, placeholder=" ...")


def about(finding):
    """What a person should know before the requests: what the bug leads to, and what somebody needs for it."""
    problem = ((finding.get("challenge") or {}).get("report") or {}).get("problem") or finding.get("impact") or finding.get("summary")
    parts = [plain(finding["title"]), start_of(problem, 420), f"What an attacker needs: {start_of(finding['attacker_needs'], 220)}" if finding.get("attacker_needs") else ""]
    return "\n\n".join(textwrap.fill(part, 110) for part in parts if part)


def address(path):
    """Where a person finds a file. On Windows the Linux path does not open."""
    distro = os.environ.get("WSL_DISTRO_NAME")
    return f"\\\\wsl.localhost\\{distro}" + str(path).replace("/", "\\") if distro else str(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("bug", nargs="?", metavar="PROJECT/ID")
    options = parser.parse_args()
    found = bugs(RUNS)
    if not options.bug:
        for name, (folder, finding) in found.items():
            print(f"{name}\n    {(finding.get('challenge') or {}).get('severity') or finding.get('severity')}: {finding['title'][:150]}")
        print(f"\n{len(found)} proven bugs. Show one with: bughound try PROJECT/ID")
        return 0
    try:
        name = choose(options.bug, found)
        if running := others(own=str(Path("/proc/self").resolve().name)):
            raise TryError(f"{running} is running and uses the same container. Try again when it is done")
        folder, finding = found[name]
        containers.warn()
        print(f"{about(finding)}\n\nMaking a fresh copy of the app. This takes about half a minute.", flush=True)
        code, text = show(folder, finding)
    except (TryError, OSError, ValueError) as error:
        print(f"Could not try it: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nStopped. Nothing is left running.", file=sys.stderr)
        return 130
    if code is None:
        print(f"The copy did not start, so this says nothing about the bug. The end of its output:\n{text}", file=sys.stderr)
        return 2
    print(f"\n{plain(text)}")
    if code == 0:
        print(textwrap.fill(" ".join(drafts.RESULTS[finding["proof"]["proof"]["kind"]]), 110))
    print(f"\nIn the code: bughound show {name}")
    if (report := folder / "reports" / f"{finding['id']}.md").is_file():
        print(f"Draft report: {address(report)}")
    return 0 if code == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

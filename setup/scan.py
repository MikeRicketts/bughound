#!/usr/bin/env python3
"""Take a GitHub project through every stage: copy, set up, read, check, prove, list, and draft reports.

    python3 setup/scan.py https://github.com/OWNER/REPO [--limit DOLLARS] [--notes FILE] [--no-setup]

It reads everything first, shows the list, and asks which findings a second model should check and prove.
It loads the real keys itself and always puts the fake ones back. It never spends more than the limit
on one project ($15 if you do not say). Run the same command again to go on after a stop or with a
higher limit: finished steps are kept. Nothing is sent to the project. The app only runs in containers.
Results: runs/overview/viewer/index.html shows every finding next to its code, and runs/overview/overview.xlsx lists them all.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "setup")]
import challenge
import combine
import compare
import drafts
import llm
import overview
import report
import snapshot
import viewer

CLI, AGENT = str(ROOT / "hunter/cli.py"), "bughunter-agent"
AT_ONCE = 6
READING, SECOND = (0.03, 0.09), (0.03, 0.06)  # Dollars for one area with everything that comes before the checks, and what the second look adds. From ten full scans up to 2026-12-31.
CHECK, CHECK_MANY, CHECK_LOW = (0.06, 0.40), 0.20, 0.01  # Dollars for checking one finding: in a cheap group of four and in the dearest, at most on average over many, and one that is rated low. From 35 groups up to 2027-01-01.
PICKS = re.compile(r"best|all|none|[0-9][0-9, -]*")
LEVELS = ("critical", "high", "medium", None, "low")
REFUSED = re.compile(r"HTTP 40[123]")  # An empty or refused account fails every request.
NOTES = """There is no running copy of this app yet. Read its README first, to learn what it is for and what it shares on purpose. The people who matter are two ordinary users who do not trust each other, and a visitor without an account. If the app has roles, somebody whose role should not allow a task matters too. What a user did not share is private to that user. What the documentation describes as shared or public is not a bug, and neither is what the owner of the server can do to their own server."""
DOCS_NOTE = f" The app's documentation has a repo of its own. A copy of it is in {snapshot.DOCS}/, which is not part of the app."
CREDIT = """import json, os, urllib.request
request = urllib.request.Request("https://openrouter.ai/api/v1/credits", headers={"Authorization": "Bearer " + os.environ["OPENROUTER_API_KEY"]})
found = json.load(urllib.request.urlopen(request, timeout=20))["data"]
print(f"{found['total_credits'] - found['total_usage']:.2f}")"""


class ScanError(Exception):
    pass


def run(*command, log=None, **options):
    """Run a command and return (exit code, output). With log, the output also goes to that file."""
    done = subprocess.run([str(part) for part in command], cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", **options)
    if log:
        with log.open("a", encoding="utf-8") as file:
            file.write(done.stdout)
    return done.returncode, done.stdout


def must(what, *command, **options):
    code, text = run(*command, **options)
    if code:
        raise ScanError(f"{what} failed:\n{text[-1500:]}")
    return text


def short(url):
    """A name for the folders. It only has letters that every part of the tool accepts."""
    return re.sub(r"[^a-z0-9]+", "-", combine.repo_name(url).split("/")[1].lower()).strip("-")[:16].strip("-") or "app"


def fetch(url, folder, version=None):
    """Copy the newest code, or a version that the project tagged. Nothing from it is run."""
    repo, copy = folder / "repo", folder / "snapshot"
    if not (copy / "snapshot.json").is_file():
        if not (repo / ".git").exists():
            must("The download", "git", "clone", "-q", "--depth", "1", "--no-recurse-submodules", *(["--branch", version] if version else []), url, repo, timeout=600,
                 env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"})
        print(must("The copy", sys.executable, CLI, "snapshot", repo, copy).splitlines()[0], flush=True)
    return copy


def add_docs(folder, copy):
    """Some projects keep their documentation in another repo. It says what is meant to be that way, so the models get it too.
    Only its texts are taken. A scan can do without them, so nothing here stops it."""
    details, repo = json.loads((copy / "snapshot.json").read_text(encoding="utf-8")), folder / "docs-repo"
    if "docs" in details or (folder / "areas").is_dir():  # What is read already had another opening.
        return
    code, text = run(sys.executable, CLI, "docs", copy)
    found = (text.strip().splitlines() or [""])[-1]
    if not code and combine.REPO.match(found):
        if not (repo / ".git").exists():
            code, text = run("git", "clone", "-q", "--depth", "1", "--no-recurse-submodules", found, repo, env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"})
        if not code:
            code, text = run(sys.executable, CLI, "docs", copy, repo)
            found = (text.strip().splitlines() or [""])[-1]
        if not code:
            print(f"  {found}", flush=True)
    if code:
        print(f"  The project's separate documentation could not be added: {(text.strip().splitlines() or ['no output'])[-1][:200]}", flush=True)


def areas(copy, folder, notes):
    place, config = folder / "areas", folder / "read.json"
    if not place.is_dir():
        config.write_text(json.dumps({"cases": {}, "role": "read_cheap", "notes": notes}, indent=1) + "\n", encoding="utf-8")
        must("Splitting the app", sys.executable, CLI, "areas", copy, config, place)
    found = sorted(place.glob("area-*.json"))
    if not found:
        raise ScanError("No entry points were found, so there is nothing to read. The tool looks for web apps." + (f" {len(unread(folder))} files could not be read, see {(place / 'unread.json').relative_to(ROOT)}." if unread(folder) else ""))
    return found


def unread(folder):
    """The files whose addresses nobody was sent to, because the code in them could not be taken apart."""
    path = folder / "areas/unread.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []


def spent(name):
    """What this project has cost so far, over all runs."""
    places = [*(ROOT / "runs/hunts").glob(f"{name}-read-*/cost.jsonl"), *(ROOT / "runs/hunts" / f"{name}-all").glob("opinions/*/cost.jsonl"), ROOT / "runs/apps" / name / "tries/cost.jsonl"]
    return sum(map(overview.spent, places))


def ask_second(configs, second):
    """Say in each area whether its reader takes a second look at what it dismissed. An area that is read already only gets the second look."""
    for config in configs:
        data = json.loads(config.read_text(encoding="utf-8"))
        if data["area"].get("recheck", True) != second:
            data["area"]["recheck"] = second
            config.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")


def looked(folder):
    """Whether the second look at what the reader dismissed was taken."""
    try:
        return json.loads((folder / "coverage.json").read_text(encoding="utf-8")).get("recheck") is not None
    except (OSError, ValueError):
        return False


def flagged(name, configs):
    """How many places the readers found suspicious and then called safe, in how many areas. Areas with a second look do not count."""
    counts = []
    for config in configs:
        try:
            data = json.loads((place(name, config) / "coverage.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if data.get("recheck") is None:
            counts.append(sum((item.get("settled") or {"result": "blocked"})["result"] == "blocked" for item in data.get("suspicions") or []))
    return sum(counts), sum(map(bool, counts))


def read_done(folder, second=False):
    """A hunt that stopped at a limit is done. One that the account refused is not, nor one that still needs its second look."""
    try:
        summary = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not summary.get("finished") and REFUSED.search(str(summary.get("error"))):
        return False
    return not second or summary.get("stopped") == "repeating" or looked(folder)  # A reader that went in circles gets none.


def place(name, config):
    """The result folder of one area."""
    return ROOT / "runs/hunts" / f"{name}-read-{config.stem.removeprefix('area-')}"


def left_over(name, configs, second=False):
    """The areas that nobody has read yet, or that still need their second look."""
    return [config for config in configs if not read_done(place(name, config), second)]


def read(copy, name, configs, folder, budget, cap, second=False):
    """Read every area with the cheap model, several at a time, while the budget lasts. Returns the result folders."""
    refused, skipped, running, change = [], [], [], threading.Condition()

    def one(config):
        out = place(name, config)
        if read_done(out, second) or refused:
            return out
        with change:  # Every hunt that still runs counts with the most it can cost. Most cost far less, so wait for them.
            while spent(name) + (len(running) + 1) * cap > budget and running:
                change.wait()
            if refused:
                return out
            if spent(name) + cap > budget:
                skipped.append(out)
                return out
            running.append(out)
        try:
            _, text = run(ROOT / "setup/hunt.sh", copy, out.name, config, log=folder / f"{config.stem}.log")
            if found := re.search(REFUSED.pattern + ".{0,80}", text):
                refused.append(found[0])
            print(f"  {config.stem}: {'done' if read_done(out, second) else 'no result, see ' + str((folder / f'{config.stem}.log').relative_to(ROOT))}", flush=True)
        finally:
            with change:
                running.remove(out)
                change.notify_all()
        return out
    with ThreadPoolExecutor(AT_ONCE) as pool:
        outs = list(pool.map(one, configs))
    if refused:
        raise ScanError(f"The model account refused the requests ({refused[0]}). Check the credit and run the same command again.")
    good = [out for out in outs if (out / "findings.json").is_file()]
    failed = [out.name for out in outs if not read_done(out, second) and out not in skipped]
    if skipped:
        print(f"  {len(skipped)} of {len(outs)} areas were not read, to keep enough for checking.", flush=True)
    print(f"  Read {len(outs) - len(failed) - len(skipped)} of {len(outs)} areas. {len(good)} of them had findings." + (f" No result: {', '.join(failed)}." if failed else ""), flush=True)
    return good


def compared(copy, name, folder, configs, budget, cap):
    """One more conversation over the whole app, about places that do the same job. Returns its result folder, or None."""
    out, config, outs = ROOT / "runs/hunts" / f"{name}-read-compare", folder / "compare.json", ROOT / "runs/hunts"
    if not read_done(out):
        lines = compare.listing(json.loads(path.read_text(encoding="utf-8")) for path in sorted(outs.glob(f"{name}-read-*/coverage.json")))
        if len(lines) < 2 or not all(read_done(place(name, part)) for part in configs):
            return None  # It runs once, so it waits until every part was read.
        if spent(name) + cap > budget:
            print("  The parts were not compared with each other, to stay below the limit.", flush=True)
            return None
        if not config.is_file():  # A run that goes on needs the same opening.
            notes = json.loads(configs[0].read_text(encoding="utf-8")).get("notes", "")
            config.write_text(json.dumps({"cases": {}, "role": "compare", "notes": notes, "compare": lines}, indent=1) + "\n", encoding="utf-8")
        _, text = run(ROOT / "setup/hunt.sh", copy, out.name, config, log=folder / "compare.log")
        found = [line for line in text.splitlines() if line.startswith("Compared ")]
        print("  " + (found[-1] if found else "The parts could not be compared, see " + str((folder / "compare.log").relative_to(ROOT))), flush=True)
    return out if (out / "findings.json").is_file() else None


def set_up(copy, name, folder):
    """Returns whether a tested copy of the app is there."""
    app = ROOT / "runs/apps" / name
    if not (app / "hunt.json").is_file():
        _, text = run(sys.executable, ROOT / "setup/auto_setup.py", copy, name, log=folder / "setup.log")
        lines = [line for line in text.strip().splitlines() if not line.startswith("Next:")]  # That is the way without this program.
        print("  setup: " + (lines or ["no output"])[-1][:300], flush=True)
    return (app / "hunt.json").is_file()


def replayed(copy, name, folder):
    """Every ordinary request of the app, repeated as somebody else on fresh copies. Returns the result folder, or None."""
    out = ROOT / "runs/hunts" / f"{name}-read-replay"
    if not (out / "findings.json").is_file() and (not read_done(out) or (out / "list.json").is_file()):  # A list that is paid for can be tried again.
        _, text = run(sys.executable, ROOT / "setup/replay.py", copy, name, out, log=folder / "replay.log")
        print("  replay: " + (text.strip().splitlines() or ["no output"])[-1][:300], flush=True)
    return out if (out / "findings.json").is_file() else None


def prepare(copy, name, folder):
    """Set the app up and try it out while the areas are still being read. A replay that fails costs only its own findings."""
    ready = set_up(copy, name, folder)
    return ready, replayed(copy, name, folder) if ready else None


def merge(combined, good, known):
    """One list of everything that was read. What was found out about a finding before stays with it."""
    path = combined / "all.json"
    before = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    seen, twice = combined / "read.json", combined / "read-twice.json"  # The hunts that are in the list, and those with a second look. A finding can drop out when repeats are folded.
    names, second = sorted(out.name for out in good), sorted(out.name for out in good if looked(out))
    same = [not file.is_file() or json.loads(file.read_text(encoding="utf-8")) == now for file, now in ((seen, names), (twice, second))]
    if before and all(same):
        return
    print("  " + must("Combining", sys.executable, CLI, "combine", combined, *good, "--known", known).strip(), flush=True)
    seen.write_text(json.dumps(names) + "\n", encoding="utf-8")
    twice.write_text(json.dumps(second) + "\n", encoding="utf-8")
    if before:
        old, data = {(f.get("id"), f["title"]): f for f in before["findings"]}, json.loads(path.read_text(encoding="utf-8"))
        for finding in data["findings"]:
            finding.update({key: value for key, value in old.get((finding.get("id"), finding["title"]), {}).items() if key in ("challenge", "proof")})
        combine.save(data, combined)


def folded(copy, folder, combined):
    """Fold repeats into one finding each, so that nobody has to choose between two names of one bug. Returns whether that worked."""
    data = json.loads((combined / "all.json").read_text(encoding="utf-8"))
    if data.get("grouped") or len(data["findings"]) < 2:
        return True
    code, text = run(sys.executable, ROOT / "setup/second_opinion.py", copy, combined, "--group", log=folder / "opinion.log")
    print("  " + (text.strip().splitlines() or ["no output"])[-1][:300], flush=True)
    return not code


def check(copy, name, folder, combined, ready, limit, findings):
    """Let the second model check these findings. Returns its exit code: 0 if it got to all of them."""
    code, text = run(sys.executable, ROOT / "setup/second_opinion.py", copy, combined, "--limit", f"{limit:.2f}", "--only", ",".join(f["id"] for f in findings), *(["--app", name] if ready else []), log=folder / "opinion.log")
    print("  " + (text.strip().splitlines() or ["no output"])[-1][:300], flush=True)
    if code:
        print(f"  The check did not finish. The list is still there; run the same command to go on. See {(folder / 'opinion.log').relative_to(ROOT)}", flush=True)
    return code


def unchecked(combined):
    """The findings that nobody checked, the worst first, as (number, finding), and how many numbers there are. A finding keeps its number."""
    path, findings = combined / "numbers.json", json.loads((combined / "all.json").read_text(encoding="utf-8"))["findings"]
    numbers = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    for finding in sorted(findings, key=level):
        numbers.setdefault(finding["id"], len(numbers) + 1)
    path.write_text(json.dumps(numbers) + "\n", encoding="utf-8")
    return sorted(((numbers[f["id"]], f) for f in findings if not f.get("challenge")), key=lambda row: (level(row[1]), row[0])), len(numbers)


def level(finding):
    """Where a finding goes in the list. One without a rating comes from plain code."""
    return LEVELS.index(finding.get("severity") if finding.get("severity") in LEVELS else None)


def price(findings):
    """What checking these usually costs, in words. One finding can cost six times as much as another, and over many that evens out."""
    small = sum(1 for f in findings if challenge.minor(f))
    rest = len(findings) - small
    if not rest:
        return f"about ${max(small, 1) * CHECK_LOW:.2f}"
    low, high = (rest * one + small * CHECK_LOW for one in (CHECK[0], CHECK[1] if rest <= 8 else CHECK_MANY))
    return f"${low:.2f} to ${high:.2f}"


def picked(text, rows, last):
    """The findings that somebody means: best (all that are not rated low), all, none, or numbers such as 1,4,7-9."""
    text = text.strip().lower()
    if text in ("best", "all", "none"):
        return [f for _, f in rows if text == "all" or text == "best" and not challenge.minor(f)]
    wanted = set()
    for part in re.split(r"[,\s]+", re.sub(r"\s*-\s*", "-", text.strip(", "))):
        found = re.fullmatch(r"([0-9]{1,4})(?:-([0-9]{1,4}))?", part)
        if not found or not 1 <= int(found[1]) <= int(found[2] or found[1]) <= last:
            raise ValueError(f"{part!r} is not a number in the list")
        wanted |= set(range(int(found[1]), int(found[2] or found[1]) + 1))
    return [f for number, f in rows if number in wanted]  # What is checked already stays as it is.


def choose(name, combined, wanted, left, ask):
    """Show what nobody has checked yet, and let a person say what is worth the money. Returns those findings."""
    rows, last = unchecked(combined)
    if not rows:
        print("  Nothing is left to check.", flush=True)
        return []
    best = picked("best", rows, last)
    print(f"  Nobody has checked these {len(rows)} findings yet, and some will be wrong. To see them next to their code: bughound show {name}\n", flush=True)
    for number, finding in rows:
        print(f"  {number:>3}  {finding.get('severity') or 'not rated':9}  {viewer.clean(' '.join(finding['title'].split()))[:170]}")
    print(f"\n  Checking one usually costs ${CHECK[0]:.2f} to ${CHECK[1]:.2f}, or about ${CHECK_LOW:.2f} if it is rated low. ${left:.2f} is left under your limit.", flush=True)
    if wanted:
        try:
            chosen = picked(wanted, rows, last)
            if chosen:
                print(f"  Checking {'this one' if len(chosen) == 1 else f'these {len(chosen)}'} usually costs {price(chosen)}.", flush=True)
            return chosen
        except ValueError as error:
            print(f"  {error}.", flush=True)
    while ask:
        try:
            answer = input("  Which ones should be checked? " + (f"Press Enter for the {len(best)} that are not rated low ({price(best)}), or type" if best else "Press Enter for none, or type") + " numbers such as 1,4,7-9, all or none: ")
            return picked(answer if answer.strip() else "best", rows, last)
        except EOFError:
            break
        except ValueError as error:
            print(f"  {error}.", flush=True)
    print("  Nothing was checked. To go on, run the same command with --check and the numbers, such as --check 1,4,7-9." + (f" --check best takes the {len(best)} that are not rated low, for {price(best)}." if best else ""), flush=True)
    return []


def ask_again(path):
    """Forget opinions that were only read, so that they are checked on the running copy."""
    data = json.loads(path.read_text(encoding="utf-8"))
    for finding in data["findings"]:
        opinion = finding.get("challenge") or {}
        if opinion and not opinion.get("tests") and opinion.get("verdict") != "wrong" and not combine.proven(finding):
            del finding["challenge"]
    combine.save(data, path.parent)


def results(path):
    """The few lines that matter, worst first."""
    findings = json.loads(path.read_text(encoding="utf-8"))["findings"]
    proven = [f for f in findings if combine.proven(f)]
    agreed = [f for f in findings if not combine.proven(f) and (f.get("challenge") or {}).get("verdict") == "holds"]
    lines = [f"{len(findings)} findings: {len(proven)} proven, {len(agreed)} more that the second model agrees with."]
    for what, chosen in (("PROVEN", proven), ("AGREED", agreed)):
        lines += [f"  {what}{', MAYBE INTENDED' if what == 'PROVEN' and (f.get('challenge') or {}).get('verdict') == 'unsure' else ''} ({(f.get('challenge') or {}).get('severity') or f.get('severity')}): {f['title'][:140]}" for f in chosen[:10]]
    return lines + ["Proven shows what the app does. Whether the project wants that is for you to decide."]


def keys(on):
    code, text = run(ROOT / "setup/use-real-keys.sh", *([] if on else ["off"]))
    if code and on:
        raise ScanError(f"The keys could not be loaded: {text.strip()[-300:]}")
    if not on:
        fake = run("docker", "exec", AGENT, "sh", "-c", 'case "$OPENROUTER_API_KEY" in FAKE_*) exit 0 ;; esac; exit 1')[0] == 0
        print("The fake keys are back." if fake else "WARNING: the real keys may still be loaded. Run ./setup/use-real-keys.sh off", flush=True)


def dollars(amount):
    return f"${amount:.0f}" if amount >= 1 else f"${amount:.2f}"


def somebody():
    """Whether a person can answer a question."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def agree(limit, before, unread, least, ask, second=False):
    """Say what reading the rest will probably cost. If the limit looks too low for that and a few checks, let a person change it.
    Returns the limit. It is only a guess from other projects, so it never stops a scan by itself."""
    if not unread:
        return limit
    low, high = (unread * (one + (more if second else 0)) for one, more in zip(READING, SECOND))
    enough = math.ceil(before + high + least)  # A check does not start with less than least.
    print(f"  Reading {'all of them' if not before else f'the {unread} that are left'} usually costs {dollars(low)} to {dollars(high)}. Then you choose what gets checked, at ${CHECK[0]:.2f} to ${CHECK[1]:.2f} a finding.", flush=True)
    if limit >= enough:
        return limit
    print(f"  Your limit of ${limit:.2f} {'may not' if limit >= before + low + least else 'will probably not'} cover that. ${enough} should be enough to read everything and check some of it. With less, it does what fits, and you can go on later with a higher limit.", flush=True)
    while ask:
        try:
            answer = input(f"  Type a new limit in dollars, press Enter to keep ${limit:.2f}, or type q to stop: ").strip().lower()
        except EOFError:
            answer = "q"
        if not answer:
            break
        if answer in ("q", "quit", "stop"):
            raise ScanError("Nothing was spent.")
        try:
            new = float(answer.removeprefix("$").replace(",", "."))
        except ValueError:
            new = math.nan
        if math.isfinite(new) and new > before:
            return new
        print("  That is not an amount" + (f" above the ${before:.2f} that is spent already." if before else " above zero."), flush=True)
    return limit


def scan(options):
    name, roles = short(options.url), llm.load_config()["roles"]
    url = f"https://github.com/{combine.repo_name(options.url)}"
    if run("pgrep", "-f", "tests/run.sh|full-run.sh")[0] == 0:
        raise ScanError("The test suite is running. Wait until it is done.")
    if options.version and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,60}", options.version):
        raise ScanError("A version is the name of a tag, such as v1.2.0.")
    if options.check and not PICKS.fullmatch(options.check.strip().lower()):
        raise ScanError("--check takes best, all, none, or numbers from the list, such as 1,4,7-9.")
    folder = ROOT / "runs/scans" / "-".join([name, *([re.sub(r"[^a-z0-9]+", "-", options.version.lower())] if options.version else []), *(["blind"] if options.blind else [])])
    folder.mkdir(parents=True, exist_ok=True)
    print(f"1. Copy {url}" + (f" at {options.version}" if options.version else ""), flush=True)
    copy = fetch(url, folder, options.version)
    known = folder / "known.json"
    if options.blind:
        known.write_text(json.dumps({"repo": combine.repo_name(url), "complete": False, "items": [], "policy": None, "policy_checked": False, "private_reports": None, "newer": None}) + "\n", encoding="utf-8")
        print("  Public reports were left out, so no model sees them.", flush=True)
    else:
        code, text = run(sys.executable, CLI, "known", copy, known)
        if code and not known.is_file():
            raise ScanError(f"Looking up public reports failed:\n{text[-1500:]}")
        print("\n".join(f"  {line}" for line in text.strip().splitlines()), flush=True)
        if code:  # GitHub answers 60 anonymous requests an hour, and an earlier run saved its answer.
            print(f"  The public reports saved on {time.strftime('%Y-%m-%d %H:%M', time.localtime(known.stat().st_mtime))} are used instead.", flush=True)
    name = f"{name}-{json.loads((copy / 'snapshot.json').read_text(encoding='utf-8'))['commit'][:7]}"
    if not options.version and not options.blind:  # It is about the newest version, and can name bugs that are fixed.
        add_docs(folder, copy)
    docs = (copy / "source" / snapshot.DOCS).is_dir()
    configs = areas(copy, folder, (options.notes.read_text(encoding="utf-8") if options.notes else NOTES) + DOCS_NOTE * docs)
    caps = {role: roles[role]["cap_usd"] for role in ("read_cheap", "compare", "setup", "group", "requests")}
    ask_second(configs, options.second_look)
    if options.second_look:
        caps["read_cheap"] += roles["recheck"]["cap_usd"]  # The same hunt runs both.
    before = spent(name)
    least = roles["challenge"]["cap_usd"] + caps["group"]  # Without this much, nothing can be checked.
    done = options.no_setup or (ROOT / "runs/apps" / name / "hunt.json").is_file()
    listed = options.no_setup or (ROOT / "runs/hunts" / f"{name}-read-replay/run.json").is_file()
    print(f"  {len(configs)} areas." + (f" ${before:.2f} is spent on this project already." if before else ""), flush=True)
    options.limit = agree(options.limit, before, len(left_over(name, configs, options.second_look)), least, somebody(), options.second_look)
    budget = options.limit - least - (0 if done else caps["setup"]) - (0 if listed else caps["requests"])  # What is left for reading.
    print(f"  It stops before this project has cost more than ${options.limit:.2f}.", flush=True)
    if missed := unread(folder):
        print(f"  {len(missed)} files could not be read, so pages in them may be missing from the areas:", flush=True)
        print("\n".join(f"    {item['file']!r} ({item['why']})" for item in missed[:20]) + (f"\n    and {len(missed) - 20} more, see {(folder / 'areas/unread.json').relative_to(ROOT)}" if len(missed) > 20 else ""), flush=True)
    if budget < caps["read_cheap"]:
        raise ScanError(f"${options.limit:.2f} is too low, so nothing was spent. It needs at least ${options.limit - budget + caps['read_cheap']:.2f}.")
    if run("docker", "exec", AGENT, "true")[0]:
        raise ScanError("The containers are not running. Run ./setup/start.sh first.")
    combined = ROOT / "runs/hunts" / f"{name}-all"
    try:
        keys(True)
        code, credit = run("docker", "exec", AGENT, "python3", "-c", CREDIT)
        print(f"  OpenRouter credit: {'$' + credit.strip() if not code else 'could not be read'}", flush=True)
        if not code and re.fullmatch(r"-?[0-9]+\.[0-9]+", credit.strip()) and float(credit) < options.limit - before:
            print(f"  WARNING: that is less than the ${options.limit - before:.2f} that this scan may still spend. If it runs out, add credit and run the same command to go on.", flush=True)
        print("2. Set the app up and repeat its requests as somebody else, and read all of it at the same time", flush=True)
        with ThreadPoolExecutor(1) as pool:
            waiting = None if options.no_setup else pool.submit(prepare, copy, name, folder)
            good = read(copy, name, configs, folder, budget, caps["read_cheap"], second=options.second_look)
            if good and (more := compared(copy, name, folder, configs, budget, caps["compare"])):
                good.append(more)
            ready, tried = waiting.result() if waiting else ((ROOT / "runs/apps" / name / "hunt.json").is_file(), None)
            if tried:
                good.append(tried)
        if not good:
            raise ScanError("Reading gave no results. See the logs in " + str(folder.relative_to(ROOT)))
        merge(combined, good, known)
        only_read = folder / "only-read"
        if not ready:
            only_read.touch()
        elif only_read.exists():
            ask_again(combined / "all.json")
            only_read.unlink()
        whole = folded(copy, folder, combined)
    finally:
        keys(False)  # Also while somebody thinks about the list.
    count, where = flagged(name, configs)
    if count:
        print(f"  The reader flagged {count} more place{'' if count == 1 else 's'} and then decided that {'it was' if count == 1 else 'they were'} safe. In earlier scans, a second look at those found 0 to 3 more bugs in a project, rated medium or low. It would cost up to about {dollars(where * SECOND[1])}. To add it, run the same command with --second-look.", flush=True)
    print("3. Choose what gets checked", flush=True)
    chosen = choose(name, combined, options.check, options.limit - spent(name), somebody()) if whole else print("  The list could not be sorted out yet. Run the same command again to go on.", flush=True)
    if chosen:
        print(f"4. A second model checks {len(chosen)} finding{'' if len(chosen) == 1 else 's'}" + (" and proves what it can" if ready else ". It can only read, because the app was not set up"), flush=True)
        try:
            keys(True)
            check(copy, name, folder, combined, ready, options.limit - spent(name), chosen)
        finally:
            keys(False)
    if options.blind:
        (combined / "blind").touch()  # A test of the tool. It does not belong in the list of projects.
    (combined / "unread.json").write_text(json.dumps(missed) + "\n", encoding="utf-8")  # For the page of this project.
    print("5. Results", flush=True)
    print("\n".join(results(combined / "all.json")), flush=True)
    if missed:
        print(f"Not covered: {len(missed)} files that could not be read. They are listed above and on the project's page.", flush=True)
    if rest := unchecked(combined)[0]:
        print(f"Not checked: {len(rest)} finding{'' if len(rest) == 1 else 's'}. To check more, run the same command with --check and their numbers.", flush=True)
    if rest := left_over(name, configs):
        print(f"Not read: {len(rest)} of {len(configs)} areas. Run the same command with a higher --limit to read them too.", flush=True)
    print(f"This project has cost ${spent(name):.2f} so far.", flush=True)
    try:
        written = drafts.write(combined)
    except (OSError, ValueError, KeyError, TypeError) as error:  # The list is worth more than the drafts.
        written = print(f"The draft reports could not be written: {type(error).__name__}: {error}", flush=True)
    if written:
        print(f"Draft reports: {len(written)} in {(combined / 'reports').relative_to(ROOT)}. Read and try each one before you send it.", flush=True)
    code, _ = run(sys.executable, ROOT / "setup/overview.py")
    print(f"List: {(combined / 'all.md').relative_to(ROOT)}\n" + ("The spreadsheet could not be written." if code else "Spreadsheet: runs/overview/overview.xlsx"), flush=True)
    code, _ = run(sys.executable, ROOT / "setup/viewer.py")
    print("The pages with the code could not be written." if code else f"To see each finding next to its code: bughound show {name}", flush=True)
    return 0


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("url", help="https://github.com/OWNER/REPO")
    parser.add_argument("--limit", type=float, default=15, help="never spend more than this many dollars on the project (default: 15)")
    parser.add_argument("--notes", type=Path, help="text file that tells the hunters what the app is and who matters")
    parser.add_argument("--version", help="a tag of the project instead of its newest code")
    parser.add_argument("--blind", action="store_true", help="to test the tool on an old version: do not look up public reports, and stay out of the spreadsheet")
    parser.add_argument("--check", metavar="WHICH", help="what the second model checks, without a question: best (all that are not rated low), all, none, or numbers from the list, such as 1,4,7-9")
    parser.add_argument("--second-look", action="store_true", help="also let the reader look again at every place that it flagged and then called safe. It costs up to as much as reading, and it also works after a scan")
    parser.add_argument("--no-setup", action="store_true", help="only read, without a running copy")
    for sign in (signal.SIGTERM, signal.SIGHUP):  # So that the fake keys come back, also when somebody closes the window.
        signal.signal(sign, lambda *_: sys.exit(143))
    try:
        return scan(parser.parse_args(arguments))
    except (ScanError, report.ReportError, llm.LLMError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"Stopped: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Stopped. Run the same command again to go on.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Have another model look for what is wrong with each finding on a project's list.

    ./setup/use-real-keys.sh
    python3 setup/second_opinion.py SNAPSHOT LIST_FOLDER [--app NAME] [--role challenge] [--all] [--group]
    ./setup/use-real-keys.sh off

LIST_FOLDER holds all.json from "cli.py combine". With --app, the reviewer can also send requests
to a throwaway copy of the app that setup/auto_setup.py prepared in runs/apps/NAME. Each copy runs
in a locked container without a network and is removed afterwards.

Findings rated medium or higher are checked, or every one with --all. Those that already have an
opinion are skipped, so running it again goes on where the cost limit stopped it.

Before the first check, a cheap model folds findings that one fix would solve into one. --group does
only that.

The list is sorted again: what the reviewer showed to be wrong goes last, with the reason. Nothing
is deleted, and the transcripts are kept in LIST_FOLDER/opinions.
"""
import argparse
import json
from pathlib import Path
import secrets
import subprocess
import sys

import auto_setup
import build_app

sys.path.insert(0, str(auto_setup.ROOT / "hunter"))
import combine
import group

ASK_SECONDS, OUTPUT = 90, 400_000
IMAGE = "bughunter/real-project:1.0.0"


def answers(accounts, requests, image=IMAGE):
    """Start a fresh copy, send the requests and return what came back."""
    mark = secrets.token_hex(12)
    code, text = auto_setup.tail(auto_setup.check_command(image, asking=True), ASK_SECONDS, json.dumps({"accounts": accounts, "requests": {"mark": mark, "requests": requests}}).encode(),
                                 ["docker", "rm", "-f", auto_setup.CHECK], OUTPUT)
    found = [line[len(mark):] for line in text.splitlines() if line.startswith(mark)]
    if code or len(found) != len(requests):
        return {"ok": False, "text": f"The copy did not answer all requests, so this tested nothing. The end of its output:\n{text[-2000:]}"}
    return {"ok": True, "text": "\n".join(found)}


def about(app):
    """What the reviewer may know about the prepared copy."""
    tries = [json.loads(path.read_text(encoding="utf-8")) for path in (app / "tries").glob("[0-9]*.json")]
    passed = [item for item in tries if item["ok"]]
    if not passed:
        raise ValueError(f"{app} was not set up by auto_setup.py")
    accounts = passed[-1]["accounts"]
    names = sorted({name for part in ("steps", "plant") for step in accounts[part] for name in step.get("save", {})})
    return accounts, {"notes": passed[-1]["notes"], "names": names}


def waiting(findings, everything=False):
    """Positions of the findings that still need an opinion."""
    return [n for n, f in enumerate(findings) if not f.get("challenge") and (everything or f.get("severity") in ("critical", "high", "medium"))]


def fold(data, folder):
    """Fold repeats into one finding each. A run that did not finish changes nothing."""
    place, before = f"/work/group-{secrets.token_hex(4)}", len(data["findings"])
    auto_setup.agent("sh", "-c", 'mkdir "$1" && cat > "$1/claims.json"', "_", place, input=json.dumps({"findings": data["findings"]}).encode(), check=True)
    done = auto_setup.agent("python3", auto_setup.CLI, "group", f"{place}/run", f"{place}/claims.json", capture_output=True, text=True, stdin=subprocess.DEVNULL)
    answer = json.loads(done.stdout.splitlines()[-1]) if done.returncode == 0 and done.stdout.strip() else {"summary": {"finished": False, "error": done.stderr[-300:], "usd": 0}}
    if not answer["summary"]["finished"]:
        print(f"The list was not grouped: {answer['summary'].get('error') or answer['summary'].get('stopped')}", file=sys.stderr)
        return False
    (folder / "before-grouping.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    group.fold(data, answer["groups"])
    combine.save(data, folder)
    print(f"{before} findings are {len(data['findings'])} different bugs, ${answer['summary']['usd']:.2f}", flush=True)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--app", help="name in runs/apps of a copy made by auto_setup.py")
    parser.add_argument("--role", choices=("challenge", "challenge_other"), help="choose the model instead of using another one than the finder")
    parser.add_argument("--all", action="store_true", help="also check findings rated low")
    parser.add_argument("--group", action="store_true", help="only fold repeats, without checking anything")
    options = parser.parse_args()
    data = json.loads((options.folder / "all.json").read_text(encoding="utf-8"))
    source = json.loads((options.snapshot / "snapshot.json").read_text(encoding="utf-8"))
    if data["target"].get("commit") != source.get("commit"):
        print("The list and the snapshot are not the same version.", file=sys.stderr)
        return 1
    if auto_setup.agent("sh", "-c", 'case "${DEEPSEEK_API_KEY:-FAKE_}${OPENROUTER_API_KEY:-FAKE_}" in *FAKE_*) exit 1 ;; esac').returncode:
        print("The agent has no real keys. Run ./setup/use-real-keys.sh first.", file=sys.stderr)
        return 1
    if not data.get("grouped") and len(data["findings"]) > 1 and not fold(data, options.folder):
        return 1
    if options.group:
        return 0
    chosen = waiting(data["findings"], options.all)
    if not chosen:
        print("Nothing is left to check.")
        return 0
    accounts, known = None, None
    if options.app:
        app = auto_setup.ROOT / "runs/apps" / options.app
        accounts, known = about(app)
        auto_setup.copy_kit(app)  # An older starter cannot answer requests.
        build_app.build(app / "app.json")  # Another project may have used the shared image since.
        if not (first := answers(accounts, [{"path": accounts["ready"]}]))["ok"]:
            print(f"The copy does not work, so nothing was spent. {first['text']}", file=sys.stderr)
            return 1
    place = f"/work/opinion-{secrets.token_hex(4)}"
    auto_setup.send_snapshot(options.snapshot, place)
    auto_setup.agent("sh", "-c", 'cat > "$1/claims.json"', "_", place, input=json.dumps({"findings": [data["findings"][n] for n in chosen], "about": known, "role": options.role}).encode(), check=True)
    helper = subprocess.Popen(["docker", "exec", "-i", auto_setup.AGENT, "python3", auto_setup.CLI, "challenge", f"{place}/snapshot", f"{place}/run", f"{place}/claims.json"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    result = None
    try:
        while line := helper.stdout.readline(10_000_000):
            message = json.loads(line)
            if "summary" in message:
                result = message
                break
            answer = answers(accounts, message["requests"]) if accounts else {"ok": False, "text": "There is no running copy."}
            print(f"Tested {len(message['requests'])} requests{'' if answer['ok'] else ', without an answer'}", flush=True)
            helper.stdin.write(json.dumps(answer) + "\n")
            helper.stdin.flush()
    finally:
        helper.stdin.close()
        helper.wait(timeout=60)
        saved = options.folder / "opinions" / place.rsplit("-", 1)[1]
        saved.mkdir(parents=True)
        copied = auto_setup.agent("sh", "-c", 'cd "$1" && for f in run/cost.jsonl run/group-*/transcript.jsonl; do [ -f "$f" ] && printf "%s\\n" "$f"; done', "_", place, capture_output=True, text=True)
        for name in copied.stdout.splitlines():
            (saved / name.removeprefix("run/").replace("/", "-")).write_bytes(auto_setup.agent("cat", f"{place}/{name}", capture_output=True).stdout)
    if result is None:
        print("The second opinion stopped early. The list was not changed.", file=sys.stderr)
        return 1
    verdicts = dict(zip(chosen, result["verdicts"], strict=True))
    combine.add_opinions(data, [verdicts.get(n) for n in range(len(data["findings"]))])
    combine.save(data, options.folder)
    summary, given = result["summary"], [verdict for verdict in result["verdicts"] if verdict]
    counts = ", ".join(f"{sum(v['verdict'] == kind for v in given)} {kind}" for kind in ("holds", "wrong", "unsure"))
    print(f"{len(given)} of {len(chosen)} checked: {counts}. {summary['turns']} turns, {summary['seconds'] / 60:.0f} minutes, ${summary['usd']:.2f}")
    return 0 if len(given) == len(chosen) else 3


if __name__ == "__main__":
    sys.exit(main())

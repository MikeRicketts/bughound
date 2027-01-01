#!/usr/bin/env python3
"""Have another model look for what is wrong with each finding on a project's list.

    ./setup/use-real-keys.sh
    python3 setup/second_opinion.py SNAPSHOT LIST_FOLDER [--app NAME] [--role challenge] [--group]
    ./setup/use-real-keys.sh off
    python3 setup/second_opinion.py SNAPSHOT LIST_FOLDER --app NAME --rerun

LIST_FOLDER holds all.json from "cli.py combine". With --app, the reviewer can also send requests
to a throwaway copy of the app that setup/auto_setup.py prepared in runs/apps/NAME. Each copy runs
in a locked container without a network and is removed afterwards.

Every finding is checked. Those rated low come last and go to the cheap model. Findings that already have an opinion are skipped, so running it again goes on
where the cost limit stopped it.

Before the first check, a cheap model folds findings that one fix would solve into one. --group does
only that.

With --app, the reviewer must also prove what holds. hunter/confirm.py runs the proof here, outside the
reviewer's container, on two fresh copies. --rerun repeats every saved proof without a model or a
cost. The app may be a newer version of the project, to see what still works there.

The list is sorted again: what the reviewer showed to be wrong goes last, with the reason. Nothing
is deleted, and the transcripts are kept in LIST_FOLDER/opinions.
"""
import argparse
import datetime
import json
from pathlib import Path
import secrets
import subprocess
import sys

import auto_setup
import build_app

sys.path.insert(0, str(auto_setup.ROOT / "hunter"))
import challenge
import combine
import confirm
import group
import llm

ASK_SECONDS, OUTPUT = 120, 400_000
IMAGE = "bughunter/real-project:1.0.0"


def answers(accounts, requests, image=IMAGE, values=None, compare=False, seconds=ASK_SECONDS, size=OUTPUT):
    """Start a fresh copy, send the requests and return what came back. With compare, each answer also says which marks it holds."""
    mark = secrets.token_hex(12)
    code, text = auto_setup.tail(auto_setup.check_command(image, asking=True), seconds, json.dumps({"accounts": accounts, "requests": {"mark": mark, "requests": requests, **({"values": values} if values else {}), **({"compare": True} if compare else {})}}).encode(),
                                 ["docker", "rm", "-f", auto_setup.CHECK], size)
    found = [line[len(mark):] for line in text.splitlines() if line.startswith(mark)]
    if code or len(found) != len(requests):
        if found:  # Most often the copy ran into its own limits, such as the number of processes.
            shown = "\n".join(found)[-6000:]
            return {"ok": False, "text": f"The copy stopped by itself (exit code {code}) after {len(found)} of {len(requests)} requests. That is a limit of this copy and says nothing about the app. "
                    f"Do not repeat the same request; test in another way, or judge from the code. The answers until then:\n{shown}"}
        return {"ok": False, "text": f"The copy did not answer any request, so this tested nothing. The end of its output:\n{text[-2000:]}"}
    return {"ok": True, "text": "\n".join(found)}


def new_mark():
    folder = f"/tmp/bughunter-{secrets.token_hex(6)}"  # In the copy only.
    return {"mark": "bh" + secrets.token_hex(8), "number": 100_000 + secrets.randbelow(900_000), "number2": 100_000 + secrets.randbelow(900_000),
            "kept": secrets.token_hex(16), "inside_text": secrets.token_hex(16), "outside_file": f"{folder}/outside", "made_file": f"{folder}/made"}


class Proofs:
    """Runs proofs and keeps the results here, where the reviewer cannot change them."""

    def __init__(self, accounts, ask=answers):
        self.accounts, self.ask, self.done = accounts, ask, []

    def run(self, proof):
        changed = []
        try:
            proof, changed = confirm.tidy(proof, self.accounts)
            result = confirm.run(proof, self.accounts, lambda requests, values: self.ask(confirm.on_its_own_key(proof, self.accounts), requests, values=values), new_mark)
        except (confirm.ProofError, KeyError, TypeError, ValueError, AttributeError) as error:
            return {"refused": f"{type(error).__name__}: {error}" if not isinstance(error, confirm.ProofError) else str(error), "changed": changed}
        self.done.append({**{key: value for key, value in result.items() if key != "answers"}, "proof": proof})
        return {**result, "number": len(self.done) - 1, "changed": changed}

    def saved(self, number, app, commit=None):
        return {**self.done[number], "app": app, "day": str(datetime.datetime.now(datetime.timezone.utc).date()), **({"commit": commit} if commit else {})}


def rerun(data, folder, app, accounts):
    """Repeat every saved proof on this copy of the app."""
    proofs, results = Proofs(accounts), []
    for number, finding in enumerate(data["findings"], 1):
        if (finding.get("proof") or {}).get("proven"):
            result = proofs.run(finding["proof"]["proof"])
            good, reason = result.get("proven", False), result.get("refused") or result["reason"]
            results.append({"number": number, "title": finding["title"], "proven": good, "reason": reason})
            print(f"{number}. {'STILL WORKS' if good else 'NOT SHOWN'}: {finding['title'][:100]}" + ("" if good else f"\n   {reason[:400]}"), flush=True)
    (folder / f"rerun-{app}.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"{sum(item['proven'] for item in results)} of {len(results)} saved proofs work on {app}")
    return 0


MAIL = """The app can send email, and none of it leaves the copy. A GET to `/bughunter-mail/usera@example.com` does not go to the app: it shows the last emails to that address, the newest first, with their text and links. It needs no login, and `save` works on it, such as `{"RESET": "match:token=([\\w-]+)"}`. In a proof the attacker may only read their own emails: to the address that only they sign up or sign in with, or to a new one that starts with `attacker`."""
NO_MAIL = "Email is not set up in this copy, so nobody gets what the app would send."


SIGN_IN = """People can also sign in through another service (OpenID Connect), which a small stand-in plays here at `http://127.0.0.1:1026`. A POST to `/bughunter-signin/usera@example.com` does not go to the app: it stands for a person who signs in at that service with this address. `"json": {"verified": true}` means that the service tells the app the address is theirs, and `false` that somebody only wrote it down. If the app sends the browser there first, save that address and the cookies of the same answer, as in `{"PAGE": "header:Location", "COOKIE_E": "cookies"}`, and add `"at": "${PAGE}"`. The answer has `code`, and with `at` also `back`: the path with which the person returns to the app, so `"save": {"BACK": "json:back"}` and then a GET to `/${BACK}` with those cookies. Without `at`, send `code` yourself to the address of the app that takes it. In a proof the attacker may use any address with `"verified": false`, but with `true` only one that nobody else has, such as `attacker@example.com`. Let user `a` be the attacker: first refused with their own login, as the control, and then signed in through the service. An app that gives somebody an account only because of an address that was not checked has a bug, if such a service can be connected to it. If that needs a setting that the project warns about, say so in your reason."""


def sends_mail(accounts, port="1025"):
    """Whether the setup points the app at the mail server of the copy, or with ":1026" at the sign-in service."""
    return port in json.dumps([accounts.get("env"), accounts.get("start")])


def about(app):
    """What the reviewer may know about the prepared copy."""
    tries = [json.loads(path.read_text(encoding="utf-8")) for path in sorted((app / "tries").glob("[0-9]*.json"), key=lambda path: int(path.stem))]
    passed = [item for item in tries if item["ok"]]
    if not passed:
        raise ValueError(f"{app} was not set up by auto_setup.py")
    accounts = passed[-1]["accounts"]
    names = sorted({name for part in ("steps", "plant") for step in accounts[part] for name in step.get("save", {})})
    workers = "; ".join(f"`{' '.join(command)[:200]}`" for command in accounts.get("workers", []))
    jobs = f"The app's background work is done by {workers}. Give it time with `wait` before you look at the result." if workers else "No separate background worker runs in this copy, so a job that the app only puts in a queue is never done."
    return accounts, {"notes": f"{passed[-1]['notes'].strip()}\n\n{jobs} {MAIL if sends_mail(accounts) else NO_MAIL}" + (f"\n\n{SIGN_IN}" if sends_mail(accounts, ":1026") else ""), "names": names}


def waiting(findings, only=None):
    """Positions of the findings that still need an opinion, or of those among them that somebody chose."""
    return [n for n, finding in enumerate(findings) if not finding.get("challenge") and (only is None or finding.get("id") in only)]


def fold(data, folder):
    """Fold repeats into one finding each. A run that did not finish changes nothing."""
    place, before = f"/work/group-{secrets.token_hex(4)}", len(data["findings"])
    auto_setup.agent("sh", "-c", 'mkdir "$1" && cat > "$1/claims.json"', "_", place, input=json.dumps({"findings": data["findings"]}).encode(), check=True)
    done = auto_setup.agent("python3", auto_setup.CLI, "group", f"{place}/run", f"{place}/claims.json", capture_output=True, text=True, stdin=subprocess.DEVNULL)
    paid = folder / "opinions" / place.rsplit("/", 1)[1]
    paid.mkdir(parents=True)
    (paid / "cost.jsonl").write_bytes(auto_setup.agent("cat", f"{place}/run/cost.jsonl", capture_output=True).stdout)  # It counts for the limit too.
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
    parser.add_argument("--limit", type=float, default=10, help="never spend more than this many dollars; what no longer fits stays unchecked (default: 10)")
    parser.add_argument("--only", metavar="IDS", help="check only the findings with these ids, with a comma between them")
    parser.add_argument("--group", action="store_true", help="only fold repeats, without checking anything")
    parser.add_argument("--rerun", action="store_true", help="repeat the saved proofs on --app, without a model")
    options = parser.parse_args()
    if options.rerun and not options.app:
        parser.error("--rerun needs --app")
    data = json.loads((options.folder / "all.json").read_text(encoding="utf-8"))
    source = json.loads((options.snapshot / "snapshot.json").read_text(encoding="utf-8"))
    if options.rerun:
        app = auto_setup.ROOT / "runs/apps" / options.app
        accounts, _ = about(app)
        auto_setup.copy_kit(app)
        build_app.build(app / "app.json")
        return rerun(data, options.folder, options.app, accounts)
    if data["target"].get("commit") != source.get("commit"):
        print("The list and the snapshot are not the same version.", file=sys.stderr)
        return 1
    if auto_setup.agent("sh", "-c", 'case "${OPENROUTER_API_KEY:-FAKE_}" in FAKE_*) exit 1 ;; esac').returncode:
        print("The agent has no real OpenRouter key. Run ./setup/use-real-keys.sh first.", file=sys.stderr)
        return 1
    if not data.get("grouped") and len(data["findings"]) > 1 and not fold(data, options.folder):
        return 1
    if options.group:
        return 0
    chosen = waiting(data["findings"], options.only and options.only.split(","))
    if not chosen:
        print("Nothing is left to check.")
        return 0
    least = llm.load_config()["roles"]["challenge" if options.role or not any(challenge.minor(data["findings"][n]) for n in chosen) else "challenge_low"]["cap_usd"]
    if options.limit < least:
        print(f"Nothing was checked: ${options.limit:.2f} is left, and it takes up to ${least:.2f} for the next findings.", file=sys.stderr)
        return 3
    accounts, known = None, None
    if options.app:
        app = auto_setup.ROOT / "runs/apps" / options.app
        accounts, known = about(app)
        known["worked"] = [f["proof"]["proof"] for f in data["findings"] if (f.get("proof") or {}).get("proven") and f["proof"].get("app") == options.app]
        auto_setup.copy_kit(app)  # An older starter cannot answer requests.
        build_app.build(app / "app.json")  # Another project may have used the shared image since.
        if not (first := answers(accounts, [{"path": accounts["ready"]}]))["ok"]:
            print(f"The copy does not work, so nothing was spent. {first['text']}", file=sys.stderr)
            return 1
    place = f"/work/opinion-{secrets.token_hex(4)}"
    auto_setup.send_snapshot(options.snapshot, place)
    auto_setup.agent("sh", "-c", 'cat > "$1/claims.json"', "_", place, input=json.dumps({"findings": [data["findings"][n] for n in chosen], "about": known, "role": options.role, "limit": options.limit}).encode(), check=True)
    helper = subprocess.Popen(["docker", "exec", "-i", auto_setup.AGENT, "python3", auto_setup.CLI, "challenge", f"{place}/snapshot", f"{place}/run", f"{place}/claims.json"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    result, proofs = None, Proofs(accounts)
    try:
        while line := helper.stdout.readline(10_000_000):
            message = json.loads(line)
            if "summary" in message:
                result = message
                break
            if not accounts:
                answer = {"ok": False, "text": "There is no running copy.", "refused": "There is no running copy."}
            elif "prove" in message:
                answer = proofs.run(message["prove"])
                print("Proof: " + ("not well formed" if "refused" in answer else "PROVEN" if answer["proven"] else "not proven"), flush=True)
            else:
                answer = answers(accounts, message["requests"])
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
        auto_setup.drop_snapshot(place)
    if result is None:
        print("The second opinion stopped early. The list was not changed.", file=sys.stderr)
        return 1
    verdicts = dict(zip(chosen, result["verdicts"], strict=True))
    for n, verdict in verdicts.items():
        number = (verdict or {}).pop("proof", None)
        if number is not None and proofs.done[number]["proven"]:
            data["findings"][n]["proof"] = proofs.saved(number, options.app, source.get("commit"))
    combine.add_opinions(data, [verdicts.get(n) for n in range(len(data["findings"]))])
    combine.save(data, options.folder)
    summary, given = result["summary"], [verdict for verdict in result["verdicts"] if verdict]
    counts = ", ".join(f"{sum(v['verdict'] == kind for v in given)} {kind}" for kind in ("holds", "wrong", "unsure"))
    counts += f", {sum(bool(f.get('proof')) for f in data['findings'])} proven in the list"
    print(f"{len(given)} of {len(chosen)} checked: {counts}. {summary['turns']} turns, {summary['seconds'] / 60:.0f} minutes, ${summary['usd']:.2f}")
    return 0 if len(given) == len(chosen) else 3


if __name__ == "__main__":
    sys.exit(main())

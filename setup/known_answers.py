#!/usr/bin/env python3
"""Measure the second opinion on findings whose right answer is already known.

    python3 setup/known_answers.py FOLDER --check       free: no model, only the saved proofs
    python3 setup/known_answers.py FOLDER --run NAME    ask the model about every finding, then compare
    python3 setup/known_answers.py FOLDER --show        compare the runs so far

Use it before and after a change to the prompts or the proof code. One run is one try of a model that
answers a little differently every time, so a difference of one finding means nothing.

FOLDER/cases.json lists the apps that setup/auto_setup.py prepared:

    {"apps": [{"app": "NAME in runs/apps", "snapshot": "runs/...", "claims": [
        {"answer": "real", "why": "how we know", "finding": {...}, "proof": {...}}, {"answer": "no", ...},
        {"answer": "unclear", ...}],
      "false_proofs": [{"why": "...", "proof": {...}}]}]}

"unclear" is asked but not counted: the app does it, and the project may want it that way.
--check must pass first: every real finding has a proof that works on fresh copies, so it can be
proven, and every false proof is refused or fails. FOLDER belongs in runs/, because it holds real findings.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import signal
import subprocess
import sys

import overview
import scan
import second_opinion

ROOT = Path(__file__).resolve().parents[1]
COLUMNS = (("proven", "Real, proven"), ("held", "Real, agreed"), ("fooled", "Not a bug, believed"), ("refused", "Proofs refused"),
           ("failed", "Proofs failed"), ("tests", "Tests"), ("turns", "Turns"), ("minutes", "Minutes"), ("usd", "Dollars"))


def load(folder):
    apps = json.loads((folder / "cases.json").read_text(encoding="utf-8"))["apps"]
    for app in apps:
        for claim in app["claims"]:
            if claim["answer"] not in ("real", "no", "unclear") or claim["answer"] == "real" and not claim.get("proof"):
                raise ValueError(f"{claim['finding']['id']}: the answer must be real, with a proof, or no, or unclear")
    return apps


def build(app):
    done = subprocess.run([sys.executable, ROOT / "setup/build_app.py", ROOT / "runs/apps" / app / "app.json"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if done.returncode:
        raise ValueError(f"{app} could not be built: {done.stdout[-500:]}")


def check(apps):
    """Whether the answers themselves are right: real ones can be proven, and false proofs cannot."""
    wrong = 0
    for app in apps:
        folder = ROOT / "runs/apps" / app["app"]
        accounts, _ = second_opinion.about(folder)
        second_opinion.auto_setup.copy_kit(folder)
        build(app["app"])
        cases = [(c["finding"]["id"], c["proof"], True) for c in app["claims"] if c.get("proof")] + [(c["why"], c["proof"], False) for c in app.get("false_proofs", [])]
        for name, proof, expected in cases:
            result = second_opinion.Proofs(accounts).run(proof)
            good = result.get("proven", False) == expected
            wrong += not good
            print(f"{'ok  ' if good else 'BAD '} {app['app']}: {name[:70]} is {'proven' if result.get('proven') else 'not proven'}" + ("" if good and expected else f" ({(result.get('refused') or result['reason'])[:160]})"), flush=True)
    return wrong


def attempts(folder):
    """What the reviewer did, from its transcripts."""
    count, why = Counter(), Counter()
    for path in folder.glob("opinions/*/group-*-transcript.jsonl"):
        calls = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            message = row.get("message", row)
            if not isinstance(message, dict):
                continue
            count["turns"] += message.get("role") == "assistant"
            for call in message.get("tool_calls") or []:
                calls[call["id"]] = call["function"]["name"]
            name, text = calls.get(message.get("tool_call_id")), str(message.get("content"))
            count["tests"] += name == "try_requests"
            if name == "prove" and "PROVEN on two fresh copies" not in text:
                refused = re.match(r"\W*(Refused|Error)", text)
                count["refused" if refused else "failed"] += 1
                why[re.sub(r"\d+", "N", re.sub(r"^.*?(Refused:|NOT PROVEN\.)", "", text, count=1, flags=re.S)).strip(" []")[:90]] += 1
    return count, why


def measure(apps, folder):
    """Compare what came back with the known answers."""
    total, why, rows, usd, seconds = Counter(), Counter(), [], 0, 0
    for app in apps:
        place = folder / app["app"]
        found = {f["id"]: f for f in json.loads((place / "all.json").read_text(encoding="utf-8"))["findings"]}
        count, reasons = attempts(place)
        total.update(count)
        why.update(reasons)
        for path in place.glob("opinions/*/cost.jsonl"):
            usd += overview.spent(path)
            times = [json.loads(line)["time"] for line in path.read_text(encoding="utf-8").splitlines() if '"time"' in line]
            seconds += max(times) - min(times) if times else 0
        for claim in app["claims"]:
            finding = found[claim["finding"]["id"]]
            proven, verdict = bool((finding.get("proof") or {}).get("proven")), (finding.get("challenge") or {}).get("verdict") or "no answer"
            real, no = claim["answer"] == "real", claim["answer"] == "no"
            total.update({"real": real, "proven": real and proven, "held": real and verdict == "holds", "no": no, "fooled": no and verdict == "holds"})
            rows.append({"app": app["app"], "id": finding["id"], "answer": claim["answer"], "verdict": verdict, "proven": proven})
    return {**total, "usd": round(usd, 2), "minutes": round(seconds / 60), "why": why.most_common(), "rows": rows}


def ask(apps, folder, role=None):
    if folder.exists():
        raise ValueError(f"{folder} exists already. Choose another name")
    if scan.run("pgrep", "-f", "tests/run.sh|full-run.sh")[0] == 0:
        raise ValueError("The test suite is running. Wait until it is done")
    for app in apps:
        place = folder / app["app"]
        place.mkdir(parents=True)
        source = json.loads((ROOT / app["snapshot"] / "snapshot.json").read_text(encoding="utf-8"))
        # Only what the first reviewer wrote. The answer stays here.
        findings = [{key: value for key, value in claim["finding"].items() if key not in ("challenge", "proof", "hand")} for claim in app["claims"]]
        (place / "all.json").write_text(json.dumps({"target": {"repo": source.get("repo"), "commit": source.get("commit")}, "grouped": True, "findings": findings}), encoding="utf-8")
    try:
        scan.keys(True)
        for app in apps:
            print(f"{app['app']}: {len(app['claims'])} findings", flush=True)
            code, text = scan.run(sys.executable, ROOT / "setup/second_opinion.py", ROOT / app["snapshot"], folder / app["app"], "--app", app["app"], "--all", *(["--role", role] if role else []), log=folder / f"{app['app']}.log")
            print("  " + (text.strip().splitlines() or ["no output"])[-1][:200], flush=True)
            if scan.REFUSED.search(text):
                raise ValueError("The model account refused the requests. Check the credit")
    finally:
        scan.keys(False)
    result = measure(apps, folder)
    (folder / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def table(results):
    lines = ["| Run | " + " | ".join(name for _, name in COLUMNS) + " |", "|---" * (len(COLUMNS) + 1) + "|"]
    for name, result in results:
        of = {"proven": "real", "held": "real", "fooled": "no"}
        lines.append(f"| {name} | " + " | ".join(f"{result.get(key, 0)}" + (f" of {result[of[key]]}" if key in of else "") for key, _ in COLUMNS) + " |")
    return "\n".join(lines)


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path)
    what = parser.add_mutually_exclusive_group(required=True)
    what.add_argument("--check", action="store_true", help="test the answers themselves, without a model")
    what.add_argument("--run", metavar="NAME", help="ask the model. This costs money")
    what.add_argument("--show", action="store_true", help="compare the runs so far")
    parser.add_argument("--role", choices=("challenge", "challenge_other", "challenge_glm", "challenge_hy4", "challenge_ember"), help="with --run: ask this model from hunter/config.json instead of the usual one")
    options = parser.parse_args(arguments)
    options.folder = options.folder.resolve()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # So that the fake keys come back.
    try:
        apps = load(options.folder)
        if options.check:
            wrong = check(apps)
            print("The answers hold." if not wrong else f"{wrong} answers are wrong. Fix them before you measure anything.")
            return bool(wrong)
        if options.run:
            if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", options.run):
                raise ValueError("a run's name has small letters, digits and dashes")
            result = ask(apps, options.folder / "results" / options.run, options.role)
            for row in result["rows"]:
                print(f"  {row['answer']}: {row['verdict']}{', PROVEN' if row['proven'] else ''} | {row['app']} {row['id']}")
            print("Why proofs did not work:\n" + "\n".join(f"  {count} x {reason}" for reason, count in result["why"]))
        # Measured again every time, because an answer may have been corrected since.
        results = sorted((options.folder / "results").glob("*/result.json"), key=lambda path: path.stat().st_mtime)
        print(table([(path.parent.name, measure(apps, path.parent)) for path in results]))
        return 0
    except (OSError, ValueError, KeyError, scan.ScanError) as error:
        print(f"{type(error).__name__}: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

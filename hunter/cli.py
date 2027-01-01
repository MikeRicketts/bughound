#!/usr/bin/env python3
"""Command line for the bug hunter. Run: python3 hunter/cli.py --help"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import warnings

import challenge
import combine
import compare
import coverage
import group
import hunt
import listing
import prepare
import llm
import map as mapper
import report
import slow
import snapshot


def main(arguments=None):
    warnings.filterwarnings("ignore", category=SyntaxWarning)  # About the code of the projects, not ours.
    parser = argparse.ArgumentParser(prog="hunter", description="Find and prove bugs in local copies of web apps.")
    commands = parser.add_subparsers(dest="command", required=True)
    item = commands.add_parser("snapshot", help="copy a repo at one commit, without its git history")
    item.add_argument("source")
    item.add_argument("destination")
    item.add_argument("--commit", help="commit to copy (default: HEAD)")
    item.add_argument("--benchmark", action="store_true", help="also remove changelogs and advisory IDs")
    item = commands.add_parser("map", help="list likely entry points")
    item.add_argument("snapshot")
    item = commands.add_parser("report", help="write one report per proven bug, plus report.md and leads.md")
    item.add_argument("run")
    item.add_argument("--about", help="JSON file that explains our copy to the developers; see setup/README.md")
    item.add_argument("--again", action="store_true", help="replace bug reports that exist, including your edits")
    item = commands.add_parser("cost", help="show what a run has spent")
    item.add_argument("run")
    item = commands.add_parser("hunt", help="look for bugs and prove them; setup/hunt.sh runs this in the agent container")
    item.add_argument("snapshot")
    item.add_argument("run", help="folder for results; use the same one to continue a stopped run")
    item.add_argument("config", help="JSON file with \"cases\", \"notes\" and perhaps \"area\"; see setup/README.md")
    item = commands.add_parser("prepare", help="work out how to start an app with two accounts; setup/auto_setup.py runs this in the agent container")
    item.add_argument("snapshot")
    item.add_argument("run", help="folder for the transcript")
    item = commands.add_parser("challenge", help="look for what is wrong with each finding; setup/second_opinion.py runs this in the agent container")
    item.add_argument("snapshot")
    item.add_argument("run", help="folder for the transcripts")
    item.add_argument("claims", help="JSON file with findings, about, role and limit")
    item = commands.add_parser("group", help="name the findings that one fix would solve; setup/second_opinion.py runs this in the agent container")
    item.add_argument("run", help="folder for the transcript")
    item.add_argument("claims", help="JSON file with findings")
    item = commands.add_parser("requests", help="write one ordinary request for every address; setup/replay.py runs this in the agent container")
    item.add_argument("snapshot")
    item.add_argument("run", help="folder for the answers")
    item.add_argument("about", help="JSON file with steps, names and notes of the prepared copy")
    item = commands.add_parser("areas", help="write one hunt config for each area of the app")
    item.add_argument("snapshot")
    item.add_argument("config", help="hunt config whose cases and notes every area shares")
    item.add_argument("folder", help="new folder for the configs")
    item = commands.add_parser("combine", help="merge the findings of several hunts on one project into one ranked list")
    item.add_argument("folder", help="where to write all.md and all.json")
    item.add_argument("runs", nargs="+", help="result folders of the hunts")
    item.add_argument("--known", help="file from the known command, to mark possible duplicates")
    item = commands.add_parser("known", help="download a GitHub project's newest public issues, pull requests and advisories")
    item.add_argument("snapshot", help="its address is taken from this snapshot; nothing about a finding is sent")
    item.add_argument("file")
    item = commands.add_parser("docs", help="find the repo of a project's documentation, if that is a separate one, or add a copy of it to the snapshot")
    item.add_argument("snapshot")
    item.add_argument("repo", nargs="?", help="local copy to add. Without it, this only prints the address")
    options = parser.parse_args(arguments)
    try:
        if options.command == "snapshot":
            made = snapshot.create(options.source, options.destination, options.commit, options.benchmark)
            print(f"Copied {made['files']} files ({made['bytes'] / 1e6:.1f} MB) at commit {made['commit'] or 'none (plain folder)'}")
            print(f"Skipped {len(made['skipped'])}, removed {len(made['removed'])}, left {len(made['excluded_from_search'])} out of search")
        elif options.command == "map":
            found = mapper.list_entry_points(options.snapshot)
            target = Path(options.snapshot) / "map.json"
            target.write_text(json.dumps(found, indent=2) + "\n", encoding="utf-8")
            print(f"Listed {len(found['entry_points'])} entry points in {target}; {len(found['unread'])} files could not be read")
        elif options.command == "report":
            about = report.load_about(options.about) if options.about else None
            counts = report.write_reports(options.run, about, options.again)
            print(f"Wrote report.md ({counts['REPRODUCED']} reproduced, one report each in bugs/) and leads.md ({counts['LEAD']} unproven)")
        elif options.command == "combine":
            known = json.loads(Path(options.known).read_text(encoding="utf-8")) if options.known else None
            found = combine.write(options.runs, options.folder, known)["findings"]
            print(f"Wrote {len(found)} different findings to {options.folder}/all.md; {sum(bool(f.get('known')) for f in found)} share names with public reports, and the second opinion says which ones really match")
        elif options.command == "known":
            details = json.loads((Path(options.snapshot) / "snapshot.json").read_text(encoding="utf-8"))
            known = {**combine.fetch_known(details["repo"]), **combine.fetch_project(details["repo"], details.get("commit"))}
            Path(options.file).write_text(json.dumps(known) + "\n", encoding="utf-8")
            print(f"Saved {len(known['items'])} public items of {known['repo']}" + ("" if known["complete"] else "; there are older ones"))
            newer, policy = known["newer"], known["policy"]
            print("Newest code: " + ("not known" if newer is None else "this copy is the newest" if not newer["commits"] else f"{newer['commits']} commits after this copy, {len(newer['files'])} files changed. Take a newer copy before you spend money on it"))
            print("Private reports: " + {True: "accepted on GitHub", False: "not switched on", None: "not known"}[known["private_reports"]])
            if policy:
                rules = Path(options.file).with_suffix(".policy.md")
                rules.write_text(policy["text"], encoding="utf-8")
                print(f"Reporting rules: saved {policy['path']} as {rules}")
            else:
                print("Reporting rules: " + ("none found" if known["policy_checked"] else "not known, look before you report"))
            if not known["policy_checked"] or newer is None or known["private_reports"] is None:
                print("GitHub did not answer everything, probably because of its hourly limit. Run this again in an hour to fill it in")
        elif options.command == "docs":
            if options.repo:
                added = snapshot.add_docs(options.snapshot, options.repo)
                print(f"Added {added['files']} pages of documentation from {added['repo']}")
            else:
                print(combine.docs_repo(json.loads((Path(options.snapshot) / "snapshot.json").read_text(encoding="utf-8"))["repo"]) or "There is no separate documentation")
        elif options.command == "cost":
            path = Path(options.run) / "cost.jsonl"
            if not path.is_file():
                raise OSError(f"{path} does not exist")
            config = llm.load_config()
            ledger = llm.Ledger(path, config["repo_cap_usd"])
            for name, role in config["roles"].items():
                if "cap_group" not in role:
                    print(f"{name:12} ${ledger.spent(name):.4f} of ${role['cap_usd']:.2f}")
            print(f"{'total':12} ${ledger.spent():.4f} of ${config['repo_cap_usd']:.2f}")
        elif options.command == "hunt":
            config = hunt.load_config(options.config)
            client = llm.Client(Path(options.run) / "cost.jsonl")
            if config.get("compare"):
                summary = compare.run(client, options.snapshot, options.run, config["notes"], config["compare"])
            else:
                summary = hunt.run(client, options.snapshot, options.run, config["cases"], config["notes"],
                                   role=config.get("role") or ("hunt" if config["cases"] else "read"), area=config.get("area"))
            findings = Path(options.run) / "findings.json"
            if findings.is_file():
                counts = report.write_reports(options.run)
                print(f"{counts['REPRODUCED']} reproduced, {counts['LEAD']} unproven")
            else:
                print("No findings were saved.")
            print(f"{'Finished' if summary['finished'] else 'NOT FINISHED (' + summary['stopped'] + ')'}: "
                  f"{summary['turns']} turns, {summary['seconds'] / 60:.0f} minutes, ${summary['usd']:.2f}")
            if "coverage" in summary:
                print(summary["coverage"])
            if summary["error"]:
                print(f"Reason: {summary['error']}")
            return 0 if summary["finished"] else 3
        elif options.command == "prepare":
            return 0 if prepare.run(llm.Client(Path(options.run) / "cost.jsonl"), options.snapshot, options.run) else 3
        elif options.command == "challenge":
            claims = json.loads(Path(options.claims).read_text(encoding="utf-8"))
            config, limit = llm.load_config(), claims["limit"]
            config["repo_cap_usd"] = limit
            verdicts, summary = challenge.run(llm.Client(Path(options.run) / "cost.jsonl", config), options.snapshot, options.run, claims["findings"], claims["about"], claims["role"], challenge.outside(), limit)
            print(json.dumps({"summary": summary, "verdicts": verdicts}), flush=True)
        elif options.command == "group":
            groups, summary = group.run(llm.Client(Path(options.run) / "cost.jsonl"), options.run, json.loads(Path(options.claims).read_text(encoding="utf-8"))["findings"])
            print(json.dumps({"summary": summary, "groups": groups}), flush=True)
        elif options.command == "requests":
            found, summary = listing.run(llm.Client(Path(options.run) / "cost.jsonl"), options.snapshot, options.run, json.loads(Path(options.about).read_text(encoding="utf-8")))
            print(json.dumps({"summary": summary, "listing": found}), flush=True)
        elif options.command == "areas":
            config = hunt.load_config(options.config)
            found = hunt.entry_points(options.snapshot)
            entries = found["entry_points"]
            Path(options.folder).mkdir(parents=True)
            saved = Path(options.snapshot) / "map.json"
            if not saved.exists():  # Every reader needs this list and they share one small container, so it is made once, here.
                saved.write_text(json.dumps(found) + "\n", encoding="utf-8")
            if found["unread"]:  # Nobody is sent to an address in these files, so a person has to know.
                (Path(options.folder) / "unread.json").write_text(json.dumps(found["unread"], indent=1) + "\n", encoding="utf-8")
            for number, part in enumerate(slow.share(coverage.split(entries), slow.find(options.snapshot)), 1):
                area = {"name": f"area-{number:02}", **part}
                target = Path(options.folder) / f"{area['name']}.json"
                target.write_text(json.dumps({**({"role": config["role"]} if "role" in config else {}), "cases": config["cases"], "notes": config["notes"], "area": area}, indent=1) + "\n", encoding="utf-8")
                print(f"{target}: {len(coverage.in_area(entries, area))} entry points in {', '.join(area['files'])}" + (" lines {}-{}".format(*area["lines"]) if "lines" in area else ""))
    except (snapshot.SnapshotError, report.ReportError, llm.LLMError, OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

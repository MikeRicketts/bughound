#!/usr/bin/env python3
"""Command line for the bug hunter. Run: python3 hunter/cli.py --help"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

import llm
import map as mapper
import report
import score
import snapshot


def main(arguments=None):
    parser = argparse.ArgumentParser(prog="hunter", description="Find and prove bugs in local copies of web apps.")
    commands = parser.add_subparsers(dest="command", required=True)
    item = commands.add_parser("snapshot", help="copy a repo at one commit, without its git history")
    item.add_argument("source")
    item.add_argument("destination")
    item.add_argument("--commit", help="commit to copy (default: HEAD)")
    item.add_argument("--benchmark", action="store_true", help="also remove changelogs and advisory IDs")
    item = commands.add_parser("map", help="list likely entry points")
    item.add_argument("snapshot")
    item = commands.add_parser("report", help="write report.md and leads.md")
    item.add_argument("run")
    item = commands.add_parser("score", help="print the benchmark table")
    item.add_argument("results")
    item = commands.add_parser("cost", help="show what a run has spent")
    item.add_argument("run")
    for name in ("hunt", "prove"):
        commands.add_parser(name, help="not built yet; see docs/work-split.md")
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
            counts = report.write_reports(options.run)
            print(f"Wrote report.md ({counts['REPRODUCED']} reproduced) and leads.md ({counts['LEAD']} unproven)")
        elif options.command == "score":
            print(score.render(score.load_results(options.results)), end="")
        elif options.command == "cost":
            path = Path(options.run) / "cost.jsonl"
            if not path.is_file():
                raise OSError(f"{path} does not exist")
            config = llm.load_config()
            ledger = llm.Ledger(path, config["repo_cap_usd"])
            for name, role in config["roles"].items():
                if "cap_usd" in role and "cap_group" not in role:
                    print(f"{name:12} ${ledger.spent(name):.4f} of ${role['cap_usd']:.2f}")
            print(f"{'total':12} ${ledger.spent():.4f} of ${config['repo_cap_usd']:.2f}")
        else:
            print(f"{options.command} is not built yet. See docs/work-split.md.", file=sys.stderr)
            return 2
    except (snapshot.SnapshotError, report.ReportError, score.ScoreError, llm.LLMError, OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

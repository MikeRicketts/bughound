#!/usr/bin/env python3
"""One page for every hunt with copies of its draft reports, and a spreadsheet that says which one to look at first.

    python3 setup/overview.py [--hunts runs/hunts] [--out runs/overview]

It reads the combined lists (all.json) in the folder. Two files next to a list are yours, and no other
program changes them. notes.md holds your notes; a first line that starts with "Next:" becomes the next
step in the spreadsheet. hand.json holds what you found out about a finding yourself, by its id:
{"some-id": {"verdict": "real", "severity": "low", "note": "why"}}, where the verdict is real, known
(already public) or anything else for not a bug. No model and no cost. The files hold unpublished
findings, so keep them private.
"""
from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path
import re
import shutil
import sys
from xml.sax.saxutils import escape
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hunter"))
import combine
import report

LEVELS = ("Critical", "High", "Medium", "Low", "Not rated")
STATES = ("Proven", "Checked by hand", "Second model agrees", "Maybe intended", "Unsure", "Not checked", "Already public", "Turned down", "Not a bug")
SHOWN, REAL, OPEN = STATES[:2], STATES[:3], STATES[3:6]  # Seen working, real or likely real, and still to check.
GROUPS = ("Likely real", "To check", "Set aside")
FINDINGS = (("Hunt", 16), ("Severity", 11), ("Counts as", 13), ("Status", 21), ("Type", 24), ("Finding", 90), ("Where", 50))
START = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
OFFICE, MAIN = "http://schemas.openxmlformats.org/", "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
PLAIN, HEAD, NUMBER, MONEY, TITLE, NOTE, TOTAL, TOTAL_MONEY, WRAP, DATE, LINE, LINK, NEXT = range(13)
TYPES = {"idor": "sees others' data", "data_change": "changes others' data", "xss": "script in a page", "ssrf": "server fetches an address", "path_traversal": "file outside its folder", "open_redirect": "sends people to another site"}
COLOURS = {"Critical": "FFE6B8B7", "High": "FFF8CBAD", "Medium": "FFFFE699", "Low": "FFE2EFDA", "Proven": "FFA9D08E", "Checked by hand": "FFC6E0B4", "Not a bug": "FFD9D9D9", "Already public": "FFD9D9D9", "Turned down": "FFD9D9D9"}


def state(finding):
    """How sure we are. What a person found out by hand counts for more than a model's opinion."""
    if combine.turned_down(finding) and not (finding.get("hand") or {}).get("verdict"):
        return "Turned down"  # Also when our code showed it: the project knows, and does not want to change it.
    if (finding.get("hand") or {}).get("verdict") == "known":
        return "Already public"  # Somebody else was faster, also when our code showed it.
    if combine.proven(finding):
        # Our code showed it, and the reviewer then found a place where the project describes it.
        return "Proven" if (finding.get("hand") or {}).get("verdict") or (finding.get("challenge") or {}).get("verdict") != "unsure" else "Maybe intended"
    by_hand, opinion = (finding.get("hand") or {}).get("verdict"), finding.get("challenge") or {}
    if by_hand:
        return {"real": "Checked by hand", "known": "Already public"}.get(by_hand, "Not a bug")
    if opinion.get("known_as"):
        return "Already public"
    return {"holds": "Second model agrees", "wrong": "Not a bug", "unsure": "Unsure"}.get(opinion.get("verdict"), "Not checked")


def group(finding):
    return GROUPS[0] if state(finding) in REAL else GROUPS[1] if state(finding) in OPEN else GROUPS[2]


def level(finding):
    given = str((finding.get("hand") or {}).get("severity") or combine.severity(finding)).capitalize()
    return given if given in LEVELS else "Not rated"


def order(finding):
    return LEVELS.index(level(finding)), STATES.index(state(finding)), finding["title"]


def spent(path):
    try:
        events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    except (OSError, ValueError):
        return 0.0
    return sum(event.get("usd", 0) for event in events if event.get("event") == "settle")


def file_name(label):
    return re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-") + ".md"


def load(hunts, blind=False):
    """Every app with its findings. When there are several lists of one version, the longest counts. With blind, only the tests
    of the tool on an older version, see scan.py --blind. Those stay out of the spreadsheet."""
    lists, costs = {}, {}
    for folder in sorted(path for path in Path(hunts).iterdir() if path.is_dir()):
        source = next((folder / name for name in ("all.json", "findings.json") if (folder / name).is_file()), None)
        if source is None or (folder / "blind").exists() != blind:
            continue
        data = json.loads(source.read_text(encoding="utf-8"))
        target = data.get("target") or {}
        key = (target.get("repo") or folder.name, target.get("commit") or "")
        costs[key] = costs.get(key, 0) + spent(folder / "cost.jsonl") + sum(map(spent, folder.glob("opinions/*/cost.jsonl")))
        if source.name == "all.json" and len(data["findings"]) > len(lists.get(key, (None, []))[1]):
            lists[key] = (source, data["findings"])
            path = folder / "hand.json"
            by_hand = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
            for finding in data["findings"]:
                finding["hand"] = by_hand.pop(finding["id"], None)
                draft = folder / "reports" / f"{finding['id']}.md"
                finding["draft"] = str(draft) if re.fullmatch(r"[a-z0-9-]+", str(finding["id"])) and draft.is_file() else ""
            for lost in by_hand:
                print(f"WARNING: {path} is about {lost}, which is not in the list")
    names = [re.sub(r"\.git$", "", repo.rstrip("/")).rsplit("/", 1)[-1] for repo, _ in lists]
    apps = []
    for name, ((repo, commit), (source, findings)) in zip(names, lists.items()):
        label = name if names.count(name) == 1 else f"{name} {commit[:7]}"
        day = datetime.date.fromtimestamp(source.stat().st_mtime)
        note = source.parent / "notes.md"
        gaps = source.parent / "unread.json"
        first, _, rest = (note.read_text(encoding="utf-8") if note.is_file() else "").partition("\n")
        if not first.startswith("Next:"):
            first, rest = "", f"{first}\n{rest}"
        app = {"name": label, "file": file_name(label), "folder": source.parent, "repo": repo, "commit": commit[:10], "full_commit": commit, "day": day, "usd": costs[repo, commit], "findings": sorted(findings, key=order), "notes": rest.strip(),
               "unread": json.loads(gaps.read_text(encoding="utf-8")) if gaps.is_file() else []}
        apps.append({**app, "next": first[5:].strip() or advice(app)})
    return sorted(apps, key=lambda app: ([-n for n in counts(app)], app["name"].lower()))


def counts(app, wanted=GROUPS[0]):
    found = [level(f) for f in app["findings"] if group(f) == wanted]
    return [found.count(name) for name in LEVELS]


def advice(app):
    """The next step when nobody wrote one down."""
    real, waiting = counts(app), counts(app, GROUPS[1])
    if any(real[:3] + real[4:]):
        return "Pick a bug to report" if any(state(f) in SHOWN and LEVELS.index(level(f)) < 3 for f in app["findings"]) else "Show the worst one on a running copy"
    if any(waiting[:3] + waiting[4:]):
        return "Check the ones rated medium or higher"
    return "Low priority"


def table(findings, last, words):
    lines = [f"| Severity | Finding | {last} |", "|---|---|---|"]
    return lines + [f"| {level(f)} | {report.text(f['title'])} | {report.text(words(f))} |" for f in findings]


def why(finding):
    """What the status rests on."""
    if note := (finding.get("hand") or {}).get("note"):
        return note
    if item := combine.turned_down(finding):
        return " ".join(filter(None, (f"The project closed {item['kind']} {item['id']} about this as not planned.", "Plain code did show it on fresh copies of the app." if combine.proven(finding) else "", (finding.get("challenge") or {}).get("reason"))))
    if combine.proven(finding) and finding.get("proof"):
        before = combine.missed(finding)
        return "Plain code showed it on fresh copies of the app." + (f" It was reported before as {before['kind']} {before['id']}, so the fix may have missed this case." if before else "")
    return (finding.get("challenge") or {}).get("reason") or ""


def page(app):
    """Everything about one hunt that a person needs, most important first."""
    found = {name: [f for f in app["findings"] if group(f) == name] for name in GROUPS}
    lines = [f"# {report.text(app['name'])}", "", f"**Next step:** {app['next']}", "", "| | " + " | ".join(LEVELS[:4]) + " |", "|---|" + "---|" * 4,
             "| Real or likely real | " + " | ".join(str(n or "-") for n in counts(app)[:4]) + " |", "| Still to check | " + " | ".join(str(n or "-") for n in counts(app, GROUPS[1])[:4]) + " |", "",
             f"- Project: {app['repo']}", f"- Version: commit {app['commit'] or 'not known'}", f"- Last updated: {app['day']}", f"- Cost of reading and checking: ${app['usd']:.2f}", "", "Private: these findings are not public.", ""]
    main, small = [f for f in found[GROUPS[0]] if LEVELS.index(level(f)) < 3], [f for f in found[GROUPS[0]] if LEVELS.index(level(f)) >= 3]
    if main:
        lines += ["## Bugs to act on", ""]
        for finding in main:
            lines += [f"### {level(finding)}: {report.text(finding['title'])}", "", f"- **Status:** {state(finding)}"]
            for name, value in (("Where", finding.get("entry_point")), ("An attacker needs", finding.get("attacker_needs")), ("Harm", finding.get("impact")), ("Why we think so", why(finding))):
                if value:
                    lines.append(f"- **{name}:** {report.text(value)}")
            if finding.get("draft"):
                name = Path(finding["draft"]).name
                lines.append(f"- **Draft report:** [{name}](../draft-reports/{app['file'][:-3]}/{name})")
            lines.append("")
    if app["notes"]:
        lines += ["## Notes", "", app["notes"], ""]
    if app["unread"]:
        lines += ["## Not covered", "", "The tool could not read these files, so bugs in them may be missing here.", "", *(f"- {report.text(item['file'])} ({report.text(item['why'])})" for item in app["unread"]), ""]
    for heading, findings, last, words in (("Small bugs", small, "Status", state), ("Still to check", found[GROUPS[1]], "Status", state), ("Not bugs, already public, or turned down", found[GROUPS[2]], "Why", lambda f: f"{state(f)}. {why(f)}")):
        if findings:
            lines += [f"## {heading}", "", *table(findings, last, words), ""]
    return "\n".join(lines) + "\nThis page is written again after every hunt, so do not edit it here.\n"


def column(number):
    return chr(64 + number)


def cell(place, value, style=PLAIN, formula=None):
    """A string is always written as text, so nothing in a finding can become a formula."""
    if formula:
        return f'<c r="{place}" s="{style}"><f>{escape(formula)}</f><v>{value}</v></c>'
    if isinstance(value, datetime.date):
        value, style = (value - datetime.date(1899, 12, 30)).days, DATE
    if isinstance(value, (int, float)):
        return f'<c r="{place}" s="{style}"><v>{value}</v></c>'
    clean = re.sub(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "", str(value))[:32_000]
    return f'<c r="{place}" s="{style}" t="inlineStr"><is><t xml:space="preserve">{escape(clean)}</t></is></c>'


def sheet(rows, widths, frozen, extra=""):
    columns = "".join(f'<col min="{n}" max="{n}" width="{width}" customWidth="1"/>' for n, width in enumerate(widths, 1))
    body = "".join(f'<row r="{number}">{"".join(cells)}</row>' for number, cells in rows)
    return (f'{START}<worksheet xmlns="{MAIN}" xmlns:r="{OFFICE}officeDocument/2006/relationships"><sheetViews><sheetView showGridLines="0" workbookViewId="0"><pane ySplit="{frozen}" topLeftCell="A{frozen + 1}" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
            f"<cols>{columns}</cols><sheetData>{body}</sheetData>{extra}</worksheet>")


def colour(area, words):
    """Colour a cell by its word, also after somebody edits it."""
    first = area.split(":")[0]
    rules = "".join(f'<cfRule type="cellIs" dxfId="{list(COLOURS).index(word)}" priority="{n}" operator="equal"><formula>"{word}"</formula></cfRule>' for n, word in enumerate(words, 1 if first[0] == "B" else 10))
    return f'<conditionalFormatting sqref="{area}">{rules}</conditionalFormatting>'


def findings_sheet(apps):
    rows = [(1, [cell(f"{column(n)}1", name, HEAD) for n, (name, _) in enumerate(FINDINGS, 1)])]
    for app in apps:
        for finding in app["findings"]:
            number = len(rows) + 1
            values = (app["name"], level(finding), group(finding), state(finding), TYPES.get(finding.get("type"), str(finding.get("type") or "").replace("_", " ")), finding["title"], finding.get("entry_point") or "")
            rows.append((number, [cell(f"{column(n)}{number}", value, WRAP) for n, value in enumerate(values, 1)]))
    last = len(rows)
    extra = f'<autoFilter ref="A1:{column(len(FINDINGS))}{last}"/>'
    if last > 1:
        extra += colour(f"B2:B{last}", ("Critical", "High", "Medium", "Low")) + colour(f"D2:D{last}", ("Proven", "Checked by hand", "Not a bug", "Already public", "Turned down"))
    return sheet(rows, [width for _, width in FINDINGS], 1, extra), last


def front_sheet(apps, last):
    """One row for every hunt, the one that matters most first."""
    levels = [name for n, name in enumerate(LEVELS) if n < 4 or any(counts(app)[n] for app in apps)]
    heads = ["Priority", "Hunt", *levels, "Seen working", "Still to check", "Next step", "Last updated"]
    area = {name: f"Findings!${letter}$2:${letter}${max(last, 2)}" for name, letter in (("hunt", "A"), ("level", "B"), ("group", "C"), ("state", "D"))}
    first, rows, links = 4, [(1, [cell("A1", "Which hunt to look at first", TITLE)]), (3, [cell(f"{column(n)}3", name, HEAD) for n, name in enumerate(heads, 1)])], []
    for number, app in enumerate(apps, first):
        cells, mine = [cell(f"A{number}", number - first + 1, NUMBER), cell(f"B{number}", app["name"], LINK)], f"{area['hunt']},$B{number}"
        links.append((f"B{number}", f"hunts/{app['file']}"))

        def add(value, formula=None, style=NUMBER):
            cells.append(cell(f"{column(len(cells) + 1)}{number}", value, style, formula))
        for name in levels:
            add(counts(app)[LEVELS.index(name)], f'COUNTIFS({mine},{area["level"]},{column(len(cells) + 1)}$3,{area["group"]},"{GROUPS[0]}")')
        add(sum(state(f) in SHOWN for f in app["findings"]), "+".join(f'COUNTIFS({mine},{area["state"]},"{name}")' for name in SHOWN))
        add(sum(counts(app, GROUPS[1])), f'COUNTIFS({mine},{area["group"]},"{GROUPS[1]}")')
        add(app["next"], style=NEXT)
        add(app["day"], style=DATE)
        rows.append((number, cells))
    notes = ("Click a name to open that hunt's page.",
             "The severity columns count bugs that are real or likely real: seen working, or a second model tried to disprove them and could not.",
             "Seen working: shown on a running copy, by our proof code or by hand. The others in the severity columns can still turn out wrong.",
             "Still to check: only the first model has seen these, or the second one was unsure. Most are small. A short list does not mean that an app is secure.",
             "These findings are not public. Keep this file private.")
    end = first + len(apps)
    rows += [(end + 1 + n, [cell(f"A{end + 1 + n}", note, NOTE)]) for n, note in enumerate(notes)]
    extra = "<hyperlinks>" + "".join(f'<hyperlink ref="{place}" r:id="rId{n}"/>' for n, (place, _) in enumerate(links, 1)) + "</hyperlinks>" if links else ""
    return sheet(rows, [9, 18, *[10] * len(levels), 10, 10, 62, 13], 3, extra), [target for _, target in links]


def styles():
    def font(more="", size=10):
        return f'<font>{more}<sz val="{size}"/>{{}}<name val="Arial"/></font>'
    fonts = [font().format(""), font("<b/>").format('<color rgb="FFFFFFFF"/>'), font("<b/>", 14).format(""), font("<i/>", 9).format('<color rgb="FF595959"/>'), font("<b/>").format(""), font("<u/>").format('<color rgb="FF0563C1"/>')]
    line = '<border><left/><right/><top/><bottom style="hair"><color rgb="FFBFBFBF"/></bottom><diagonal/></border>'
    top = '<border><left/><right/><top style="thin"><color rgb="FF000000"/></top><bottom/><diagonal/></border>'
    middle, wrap = '<alignment horizontal="center" vertical="center" wrapText="1"/>', '<alignment vertical="top" wrapText="1"/>'
    # In the order of PLAIN, HEAD, NUMBER and so on: font, fill, border, number format, alignment.
    looks = [(0, 0, 0, 0, ""), (1, 2, 0, 0, middle), (0, 0, 1, 164, '<alignment horizontal="center" vertical="top"/>'), (0, 0, 1, 165, ""), (2, 0, 0, 0, ""), (3, 0, 0, 0, ""),
             (4, 0, 2, 164, '<alignment horizontal="center"/>'), (4, 0, 2, 165, ""), (0, 0, 1, 0, wrap), (0, 0, 1, 166, '<alignment horizontal="center" vertical="top"/>'), (0, 0, 1, 0, ""), (5, 0, 1, 0, '<alignment vertical="top"/>'), (0, 0, 1, 0, wrap)]
    cells = "".join(f'<xf numFmtId="{form}" fontId="{f}" fillId="{fill}" borderId="{b}" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">{align}</xf>' for f, fill, b, form, align in looks)
    changes = "".join(f'<dxf><fill><patternFill patternType="solid"><fgColor rgb="{rgb}"/><bgColor rgb="{rgb}"/></patternFill></fill></dxf>' for rgb in COLOURS.values())
    return (f'{START}<styleSheet xmlns="{MAIN}"><numFmts count="3"><numFmt numFmtId="164" formatCode="0;-0;&quot;-&quot;"/><numFmt numFmtId="165" formatCode="&quot;$&quot;0.00"/><numFmt numFmtId="166" formatCode="yyyy\\-mm\\-dd"/></numFmts>'
            f'<fonts count="{len(fonts)}">{"".join(fonts)}</fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF1F3864"/></patternFill></fill></fills>'
            f'<borders count="3"><border><left/><right/><top/><bottom/><diagonal/></border>{line}{top}</borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
            f'<cellXfs count="{len(looks)}">{cells}</cellXfs><dxfs count="{len(COLOURS)}">{changes}</dxfs></styleSheet>')


def write(apps, folder):
    """The spreadsheet, and the pages that it links to."""
    (folder / "hunts").mkdir(parents=True, exist_ok=True)
    for app in apps:
        (folder / "hunts" / app["file"]).write_text(page(app), encoding="utf-8")
        place = folder / "draft-reports" / app["file"][:-3]
        for draft in (Path(finding["draft"]) for finding in app["findings"] if finding.get("draft")):
            place.mkdir(parents=True, exist_ok=True)
            for source in (draft, draft.with_suffix(".py"), draft.with_suffix(".notes.md")):
                if source.is_file():
                    shutil.copyfile(source, place / source.name)
    detail, last = findings_sheet(apps)
    front, targets = front_sheet(apps, last)
    kind, link = "application/vnd.openxmlformats-officedocument.spreadsheetml.", f"{OFFICE}officeDocument/2006/relationships"
    parts = {
        "[Content_Types].xml": f'{START}<Types xmlns="{OFFICE}package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                               f'<Override PartName="/xl/workbook.xml" ContentType="{kind}sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="{kind}styles+xml"/>'
                               + "".join(f'<Override PartName="/xl/worksheets/sheet{n}.xml" ContentType="{kind}worksheet+xml"/>' for n in (1, 2)) + "</Types>",
        "_rels/.rels": f'{START}<Relationships xmlns="{OFFICE}package/2006/relationships"><Relationship Id="rId1" Type="{link}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": f'{START}<workbook xmlns="{MAIN}" xmlns:r="{link}"><sheets><sheet name="Hunts" sheetId="1" r:id="rId1"/><sheet name="Findings" sheetId="2" r:id="rId2"/></sheets>'
                           f'<definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="1" hidden="1">Findings!$A$1:${column(len(FINDINGS))}${last}</definedName></definedNames><calcPr calcId="191029" fullCalcOnLoad="1"/></workbook>',
        "xl/_rels/workbook.xml.rels": f'{START}<Relationships xmlns="{OFFICE}package/2006/relationships">' + "".join(f'<Relationship Id="rId{n}" Type="{link}/worksheet" Target="worksheets/sheet{n}.xml"/>' for n in (1, 2))
                                      + f'<Relationship Id="rId3" Type="{link}/styles" Target="styles.xml"/></Relationships>',
        "xl/styles.xml": styles(), "xl/worksheets/sheet1.xml": front, "xl/worksheets/sheet2.xml": detail,
        "xl/worksheets/_rels/sheet1.xml.rels": f'{START}<Relationships xmlns="{OFFICE}package/2006/relationships">' + "".join(f'<Relationship Id="rId{n}" Type="{link}/hyperlink" Target="{target}" TargetMode="External"/>' for n, target in enumerate(targets, 1)) + "</Relationships>"}
    with zipfile.ZipFile(folder / "overview.xlsx", "w", zipfile.ZIP_DEFLATED) as packed:
        for name, text in parts.items():
            packed.writestr(name, text)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--hunts", type=Path, default=ROOT / "runs/hunts")
    parser.add_argument("--out", type=Path, default=ROOT / "runs/overview", help="folder for overview.xlsx and the pages")
    options = parser.parse_args()
    apps = load(options.hunts)
    write(apps, options.out)
    for number, app in enumerate(apps, 1):
        print(f"{number}. {app['name']}: " + (", ".join(f"{n} {name.lower()}" for n, name in zip(counts(app), LEVELS) if n) or "nothing") + f" real or likely real, {sum(counts(app, GROUPS[1]))} to check. {app['next']}")
    print(f"Saved in {options.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

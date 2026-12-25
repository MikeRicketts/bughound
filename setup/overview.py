#!/usr/bin/env python3
"""One spreadsheet about every app the tool has looked at: how many findings, how bad, how sure.

    python3 setup/overview.py [--hunts runs/hunts] [--out runs/overview.xlsx]

It reads the combined lists (all.json) in the folder. No model and no cost. The file holds
unpublished findings, so keep it private.
"""
from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path
import re
import sys
from xml.sax.saxutils import escape
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hunter"))
import combine

LEVELS = ("Critical", "High", "Medium", "Low", "Not rated")
STATES = ("Proven", "Second model agrees", "Unsure", "Not checked", "Rejected")
FINDINGS = (("App", 16), ("Severity", 11), ("Status", 21), ("Type", 24), ("Finding", 90), ("Where", 50), ("Maybe known", 14))
START = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
OFFICE, MAIN = "http://schemas.openxmlformats.org/", "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
PLAIN, HEAD, NUMBER, MONEY, TITLE, NOTE, TOTAL, TOTAL_MONEY, WRAP, DATE, LINE = range(11)
TYPES = {"idor": "sees others' data", "data_change": "changes others' data", "xss": "script in a page", "ssrf": "server fetches an address", "path_traversal": "file outside its folder", "open_redirect": "sends people to another site"}
COLOURS = {"Critical": "FFE6B8B7", "High": "FFF8CBAD", "Medium": "FFFFE699", "Low": "FFE2EFDA", "Proven": "FFA9D08E", "Rejected": "FFD9D9D9"}


def state(finding):
    if combine.proven(finding):
        return "Proven"
    return {"holds": "Second model agrees", "wrong": "Rejected", "unsure": "Unsure"}.get((finding.get("challenge") or {}).get("verdict"), "Not checked")


def level(finding):
    given = str(combine.severity(finding)).capitalize()
    return given if given in LEVELS else "Not rated"


def spent(path):
    try:
        events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    except (OSError, ValueError):
        return 0.0
    return sum(event.get("usd", 0) for event in events if event.get("event") == "settle")


def load(hunts):
    """Every app with its findings. When there are several lists of one version, the longest counts."""
    lists, costs = {}, {}
    for folder in sorted(path for path in Path(hunts).iterdir() if path.is_dir()):
        source = next((folder / name for name in ("all.json", "findings.json") if (folder / name).is_file()), None)
        if source is None:
            continue
        data = json.loads(source.read_text(encoding="utf-8"))
        target = data.get("target") or {}
        key = (target.get("repo") or folder.name, target.get("commit") or "")
        costs[key] = costs.get(key, 0) + spent(folder / "cost.jsonl") + sum(map(spent, folder.glob("opinions/*/cost.jsonl")))
        if source.name == "all.json" and len(data["findings"]) > len(lists.get(key, (None, []))[1]):
            lists[key] = (source, data["findings"])
    names = [re.sub(r"\.git$", "", repo.rstrip("/")).rsplit("/", 1)[-1] for repo, _ in lists]
    apps = []
    for name, ((repo, commit), (source, findings)) in zip(names, lists.items()):
        label = name if names.count(name) == 1 else f"{name} {commit[:7]}"
        day = datetime.date.fromtimestamp(source.stat().st_mtime)
        apps.append({"name": label, "repo": repo, "commit": commit[:10], "day": day, "usd": costs[repo, commit], "findings": sorted(findings, key=combine.rank)})
    return sorted(apps, key=lambda app: app["name"].lower())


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
    return (f'{START}<worksheet xmlns="{MAIN}"><sheetViews><sheetView showGridLines="0" workbookViewId="0"><pane ySplit="{frozen}" topLeftCell="A{frozen + 1}" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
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
            known = ", ".join(str(item["id"]) for item in combine.maybe_known(finding))
            values = (app["name"], level(finding), state(finding), TYPES.get(finding.get("type"), str(finding.get("type") or "").replace("_", " ")), finding["title"], finding.get("entry_point") or "", known)
            rows.append((number, [cell(f"{column(n)}{number}", value, WRAP) for n, value in enumerate(values, 1)]))
    last = len(rows)
    extra = f'<autoFilter ref="A1:{column(len(FINDINGS))}{last}"/>'
    if last > 1:
        extra += colour(f"B2:B{last}", ("Critical", "High", "Medium", "Low")) + colour(f"C2:C{last}", ("Proven", "Rejected"))
    return sheet(rows, [width for _, width in FINDINGS], 1, extra), last


def apps_sheet(apps, last):
    counted = {app["name"]: [(level(f), state(f)) for f in app["findings"]] for app in apps}
    levels = [name for name in LEVELS if name != "Not rated" or any(name == one for found in counted.values() for one, status in found if status != "Rejected")]
    heads = ["App", "Findings", *levels, *STATES, "Cost", "List updated", "Version", "Project"]
    end, first = len(heads), 4
    area = {name: f"Findings!${letter}$2:${letter}${max(last, 2)}" for name, letter in (("app", "A"), ("level", "B"), ("state", "C"))}
    rows = [(1, [cell("A1", "What the tool found, app by app", TITLE)]), (3, [cell(f"{column(n)}3", name, HEAD) for n, name in enumerate(heads, 1)])]
    for number, app in enumerate(apps, first):
        found, cells = counted[app["name"]], [cell(f"A{number}", app["name"], LINE)]
        cells.append(cell(f"B{number}", len(found), NUMBER, f"COUNTIFS({area['app']},$A{number})"))
        for name in levels:
            value = sum(one == name and status != "Rejected" for one, status in found)
            cells.append(cell(f"{column(len(cells) + 1)}{number}", value, NUMBER, f'COUNTIFS({area["app"]},$A{number},{area["level"]},{column(len(cells) + 1)}$3,{area["state"]},"<>Rejected")'))
        for name in STATES:
            cells.append(cell(f"{column(len(cells) + 1)}{number}", sum(status == name for _, status in found), NUMBER, f'COUNTIFS({area["app"]},$A{number},{area["state"]},{column(len(cells) + 1)}$3)'))
        for value, style in ((round(app["usd"], 2), MONEY), (app["day"], DATE), (app["commit"], LINE), (app["repo"], LINE)):
            cells.append(cell(f"{column(len(cells) + 1)}{number}", value, style))
        rows.append((number, cells))
    total, everything = first + len(apps), [pair for found in counted.values() for pair in found]
    sums = [len(everything), *(sum(one == name and status != "Rejected" for one, status in everything) for name in levels), *(sum(status == name for _, status in everything) for name in STATES), round(sum(round(app["usd"], 2) for app in apps), 2)]
    if apps:
        rows.append((total, [cell(f"A{total}", "Total", TOTAL)] + [cell(f"{column(n)}{total}", value, TOTAL_MONEY if n == len(sums) + 1 else TOTAL, f"SUM({column(n)}{first}:{column(n)}{total - 1})") for n, value in enumerate(sums, 2)]))
    notes = ("The severity columns leave out rejected findings. Severity is the second model's where it checked, otherwise the first reader's own guess, which tends to be too high.",
             "Proven: it worked on fresh copies of the app, judged by plain code. Second model agrees: checked, but not proven. Not checked: only the first reader has seen it.",
             "Cost covers reading and checking. Setting an app up is not included. A short list does not mean that an app is secure.",
             "These findings are not public. Keep this file private.")
    rows += [(total + 2 + n, [cell(f"A{total + 2 + n}", note, NOTE)]) for n, note in enumerate(notes)]
    return sheet(rows, [20, 10, *[11] * len(levels), 10, 14, 10, 13, 11, 10, 14, 14, 48][:end], 3)


def styles():
    def font(more="", size=10):
        return f'<font>{more}<sz val="{size}"/>{{}}<name val="Arial"/></font>'
    fonts = [font().format(""), font("<b/>").format('<color rgb="FFFFFFFF"/>'), font("<b/>", 14).format(""), font("<i/>", 9).format('<color rgb="FF595959"/>'), font("<b/>").format("")]
    line = '<border><left/><right/><top/><bottom style="hair"><color rgb="FFBFBFBF"/></bottom><diagonal/></border>'
    top = '<border><left/><right/><top style="thin"><color rgb="FF000000"/></top><bottom/><diagonal/></border>'
    middle, wrap = '<alignment horizontal="center" vertical="center" wrapText="1"/>', '<alignment vertical="top" wrapText="1"/>'
    # In the order of PLAIN, HEAD, NUMBER and so on: font, fill, border, number format, alignment.
    looks = [(0, 0, 0, 0, ""), (1, 2, 0, 0, middle), (0, 0, 1, 164, '<alignment horizontal="center"/>'), (0, 0, 1, 165, ""), (2, 0, 0, 0, ""), (3, 0, 0, 0, ""),
             (4, 0, 2, 164, '<alignment horizontal="center"/>'), (4, 0, 2, 165, ""), (0, 0, 1, 0, wrap), (0, 0, 1, 166, '<alignment horizontal="center"/>'), (0, 0, 1, 0, "")]
    cells = "".join(f'<xf numFmtId="{form}" fontId="{f}" fillId="{fill}" borderId="{b}" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">{align}</xf>' for f, fill, b, form, align in looks)
    changes = "".join(f'<dxf><fill><patternFill patternType="solid"><fgColor rgb="{rgb}"/><bgColor rgb="{rgb}"/></patternFill></fill></dxf>' for rgb in COLOURS.values())
    return (f'{START}<styleSheet xmlns="{MAIN}"><numFmts count="3"><numFmt numFmtId="164" formatCode="0;-0;&quot;-&quot;"/><numFmt numFmtId="165" formatCode="&quot;$&quot;0.00"/><numFmt numFmtId="166" formatCode="yyyy\\-mm\\-dd"/></numFmts>'
            f'<fonts count="{len(fonts)}">{"".join(fonts)}</fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF1F3864"/></patternFill></fill></fills>'
            f'<borders count="3"><border><left/><right/><top/><bottom/><diagonal/></border>{line}{top}</borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
            f'<cellXfs count="{len(looks)}">{cells}</cellXfs><dxfs count="{len(COLOURS)}">{changes}</dxfs></styleSheet>')


def write(apps, out):
    detail, last = findings_sheet(apps)
    kind, link = "application/vnd.openxmlformats-officedocument.spreadsheetml.", f"{OFFICE}officeDocument/2006/relationships"
    parts = {
        "[Content_Types].xml": f'{START}<Types xmlns="{OFFICE}package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                               f'<Override PartName="/xl/workbook.xml" ContentType="{kind}sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="{kind}styles+xml"/>'
                               + "".join(f'<Override PartName="/xl/worksheets/sheet{n}.xml" ContentType="{kind}worksheet+xml"/>' for n in (1, 2)) + "</Types>",
        "_rels/.rels": f'{START}<Relationships xmlns="{OFFICE}package/2006/relationships"><Relationship Id="rId1" Type="{link}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": f'{START}<workbook xmlns="{MAIN}" xmlns:r="{link}"><sheets><sheet name="Apps" sheetId="1" r:id="rId1"/><sheet name="Findings" sheetId="2" r:id="rId2"/></sheets>'
                           f'<definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="1" hidden="1">Findings!$A$1:${column(len(FINDINGS))}${last}</definedName></definedNames><calcPr calcId="191029" fullCalcOnLoad="1"/></workbook>',
        "xl/_rels/workbook.xml.rels": f'{START}<Relationships xmlns="{OFFICE}package/2006/relationships">' + "".join(f'<Relationship Id="rId{n}" Type="{link}/worksheet" Target="worksheets/sheet{n}.xml"/>' for n in (1, 2))
                                      + f'<Relationship Id="rId3" Type="{link}/styles" Target="styles.xml"/></Relationships>',
        "xl/styles.xml": styles(), "xl/worksheets/sheet1.xml": apps_sheet(apps, last), "xl/worksheets/sheet2.xml": detail}
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as packed:
        for name, text in parts.items():
            packed.writestr(name, text)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--hunts", type=Path, default=ROOT / "runs/hunts")
    parser.add_argument("--out", type=Path, default=ROOT / "runs/overview.xlsx")
    options = parser.parse_args()
    apps = load(options.hunts)
    write(apps, options.out)
    for app in apps:
        counts = [level(f) for f in app["findings"] if state(f) != "Rejected"]
        print(f"{app['name']}: {len(app['findings'])} findings, " + ", ".join(f"{counts.count(name)} {name.lower()}" for name in LEVELS if name in counts) + f", {sum(state(f) == 'Rejected' for f in app['findings'])} rejected, ${app['usd']:.2f}")
    print(f"Saved in {options.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

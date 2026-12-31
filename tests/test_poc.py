"""The short script of a report must send and judge exactly what the proof did, so its parts are compared with the kit."""
import json
from pathlib import Path
import re
import secrets
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "setup"))
import auto_setup
import poc

kit = auto_setup.kit
NAMES = {"mark": "bh12", "secret": "s3cret", "number": 123456, "number2": 654321, "ID": 7, "NOTE_A": "n-1", "KEY": "their key", "JAR_B": "a=1; b=2", **poc.PASSWORDS}
VALUES = {"MARK": "bh12", "SECRET": "s3cret", "NUMBER": 123456, "NUMBER2": 654321, "PORT": 8081, "ID": 7, "NOTE_A": "n-1", "KEY_SAVED": "their key", "JAR_B": "a=1; b=2"}


def helpers(*names):
    """The helpers of a script, ready to call."""
    parts = {**poc.kit_parts(), **poc.HELPERS}
    space = {"sys": sys, "MARK": "bh12", "SETTINGS": {}}
    exec("import base64, hmac, html.parser, io, json, re, secrets, time, zipfile\nfrom urllib.parse import urlsplit\nfrom xml.sax.saxutils import escape\n" + "\n".join(parts[name] for name in names), space)
    return space


def finding(steps, kind="read", **changes):
    return {"id": "bug", "title": 'A "quoted" \\ title', "proof": {"proof": {"kind": kind, "attacker": "visitor", "steps": steps, **changes}}}


class Scripts(unittest.TestCase):
    def test_every_text_means_the_same_as_in_the_proof(self):
        for value in ("plain", "", "{mark}", "{number}", "{number2}", "${ID}", "${NOTE_A}", "${KEY}", "/x/${ID}/y?z={mark}", "x{number}", "{{mark}}", "{{{number}*{number2}}}", "${{number}*{number2}}", "${number}", "$${ID}$", "{not} {} {a b} }{",
                      "{password_a}", "pre {password_admin} {secret}", "it's \"{mark}\" \\ \n\té {x}", "{b64:a:{mark}:b64}", "Basic {b64:u:${ID}:b64} end", "{b64:{\"n\": \"{mark}\"}:b64}{b64:x:b64}", "%7B{mark}%7D", "http://127.0.0.1:8081/x", "http://localhost:8081", "127.0.0.1:80812 and 8081",
                      {"a{mark}": ["{number}", 5, None, True, 1.5, {"${NOTE_A}": "{secret}"}], "long": ["{mark} and some more words"] * 12}, [], {}, [{"deep": {"er": ["x" * 90, "{number2}", {"y": "z" * 60}]}}]):
            with self.subTest(value=value):
                code = poc.python(value)
                mine, theirs = eval(code, helpers("b64"), VALUES), kit.fill(value, NAMES)
                self.assertEqual(json.dumps(theirs), json.dumps(mine), code)  # As JSON, because there 5 and "5" differ.

    def test_every_file_is_the_same_as_in_the_proof(self):
        tools = helpers("b64", "pack", "sheet", "multipart")
        for file in ({"filename": "{mark}.txt", "text": "a{mark}"}, {"filename": "a", "type": "text/csv", "text": "{number}"}, {"filename": "b", "text": "{b64:{mark}:b64}"}, {"filename": "c", "text": 5},
                     {"filename": "a.xlsx", "rows": [["n", "{mark}"], [1, "${ID}"]]}, {"filename": "a.zip", "zip": {"{mark}.txt": "${NOTE_A}"}}):
            with self.subTest(file=file):
                mine, kind = tools["multipart"]({"form": "x"}, {"up": eval(poc.file(file), tools, VALUES)})
                theirs, other = kit.multipart({"form": "x"}, {"up": kit.fill(file, NAMES)})
                plain = lambda body, kind: body.replace(kind.split("boundary=")[1].encode(), b"LINE")
                if "zip" in file or "rows" in file:  # A zip holds the time, so only its names and texts can be compared.
                    names = lambda body: sorted(re.findall(rb"PK\x01\x02.{42}([\w./\[\]-]+?)(?=PK)", body, re.S))
                    self.assertEqual(names(theirs), names(mine))
                    self.assertTrue(names(mine))
                else:
                    self.assertEqual(plain(theirs, other), plain(mine, kind))

    def test_values_are_taken_from_an_answer_in_the_same_way(self):
        import email.message
        headers = email.message.Message()
        for name, value in (("Set-Cookie", "a=1=2; Path=/"), ("Set-Cookie", "b=3"), ("X-Next", "/there")):
            headers[name] = value
        body = '{"list": [{"id": 5}, {"id": "six"}], "1": {"0": "digits"}, "token": "t"} <input name="csrf" value="v1">'
        tools = helpers("need", "field", "match", "cookies", "cookie", "header")
        for source, text in (("json:list.1.id", body.split(" <")[0]), ("json:list.0.id", body.split(" <")[0]), ("json:1.0", body.split(" <")[0]), ("json:token", body.split(" <")[0]), ("match:value=\"([^\"]+)\"", body), ("match:na.e", body),
                             ("cookies", ""), ("cookie:a", ""), ("cookie:b", ""), ("header:x-next", ""), ("json:none.x", body), ("match:(nothing)", body), ("cookie:c", ""), ("header:x-none", "")):
            with self.subTest(source=source):
                line = next(poc.saving({"save": {"V": source}})).partition(" = ")[2]
                theirs = kit.pick(source, 200, headers.items(), text)
                if theirs is None:
                    with self.assertRaisesRegex(SystemExit, "says nothing about the bug"):
                        eval(line, tools, {"answer": (200, headers, text)})
                else:
                    self.assertEqual(theirs, eval(line, tools, {"answer": (200, headers, text)}))

    def test_another_website_gets_the_same_cookies(self):
        tools = helpers("outside")
        for settings in ("", "; Path=/", "; SameSite=Lax", "; samesite = strict; HttpOnly", "; SameSite=None", "; SameSite=None; Secure", "; Secure"):
            for post in (False, True):
                with self.subTest(settings=settings, post=post):
                    names = {"JAR": "s=1; t=2"}
                    kit.remember(names, "/login", [("Set-Cookie", f"s=1{settings or '; Path=/'}")])  # The other cookie was never set by the app.
                    step = {"path": "/do", "headers": {"Cookie": "${JAR}"}, "other_site": True, **({"form": {}} if post else {})}
                    theirs = "; ".join(pair for pair, sent, _ in kit.along(step, names) if sent)
                    tools["SETTINGS"].clear()
                    tools["SETTINGS"]["s=1"] = settings[1:]
                    self.assertEqual(theirs, tools["outside"]("s=1; t=2", post=post).get("Cookie", ""))

    def test_a_script_holds_only_what_it_needs(self):
        small = poc.script(finding([{"as": "visitor", "path": "/x", "expect": "shows", "decides": True}]), [], "bug.py")
        self.assertLess(len(small.splitlines()), 65)
        self.assertIn("step(1, 'The attacker, without an account', 'GET', '/x', 'bug')", small)
        for word in ("urlencode", "multipart", "json", "zipfile", "cookie", "Practice-pass", "NUMBER", "threading"):
            self.assertNotIn(word, small)
        self.assertIn("A 'quoted'", small.splitlines()[0])

    def test_an_answer_is_shown_around_the_text_that_counts(self):
        page = "<html><style>a{}</style><title>Notes</title>" + "<p>x</p>" * 60 + "<b>bh12</b>\x1b[2J\n" + "y" * 200
        self.assertRegex(poc.look((200, {}, page), "bh12"), r"^\.\.\. .{50,80}<b>bh12</b> \[2J y+ \.\.\.$")
        self.assertTrue(poc.look((200, {}, page)).startswith("Notes x x x"))
        self.assertLess(len(poc.look((200, {}, page))), 160)
        self.assertEqual('{"text": "bh12"}', poc.look((200, {}, '{"text": "bh12"}'), "none", "bh12"))
        self.assertEqual("it sends the browser to /login?next=/x", poc.look((302, {"Location": "/login?next=/x"}, "<p>Redirecting</p>")))
        self.assertEqual("(empty)", poc.look((204, {}, "")))
        self.assertNotIn("\x1b", poc.look((302, {"Location": "/\x1b[2J"}, "")))

    def test_the_steps_that_only_prepare_come_first(self):
        login, change = {"as": "b", "path": "/login"}, {"as": "b", "path": "/password", "ends": True}
        decides = {"as": "visitor", "path": "/x", "expect": "shows", "decides": True}
        text = poc.script(finding([login, change, login, {"as": "b", "path": "/note", "json": {"text": "{mark}"}}, decides], "ended"), [], "bug.py")
        lines = [line for line in text.splitlines() if line.startswith(("step(", "print("))]
        self.assertEqual(['print("Getting ready:")', "step(1,", 'print("\\nWhat shows the bug:")', "step(2,"], [line[:len(start)] for line, start in zip(lines[1:], ('print("Getting ready:")', "step(1,", 'print("\\nWhat shows the bug:")', "step(2,"))])
        self.assertIn("'/password', 'ends')", text)
        self.assertNotIn("Getting ready", poc.script(finding([decides]), [], "bug.py"))

    def test_what_is_sent_is_shown_with_and_without_a_test_text(self):
        decides = {"as": "visitor", "path": "/x", "expect": "shows", "decides": True}
        self.assertIn('else sent[:250])', poc.script(finding([{"as": "b", "path": "/n", "json": {"a": "{mark}"}}, decides]), [], "bug.py"))
        plain = poc.script(finding([{"as": "b", "path": "/n", "form": {"a": "b"}}, {**decides, "path": "/go?to=//x"}], "redirect"), [], "bug.py")
        self.assertIn('print("      sent:   " + sent[:250])', plain)
        self.assertNotIn("sent", poc.script(finding([decides]), [], "bug.py"))
        shorter = next(line for line in plain.splitlines() if 'lambda long' in line).strip()
        space = {'re': re, 'sent': "'token': '" + 'aB3.' * 20 + "', 'content': 'the attack'"}
        exec(shorter, space)
        self.assertEqual("'token': 'aB3.aB...', 'content': 'the attack'", space['sent'])

    def test_the_script_follows_the_port_and_keeps_its_lines_short(self):
        steps = [{"as": "b", "path": "/a", "headers": {"Referer": "http://127.0.0.1:8081/a", "X-Long": "x" * 60}, "json": {"n": "{number}", "text": "y" * 70}}, {"as": "visitor", "path": "/x", "expect": "hides", "control": True},
                 {"as": "visitor", "path": "/x?b", "expect": "shows", "decides": True}]
        text = poc.script(finding(steps), [], "bug.py")
        self.assertIn("f'http://127.0.0.1:{PORT}/a'", text)
        self.assertLessEqual(max(map(len, text.splitlines())), poc.WIDEST)
        self.assertIn("not there(text)", text)
        self.assertNotIn("MARK", text)
        both = poc.script(finding([{**steps[0], "form": {"a": "{mark}"}}, *steps[1:]]), [], "bug.py")
        self.assertIn("return MARK in text or bool(", both)

    def test_no_script_for_what_only_the_server_can_do(self):
        step = {"as": "visitor", "path": "/x", "expect": "shows", "decides": True}
        for kind, changes in (("server_opens", {}), ("file_read", {}), ("server_runs", {"json": {"a": "{made_file}"}}), ("read", {"json": None})):
            with self.subTest(kind=kind):
                self.assertIsNone(poc.script(finding([{**step, **changes}], kind), [], "bug.py"))

    def test_no_value_can_become_code(self):
        import ast
        bad = ['"""\nimport os\nos.abort()\n"""', "'''\nos.abort()", "\\", "\\\"", "{os.abort()}", "{mark}{os.abort()}{{os.abort()}}", "\r\nos.abort()\r\n", "# x\nos.abort()", "\u2028os.abort()", "{b64:'+os.abort()+':b64}", "\\N{BULLET}{mark}"]
        for value in bad:
            with self.subTest(value=value):
                key = {"value": value, "file": f"app.py{value}", "line": 6, "setting": value, "claims": {value: value}}
                steps = [{"as": "b", "path": value, "json": {value: value}, "headers": {"X": value}, "save": {"ONE": f"json:{value}", "TWO": f"match:{value}", "THREE": f"cookie:{value}", "FOUR": f"header:{value}"}},
                         {"as": "visitor", "path": "/{mark}", "headers": {"Authorization": "Bearer {token}"}, "files": {value: {"filename": value, "type": value, "text": value}}, "expect": "shows", "decides": True}]
                tree = ast.parse(poc.script({**finding(steps, "default_key", key=key), "title": value}, steps[:1], "bug.py"))
                self.assertNotIn("os", {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)})
                self.assertNotIn("abort", {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)})
        for name in ("wait", "times"):
            tree = ast.parse(poc.script(finding([{"as": "visitor", "path": "/x", name: "os.abort()", "expect": "shows", "decides": True}]), [], "bug.py"))
            self.assertNotIn("os", {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)})

    def test_saved_names_do_not_replace_names_of_the_script(self):
        steps = [{"as": "b", "path": "/k", "save": {"KEY": "json:key", "MARK": "json:mark"}}, {"as": "visitor", "path": "/${KEY}/${MARK}?{mark}", "expect": "shows", "decides": True}]
        text = poc.script(finding(steps), [], "bug.py")
        self.assertIn("KEY_SAVED = field(answer, 'key')", text)
        self.assertIn("f'/{KEY_SAVED}/{MARK_SAVED}?{MARK}'", text)


if __name__ == "__main__":
    unittest.main()

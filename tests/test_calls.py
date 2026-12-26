"""The map of what calls what, and the reading tools built on it."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hunter"))
import calls
import hunt
import tools

APP = {
    "shop/app/models.py": """from db import Model

class Base(Model):
    def close(self):
        return tidy(self)

class Note(Base):
    text = 1
    def save(self):
        return super().close()

def tidy(note):
    return note
""",
    "shop/app/views.py": """from .models import Note
from app import helpers
from flask import render_template
import os

LIMIT = 5

@app.route("/notes", methods=["POST"])
def add_note(request):
    note = Note(text=request.text)
    note.save()
    return helpers.show(note, LIMIT)

@app.route("/notes/<id>")
def read_note(id):
    helpers = 3
    os.remove("x")
    return render_template("note.html", note=Note.query.get(id))

def outer():
    def inner():
        return LIMIT
    return inner()
""",
    "shop/app/helpers.py": "def show(note, limit):\n    return note\n",
    "shop/app/broken.py": "def x(:\n",
}


def names(parts):
    return [part.name for part in parts]


class CallTests(unittest.TestCase):
    def setUp(self):
        self.code = calls.Code(APP, ["shop/app/templates/note.html"])

    def part(self, name):
        found = self.code.find(name)
        self.assertEqual(len(found), 1, name)
        return found[0]

    def test_a_function_leads_to_what_it_uses(self):
        self.assertEqual(names(self.code.leads_to(self.part("add_note"))), ["Note", "Note.save", "show", "LIMIT"])
        self.assertEqual(names(self.code.used_by(self.part("show"))), ["add_note"])

    def test_a_method_can_come_from_a_parent_class(self):
        self.assertEqual(names(self.code.leads_to(self.part("Note.save"))), ["Base.close"])
        self.assertEqual(names(self.code.leads_to(self.part("Base.close"))), ["tidy"])

    def test_a_name_set_in_the_function_hides_the_same_name_elsewhere(self):
        self.assertEqual(names(self.code.leads_to(self.part("read_note"))), ["Note"])

    def test_a_function_inside_a_function(self):
        self.assertIn("outer.inner", names(self.code.leads_to(self.part("outer"))))

    def test_functions_that_never_call_each_other_share_saved_data(self):
        self.assertTrue(self.code.is_record(self.part("Note")))
        self.assertIn("read_note", names(self.code.same_data(self.part("add_note"))["Note"]))

    def test_the_page_a_function_shows(self):
        self.assertEqual(self.code.shows(self.part("read_note")), ["shop/app/templates/note.html"])

    def test_a_package_can_pass_on_what_it_imports(self):
        code = calls.Code({"site/shop/views/__init__.py": "from .pages import *\nfrom .api import listing\n", "site/shop/views/pages.py": "def home(request):\n    pass\n",
                           "site/shop/views/api.py": "def listing(request):\n    pass\n", "site/shop/urls.py": "from shop import views\nurlpatterns = [\n    path('', views.home),\n    path('api/', views.listing),\n]\n",
                           "site/loop/__init__.py": "from loop import *\n", "site/other.py": "from loop import gone\ndef x():\n    gone()\n"})
        urls = code.find("urlpatterns")[0]
        self.assertEqual(names(code.leads_to(urls)), ["home", "listing"])
        entries = [{"file": "site/shop/urls.py", "line": line} for line in (3, 4)]
        self.assertEqual([hunt.handler(code, entries, e) for e in entries], [" -> site/shop/views/pages.py:home", " -> site/shop/views/api.py:listing"])
        self.assertEqual(hunt.handler(code, [], {"file": "site/shop/views/api.py", "line": 1}), "")  # It is that function.
        self.assertEqual(hunt.handler(code, [], {"file": "page.js", "line": 1}), "")
        self.assertEqual(code.leads_to(code.find("x")[0]), [])  # Two packages that pass each other on do not hang.

    def test_finding_a_part(self):
        self.assertEqual(self.part("shop/app/views.py:12").name, "add_note")
        self.assertEqual(self.part("shop/app/views.py:8").name, "add_note")  # Its decorator.
        self.assertEqual(self.part("save").name, "Note.save")
        self.assertEqual(self.code.find("shop/app/helpers.py:add_note"), [])
        self.assertEqual(self.code.find("shop/app/views.py:4000"), [])

    def test_a_file_that_is_not_valid_python_is_named(self):
        self.assertEqual(self.code.broken, ["shop/app/broken.py"])
        self.assertEqual(calls.Code({"deep.py": "(" * 5000 + ")" * 5000}).broken, ["deep.py"])
        self.assertEqual(calls.Code({"big.py": "x = 1\n" * 200_000}).broken, ["big.py"])

    def test_classes_that_name_each_other_as_parents_do_not_hang(self):
        code = calls.Code({"a.py": "class A(B):\n    def x(self):\n        self.y()\nclass B(A):\n    pass\n"})
        self.assertFalse(code.is_record(code.find("A")[0]))
        self.assertEqual(code.leads_to(code.find("A.x")[0]), [])


class ToolTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        extra = {"long.py": "class Big:\n    limit = 3\n" + "".join(f"    def m{n}(self):\n        return {n}\n" for n in range(60)),
                 "urls.py": "from views import page\nurls = [\n" + "".join(f"    {n},\n" for n in range(100)) + "    page,\n" + "".join(f"    {n},\n" for n in range(60)) + "]\n",
                 "views.py": "def page():\n    return 1\n", "test_views.py": "def page():\n    return 2\n", "page.js": "function x() {}\n",
                 "plain.txt": "".join(f"line {n}\n" for n in range(1, 101))}
        for name, text in {**APP, **extra}.items():
            path = self.root / "source" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        (self.root / "snapshot.json").write_text(json.dumps({"excluded_from_search": ["test_views.py"]}), encoding="utf-8")
        self.files = tools.FileTools(self.root)
        self.table = {tool.name: tool for tool in self.files.tools()}

    def test_opening_functions_with_their_links(self):
        text = self.table["read_function"].call({"names": ["add_note", "helpers.py:show", "nothing"]})
        self.assertIn("== shop/app/views.py:add_note (lines 8 to 12)", text)
        self.assertIn('8: @app.route("/notes", methods=["POST"])', text)
        self.assertIn("leads to: Note (shop/app/models.py:7), Note.save (shop/app/models.py:9), show (shop/app/helpers.py:1), LIMIT (6)", text)
        self.assertIn("also use Note: read_note (15)", text)
        self.assertIn("== nothing\n[not in the Python code of this app. Use search]", text)

    def test_the_file_may_be_given_without_its_folders(self):
        self.assertIn("== shop/app/helpers.py:show (lines 1 to 2)", self.table["read_function"].call({"names": ["helpers.py:show"]}))

    def test_tests_of_the_app_are_not_in_the_map(self):
        self.assertIn("== views.py:page", self.files.read_function(["page"]))
        self.assertNotIn("test_views.py", self.files.read_function(["views.py:page"]))

    def test_a_long_class_comes_without_the_code_of_its_methods(self):
        text = self.files.read_function(["Big"])
        self.assertIn("2:     limit = 3", text)
        self.assertIn("def m59(self)", text)
        self.assertNotIn("return 59", text)
        self.assertIn("the code inside its methods is left out", text)
        self.assertIn("return 59", self.files.read_function(["Big.m59"]))

    def test_a_line_in_a_long_list_shows_only_what_is_near(self):
        text = self.files.read_function(["urls.py:103"])
        self.assertIn("103:     page,", text)
        self.assertIn("leads to: page (views.py:1)", text)
        self.assertLess(text.count("\n"), 45)

    def test_wrong_requests_are_refused(self):
        for names_ in ([], ["a"] * 9, [""], [3]):
            with self.assertRaises(tools.ToolError):
                self.files.read_function(names_)
        for path in ("page.js", "shop/app/broken.py"):
            with self.assertRaises(tools.ToolError):
                self.files.outline(path)

    def test_an_answer_has_a_limit(self):
        (self.root / "source/wide.py").write_text("".join(f"def f{n}():\n" + f"    x = '{'y' * 90}'\n" * 200 for n in range(4)), encoding="utf-8")
        text = tools.FileTools(self.root).read_function([f"f{n}" for n in range(4)])
        self.assertLess(len(text.encode()), 32_000)
        self.assertIn("[cut. Use read_file from line ", text)
        self.assertIn("[the answer was full. Ask for this one again]", text)

    def test_the_outline_of_a_file(self):
        text = self.files.outline("shop/app/views.py")
        self.assertIn("6: LIMIT = 5", text)
        self.assertIn('8-12: function add_note  @app.route("/notes", methods=["POST"])', text)

    def test_a_search_names_the_function_around_a_hit(self):
        self.assertIn("shop/app/views.py:18 in read_note:     return render_template", self.files.search("render_template"))
        self.assertIn("shop/app/views.py:3: from flask import render_template", self.files.search("render_template"))
        self.assertIn("plain.txt:7: line 7", self.files.search("line 7$"))

    def test_lines_are_sent_once(self):
        read = lambda start, end: self.files.read_file("plain.txt", start, end)
        self.assertIn("40: line 40", read(1, 40))
        second = read(21, 60)
        self.assertIn("[lines 21 to 40: in an earlier answer", second)
        self.assertNotIn("30: line 30", second)
        self.assertIn("41: line 41", second)
        self.assertIn("[lines 21 to 60 of 100]", second)
        self.assertIn("30: line 30", read(21, 60))  # Asking for the same again brings it all back.
        self.assertIn("61: line 61", read(58, 70))
        self.assertIn("58: line 58", read(56, 60))  # A few lines are not worth leaving out.

    def test_functions_already_seen_in_a_file_are_not_sent_again(self):
        self.files.read_file("shop/app/views.py")
        self.assertIn("return LIMIT", self.files.read_function(["outer"]))  # Shorter than the smallest part that is left out.
        self.files.read_file("urls.py")
        text = self.files.read_function(["urls.py:103"])
        self.assertNotIn("103:     page,", text)
        self.assertIn("leads to: page (views.py:1)", text)  # The links are new.

    def test_everything_is_sent_again_after_the_answers_are_gone(self):
        self.files.read_file("plain.txt")
        self.table["read_file"].forget()
        self.assertIn("50: line 50", self.files.read_file("plain.txt"))


if __name__ == "__main__":
    unittest.main()

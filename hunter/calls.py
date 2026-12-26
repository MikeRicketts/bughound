"""Which function calls which, found by plain code. The models searched for this by hand, one name at a time.

Python only. It goes by names and imports and runs nothing, so it can miss a call that is put together
while the app runs, and it says so. A name with many meanings is left out instead of guessed.
"""
from __future__ import annotations

import ast
from collections import defaultdict
from dataclasses import dataclass, field

MAX_SAME_NAME = 3  # A method name with more owners than this says nothing about which one is meant.
MAX_FILE = 1_000_000
RECORDS = ("Model", "Base", "DeclarativeBase", "SQLModel", "Document", "AbstractUser", "AbstractBaseUser", "MPTTModel", "TimeStampedModel")
TABLES = ("Table", "Collection", "get_collection")
RENDER = ("render", "render_template", "render_to_string", "render_to_response", "get_template", "select_template", "TemplateResponse")


@dataclass
class Part:
    name: str      # Such as Shop.save
    file: str
    start: int     # With its decorators.
    line: int
    end: int
    kind: str      # function, class or value (a name set at the top of a file)
    uses: list = field(default_factory=list)   # (name as written, line)
    pages: list = field(default_factory=list)  # Templates it shows.
    bases: list = field(default_factory=list)
    made_by: str = ""  # For a value: what it is made with, such as Table.
    own: set = field(default_factory=set)  # Names it sets itself. They hide the same name elsewhere.


def written(node):
    """a.b.c as text, or the last part if the start is not a plain name."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "super":
        parts.append("super()")
    else:
        parts.append("?")
    return ".".join(reversed(parts))


class Reader(ast.NodeVisitor):
    def __init__(self, file):
        self.file, self.parts, self.imports, self.stars, self.stack = file, [], {}, [], []

    def visit_Import(self, node):
        for item in node.names:
            self.imports[item.asname or item.name.split(".")[0]] = item.name if item.asname else item.name.split(".")[0]

    def visit_ImportFrom(self, node):
        folder = self.file.removesuffix("/__init__.py").removesuffix(".py").split("/")
        if node.level:
            keep = len(folder) - node.level + (1 if self.file.endswith("/__init__.py") else 0)
            base = ".".join([*folder[:max(keep, 0)], *([node.module] if node.module else [])])
        else:
            base = node.module or ""
        for item in node.names:
            if item.name == "*":
                self.stars.append(base)
            else:
                self.imports[item.asname or item.name] = f"{base}.{item.name}" if base else item.name

    def part(self, node, kind):
        first = min([node.lineno, *(d.lineno for d in node.decorator_list)])
        found = Part(".".join([*(p.name.rsplit(".", 1)[-1] for p in self.stack), node.name]), self.file, first, node.lineno, node.end_lineno, kind)
        if kind == "function":
            a = node.args
            found.own = {arg.arg for arg in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg] if arg}
        self.parts.append(found)
        self.stack.append(found)
        for item in ast.iter_child_nodes(node):
            self.visit(item)
        self.stack.pop()
        return found

    def visit_FunctionDef(self, node):
        self.part(node, "function")

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.part(node, "class").bases = [written(base) for base in node.bases]

    def visit_Name(self, node):
        if self.stack and isinstance(node.ctx, ast.Load):
            self.stack[-1].uses.append((node.id, node.lineno))
        elif self.stack and self.stack[-1].kind == "function":
            self.stack[-1].own.add(node.id)

    def visit_Attribute(self, node):
        if self.stack:
            self.stack[-1].uses.append((written(node), node.lineno))
        self.generic_visit(node)

    def visit_Call(self, node):
        if self.stack and written(node.func).rsplit(".", 1)[-1] in RENDER:
            self.stack[-1].pages += [a.value for a in [*node.args, *(k.value for k in node.keywords)] if isinstance(a, ast.Constant) and isinstance(a.value, str) and "." in a.value and " " not in a.value]
        self.generic_visit(node)

    def value(self, node, targets):
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if self.stack or not names:
            return False
        found = Part(names[0], self.file, node.lineno, node.lineno, node.end_lineno, "value", made_by=written(node.value.func) if isinstance(node.value, ast.Call) else "")
        self.parts.append(found)
        self.stack.append(found)
        self.generic_visit(node)
        self.stack.pop()
        return True

    def visit_AnnAssign(self, node):
        if not self.value(node, [node.target]):
            self.generic_visit(node)

    def visit_Assign(self, node):
        if self.value(node, node.targets):
            return
        if self.stack and any(isinstance(t, ast.Name) and t.id == "template_name" for t in node.targets) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            self.stack[-1].pages.append(node.value.value)
        self.generic_visit(node)


class Code:
    def __init__(self, texts, pages=()):
        """texts: {path: source} of the Python files. pages: paths of the templates."""
        self.parts, self.imports, self.stars, self.broken = [], {}, {}, []
        for file, text in sorted(texts.items()):
            reader = Reader(file)
            try:
                if len(text) > MAX_FILE:
                    raise ValueError
                reader.visit(ast.parse(text))
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                self.broken.append(file)
                continue
            self.parts += reader.parts
            self.imports[file], self.stars[file] = reader.imports, reader.stars
        self.short, self.full, self.inside = defaultdict(list), {}, defaultdict(list)
        for part in self.parts:
            self.short[part.name.rsplit(".", 1)[-1]].append(part)
            self.inside[part.file].append(part)
            module = part.file.removesuffix("/__init__.py").removesuffix(".py").replace("/", ".")
            self.full.setdefault(f"{module}.{part.name}", part)
        self.ends = defaultdict(list)  # Apps often live in a subfolder that their imports do not name.
        self.modules = defaultdict(list)
        for name, part in self.full.items():
            pieces = name.split(".")
            for n in range(1, len(pieces)):
                self.ends[".".join(pieces[n:])].append(part)
        for file in self.imports:
            pieces = file.removesuffix("/__init__.py").removesuffix(".py").split("/")
            for n in range(len(pieces)):
                self.modules[".".join(pieces[n:])].append(file)
        self.pages = list(pages)
        self._to, self._from, self._records = {}, None, {}

    def at(self, file, line):
        """The innermost function or class around a line."""
        around = [p for p in self.inside.get(file, []) if p.start <= line <= p.end]
        return min(around, key=lambda p: p.end - p.start) if around else None

    def find(self, name):
        """Parts by name: Shop.save, save, app/shop.py:Shop.save or app/shop.py:40."""
        file, _, rest = name.rpartition(":")
        if file and rest.isdigit():
            part = self.at(file, int(rest))
            return [part] if part else []
        if file and file not in self.inside:  # Named without its folders.
            fits = [name for name in self.inside if name.endswith("/" + file)]
            file = fits[0] if len(fits) == 1 else file
        parts = self.inside.get(file, []) if file else self.parts
        exact = [p for p in parts if p.name == rest]
        return exact or [p for p in parts if p.name.endswith("." + rest)]

    def _module(self, dotted, steps=4):
        found = self.full.get(dotted)
        if found:
            return [found]
        ends = self.ends.get(dotted, [])
        if ends:
            return ends if len(ends) == 1 else []
        # A module can pass on what it imports itself, as in "from .pages import *".
        module, _, name = dotted.rpartition(".")
        files = self.modules.get(module, [])
        if not steps or len(files) != 1:
            return []
        passed = self.imports[files[0]].get(name)
        for target in [passed] if passed else [f"{base}.{name}" for base in self.stars[files[0]]]:
            if target != dotted and (found := self._module(target, steps - 1)):
                return found
        return []

    def _owner(self, part):
        if "." not in part.name:
            return None
        name = part.name.rsplit(".", 1)[0]
        return next((p for p in self.inside[part.file] if p.name == name and p.kind == "class"), None)

    def _method(self, owner, name, seen=()):
        """A method of a class or of what it is built on."""
        if owner is None or owner in seen:
            return []
        here = [p for p in self.inside[owner.file] if p.name == f"{owner.name}.{name}"]
        if here:
            return here[:1]
        for base in owner.bases:
            for parent in self.resolve(base, owner):
                if parent.kind == "class" and (found := self._method(parent, name, (*seen, owner))):
                    return found
        return []

    def resolve(self, name, part):
        """What a name in this function means: definitions in the app, or nothing."""
        head, _, rest = name.partition(".")
        last = name.rsplit(".", 1)[-1]
        if head in ("self", "cls", "super()") and rest:
            owner = self._owner(part)
            if "." not in rest:
                if head == "super()" and owner:
                    return next((f for b in owner.bases for p in self.resolve(b, owner) if (f := self._method(p, rest))), [])
                if found := self._method(owner, rest):
                    return found
        elif head in part.own:
            if not rest:
                return []
        elif nested := [p for p in self.inside[part.file] if p.name == f"{part.name}.{head}"]:
            return nested[:1]
        elif head in self.imports.get(part.file, {}):
            dotted = self.imports[part.file][head] + (f".{rest}" if rest else "")
            pieces = dotted.split(".")
            for n in range(len(pieces), max(len(pieces) - 3, 0), -1):
                if found := self._module(".".join(pieces[:n])):
                    if n < len(pieces) and found[0].kind == "class" and (method := self._method(found[0], pieces[n])):
                        return method
                    return found
            if "." not in rest and not any(f.split("/")[0] == pieces[0] or f"/{pieces[0]}/" in f"/{f}" or f.endswith(f"/{pieces[0]}.py") or f == f"{pieces[0]}.py" for f in self.imports):
                return []  # A library.
        else:
            here = [p for p in self.inside[part.file] if p.name == head]
            if here:
                if rest and here[0].kind == "class" and (method := self._method(here[0], rest.split(".")[0])):
                    return method
                return here[:1]
            if not rest:
                return []
        if not rest or last.startswith("__"):
            return []
        same = [p for p in self.short.get(last, []) if "." in p.name]
        return same if 0 < len(same) <= MAX_SAME_NAME else []

    def leads_to(self, part, lines=None):
        """Definitions in the app that this one uses, in order of the first use. lines keeps to a range of lines."""
        if lines:
            near = [name for name, line in sorted(part.uses, key=lambda use: use[1]) if lines[0] <= line <= lines[1]]
            return list({(p.file, p.name): p for name in near for p in self.resolve(name, part) if p is not part}.values())
        if id(part) not in self._to:
            found = {}
            for name, line in sorted(part.uses, key=lambda use: use[1]):
                for other in self.resolve(name, part):
                    if other is not part and not (other.kind == "class" and part.name.startswith(other.name + ".") and other.file == part.file):
                        found.setdefault((other.file, other.name), other)
            self._to[id(part)] = list(found.values())
        return self._to[id(part)]

    def used_by(self, part):
        if self._from is None:
            self._from = defaultdict(list)
            for other in self.parts:
                for target in self.leads_to(other):
                    self._from[(target.file, target.name)].append(other)
        return self._from[(part.file, part.name)]

    def is_record(self, part, seen=()):
        """A class or table whose rows are kept in the database."""
        if part.kind == "value":
            return part.made_by.rsplit(".", 1)[-1] in TABLES
        if part.kind != "class" or part in seen:
            return False
        return any(base.rsplit(".", 1)[-1] in RECORDS or any(self.is_record(p, (*seen, part)) for p in self.resolve(base, part)) for base in part.bases)

    def records(self, part):
        """The records that this function reads or writes, also through a helper one step away."""
        if id(part) not in self._records:
            near = self.leads_to(part)
            found = {(p.file, p.name): p for q in (part, *near) for p in ([q] if self.is_record(q) else []) + (self.leads_to(q) if q.kind == "function" else []) if self.is_record(p)}
            self._records[id(part)] = list(found.values())
        return self._records[id(part)]

    def same_data(self, part):
        """For each record: the other functions that use it. One saves what another shows, and nothing calls between them."""
        return {record.name: [p for p in self.used_by(record) if p is not part and p.kind == "function"] for record in self.records(part)}

    def shows(self, part):
        """Templates that this function shows, as paths in the app."""
        return [path for page in dict.fromkeys(part.pages) for path in self.pages if path.endswith("/" + page) or path == page][:5]

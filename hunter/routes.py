"""The web addresses of a Node app, with everything in front of them, found by plain code.

A Node app often writes an address in pieces: "/:id" in one file, "/notes" where that file is used, and "/api" in
a third. This puts them together for Express, Koa, Fastify, Hono and NestJS, and for frameworks where the name of
the file is the address: Next.js, SvelteKit and Nuxt. It goes by the text of the code and runs nothing. What is put
together while the app runs keeps the part that was found, and whoever reads the code has to see the rest.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
import json
import os
import posixpath
import re

from map import JS_STRING_OR_COMMENT, SCRIPT_SUFFIXES

METHODS = ("get", "post", "put", "patch", "delete", "del", "all")
MAKERS = {"express", "Router", "fastify", "Fastify", "Hono", "OpenAPIHono", "Koa", "KoaRouter", "Elysia", "polka"}
LIKE_ROUTER = re.compile(r"(?i)^(app|api|server|fastify|express|instance|\w*router|\w*app|\w*routes?)$")
NOT_THE_APP = re.compile(r"(?i)(^|/)(tests?|__tests__|__mocks__|e2e|cypress|playwright|fixtures?|examples?|benchmarks?|docs?|node_modules|dist|vendor|storybook|\.[^/]+)/|\.(test|spec|e2e|stories|min|config|d)\.[cm]?[jt]sx?$")
BROWSER = re.compile(r"(^|/)(client|frontend|public|static)/")
MAX_FILE, LONG_LINES = 600_000, 400
MAX_ARROW = 1_500  # Characters of a function without braces.
MAX_PREFIXES = 3  # One router can be used in several places.
FAR = 2  # From a file with an address to the files that it uses, and to what those use.
UNKNOWN = " [what stands in front of this address was not found]"

WORTH_READING = re.compile(rf"\b({'|'.join(sorted(MAKERS))})\s*(<[^()]{{0,300}}?>)?\s*\(|\b(require|import)\s*\(\s*['\"](express|fastify|koa|polka)['\"]|(?i:app|api|server|fastify|express|instance|router|routes?)\s*\.\s*(get|post|put|patch|delete|del|all|route|use|register|mount)\s*[<(]")
CALL = re.compile(r"(?<![\w$.])(?P<object>[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*?)\s*\.\s*(?P<method>get|post|put|patch|delete|del|all|route|use|register|mount|basePath|prefix)\s*(?:<[^()]{0,300}?>)?\s*\(")
CHAIN = re.compile(r"\s*(?:\.\s*(get|post|put|patch|delete|del|all|route|use|register|basePath|prefix)\s*(?:<[^()]{0,300}?>)?\s*\()")
MADE = re.compile(r"(?:(?P<name>(?:this\s*\.\s*)?[A-Za-z_$][\w$]*)\s*(?::[^=;\n(){}]{1,120})?=|(?P<default>export\s+default)|(?P<module>module\.exports\s*=))\s*(?:await\s+)?(?:new\s+)?(?:(?:require\s*\(\s*['\"][^'\"\n]+['\"]\s*\)\s*\.\s*)?(?P<maker>[A-Za-z_$][\w$.]*)|require\s*\(\s*['\"](?P<loaded>express|fastify|koa|polka)['\"]\s*\))\s*(?:<[^()]{0,300}?>)?\s*\((?!\s*['\"][^'\"\n]+['\"]\s*\)\s*[.(])")
IMPORT = re.compile(r"\b(?:import|export)\s+(?:type\s+)?(?P<names>(?:(?!\b(?:import|export)\b)[\w$*{}\s,]){1,6000}?)\s+from\s*(?P<from>['\"][^'\"\n]+['\"])")
REQUIRE = re.compile(r"\b(?:const|let|var)\s+(?P<names>\{[^{}]*\}|[\w$]+)\s*(?::[^=\n]+)?=\s*(?:await\s+)?(?:require|import)\s*\(\s*(?P<from>['\"][^'\"\n]+['\"])\s*\)(?:\s*\.\s*(?P<part>\w+))?")
ANY_IMPORT = re.compile(r"(?:\bfrom\s*|\b(?:require|import)\s*\(\s*|\bimport\s+)(['\"][^'\"\n]+['\"])")
TEXT = re.compile(r"\b(?:const|let|var)\s+([\w$]+)\s*(?::\s*string)?\s*=\s*('[^'\n]*'|\"[^\"\n]*\"|`[^`\n]*`)")
DEFINED = re.compile(r"\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=\s*")
DECORATOR = re.compile(r"@(Get|Post|Put|Patch|Delete|All|Sse|Controller|Version)\s*\(")
VERB = re.compile(r"(?:\bmethod\s*[!=]==?\s*|\bcase\s+)['\"](GET|POST|PUT|PATCH|DELETE)['\"]")
PLACE = re.compile(r"(^|/)(pages/api/|server/(api|routes)/|app/(.*/)?route\.|routes/(.*/)?\+(page\.)?server\.)")
EXPORTED = re.compile(r"\bexport\s+(?:async\s+)?(?:function\s*\*?|const|let)\s*(?:(GET|POST|PUT|PATCH|DELETE|fallback|load|actions)\b|\{([^{}]*)\})|\bexport\s*\{([^{}]*)\}")


@dataclass
class Function:
    start: int
    open: int  # Of its parameters.
    end: int
    name: str
    takes: list


@dataclass(eq=False)
class Router:
    """Something that addresses are added to: made in the code, or a parameter that somebody else fills."""
    file: str
    name: str
    at: int
    function: Function | None = None  # For a parameter.
    prefix: str = ""
    own: bool = False  # Made to be used under another one, as with express.Router().
    above: list = field(default_factory=list)  # (router, what stands in front there)


def blank(text):
    return re.sub(r"[^\n]", " ", text)


def join(*parts):
    path = "/".join(part.strip("/") for part in parts if part.strip("/"))
    return "/" + path


class Script:
    """One file, cut up as far as this needs."""

    def __init__(self, file, text):
        self.file = file
        self.clean = JS_STRING_OR_COMMENT.sub(lambda m: blank(m[0]) if m[0].startswith("/") else m[0], text)
        self.bare = JS_STRING_OR_COMMENT.sub(lambda m: blank(m[0]), self.clean)  # Without texts, so that a bracket is a bracket.
        self.pairs, waiting = {}, []
        for found in re.finditer(r"[()\[\]{}]", self.bare):
            if found[0] in "([{":
                waiting.append(found)
                continue
            while waiting:
                start = waiting.pop()
                if start[0] + found[0] in ("()", "[]", "{}"):
                    self.pairs[start.start()] = found.start()
                    break
        self.breaks = [found.start() for found in re.finditer("\n", self.clean)]
        self.functions, self.inside_of, open_ones = sorted(self._functions(), key=lambda f: f.start), [], []
        self.called = {function.name: function for function in reversed(self.functions) if function.name}
        self.starts = [function.start for function in self.functions]
        for number, function in enumerate(self.functions):
            while open_ones and self.functions[open_ones[-1]].end < function.start:
                open_ones.pop()
            self.inside_of.append(open_ones[-1] if open_ones else -1)
            open_ones.append(number)
        self.texts = {name: value[1:-1] for name, value in TEXT.findall(self.clean)}
        self.defined = {found[1]: found.end() for found in reversed(list(DEFINED.finditer(self.clean)))}  # Where the value of a name begins.
        self.classes = set(re.findall(r"\bclass\s+([\w$]+)", self.bare))
        self.imports, self.passed_on, self.everything = {}, {}, []
        for found in IMPORT.finditer(self.clean):
            self._import(found["names"], found["from"][1:-1], self.passed_on if found[0].startswith("export") else self.imports)
        for found in REQUIRE.finditer(self.clean):
            source = found["from"][1:-1]
            if found["names"].startswith("{"):
                self._import(found["names"].replace(":", " as "), source, self.imports)
            else:
                self.imports[found["names"]] = (source, found["part"] or "default")
        self.routers = []
        for found in MADE.finditer(self.clean):
            maker = found["loaded"] or found["maker"].rsplit(".", 1)[-1]
            if (found["loaded"] or maker in MAKERS) and not (maker == "Router" and re.match(r"\s*\{\s*(routes|history)\b", self.clean[found.end():])):
                name = re.sub(r"\s", "", found["name"]) if found["name"] else "default"
                options = self.inside(found.end() - 1)
                self.routers.append(Router(self.file, name, found.start("loaded" if found["loaded"] else "maker"), prefix=self.option(options, "prefix"), own=maker in ("Router", "KoaRouter")))
        self.named = defaultdict(list)
        for router in self.routers:
            self.named[router.name].append(router)

    def _import(self, names, source, into):
        head, _, listed = names.partition("{")
        for name in re.split(r"\s*,\s*", listed.partition("}")[0].strip()):
            pieces = re.split(r"\s+as\s+", re.sub(r"^type\s+", "", name.strip()))
            if pieces[0]:
                into[pieces[-1]] = (source, pieces[0])
        head = head.strip().strip(",").strip()
        if head == "*":
            self.everything.append(source)
        elif head.startswith("*"):
            into[head.split()[-1]] = (source, "*")
        elif head:
            into[head] = (source, "default")

    def _functions(self):
        for start, end in list(self.pairs.items()):
            if self.bare[start] != "(":
                continue
            after = re.compile(r"\s*(?::\s*[\w$.<>\[\]| ,]{1,200}?)?\s*(=>\s*\{|=>|\{)").match(self.bare, end + 1)
            before = self.bare[max(0, start - 160):start]
            if not after or re.search(r"\b(if|for|while|switch|catch|with)\s*$", before):
                continue
            body = after.end() - 1 if after[1].endswith("{") else None
            named = re.search(r"(?:\bfunction\s*\*?\s*(\w+)?|([\w$]+)\s*(?::[^=()]*)?=\s*(?:async\s*)?(?:function\s*\w*\s*)?|([\w$]+))\s*(?:<[^()]*>)?\s*$", before)
            name = next((name for name in named.groups() if name), "") if named else ""
            yield Function(start, start, self.pairs.get(body, len(self.bare)) if body is not None else self._line_end(after.end()), "" if name in ("async", "return") else name, self._takes(start))
        for found in re.finditer(r"(?:([\w$]+)\s*=\s*)?\basync\s+([\w$]+)\s*=>\s*(\{)?|(?:([\w$]+)\s*=\s*)?(?<![\w$.)])([\w$]+)\s*=>\s*(\{)?", self.bare):
            body = found.end() - 1 if found[3] or found[6] else None
            yield Function(found.start(), found.start(), self.pairs.get(body, len(self.bare)) if body is not None else self._line_end(found.end()), found[1] or found[4] or "", [found[2] or found[5]])

    def _line_end(self, at):
        """The end of an arrow function without braces."""
        end = min(len(self.bare), at + MAX_ARROW)
        while at < end:
            if self.bare[at] in "([{" and at in self.pairs:
                at = self.pairs[at]
            elif self.bare[at] in ")]},;":
                break
            at += 1
        return at

    def _takes(self, start):
        """The names of the parameters. One that is taken apart gives a list of names."""
        names = []
        for _, part in self.inside(start):
            found = re.match(r"\s*(?:(?:public|private|readonly)\s+)*(?:\.\.\.)?([\w$]+)", part)
            names.append(found[1] if found else re.findall(r"[\w$]+", re.sub(r":\s*\w+", "", part.partition("}")[0])))
        return names

    def inside(self, start):
        """The arguments of a call, as (place, text)."""
        end, parts, begin, at = self.pairs.get(start, start), [], start + 1, start + 1
        while at < end:
            if self.bare[at] in "([{" and at in self.pairs:
                at = self.pairs[at]
            elif self.bare[at] == ",":
                parts.append((begin, self.clean[begin:at]))
                begin = at + 1
            at += 1
        if self.clean[begin:end].strip():
            parts.append((begin, self.clean[begin:end]))
        return parts

    def option(self, arguments, name):
        for _, text in arguments:
            found = re.search(rf"\b{name}\s*:\s*(['\"`])([^'\"`\n]*)\1", text)
            if found and text.lstrip().startswith("{"):
                return found[2]
        return ""

    def around(self, at):
        """The functions around a place, the innermost first."""
        number, found = bisect_right(self.starts, at) - 1, []
        while number >= 0:
            if self.functions[number].end >= at:
                found.append(self.functions[number])
            number = self.inside_of[number]
        return found

    def made(self, name, at):
        """The last router of this name that was made before this place, or else the first one."""
        same = self.named.get(name, [])
        return same[max(0, bisect_left(same, at, key=lambda router: router.at) - 1)] if same else None

    def line(self, at):
        return bisect_left(self.breaks, at) + 1


class Scripts(dict):
    """The files, each one cut up when it is first asked for. A big project has thousands, and most are never needed."""

    def __init__(self, texts):
        super().__init__()
        self.texts = texts

    def __missing__(self, file):
        self[file] = Script(file, self.texts[file])
        return self[file]

    def __contains__(self, file):
        return file in self.texts

    def get(self, file, other=None):
        return self[file] if file in self.texts else other

    def having(self, pattern):
        return [self[file] for file, text in self.texts.items() if pattern.search(text)]


class Routes:
    def __init__(self, texts, packages=None):
        """texts: {path: source} of the scripts. packages: {folder: name} of every package.json."""
        self.files = set(texts)
        self.lines = {file: text.split("\n") for file, text in texts.items()}
        self.packages = sorted(((name, folder) for folder, name in (packages or {}).items() if name), key=lambda one: -len(one[0]))
        self.scripts = Scripts({file: text for file, text in sorted(texts.items())
                                if not NOT_THE_APP.search(file) and len(text) <= MAX_FILE and len(text) <= LONG_LINES * (text.count("\n") + 2)})
        self.ends = defaultdict(list)
        for file in self.files:
            self.ends[posixpath.basename(file)].append(file)
        self.given, self.found = {}, []  # given: parameters that act as routers.
        calling = self.scripts.having(WORTH_READING)
        for script in calling:
            if not BROWSER.search(script.file) or "/server/" in f"/{script.file}":
                self._calls(script)
        self._handed_over(calling)

    # Where a name comes from.

    def where(self, file, source):
        """The file that an import means, or None for a library."""
        if source.startswith("."):
            return self._exact(posixpath.normpath(posixpath.join(posixpath.dirname(file), source)))
        for name, folder in self.packages:
            if source == name or source.startswith(name + "/"):
                rest = source[len(name) + 1:]
                for middle in ("", "src/", "lib/") if rest else ("src/index", "index", "lib/index", "src/main"):
                    if found := self._exact(posixpath.normpath(posixpath.join(folder, middle + rest))):
                        return found
        short = re.sub(r"^(@|~|#|src|@?app|\$lib)?/", "", source)
        if short == source and not source.startswith("$"):
            return None
        fits = [name for ending in self._endings(short) for name in self.ends.get(posixpath.basename(ending), []) if f"/{name}".endswith("/" + ending)]
        return max(fits, key=lambda name: (len(os.path.commonprefix([name, file])), -len(name)), default=None)

    def _endings(self, path):
        path = path.rstrip("/")
        bare = re.sub(r"\.[cm]?jsx?$", "", path)
        return [path, *(bare + suffix for suffix in sorted(SCRIPT_SUFFIXES)), *(f"{path}/index{suffix}" for suffix in sorted(SCRIPT_SUFFIXES))]

    def _exact(self, path):
        return next((ending for ending in self._endings(path) if ending in self.files), None)

    def text(self, file, value, steps=3):
        """What a text in the code says, with constants filled in. None if it is not a text."""
        script, value = self.scripts.get(file), value.strip()
        if script is None or not steps:
            return None
        if value[:1] in "'\"" and value[-1:] == value[:1] and len(value) > 1:
            return value[1:-1]
        if value[:1] == "`" and value[-1:] == "`":
            return re.sub(r"\$\{\s*([\w$]+)\s*\}", lambda name: known if (known := self.text(file, name[1], steps - 1)) is not None else name[0], value[1:-1])
        if re.fullmatch(r"[\w$]+", value):
            if value in script.texts:
                return re.sub(r"\$\{\s*([\w$]+)\s*\}", lambda name: self.text(file, name[1], steps - 1) or name[0], script.texts[value]) if "${" in script.texts[value] else script.texts[value]
            source, name = script.imports.get(value, ("", ""))
            other = self.where(file, source) if source else None
            return self.text(other, name, steps - 1) if other else None
        if "+" in value and value[:1] in "'\"`" or re.match(r"[\w$]+\s*\+", value):
            parts = [self.text(file, part, steps - 1) for part in value.split("+")]
            return "".join(part if part is not None else "${...}" for part in parts) if any(part is not None for part in parts) else None
        return None

    def paths(self, file, value):
        """The addresses in an argument: one text, a list of them, or a pattern."""
        value = value.strip()
        script = self.scripts[file]
        listed = re.compile(r"\[[^\[\]]*\]").match(script.clean, script.defined[value]) if value in script.defined else None
        value = listed[0] if listed else value
        if value.startswith("["):
            return [found for part in re.findall(r"'[^'\n]*'|\"[^\"\n]*\"|`[^`\n]*`", value) if (found := self.text(file, part)) is not None]
        found = self.text(file, value)
        return [found] if found is not None else [value] if re.fullmatch(r"/[^\n]+/[a-z]*", value) else []

    # Routers, and how they are put together.

    def bound(self, script, name, at):
        """The router that a name means at this place, or None."""
        head = name.split(".")[0]
        made = script.made(name, at)
        for function in script.around(at):
            for place, taken in enumerate(function.takes):
                if head == taken or isinstance(taken, list) and head in taken:
                    if not LIKE_ROUTER.match(name.rsplit(".", 1)[-1]):
                        return None
                    return self.given.setdefault((script.file, function.start, name), Router(script.file, name, function.start, function))
            if made and function.start <= made.at < at:
                return made
        if made:
            return made
        if name in script.imports:
            return next(iter(self.meant(script, name, at)), None)
        return None

    def meant(self, script, value, at, steps=5):
        """The routers behind an argument such as notes, require("./notes"), notes.routes() or makeNotes(options)."""
        value = re.sub(r"^\s*(await|new)\s+", "", value.strip())
        value = re.sub(r"\.\s*(routes|callback|middleware|default)\s*(\(\s*\))?$", "", value)
        if not steps:
            return []
        loaded = re.match(r"(?:require|import)\s*\(\s*(['\"][^'\"\n]+['\"])\s*\)(?:\s*\.\s*(\w+))?", value)
        if loaded:
            other = self.where(script.file, loaded[1][1:-1])
            return self.exported(other, loaded[2] if loaded[2] not in (None, "default") else "default", steps - 1) if other else []
        name = re.match(r"[A-Za-z_$][\w$]*(?:\.[\w$]+)*", value)
        if "=>" in value or value.startswith(("function", "async")):
            return [router for f in script.functions if at <= f.start <= at + 40 for router in self.filled(script, f)][:4]
        if not name:
            return []
        whole, head = name[0], name[0].split(".")[0]
        made = script.made(whole, at)
        if made and not value[name.end():].strip():
            return [made]
        if head in script.imports:
            source, part = script.imports[head]
            other = self.where(script.file, source)
            wanted = whole.split(".")[1] if part == "*" and "." in whole else part
            return self.exported(other, wanted, steps - 1) if other else []
        if head in script.called:
            return self.filled(script, script.called[head])
        if head in script.classes:
            return [r for r in script.routers if r.name.startswith("this.")]
        if head in script.defined:  # Another name for it, or something wrapped around it.
            begin = script.defined[head]
            return self.meant(script, script.clean[begin:script._line_end(begin)], begin, steps - 1) or self.wrapped(script, begin, steps)
        return self.wrapped(script, at, steps)

    def wrapped(self, script, at, steps):
        """The first router inside a call around it, such as fp(async (fastify) => ...)."""
        call = re.compile(r"\s*(?:await\s+|new\s+)?[\w$.]+\s*(?:<[^()]{0,300}?>)?\s*\(").match(script.bare, at)
        return next((found for place, part in script.inside(call.end() - 1) if (found := self.meant(script, part, place, steps - 1))), []) if call else []

    def filled(self, script, function):
        """A function that makes a router or gets one."""
        made = [r for r in script.routers if function.start <= r.at <= function.end]
        first = [name for name in function.takes if isinstance(name, str) and LIKE_ROUTER.match(name)]
        return made or [self.given.setdefault((script.file, function.start, name), Router(script.file, name, function.start, function)) for name in first[:1]]

    def exported(self, file, name, steps):
        script = self.scripts.get(file)
        if script is None or not steps:
            return []
        text = script.clean
        if name == "default":
            if "default" in script.named:
                return script.named["default"][:1]
            there = re.search(r"\bexport\s+default\s+|\bmodule\.exports\s*=\s*", text)
            if there:
                named = re.match(r"(?:async\s+)?(?:function\s*\*?|class)\s+([\w$]+)", text[there.end():])
                if re.match(r"(async\s*)?(\(|function\s*\*?\s*\()", text[there.end():]):
                    return [r for f in script.functions if there.end() <= f.start <= there.end() + 40 for r in self.filled(script, f)][:4]
                return self.meant(script, named[1] if named else text[there.end():script._line_end(there.end())], there.end(), steps - 1)
        else:
            if name in script.passed_on:
                source, part = script.passed_on[name]
                other = self.where(file, source)
                return self.exported(other, part, steps - 1) if other else []
            renamed = next((m for m in re.finditer(rf"\b([\w$]+)\s+as\s+{re.escape(name)}\b", text)), None)
            there = re.search(rf"\bexports\.{re.escape(name)}\s*=\s*", text)
            value = renamed[1] if renamed else text[there.end():script._line_end(there.end())] if there else name
            if found := self.meant(script, value, there.end() if there else len(text), steps - 1):
                return found
        for source in script.everything:
            other = self.where(file, source)
            if other and (found := self.exported(other, name, steps - 1)):
                return found
        return []

    def _calls(self, script):
        seen = set()
        for router in script.routers:  # Such as new Hono().get(...).get(...).
            self._chain(script, router, script.pairs.get(script.bare.find("(", router.at), router.at) + 1, seen)
        for found in CALL.finditer(script.bare):
            if found.start("method") in seen:
                continue
            name = re.sub(r"\s", "", found["object"])
            router = self.bound(script, name, found.start())
            if router is None:
                handler = [text for _, text in script.inside(found.end() - 1)[1:]]
                if name in script.imports or not LIKE_ROUTER.match(name.rsplit(".", 1)[-1]) or not handler or not re.search(r"=>|\bfunction\b", handler[-1]):
                    continue
                router = Router(script.file, name, found.start())
            self._call(script, router, found["method"], found.start("method"), found.end() - 1)
            self._chain(script, router, script.pairs.get(found.end() - 1, found.end()) + 1, seen)

    def _chain(self, script, router, at, seen):
        while found := CHAIN.match(script.bare, at):
            seen.add(found.start(1))
            self._call(script, router, found[1], found.start(1), found.end() - 1)
            at = script.pairs.get(found.end() - 1, found.end()) + 1

    def _call(self, script, router, method, at, start):
        given = script.inside(start)
        if not given:
            return
        if method in ("basePath", "prefix"):
            router.prefix = router.prefix or self.text(script.file, given[0][1]) or ""
        elif method == "register":
            for below in self.meant(script, given[0][1], given[0][0]):
                self._under(router, below, script.option(given[1:], "prefix"))
        elif method in ("use", "mount", "route"):
            paths = self.paths(script.file, given[0][1])
            if method == "route" and len(given) == 1:
                self._route(script, router, paths, given[0], start)
                return
            for place, text in given[1 if paths else 0:]:
                for below in self.meant(script, text, place):
                    for path in paths[:MAX_PREFIXES] or [""]:
                        self._under(router, below, path)
        elif len(given) > 1:
            inline = re.search(r"=>|\bfunction\b", "".join(text for _, text in given[1:]))
            for path in self.paths(script.file, given[0][1]) or (["${" + given[0][1].strip() + "}"] if inline and re.fullmatch(r"\s*[\w$.]+\s*", given[0][1]) else []):
                self.found.append((script, router, "ANY" if method == "all" else "DELETE" if method == "del" else method.upper(), path, at, (0, "") if inline else given[-1]))

    def _route(self, script, router, paths, only, start):
        """router.route("/x").get(a).post(b), or fastify.route({ method, url, handler })."""
        if only[1].lstrip().startswith("{"):
            verbs = re.search(r"\bmethod\s*:\s*(\[[^\]]*\]|['\"]\w+['\"])", only[1])
            for path in filter(None, [script.option([only], "url") or script.option([only], "path")]):
                for verb in re.findall(r"\w+", verbs[1]) if verbs else ["ANY"]:
                    self.found.append((script, router, verb.upper(), path, start, only))
            return
        at = script.pairs.get(start, start) + 1
        while found := re.compile(r"\s*\.\s*(get|post|put|patch|delete|all)\s*\(").match(script.bare, at):
            handler = (script.inside(found.end() - 1) or [(found.end(), "")])[-1]
            self.found += [(script, router, "ANY" if found[1] == "all" else found[1].upper(), path, found.start(1), handler) for path in paths]
            at = script.pairs.get(found.end() - 1, found.end()) + 1

    def _under(self, above, below, path):
        if below is not above and (above, path) not in below.above:
            below.above.append((above, path))

    def _handed_over(self, scripts):
        """addRoutes(app) and require("./routes")(app): the function works on that same router."""
        for script in scripts:
            names = {router.name for router in script.routers} | {name for file, _, name in self.given if file == script.file}
            if not names:
                continue
            for found in re.finditer(r"(?<![\w$.])(require\s*\([^()\n]*\)(?:\s*\.\s*\w+)?|[A-Za-z_$][\w$]*(?:\.[\w$]+)?)\s*\(", script.clean):
                start = found.end() - 1
                for place, (at, text) in enumerate(script.inside(start)):
                    if text.strip() in names and (above := self.bound(script, text.strip(), at)):
                        for below in self.meant(script, found[1], found.start()):
                            if below.function and place < len(below.function.takes) and below.function.takes[place] == below.name:
                                self._under(above, below, "")

    def fronts(self, router, seen=()):
        """Everything that can stand in front of the addresses of a router."""
        if not router.above:
            return [router.prefix]
        found = [join(front, path, router.prefix) for above, path in router.above if above not in seen and above is not router for front in self.fronts(above, (*seen, router))]
        return list(dict.fromkeys(found))[:MAX_PREFIXES] or [router.prefix]

    def loose(self, router):
        """Whether something has to stand in front, or can, and was not found."""
        return not router.above and not router.prefix and (router.own or bool(re.search(r"(?i)router$|^(fastify|instance)$", router.name)) and router.function is not None)

    # The list.

    def addresses(self):
        """All of them, in the order of the files."""
        listed = {}
        for script, router, method, path, at, handler in self.found:
            if path.startswith(("/", "${")) or path in ("", "*") or router.above or router.prefix:
                for front in self.fronts(router):
                    self._add(listed, script, method, path if path.startswith("/^") else join(front, path), at, self._handler(script, handler[1]) + (UNKNOWN if self.loose(router) else ""))
        self._nest(listed)
        for file in self.scripts.texts:
            if PLACE.search(file):
                for method, path, at in self._by_name(file):
                    self._add(listed, self.scripts[file], method, path, at, "")
        return [listed[key] for key in sorted(listed, key=lambda key: (key[2], key[3], key[1], key[0]))]

    def _add(self, listed, script, method, path, at, leads):
        line = script.line(at)
        key = (method, path, script.file, line)
        listed.setdefault(key, {"method": method, "path": path, "file": script.file, "line": line, "code": self.lines[script.file][line - 1].strip()[:200], "leads": leads})

    def _handler(self, script, text):
        """The file with the function behind an address, if it is another one."""
        head = re.match(r"\s*(?:[\w$.]+\(\s*)?([A-Za-z_$][\w$]*)((?:\.[\w$]+)?)\s*(?![\w$.(])", text)
        source, _ = script.imports.get(head[1], ("", "")) if head else ("", "")
        other = self.where(script.file, source) if source else None
        return f" -> {other}:{head[1]}{head[2]}" if other else ""

    def _nest(self, listed):
        front, without, versions, usual = "", [], False, ""
        for script in self.scripts.having(re.compile(r"setGlobalPrefix|enableVersioning")):
            for found in re.finditer(r"\.\s*setGlobalPrefix\s*\(", script.bare):
                given = script.inside(found.end() - 1)
                front = self.text(script.file, given[0][1]) or front if given else front
                without += re.findall(r"['\"`]([^'\"`\n]*)['\"`]", given[1][1].partition("[")[2].partition("]")[0]) if len(given) > 1 else []
            for found in re.finditer(r"\.\s*enableVersioning\s*\(", script.bare):
                given = "".join(text for _, text in script.inside(found.end() - 1))
                versions = not given or "URI" in given
                usual = next(iter(re.findall(r"defaultVersion\s*:\s*\[?\s*['\"](\w+)['\"]", given)), "")
        plain = lambda path: re.sub(r":\w+", ":", path.strip("/"))
        without = {plain(path) for path in without}
        for script in self.scripts.having(re.compile("@Controller")):
            marks = [(m[1], m.start(), script.inside(m.end() - 1)) for m in DECORATOR.finditer(script.bare)]
            starts, places = [mark for mark in marks if mark[0] == "Controller"], [mark[1] for mark in marks]
            versioned = [(at, value) for kind, at, g in marks if kind == "Version" and g and (value := self.text(script.file, g[0][1]))][:200]
            for number, (_, begin, given) in enumerate(starts):
                body = script.bare.find("class ", begin)
                opens = script.bare.find("{", body) if body >= 0 else -1
                end = script.pairs.get(opens, starts[number + 1][1] if number + 1 < len(starts) else len(script.bare))
                text = given[0][1] if given else "''"
                bases = [script.option(given, "path")] if text.lstrip().startswith("{") else self.paths(script.file, text) or [text.strip()]
                version = script.option(given, "version") or next((value for at, value in versioned if begin - 200 < at < body), "") or usual
                for kind, at, given in marks[bisect_right(places, opens):bisect_left(places, end)]:
                    if kind in ("Controller", "Version"):
                        continue
                    own = next((value for there, value in versioned if abs(there - at) < 200 and opens < there < end), "") or version
                    for base in bases:
                        for path in self.paths(script.file, given[0][1]) or [given[0][1].strip()] if given else [""]:
                            whole = join(base, path)
                            whole = whole if plain(whole) in without else join(front, f"v{own}" if versions and own else "", whole)
                            self._add(listed, script, {"ALL": "ANY", "SSE": "GET"}.get(kind.upper(), kind.upper()), whole, at, "")

    def _by_name(self, file):
        """Frameworks where the place of the file is the address."""
        text = self.scripts[file].clean
        script = self.scripts[file]
        names = {(name, m.start()) for m in EXPORTED.finditer(text) for name in ([m[1]] if m[1] else re.split(r"\W+", re.sub(r"[\w$]+\s+(as|:)\s+", "", re.sub(r"[\w$]+\s*:\s*", "", m[2] or m[3] or ""))))}
        verbs = [(name, at) for name, at in names if name in ("GET", "POST", "PUT", "PATCH", "DELETE")]
        folder = lambda path: "/" + "/".join(part for part in path.split("/") if part and not re.fullmatch(r"\(.*\)|@.*", part))
        if found := re.search(r"(?:^|/)pages/(api/.+?)(?:/index)?\.[cm]?[jt]s$", file):
            if re.search(r"\bexport\s+default\b|\bdefault\b[^;]*\bfrom\b|\bas\s+default\b|module\.exports", text):
                for verb in sorted(set(VERB.findall(text))) or ["ANY"]:
                    at = re.search(rf"['\"]{verb}['\"]", text)
                    yield verb, "/" + found[1], at.start() if at else 0
        elif found := re.search(r"(?:^|/)app/(.*?)/?route\.[cm]?[jt]sx?$", file):
            for name, at in verbs:
                yield name, folder(found[1]), at
        elif found := re.search(r"(?:^|/)routes/(.*?)/?\+(server|page\.server)\.[jt]s$", file):
            path = folder(found[1])
            if found[2] == "server":
                for name, at in verbs or [("ANY", at) for name, at in names if name == "fallback"]:
                    yield name, path, at
                return
            for name, at in names:
                if name == "load":
                    yield "GET", path, at
                elif name == "actions":
                    start = text.find("{", text.find("=", at))
                    for place, part in script.inside(start) if start >= 0 else []:
                        if action := re.match(r"\s*(?:async\s+)?['\"]?([\w$-]+)", part):
                            yield "POST", path if action[1] == "default" else f"{path}?/{action[1]}", place + action.start(1)
        elif found := re.search(r"(?:^|/)server/(api|routes)/(.+?)(?:\.(get|post|put|patch|delete))?\.[cm]?[jt]s$", file):
            if re.search(r"\bexport\s+default\s+(\w*[eE]ventHandler|\w*[hH]andler)\s*\(", text):
                yield (found[3] or "any").upper(), join("api" if found[1] == "api" else "", re.sub(r"(^|/)index$", "", found[2])), 0

    def near(self, names, limit=FAR):
        """The files that these use, and those that these use, without code for the browser."""
        shown = [*names, *self.fronts_of(names)]
        last = list(dict.fromkeys(shown))
        for _ in range(limit):
            last = [other for name in last if name in self.scripts for other in self.uses(name) if other in self.scripts and not other.endswith("x")]
            last = [name for name in dict.fromkeys(last) if name not in shown]
            shown += last
        return list(dict.fromkeys(shown))

    def uses(self, name):
        """The files that this one imports, without those that it only takes a type from."""
        text = re.sub(r"\b(?:import|export)\s+type\s[^;'\"]*?\bfrom\s*(['\"])[^'\"\n]+\1", "", self.scripts.texts[name])
        return [other for source in ANY_IMPORT.findall(text) if (other := self.where(name, source[1:-1]))]

    def fronts_of(self, names):
        """The files that say what stands in front of these addresses."""
        routers = {id(router): router for script, router, *_ in self.found if script.file in names}.values()
        files = [above.file for router in routers for above, _ in router.above]
        for file in dict.fromkeys(router.file for router in routers if self.loose(router)):
            stem = re.sub(r"\.\w+$", "", posixpath.basename(file))
            stem = posixpath.basename(posixpath.dirname(file)) if stem == "index" else stem
            files += [other for other, text in self.scripts.texts.items() if stem in text and other != file and file in self.uses(other)][:3]
        return files


def of(files):
    """Routes for the files of a snapshot. files is a tools.FileTools."""
    texts, packages, skip = {}, {}, set(files.excluded)
    for base, folders, names in os.walk(files.root, followlinks=False):
        folders[:] = [folder for folder in folders if folder != "node_modules"]
        for name in names:
            path = os.path.join(base, name)
            relative = os.path.relpath(path, files.root).replace(os.sep, "/")
            if os.path.islink(path) or relative in skip:
                continue
            if name == "package.json":
                try:
                    packages[posixpath.dirname(relative)] = str(json.loads(files.text(files.root / relative) or "{}").get("name") or "")
                except (ValueError, AttributeError):
                    continue
            elif os.path.splitext(name)[1] in SCRIPT_SUFFIXES and not name.endswith(".d.ts"):
                texts[relative] = files.text(files.root / relative) or ""
    return Routes(texts, packages)

"""List likely entry points in Python and JavaScript/TypeScript web apps.

This is the code half of the map. It only decides reading order and never hides
anything, so an unusual framework means a missing hint, not a missing file.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import warnings

METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
ROUTE_CALLS = {"path", "re_path", "url", "Route", "WebSocketRoute", "add_url_rule", "add_api_route", "add_route"}
TASK_NAMES = {"task", "shared_task", "periodic_task", "scheduled_job", "on_event"}
SCRIPT_SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}
MAX_PARSE_BYTES = 2 * 1024 * 1024

JS_STRING_OR_COMMENT = re.compile(
    r"'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"|`(?:\\.|[^`\\])*`|/\*.*?\*/|//[^\n]*", re.S)
JS_ROUTE = re.compile(
    r"\b(?P<object>[A-Za-z_$][\w$]*)\s*\.\s*(?P<method>get|post|put|patch|delete|head|options|all|use|route|ws)"
    r"\s*\(\s*(?P<path>'[^'\n]*'|\"[^\"\n]*\"|`[^`\n]*`|/[^\n,]+/[a-z]*|[A-Za-z_$][\w$.]*)")
JS_ROUTERS = re.compile(r"^(app|api|server|fastify|express|\w*router\w*|\w*routes?)$", re.I)
JS_DECORATOR = re.compile(r"@(Get|Post|Put|Patch|Delete|All|Controller|MessagePattern|EventPattern|Cron)\s*\(\s*(['\"`][^'\"`\n]*['\"`])?")
JS_EXPORT = re.compile(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
JS_UPLOAD = re.compile(r"\b(multer|formidable|busboy)\s*\(")
JS_SOCKET = re.compile(r"\.on\(\s*['\"](connection|message|upgrade)['\"]")


def _text(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ast.unparse(node)[:200] if node is not None else ""


def _name(node):
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _keyword(call, *names):
    return next((k.value for k in call.keywords if k.arg in names), None)


def _methods(call, name):
    value = _keyword(call, "methods", "method")
    if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
        return ",".join(_text(item).upper() for item in value.elts)
    return _text(value).upper() if value is not None else (name.upper() if name in METHODS else "ANY")


def python_entries(source):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(source)
    decorators = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for item in node.decorator_list:
                call = item if isinstance(item, ast.Call) else None
                name = _name(call.func if call else item)
                if call:
                    decorators.add(id(call))
                first = call.args[0] if call and call.args else _keyword(call, "path", "rule") if call else None
                if name in TASK_NAMES:
                    yield node.lineno, "background job", "", node.name, node.name
                elif name == "websocket" and call:
                    yield node.lineno, "websocket", "", _text(first), node.name
                elif call and (name in ("route", "api_route") or (
                        name in METHODS and isinstance(call.func, ast.Attribute) and first is not None)):
                    yield node.lineno, "route", _methods(call, name), _text(first), node.name
            arguments = node.args.args + node.args.kwonlyargs
            if any("UploadFile" in ast.unparse(a.annotation) for a in arguments if a.annotation):
                yield node.lineno, "upload", "", node.name, node.name
        elif isinstance(node, ast.ClassDef):
            methods = [b.name for b in node.body if isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef))
                       and (b.name in METHODS or re.fullmatch(r"do_[A-Z]+", b.name))]
            if methods and node.bases:
                yield node.lineno, "view class", ",".join(m.removeprefix("do_").upper() for m in methods), "", node.name
        elif isinstance(node, ast.Call) and id(node) not in decorators and _name(node.func) in ROUTE_CALLS and node.args:
            # Django's path() and url() are common names, so require a view argument.
            view = node.args[1] if len(node.args) > 1 else _keyword(node, "view", "view_func", "endpoint")
            if view is not None:
                yield node.lineno, "route", _methods(node, ""), _text(node.args[0]), _text(view)
        elif isinstance(node, ast.Attribute) and node.attr in ("FILES", "files") and _name(node.value) == "request":
            yield node.lineno, "upload", "", "", ""


def script_entries(source, path):
    # Blank out comments but keep line numbers. Strings are matched first, because
    # routes such as "/api/*" and URLs contain comment markers.
    source = JS_STRING_OR_COMMENT.sub(
        lambda m: re.sub(r"[^\n]", " ", m[0]) if m[0].startswith("/") else m[0], source)

    def line(match):
        return source.count("\n", 0, match.start()) + 1

    for match in JS_ROUTE.finditer(source):
        raw, method = match["path"], match["method"]
        quoted = raw[0] in "'\"`"
        value = raw[1:-1] if quoted else raw
        router = bool(JS_ROUTERS.match(match["object"]))
        if quoted and not (value.startswith(("/", "*", "${")) or (router and method != "use")):
            continue
        if not quoted and not router:
            continue
        kind = "websocket" if method == "ws" else "middleware" if method == "use" else "route"
        yield line(match), kind, "ANY" if method in ("all", "use", "route", "ws") else method.upper(), value, match["object"]
    for match in JS_DECORATOR.finditer(source):
        kind = "route" if match[1] in ("Get", "Post", "Put", "Patch", "Delete", "All") else (
            "controller" if match[1] == "Controller" else "background job")
        yield line(match), kind, match[1].upper() if kind == "route" else "", (match[2] or "''")[1:-1], ""
    if re.search(r"(^|/)(route|\+server)\.[jt]sx?$", path):
        for match in JS_EXPORT.finditer(source):
            yield line(match), "route", match[1], "/" + str(Path(path).parent), ""
    elif re.search(r"(^|/)pages/api/", path):
        yield 1, "route", "ANY", "/" + re.sub(r"\.[jt]sx?$", "", path[path.index("pages/api/") + 6:]), ""
    for match in JS_UPLOAD.finditer(source):
        yield line(match), "upload", "", match[1], ""
    for match in JS_SOCKET.finditer(source):
        yield line(match), "websocket", "", match[1], ""


def list_entry_points(snapshot):
    """Return entry points, plus the files that could not be checked and why."""
    snapshot = Path(snapshot)
    details = json.loads((snapshot / "snapshot.json").read_text(encoding="utf-8"))
    excluded, root = details["excluded_from_search"], snapshot / "source"
    entries, unread = [], []
    for path in sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink()):
        relative = path.relative_to(root).as_posix()
        if relative in excluded or path.suffix not in SCRIPT_SUFFIXES | {".py"}:
            continue
        if path.stat().st_size > MAX_PARSE_BYTES:
            unread.append({"file": relative, "why": "too large"})
            continue
        source = path.read_text(encoding="utf-8", errors="replace")
        lines = source.split("\n")
        try:
            found = list(python_entries(source) if path.suffix == ".py" else script_entries(source, relative))
        except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
            unread.append({"file": relative, "why": type(error).__name__})
            continue
        for number, kind, method, route, handler in sorted(set(found)):
            entries.append({"file": relative, "line": number, "kind": kind, "method": method, "path": route,
                            "handler": handler, "code": lines[number - 1].strip()[:200], "rank": "unranked"})
    return {"entry_points": entries, "unread": unread}

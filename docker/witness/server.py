#!/usr/bin/env python3
"""Fixed-upstream HTTP witness with sealed, hashed schema-2 evidence."""
import hashlib
import http.client
import itertools
import json
import os
import re
import threading
from email.message import Message
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote_plus, unquote_to_bytes

from evidence import ControlServer, EvidenceLog

UPSTREAM_ADDRESS = "172.31.10.2"
UPSTREAM_PORT = 8080
MAX_TARGET_LENGTH = 8192
MAX_BODY_BYTES = 65536
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_PARTS = 64
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}
REQUEST_LOCK = threading.Lock()
REQUEST_COUNTER = itertools.count(1)
EVIDENCE = None
TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")


def emit(record):
    print(json.dumps(record, separators=(",", ":"), sort_keys=True), flush=True)


def value_hash(value):
    return hashlib.sha256(value).hexdigest()


def decoded_value(value, plus=False):
    if BAD_PERCENT.search(value):
        raise ValueError("BAD_ESCAPE")
    if plus:
        value = value.replace("+", " ")
    raw = unquote_to_bytes(value)
    text = raw.decode("utf-8")
    return raw, text


def parse_query(raw):
    if not isinstance(raw, str):
        raise ValueError("BAD_QUERY")
    raw.encode("ascii")
    if not raw:
        return []
    segments = raw.split("&")
    if len(segments) > MAX_PARTS:
        raise ValueError("TOO_MANY_PARTS")
    records = []
    names = set()
    for segment in segments:
        raw_name, equals, raw_value = segment.partition("=")
        name_raw, name = decoded_value(raw_name, plus=True)
        value_raw, value = decoded_value(raw_value if equals else "", plus=True)
        if not name or name in names:
            raise ValueError("AMBIGUOUS_QUERY")
        names.add(name)
        records.append({
            "name": name,
            "name_sha256": value_hash(name_raw),
            "value_sha256": value_hash(value_raw),
            "segment_sha256": value_hash(segment.encode("ascii")),
        })
    return records


def parse_request_target(target):
    if not isinstance(target, str) or not target.startswith("/") or len(target.encode("utf-8")) > MAX_TARGET_LENGTH:
        raise ValueError("BAD_TARGET")
    target.encode("ascii")
    route, separator, query = target.partition("?")
    raw_segments = route.split("/")
    if len(raw_segments) > 128:
        raise ValueError("PATH_LIMIT")
    segments = []
    for raw in raw_segments:
        decoded, _ = decoded_value(raw)
        if b"\x00" in decoded:
            raise ValueError("BAD_PATH_SEGMENT")
        segments.append({"raw_sha256": value_hash(raw.encode("ascii")), "value_sha256": value_hash(decoded)})
    return {
        "route_sha256": value_hash(route.encode("ascii")),
        "path_segments": segments,
        "query": parse_query(query if separator else ""),
    }


def parse_form(body):
    if len(body) > MAX_BODY_BYTES:
        raise ValueError("BODY_TOO_LARGE")
    return parse_query(body.decode("ascii"))


def parse_json_values(body):
    if len(body) > MAX_BODY_BYTES:
        raise ValueError("BODY_TOO_LARGE")

    def no_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("DUPLICATE_JSON_KEY")
            result[key] = value
        return result

    value = json.loads(body, object_pairs_hook=no_duplicates, parse_constant=lambda value: (_ for _ in ()).throw(ValueError("BAD_JSON")))
    records = []
    nodes = 0

    def walk(item, pointer, depth):
        nonlocal nodes
        nodes += 1
        if nodes > MAX_PARTS or depth > 8:
            raise ValueError("JSON_LIMIT")
        if isinstance(item, dict):
            if not item:
                records.append(scalar(item, pointer))
                return
            for key, child in item.items():
                if not isinstance(key, str):
                    raise ValueError("BAD_JSON")
                escaped = key.replace("~", "~0").replace("/", "~1")
                walk(child, pointer + "/" + escaped, depth + 1)
        elif isinstance(item, list):
            if not item:
                records.append(scalar(item, pointer))
                return
            for index, child in enumerate(item):
                walk(child, pointer + "/" + str(index), depth + 1)
        else:
            records.append(scalar(item, pointer))

    def scalar(item, pointer):
        if isinstance(item, bool):
            kind = "boolean"
        elif item is None:
            kind = "null"
        elif isinstance(item, str):
            kind = "string"
        elif isinstance(item, (int, float)):
            kind = "number"
        elif isinstance(item, dict):
            kind = "object"
        elif isinstance(item, list):
            kind = "array"
        else:
            raise ValueError("BAD_JSON")
        encoded = json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        return {"selector": pointer, "type": kind, "value_sha256": value_hash(encoded)}

    walk(value, "", 0)
    return records


def parse_cookies(header):
    if not isinstance(header, str) or len(header) > 8192:
        raise ValueError("BAD_COOKIE")
    if not header.strip():
        return []
    parts = header.split(";")
    if len(parts) > MAX_PARTS:
        raise ValueError("COOKIE_LIMIT")
    records = []
    names = set()
    for part in parts:
        pair = part.strip()
        name, equals, _ = pair.partition("=")
        if not equals or TOKEN.fullmatch(name) is None or name in names:
            raise ValueError("AMBIGUOUS_COOKIE")
        jar = SimpleCookie()
        try:
            jar.load(pair)
        except (CookieError, KeyError) as error:
            raise ValueError("BAD_COOKIE") from error
        if len(jar) != 1 or name not in jar:
            raise ValueError("BAD_COOKIE")
        names.add(name)
        records.append({"name": name, "value_sha256": value_hash(jar[name].value.encode("utf-8"))})
    return records


def parse_set_cookie(header):
    jar = SimpleCookie()
    try:
        jar.load(header)
    except (CookieError, KeyError) as error:
        raise ValueError("BAD_SET_COOKIE") from error
    if len(jar) != 1:
        raise ValueError("BAD_SET_COOKIE")
    name = next(iter(jar))
    morsel = jar[name]
    attributes = []
    names = set()
    parts = header.split(";")[1:]
    if len(parts) > 8:
        raise ValueError("COOKIE_LIMIT")
    for part in parts:
        raw_name, equals, raw_value = part.strip().partition("=")
        attribute = raw_name.lower()
        if not attribute or attribute in names or TOKEN.fullmatch(attribute) is None:
            raise ValueError("AMBIGUOUS_COOKIE_ATTRIBUTE")
        names.add(attribute)
        try:
            value = morsel[attribute]
        except KeyError as error:
            raise ValueError("BAD_COOKIE_ATTRIBUTE") from error
        if value is True:
            value = ""
        attributes.append({"name": attribute, "value_sha256": value_hash(str(value).encode("utf-8"))})
    return {"name": name, "value_sha256": value_hash(morsel.value.encode("utf-8")), "attributes": attributes}


def binding_fact(location, value, canonical=True):
    if re.fullmatch(b"[0-9a-f]+", value):
        alphabet = "hex"
    elif re.fullmatch(b"[A-Za-z0-9]+", value):
        alphabet = "alnum"
    else:
        alphabet = "other"
    return {
        "location": location, "value_sha256": value_hash(value),
        "length": len(value), "alphabet": alphabet, "canonical": canonical,
    }


def occurrence_json_values(body):
    value = json.loads(body)
    records = []

    def walk(item, pointer):
        if isinstance(item, dict):
            for key, child in item.items():
                walk(child, pointer + "/" + key.replace("~", "~0").replace("/", "~1"))
        elif isinstance(item, list):
            for index, child in enumerate(item):
                walk(child, pointer + "/" + str(index))
        elif isinstance(item, str):
            records.append((pointer, item.encode("utf-8")))
        else:
            records.append((pointer, json.dumps(item, separators=(",", ":")).encode("utf-8")))

    walk(value, "")
    return records


def legacy_query(query):
    raw_segments = query.split("&") if query else []
    records = []
    for segment in raw_segments:
        raw_name, equals, raw_value = segment.partition("=")
        from urllib.parse import unquote_plus
        value = unquote_plus(raw_value) if equals else ""
        records.append({
            "name": unquote_plus(raw_name),
            "value_sha256": value_hash(value.encode("utf-8")),
            "segment_sha256": value_hash(segment.encode("utf-8")),
        })
    return records


class Handler(BaseHTTPRequestHandler):
    server_version = "BughunterWitness/2"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(6)
        self.received = False
        self.completed = False
        self.request_number = None
        self.admitted = False
        self.admission_attempted = False
        self.headers = Message()

    def log_message(self, format_string, *args):
        return

    def admit(self):
        if EVIDENCE is None:
            return True
        if self.admission_attempted:
            return self.admitted
        self.admission_attempted = True
        self.admitted = EVIDENCE.enter()
        return self.admitted

    def parse_failure(self):
        if EVIDENCE is None or not self.admit():
            self.close_connection = True
            return
        EVIDENCE.error("parse_error")
        self.write_completed(400, b"")
        self.close_connection = True

    def handle_one_request(self):
        try:
            super().handle_one_request()
            if EVIDENCE is not None and not self.admitted and getattr(self, "raw_requestline", b""):
                self.parse_failure()
        except (OSError, TimeoutError, BrokenPipeError, ConnectionResetError):
            if EVIDENCE is not None:
                EVIDENCE.error("connection_error")
                if self.admitted and not self.completed:
                    self.write_completed(400, b"")
            self.close_connection = True

    def finish(self):
        try:
            super().finish()
        except (OSError, BrokenPipeError, ConnectionResetError):
            if EVIDENCE is not None:
                EVIDENCE.error("connection_error")
        finally:
            if EVIDENCE is not None and self.admitted:
                EVIDENCE.exit()

    def write_received(self):
        if self.received:
            return
        self.received = True
        if EVIDENCE is None:
            route, separator, query = (getattr(self, "path", "") or "").partition("?")
            header_records = [
                {"name": name.lower(), "value_sha256": value_hash(value.encode("utf-8"))}
                for name, value in self.headers.items()
            ]
            with REQUEST_LOCK:
                self.request_number = next(REQUEST_COUNTER)
            emit({
                "schema": 1, "event": "received", "request": self.request_number,
                "method": self.command, "route": route, "query": legacy_query(query if separator else ""),
                "headers": header_records,
            })
            return
        self.request_number = EVIDENCE.next_request()
        record = {
            "method": self.command or "", "headers": [], "cookies": [],
            "route_sha256": value_hash(b""), "path_segments": [], "query": [],
        }
        try:
            record.update(parse_request_target(getattr(self, "path", "") or ""))
            header_records = []
            names = set()
            for name, value in self.headers.items():
                lowered = name.lower()
                if lowered in names or len(header_records) >= MAX_PARTS:
                    raise ValueError("AMBIGUOUS_HEADER")
                names.add(lowered)
                header_records.append({"name": lowered, "value_sha256": value_hash(value.encode("latin-1"))})
            record["headers"] = header_records
            cookie_values = self.headers.get_all("Cookie") or []
            if len(cookie_values) > 1:
                raise ValueError("AMBIGUOUS_COOKIE")
            record["cookies"] = parse_cookies(cookie_values[0]) if cookie_values else []
        except (ValueError, UnicodeError, CookieError, KeyError, RecursionError):
            EVIDENCE.error("parse_error")
        EVIDENCE.emit("received", request=self.request_number, **record)
        if EVIDENCE.schema in {3, 4}:
            target = getattr(self, "path", "") or ""
            raw_parts = [("target", target.encode("utf-8"))]
            structured = []
            try:
                route, separator, query = target.partition("?")
                for index, raw in enumerate(route.split("/")):
                    decoded, _ = decoded_value(raw)
                    structured.append((f"path:{index}", decoded))
                if separator:
                    for segment in query.split("&"):
                        raw_name, _, raw_value = segment.partition("=")
                        _, name = decoded_value(raw_name, plus=True)
                        decoded, _ = decoded_value(raw_value, plus=True)
                        structured.append((f"query:{name}", decoded))
                raw_parts.append(("headers", "\r\n".join(f"{name}:{value}" for name, value in self.headers.items()).encode("latin-1")))
            except (ValueError, UnicodeError):
                EVIDENCE.error("occurrence_error")
            EVIDENCE.occurrences(self.request_number, raw_parts, structured)
        if EVIDENCE.schema == 4:
            canonical_by_location = {}
            facts = []
            for raw_cookie in self.headers.get_all("Cookie") or []:
                jar = SimpleCookie()
                try:
                    jar.load(raw_cookie)
                    for name, morsel in jar.items():
                        canonical = len(jar) == 1 and raw_cookie == f"{name}={morsel.value}"
                        facts.append(binding_fact(f"cookie:{name}", morsel.value.encode("utf-8"), canonical))
                except CookieError:
                    EVIDENCE.error("binding_fact_error")
            facts.extend(binding_fact(location, value) for location, value in structured)
            EVIDENCE.binding_facts(self.request_number, facts)

    def write_completed(self, status, request_body, response_body=b"", response_headers=None):
        if not self.received:
            self.write_received()
        if self.completed:
            return
        self.completed = True
        response_headers = response_headers or []
        if EVIDENCE is None:
            with REQUEST_LOCK:
                emit({
                    "schema": 1, "event": "completed", "request": self.request_number,
                    "response_status": status, "body_length": len(request_body),
                    "body_sha256": value_hash(request_body),
                })
            return
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        form = []
        json_values = []
        response_records = []
        cookies = []
        # Login proofs compare every response header and cookie. Others only record them,
        # and real apps repeat headers and set cookies this parser does not know.
        strict = EVIDENCE.schema == 4
        try:
            if content_type == "application/x-www-form-urlencoded":
                form = parse_form(request_body)
            elif content_type == "application/json":
                json_values = parse_json_values(request_body)
            elif content_type and request_body:
                raise ValueError("UNSUPPORTED_BODY")
            names = set()
            for name, value in response_headers:
                if len(response_records) >= (16 if strict else 64):
                    raise ValueError("RESPONSE_HEADER_LIMIT")
                lowered = name.lower()
                if strict and lowered in names and lowered != "set-cookie":
                    raise ValueError("AMBIGUOUS_RESPONSE_HEADER")
                names.add(lowered)
                response_records.append({"name": lowered, "value_sha256": value_hash(value.encode("latin-1"))})
            for name, value in response_headers:
                if name.lower() == "set-cookie" and (strict or len(cookies) < 4):
                    try:
                        cookies.append(parse_set_cookie(value))
                    except ValueError:
                        if strict:
                            raise
            if len(cookies) > 4:
                raise ValueError("RESPONSE_COOKIE_LIMIT")
            cookie_names = [item["name"] for item in cookies]
            if strict and len(cookie_names) != len(set(cookie_names)):
                raise ValueError("AMBIGUOUS_SET_COOKIE")
        except (ValueError, UnicodeError, CookieError, KeyError, RecursionError, json.JSONDecodeError):
            EVIDENCE.error("parse_error")
        EVIDENCE.emit(
            "completed", request=self.request_number, response_status=status,
            body_length=len(request_body), body_sha256=value_hash(request_body),
            response_body_length=len(response_body), response_body_sha256=value_hash(response_body),
            response_headers=response_records, set_cookies=cookies,
            secret_in_response=EVIDENCE.secret_in_response(response_body, response_headers),
            content_type=content_type, form=form, json=json_values,
        )
        if EVIDENCE.schema in {3, 4}:
            structured = []
            canonical_by_location = {}
            try:
                if content_type == "application/x-www-form-urlencoded":
                    for segment in request_body.decode("ascii").split("&"):
                        raw_name, _, raw_value = segment.partition("=")
                        _, name = decoded_value(raw_name, plus=True)
                        decoded, _ = decoded_value(raw_value, plus=True)
                        structured.append((f"form:{name}", decoded))
                        canonical_by_location[f"form:{name}"] = segment == f"{quote_plus(name)}={quote_plus(decoded.decode('utf-8'))}"
                elif content_type == "application/json":
                    structured = [(f"json:{pointer}", value) for pointer, value in occurrence_json_values(request_body)]
            except (ValueError, UnicodeError, json.JSONDecodeError, RecursionError):
                EVIDENCE.error("occurrence_error")
            EVIDENCE.occurrences(self.request_number, [("body", request_body)], structured)
        if EVIDENCE.schema == 4:
            facts = [binding_fact(location, value, canonical_by_location.get(location, True)) for location, value in structured]
            for name, value in response_headers:
                if name.lower() == "set-cookie":
                    jar = SimpleCookie()
                    try:
                        jar.load(value)
                        for cookie_name, morsel in jar.items():
                            facts.append(binding_fact(f"set_cookie:{cookie_name}", morsel.value.encode("utf-8")))
                    except CookieError:
                        EVIDENCE.error("binding_fact_error")
            for index, line in enumerate(response_body.split(b"\n")):
                if index == len(response_body.split(b"\n")) - 1 and line == b"":
                    continue
                facts.append(binding_fact(f"response_line:{index}", line[:-1] if line.endswith(b"\r") else line))
            EVIDENCE.binding_facts(self.request_number, facts)
        if EVIDENCE.schema in {3, 4}:
            EVIDENCE.response_lines(self.request_number, response_body)

    def reply(self, status, response_body, response_headers, request_body):
        self.write_completed(status, request_body, response_body, response_headers)
        self.close_connection = True
        self.send_response(status)
        for name, value in response_headers:
            if EVIDENCE is not None and name.lower() in HOP_BY_HOP:
                continue
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(response_body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(response_body)

    def refuse(self, status, request_body):
        self.reply(status, b"witness request rejected\n", [("Content-Type", "text/plain")], request_body)

    def send_error(self, code, message=None, explain=None):
        if EVIDENCE is not None:
            if not self.admit():
                self.close_connection = True
                return
            EVIDENCE.error("http_error")
            self.write_completed(code, b"")
        else:
            self.write_received()
        super().send_error(code, message, explain)

    def proxy(self):
        self.received = False
        self.completed = False
        self.request_number = None
        if not self.admit():
            self.close_connection = True
            return
        body = b""
        self.write_received()
        try:
            if not self.path.startswith("/") or len(self.path.encode("utf-8")) > MAX_TARGET_LENGTH:
                self.refuse(400, body)
                return
            if self.headers.get("Transfer-Encoding"):
                self.refuse(400, body)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY_BYTES:
                self.refuse(413, body)
                return
            try:
                body = self.rfile.read(length) if length else b""
            except (OSError, TimeoutError, BrokenPipeError, ConnectionResetError):
                if EVIDENCE is not None:
                    EVIDENCE.error("incomplete_body")
                    self.write_completed(400, body)
                self.close_connection = True
                return
            if len(body) != length:
                if EVIDENCE is not None:
                    EVIDENCE.error("incomplete_body")
                self.refuse(400, body)
                return
            headers = {
                name: value for name, value in self.headers.items()
                if name.lower() not in HOP_BY_HOP and name.lower() not in {"host", "content-length"}
            }
            headers["Host"] = "app:8080"
            headers["Connection"] = "close"
            if length:
                headers["Content-Length"] = str(length)
            connection = http.client.HTTPConnection(UPSTREAM_ADDRESS, UPSTREAM_PORT, timeout=5)
            try:
                connection.request(self.command, self.path, body=body, headers=headers)
                response = connection.getresponse()
                response_body = response.read(MAX_RESPONSE_BYTES + 1)
                if len(response_body) > MAX_RESPONSE_BYTES:
                    self.refuse(502, body)
                    return
                response_headers = [
                    (name, value) for name, value in response.getheaders()
                    if name.lower() not in HOP_BY_HOP and name.lower() != "content-length"
                ]
                self.reply(response.status, response_body, response_headers, body)
            finally:
                connection.close()
        except (BrokenPipeError, ConnectionResetError):
            return
        except (OSError, http.client.HTTPException):
            if not self.completed:
                try:
                    self.refuse(502, body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

    do_GET = proxy
    do_HEAD = proxy
    do_POST = proxy
    do_PUT = proxy
    do_PATCH = proxy
    do_DELETE = proxy
    do_OPTIONS = proxy
    do_TRACE = proxy
    do_CONNECT = proxy


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True



if __name__ == "__main__":
    from evidence import SOCKET_PATH
    EVIDENCE = EvidenceLog("witness", require_arm=os.environ.get("BUGHUNTER_REQUIRE_ARM") == "1")
    if not EVIDENCE.require_arm:
        EVIDENCE.start()
    ControlServer(EVIDENCE, SOCKET_PATH).start()
    Server(("0.0.0.0", 8080), Handler).serve_forever()

#!/usr/bin/env python3
"""Owned fixed login/CSRF IDOR workflow with an owner check."""
import json
import secrets
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

def user_document():
    try:
        return json.loads(open("/tmp/bughunter-users.json").read())
    except FileNotFoundError:
        return {"users": {}, "records": {}}


SESSIONS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format_string, *args):
        return

    def reply(self, status, text, cookie=None):
        body = text.encode("utf-8")
        self.send_response_only(status)
        self.send_header("Content-Type", "text/plain")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def form(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > 4096 or self.headers.get("Content-Type") != "application/x-www-form-urlencoded":
            raise ValueError("bad form")
        return parse_qs(self.rfile.read(length).decode("ascii"), keep_blank_values=True)

    def session(self, csrf=None):
        jar = SimpleCookie(self.headers.get("Cookie", ""))
        if "sid" not in jar:
            return None
        session = SESSIONS.get(jar["sid"].value)
        if session is None or csrf is not None and session["csrf"] != csrf:
            return None
        return session

    def do_GET(self):
        if self.path == "/health":
            self.reply(200, "ready\n")
            return
        if self.path != "/whoami":
            self.reply(404, "not found\n")
            return
        session = self.session()
        if session is None:
            self.reply(401, "login required\n")
            return
        self.reply(200, session["user"] + "\n" + session["csrf"] + "\n")

    def do_POST(self):
        if self.path == "/login":
            values = self.form()
            username = values.get("username", [""])[0]
            password = values.get("password", [""])[0]
            user = user_document()["users"].get(username)
            if user is None or not secrets.compare_digest(user["password"], password):
                self.reply(401, "login failed\n")
                return
            sid = secrets.token_hex(16)
            SESSIONS[sid] = {"user": username, "csrf": secrets.token_hex(16)}
            self.reply(200, "logged in\n", f"sid={sid}; Path=/; HttpOnly")
            return
        if self.path != "/record":
            self.reply(404, "not found\n")
            return
        values = self.form()
        session = self.session(values.get("csrf", [""])[0])
        if session is None:
            self.reply(401, "login required\n")
            return
        object_id = values.get("object_id", [""])[0]
        if object_id != session["user"]:
            self.reply(403, "forbidden\n")
            return
        records = user_document()["records"]
        if object_id not in records:
            self.reply(404, "not found\n")
            return
        self.reply(200, records[object_id] + "\n")


ThreadingHTTPServer.allow_reuse_address = True
ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

"""Run OpenCode against a fake local model that loops on purpose. Costs nothing.

Usage: python3 .opencode/plugins/tool-loop-guard/selftest.py
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PLUGIN = Path(__file__).resolve().parent
OPENCODE = shutil.which("opencode") or str(Path.home() / ".opencode/bin/opencode")


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if not body.get("tools"):  # title or summary request
            delta, finish = {"role": "assistant", "content": "ok"}, "stop"
        else:
            self.server.requests += 1
            command = self.server.script(self.server.requests)
            if command is None:
                delta, finish = {"role": "assistant", "content": "finished"}, "stop"
            else:
                call = {"index": 0, "id": f"call_{self.server.requests}", "type": "function",
                        "function": {"name": "shell", "arguments": json.dumps({"command": command})}}
                delta, finish = {"role": "assistant", "tool_calls": [call]}, "tool_calls"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for change, reason in ((delta, None), ({}, finish)):
            chunk = {"id": "x", "object": "chat.completion.chunk", "created": 0, "model": "fake",
                     "choices": [{"index": 0, "delta": change, "finish_reason": reason}]}
            self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")


def run(script, options=None):
    """Return (model requests, commands that really ran, output)."""
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        target = root / ".opencode/plugins/tool-loop-guard"
        target.mkdir(parents=True)
        for name in ("index.js", "guard.js"):
            shutil.copy(PLUGIN / name, target / name)
        if options:
            (root / ".opencode/opencode.json").write_text(json.dumps(
                {"plugins": [{"package": "./plugins/tool-loop-guard", "options": options}]}))
        subprocess.run(["git", "init", "-q", folder], check=True)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        server.requests, server.script = 0, script
        threading.Thread(target=server.serve_forever, daemon=True).start()
        config = {"model": "fake/fake", "providers": {"fake": {
            "name": "Fake", "package": "@opencode/ai/providers/openai-compatible",
            "settings": {"baseURL": f"http://127.0.0.1:{server.server_port}/v1"},
            "models": {"fake": {"name": "fake", "limit": {"context": 100000, "output": 1000}}}}}}
        env = {**os.environ, "OPENCODE_CONFIG_CONTENT": json.dumps(config)}
        try:
            done = subprocess.run([OPENCODE, "run", "--standalone", "--auto", "go"], cwd=folder, env=env,
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
            output = done.stdout + done.stderr
        except subprocess.TimeoutExpired as error:
            output = f"TIMED OUT {error.stdout} {error.stderr}"
        server.shutdown()
        ran = (root / "ran").read_text().splitlines() if (root / "ran").exists() else []
        return server.requests, len(ran), output


def check(name, passed, detail):
    print(f"{'PASS' if passed else 'FAIL'}: {name} ({detail[0]} requests, {detail[1]} commands ran)")
    if not passed:
        print(detail[2][-1500:])
    return passed


results = []
r = run(lambda n: "echo x >> ran; tail -n %d ran" % (8 + n % 3))
results.append(check("a polling loop is stopped", r[0] <= 6 and r[1] == 3, r))
r = run(lambda n: f"echo {n} >> ran", {"requests": 10})
results.append(check("a long run stops at the request limit", r[0] == 10, r))
r = run(lambda n: f"echo {n} >> ran", {"tokens": 1500})
results.append(check("a long chat stops at the token limit", 0 < r[0] < 30, r))
r = run(lambda n: "echo x >> ran" if n <= 3 else None)
results.append(check("normal work finishes", r[0] == 4 and r[1] == 3 and "finished" in r[2], r))
r = run(lambda n: "echo x >> ran" if n <= 4 else None)
results.append(check("one blocked call still lets the agent finish", r[1] == 3 and "finished" in r[2], r))
raise SystemExit(0 if all(results) else 1)

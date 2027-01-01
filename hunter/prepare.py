"""Work out how to install and start an app with two practice accounts.

This part only reads the project and talks to the model. Each try is one JSON line to standard
output, and the answer is one JSON line back. setup/auto_setup.py, outside this container, checks
the try, builds it in locked-down containers and answers. The model never gets a command line.
"""
import json
from pathlib import Path
import sys

import loop
from llm import LLMError
from map import list_entry_points
from tools import FileTools, Tool, ToolError

PROMPTS = Path(__file__).resolve().parents[1] / "prompts"
MAX_TRY_BYTES = 60_000
# Most setups that work try something by turn 40. Left alone, some models read until the limit and then have no turns left to fix errors.
LIMITS = {"max_turns": 130, "nudge_at": (0.28, 0.4, 0.55)}


class Attempts:
    def __init__(self, send=sys.stdout, answers=sys.stdin):
        self.send, self.answers, self.done, self.kept, self.reason, self.tried = send, answers, None, False, None, False

    def _ask(self, message):
        line = json.dumps(message)
        if len(line) > MAX_TRY_BYTES:
            raise ToolError("that is too long")
        print(line, file=self.send, flush=True)
        reply = self.answers.readline()
        if not reply:
            raise LLMError("the setup program outside this container stopped answering")
        return json.loads(reply)

    def try_setup(self, app, accounts, notes):
        if self.done:
            raise ToolError("the setup has already ended")
        self.tried = True
        answer = self._ask({"app": app, "accounts": accounts, "notes": notes})
        self.kept = self.kept or answer.get("kept", False)  # It works, but something can still be added.
        if answer["ok"] or answer["left"] <= 0:
            self.done = "passed" if answer["ok"] or self.kept else "out of tries"
        return answer["text"] + ("" if answer["ok"] else f"\n\nTries left: {answer['left']}.")

    def give_up(self, reason):
        if self.done:
            raise ToolError("the setup has already ended")
        if self.kept:
            self.done, self.reason = "passed", reason[:1000]
            return "Noted. The setup that passed stays as it is. Finish now."
        self.done = "gave up: " + reason[:1000]
        return "Noted. Finish now."

    def missing(self):
        if self.kept and not self.done:
            return "Connect the sign-in service and call try_setup, or call give_up with the reason why it cannot be connected."
        return None if self.done else "The app is not set up yet. Call try_setup, or give_up if it cannot work."

    def behind(self):
        return None if self.tried or self.done else ("You have not called try_setup yet. Stop reading and call it now with what you know. The error shows what is really missing, "
                                                     "a mistake that is found before anything runs costs no try, and fixing errors needs the turns that are left.")

    def tools(self):
        return [Tool("try_setup", "Install the app, start it and send the requests. Returns what went wrong, or that it passed.", self.try_setup,
                     {"app": {"type": "object", "description": "How to install it"}, "accounts": {"type": "object", "description": "How to start it, and the requests"},
                      "notes": {"type": "string", "description": "What to tell the tester"}}, ("app", "accounts", "notes")),
                Tool("give_up", "Stop because this app, or what is still missing, cannot be set up here.", self.give_up, {"reason": {"type": "string"}}, ("reason",))]


def language(snapshot):
    """Python or Node, by where the web addresses are in the code. A front end for a browser has hardly any."""
    files = [entry["file"] for entry in list_entry_points(snapshot)["entry_points"] if entry["kind"] in ("route", "handler")]
    python = sum(name.endswith(".py") for name in files)
    if not files:
        source = Path(snapshot) / "source"
        python, files = any(source.rglob("*.py")), [None] * any(source.rglob("package.json"))
    return "python" if python * 2 >= len(files) else "node"


def prompt(kind):
    install, stand_in = (PROMPTS / f"setup-{kind}.md").read_text(encoding="utf-8").split("\n---\n")
    return (PROMPTS / "setup.md").read_text(encoding="utf-8").replace("{language}", install).replace("{stand_in}", stand_in.strip())


def run(client, snapshot, folder, send=sys.stdout, answers=sys.stdin):
    attempts = Attempts(send, answers)
    start = [{"role": "system", "content": prompt(language(snapshot))},
             {"role": "user", "content": "Set up this project. Start with its README, then how it starts, signs people up and signs them in."}]
    summary = loop.run(client, "setup", start, [*FileTools(snapshot).tools(), *attempts.tools()], folder, missing=attempts.missing, behind=attempts.behind, **LIMITS)
    summary["result"] = attempts.done or ("passed" if attempts.kept else summary["stopped"])
    if attempts.reason:
        summary["left_out"] = attempts.reason
    print(json.dumps({"summary": summary}), file=send, flush=True)
    return summary["result"] == "passed"

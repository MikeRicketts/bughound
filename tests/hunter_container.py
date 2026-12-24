"""Runs inside the agent container. The model is scripted; the verifier and app are real."""
import json
from pathlib import Path
import sys
from unittest import mock

sys.path.insert(0, "/opt/bughunter/hunter")
import hunt
import llm

ROOT = Path("/tmp/hunter-test")
lines = (ROOT / "snapshot/source/server.py").read_text().splitlines()
number = next(i for i, line in enumerate(lines, 1) if "SELECT name" in line)


def turn(name=None, text="", **arguments):
    message = {"role": "assistant", "content": text}
    if name:
        message["tool_calls"] = [{"id": f"call-{name}", "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}]
    return {"model": "scripted", "choices": [{"message": message, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 10, "cost": 0.0}}


turns = [
    turn("search", pattern="SELECT"),
    turn("run_proof", idea="product-search", bug_type="sql_injection", method="GET", route="/products",
         query={"name": "{payload}"}, payload="x' UNION SELECT note FROM private_notes -- "),
    turn("read_logs", bug_type="sql_injection"),
    turn("record_finding", idea="product-search", bug_type="sql_injection", title="Search text becomes SQL",
         entry_point="GET /products", attacker_needs="nothing", impact="Reads any table", confidence="high",
         trace=[{"file": "server.py", "line": number, "code": lines[number - 1]}]),
    turn("read_logs", bug_type="sql_injection"),
    turn(text="Covered the only route."),
]
client = llm.Client(ROOT / "run/cost.jsonl")
with mock.patch.object(client, "_send", side_effect=turns):
    summary = hunt.run(client, ROOT / "snapshot", ROOT / "run", {"sql_injection": "sql-a-vulnerable"}, "The secret is in another table.")
messages = [json.loads(line) for line in (ROOT / "run/transcript.jsonl").read_text().splitlines()]
results = {}
for item in messages:
    if item.get("message", {}).get("role") == "tool":
        results.setdefault(item["message"]["tool_call_id"], []).append(item["message"]["content"])
finding = json.loads((ROOT / "run/findings.json").read_text())["findings"][0]
print(f"HUNT finished={summary['finished']} {summary['error']}")
print("STATE", finding["state"], finding["reason"])
draft = results["call-run_proof"][0]
print("DRAFT showed the planted value" if "status 200" in draft and '"products": ["' in draft else f"DRAFT {draft[:600]}")
logs = results["call-read_logs"]
print("LOGS after draft=" + ("refused " + logs[0] if logs[0].startswith("[Refused") else "ok"))
print("LOGS after final=" + ("refused" if "FINAL_IN_PROGRESS" in logs[1] else "ALLOWED " + logs[1][:300]))

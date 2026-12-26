"""Model client with a hard spending cap.

The worst-case cost of every request is written to the ledger before it is sent.
A crash, timeout or restart therefore never makes money already at risk disappear.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import http.client
import json
import math
import os
from pathlib import Path
import time
import urllib.error
import urllib.request
import uuid

CONFIG_PATH = Path(__file__).with_name("config.json")
MAX_RESPONSE_BYTES = 16 * 1024 * 1024


class LLMError(Exception):
    """The provider failed or returned something unusable."""


class BudgetError(LLMError):
    """A spending or request limit would be passed. Do not retry."""


def load_config(path=CONFIG_PATH):
    config = json.loads(Path(path).read_text(encoding="utf-8"))
    for name, role in config["roles"].items():
        provider = config["providers"][role["provider"]]
        for key in ("max_output", "max_requests"):
            if type(role.get(key)) is not int or role[key] <= 0:
                raise ValueError(f"{name}: {key} must be a positive integer")
        if provider.get("local"):
            # Ollama also offers paid cloud models under similar names.
            if "cloud" in role["model"].lower():
                raise ValueError(f"{name}: a cloud model cannot use the free local provider")
            continue
        price = config["prices_usd_per_million"].get(role["model"])
        if price is None:
            raise ValueError(f"{name}: no price is set for {role['model']}")
        for value in (role.get("cap_usd"), price["input"], price["cached"], price["output"]):
            if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name}: caps and prices must be positive numbers")
    return config


class RepeatError(BudgetError):
    """The model keeps making the same tool calls. Do not retry."""


def check_repeats(messages):
    """Refuse to pay for another turn when recent tool calls show no progress."""
    calls = []
    for message in messages:
        for call in message.get("tool_calls") or []:
            function = call.get("function") or {}
            arguments = function.get("arguments")
            try:
                arguments = json.dumps(json.loads(arguments), sort_keys=True)
            except (TypeError, ValueError):
                arguments = str(arguments)
            calls.append((function.get("name"), arguments))
    if (len(calls) >= 4 and len(set(calls[-4:])) == 1) or (len(calls) >= 6 and len(set(calls[-6:])) <= 2):
        raise RepeatError(f"stopped: the model keeps repeating {calls[-1][0]}")


class Ledger:
    """Append-only cost record for one repo, shared by every stage."""

    def __init__(self, path, repo_cap):
        self.path = Path(path)
        self.repo_cap = repo_cap
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def _locked(self):
        with open(self.path, "a+", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            handle.seek(0)
            yield handle

    @staticmethod
    def _read(handle):
        """Return {id: [stage, cost]}. An unsettled request keeps its worst-case cost."""
        entries = {}
        try:
            for line in handle:
                item = json.loads(line)
                cost = item["usd"]
                if type(cost) not in (int, float) or not math.isfinite(cost) or cost < 0:
                    raise ValueError("bad cost")
                if item["event"] == "reserve":
                    entries[item["id"]] = [item["stage"], cost]
                elif item["event"] == "settle":
                    entries[item["id"]][1] = cost
                else:
                    raise ValueError("unknown event")
        except (KeyError, TypeError, ValueError) as error:
            raise BudgetError("the cost ledger is damaged; refusing to spend") from error
        return entries

    @staticmethod
    def _append(handle, item):
        handle.write(json.dumps({"time": round(time.time(), 3), **item}, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())

    def reserve(self, stage, usd, stage_cap, max_requests, **details):
        with self._locked() as handle:
            entries = self._read(handle).values()
            mine = [cost for name, cost in entries if name == stage]
            if len(mine) >= max_requests:
                raise BudgetError(f"{stage}: request limit of {max_requests} reached")
            if stage_cap is not None and sum(mine) + usd > stage_cap:
                raise BudgetError(f"{stage}: next request could pass its ${stage_cap:.2f} cap")
            if sum(cost for _, cost in entries) + usd > self.repo_cap:
                raise BudgetError(f"next request could pass the ${self.repo_cap:.2f} repo cap")
            request_id = uuid.uuid4().hex
            self._append(handle, {"event": "reserve", "id": request_id, "stage": stage, "usd": usd, **details})
            return request_id

    def settle(self, request_id, usd, **details):
        with self._locked() as handle:
            self._read(handle)
            self._append(handle, {"event": "settle", "id": request_id, "usd": usd, **details})

    def requests(self, stage):
        with self._locked() as handle:
            return sum(name == stage for name, _ in self._read(handle).values())

    def spent(self, stage=None):
        with self._locked() as handle:
            return sum(cost for name, cost in self._read(handle).values() if stage in (None, name))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None  # A redirect could carry the API key to another host.


def _count(value):
    return value if type(value) is int and value >= 0 else None


def read_usage(usage):
    """Return (input, cached, output) tokens, or None if the counts are unusable."""
    if not isinstance(usage, dict):
        return None
    total, output = _count(usage.get("prompt_tokens")), _count(usage.get("completion_tokens"))
    if total is None or output is None:
        return None
    details = usage.get("prompt_tokens_details")
    cached = next((n for n in (
        _count(usage.get("prompt_cache_hit_tokens")),
        _count(usage.get("cached_tokens")),
        _count(details.get("cached_tokens")) if isinstance(details, dict) else None,
    ) if n is not None), 0)
    return total, min(cached, total), output


class Client:
    def __init__(self, ledger_path, config=None, timeout=600, retries=3, sleep=time.sleep):
        self.config = config or load_config()
        self.ledger = Ledger(ledger_path, self.config["repo_cap_usd"])
        self.worst = 0.0  # What the last request could have cost. The next one needs that much room below the cap.
        self.timeout, self.retries, self.sleep = timeout, retries, sleep
        self.session = uuid.uuid4().hex
        self._open = urllib.request.build_opener(_NoRedirect).open

    def chat(self, role_name, messages, tools=None):
        """Send one request. Returns the assistant message exactly as received."""
        role = self.config["roles"][role_name]
        if role.get("enabled") is False:
            raise LLMError(f"{role_name} is switched off")
        check_repeats(messages)
        provider = self.config["providers"][role["provider"]]
        local = bool(provider.get("local"))
        headers = {"Content-Type": "application/json"}
        key = ""
        if local:
            if tools:
                raise ValueError("local roles do not use tools")
            body = {"model": role["model"], "messages": messages, "stream": False,
                    "options": {"num_ctx": role["num_ctx"], "num_predict": role["max_output"]}}
        else:
            key = os.environ.get(provider["key_env"], "")
            if not key:
                raise LLMError(f"{provider['key_env']} is not set")
            headers["Authorization"] = f"Bearer {key}"
            body = {"model": role["model"], "messages": messages, "max_tokens": role["max_output"]}
            if role.get("effort"):
                body["reasoning_effort"] = role["effort"]
            if tools:
                body["tools"] = tools
            if "routing" in provider:
                # OpenRouter picks a host for us. The price limit keeps the worst case below
                # true, and one session keeps a conversation on the host that cached it.
                limit = self.config["prices_usd_per_million"][role["model"]]
                body["provider"] = {**provider["routing"], "max_price": {
                    "prompt": limit["input"], "completion": limit["output"]}}
                if role.get("hosts"):  # A model that none of the usual hosts serves.
                    body["provider"]["only"] = role["hosts"]
                first = provider.get("first", {}).get(role["model"])
                if first:  # Some hosts sell spare capacity for less. The others stay as a fallback.
                    # An overloaded first choice sends the whole conversation to a full-price host, so name one that has room.
                    body["provider"]["order"] = first
                body["session_id"] = self.session
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        price = None if local else self.config["prices_usd_per_million"][role["model"]]
        # Three bytes per token is pessimistic for code and English, and assumes no caching.
        worst = 0.0 if local else (
            math.ceil(len(data) / 3) * price["input"] + role["max_output"] * price["output"]) / 1e6
        self.worst = worst

        unclear = 0
        for attempt in range(self.retries + 1):
            request_id = self.ledger.reserve(
                role.get("cap_group", role_name), worst, role.get("cap_usd"), role["max_requests"],
                model=role["model"])
            try:
                reply = self._send(provider["url"], data, headers)
            except urllib.error.HTTPError as error:
                detail = error.read(2000).decode("utf-8", "replace")
                if key:
                    detail = detail.replace(key, "[key]")
                self.ledger.settle(request_id, 0.0, status=error.code)
                if attempt == self.retries or not (error.code == 429 or error.code >= 500):
                    raise LLMError(f"{role['provider']} returned HTTP {error.code}: {detail[:300]}") from None
                self.sleep(self._delay(attempt, error.headers.get("Retry-After")))
                continue
            except (OSError, http.client.HTTPException, ValueError) as error:
                # It may have been billed, so the worst-case cost stays in the ledger,
                # and it is retried once at most.
                unclear += 1
                if attempt == self.retries or unclear > 1:
                    raise LLMError(f"{role['provider']} request failed: {type(error).__name__}") from None
                self.sleep(self._delay(attempt))
                continue
            return self._finish(request_id, reply, local, price, worst)
        raise AssertionError("unreachable")

    def _send(self, url, data, headers):
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with self._open(request, timeout=self.timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError("response too large")
        reply = json.loads(raw)
        if not isinstance(reply, dict):
            raise ValueError("response is not an object")
        return reply

    @staticmethod
    def _delay(attempt, retry_after=None):
        wait = 2.0 ** attempt
        if retry_after and retry_after.isdigit():
            wait = max(wait, int(retry_after))
        return min(wait, 60.0)

    def _finish(self, request_id, reply, local, price, worst):
        if local:
            tokens = (_count(reply.get("prompt_eval_count")) or 0, 0, _count(reply.get("eval_count")) or 0)
            cost, message, reason = 0.0, reply.get("message"), reply.get("done_reason")
        else:
            tokens = read_usage(reply.get("usage"))
            cost = worst if tokens is None else (
                (tokens[0] - tokens[1]) * price["input"] + tokens[1] * price["cached"]
                + tokens[2] * price["output"]) / 1e6
            reported = (reply.get("usage") or {}).get("cost") if tokens else None
            if type(reported) in (int, float) and math.isfinite(reported) and reported >= 0:
                cost = reported  # OpenRouter says what it charged.
            choices = reply.get("choices")
            choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
            message, reason = choice.get("message"), choice.get("finish_reason")
        served = reply.get("model") if isinstance(reply.get("model"), str) else None
        host = reply.get("provider") if isinstance(reply.get("provider"), str) else None
        self.ledger.settle(request_id, cost, status=200, served_model=served, host=host, tokens=tokens)
        if not isinstance(message, dict):
            raise LLMError("the response has no assistant message")
        return {"message": message, "finish_reason": reason, "tokens": tokens, "usd": cost, "model": served}

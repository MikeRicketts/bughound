# Who does what

Decided by the operator on 2026-12-24, and changed later that day. The operator's
Anthropic account has Cyber Verification Program defense access, so Claude Code tried
one real piece of each kind of work it had handed over: reviewing the verdict code, the
hunter's instructions, proof tools, and a vulnerable and fixed practice pair. No safety
check stopped it. It now takes the work below. If a check does stop it, the task goes to
the other agent (currently Kimi, with DeepSeek reviewing). Do not rephrase or cut up a
task to get it past a safety check.

## Claude Code

- Everything in the repo, unless a safety check stops it. That now includes the proof and
  verdict code, `hunt.py`, `prove.py`, `prompts/` and the practice apps in `docker/cases/`.
- Not tried yet, so not certain: the deserialization pair, escalation, and
  `challenge.py`.

### What the operator allows Claude Code to do (2026-12-24)

This is for Claude Code only and overrides the matching rules in `AGENTS.md`. Other agents
still follow those.

- Start hunts itself, using the scripts that load the real keys. Never open or print the key
  file, and always put the fake keys back. Work steadily without asking at each step.
- Download public open-source projects for testing. They run only inside the containers.
- Push to the private GitHub repo when it makes sense, after a scan for private details.
- Have DeepSeek review the proof code.
- There is no fixed spending limit yet. Stay cost efficient: keep the cap per hunt, and stop
  what is not helping.

Still ask first: anything sent to a developer or made public, sudo or a looser safety setup,
and stop to show the operator any bug that looks real.

## The other agent

- **Independent review.** Claude Code should not be the only one to check its own proof
  and verdict code. Use a model that did not write it.
- Any task a safety check stops, listed below in one neutral line.

## Handing work over

- The reviewing agent reports problems and does not edit the code it is reviewing.
- If Claude Code is stopped by a safety check, it does not retry. It adds the task
  below in one neutral line and moves on to other work.
- Both sides follow `AGENTS.md`. One agent edits the repo at a time; commit or
  report unfinished files before switching.

## Next (2026-12-25)

The goal is in Section 1 of `BLUEPRINT-REPO.md`. The gate below is passed. Build one simple,
working version of each missing part, and do not polish one of them at the cost of the rest.

1. Take one project the tool has never seen from code to report. Read all of it with the cheap
   model, search for duplicates, then set it up and prove what holds up.
2. Fix what gets in the way there. Expected: app setup, sign-in and session proofs, trying each
   request as several users with plain code, and a second model that argues against findings.
3. Repeat with another project.

Bug types added on 2026-12-25 with the operator: `extra_fields`, `unsafe_default`, `file_upload`
and `race`, next to `login` and `xss`. A hunt saves them as leads. The second
opinion can then prove them with the kinds in `hunter/confirm.py`: `ended` for logins, `read` and
`write` for extra fields and unsafe defaults, `file_write` for uploads, `markup` for `xss` (no
browser runs it) and `at_once` for `race`.

A later, separate mode could look for memory bugs in C programs: build with a memory checker,
feed it odd input, and let the checker decide. Not part of the web hunter, and not started.

## Order of work until the gate (finished)

Agreed with the operator on 2026-12-24. The foundation is far ahead of the hunter, so
no more infrastructure is added until the hunter has found and proved known bugs. This
order replaces the milestone order in `BLUEPRINT-REPO.md` where they differ.

| Step | Work | Who |
|---|---|---|
| 1 | File tools and the general hunt loop | Claude Code |
| 2 | The simplest hunter that works: instructions, ranking, proof tools | Claude Code; first version written |
| 3 | Review the proof-checking code from scratch | Done by Claude Code, which did not write it |
| 3b | Let proofs express the requests real apps need (list below) | Claude Code, unless a safety check stops it |
| 4 | Prove the known bug in `real-a` | Claude Code; done |
| 5 | Done: the operator kept `mr` in the Docker group, under the rules in `setup/README.md` | - |
| 6 | Build the other four known-bug apps and all five fixed versions | Claude Code, once the operator approves the downloads |
| 7 | Run the hunter on all five known bugs and score it | Claude Code runs it; the operator checks each finding |
| 8 | One small real project that accepts security reports | Operator chooses and reports |

**Gate after step 7:** the hunter must find and prove at least 2 of the 5 known bugs,
with no false finding marked `REPRODUCED`. If it does not, fix that before step 8.

**After the gate, not before:** the deserialization pair, `challenge.py`, and local
models. SQL injection moved up, because one of the five known bugs is that type.

## Waiting for the other agent

1. **Check Claude Code's proof work.** Read the commits "Judge silence from the app's
   responses", "Add the first hunter" and "Prove bugs that take several requests or change
   another user's data", with a model that did not write them. Can a bug
   that is not real be marked `REPRODUCED`? Can a real one end up as a `LEAD` for the
   wrong reason? Report file and line numbers. Start a new chat and keep it short.

### What proofs cannot express yet (step 3b)

Found on 2026-12-24 by running ordinary requests through `validate_bundle`. Each one
made a real bug end up as a `LEAD`.

- [x] A value with slashes in the URL path. `{payload}` sends them encoded (`%2F`);
      `{payload_path}` keeps them, for routes that take a full address. `real-a` needs this.
      `{payload_path}` works in single requests only, not in sequences.
- [x] Short IDs. In single requests, a payload under 8 bytes may be part of a longer word
      (`2` with `/api/v2/`), but not a whole value or path segment elsewhere.
- [x] PUT, PATCH and DELETE, and numbers in JSON (`{"$payload": "number"}`).
- [x] Other final statuses, from 200 to 599 except 502, which the witness sends when the
      app is down. Both requests must get the declared status, unless the operator sets
      `control_status` in the case. The agent cannot set that.
- [x] Up to 64 response headers, repeats included, and cookies the parser does not know.
      Login proofs keep the old strict limits.
- [ ] Logins on real apps. `auth_proof.py` accepts only the practice app's shape: three
      steps, fixed plain-text replies and a form field called `object_id`. Design this
      against a real app that needs it.
- [x] Short IDs in sequences. A payload under 8 bytes is not searched for in the other
      requests; every request must still match the frozen list exactly.
- [x] A secret that comes back in a later request than the payload's.
- [x] Changes to another user's data (`data_change`).
- [ ] File uploads, and using a value from one reply in a later request. New records get the
      same number in every fresh app, so a fixed number often works instead.

One rule until logins work: an access-check case without an `auth` block lets the agent
choose the `Authorization` and `Cookie` headers. It could use an administrator account,
which may read everything legitimately. Never register a real app's access-check case
without `auth`.

### What you can already use

| Need | Use |
|---|---|
| Call a model | `llm.Client(run/"cost.jsonl").chat(role, messages, tools)`. Stop the run on `BudgetError`; never catch it and retry. Add the returned `message` to the conversation unchanged. |
| Run the agent | `loop.run(client, "hunt", opening_messages, tools, folder)`. It handles limits, tool calls, trimming, the transcript and resuming, and returns the summary it saves in `run.json`. Only `finished: true` is a complete run. |
| Add a tool | `tools.Tool(name, description, function, properties, required)`. Arguments are checked before your function runs. Return text; raise `ToolError` for a problem the model can fix. Results are marked as untrusted and capped for you. |
| Source to read | `snapshot.json` and `source/` from `cli.py snapshot`. Search skips `excluded_from_search`; opening by name still works. |
| Where to start | `map.json` from `cli.py map`. Fill in `rank`; never drop an entry. |
| Reports | Save `findings.json` in the run folder, then `cli.py report RUN --about about.json`; one file per bug in `bugs/` |
| Benchmark | Save `result.json` per run, then `cli.py score` |

**App logs.** The manager accepts `{"action": "logs", "case_id": "..."}` from the
verifier and returns `{"log", "truncated", "app_running"}`: the last 16 KB the app
printed, also after a crash. This round's planted secret and passwords are replaced
with `[redacted]`, but only as plain or URL-encoded text, so treat the log as
untrusted. It answers `CASE_NOT_ACTIVE` for any case but the current one and
`FINAL_IN_PROGRESS` once a final proof has run. The manager cannot know that a final
is about to start, so the verifier must refuse `read_logs` from the moment a final
check begins. The verifier passes this on as
`/logs` and refuses while a proof runs; the hunter's tool is `read_logs`.

`findings.json` is `{"target": {"repo", "commit", "versions"}, "findings": [...]}`.
Each finding has the Section 3.4 fields, plus:

- `state`: `REPRODUCED` or `LEAD`, copied from the verifier, never from a model
- `proof_sha256`: required when reproduced
- `reason`, `missing`, `confidence`, `escalated`: for leads
- `model`, `steps`, `fix`, `objections`: optional

`result.json` needs `case`, `bug_type`, `vulnerable_reproduced`,
`fixed_reproduced`, `human_same_bug` (null until a person checks), `other_real`,
`false_alarms`, `usd`, `minutes` and `miss_reason`.

### Keep the cost down

- Restart OpenCode first, so the tool-loop guard loads.
- Use a new chat for each numbered task and keep it under about 150,000 tokens.
- Start long tests once in the background, then end your turn.

## Waiting for Claude Code

- [x] Record the full-suite result for the `real-a` work.
- [x] `llm.py`: model client with a cost ledger, spending caps and repeat detection.
- [x] `snapshot.py`, `cli.py`, and the route listing in `map.py`.
- [x] `report.py` and `score.py`.
- [x] A front-page README.
- [x] Test the general app builder on real containers: a Flask app (pip), a TypeScript
      app with a build step (npm) and `real-a` (Yarn).
- [x] A `logs` action in the manager, for the hunter's `read_logs` tool (see below).
- [x] A way to give the agent container real API keys without saving them in the repo:
      `setup/use-real-keys.sh`, run by the operator only.
- [x] Record the full-suite result for the app logs, API keys and app builder.
- [x] `tools.py`: list, read and search files, refusing any path outside the snapshot.
- [x] `loop.py`: the general conversation loop, tested with a scripted model.
- [x] Review the proof-checking code and fix what it found (step 3).
- [x] First version of the hunter: `prompts/hunt.md`, `hunt.py` and `prove.py`. Tested with a
      scripted model and a local stand-in for the verifier. Its generated scripts also work
      on real containers. Not run with a real model yet.
- [x] Finish step 2: the `read_logs` tool and the `hunt` command (`setup/hunt.sh`).
- [ ] Ranking the map with a cheap model. Small apps do not need it.
- [x] Register the SQL injection practice pair and write its container test
      (`tests/25_sql_injection_proof.sh`).
- [x] Build the SQL injection pair and pass that test on real containers.
- [x] Widen the proof format for real apps (step 3b), except logins and uploads.
- [x] Prove the known bug in `real-a` (step 4). The attack stays in the uncommitted `runs/`.
- [x] Put the hunter and its tools in the agent image.
- [x] First hunt with a real model, on `real-a`. The operator loads the keys.
- [x] Hunt both versions of `real-a` to `real-d`: four known bugs proved, no false
      `REPRODUCED`. The gate is passed.
- [x] Docker access for `mr`: kept, with new rules (operator decision, 2026-12-24).
- [ ] Build the last known-bug app (code execution). Its name stays out of this repo.
- [ ] Run and score the five known bugs (4 of 5 done, all proved).
- [x] Several requests per proof, data changes, and hunts of one area (2026-12-24).
- [x] Try the one-area hunter with a real model on an app whose bugs are known: 1 of 2 proved.
- [x] Add a second pass that asks whether the attacker can meet an access rule's conditions.
- [x] Try the second pass with a real model, then hunt the newer version of the same app (`real-f`).
- [x] Make the hunter write down suspicions first, and send in a fresh hunter instead of stopping.
- [x] Let a proof edit a record: an ID in the path together with a fixed body.
- [ ] Try both on a known-bug app the hunter was not tuned on.
- [ ] After the gate only: model downloads for the local models; see `setup/README.md`.

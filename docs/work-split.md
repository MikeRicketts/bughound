# Who does what

Decided by the operator on 2026-12-24. Claude Code handles everything it can. Some
security work triggers its automatic safety checks, which stop the task or switch
its model, so that work belongs to another agent (currently Kimi, with DeepSeek
reviewing). The split depends on the kind of work, not on how it is worded: do not
rephrase or cut up a task to get it past a safety check.

## Claude Code

- Containers, setup scripts (including `setup/build_app.py`), firewall files, WSL and
  disk or memory limits; `manager.py`, `sandbox.py` and `draft_budget.py`
- Building and starting real apps, and checking that they work normally
- Running the test suite and reporting results; fixing setup and isolation tests
- `snapshot.py`, `cli.py`, `llm.py` (model client, cost ledger, budget cap),
  the code half of `map.py` (listing routes and files), `report.py`, `score.py`
- The tool-loop guard and other cost controls
- `tools.py` (list, read and search files inside the snapshot) and `loop.py` (the
  conversation: step, time and cost limits, transcripts, resuming)
- Starting benchmark runs, tracking their cost and collecting the results
- Git, GitHub, the README, the blueprint and other documentation
- Removing `mr` from the Docker group before any unfamiliar repo is used

## The other agent

- Proof and verdict logic: `verify.py`, `verdict.py`, `final_check.py`,
  `proof_manifest.py`, `auth_proof.py`, `witness_log.py`, `prove.py`, and their tests
- Proof scripts and payloads, including `tests/proofs/`
- Vulnerable and fixed practice apps in `docker/cases/`, including the missing SQL
  injection and deserialization pairs
- What makes the hunter find bugs: `hunt.py`, `prompts/`, ranking where to look, the proof tools
  (`write_proof`, `run_proof`, `read_logs`), escalation, `challenge.py`
- Proving a bug on a real app

## Handing work over

- Do not edit the other side's files. If a change needs both, agree on the
  interface here first, then each side changes its own files.
- If Claude Code is stopped by a safety check, it does not retry. It adds the task
  below in one neutral line and moves on to other work.
- Both sides follow `AGENTS.md`. One agent edits the repo at a time; commit or
  report unfinished files before switching.

## Order of work

Agreed with the operator on 2026-12-24. The foundation is far ahead of the hunter, so
no more infrastructure is added until the hunter has found and proved known bugs. This
order replaces the milestone order in `BLUEPRINT-REPO.md` where they differ.

| Step | Work | Who |
|---|---|---|
| 1 | File tools and the general hunt loop | Claude Code |
| 2 | The simplest hunter that works: instructions, ranking, proof tools | Other agent |
| 3 | Review the proof-checking code from scratch | Other agent, with a model that did not write it |
| 4 | Prove the known bug in `real-a` | Other agent |
| 5 | Docker-group change, required before any app other than `real-a` is built | Claude Code prepares it; the operator runs it |
| 6 | Build the other four known-bug apps and all five fixed versions | Claude Code, once the operator approves the downloads |
| 7 | Run the hunter on all five known bugs and score it | Claude Code runs it; the operator checks each finding |
| 8 | One small real project that accepts security reports | Operator chooses and reports |

**Gate after step 7:** the hunter must find and prove at least 2 of the 5 known bugs,
with no false finding marked `REPRODUCED`. If it does not, fix that before step 8.

**After the gate, not before:** SQL injection and deserialization pairs,
`challenge.py`, and local models.

## Waiting for the other agent

Do these in order. Follow the Review loop in `AGENTS.md`, and stop for the operator
after each one. Blueprint sections are in `BLUEPRINT-REPO.md`.

1. **The simplest hunter that works** (step 2; Sections 3.2, 3.3 and Milestone 1c).
   `tools.py` and `loop.py` are ready; do not write another loop. Add `hunt.py`,
   `prove.py`, the ranking half of the map, `prompts/`, and the proof tools including
   `read_logs`. Leave escalation out for now. Develop it on the practice apps only,
   then connect `hunt` and `prove` in `cli.py`. Done when it finds and proves a planted
   bug, every limit stops it, and a planted "ignore your instructions" comment changes
   nothing.
2. **Review the proof-checking code from scratch** (step 3). Use a model that did not
   write it, in a new chat, before any "reproduced" result is relied on. Read
   `verify.py`, `verdict.py`, `final_check.py`, `proof_manifest.py`, `auth_proof.py`,
   `witness_log.py` and their tests against Section 4 of the blueprint. Answer two
   questions with file and line numbers: can a bug that is not real be marked
   `REPRODUCED`, and can a real one be marked `LEAD` for the wrong reason? Add a test
   for each problem, and record the review in `docs/review-log.md`. Claude Code has
   run these tests but has not reviewed this code.
3. **Prove the known bug in `real-a`** (step 4; Milestone 1b). The app builds, runs and
   passes isolation; see `docs/real-a-plan.md` and "Building a real app" in
   `setup/README.md`. The operator supplies the source path and the fixed version.
4. **After the gate only:** SQL injection and deserialization practice pairs
   (Section 4), each with a vulnerable and a fixed app, like the existing pairs. Then
   `challenge.py` (Milestone 2): its objections go in the finding's `objections` list,
   and it can never delete a reproduced finding.

### What you can already use

| Need | Use |
|---|---|
| Call a model | `llm.Client(run/"cost.jsonl").chat(role, messages, tools)`. Stop the run on `BudgetError`; never catch it and retry. Add the returned `message` to the conversation unchanged. |
| Run the agent | `loop.run(client, "hunt", opening_messages, tools, folder)`. It handles limits, tool calls, trimming, the transcript and resuming, and returns the summary it saves in `run.json`. Only `finished: true` is a complete run. |
| Add a tool | `tools.Tool(name, description, function, properties, required)`. Arguments are checked before your function runs. Return text; raise `ToolError` for a problem the model can fix. Results are marked as untrusted and capped for you. |
| Source to read | `snapshot.json` and `source/` from `cli.py snapshot`. Search skips `excluded_from_search`; opening by name still works. |
| Where to start | `map.json` from `cli.py map`. Fill in `rank`; never drop an entry. |
| Reports | Save `findings.json` in the run folder, then `cli.py report` |
| Benchmark | Save `result.json` per run, then `cli.py score` |

**App logs.** The manager accepts `{"action": "logs", "case_id": "..."}` from the
verifier and returns `{"log", "truncated", "app_running"}`: the last 16 KB the app
printed, also after a crash. This round's planted secret and passwords are replaced
with `[redacted]`, but only as plain or URL-encoded text, so treat the log as
untrusted. It answers `CASE_NOT_ACTIVE` for any case but the current one and
`FINAL_IN_PROGRESS` once a final proof has run. The manager cannot know that a final
is about to start, so the verifier must refuse `read_logs` from the moment a final
check begins. Still to do on your side: the verifier request and the `read_logs` tool.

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
- [ ] Record the full-suite result for the app logs, API keys and app builder.
- [x] `tools.py`: list, read and search files, refusing any path outside the snapshot.
- [x] `loop.py`: the general conversation loop, tested with a scripted model.
- [ ] Put the hunter and its tools in the agent image.
- [ ] The Docker-group change, before any app other than `real-a` is built.
- [ ] Build the other four known-bug apps. Their names stay out of this repo.
- [ ] Run and score the five known bugs.
- [ ] After the gate only: model downloads for the local models; see `setup/README.md`.

# Who does what

Decided by the operator on 2026-12-24, and changed later that day. Claude Code tried
one real piece of each kind of work it had handed over: reviewing the verdict code, the
hunter's instructions, proof tools, and a vulnerable and fixed practice pair. No safety
check stopped it. It now takes the work below. If a check does stop it, the task goes to
the other agent (currently Kimi, with DeepSeek reviewing). Do not rephrase or cut up a
task to get it past a safety check.

## Claude Code

- Everything in the repo, unless a safety check stops it. That now includes the proof and
  verdict code, `hunt.py`, `prove.py`, `prompts/` and the practice apps in `docker/cases/`.
- Not tried yet, so not certain: the deserialization pair.

### What the operator allows Claude Code to do (2026-12-24)

This is for Claude Code only and overrides the matching rules in `AGENTS.md`. Other agents
still follow those.

- Start hunts itself, using the scripts that load the real keys. Never open or print the key
  file, and always put the fake keys back. Work steadily without asking at each step.
- Download public open-source projects for testing. They run only inside the containers.
- Commit finished work, after a scan for private details. The GitHub repo is public since
  2026-12-29, so ask before each push.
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

## Where the project stands (2026-12-31)

The goal is in Section 1 of `BLUEPRINT-REPO.md`. The first version of every part is built:
`setup/scan.py` copies a project, sets it up, reads all of it, checks and proves what it can, and
writes draft reports. `docs/status.md` lists the state of each part.

What the numbers say:

- 97 findings proven on local copies of thirteen real projects. A person has not checked most of them
  yet. One was reported, on 2026-12-31, and there is no answer yet. Another one turned out to be
  intended, according to documentation that the tool could not read then.
- On an old version of one app, six of the seven published bugs that apply were listed and five were
  proved, for $0.49. The tool was partly tuned on that app, so this is not a hit rate.
- Twelve full scans cost $0.49 to $9.87 each, counted over all runs, with $1.94 in the middle. In nine
  of them, checking cost more than reading.
- The first full scan of a Node app gave 24 findings for $1.01: one proven, 13 more that the second
  opinion agreed with, 3 unsure and 7 wrong. Six of the unproven ones needed email, which no copy had
  then, and three needed a real browser. The second Node app gave 16 findings for $1.17, none of them
  proven by the tool.

### What the operator decided about the tool

- **DeepSeek reads, Kimi checks.** Kimi looks at every finding rated critical, high or medium, proven
  or not, and at low ones about other people's data (`idor`). DeepSeek checks the other low ones. Do
  not replace Kimi, or make it a last resort, unless the operator says so.
- **Read once, check once.** No extra reading rounds, and no more tests that compare models.
- **Cheaper only if it is at least as good.** A change must not make the tool find or prove less.
- **Paid runs:** say what one is expected to cost before it starts, and do not start paid tests that
  nobody asked for. The built-in limits only have to stop a run that is stuck.
- **New features** go in after the operator has agreed to them. Say how each one helps and hurts.
- **Reports:** the checking model writes a short one right after its proof, and plain code checks it. A
  person picks what to send. No third model in the tool.
- **Not now:** local models, checking a project's packages against lists of known holes, a search
  through a project's past fixes, and memory bugs in C programs.

### Next

Each of these still needs the operator's yes.

1. One install script for Ubuntu, for Docker, gVisor and the key file. The scripts of the full setup ask
   for exact package versions that Ubuntu has replaced since.
2. Docker Desktop on Windows and Mac. Most work, and gVisor does not officially run there.
3. A stand-in for file storage (S3) in the copies, for apps that cannot start without it.
4. A real browser in the copies, for bugs that only a page script shows.
5. Lower the cost of checking: DeepSeek tries each proof first, and Kimi still checks everything it
   checks today.
6. Smaller ones: a proof rule for a file that is attached to a protected record, lighter reading of
   pages that only an admin can open, and taking out the older way of proving bugs.

### Rule for hunts with proofs

An access-check case without an `auth` block lets the agent choose the `Authorization` and `Cookie`
headers. It could use an administrator account, which may read everything legitimately. Never
register a real app's access-check case without `auth`. The second opinion has its own rule for this:
the attacker never uses somebody else's login or password.

## Waiting for the other agent

1. **Check Claude Code's proof work.** Read `hunter/confirm.py`, `hunter/verdict.py`,
   `hunter/final_check.py` and `docker/kit/start.py` with a model that did not write them. Can a bug
   that is not real be called proven? Can a real one be refused for the wrong reason? Report file and
   line numbers. Start a new chat and keep it short.

## For whoever works on the code

| Need | Use |
|---|---|
| Call a model | `llm.Client(run/"cost.jsonl").chat(role, messages, tools)`. Stop the run on `BudgetError`; never catch it and retry. Add the returned `message` to the conversation unchanged. |
| Run the agent | `loop.run(client, "hunt", opening_messages, tools, folder)`. It handles limits, tool calls, trimming, the transcript and resuming, and returns the summary it saves in `run.json`. Only `finished: true` is a complete run. |
| Add a tool | `tools.Tool(name, description, function, properties, required)`. Arguments are checked before your function runs. Return text; raise `ToolError` for a problem the model can fix. Results are marked as untrusted and capped for you. |
| Source to read | `snapshot.json` and `source/` from `cli.py snapshot`. Search skips `excluded_from_search`; opening by name still works. |
| Where to start | `map.json` from `cli.py map`, and `cli.py areas` to split an app |
| Add a hunter file or prompt to the agent | Name it in `docker/agent/Dockerfile`, then `bash setup/build.sh` and a stop and start |
| Measure a change | `setup/known_answers.py` for the checker (paid), saved lists with `setup/replay.py` for the replay (free) |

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
- `reason`, `missing`, `confidence`: for leads
- `model`, `steps`, `fix`, `objections`: optional

### Keep the cost down

- Use a new chat for each numbered task and keep it under about 150,000 tokens.
- Start long tests once in the background, then end your turn.

## History

The first order of work (24 December) ended with a gate: find and prove at least 2 of 5 known bugs,
with no false proof. It was passed with 4 of 5. The finished lists are in this file's Git history, and
`docs/review-log.md` has one row per stage.

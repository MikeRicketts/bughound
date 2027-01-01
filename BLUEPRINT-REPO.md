# Bughound, a Repo-First AI Bug Hunter: Blueprint

**Status:** draft 8, brought in line with what is built on 2026-12-31. An earlier, larger design is not in this repo.
**[VERIFY]** marks a fact to check before relying on it.

**Current status:** One command takes a Python or Node web app from its GitHub address to a ranked list
and draft reports. It has proven 97 findings on local copies of thirteen real projects, and a few of
them overlap. A person still has to check most of them. One has been reported, on 2026-12-31, and no
developer has confirmed one yet. Two Node apps have had a full scan so far: 40 findings, one of them proven, for $2.19.
Nobody knows yet how many bugs the tool misses. `docs/work-split.md` has the next steps, and `docs/review-log.md` the test results.

## 1. Goal

Point the tool at an open-source web app. An AI agent looks for vulnerabilities, proves each one against a local copy, and drafts a report for a human to check and send.

Success means that it works on projects it has not seen before:

1. **Find:** read the whole project, not only files a person picked.
2. **Prove:** show each bug on a private local copy. What cannot be shown is called unproven.
3. **Report:** say what is wrong, how to see it, why it matters and how to fix it, so that a person only makes light edits.
4. **Stay practical:** cheap, safe and mostly hands-off.

One question decides whether work is worth doing: does it help the tool find, prove or report
real bugs in a project it has not seen? A better score on apps we already know is not the goal.

### Scope

| In | Out |
|---|---|
| Public repos that we can run locally. To report a bug, the project needs a private way to receive it | Live websites and any third-party server |
| Web apps and APIs in Python or JavaScript/TypeScript | Libraries, mobile apps, native code |
| The bug types in Section 4 | Reflected XSS (needs a browser to prove), DoS by sending many requests (one small request that hangs the server is in), dependency CVEs, missing headers, best-practice advice |
| Draft reports | Automatic submission |

## 2. How it works

```text
repo @ pinned commit
      |
      v
  SNAPSHOT   copy the source, strip git history                    code
      |
      v
  MAP        list entry points, split the app into areas           code
      |
      +---> SET UP   start the app with practice accounts          DeepSeek, checked by code
      |        |
      |        v
      |     REPLAY   every ordinary request again, as another      DeepSeek writes the list,
      |        |     user and as a visitor                         code does the rest
      v        |
  READ       one area at a time, all bug types, and a second       DeepSeek
      |      look at what was dismissed, if asked for
      v        |
  COMPARE    places that do the same job                           DeepSeek
      |        |
      v        v
  COMBINE    one ranked list, public reports marked,               code, DeepSeek for repeats
      |      repeats folded
      v
  CHOOSE     which findings are worth the price of a check         a person
      |
      v
  CHECK      argue against each finding and write a test for it    Kimi (DeepSeek for the low ones)
      |
      v
  CONFIRM    that test, on two fresh copies with new secrets       code
      |
      v
  REPORT     draft and script for a person                         code
```

DeepSeek reads everything, because it found about as much per try as Kimi for a fifth of the cost. Kimi checks every finding rated critical, high or medium, whether it was proven or not. DeepSeek checks the low ones. On ten bugs with known answers Kimi proved nine or ten in each of four runs, and DeepSeek seven in one.

The older way still works by hand: a hunt in which Kimi looks for bugs in one area and proves them itself through the verifier (`setup/hunt.sh`). It proved the four known bugs in Milestone 1. A scan does not use it, because reading first and checking later covers a whole project for less.

### Rules

1. **Code decides what is proven.** The decision is made outside the agent's container: by `hunter/confirm.py` in a scan, and by the verifier container in a hunt with proofs. A model's opinion never counts as proof.
2. **Attack only the local copy.** Everything runs in containers, and target code cannot reach the internet, Windows, WSL or the local network.
3. **Repo content is untrusted.** Its text may try to instruct the model, and its code may be malicious.
4. **Nothing disappears silently.** Every finding ends as proven, or stays on the list with the reason why not.
5. **Every run has a cost cap.** Reaching it stops the run and saves what was found.
6. **A human submits.** Always.

## 3. Components

One Python package, standard library first, no agent framework.

In `hunter/`:

| Module | Job |
|---|---|
| `cli.py` | Commands, such as `snapshot`, `map`, `areas`, `hunt`, `challenge`, `combine`, `report` and `cost` |
| `snapshot.py` | Make a clean copy at one commit |
| `map.py`, `coverage.py` | Find entry points, split an app into areas, and check that an area was covered |
| `calls.py`, `slow.py` | Which Python function uses which, and text patterns that can hang the server. Plain code, no model |
| `tools.py`, `loop.py`, `llm.py` | The read-only file tools, the agent conversation, and the model client with its spending caps |
| `hunt.py` | One hunt or reading of one area, with the second look at what was dismissed, if asked for |
| `compare.py` | Compare the places that do the same job |
| `prepare.py`, `listing.py` | How to start an app with practice accounts, and one ordinary request for every address |
| `routes.py` | The whole addresses of a Node app, put together from several files by plain code |
| `combine.py`, `group.py` | One ranked list, public reports marked, findings that one fix would solve folded together |
| `challenge.py`, `confirm.py` | The second opinion, and the plain code that decides whether its test proves the bug |
| `report.py` | Reports from saved results |
| `manager.py`, `verify.py`, `sandbox.py`, `prove.py`, `verdict.py`, `final_check.py` and others | The manager and verifier containers, and the hunter's client for them |

`bughound` is the command for a person: `scan`, `show` and `try`. In `setup/`: `scan.py` runs all stages. `auto_setup.py`, `build_app.py`, `replay.py`, `second_opinion.py`, `drafts.py` and `overview.py` are the stages, and each can run by itself. `poc.py` writes the short script of a draft, `viewer.py` shows every finding next to its code in a browser, and `try_bug.py` shows a proven bug to a person on a fresh copy. `known_answers.py` measures the second opinion on findings with known answers.

### 3.1 Snapshot

- Record the repo URL and full commit hash.
- Remove `.git`. For benchmark cases, also remove changelogs and security advisories that could reveal the answer.
- Leave tests, vendored code, build output and examples out of the search index. The agent can still open them by name, and the report lists what was excluded.

### 3.2 Agent tools

| Tool | Does | Limits |
|---|---|---|
| `list_files` | List a folder | Snapshot only |
| `search` | Regex search | Capped results |
| `read_file` | Read a line range | Capped length |
| `outline` | List the functions, classes and top-level names of a Python file | Snapshot only |
| `read_function` | Open Python functions by name, with what they lead to, what uses them, and what else uses the same saved data | Up to 8 at once, capped length |
| `run_proof` | Send a proof script to the verifier, which runs it against a fresh app and returns its output | 60s each; 15 attempts per hypothesis ID and 40 per hunter, so renaming a hypothesis cannot reset the budget |
| `read_logs` | Read the app container's stdout and stderr for the last attempt, redacted and size-capped | So failed proofs are not debugged blind |
| `record_finding` | Save a finding, proven or not | Must match the schema |
| `note_suspicion`, `settle_suspicion`, `close_entry` | Write down a doubt, settle it with a reason, and close an entry point | An area is not finished until all are settled |
| `try_requests`, `prove`, `judge` | For the second opinion: send requests to a throwaway copy, have code decide on a proof, and give a verdict | The copy has no network; proofs run outside the agent's container |

The agent sends `run_proof` a script and payload as text. These are drafts: the agent can revise them freely, and their results never count as proof. When it calls `record_finding`, the verifier stores and hashes the script and payload, and the final check runs only that frozen copy. Scripts are size-capped.

- The agent has no shell, no web access and no tool that writes to the source.
- File tools resolve paths and refuse anything outside the snapshot, including through symlinks.
- Tool output is wrapped as untrusted data. That lowers the risk of prompt injection; the tool limits are what contain it.

### 3.3 Reading, checking and proving

**Map.** Code lists likely entry points: routes, uploads, webhooks, background jobs. It splits the app into areas of about 12 entry points; small neighbours are read together. There is no ranking by a local model: every area is read, so an order would change little.

**Reading (DeepSeek).** One conversation per area, for all bug types in Section 4, without a running app. The reader gets the map and the file list. It is told to:

1. Follow outside input across files until it reaches something dangerous or is made safe.
2. For access checks, compare similar routes and look for the one missing a check the others have.
3. Write suspicions down first, then settle each one with the line that stops it, or save it as a finding.
4. Record every separate bug. Finding nothing is an acceptable result.

A second conversation then gets everything the first one dismissed and follows each one to the last line that uses the value. In our practice test this brought back three of four bugs that had been seen and wrongly dismissed.

**Comparing (DeepSeek).** Each reader sees one part, so one more conversation gets all entry points with the lines that protect them, and names places that do the same job in different ways.

**Replay (code).** On a running copy, two users go through every ordinary request with their own records. Then the other user and a visitor repeat them. What stands out, and shows again on a fresh copy, becomes a finding. See `setup/README.md`.

**Checking (Kimi, and DeepSeek for most low findings).** The second opinion tries to show that each finding is wrong, with a test on a throwaway copy or the exact line that stops it. If the finding holds, it writes a test that would prove it, and code runs that test on two fresh copies. It cannot delete a finding or undo a proof.

**Not built:** a separate escalation step for promising findings. The second opinion does that job.

### 3.4 Finding format

```json
{
  "id": "f_001",
  "type": "path_traversal",
  "title": "Attachment download reads files outside the upload folder",
  "entry_point": "GET /attachments",
  "attacker_needs": "any logged-in user",
  "trace": [{"file": "app/files.py", "line": 88, "code": "return send_file(path)"}],
  "impact": "Reads any file the app can read",
  "proof_script": "f_001/proof.py",
  "payload": "the input value, kept separate from the script"
}
```

Code checks that each cited file and line exists and matches `code`. A bad citation goes back to the agent once, then the finding becomes a lead. `proof_script` names the frozen copy the verifier stored, not a file the agent can still edit. `payload` is passed to the script as an input and frozen with it, so the verifier can swap in the control value.

### 3.5 Containers

Nothing runs directly on Windows or directly in WSL except Docker itself.

```text
Windows 11
 +-- WSL2, dedicated "bughunter" distro (no Windows drives, no Windows programs)
      +-- Docker Engine
           |
           |  TRUSTED (our code)
           |   agent     model calls, file tools, cost cap       holds the API key
           |   egress    lets the agent reach model APIs only
           |   manager   starts and resets target containers     holds Docker access
           |   verifier  freezes scripts, plants secrets, judges  no model, no keys
           |
           |  UNTRUSTED (target code), one set per hunter
           |   app       the target and its database
           |   probe     the proof script
           |   canary    logs incoming requests
           |
           |  SHORT-LIVED
               fetch     clones one repo
               builder   builds one app image
```

| Container | Can reach | Never has |
|---|---|---|
| **agent** | egress, verifier | Docker access, direct internet |
| **egress** | OpenRouter, the only address in its allowlist | API keys, target code |
| **manager** | Docker, verifier | API keys, internet |
| **verifier** | manager, agent | A model, API keys, internet, the agent's influence |
| **app** | canary | Keys, internet, Docker access |
| **probe** | The app's web port | Keys, internet, Docker access |
| **canary** | Nothing | Anything sensitive |
| **fetch**, **builder** | Public internet, not the local network | Keys |

That is the full setup, with our own firewall. On a computer that only has Docker, `bughound scan` starts three containers instead (`docker/simple.yaml`): the agent, egress, and a second egress for downloads that only knows the official package sites. A scan needs no more, because it runs each copy of an app in a container of its own without any network.

**Why the manager is separate.** Access to Docker is effectively root on the distro. The agent reads hostile text and holds the API keys, so it must not have Docker access too. The manager accepts only fixed requests: `start`, `run_proof`, `check`, `reset` and `stop`, each for an approved case ID, and only from the verifier. `check` returns raw facts, such as whether a file exists or what the canary logged; the verifier judges them. The manager never accepts image names, mounts, flags or commands.

**Why the verifier is separate too.** The agent reads hostile text and holds the API keys, so it must not be able to influence the verdict. The verifier runs no model. It freezes the submitted script, generates the secrets and nonces *after* freezing, runs the script against a read-only fresh app, and decides the outcome. The agent receives that outcome; it never casts a vote in it.

**Target container settings.** Non-root, all capabilities dropped, `no-new-privileges`, read-only filesystem with a small temporary folder where the app allows it, and limits on CPU, memory, processes and time. No host folders and no published ports. Record any exception an app needs. These containers run under gVisor where it is installed, and with the full setup never without it. Copies of real apps get 512 MB, 2 processor cores and 128 processes.

**Building is the riskiest step**, because install scripts from the target could run with internet access. `setup/build_app.py` separates the two: packages are downloaded with scripts turned off, and any code the build needs runs afterwards with no network. The target's own Dockerfile is never used, no step has secrets, and the firewall blocks the local network and Windows. Where there is no firewall, downloads go through the proxy for package sites.

### 3.6 WSL2 setup

Only for the full setup. To scan, Linux with Docker is enough; see `setup/README.md`.

Use a **new distro**, not the existing Ubuntu one, and install Docker Engine inside it rather than using Docker Desktop. By default WSL can read every Windows drive and start Windows programs, so both are turned off.

`/etc/wsl.conf` inside the new distro:

```ini
[boot]
systemd=true
[automount]
enabled=false
[interop]
enabled=false
appendWindowsPath=false
```

`C:\Users\<you>\.wslconfig` on Windows, which **applies to every WSL2 distro**:

```ini
[wsl2]
memory=40GB
networkingMode=nat
```

- **Memory:** WSL gets half of the PC's 63 GB by default. 40 GB leaves room for three app copies and still leaves Windows about 23 GB.
- **Files:** the project lives inside the distro, not on `E:`. Windows can still open it through `\\wsl.localhost\bughunter`.
- **GPU:** none is needed, and no container gets one.
- **Firewall:** a Docker `--internal` network can still reach services on its host, so it is not enough alone. Add rules that block target and builder containers from the distro itself, Windows and private address ranges. Container-to-host traffic needs its own rules, separate from Docker's forwarding rules.

**How safe this is.** It protects well against a malicious install script, a compromised app or a hijacked agent. It is not a perfect wall: containers share the WSL kernel, and WSL distros run inside one shared virtual machine. An attacker with a kernel exploit could reach your other distros, and from there possibly Windows files. That is reasonable for known open-source projects. For anything you suspect is deliberately malicious, use a separate machine or a full virtual machine.

## 4. What counts as proof

Code plants a random secret or watches for a side effect. The proof script does not control the check.

| Bug type | Code sets up | Reproduced when |
|---|---|---|
| Missing access check, IDOR | A secret in user A's private data; the script gets only user B's login, or none | The secret appears in the probe's output |
| Path traversal | A secret file outside the folders the app should serve | The secret appears in the probe's output |
| SSRF | A canary the probe cannot reach | The canary logs the run's random token |
| SQL injection | A secret planted in a row or table the route should never return | The secret appears in the probe's output |
| Command injection | A random file name the script must cause the app to create | That file exists in the app container |
| Unsafe deserialization | Same as command injection | Same as command injection |
| Changing someone else's data | A fixed program that hashes everything user A owns; the script gets only user B's login, or none | The hash differs afterwards |

The table above is for hunts with proofs. A scan uses `hunter/confirm.py`, which knows fourteen kinds. Each needs a fair comparison: a login that works, and a request that the app does refuse or answer normally.

| Kind | Proven when, on two fresh copies |
|---|---|
| `read` | the attacker sees a random mark in somebody else's private data |
| `ended` | a login or a share that should have ended still works. After a plain sign-out, that is the very login that signed out |
| `write` | the attacker changes or adds something that others see |
| `removed` | the attacker deletes something of somebody else, after the app refused them the normal way. On a third copy, without the attack, it stays |
| `other_site` | another website changes something through the browser of a signed-in person, with only the cookies that a browser would send along. On a third copy, without the login, nothing changes |
| `markup` | the attacker's markup becomes a live tag on somebody else's page (no browser runs it) |
| `redirect` | a link of this site sends people to another site |
| `file_read`, `file_write` | the server gives out a secret file, or writes one where the attacker chose |
| `server_runs` | the server works out what the attacker sent: commands, templates, unsafe loading |
| `server_opens` | the server opens an address that only it can reach |
| `busy` | one small request keeps the server busy for 5 seconds or more |
| `at_once` | requests sent at the same moment get past a limit that holds one by one |
| `default_key` | a stranger signs a login token (JWT) with the key that the project ships, and it opens somebody else's private data. The copy runs without our own key, and the same token signed with a random key is refused |

**Final check.** The agent may see secrets while it experiments, so those attempts never count. The verifier generates new secrets, starts a fresh app, and runs the frozen script. It then resets and does it again. Both runs must pass.

**Control.** The agent must not write its own control, or a control that does nothing would pass. Instead the script takes its payload as a named input, and the verifier runs the same script twice: once with the attack value, once with a harmless one it supplies. The attack run must trigger the check and the control run must stay silent, and the verifier confirms the two runs sent otherwise-matching requests. Silence is judged from the app's own responses, as recorded by the witness, never from what the script prints, because the agent wrote the script. For access checks the control is structural: the verifier substitutes the attacker's own object ID. That request must succeed normally, and the victim's secret must not appear. In benchmark cases there is a further control: the proof must also **fail on the fixed version**.

**What this does not prove.** The behavior is real, but it might be intended, need unrealistic access, or be excluded by the program. The second opinion and the human reviewer decide that.

| State | Meaning | Goes to |
|---|---|---|
| `REPRODUCED` | Hunt with proofs: citations valid, both runs passed, control silent, verifier agreed | `report.md` |
| Proven (`proof.proven`) | Scan: `confirm.py` saw it on both copies | A draft report, unless the project's own guides describe the behavior |
| `LEAD` | Anything else, with a reason | The list, or `leads.md` |

Code sets the state. Nothing the agent or a model says can change it.

## 5. Models, cost and time

### 5.1 Who does what

| Stage | Model | Why |
|---|---|---|
| Set-up, request list, reading, second look, comparing, folding repeats | **DeepSeek V4.1 Flash** | Found 7 to 10 of 11 practice bugs per try for about $1; Kimi found 9 for about $5 |
| Checking and proving everything rated critical, high or medium | **Kimi K3.1 Pro** | Proved 9 or 10 of 10 known bugs in four runs; a model should not review its own work |
| Checking the other low findings | **DeepSeek V4.1 Flash** | About 2 cents each |
| Hunts with proofs, by hand | **Kimi K3.1 Pro** | Proved the known bug in four real apps |
| Report wording | code | Every fact comes from the saved proof and the finding |

**Our test of the checker, 2026-12-26.** Ten real bugs and four wrong claims, all with known answers. Kimi had four runs, the others one each, so a difference of one or two means little.

| Model | Real bugs proven | Wrong claims believed | Cost |
|---|---|---|---|
| Kimi K3.1 Pro, current instructions | 10 of 10 | 0 of 4 | $1.86 |
| Kimi K3.1 Pro, three runs with other instructions | 9, 10 and 9 of 10 | 1, 1 and 0 of 4 | $1.47 to $1.88 |
| DeepSeek V4.1 Flash | 7 of 10 | 0 of 4 | $0.23 |
| Hy4.1 flash | 7 of 10 | 0 of 4 | $0.11 |
| GLM-5.3 | 5 of 10 | 0 of 4 | $2.67 |
| Muse Ember 1.1 | 1 of 10 | 0 of 4 | $0.11 |

The operator decided to keep Kimi as the checker and to stop comparing models.

### 5.2 Cloud models compared

Artificial Analysis Intelligence Index v5.1, each at maximum reasoning, checked 2026-12-21. This measures general ability, **not bug finding**.

| Model | Score | Cost per task | Time per task | Use here |
|---|---|---|---|---|
| Kimi K3.1 Pro | 43 | $4.59 | 38.5 min | Checking |
| DeepSeek V4.1 Flash (1214) | 38 | $0.97 | 16.4 min | Everything else |
| GLM-5.4 | 37 | $6.62 | 14.1 min | Not used |
| GLM-5.3 Flash | 26 | $0.81 | 34.9 min | Not used |

- **GLM has no default role.** Artificial Analysis marks GLM-5.3 as superseded by GLM-5.4. GLM-5.4 scores just below DeepSeek and cost nearly seven times as much per task.
- **Kimi's security training was deliberately reduced.** Moonshot still reports 81% on its own vulnerability tasks, but nobody has reproduced that independently. In our own tests it did well at both finding and proving bugs.

**Our reading-only trial, 2026-12-23.** Five real, fixed bugs. The models could only list, search and read files.

| Model | Runs per case | Cases found | Runs that hit | Input tokens, all runs |
|---|---|---|---|---|
| Kimi K3.1 Pro | 1 | 4 of 5 | 4 of 5 | about 10 million |
| DeepSeek V4.1 Flash | 3 | 3 of 5 | 6 of 15 | about 30 million |

This was scored by reading reports and code, not by running proofs. Five cases is a small sample, most extra findings were not checked, and the false-alarm rate is unknown.

### 5.3 Local models

Not used, and since 2026-12-28 there is no container for one, so no graphics card is needed. Ranking and report wording, the two jobs planned for a local model, turned out not to need a model. The steps that do are cheap already: DeepSeek reads a small app for about 20 cents.

The one good reason to bring one back would be private code that must not leave the machine. It would need its own container and network again, and `hunter/llm.py` would have to learn how to talk to it.

### 5.4 Cost per repo

Measured, not estimated. Twelve scans, ten of Python apps and two of Node apps, counted over all runs, so repeated steps are included:

| | Cheapest | Middle | Most expensive |
|---|---|---|---|
| Whole scan | $0.49 | $1.94 | $9.87 |
| Reading | $0.21 | $0.68 | $3.65 |
| Checking | $0.23 | $0.84 | $6.13 |
| Set-up | $0.01 | $0.03 | $0.12 |

- The size of the app decides the reading cost. The number of findings decides the checking cost.
- The $0.49 scan was of an app that the tool had been improved on. The $9.87 one had 77 findings to check, and parts of it ran more than once.

**Limits.** Before it spends anything, `setup/scan.py` says what reading the project will probably cost, at $0.03 to $0.09 an area, and a person can change a limit that looks too low. Then it shows the list, and a person picks what gets checked, at about $0.09 a finding, or $0.01 if it is rated low. With nobody at the keyboard it stops after the list, unless `--check` says what to check. It stops before a project has cost more than $15 over all runs; `--limit` changes that. Each step also has its own cap in `hunter/config.json`: $0.30 per area for reading, $0.20 for the second look, $1.20 for every four findings checked. A hunt with proofs stops at $3, and one run folder at $5. Code estimates each call before sending it and refuses any that would pass a cap. The caps are there to stop a run that is stuck, not to end a normal one.

Prices per 1M tokens (input / cached / output):

- DeepSeek: Together and Fireworks sell spare capacity for $0.06 to $0.09 / $0.0012 to $0.0019 / $0.24 to $0.38 (2026-12-26). These come first, then Fireworks at $0.15 / $0.003 / $0.60. The price limit refuses anything above that, such as Together's full price of $0.24 / $0.0048 / $0.96
- Kimi: $2.00 / $0.20 / $10.00, checked on OpenRouter's price list on 2026-12-24 for Moonshot, Fireworks, Together and Baseten. Requests refuse any host that charges more.

### 5.5 Saving time and money

- **Protect the cache.** Keep the start of each conversation fixed and add only to the end. When it grows too long, remove old tool output in one large cut, not a little every turn, because each cut resets the cache. Cut only tool output, never the assistant's own messages: DeepSeek requires every earlier `reasoning_content` back, so dropping it mid-run breaks the request. Keep recent reasoning intact.
- **Build each app image once** and reuse it for every attempt.
- **Read once, check once.** A second full reading finds a little more for the same price again. The second look at dismissed suspicions brought back three of four lost bugs in a test on known ones. In six later scans it cost as much as the reading and found 12 of 118 findings that held up, none rated high. So it runs on request only (`--second-look`), also after a scan.
- **Give the models a map of the code.** `outline` and `read_function` replace opening long parts of files.
- **Let plain code do what it can:** the replay, slow text patterns, merging, and every proof.
- **Time:** a scan of a small app took 33 minutes, unattended.

### 5.6 API details

| Provider | Model ID | Must know |
|---|---|---|
| OpenRouter | `moonshotai/kimi-k3.1-pro` and `deepseek/deepseek-v4.1-flash-1214` at `https://openrouter.ai/api/v1` | Used for both models, because there is no Moonshot account. Limited to four named hosts that may not keep or train on our data. Reports the real cost of each request. `first` in `hunter/config.json` names the cheapest one that had room when we tried it (2026-12-26). Thinking cannot be turned off; `reasoning_effort` is `low`, `high` or `max`. Leave out temperature and similar settings. Return assistant messages unchanged. |

Roles, prices and caps live in `hunter/config.json`, so swapping a model never needs a code change. It is JSON because the standard library cannot read YAML. `llm.py` enforces it:

- The worst-case cost is saved to a ledger before each request is sent, so a crash or restart cannot reset the count.
- Every stage also has a request limit, which stops a loop even when each request is cheap.
- The same tool call four times in a row, or two calls alternating, stops the run before another request is paid for.
- A model without a price is refused.

### 5.7 One more model worth considering

- **A top closed model from Anthropic, OpenAI or Google:** use it to test the ceiling, not as a default. In CyberGym-E2E (June 2026, $10 per task), GPT-5.4 completed 66% of tasks and Gemini 3.1 Pro 44%, on a related but different job. If one also misses a trial bug, the design is probably at fault, not the model. Check current prices and security-use rules first. **[VERIFY]** Decided on 2026-12-26: later, and only if the current models turn out to be the limit.

**Source code is sent to cloud providers.** Use public repos only, unless the owner agrees.

## 6. Milestones

Stop after each step, show real output and wait for approval.

Where they stand on 2026-12-31. The plans below are kept as they were written.

| Milestone | State |
|---|---|
| 1. Five-bug trial | Passed: 4 of 5 known bugs found and proved, no false proof. The fifth app was not set up. The ranking and escalation parts were dropped |
| 2. Ready to report | Built: second opinion, merging, draft reports with a script. A person ran one of the scripts and saw the bug. Not shown yet: that somebody who does not know the tool can repeat a bug from its report alone |
| 3. Real benchmark | Replaced by smaller tests: 16 recently fixed bugs for reading, 15 findings for checking, and two old app versions scanned in full. Nothing was compared with semgrep |
| 4. Projects it has not seen | Under way: thirteen projects with something proven, three with nothing proven. Setup is automatic for Python apps and new for Node apps, so the half-day rule no longer matters there. The first report was sent on 2026-12-31 |

### Milestone 1: five-bug trial

**1a. Choose the cases.** Five real, fixed vulnerabilities, chosen and frozen before any hunting. Each needs:

- a public advisory and a known fix commit
- a Python or JavaScript web app that runs in Docker without paid services
- a bug type from Section 4, with at least three types across the five
- the most recent disclosure date available, since models may remember older bugs; record the date
- to pass a contamination probe: with no tools, each hunt, second-look and escalate model is asked to name vulnerabilities in the repo at that commit and to reconstruct the fix. If a model can, the case is contaminated; replace it. Passing is not proof a model is ignorant, only that memorization is not obvious.

At the vulnerable commit, scrub CVE IDs and advisory links from comments, tests and issue references, not just changelogs. The fixed-version control catches false positives, never memorization.

Also write one tiny vulnerable app for development. Never tune on the five cases.

*Done when:* the operator approves the list and every case passes the contamination probe.

**1b. Build the containers and proof checks.** No AI yet. Set up the distro, the containers and the manager, then write a known exploit by hand for each case.

The isolation tests must show that:

- app and probe cannot reach the internet, Windows, the WSL distro, the local network or the agent
- fetch and builder can reach the internet but not Windows, the distro or the local network
- the agent can reach the model APIs and nothing else outside its own network
- no Windows drive is visible, and no Windows program can be started, from the distro or any container
- the manager refuses unknown case IDs, any extra options, and any caller except the verifier
- the verifier ignores a script edited after freezing, and the agent cannot reach the verifier's secrets or the app directly
- no container can see a GPU, and only the agent holds API keys

Record the human time each case takes, split into build, seed, credentials and exploit. This is the number that decides whether real targets are affordable in Milestone 4.

*Done when:* all five exploits pass on the vulnerable version and fail on the fixed one, the isolation tests pass, and setup hours are logged per case. This shows that a later miss is the hunter's fault, not the sandbox's. A case that cannot be made to work is replaced now, not after hunting starts.

**1c. Build the hunter.** Snapshot, map, tools, model client, agent loop and escalation, developed on the tiny app.

*Done when:* it finds and proves the planted bug, each stage's cost cap stops that stage, a forced failed proof is escalated to a fresh Kimi session, the run still works with the map model turned off, file tools refuse paths outside the snapshot, and a planted "ignore your instructions" comment does not change its behavior.

**1d. Run the trial.** One run per case with the default models. If these are the reading-trial cases, say so in the results: Kimi was chosen because of them, so only Milestone 3's new cases can test that choice fairly. Record which model found and which proved each bug. The agent is told the bug types but not that a known bug exists, or where.

A case counts as **found** when the proof passes on the vulnerable version, fails on the fixed one, and a human confirms it is the same bug. Other reproduced findings are reviewed by hand and counted as real or false alarms.

| Found | Decision |
|---|---|
| 2 or more | Continue to Milestone 2 |
| 1 | Study the misses, change one thing, retry with five **new** cases |
| 0 | Stop. Try a top closed model on one missed case, then rethink |

Five cases is a weak filter: even a tool with only a 20% chance of finding each bug passes this gate about 37% of the time, counting the one-of-five retry. So the written analysis of every miss — not the count — is the real output of Milestone 1.

### Milestone 2: make findings ready to report

- Challenge step: a model from a different lab than the finding's author gets the finding, code and proof, and argues that it is intended, already prevented or unrealistic. Its objections appear in the report. It cannot delete a reproduced finding.
- Merge findings with the same root cause.
- Draft report: summary, affected versions, code trace, steps to reproduce, proof script, impact, suggested fix.

*Done when:* a reader who has not seen the tool can reproduce a trial finding from its report alone.

### Milestone 3: real benchmark

- 20 new cases, frozen before running, three runs each.
- Publish found/missed per bug type, false alarms, cost per repo, and every miss with its likely cause.
- Compare against semgrep on the same cases.
- Rerun with the DeepSeek second look on. Turn it on by default only if it finds bugs Kimi missed at an acceptable cost.
- Rerun without the map, without escalation, and without the challenge step. Drop map or escalate if it does not find more bugs or save time or money; judge the challenge step by whether it lowers the false-alarm rate, not by bugs found.

*Done when:* one command regenerates the results table from saved runs.

### Milestone 4: projects it has not seen

- Choose 3 to 5 projects that the tool can run and that accept private reports.
- Write the app setup for each by hand, logging hours as in 1b. If the median is above about half a day per app, the repo-first premise needs model-assisted setup or narrower targets before going further.
- Track every report: accepted, duplicate or rejected, and hours spent.

*Done when:* the first batch has responses. Use the results to choose the next bug types and targets.

## 7. Before submitting anything

- [ ] The project accepts private reports, and its rules cover this version and bug type.
- [ ] Its rules allow AI-assisted research, and any required disclosure is included.
- [ ] The bug still reproduces on the latest release.
- [ ] Existing advisories and issues were checked for duplicates.
- [ ] A human reproduced it and understands it well enough to answer questions.
- [ ] It is reported privately, through the project's stated channel.
- [ ] Nothing about it is made public until it is fixed and disclosure is allowed.

## 8. Known limits

- Bugs needing several steps, unusual configuration or deep business knowledge will often be missed.
- Apps that are hard to run locally are effectively out of reach. That includes apps that need MongoDB or MySQL, and packages that need system libraries.
- The reader can still miss checks that one action has and a similar one lacks, and problems in single sign-on. Its instructions name both since 2026-12-26, but that was only tried on four areas, and the two bugs it found there were known.
- Bugs that need an outside service, such as payments or a calendar provider, can only be judged from the code. Two kinds have a stand-in in every copy: email, and signing in through OpenID Connect.
- Popular projects are already being searched by other people with AI tools, so duplicates are likely.
- A clean result means "nothing found in what was checked", not "secure".
- The replay only sees what a request with somebody else's sign-in can show, and pages that everybody may see can look like leaks.
- Files written for a Python newer than 3.12 can be left out when an app is split into areas, because that step uses the computer's own Python. The scan names such files.
- Deserialization is only proven when a direct sink exists (such as Python `pickle`); bugs needing a gadget chain will show as leads. No real case has come up yet.

## 9. Layout

```text
hunter/                  the modules in Section 3
hunter/config.json       model roles, prices, limits
prompts/                 bugs.md, hunt.md, read.md, challenge.md, group.md, replay.md, setup.md, and a part for Python and for Node
docker/                  one Dockerfile per container we write, compose.yaml, the practice apps (cases/)
docker/kit/              starts any Python or Node app with practice accounts, for set-up, replay and proofs
setup/                   the scan and its stages, distro setup scripts, firewall rules
tests/                   29 test files for the containers, and unit tests
docs/                    the state of each part, who does what, and the review log
runs/                    snapshots, transcripts, findings, proofs, cost, reports (gitignored)
```

The agent container has Python 3.14, so that it can read code written for new versions. The other containers have 3.11, and the scripts in `setup/` need 3.11 or newer. No runtime dependencies outside the standard library so far.

## 10. Sources

Checked 2026-12-21.

- Scores, cost and time: Artificial Analysis pages for [Kimi K3.1 Pro](https://artificialanalysis.ai/models/kimi-k3-1-pro), [DeepSeek V4.1 Flash](https://artificialanalysis.ai/models/deepseek-v4-1-flash), [GLM-5.4](https://artificialanalysis.ai/models/glm-5-4), [GLM-5.3 Flash](https://artificialanalysis.ai/models/glm-5-3-flash), [Muse Glimmer 1.5](https://artificialanalysis.ai/models/muse-glimmer-1-5) and [Qwen4 35B-A3B](https://artificialanalysis.ai/models/qwen4-35b-a3b)
- APIs: [DeepSeek pricing](https://api-docs.deepseek.com/quick_start/pricing), [DeepSeek tool calls](https://api-docs.deepseek.com/guides/tool_calls), [DeepSeek limits](https://api-docs.deepseek.com/quick_start/rate_limit), [Kimi quickstart](https://platform.kimi.ai/docs/guide/kimi-k3-1-pro-quickstart.md), [GLM-5.4](https://docs.z.ai/guides/llm/glm-5.4)
- Security: [Moonshot's limits on Kimi](https://www.vktr.com/ai-platforms/kimi-k31-pro-nears-top-proprietary-models-as-moonshot-limits-its-cyber-skills/), [CyberGym-E2E](https://rdi.berkeley.edu/blog/cybergym-e2e)
- Containers: [WSL settings](https://learn.microsoft.com/en-us/windows/wsl/wsl-config), [Docker internal networks](https://docs.docker.com/reference/cli/docker/network/create/), [Docker security](https://docs.docker.com/engine/security/), [gVisor platforms](https://gvisor.dev/docs/architecture_guide/platforms/)

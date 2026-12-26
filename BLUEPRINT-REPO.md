# Repo-First AI Bug Hunter: Blueprint

**Status:** draft 7, 2026-12-25 (new goal). This is a separate design from `BLUEPRINT.md` and `BLUEPRINT-v1.6.md`.
**[VERIFY]** marks a fact to check before relying on it.

**Current status:** The hunter has found and proved known bugs in four real apps, with no
false proof on their fixed versions. Finding, proving and reporting work for the bug types it
supports. Still missing: setting up a new app without work by hand, sign-in and session
proofs, and the challenge step. `docs/work-split.md` has the current order of work, and
`docs/review-log.md` the test results.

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
| The bug types in Section 4 | Reflected XSS (needs a browser to prove), DoS, dependency CVEs, missing headers, best-practice advice |
| Draft reports | Automatic submission |

## 2. How it works

```text
repo @ pinned commit
      |
      v
  SNAPSHOT    copy the source, strip git history            code
      |
      v
  MAP         list entry points, rank the riskiest          local model, $0
      |
      v
  HUNT        one area at a time, all bug types              Kimi K3.1 Pro
      |       reads code, writes proofs, tries them         (cheap first reading:
      |                                                      DeepSeek V4.1 Flash)
      +---- promising but unproven ----> ESCALATE           Kimi, fresh session
      |                                     |
      v                                     v
  PROVE       rerun on a fresh app, new secrets, twice      code
      |
      +---- not reproduced ----> leads.md
      v
  CHALLENGE   a model from another lab argues against it    DeepSeek or Kimi
      |                                                     (Milestone 2)
      v
  CONFIRM     the reviewer's own test, on two fresh copies  code
      |
      v
  REPORT      draft for human review                        code + local model
```

Decided on 2026-12-25: the cheap model reads first, more than once if needed, because it found about as much per try for a fifth of the cost. The stronger model is for promising areas and for proving bugs. Hunts with proofs still use Kimi by default.

### Rules

1. **Code decides what is proven.** A separate verifier container, which the agent can invoke but never influence, owns the finding state. A model's opinion never makes a finding `REPRODUCED`.
2. **Attack only the local copy.** Everything runs in containers, and target code cannot reach the internet, Windows, WSL or the local network.
3. **Repo content is untrusted.** Its text may try to instruct the model, and its code may be malicious.
4. **Nothing disappears silently.** Every hypothesis ends as reproduced or as a lead, with a reason.
5. **Every run has a cost cap.** Reaching it stops the run and saves what was found.
6. **A human submits.** Always.

## 3. Components

One Python package, standard library first, no agent framework.

| Module | Job |
|---|---|
| `cli.py` | Commands: `snapshot`, `map`, `hunt`, `prove`, `report`, `score`, `cost` |
| `snapshot.py` | Make a clean copy at one commit |
| `manager.py` | Runs in its own container; starts, resets and destroys target containers on request |
| `verify.py` | Runs in the verifier container; freezes a proof script, generates fresh secrets, runs it, owns the verdict |
| `sandbox.py` | The verifier's client for the manager |
| `tools.py` | The tools the agent can call |
| `calls.py` | The map of which Python function uses which, made by plain code |
| `llm.py` | Model client, retries, cost ledger, budget cap |
| `map.py` | Find entry points in code, have the local model rank them |
| `hunt.py` | The agent loop, used for both hunting and escalation |
| `prove.py` | The agent's client for the verifier |
| `challenge.py` | Second-model review (Milestone 2) |
| `report.py` | Write `report.md` and `leads.md` from saved results |
| `score.py` | Grade a benchmark run |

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

The agent sends `run_proof` a script and payload as text. These are drafts: the agent can revise them freely, and their results never count as proof. When it calls `record_finding`, the verifier stores and hashes the script and payload, and the final check runs only that frozen copy. Scripts are size-capped.

- The agent has no shell, no web access and no tool that writes to the source.
- File tools resolve paths and refuse anything outside the snapshot, including through symlinks.
- Tool output is wrapped as untrusted data. That lowers the risk of prompt injection; the tool limits are what contain it.

### 3.3 Map, hunt, escalate

**Map (local).** Code lists likely entry points: routes, uploads, webhooks, background jobs. The local model reads each one with nearby code and returns a one-line summary, a risk rating and a reason.

- The ranking only sets the order. It never removes anything, so a weak local model can slow a hunt but cannot hide code from it.
- Time limit: 15 minutes. Anything not reached is passed on as "unranked".

**Hunt (Kimi).** One agent covers one area and all bug types in Section 4, with its own app copy.

**Second look (DeepSeek, off by default).** A separate agent with the same instructions and its own app copy, run alongside the main hunt. It does not see Kimi's findings. In the reading trial it found nothing Kimi missed, so it stays off until Milestone 3 shows that it adds something.

The hunter gets the map, the file tree, the README and these instructions:

1. Start with the highest-ranked entry points, but look beyond them.
2. Follow outside input across files until it reaches something dangerous or is made safe.
3. For access checks, compare similar routes and look for the one missing a check the others have.
4. Write a proof. If it fails, find out why, then revise it or record a lead.
5. For each lead, say what is still missing and how confident you are.
6. Record every separate bug. When several are the same type, note the pattern, then move on to the other bug types and other parts of the app.
7. Finding nothing is an acceptable result.

There is no five-finding limit like the one in the reading trial. There, every run on the missed case filled its five slots with similar bugs elsewhere in the app.

Each hunter stops when finished, at 80 turns, at 60 minutes, or at its cost cap.

**Escalate (Kimi).** Code picks the best lead per repo that has valid citations but no working proof, and gives it to a fresh Kimi session, whichever model found it. Leads are ranked by how close the hunter got, not by the model's self-reported confidence: a proof that already triggers an error or reaches the sink outranks one that does not. The new session gets only the lead, its code and the failed attempts, and tries to finish the proof. Limit: 30 turns and 45 minutes. Leads left over stay in `leads.md`, marked `not_escalated`.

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
           |   agent     model calls, file tools, cost cap       holds API keys
           |   egress    lets the agent reach model APIs only
           |   manager   starts and resets target containers     holds Docker access
           |   verifier  freezes scripts, plants secrets, judges  no model, no keys
           |   ollama    local model                             holds the GPU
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
| **agent** | egress, verifier, ollama | Docker access, direct internet |
| **egress** | The model API hosts in its allowlist | API keys, target code |
| **manager** | Docker, verifier | API keys, internet |
| **verifier** | manager, agent | A model, API keys, internet, the agent's influence |
| **ollama** | agent only; internet only while downloading a model | API keys, target code |
| **app** | canary | Keys, GPU, internet, Docker access |
| **probe** | The app's web port | Keys, GPU, internet, Docker access |
| **canary** | Nothing | Anything sensitive |
| **fetch**, **builder** | Public internet, not the local network | Keys, GPU |

**Why the manager is separate.** Access to Docker is effectively root on the distro. The agent reads hostile text and holds the API keys, so it must not have Docker access too. The manager accepts only fixed requests: `start`, `run_proof`, `check`, `reset` and `stop`, each for an approved case ID, and only from the verifier. `check` returns raw facts, such as whether a file exists or what the canary logged; the verifier judges them. The manager never accepts image names, mounts, flags or commands.

**Why the verifier is separate too.** The agent reads hostile text and holds the API keys, so it must not be able to influence the verdict. The verifier runs no model. It freezes the submitted script, generates the secrets and nonces *after* freezing, runs the script against a read-only fresh app, and decides the outcome. The agent receives that outcome; it never casts a vote in it.

**Target container settings.** Non-root, all capabilities dropped, `no-new-privileges`, read-only filesystem with a small temporary folder where the app allows it, and limits on CPU, memory, processes and time. No host folders and no published ports. Record any exception an app needs. Run these containers under gVisor if it works on this WSL kernel; its docs do not mention WSL2. **[VERIFY]**

**Building is the riskiest step**, because install scripts from the target could run with internet access. `setup/build_app.py` separates the two: packages are downloaded with scripts turned off, and any code the build needs runs afterwards with no network. The target's own Dockerfile is never used, no step has secrets, and the firewall blocks the local network and Windows.

### 3.6 WSL2 setup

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
- **GPU:** use the normal Windows NVIDIA driver and the NVIDIA Container Toolkit inside the distro. Never install a Linux display driver in WSL. Only the `ollama` container gets the GPU.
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

**Final check.** The agent may see secrets while it experiments, so those attempts never count. The verifier generates new secrets, starts a fresh app, and runs the frozen script. It then resets and does it again. Both runs must pass.

**Control.** The agent must not write its own control, or a control that does nothing would pass. Instead the script takes its payload as a named input, and the verifier runs the same script twice: once with the attack value, once with a harmless one it supplies. The attack run must trigger the check and the control run must stay silent, and the verifier confirms the two runs sent otherwise-matching requests. Silence is judged from the app's own responses, as recorded by the witness, never from what the script prints, because the agent wrote the script. For access checks the control is structural: the verifier substitutes the attacker's own object ID. That request must succeed normally, and the victim's secret must not appear. In benchmark cases there is a further control: the proof must also **fail on the fixed version**.

**What this does not prove.** The behavior is real, but it might be intended, need unrealistic access, or be excluded by the program. The challenge step and the human reviewer decide that.

| State | Meaning | Goes to |
|---|---|---|
| `REPRODUCED` | Citations valid, both runs passed, control silent, verifier agreed | `report.md` |
| `LEAD` | Anything else, with a reason | `leads.md` |

The verifier sets the state. Nothing the agent or a model says can change it.

## 5. Models, cost and time

### 5.1 Who does what

| Stage | Default | Why |
|---|---|---|
| Map | **Muse Glimmer 1.5** (local) | Best-scoring small model checked, 19 GB, free to run |
| Hunt | **Kimi K3.1 Pro** | Found 4 of 5 trial bugs with one run each; also the highest general score |
| Second look (off) | **DeepSeek V4.1 Flash** | Cheap, but found nothing Kimi missed |
| Escalate | **Kimi K3.1 Pro**, fresh session | A clean start on one lead |
| Challenge | **DeepSeek**, or **Kimi** when DeepSeek wrote the finding | A model should not review its own work |
| Report wording | **Muse Glimmer 1.5** (local) | Code supplies every fact; the model only smooths the prose |

### 5.2 Cloud models compared

Artificial Analysis Intelligence Index v5.1, each at maximum reasoning, checked 2026-12-21. This measures general ability, **not bug finding**.

| Model | Score | Cost per task | Time per task | Use here |
|---|---|---|---|---|
| Kimi K3.1 Pro | 43 | $4.59 | 38.5 min | Hunt, escalate |
| DeepSeek V4.1 Flash (1214) | 38 | $0.97 | 16.4 min | Challenge, optional second look |
| GLM-5.4 | 37 | $6.62 | 14.1 min | Backup only |
| GLM-5.3 Flash | 26 | $0.81 | 34.9 min | Not used |

- **GLM has no default role.** Artificial Analysis marks GLM-5.3 as superseded by GLM-5.4. GLM-5.4 scores just below DeepSeek and cost nearly seven times as much per task. Keep it configured as a backup for when Kimi or DeepSeek is unavailable.
- **Kimi's security training was deliberately reduced.** Moonshot still reports 81% on its own vulnerability tasks, but nobody has reproduced that independently. It did well at finding bugs by reading; whether it can also prove them is untested.

**Our reading-only trial, 2026-12-23.** Five real, fixed bugs. The models could only list, search and read files.

| Model | Runs per case | Cases found | Runs that hit | Input tokens, all runs |
|---|---|---|---|---|
| Kimi K3.1 Pro | 1 | 4 of 5 | 4 of 5 | about 10 million |
| DeepSeek V4.1 Flash | 3 | 3 of 5 | 6 of 15 | about 30 million |

This was scored by reading reports and code, not by running proofs. Five cases is a small sample, most extra findings were not checked, and the false-alarm rate is unknown.

### 5.3 Local models on the RTX 4090

The card has 24 GB, but Windows and open apps were already using about 4.5 GB when checked. That leaves roughly 20 GB.

| Model | Score | Download | Fit on this PC |
|---|---|---|---|
| **Muse Glimmer 1.5** | 31 | 19 GB | Tight. Close GPU-heavy apps first, or part of it spills to the CPU and slows down. |
| Qwen4 35B-A3B | 24 | 37 GB | Does not fit; nearly half runs from system memory. Only 3B parameters are active, so it may still be usable. |
| gpt-oss 20B | not scored | 14 GB | Fits easily, with room for context. Oldest of the three (August 2025). |

- **Default: Muse Glimmer 1.5.** Before loading it, code checks free GPU memory. Below 22 GB free, it uses gpt-oss 20B and says so.
- **Context: 16K.** The map reads small pieces of code, and larger contexts use more GPU memory. Raise it only if the model still fits entirely on the card.
- **Test all three in Milestone 1c** on the same entry points. It costs nothing. Keep whichever ranks the planted bugs highest within the 15-minute limit.
- Scores were not measured on the compressed versions Ollama downloads by default, so expect somewhat less.

**Local models do not hunt by default.** Even DeepSeek missed bugs that Kimi found, so a smaller local model would probably miss more. The exception is private code that must not leave the machine.

### 5.4 Cost per repo

Estimates, not measurements, at peak prices:

| Stage | Assumes | 90% cached | No caching |
|---|---|---|---|
| Map | local | $0 | $0 |
| Hunt (Kimi) | 80 turns x 50K context, 100K output | $2.52 | $9.00 |
| Second look (off) | 60 turns x 50K context, 100K output | $0.23 | $1.02 |
| Escalate, per lead | 30 turns x 50K context, 60K output | $1.17 | $3.60 |
| Challenge, per finding | 40K input, 8K output, no caching assumed | $0.02 DeepSeek, $0.16 Kimi | same |

A run with one escalated lead and two findings comes to about **$3.75** with caching, or **$4.00** with the second look. Without caching, the hunt would hit its cap about a third of the way through, so confirm that caching works before the first full run.

These are direct API prices. The reading trial ran through Ollama Cloud, and its cost was not measured.

**Caps: $5 per repo**, split as hunt $3.00, second look $0.50, escalate $1.20, challenge $1.20 for every four findings on a list. Code estimates each call before sending it and refuses any that would pass a cap. One pass of the five-case trial therefore cannot exceed $25.

Prices per 1M tokens (input / cached / output):

- DeepSeek: Together and Fireworks sell spare capacity for $0.06 to $0.09 / $0.0012 to $0.0019 / $0.24 to $0.38 (2026-12-26). These come first, then Fireworks at $0.15 / $0.003 / $0.60. The price limit refuses anything above that, such as Together's full price of $0.24 / $0.0048 / $0.96
- Kimi: $2.00 / $0.20 / $10.00, checked on OpenRouter's price list on 2026-12-24 for Moonshot, Fireworks, Together and Baseten. Requests refuse any host that charges more.

### 5.5 Saving time and money

- **Protect the cache.** Keep the start of each conversation fixed and add only to the end. When it grows too long, remove old tool output in one large cut, not a little every turn, because each cut resets the cache. Cut only tool output, never the assistant's own messages: DeepSeek requires every earlier `reasoning_content` back, so dropping it mid-run breaks the request. Keep recent reasoning intact.
- **Run the second look in parallel** with the main hunt when it is on. That needs memory for two app copies. With too little, run them one after another.
- **Run DeepSeek work off-peak** when it can wait. Its peak hours are 01:00-04:00 and 06:00-10:00 UTC, Monday to Friday.
- **Build each app image once** and reuse it for every attempt.
- **Goal: about two and a half hours per repo**, unattended. This is not a cap: the stage limits alone add up to 2 hours (map 15 minutes, hunt 60, escalation 45), before final checks and the report. Record time and cost per stage from the first run.

### 5.6 API details

| Provider | Model ID | Must know |
|---|---|---|
| DeepSeek | `deepseek-flash` | Tool calls work with thinking on. Every later request must include the earlier `reasoning_content`, or the API returns an error. The name is a moving alias, so log the version returned. |
| OpenRouter | `moonshotai/kimi-k3.1-pro` at `https://openrouter.ai/api/v1` | Used because there is no Moonshot account. Limited to four named hosts that may not keep or train on our data. Reports the real cost of each request. `first` in `hunter/config.json` names the cheapest one that had room when we tried it (2026-12-26). Thinking cannot be turned off; `reasoning_effort` is `low`, `high` or `max`. Leave out temperature and similar settings. Return assistant messages unchanged. |
| Z.ai (backup) | `glm-5.4` | Reasoning is always on. |
| Ollama | `muse-glimmer-1.5:30b`, `gpt-oss:20b`, `qwen4:35b-a3b` | Set the context length explicitly. |

Roles, prices and caps live in `hunter/config.json`, so swapping a model never needs a code change. It is JSON because the standard library cannot read YAML. `llm.py` enforces it:

- The worst-case cost is saved to a ledger before each request is sent, so a crash or restart cannot reset the count.
- Every stage also has a request limit, which stops a loop even when each request is cheap.
- The same tool call four times in a row, or two calls alternating, stops the run before another request is paid for.
- A cloud model without a price, or set up as a free local model, is refused.
- **[VERIFY]** on the first live call: the `max_tokens` and `reasoning_effort` field names, the current prices, and that cached tokens are reported.

### 5.7 One more model worth considering

- **A top closed model from Anthropic, OpenAI or Google:** use it to test the ceiling, not as a default. In CyberGym-E2E (June 2026, $10 per task), GPT-5.4 completed 66% of tasks and Gemini 3.1 Pro 44%, on a related but different job. If one also misses a trial bug, the design is probably at fault, not the model. Check current prices and security-use rules first. **[VERIFY]**

**Source code is sent to cloud providers.** Use public repos only, unless the owner agrees.

## 6. Milestones

Stop after each step, show real output and wait for approval.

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

- app and probe cannot reach the internet, Windows, the WSL distro, the local network, the agent or ollama
- fetch and builder can reach the internet but not Windows, the distro or the local network
- the agent can reach the model APIs and nothing else outside its own network
- no Windows drive is visible, and no Windows program can be started, from the distro or any container
- the manager refuses unknown case IDs, any extra options, and any caller except the verifier
- the verifier ignores a script edited after freezing, and the agent cannot reach the verifier's secrets or the app directly
- only ollama can see the GPU, and only the agent holds API keys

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
- Apps that are hard to run locally are effectively out of reach.
- Popular projects are already being searched by other people with AI tools, so duplicates are likely.
- A clean result means "nothing found in what was checked", not "secure".
- Setup, seeding and credentials for a real target can cost more than the hunt itself, and some apps are impractical to stand up at all.
- Deserialization is only proven when a direct sink exists (such as Python `pickle`); bugs needing a gadget chain will show as leads.

## 9. Layout

```text
hunter/                  the modules in Section 3
prompts/                 map.md, hunt.md, escalate.md, challenge.md, report.md
hunter/config.json       model roles, prices, limits
docker/                  one Dockerfile per container we write (agent, egress, manager, verifier, ollama), plus compose.yaml
setup/                   distro setup script, firewall rules, isolation tests
bench/
  dev-app/               tiny vulnerable app for development
  cases/<id>/            case.yaml, Dockerfile, seed script, known exploit
tests/
runs/<id>/               transcript, findings, proofs, cost, reports (gitignored)
```

Python 3.11 or newer, inside containers on WSL2. No runtime dependencies outside the standard library so far.

## 10. Sources

Checked 2026-12-21.

- Scores, cost and time: Artificial Analysis pages for [Kimi K3.1 Pro](https://artificialanalysis.ai/models/kimi-k3-1-pro), [DeepSeek V4.1 Flash](https://artificialanalysis.ai/models/deepseek-v4-1-flash), [GLM-5.4](https://artificialanalysis.ai/models/glm-5-4), [GLM-5.3 Flash](https://artificialanalysis.ai/models/glm-5-3-flash), [Muse Glimmer 1.5](https://artificialanalysis.ai/models/muse-glimmer-1-5) and [Qwen4 35B-A3B](https://artificialanalysis.ai/models/qwen4-35b-a3b)
- Local sizes: Ollama pages for [Muse Glimmer 1.5](https://ollama.com/library/muse-glimmer-1.5), [Qwen4](https://ollama.com/library/qwen4) and [gpt-oss](https://ollama.com/library/gpt-oss)
- APIs: [DeepSeek pricing](https://api-docs.deepseek.com/quick_start/pricing), [DeepSeek tool calls](https://api-docs.deepseek.com/guides/tool_calls), [DeepSeek limits](https://api-docs.deepseek.com/quick_start/rate_limit), [Kimi quickstart](https://platform.kimi.ai/docs/guide/kimi-k3-1-pro-quickstart.md), [GLM-5.4](https://docs.z.ai/guides/llm/glm-5.4)
- Security: [Moonshot's limits on Kimi](https://www.vktr.com/ai-platforms/kimi-k31-pro-nears-top-proprietary-models-as-moonshot-limits-its-cyber-skills/), [CyberGym-E2E](https://rdi.berkeley.edu/blog/cybergym-e2e)
- Containers: [WSL settings](https://learn.microsoft.com/en-us/windows/wsl/wsl-config), [NVIDIA on WSL](https://docs.nvidia.com/cuda/wsl-user-guide/index.html), [Docker internal networks](https://docs.docker.com/reference/cli/docker/network/create/), [Docker security](https://docs.docker.com/engine/security/), [gVisor platforms](https://gvisor.dev/docs/architecture_guide/platforms/)

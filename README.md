# Bughunter

An AI bug hunter for open-source web apps that has to **prove** what it finds. A
model reads the code and suggests bugs. Separate code then reruns each proof against
fresh, isolated copies of the app and decides whether the bug is real. A person
reviews and privately reports anything that survives.

**Status: work in progress.** The isolation, proof checking and cost controls work.
The hunter can read code and hold a conversation, but its bug-finding part has
not run with a real model yet, and it has found no bug by itself.
The proof system has reproduced one known, already fixed bug in a real app; that attack
was written by hand.

## Why it works this way

AI models are good at writing convincing reports about bugs that do not exist. So
here, a model's opinion never counts as proof:

- The proof script is frozen before the test, and secret values are created after.
- Each proof runs twice, and two control runs with a harmless value must stay clean.
- Every run gets new containers, and code compares the evidence.
- Anything short of that is saved as an unproven lead, with the reason.

## How it fits together

```mermaid
flowchart LR
  A[Repo at one commit] --> B[Snapshot]
  B --> C[Entry-point map]
  C --> D[Hunter]
  D --> E{Verifier}
  E -- reproduced --> F[Second-model review]
  F --> G[Draft report for a person]
  E -- not reproduced --> H[Leads]
```

| Part | State |
|---|---|
| Isolated containers and firewall | Working |
| Proof checking for path traversal, IDOR, SSRF and command injection | Working on practice apps |
| Logins, forms and multi-step proofs | Working on practice apps |
| Proof that one user changed another user's data | Working on a practice pair in containers |
| Hunts of one area that must test before they finish | Tested with a scripted model only |
| Building and running other apps in isolation (npm, Yarn, pip) | Works on three apps |
| Snapshot, entry-point map, reports, scoring, spending caps | Built and unit tested |
| File tools and the agent's conversation loop | Built and tested with a scripted model |
| Bug-finding instructions and proof tools | Run in their container with a scripted model |
| SQL injection | Works on a practice pair in containers |
| Second-model review, deserialization | Not built |

## Safety

- Target apps run under gVisor as a non-root user, with a read-only disk and no
  internet, local network or Windows access.
- Only one container can control Docker, and it accepts a short list of fixed
  requests.
- Tests check each block next to a connection that should work, so a broken test
  cannot pass as a working block.
- It only attacks local copies. It never touches live sites or submits a report.

## What I have learned so far

- **Reading trial.** On five recently fixed bugs in real projects, Kimi K3.1 Pro
  found four with one try each. DeepSeek V4.1 Flash found three with three tries
  each. This was scored by reading the reports, not by running proofs, and five
  cases is a small sample.
- **Reviews and tests catch different mistakes.** While the proof system was being
  extended, a second model's reviews led to 63 confirmed fixes. The full test suite
  still caught two bugs that those reviews had missed.
- **A total budget is not enough.** One agent checked the same unfinished test log
  893 times in 40 minutes, and every check resent a very long chat. The repo now has
  a guard that stops repeated calls, tested by replaying that session.

## Try the parts that need no setup

Needs Python 3.11 or newer and Git, on Linux or WSL2.

```bash
python3 hunter/cli.py snapshot /path/to/repo runs/demo
python3 hunter/cli.py map runs/demo
python3 -m unittest tests/test_tools.py tests/test_llm.py tests/test_loop.py
```

The full isolation setup needs WSL2, Docker, gVisor and an NVIDIA GPU. See
[setup/README.md](setup/README.md).

## More

- [BLUEPRINT-REPO.md](BLUEPRINT-REPO.md): the design, costs, milestones and limits
- [docs/review-log.md](docs/review-log.md): what each review found
- [docs/work-split.md](docs/work-split.md): who is building what

AI coding agents wrote most of the code. I set the goals, approved the plans and ran
the system setup.

# Bughunter

An AI bug hunter for open-source web apps that has to **prove** what it finds. A
model reads the code and suggests bugs. Separate code then reruns each proof against
fresh, isolated copies of the app and decides whether the bug is real. A person
reviews and privately reports anything that survives.

**The goal:** point it at a project it has never seen. It finds real security bugs, proves
them safely on a local copy, and writes a report the developers can act on.

**Status: work in progress.** It has found and proved known, already fixed bugs in four
real apps, and marked nothing as proved in their fixed versions. Setting up each new app
still takes work by hand, and so does choosing which parts to hunt.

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
| Proofs for reading or changing another user's data, path traversal, SQL injection, SSRF and command injection | Working on practice apps; some of them on real apps too |
| Logins, forms and multi-step proofs | Working on practice apps; real logins only partly |
| Hunts of one area, with a second pass and a fresh hunter | Working with real models |
| Cheap hunts that only read the code | Working; their findings are unproven until tested |
| Building and running other apps in isolation (npm, Yarn, pip) | Works on the apps tried so far; accounts and test data are set up by hand |
| Snapshot, entry-point map, reports, spending caps | Working |
| One ranked list per project, with possible duplicates marked | Working |
| Sign-in, session and script injection (XSS) bugs | Saved as unproven leads only |
| Second-model review, deserialization | Not built |
| One command from repo to report | Not built |

## Safety

- Target apps run under gVisor as a non-root user, with a read-only disk and no
  internet, local network or Windows access.
- Only one container can control Docker, and it accepts a short list of fixed
  requests.
- Tests check each block next to a connection that should work, so a broken test
  cannot pass as a working block.
- It only attacks local copies. It never touches live sites or submits a report.

## What I have learned so far

- **Cheap models can read well.** On eleven recently fixed bugs, with the right files
  given, DeepSeek Flash found 7 to 10 per try for about $1. Kimi found 9 in one try for
  about $5. Limits matter as much as the model: one run scored worse because it was cut
  off before it saved its notes.
- **First reading trial.** On five recently fixed bugs in real projects, Kimi K3.1 Pro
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

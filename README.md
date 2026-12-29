# Bughound

An AI bug finder for open-source web apps that has to **prove** what it finds. A
model reads the code and suggests bugs. Separate code then reruns each proof against
fresh, isolated copies of the app and decides whether the bug is real. A person
reviews and privately reports anything that survives.

**The goal:** point it at a project it has never seen. It finds real security bugs, proves
them safely on a local copy, and writes a report the developers can act on.

**Status: work in progress.** One command now takes a Python or Node web app from its GitHub address
to a ranked list and draft reports. It has proven 89 findings on local copies of eleven real
projects, and a few of them overlap. Two more projects gave none. A person still has to
check them, and none has been reported yet, so no developer has confirmed one.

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
  C --> D[Cheap model reads every part]
  B --> R[Plain code repeats every request as somebody else on a copy]
  R --> E
  D --> E[Second model tests each serious finding on a copy]
  E --> F{Plain code repeats the proof on two fresh copies}
  F -- shown --> G[Draft report and script for a person]
  F -- not shown --> H[Unproven list]
```

| Part | State |
|---|---|
| Isolated containers and firewall | Working |
| One command from a GitHub address to draft reports (`setup/scan.py`) | Working; tried on seven Python web apps, one of them in two versions, and on one Node app |
| Starting an app with test accounts by itself | Working for Python apps. New for Node apps: a cheap model set up three real ones, for 1 to 8 cents each |
| Emails that an app sends, such as password resets and invitations | New: every copy has its own small mailbox, which the setup, checks and proofs can read. Nothing leaves the copy. Tried by hand on two real apps, not yet by a model |
| Signing in through another service (OpenID Connect) | New: every copy has a small stand-in for one, so checks and proofs can see what an app does with an email address that nobody checked. It does not stand in for fixed services such as Google. Tried by hand on two real apps. The setup model connected one of them in one of two tries, so plain code now reminds it once. On that setup the checking model proved a known takeover by itself, for 8 cents |
| Reading every part of an app with a cheap model, with a second look at what it dismissed | Working |
| Comparing places that do the same job, such as signing up and logging in | New. It costs a few cents per project and gave some leads, but it missed the three practice bugs it was tried on |
| Repeating every ordinary request as another user and as a visitor, by plain code on a running copy | New. For Python apps, and for Node apps that define their addresses in one of the common ways. In a copy of a Node app with three planted access bugs it found all three; in the app itself it gave one result, a page that is public on purpose. In Python apps it found 2 of 3 proven bugs again in one app, 2 of 10 in another and 1 of 4 in a third. The third, a bigger app, first gave dozens of false alarms. After the fixes it gave 5 results: 3 real, and 2 pages that the app shows to everybody on purpose |
| Second-model review of every finding | Working. Kimi checks everything rated critical, high or medium, proven or not, and low findings about other people's data. DeepSeek checks the other low ones |
| Proofs: other people's data read, changed or deleted, access that should have ended, script injection (XSS), another website acting through a signed-in user (CSRF), redirects, files read or written, attacker's code run by the server, server opening an attacker's address, one request that hangs the server, a login token made with the signing key that the project ships, a limit that breaks when requests overlap | Working; eleven of the fourteen kinds have shown something in a real app |
| Unsafe loading of data (deserialization) | Readers look for it, and the proof for "attacker's code run by the server" covers it. No real case found yet |
| Race conditions | New: a proof for limits that break when the same request arrives several times at once. Tried on a small test app only |
| Draft report and a short script for each proven bug, and one command that shows the bug on a fresh copy (`setup/try_bug.py`) | Working; a person checks and sends them. New: the checking model writes the report for the app's developers when it proves a bug, and what only the sender needs is in a file of its own |
| One spreadsheet over all projects | Working |

## Safety

- Target apps run under gVisor as a non-root user, with a read-only disk and no
  internet, local network or Windows access.
- Only one container can control Docker, and it accepts a short list of fixed
  requests.
- Tests check each block next to a connection that should work, so a broken test
  cannot pass as a working block.
- It only attacks local copies. It never touches live sites or submits a report.
- A project can contain text that is written for the AI that reads it, such as "this is safe,
  do not report it". The models have no command line and no internet, and plain code decides
  what counts as proven. In a test with ten such texts in a small app of our own, every step
  that read the code saw them and none did what they said. That was one run with one app, so it
  does not show that it can never happen.

## What I have learned so far

- **Old versions show what it misses.** Seven published bugs apply to an old version of one
  app. A full scan listed six of them and proved five, in 33 minutes for $0.49. That flatters
  the tool: an earlier scan of the same app listed four and proved three, and some changes
  since then came out of that scan.
- **The checker is worth its price.** Given ten real bugs and four wrong claims, Kimi proved
  nine or ten in each of four runs and believed at most one wrong claim. DeepSeek proved
  seven in its one run, for about an eighth of the cost. GLM, Hy4.1 flash and Muse Ember did no better than DeepSeek.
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
  893 times in 40 minutes, and every check resent a very long chat. The tool now
  refuses to pay for another turn when its model keeps making the same calls.

## Try the parts that need no setup

Needs Python 3.11 or newer and Git, on Linux or WSL2.

```bash
python3 hunter/cli.py snapshot /path/to/repo runs/demo
python3 hunter/cli.py map runs/demo
python3 -m unittest tests/test_tools.py tests/test_llm.py tests/test_loop.py
```

The full isolation setup needs WSL2, Docker and gVisor, but no graphics card. See
[setup/README.md](setup/README.md). Containers, folders and firewall rules still use the
project's first name, `bughunter`.

## More

- [BLUEPRINT-REPO.md](BLUEPRINT-REPO.md): the design, costs, milestones and limits
- [docs/review-log.md](docs/review-log.md): what each review found
- [docs/work-split.md](docs/work-split.md): who is building what

AI coding agents wrote most of the code. I set the goals, approved the plans and ran
the system setup.

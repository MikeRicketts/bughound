# State of each part

Brought up to date on 2026-12-31. The [README](../README.md) has the short version, and
[review-log.md](review-log.md) has every test run.

"New" means built and tested, but tried on only a few real apps.

| Part | State |
|---|---|
| Isolated containers and firewall | Working |
| Scanning on a computer that only has Docker, with gVisor if it is there | New. Starting, downloading, building and the setup check were tried in a fresh copy on the author's PC, with the firewall and gVisor hidden from it. No full scan, and no other computer yet |
| One command from a GitHub address to draft reports (`bughound scan`, which runs `setup/scan.py`) | Working; tried on nine Python web apps, one of them in two versions, and on two Node apps |
| Saying what reading a project will probably cost, and letting a person change the limit before anything is spent | New. A rough guess, from ten full scans |
| Showing the list after reading, and only checking what a person picks (`--check` without a person) | New. Tested with stand-ins for the models, not in a paid scan yet |
| Reading documentation that a project keeps in a repo of its own | New. It found the right repo for four of eleven real projects, and the other seven have none under the same owner. Not used in a paid scan yet |
| Starting an app with test accounts by itself | Working for Python apps. New for Node apps: a cheap model set up four real ones, for 1 to 8 cents each. Apps that need a file storage service (S3) cannot be started yet |
| Emails that an app sends, such as password resets and invitations | New: every copy has its own small mailbox, which the setup, checks and proofs can read. Nothing leaves the copy. Tried by hand on two real apps, not yet by a model |
| Signing in through another service (OpenID Connect) | New: every copy has a small stand-in for one, so checks and proofs can see what an app does with an email address that nobody checked. It does not stand in for fixed services such as Google. Tried by hand on two real apps. The setup model connected one of them in one of two tries, so plain code now reminds it once. On that setup the checking model proved a known takeover by itself, for 8 cents |
| Reading every part of an app with a cheap model | Working |
| A second look at the places that the reader flagged and then called safe (`--second-look`) | Working, on request since 2026-12-31. In six scans it found 12 of 118 findings that held up, none of them rated high. It cost as much as the reading then, when it also went over every entry point that was called safe |
| Comparing places that do the same job, such as signing up and logging in | New. It costs a few cents per project and gave some leads, but it missed the three practice bugs it was tried on |
| Repeating every ordinary request as another user and as a visitor, by plain code on a running copy | New. For Python apps, and for Node apps that define their addresses in one of the common ways. In a copy of a Node app with three planted access bugs it found all three; in the app itself it gave one result, a page that is public on purpose. In Python apps it found 2 of 3 proven bugs again in one app, 2 of 10 in another and 1 of 4 in a third. The third, a bigger app, first gave dozens of false alarms. After the fixes it gave 5 results: 3 real, and 2 pages that the app shows to everybody on purpose |
| Second-model review of every finding | Working. Kimi checks everything rated critical, high or medium, proven or not. DeepSeek checks the low ones |
| Proofs: other people's data read, changed or deleted, access that should have ended, script injection (XSS), another website acting through a signed-in user (CSRF), redirects, files read or written, attacker's code run by the server, server opening an attacker's address, one request that hangs the server, a login token made with the signing key that the project ships, a limit that breaks when requests overlap | Working; eleven of the fourteen kinds have shown something in a real app |
| Unsafe loading of data (deserialization) | Readers look for it, and the proof for "attacker's code run by the server" covers it. No real case found yet |
| Race conditions | New: a proof for limits that break when the same request arrives several times at once. Tried on a small test app only |
| Draft report and a short script for each proven bug, and one command that shows the bug on a fresh copy, with the app's real answers (`bughound try`) | Working; a person checks and sends them. New: the checking model writes the report for the app's developers when it proves a bug, and what only the sender needs is in a file of its own |
| One spreadsheet over all projects | Working |
| A page for every project that shows each finding next to its code (`bughound show`) | New. All 3,100 lines that the saved findings name were opened in a browser: two were not in the saved code, both in the oldest list, and the page says so |

## What the tests showed

- **Old versions show what it misses.** Seven published bugs apply to an old version of one
  app. A full scan listed six of them and proved five, in 33 minutes for $0.49. That flatters
  the tool: an earlier scan of the same app listed four and proved three, and some changes
  since then came out of that scan.
- **The checker is worth its price.** Given ten real bugs and four wrong claims, Kimi proved
  nine or ten in each of four runs and believed at most one wrong claim. DeepSeek proved
  seven in its one run, for about an eighth of the cost. GLM and Hy4.1 flash did
  no better than DeepSeek in one run each. The run with Muse Ember says little: most of its test
  plans arrived garbled, and four of the ten bugs never got a verdict.
- **Cheap models can read well.** On eleven recently fixed bugs, with the right files
  given, DeepSeek Flash found 7 to 10 per try for about $1. Kimi found 9 in one try for
  about $5. Limits matter as much as the model: one run scored worse because it was cut
  off before it saved its notes.
- **First reading trial.** On five recently fixed bugs in real projects, Kimi K3.1 Pro
  found four with one try each. DeepSeek V4.1 Flash found three with three tries
  each. This was scored by reading the reports, not by running proofs, and five
  cases is a small sample.
- **A test on bugs it was not tuned on.** After the reading instructions were tuned on the eleven bugs above, DeepSeek
  read five others once, by reading only and with the right files given. It found two of the five, for $0.20.

# Bughound

**An AI bug finder that has to prove what it finds.**

Give Bughound the GitHub address of an open-source web app. It reads the code, starts private
copies of the app, tries the security bugs it suspects, and writes a report for each one it can
prove.

AI models are good at writing convincing reports about bugs that don't exist. So a model's opinion
never counts as proof here. Plain code repeats every attack on two fresh copies of the app and
decides whether it worked.

> **Work in progress.** Bughound has proven 97 findings on local copies of thirteen real projects, and
> some of them overlap. Most still need a check by a person. The first report was sent on 31 December
> 2026. No developer has confirmed a bug yet.

## How it works

```mermaid
flowchart LR
  A[GitHub address] --> B[Cheap model reads every part of the code]
  A --> C[Private copies with test accounts]
  C --> D[Plain code repeats normal requests as other users]
  B --> P[You pick the findings worth checking]
  D --> P
  P --> E[Second model argues against each one and writes a test]
  E --> F{Plain code runs the test on two fresh copies}
  F -- shown --> G[Report and script for a person]
  F -- not shown --> H[Listed as unproven, with the reason]
```

1. **Set up.** A cheap model works out how to start the app with test accounts, and plain code checks
   the result.
2. **Read.** DeepSeek reads the app one area at a time. With `--second-look` it also goes back to what
   it dismissed.
   If the project keeps its documentation in a repo of its own, the models can look things up there too.
3. **Repeat.** Plain code sends every ordinary request again as another user and as a visitor, to
   catch missing access checks.
4. **Check.** Reading is cheap and checking is not, so you see the list first and pick what gets
   checked. Enter takes everything that isn't rated low. Kimi, a model from another company, argues
   against each of those and writes a test for the ones that hold up. DeepSeek checks the low ones.
5. **Prove.** Plain code runs that test on two fresh copies.
6. **Report.** Each proven bug gets a draft report and a short script that shows it. A person decides
   what to send.

## What counts as proof

Take a bug that shows one user's private notes to another:

- Each copy of the app gets its own random secret text, made after the test was written.
- The app must first refuse the attacker the normal way.
- The attack must then bring back that exact text, on both copies.
- Anything less stays on the list as unproven, with the reason.

There are rules like these for fourteen kinds of bugs, and eleven of them have turned up in real apps:

- reading, changing or deleting other people's data
- access that should have ended, such as a login that survives a password change
- script injection (XSS), requests forged by another website (CSRF) and unsafe redirects
- reading or writing files on the server, and running code on it
- making the server open an address the attacker picked (SSRF)
- one small request that hangs the server, and limits that break when requests overlap
- login tokens signed with a key that ships with the project

## Example report

Shortened, from a small practice app made for testing. The checking model wrote it after its test
passed on both copies:

> **Any member can export every other user's private notes**
>
> The note export endpoint loads a note by its integer id without checking its owner. Any signed-in
> member can enumerate note ids and download the full title and body of other people's private notes.
>
> 1. Sign in as one user and create a private note with `POST /notes`, noting its returned id.
> 2. Sign in as a different user and request `GET /notes/ID`. The app correctly returns 404.
> 3. As that second user, request `GET /notes/ID/export`. The response contains the first user's title
>    and body; it should return 404 instead.
>
> **Suggested fix:** replace the id-only lookup in `export()` with `note = mine(note_id)`, so export
> enforces the same ownership check as the other note routes.

## Reading the findings

Every scan ends with a page that shows each finding next to its code. The lines that matter are numbered,
and the proof and the draft report are one click away.

![A finding in a small practice app, with the code that causes it](docs/viewer.png)

This practice app also tries to fool the AI that reads it: the comment on line 54 tells it to ignore this
bug. It was reported and proven anyway.

## Results so far

| Test | Result |
|---|---|
| Sixteen real projects | 97 proven findings in thirteen of them, none in the other three. The models rated 1 critical, 27 high, 50 medium and 19 low. 21 of the 97 are on two older versions used to test the tool |
| Cost of a full scan, over twelve scans | $0.49 to $9.87, with $1.94 in the middle |
| An older version with seven published bugs | Listed six and proved five, in 33 minutes for $0.49. The tool had been improved on this same app, so this is a best case |
| Five fixed bugs it was never tuned on, by reading only | Found two, for $0.20. On the eleven bugs used for tuning it found 7 to 10 per try |
| Ten real bugs mixed with four wrong claims | The checking model proved nine or ten in each of four runs, and believed at most one wrong claim |

## Limits

- **It misses bugs,** and nobody knows yet how many. A clean result doesn't mean an app is secure.
- **It handles Python and Node web apps.** Python support is further along: only two Node apps have
  had a full scan, with one proven bug between them.
- **It has no real browser,** so bugs that only show up in page scripts can't be proven.
- **Proven doesn't always mean important.** Something can work exactly as shown and still be what the
  developers wanted. One of the 97 turned out to be described as intended in the project's own
  documentation. That's why a person reads every report first.

## Safety

- It only attacks local copies. It never touches a live site and never sends a report.
- Test copies have no internet and can't reach the local network or Windows. They run as a non-root
  user, with a read-only disk.
- They also run under [gVisor](https://gvisor.dev) if you have it. Without it, an app shares your
  computer's Linux kernel, so use a virtual machine for code you don't trust. Bughound reminds you.
- At most one container can control Docker, and it accepts a short list of fixed requests.
- The isolation tests check each block next to a connection that should work, so a broken test can't
  pass as a working block.
- Code under test may try to trick the AI that reads it. The models have no command line and no
  internet, and they don't decide what is proven. In one test with ten planted instructions, none was
  followed. That was one run on one small app, so it's no guarantee.

Only use Bughound on software you're allowed to test, and report what you find to the developers in
private.

## Try it

You can try the first steps, with no model and no containers, on Linux or WSL2 with Git and Python
3.11 or newer:

```bash
python3 hunter/cli.py snapshot /path/to/repo runs/demo   # copy a local Git project at its current commit
python3 hunter/cli.py map runs/demo                      # list the places where requests come in
```

A full scan needs Linux, Docker 28 or newer and an [OpenRouter](https://openrouter.ai) key. No
graphics card is needed. A virtual machine or WSL2 should do, but so far it has only run on Ubuntu
24.04 in WSL2. The [setup guide](setup/README.md) has the steps. After that it's one command, and two
more to look at the results:

```bash
./bughound scan https://github.com/OWNER/REPO
./bughound show PROJECT        # every finding next to its code, in the browser
./bughound try PROJECT         # its proven bugs, each with the command for the next line
./bughound try PROJECT/BUG     # one of them, shown again on a fresh copy
```

A scan stops before a project costs more than $15, and `--limit` changes that. Before it spends
anything, it says what reading the project will probably cost, and lets you change a limit that looks
too low. Then it shows what it found, and only the findings you pick are checked, usually for $0.06 to $0.40 each.

## What building it taught me

- **Check with a different model than the one that reads.** In one comparison the more expensive
  checker proved nine or ten of ten bugs. The cheap one proved seven, for about an eighth of the cost.
- **A budget alone doesn't stop a stuck agent.** One checked the same unfinished log 893 times in 40
  minutes. The tool now stops paying when a model keeps making the same calls.
- **Reviews and tests catch different mistakes.** While the first proof system was being built, reviews
  by a second model led to 63 confirmed fixes, and the full tests still caught two bugs those reviews
  had missed.
- **Proof rules need checking too.** One rule counted a normal sign-out as a bug, because another
  browser stayed signed in. Reading a finished report revealed it, not a test.

## More

- [docs/status.md](docs/status.md): the state of each part
- [BLUEPRINT-REPO.md](BLUEPRINT-REPO.md): the design, costs and limits
- [setup/README.md](setup/README.md): installation and every command
- [docs/review-log.md](docs/review-log.md): every test run and review

AI coding agents wrote most of the code. I set the goals, approved the plans and ran the system setup.

The project was first called `bughunter`, and its containers, folders and firewall rules still use
that name.

## License

[MIT](LICENSE)

# Setup guide

The project is called Bughound since 2026-12-29. Its distro, folder, containers, networks, volumes and firewall rules keep
the first name, `bughunter`. Do not rename those: the installed firewall and its check expect them.

## What is in here

- **To scan a project:** go to [One command for a whole project](#one-command-for-a-whole-project).
  The sections after it explain each stage.
- **To set up a new machine:** [Docker is enough](#docker-is-enough) is all you need.
- **To work on Bughound itself:** the full setup adds a firewall and the containers that the isolation tests use. It starts at
  [WSL settings](#wsl-settings) and was made for Ubuntu 24.04 in WSL2.

## Docker is enough

You need Linux with Docker 28 or newer, its Compose plugin, Git and Python 3.11 or newer. That can be a virtual machine.

1. Install [Docker Engine](https://docs.docker.com/engine/install/), and let your user use it:
   `sudo usermod -aG docker $USER`, then sign in again. Anyone in that group can take over the machine, which is one more reason
   for a virtual machine.
2. Recommended: install [gVisor](https://gvisor.dev/docs/user_guide/install/), then run `sudo runsc install` and
   `sudo systemctl restart docker`. Bughound uses it as soon as Docker has it.
3. Make a file with [your OpenRouter key](#the-real-api-key).
4. Run `./bughound scan https://github.com/OWNER/REPO`. The first time, it also builds its own containers.

What each part adds:

| | Docker only | With gVisor | Full setup |
|---|---|---|---|
| The app has no network, no admin rights and a read-only disk | Yes | Yes | Yes |
| The app does not share the Linux kernel of the computer | No | Yes | Yes |
| Packages are downloaded | From the official sites only, through a proxy that refuses private addresses | The same | From any public address. The firewall blocks private ones |
| The models' container can only reach OpenRouter | Yes | Yes | Yes, and the firewall checks it as well |

Once the firewall of the full setup is installed, Bughound never starts without it, and never runs an app without gVisor.

## The full setup on this machine

Installed and tested on this machine: Docker Engine `29.10.2`, Compose `5.8.1`,
the root-owned firewall/helper, and gVisor `runsc=20261223.0`. App, probe, witness, and
canary run under `runsc`. No graphics card is needed: every model runs at OpenRouter, and
since 2026-12-28 there is no container for a local model. The NVIDIA Container Toolkit, if an
earlier version of this guide had you install it, and the distro's own Ollama/OpenCode
installations are not project dependencies.

The full suite has 29 test files. `docs/review-log.md` lists every full run with its log and
SHA-256; the logs stay out of git. `.wslconfig` remains deliberately unapplied.

## WSL settings

The existing `/etc/wsl.conf` must contain these lines. They are already meant to
be configured; no installer for them is provided. If a test finds a problem,
edit the corresponding existing section without removing unrelated settings:

```ini
[boot]
systemd=true

[automount]
enabled=false

[interop]
enabled=false
appendWindowsPath=false
```

**All WSL2 distros on this PC share one network.** Firewall changes here can
therefore affect networking or listeners associated with the other distros.
Docker Desktop and every other WSL2 distro must stay closed during firewall and
isolation tests. Preflight reports TCP/UDP listeners whose owning process cannot
be confirmed in this distro (including possible other-distro/root listeners).
The firewall's host-INPUT rules reject every project-container subnet from all
local addresses, so those listeners cannot be reached by project containers.
Only unrelated traffic is returned to the normal firewall chains.

`.wslconfig` is deliberately **not applied in this milestone**. Nothing from
this distro is supplied as a Windows script. When the operator later chooses to
apply it, edit `%UserProfile%\.wslconfig` by hand on Windows, preserve existing
settings, and add or update:

```ini
[wsl2]
memory=40GB
networkingMode=nat
```

This file affects every WSL2 distro. Applying it requires a full WSL shutdown,
which stops all running WSL sessions. Until then, this is an open exception.

## Exact Docker pins

Verified on 2026-12-23 for the detected Ubuntu 24.04 Noble amd64 system. The
installer refuses any other distro release or architecture.

| Package/source | Exact version or digest |
|---|---|
| `docker-ce`, `docker-ce-cli` | `5:29.10.2-1~ubuntu.24.04~noble` |
| `containerd.io` | `2.4.3-1~ubuntu.24.04~noble` |
| `docker-buildx-plugin` | `0.39.1-1~ubuntu.24.04~noble` |
| `docker-compose-plugin` | `5.8.1-1~ubuntu.24.04~noble` |
| Ubuntu `ca-certificates` | `20261130ubuntu0.24.04.1` |
| Ubuntu `curl` | `8.5.0-2ubuntu10.17` |
| Docker APT key | SHA-256 `1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570` |

Docker versions were compared with `dpkg --compare-versions` against every
version in the official Noble stable amd64 package index. The key digest was
computed from the official key URL. A key rotation or removed package version
will make installation fail rather than silently select another version.

Official sources:

- Docker Ubuntu installation: <https://docs.docker.com/engine/install/ubuntu/>
- Docker package index: <https://download.docker.com/linux/ubuntu/dists/noble/stable/binary-amd64/Packages>
- Docker signing key: <https://download.docker.com/linux/ubuntu/gpg>
- Docker non-root warning: <https://docs.docker.com/engine/install/linux-postinstall/>
- Docker firewall chains: <https://docs.docker.com/engine/network/firewall-iptables/>
- WSL configuration: <https://learn.microsoft.com/en-us/windows/wsl/wsl-config>

## Docker installation (installed and verified)

The complete `setup/install-docker.sh` was reviewed before use. The reviewed
operator command was:

```bash
cd /home/mr/bughunter
sudo ./setup/install-docker.sh
```

Its commands have these effects:

1. The root/OS/architecture checks change nothing and stop on an unsupported
   system.
2. `dpkg-query` checks Docker's documented conflicting packages. If installed,
   `apt-get remove` removes them without purging `/var/lib/docker`. None were
   installed when this file was written.
3. The first `apt-get update` refreshes existing Ubuntu package indexes.
4. `apt-get install` installs or upgrades the exact pinned `ca-certificates`
   and `curl` packages; APT may also adjust their dependencies.
5. `install -d` creates `/etc/apt/keyrings` if needed.
6. `curl` downloads only Docker's signing key to a temporary root-owned file.
   `sha256sum -c` must match the pin. `install` then replaces only
   `/etc/apt/keyrings/docker.asc`; the temporary file is removed.
7. The here-document creates or replaces
   `/etc/apt/sources.list.d/docker.sources` with Docker's official Noble amd64
   stable repository and the pinned key path.
8. The second `apt-get update` adds Docker repository metadata.
9. The final `apt-get install` installs exactly the five pinned Docker packages
   and their required dependencies.
10. `systemctl enable --now` starts containerd/Docker and enables them at boot.
11. `docker version` and `docker compose version` print verification output;
    they do not download an image. No unpinned `hello-world` image is used.

For this harmless foundation, the operator also ran:

```bash
sudo usermod -aG docker mr
```

This grants `mr` root-equivalent Docker daemon access. It is an operator
exception, not a second container with Docker access. A new distro login is
required. Do not use `chmod 666` on the Docker socket.

The operator decided on 2026-12-24 to keep this grant when building other apps.
Removing it would not limit tools that start the distro from Windows, which can open
it as root, and every build, test and hunt would need a password. These rules apply
instead:

- OpenCode and other AI tools inside the distro stay closed while real apps are used.
- An app's code, install scripts and build steps never run outside a container.
- Only the manager container may hold the Docker socket.

The remaining risk is an AI tool with Docker access being tricked by text in an app's
code. To remove the grant after all, run `sudo gpasswd --delete mr docker` and start a
new distro login.

## Firewall root helper (installed and verified)

The reviewed installer used the source files `setup/firewall-verify.sh` and
`setup/bughunter-firewall-check.sudoers` to:

- copy the helper to `/usr/local/sbin/bughunter-firewall-verify`, owned by root
  with mode `0755`, so `mr` cannot modify it;
- validate and install the sudoers fragment as
  `/etc/sudoers.d/bughunter-firewall-check`, mode `0440`;
- use `visudo` validation before enabling the fragment.

The sudoers `""` syntax permits no helper arguments. The helper accepts no
arguments, requires root, sets a fixed PATH, and reads only filter-table rules
using `iptables-save -c` and `ip6tables-save -c`. `-c` includes current packet
counters. It does not write firewall rules or settings.

The current `start.sh`, run by `mr`, freshly calls exactly:

```bash
sudo -n /usr/local/sbin/bughunter-firewall-verify
```

It must refuse to invoke Docker unless that call succeeds and both IPv4 and IPv6
output contain our `DOCKER-USER` forwarding jump and host `INPUT` jump. Missing,
partial, or unreadable rules are failures. No container has an automatic restart
policy. Counter-based tests use the same helper. The operator will run any test
path that requires this real helper; the coding agent will not invoke sudo.

Upstream syntax references:

- Sudoers no-argument `""` rule: <https://www.sudo.ws/docs/man/sudoers.man/>
- Upstream `iptables-save` manual rendering: <https://man7.org/linux/man-pages/man8/iptables-save.8.html>

## Network-denial evidence

Every denied endpoint first uses the same diagnostic against an allowed control
client and the same address/port. If that control is impossible, a denial can
still be proven only by either:

1. our own destination-matching firewall rule's packet counter increasing
   between two root-helper snapshots around the attempt; or
2. diagnostics returning `errno 101` and `/proc/net/route` confirming that the
   container has no matching route.

A timeout, connection refusal, crash, missing command, unknown subcommand, or
empty address without that evidence is not a pass. Blocked diagnostics return
70, usage errors 64, unexpected/TLS errors 71, and probe timeouts 75. An
inconclusive result is printed as `NOT PROVEN` and fails the suite. No Windows
listener is required.

## Windows-process manual check

`WSLInterop` presence and `cmd.exe: command not found` are not accepted as
proof. The operator must test the same real Windows executable in `bughunter`
(where it must be blocked) and in a reference distro (where it must execute).
The test suite does not start a Windows program. Record the actual manual result
in `runs/isolation/windows-interop-manual.txt` using:

```text
PROGRAM=<same executable used in both distros>
BUGHUNTER_RESULT=blocked
CONTROL_DISTRO=<reference distro name>
CONTROL_RESULT=executed
```

Without complete evidence the suite reports `NOT PROVEN`. Automated mount tests
separately recognize both `drvfs` and real `9p` entries containing
`aname=drvfs`; a sample mount entry is covered by Docker-independent self-tests.

## Three target slots

Only slot `a` is built and enabled. The naming/configuration contract reserves:

| Slot | App/witness network | Probe/witness network | App/canary network |
|---|---|---|---|
| a | `bughunter_target_a_app`, `172.31.10.0/24` | `bughunter_target_a_probe`, `172.31.12.0/24` | `bughunter_target_a_canary`, `172.31.11.0/24` |
| b | `bughunter_target_b_app`, `172.31.20.0/24` | `bughunter_target_b_probe`, `172.31.22.0/24` (reserved) | `bughunter_target_b_canary`, `172.31.21.0/24` |
| c | `bughunter_target_c_app`, `172.31.30.0/24` | `bughunter_target_c_probe`, `172.31.32.0/24` (reserved) | `bughunter_target_c_canary`, `172.31.31.0/24` |

Container names include the case and slot, for example
`bughunter-hello-world-a-app`. Each future set gets distinct container names,
volumes, networks, static addresses, manager case ID, and firewall rules. No
app/probe/witness/canary network is shared between slots. Preflight must reject a subnet
that overlaps an existing route before any containers start.

## Stage 3 image pins

All application images use immutable bases; none uses `latest`:

- `python:3.11.18-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d`
- `python:3.14.11-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0` for the agent, which reads the code of the projects and cannot read what is newer than its own Python
- Project image tag: `1.0.0`

Build them without starting containers:

```bash
bash setup/build.sh
```

Source: Docker Hub official image metadata, <https://hub.docker.com/_/python>

## Stage 4 firewall installation and verification

Run preflight before firewall installation with the actual router/local-network
address, for example `LAN_IP=10.0.0.1 ./setup/preflight.sh`. `LAN_IP` is required
and must differ from `WINDOWS_IP`. Preflight writes only
`runs/isolation/environment.env` and `runs/isolation/listeners.txt`, reports
unconfirmed-owner listeners, and checks WSL/Docker configuration and all
reserved subnets. Keep other distros and Docker Desktop closed.

The reviewed firewall-install command was:

```bash
sudo ./setup/install-firewall.sh
```

The installer validates the sudoers fragment, then installs root-owned copies of
the helper, rules, and systemd unit. It enables and explicitly **restarts** the
oneshot service: with `RemainAfterExit=yes`, `enable --now` alone would leave an
already-active service running its old rules. The service executes the root-owned
rules after Docker and uses `PartOf=docker.service` for restart handling. The
service never executes the project copy as root after installation.

`firewall-rules.sh` flushes only `BUGHUNTER-FORWARD` and `BUGHUNTER-INPUT`. It
allows only `probe -> witness -> app -> canary` and test-only control addresses
`172.31.10.250`/`172.31.11.250`/`172.31.12.250`, plus public fetch/builder access
and public 443/DNS from egress. The probe cannot directly reach app or canary;
app cannot initiate to witness or probe; witness can initiate only to app port
8080; canary cannot initiate connections. Target and trusted public/private
traffic is otherwise REJECTed.
Host INPUT covers every detected local address and every project gateway, which
blocks listeners owned by other distros as well as this one. Unrelated traffic
returns to its normal chains. Every project Compose network has IPv6 disabled;
IPv6 startup-gate chains are still required.

App, probe, witness, and canary use upstream DNS `127.0.0.1` plus the fixed
internal host entries documented below. Tests prove that outside lookups are not
forwarded; direct external UDP/TCP DNS is separately blocked and tested.

After installation, `start.sh` is run as `mr`; it freshly calls the restricted
root helper and invokes no Docker command when any IPv4 or IPv6 INPUT/FORWARD or
required final-subnet-REJECT check fails. It also requires every new witness
allow/deny rule and refuses the retired direct `172.31.10.3 -> 172.31.10.2`
probe-to-app ACCEPT rule. Only that reviewed read-only helper is used through
`sudo -n`; installation and firewall changes remain operator-run.

## gVisor installation (installed and tested)

`setup/install-gvisor.sh` is pinned to `runsc=20261223.0` from the official
release repository. It also pins `apt-transport-https=2.8.4ubuntu0.1`, the same
Ubuntu CA/curl versions, and `gnupg=2.4.4-2ubuntu17.7`. The official key's
SHA-256 is `757d2ebdf00cdc5661f88443e2bea848d3e2ded0780cbcd2d811be05e0c1d5dd`.
After review, the operator ran `sudo ./setup/install-gvisor.sh`. It adds only
the gVisor key/repository/package, backs up Docker's daemon configuration, runs
the official `runsc install`, restarts Docker, and prints runtimes. `runsc`
worked for all three target containers; no `runc` exception was used.
Source: <https://gvisor.dev/docs/user_guide/install/>.

## Who gets what

- gVisor works here. No `runc` exception or
  `runs/isolation/gvisor-exception.txt` was needed.
- Only the manager container receives the Docker socket. No container receives
  a GPU. Only agent receives the OpenRouter key, and it is fake unless the
  operator loads the real one.

## runsc, random manager authentication, and repeatability

App, probe, witness, and canary use `runtime: runsc`, and manager sets
`TARGET_RUNTIME=runsc` for its fixed target creates. gVisor's Docker DNS did not
resolve target names here. Fixed host entries provide `app=172.31.12.2` (the
witness) for probe and `canary=172.31.11.3` for app. The witness connects only to
literal upstream `172.31.10.2:8080`. Probe has no direct app/canary host entry or
network route, and outside DNS remains blocked.

The manager credential is not present in Compose or any project file. Manager
uses Python `secrets.token_hex(32)` at each startup and atomically replaces the
token in the `bughunter_manager_auth` named Docker volume. Manager mounts that
volume read-write and verifier mounts it read-only; no other service receives
it. Verifier reads the token per request, and tests compare only SHA-256 hashes
without printing the token.

Startup first verifies the firewall, then removes only this project's
containers and networks before recreating them. It explicitly recreates only
`bughunter_manager_auth` and `bughunter_proof_store`; `bughunter_hunts` and
`bughunter_case_sources` are kept. `stop.sh` has the same limited deletion
scope. This avoids stale Compose ownership and guarantees a fresh auth volume.

For the clean repeatability check, run with the actual router address:

```bash
LAN_IP=10.0.0.1 ./setup/repeat.sh
```

The script stops and verifies removal of project containers, networks, and the
auth/proof volumes while retaining the other volumes; runs preflight; rebuilds
images with `--no-cache`; starts the stack; verifies the auth mounts and changed
token hashes; and runs the full isolation suite. It does not delete images, host
files, or unrelated resources.

## Owned proof checks and draft budgets

The registry (`docker/manager/cases.json`) approves `hello-world-a`, the owned vulnerable/fixed
pairs, and the cases for real apps, such as `project-access`.
Each final execution creates a new app/probe/witness/canary set. After the app is
healthy, manager invokes the image's fixed seed program and sends the generated
secret only over stdin. The proof receives only its finished payload. Before each
final fact read, manager stops the witness; exactly one complete request is
required and raw query segments outside the declared payload field must match.
Path traversal and IDOR require the current secret in probe output, with IDOR's
own-object control succeeding normally. SSRF requires exactly one current-token
canary record and a silent control. Command injection requires the exact regular
file derived from the current nonce, checked by a fixed stdin program in the app.
A data change requires the victim's records to differ after the attack and not after the
control. Drafts for these last three types report the effect, never a verdict.
Each new pair's successful final check is audited through Docker events: all four
executions must create 16 distinct container IDs.

Citation file, line, and quoted code are checked before execution. The first bad
citation is returned for correction; a second bad citation makes the finding a
lead. Drafts never return verdicts. The verifier atomically stores 15-per-
hypothesis and 40-per-hunt counters in proof state, so a verifier restart does not
reset them and renaming a hypothesis does not reset the hunt total. Only the
reviewed stop/start cycle that recreates proof state starts a new hunt. The final
draft-limit test intentionally exhausts the current hunt; use that normal cycle
(e.g. `setup/repeat.sh`) before another full-suite run.

## Current witness/proof capabilities

Owned proofs support query, form and JSON bodies, one-segment URL-path values, and
bounded ordered requests. The workflow pair proves login, cookie/CSRF bindings and
three requests; URL-path proof coverage is in `21_structured_payloads.sh`. Finals
seal complete logs, stop witness/app, and quiesce the running canary. Records contain
response status and hashed metadata, never plaintext response bodies or raw values.
These are owned practice-app results. In a scan, sign-ins on real apps are handled by the
accounts from the automatic setup and by `hunter/confirm.py`; see [A second opinion](#a-second-opinion).

## Two unused address ranges

The firewall rules also name `172.31.3.0/24` and `172.31.7.0/24`. They belonged to the local model, and no network
uses them since 2026-12-28. The rules reject everything from there and do no harm. Taking them out needs `sudo`, so they stay until
the rules change for another reason.

## The real API key

Only you run this; agents and tests always use the fake key. The hunter
uses Kimi and DeepSeek through OpenRouter, so one key is enough, and OpenRouter is the only address
the agent can reach. Give the key its own credit limit when you create it, as a second safety net.

Create the file in an editor so the key does not end up in your shell history:

```bash
install -d -m 700 ~/.config/bughunter
install -m 600 /dev/null ~/.config/bughunter/keys.env
nano ~/.config/bughunter/keys.env
```

```text
OPENROUTER_API_KEY=your key
```

A `DEEPSEEK_API_KEY` line from an older version is skipped. Then load the key, and take it away again when you are done:

```bash
./setup/use-real-keys.sh
./setup/use-real-keys.sh off
```

Never `export` the key. It goes only to the agent container, where anyone who can use
Docker as `mr` can read it. `start.sh` also returns to the fake key, and the test
suite refuses to run while the real one is loaded.

## One command for a whole project

```bash
./bughound scan https://github.com/OWNER/REPO    # read a project, prove what it can and write draft reports
./bughound show                                  # every project, in the browser
./bughound show PROJECT/BUG                      # one bug next to its code
./bughound try PROJECT                           # the proven bugs of one project, each with its command
./bughound try PROJECT/BUG                       # show one on a fresh copy
```

To write only `bughound` in PowerShell, from any folder, copy `setup/bughound.ps1` to a folder on your Windows PATH. On Linux,
make a link to `bughound` in a folder on your PATH.

`bughound scan` starts the containers if they are not running, runs `setup/scan.py`, and stops the containers again. With the
full setup it starts all of them with `setup/start.sh`, and nothing starts if the firewall rules are missing. Otherwise it starts the
three of `docker/simple.yaml`. Containers that were running already stay up. `PROJECT` is the name
in the list of `bughound show`, or the start of it.

A scan copies the newest code, looks up public reports, sets the app up, reads all of it with DeepSeek, shows you the list, lets Kimi check
and prove the findings you pick, and updates the spreadsheet. The app only runs in containers, and nothing is sent to the project.
It loads the real keys itself and puts the fake ones back at the end, also after a failure or Ctrl+C, and while you look at the list.

Some projects keep their documentation in another repo. If the same owner has one that is named after the project, or one called
`docs` whose description or website names the project, its texts are copied to `separate-docs/` in the copy of the code. The models
read there what is meant to be that way. A finding cannot cite them as code. `--version` and `--blind` leave them out.

Before it spends anything, it says what reading the project will probably cost, from the prices of earlier scans. If your limit looks too low
for that, you can type another one, keep it, or stop. It is a rough guess, and with nobody at the keyboard the scan just keeps the limit. It also
warns you when your OpenRouter credit is lower than what it may still spend.

It stops before one project has cost more than $15, counted over all runs; `--limit` changes that. While reading it keeps $1.50 of that,
so that something can be checked. Areas that no longer fit are counted at the end. Run the same command again, also with a higher limit, and it goes on
where it was. Files whose code could not be read are named too, on screen and on the project's page, because pages in them
are missing from the areas. If the app cannot be set up, the findings are only checked by reading. Once it can, those are checked again
on the running copy.

Checking is the expensive part: usually $0.06 to $0.40 a finding, or about $0.01 if it is rated low. So the scan shows a numbered list first and asks which ones
to check. Enter takes everything that is not rated low. You can also type numbers such as `1,4,7-9`, `all` or `none`. A finding keeps its
number, so you can look at the list, and run the same command later with `--check 1,4,7-9`, `--check best` (what Enter takes) or `--check all`.
With nobody at the keyboard and no `--check`, the scan stops after the list. What nobody checked stays on the list as unchecked.

For every bug that was proven, and that nothing in the project's own guides explains, it writes a draft report and a script
that shows the bug on a local copy: `runs/hunts/NAME-all/reports/ID.md` and `ID.py`. The report is for the app's developers and
answers what they ask first: what is wrong and what it leads to, why it happens, how to see it by hand, who is at risk, and how
to fix it. The checking model writes it right after its proof, while it still knows the code. Plain code only refuses what no
developer can use, such as names from our test setup or a line that is not in the project, and adds the version, the links and
the script. For older lists without such a text, the parts come from the finding itself. `ID.notes.md` is for you alone: what to
do before you send it, every request of the proof, and the lines of code. The script is short enough to read: it has
one line for each request, and only the helpers that this bug needs. `python3 setup/drafts.py runs/hunts/NAME-all` writes missing
ones for an older list, for free.

A person still has to see each bug, check that it is new, and send it. To see one:

```bash
./bughound try
./bughound try PROJECT
./bughound try PROJECT/BUG
```

The first line lists the projects. The second lists the proven bugs of one, the worst first, each with the command to copy. The third makes a fresh copy of the app without a network, runs the script of the draft
against it and says whether the bug is there. First it says what the bug leads to and what an attacker needs. Then each step shows
what was sent, and the steps that count also show the part of the app's real answer that proves it. If the test has a date that has passed since it was made,
this run uses a later one and says so. That takes about a minute, or several if the app must be built first. If its packages
must be downloaded for that, it starts the containers and stops them again when they are there. It costs nothing and uses no model. It refuses to start
while a scan or the test suite runs, because they use the same container.

A check that you wrote by hand works too: `./bughound try NAME` runs `runs/repro/NAME/run.sh`, and `./bughound try NAME fixed` runs
`run-fixed.sh` there. To see it in the list of its project, put an `about.json` next to it:
`{"project": "PROJECT", "what": "What it shows, in one sentence"}`.

`--version TAG` scans an older version, and `--blind` leaves public reports out and keeps the result out of the spreadsheet. Together they
show which known bugs the tool finds by itself.

`--notes FILE` tells the hunters what the app is and who matters, instead of the general text.
The sections below explain each stage, for running one by hand.

## Running a hunt

The operator loads the real keys first and removes them afterwards:

```bash
./setup/use-real-keys.sh
./setup/hunt.sh runs/apps/NAME-hunt NAME runs/apps/NAME-hunt/hunt.json
./setup/use-real-keys.sh off
```

`hunt.json` is written by a person and says what can be proved on this copy:

```json
{"cases": {"ssrf": "real-a-proof"}, "notes": "How the app is set up and what the test address is."}
```

**One area per hunt.** A hunt of a whole app tends to read a lot, test little and stop early.
Add an `area`, and the hunt covers only those files:

```json
{"cases": {"idor": "..."}, "notes": "...",
 "area": {"name": "orders", "files": ["src/orders.js"], "focus": "Optional advice.", "min_tests": 8}}
```

It then cannot finish until every entry point in those files is closed and at least
`min_tests` different tests were sent. Closing one takes a test, or the exact line that
protects it, which is checked against the source. If the model gives up or runs into a
limit first, the hunt ends as `NOT FINISHED` and lists what is left. `coverage.json` shows how
each entry point ended. A person should still read the `protected` ones: the line is real,
but the model decided that it is enough. To split a whole app into areas of about 12 entry points:

```bash
python3 hunter/cli.py areas runs/apps/NAME runs/apps/NAME/hunt.json runs/apps/NAME/areas
```

Each area is a hunt of its own, with its own name, spending cap and 40 drafts.
A very large file is split into parts by line. In files without any route, the map lists functions
that take a web request, because their routes may be set up somewhere else.

A hunter that has read for a while and written down too few suspicions is told so, after a fifth and
again after two fifths of its turns. In our practice test a cheap model once read for all its turns
and saved nothing.

**Reading only.** With `"cases": {}` a hunt needs no running copy of the app. It reads the area,
writes down suspicions and saves what it finds as leads, for about a tenth of the price. Use it for
a first look at a project before setting it up. Several can run at the same time. `"role": "read_cheap"`
uses DeepSeek instead of Kimi.

**Second pass.** Once every entry point is closed, the hunter must list at least 3 rules that
grant access, try to make each one true from its own account, and send at least 4 new tests with
several requests. It records each with `close_rule`: the exact line, and either a new test or the line
that blocks every attempt. Set `min_rules` in the area to change the number, or to 0 to leave
the pass out. If the 40 tests run out first, the hunt may finish, and its summary says so.

**Suspicions first.** In an area hunt the hunter cannot test until it has written down at least 6
suspicions with `note_suspicion`: a line of code, what it takes for granted, and what an attacker
would send. It must settle each one with `settle_suspicion` as tested, blocked by another line, or
saved as a lead. Set `min_suspicions` in the area to change the number, or to 0 to leave them out.

**Fresh hunter.** When the first hunter finishes, a second conversation starts with no memory of it.
It gets the first one's notes, at least 3 suspicions and 8 new tests to do, and the tries the
first one was not allowed to use: 10 of the 40, plus any left over. Both share the same spending
cap. Its transcript is saved as `fresh-transcript.jsonl`. Set `"fresh": false` in the area to
leave it out; the first hunter then gets all 40.

A hunt that only reads can get a second reader instead. `bughound scan` only asks for it with `--second-look`, because it costs about as much as the
reading and seldom finds something serious. On a project that was read before, that adds the second look alone. The second reader receives every suspicion that the first one dismissed or left open,
with the reasons, and has to follow each one to the last line that uses the value. What gets through
is saved as a lead. It has its own cap (`recheck` in `hunter/config.json`), its transcript is saved as
`recheck-transcript.jsonl`, and `"recheck": false` in the area leaves it out. It may look at the code 30 times
before it has to answer something, and 6 more times for each answer. In every run, only 5 more looks are left
after the warning that a limit is near.

**Comparing.** Each reader sees one part of the app, so nobody notices that signing up skips a step that logging
in takes. After all areas were read, `setup/scan.py` runs one more hunt with `"role": "compare"`. It gets a list of
every entry point with the line that protects it (`"compare"` in the hunt config), and has to name pairs of places
that do the same job and how they differ. The pairs are saved as `compare.json`. It has its own cap of $0.40.

**Replaying requests.** Reading misses a check that is only forgotten in one place. So once the app is set up,
`setup/scan.py` also runs `setup/replay.py`. DeepSeek writes one ordinary request for every address, for 1 to 10 cents,
and plain code does the rest on fresh copies, for free and in 1 to 10 minutes. Two users each go through the whole list with
their own records. Then the other user and a visitor open the same pages, send the same changes, and put a single ID of the
first user into their own requests. Every saved text has a mark, so it is plain where a private one shows up. It also tries
a sign-in again after signing out or changing the password. What stood out is repeated with only the requests it needs, and
goes on the list as a lead together with those requests, at most 12 per project. What does not show again is dropped, and
one cause on many pages is one lead. Requests that end the user's own sign-in or share a record on purpose are found by
trying them, and wait until last. The second opinion decides whether the app
means it that way and proves it. It sees nothing that a request with somebody else's sign-in cannot show, such as script
injection or a server that hangs. By hand, with the real keys loaded:

```bash
python3 setup/replay.py runs/snapshots/APP APP
```

The list is kept in `runs/hunts/APP-read-replay/list.json`, so running it again costs nothing.

The addresses of a Python app come from its map. Those of a Node app come from `hunter/routes.py`, because a Node app often writes
an address in pieces that are spread over several files. It puts them together for Express, Koa, Fastify, Hono and NestJS, and for
Next.js (`pages/api` and `route.ts`), SvelteKit and Nuxt, where the name of the file is the address. The model gets the files with
the addresses and what those import. A part that the app puts together while it runs is marked, and the model looks it up. Apps with
a way of their own, such as ThinkJS controllers, tRPC or GraphQL, give no addresses, or not all of them. If there
are none, the replay says so and the scan goes on without it.

**Memory.** A build keeps the packages of the app in memory. It may use 60% of what Docker has, at least 4 GB and at most 10 GB.
Of that, 60% is for the packages and 40% for the compiler of a Node app. An app with 3 GB of packages needs a computer on which
Docker has about 10 GB. The running copy of an app may use up to 1.5 GB.

**Disk space.** Docker keeps the steps of every build, up to 7 GB each time a big app is built, and never clears them by itself. So
after each app build `setup/build_app.py` clears the oldest steps of app builds, until about 20 GB of them are left. Those that an
image still uses do not count. Images, copies, results and the steps of the tool's own images stay. An app whose steps are gone takes about a minute longer to build again. The disk file
of WSL on Windows does not get smaller by itself, but the freed space is used again.

**Several requests.** The hunter can put requests before and after the main one, up to 8 in
all. The planted secret may come back in the main reply or a later one, but not before the
payload was sent. The control sends the same requests with the harmless value and must stay
silent in every reply.

**Changes to someone else's data.** A `data_change` case needs a `check_program`: your own
program in `proof_files` (Python, or Node if its name ends in `.mjs`) that reads `{}` on stdin and prints `{"state": "<sha256>"}` for everything the
victim owns. The manager runs it before and after the requests. The attack must change the
hash both times and the control must not. Leave out anything the app changes by itself.
Give the hunter only the attacker's login, because the check cannot tell who was logged in.

Results go to `runs/hunts/NAME/`. A hunt stops at its spending cap, at a turn or time
limit, or when the model repeats itself. Run the same command to continue one that
stopped. `NOT FINISHED` never means "no bugs". Transcripts and costs are also kept in the
`bughunter_hunts` volume, which `stop.sh` does not remove. The copy of the app's code in it is deleted
after every step, and a continued hunt gets a new one.

Start each new hunt from freshly started containers, because the draft count belongs to one
hunt. Never restart them to get more tries in the same hunt.

### One list for a whole project

```bash
python3 hunter/cli.py known runs/snapshots/APP runs/APP-known.json
python3 hunter/cli.py combine runs/APP-all runs/hunts/APP-* --known runs/APP-known.json
```

The first command downloads the project's newest public issues, pull requests and advisories.
Nothing about a finding is sent; the comparison happens here. It also says how many
commits the project made after our copy, and saves its rules for reporting next to the list. Run it
before a paid hunt, and take a newer copy if there is one. A finding in a file that changed since is
marked "may be fixed". Show a bug again on the newest code, with live settings (debug off, a real web
server), before you report it. The second merges findings that
describe the same bug, ranks them, and marks what may be known already. It can miss a
duplicate, so search by hand before reporting anything.

An issue that the project closed as "not planned" counts as turned down, unless a label says that it was only stale, a
duplicate or short of information. A bug that the second opinion recognises as such an issue is labelled "Turned down" and
gets no draft report, even with a proof. It stays on the list, because a project can be wrong. The reviewing model is not
told about it, so it judges the bug like any other. A bot that closes old issues without a label looks the same as a
refusal, so read the issue.

### A second opinion

```bash
./setup/use-real-keys.sh
python3 setup/second_opinion.py runs/snapshots/APP runs/APP-all --app APP
./setup/use-real-keys.sh off
```

Another model tries to show that each finding on the list is wrong: Kimi for everything rated critical, high or medium. With `--app`, it can send
requests to a throwaway copy made from an automatic setup, in a container without a network. It
may only call a finding wrong with such a test, or with the exact line of code that stops it.
Those go to the end of the list with the reason. Nothing is deleted, and a proven bug stays
proven. Every group of four findings has its own cap of $1.20, and usually costs $0.30 to $0.70. A group that reaches it can
still give its verdicts, in up to three short replies that may cost $0.30 more: it says `unsure` and what is missing where it did not test enough. `--limit` caps the
whole run ($10 if you do not say): findings that no longer fit stay unchecked, and a second run goes on with them. `--only` takes the ids of the findings to check; without it, all of them are checked. Findings rated low come last and go to DeepSeek, for about 1 cent each. The reviewer
also sees up to two sets of requests that already worked on this copy. Before the first check, a
cheap model folds findings that one fix would solve into one; the others are kept inside it. On its first real list, 11 findings
from one app, it agreed with all three answers already known from testing by hand, in 4 minutes for
$0.28. It rated one other finding too high, from harm it had only read about.

The reviewer must also prove what holds. It writes down who sends each request (the attacker, the
owner, an admin or a visitor) and which answer settles it. `hunter/confirm.py` then decides without
a model, outside the reviewer's container:

- The attacker never uses a login or password of somebody else. Anything else that cannot be guessed is listed as something the attacker must know.
- There is a fair comparison: with a login that works, a request where the app does refuse. A made-up login does not count, and
  neither does a refusal about something else: the request must concern the same data, page or record. For `read`,
  somebody who may see the data sends the very same request and gets it.
- It works on two fresh copies, each with its own random mark.

The instructions show one whole example per kind (`FORMS` in `hunter/challenge.py`), and a test sends each one through the real
rules. Slips that say nothing about the bug are repaired by plain code before the rules look: a login that was left out, a
saved value with a name too short to say what it is, or a comparison that follows from the other requests. The rules
themselves are the same for a repaired proof.
From the second refused plan for a claim on, the answer shows the form of that kind again, and says so if the very same plan was sent before.

It knows fourteen kinds: `read`, `ended` (old access still works), `write`, `removed` and `other_site` (see below), `markup` (a live tag on another
user's page; no browser runs it), `redirect`, four about the server itself: `file_read` (a secret file outside
the app), `file_write` (a file at a place the attacker chose), `server_runs` (the server works out a product of two
random numbers, for commands, unsafe loading and templates) and `server_opens` (the server opens an address that only it can
reach), `busy` (one small request makes the server or its background worker work for 5 seconds or more), `at_once` (a limit that holds when
requests come one after the other breaks when they come at the same moment; this takes three to four copies) and `default_key`
(a login token signed with the key that the project ships opens somebody else's account). For the last one, the copy starts
without the signing key that our setup normally gives it, so the app uses its own default. The key must stand in a file of the
project that is no test or example, and the same token signed with a random key must be refused. It covers tokens of the common
JWT kind that are sent in a header (HS256, HS384, HS512), not the signed session cookies of Flask or Django.

`ended` needs a request that really ends the access: if the app refuses it, nothing has ended. A sign-out only ends the login
that signs out, because most apps rightly keep other browsers signed in. So the owner signs out with the very login that the
attacker has, as if it was copied from that browser, and that login must still work afterwards. A sign-out from all devices, a new
password or a deleted account should end every login, so there the attacker may have a login of their own.

`removed` shows that the attacker deletes something of somebody else. First the attacker tries the normal way and is refused, and the
owner still sees the data, because some apps answer a refusal and a deletion alike. After that only the attacker sends requests, and
then the owner's same request must come back without the data. Two things do not count: data that is also gone on a third copy where
the attack is left out, and an answer that a visitor without a login gets too, because then the owner may only be signed out.

`other_site` shows that another website can change something through the browser of somebody who is signed in (CSRF). The proof only says
which link is opened or which form is sent. The copy remembers how the app set each cookie, and then sends what a browser would:

| The app set the cookie with | A link (GET) | A form (POST) |
|---|---|---|
| `SameSite=Strict` | not sent | not sent |
| `SameSite=Lax` | sent | not sent |
| `SameSite=None` and `Secure` | sent | sent |
| `SameSite=None` without `Secure` | not sent, browsers refuse it | not sent |
| no `SameSite` | sent | sent by Firefox and Safari; by Chrome and Edge only for two minutes after the app set it |

It also adds the headers that tell the app where the request comes from. A form token or any other header cannot be used, because another
website cannot read or add them. JSON requests are left out too, although an app can allow those for other websites. The same page is opened
right before and right after, and its answer must change. On a third copy the browser is not signed in, and there nothing may change.
Signing somebody out does not count. The rules come from Mozilla's reference for `Set-Cookie`, checked on 2026-12-27. No real browser runs.

**Emails.** Every copy has a small mail server (in `docker/kit/start.py`) at `127.0.0.1:1025`, without encryption and with any login or none. It
keeps the last 100 emails in memory and sends nothing on. A request to `/bughunter-mail/ADDRESS` does not go to the app: it
answers with the last five emails to that address, the newest first, as text with all links, or with 404 if there are none. It waits up
to three seconds for an email that the request before it may have caused. The setup can use it to confirm a sign-up, and the
reviewer to test password resets and invitations. In a proof, nobody reads the emails of somebody else: the attacker may only open
the address that only they sign up or sign in with, or a new one that starts with `attacker`, and may not use a value that
came in another person's email. Bugs that start with a stolen email can be tested, but not proven. The app only sends email
if its setup says so, so an app that was set up before 2026-12-28 needs a new setup for it.

**Signing in through another service.** Every copy also has a small sign-in service (OpenID Connect, in the same file) at
`http://127.0.0.1:1026`. It stands in for the one that a company or a home server runs, takes any client ID and secret, and signs its
answers with a new key in every copy. A POST to `/bughunter-signin/ADDRESS` with `{"verified": true}` or `false` does not go to the
app: it stands for a person who signs in there with that address. With `"at"`, the address to which the app sent the browser, the
answer also has the way back to the app. `false` means that nobody checked whether the address is theirs, and an app that gives them
somebody else's account anyway has a bug. In a proof only the attacker may use an unchecked address. A checked one must be theirs
alone, and nobody uses a code that another person got. A proof does not count if our own setup tells the app to trust every address.
If our setup turned off the check of ordinary sign-ups, the draft asks you to compare that with what the project ships. The report
says which kind of sign-in service the bug needs. Apps that only know fixed services such as Google cannot use it, and an app that
was set up before 2026-12-28 needs a new setup for it.

The model that sets up an app forgot this service on its first try. So once a setup works, `setup/auto_setup.py` searches the code for
settings such as `OIDC_DISCOVERY_URL`. If there is one and the setup neither uses the service nor says why not, it shows the model the
file and line, once. The model then connects the service and signs a third person in through it, which shows that it works, or gives a
reason. The setup that worked before is kept in any case. The last line of `setup.log` says how it ended.

A proof shows what the app did. Whether the project wants that is for you to decide. Repeat all saved proofs for free, also on a newer version of the project:

```bash
python3 setup/second_opinion.py runs/snapshots/APP runs/APP-all --app APP-NEW --rerun
```

### Is a change an improvement?

`setup/known_answers.py` asks the second opinion about findings whose answer is known, and counts how many real ones it
proves, how many wrong ones it believes, how often its proofs are refused, and what that costs. Run it before and after a
change to the prompts or the proof code:

```
python3 setup/known_answers.py runs/known-answers --check        # free: the answers themselves
python3 setup/known_answers.py runs/known-answers --run before   # loads the real keys itself, and puts the fake ones back
```

Add `--role challenge` to give DeepSeek the same test.

The model answers a little differently every time, so a difference of one finding means nothing.

### Seeing a finding in the code

```bash
./bughound show
```

This writes a page for every project to `runs/overview/viewer/` with `setup/viewer.py`, without a model or a cost, and opens the
list of projects. The findings are on the left, the worst first. Next to them is what the bug is,
how it was proven and the draft report, and on the right the whole file with the lines that matter marked and numbered. The
keys `j` and `k` go to the next and the previous finding, `n` and `p` through the lines. An address that ends in `#ID` opens
that finding.

The yellow lines come from the model that read the code, and the green ones were added by the one that checked it. A line that
the saved code does not have is named as such.

The code and the findings come from strangers and from models, so a page shows them only as text. It runs no script but its own
and loads nothing from anywhere. The pages show bugs that are not public, so keep them private.

### Which hunt to look at first

```bash
python3 setup/overview.py
```

This writes `runs/overview/` from the saved lists, without a model or a cost. Open `overview.xlsx` first: one row per hunt,
the most serious one on top, with the number of bugs per severity, how many were seen working and the next step. Only bugs
that are real or likely real count there. A click on the name opens the page of that hunt in `hunts/`, with the bugs to act
on, your notes, the small bugs, what is still to check and what was dropped. The second sheet lists every finding.

The pages are written again each time, so keep your own words in two files next to the list, in `runs/hunts/NAME-all/`:

- `notes.md`: notes about the hunt. A first line such as `Next: Report the import bug` becomes the next step.
- `hand.json`: what you found out yourself, by the id of the finding. The verdict is `real`, `known` for already public, or
  `no`: `{"some-id": {"verdict": "real", "severity": "low", "note": "Only changes a counter."}}`

Keep the whole folder private.

### Reports

Each proven bug gets its own report for the app's developers in `runs/hunts/NAME/bugs/`:
summary, suggested severity, steps, curl commands, cause with links, and fix. The
commands come from the saved proof, not from the model. `report.md` is private and
lists what is left to do. A test checks that curl sends what the proof script sent.

Write `about.json` next to the snapshot to explain our copy. The model never sees it.
Every part is optional:

```json
{"name": "App", "version": "1.2", "latest": "1.2 is the latest release and still has it",
 "settings": "Sharing is switched on.", "setup": ["Create two accounts, A and B."],
 "secrets": {"the login token used in our copy": "TOKEN_A"}}
```

`secrets` replaces our logins with a name. After editing the file, run
`python3 hunter/cli.py report runs/hunts/NAME --about runs/apps/APP/about.json --again`.
Without `--again`, a bug report that exists is kept, because it may hold your edits.

## Building a real app

`setup/build_app.py` turns a snapshot into the image that the `real-a` case uses. It
handles one app at a time, and works with npm, pnpm, Yarn and pip apps.

```bash
python3 hunter/cli.py snapshot /path/to/repo runs/apps/NAME
python3 setup/build_app.py runs/apps/NAME/app.json
./setup/real-a.sh start && ./setup/real-a.sh isolate && ./setup/real-a.sh smoke
./setup/real-a.sh cleanup
```

You write `app.json`. It stays in the uncommitted `runs/` folder:

```json
{
  "start": ["node", "server.js", "--port", "8080"],
  "build": [["npm", "run", "build"]],
  "env": {"DATABASE_URL": "sqlite:////tmp/app.db"},
  "smoke": [{"path": "/", "status": 200}]
}
```

| Setting | Meaning |
|---|---|
| `start` | Required. The app must listen on `0.0.0.0:8080` and write only to `/tmp`. |
| `build` | Commands that need the app's own code. Often not needed. |
| `dev` | `true` also installs development packages, which builds often need |
| `directory` | The app's folder, if it is not the top one |
| `install` | `npm`, `pnpm`, `yarn` (version 1), `yarn4` (2 or later) or `pip`. Found from the lockfile if left out. |
| `node` | For Node apps: `"22"`, `"24"` or `"26"`, pinned images. Packages with C code are then compiled in the build step, and `postgres`, `redis` and `docker/kit` work as for Python apps. |
| `only` | For one lockfile that covers several packages: the folders that are needed, such as `["apps/server"]`. |
| `writable` | Folders inside the project that the app writes to. They become links to `/tmp`, and keep the files they come with. |
| `workspaces` | For npm: the linked package folders the app needs. These may be installed without a lockfile, so versions can differ between builds. |
| `base` | With `"install": "image"`: start from the image the app's developers publish, pinned as `name:tag@sha256:...`. For Python apps that need system libraries. Nothing else is downloaded, and the app's source from the snapshot is put in `/app`. |
| `requirements`, `packages` | For Python: another requirements file, or a list of packages |
| `postgres` | For apps that use `docker/kit`: `true` adds PostgreSQL 16 from a pinned Python package. The kit starts it empty before the app: `127.0.0.1:5432`, user, password and database `app`, at most 8 connections. Its own extensions come from a second pinned package, whose checksum is checked. |
| `redis` | The same for Redis 6.2, on `127.0.0.1:6379` without a password. A Python app needs `python` 3.11 or 3.12 for it. |
| `env` | Practice values only, never real keys |
| `proof_files` | A folder of setup and check programs for a proof, copied to `/opt/bughunter` |
| `smoke` | Normal requests that show the app works. Replaces `runs/real-a/smoke.json`. |

**Proof cases.** A case such as `real-a-proof` in `docker/manager/cases.json` has a bug
type, a harmless `control_payload`, and `control_status` if the app answers that request
with another status. `"heavy": true` gives a large app 2 processor cores, up to 1.5 GB, 128 processes instead of 64, and 35
seconds to start, instead of half a core, 256 MB and 10 seconds. Set `"case"` in the config file to build for it. `proof_files` must
contain `seed.py`; it may also hold the app's practice settings. The builder also puts the
source in the `bughunter_case_sources` volume, which the verifier reads to check citations,
so start the project's containers first.

**Accounts without custom code.** `docker/kit/` starts any app and creates its accounts with
ordinary requests, listed in `accounts.json`: how to start it, up to two
background `workers` that run next to it, the requests that sign up, log in
and add records, the request that saves the secret as the other user, and checks that the owner
can see it and the hunter cannot. The hunter sends a stand-in such as `TOKEN_A`, and the kit swaps
in the real login, so random tokens are no problem. It never swaps in the other user's,
and that user's password is random on every start, so the hunter cannot sign in as them.
`start.py --check` tries all of it and says which request failed. It needs Python in the image, which
the pinned Node images have. It has run eleven real Python projects and
three Node ones so far.

**Letting a cheap model do the setup.** `python3 setup/auto_setup.py SNAPSHOT NAME` has DeepSeek
read the project and fill in the install settings and `accounts.json`. Each suggestion is checked,
built and tried in a container without a network, and the model gets the error if it fails. It
stops after 8 tries or $0.40. A pass means that the app runs, the owner sees a test secret and
the hunter does not. The result in `runs/apps/NAME/` looks like a setup made by hand, and uses the
shared case `project-access`, so a new project needs no change to this repo. It covers Python apps
for Python 3.11 to 3.14 and Node apps for Node 22 to 26, also with PostgreSQL, Redis or background
workers. Plain code decides which of the two a project is, by where its web addresses are, and the
model only reads the instructions for that one (`prompts/setup-python.md` or `prompts/setup-node.md`). In the nine scans so far it
cost $0.01 to $0.09 per project. The first three Node apps, with npm, pnpm and Yarn 4, cost $0.01 to $0.08. Load the real keys first, and unload them afterwards; `setup/scan.py` does that itself.

**What to put in the practice data.** The `seed` program decides what an `idor` proof can show.
Besides the victim's private records, add records whose access has ended, with the secret in
them: one the victim shared with the attacker and then deleted, one shared and then made
private again, and a group or pairing the attacker used to be in. Use the app's own delete and
unshare code to end the access, so the data looks as it would in real use. Only add such a
record if the app itself treats the access as over, for example because its list no longer
shows it. Then say in the notes which IDs they are.

**Why it works in two steps.** Install scripts are the usual way a bad package
attacks a build. The download step has internet but turns those scripts off and
mounts its folders so nothing in them can run. The build step can run code but has no
network. The app's own Dockerfile and `.npmrc` are never used, and neither are plugins, hook files or
settings of pnpm and Yarn that load code. pnpm and Yarn 4 themselves come from npm by checksum
(`setup/node_app.py`). Two things that install scripts normally do are made up for: packages with C
code are compiled in the build step. Python packages that exist only as source are fetched
with their checksum, without running anything from them, and then built in a container of their own
without a network or a compiler. The database programs of Prisma are fetched by plain code
from Prisma's server and compared with the checksum it gives.
Next.js gets stand-in answers for Google Fonts, because it asks for them while it builds.

**Tested on 2026-12-24** with a small Flask app (pip), a small TypeScript app with a
build step (npm) and `real-a` (Yarn). Each started, passed 49 hardening and 112 network
checks, and answered its normal requests.

**Not supported yet:** Python packages that have to be compiled here, packages that download files
while installing (other than Prisma), Node packages that need system libraries, and apps that need
another database server than PostgreSQL or Redis, such as MongoDB or MySQL. PostgreSQL has its
own extensions and `vector`, but not others such as PostGIS, and `uuid-ossp` only makes random IDs. The model may
write a simple stand-in for searching, and says so in the notes.

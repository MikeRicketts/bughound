# real-a setup-only build and smoke

**Finished on 2026-12-24. Kept as a record; `docs/work-split.md` has the current state.**

Operator-approved scope: one already supplied source snapshot, one official pinned
Node image and its lockfile packages. No other downloads, sudo, firewall/network
or privilege changes, database, hunter, bug testing, new bug types, or push.
Committed records use only `real-a`; source, identity, host paths and smoke route
configuration remain in gitignored `runs/real-a`.

## Fixed sequence

- [x] Write failing contract, lockfile, snapshot, smoke and trusted-sidecar tests first.
- [x] Record a deterministic source SHA-256 and reject links/special files.
- [x] Record the Docker-group exception in `AGENTS.md`; solve it before any unfamiliar repo.
- [x] Rebuild manager/verifier locally without pulls, recreate them, and compare running image IDs.
- [x] Verify pinned Node, bundled Yarn 1, npm and find offline under hardened `runsc`.
- [x] Stop fetch and the placeholder builder; require an empty build-network container map.
- [x] Install production packages with frozen Yarn lock and all install scripts disabled.
- [x] Validate the copied regular-file dependency tree; never restore links or enable scripts.
- [x] Build from the pinned Node image with only COPY/metadata and `--network none`.
- [x] Start manager-created `real-a` app/probe/witness/canary on port 8080 with existing limits.
- [x] Run complete network/hardening checks using a trusted configured `runsc` sidecar.
- [x] Freshly reset, then run generic bounded normal-request smoke checks from the trusted probe.
- [x] Remove all real-a containers, sidecar state, image and untrusted build trees; retain bounded logs/hashes.
- [x] Restore the owned stack, run the full suite, complete review records, and report once.

## Guarantees

- Builder: UID/GID 10001, `runsc`, read-only root, all capabilities dropped,
  no-new-privileges, no socket/keys/GPU/host binds, 15-minute timeout, 1 CPU,
  2 GiB memory, 256 PIDs and at most 1 GiB tmpfs.
- Runtime: existing manager settings, including `runsc`, UID/GID 10001,
  read-only root, 64 MiB tmpfs, 0.5 CPU, 256 MiB memory, 64 PIDs, no published
  ports, no restart and one-hour TTL. No database or firewall changes.
- Smoke expectations stay outside git. The committed runner accepts only bounded
  generic status/body/substring/JSON assertions and never emits response bodies.
- Standalone Node and real-target tests never auto-run in the ordinary suite.
- Any failure is `SETUP INCOMPLETE`; cleanup is mandatory and a cleanup failure
  blocks owned restart and the full suite.

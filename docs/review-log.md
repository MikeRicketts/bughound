# Review log

One row per reviewed stage. "Confirmed" means the author reproduced the problem or
proved it from the code. If reviews stop finding confirmed problems over several
stages, or most findings are rejected, change the reviewer or its instructions.

| Date | Stage or commits | Rounds | Confirmed (blocker / important / minor) | Rejected | Bugs found later that review missed |
|---|---|---|---|---|---|
| 2026-12-24 | 3.1 `b570a8e..b538a2c`. Design changed: added trusted proof-family/executor binding, structural slots, strict parsing and end-to-end observed-traffic enforcement; focused real result 32/0/0. Full suite `runs/isolation/20261224T053130Z.log`, SHA-256 `ae7d0584877bf55f687b94bc4f5de6b25531937c53afc347ee164d8437200e92`: 20 passed, 0 failed, 0 not run. | 3 | 0 / 2 / 5 | Manifest-only executor: replaces the approved frozen-script model and is not simpler across later stages; no code findings rejected. | None known. |
| 2026-12-24 | 3.2 `4387a2e..35410bb`. Design changed: final-only one-shot sealing, PID 1 evidence, dispatch-time admission, independent arm hashes and bounded complete reads; response selectors deferred to 3.5. R3-4/R3-5 reviewed. Focused real result 24/0/0. Full suite `runs/isolation/20261224T071417Z.log`, SHA-256 `1bd4517c21925d840f554ca4aecc6a70874c1963e2a663fa72fcfb8955066e0d`: 21 passed, 0 failed, 0 not run. | 3 | 2 / 4 / 8 | None. | None known. |

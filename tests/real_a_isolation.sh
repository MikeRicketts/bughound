#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CASE_ID=real-a bash "$ROOT/tests/11_target_hardening.sh"
CASE_ID=real-a bash "$ROOT/tests/02_target_network.sh"

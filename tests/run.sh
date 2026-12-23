#!/usr/bin/env bash
# Run helper self-tests even without Docker; every other prerequisite failure fails.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_DIR="$ROOT/runs/isolation"
mkdir -p "$LOG_DIR"
LOG_FILE="$LOG_DIR/$(date -u +%Y%m%dT%H%M%SZ).log"
export BUG_HUNTER_TEST_RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"

run_all() {
  local tests=("$ROOT"/tests/[0-9][0-9]_*.sh)
  local passed=0 failed=0 executed=0 not_run=0 test name prerequisite=""

  printf 'Bughunter isolation suite\nUTC: %s\nLog: %s\nTests found: %d\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$LOG_FILE" "${#tests[@]}"

  printf '\n===== 00_helper_selftests.sh =====\n'
  if bash "$ROOT/tests/00_helper_selftests.sh"; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
  fi
  executed=1

  if ! command -v docker >/dev/null 2>&1; then
    prerequisite="docker CLI was not found"
  elif ! docker info >/dev/null 2>&1; then
    prerequisite="Docker daemon is not accessible without sudo"
  elif ! docker compose version >/dev/null 2>&1; then
    prerequisite="Docker Compose plugin is unavailable"
  elif [[ ! -f "$ROOT/docker/compose.yaml" ]]; then
    prerequisite="docker/compose.yaml does not exist"
  fi

  if [[ -n "$prerequisite" ]]; then
    not_run=$((${#tests[@]} - executed))
    printf 'FAIL prerequisite: %s.\n' "$prerequisite"
    printf 'RESULT: %d test files passed; %d failed; %d not run; suite FAILED.\n' \
      "$passed" "$failed" "$not_run"
    return 1
  fi

  for test in "${tests[@]}"; do
    name="$(basename "$test")"
    [[ "$name" == 00_helper_selftests.sh ]] && continue
    printf '\n===== %s =====\n' "$name"
    if bash "$test"; then
      passed=$((passed + 1))
    else
      failed=$((failed + 1))
    fi
    executed=$((executed + 1))
  done

  not_run=$((${#tests[@]} - executed))
  printf '\nRESULT: %d test files passed; %d failed; %d not run.\n' \
    "$passed" "$failed" "$not_run"
  if ((failed || not_run || passed != ${#tests[@]})); then
    printf 'SUITE FAILED\n'
    return 1
  fi
  printf 'SUITE PASSED\n'
  return 0
}

run_all 2>&1 | tee "$LOG_FILE"
exit "${PIPESTATUS[0]}"

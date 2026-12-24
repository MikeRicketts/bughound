#!/usr/bin/env bash
# Run helper self-tests even without Docker; every other prerequisite failure fails.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_DIR="$ROOT/runs/isolation"
mkdir -p "$LOG_DIR" /tmp/opencode  # Two proof tests keep temporary files there.
LOG_FILE="$LOG_DIR/$(date -u +%Y%m%dT%H%M%SZ).log"
export BUG_HUNTER_TEST_RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"

unset BUGHUNTER_DEEPSEEK_KEY BUGHUNTER_OPENROUTER_KEY

# These only read settings and never replace a container, so they run together first.
# The rest share one app slot, one manager and the firewall counters. Keep them in order.
TOGETHER=(00_helper_selftests.sh 01_windows_interop.sh 08_docker_access.sh 09_gpu.sh
  10_api_keys.sh 11_target_hardening.sh 24_real_a_contract.sh)

run_all() {
  local tests=("$ROOT"/tests/[0-9][0-9]_*.sh)
  local passed=0 failed=0 executed=0 not_run=0 test name status seconds prerequisite=""

  printf 'Bughunter isolation suite\nUTC: %s\nLog: %s\nTests found: %d\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$LOG_FILE" "${#tests[@]}"

  if ! command -v docker >/dev/null 2>&1; then
    prerequisite="docker CLI was not found"
  elif ! docker info >/dev/null 2>&1; then
    prerequisite="Docker daemon is not accessible without sudo"
  elif ! docker compose version >/dev/null 2>&1; then
    prerequisite="Docker Compose plugin is unavailable"
  elif [[ ! -f "$ROOT/docker/compose.yaml" ]]; then
    prerequisite="docker/compose.yaml does not exist"
  fi

  # Tests print settings and use the fake keys, so they must never run with real ones.
  if [[ -z "$prerequisite" ]] && docker exec bughunter-agent sh -c \
    'case "$DEEPSEEK_API_KEY:$OPENROUTER_API_KEY:$ZAI_API_KEY" in FAKE_*:FAKE_*:FAKE_*) exit 1 ;; esac' \
    2>/dev/null; then
    prerequisite="the agent has real API keys; run ./setup/use-real-keys.sh off"
  fi

  if [[ -n "$prerequisite" ]]; then
    printf '\n===== 00_helper_selftests.sh =====\n'
    if bash "$ROOT/tests/00_helper_selftests.sh"; then passed=1; else failed=1; fi
    executed=1
    not_run=$((${#tests[@]} - executed))
    printf 'FAIL prerequisite: %s.\n' "$prerequisite"
    printf 'RESULT: %d test files passed; %d failed; %d not run; suite FAILED.\n' \
      "$passed" "$failed" "$not_run"
    return 1
  fi

  local began output
  output="$(mktemp -d)"
  for name in "${TOGETHER[@]}"; do
    (
      began=$SECONDS
      bash "$ROOT/tests/$name" >"$output/$name.log" 2>&1
      printf '%d %d\n' "$?" "$((SECONDS - began))" >"$output/$name.status"
    ) &
  done
  wait
  for name in "${TOGETHER[@]}"; do
    printf '\n===== %s =====\n' "$name"
    cat "$output/$name.log"
    read -r status seconds <"$output/$name.status" || { status=1; seconds=0; }
    printf 'TIME: %s took %d seconds.\n' "$name" "$seconds"
    if [[ "$status" == 0 ]]; then passed=$((passed + 1)); else failed=$((failed + 1)); fi
    executed=$((executed + 1))
  done
  rm -rf "$output"

  for test in "${tests[@]}"; do
    name="$(basename "$test")"
    [[ " ${TOGETHER[*]} " == *" $name "* ]] && continue
    printf '\n===== %s =====\n' "$name"
    began=$SECONDS
    if bash "$test"; then
      passed=$((passed + 1))
    else
      failed=$((failed + 1))
    fi
    printf 'TIME: %s took %d seconds.\n' "$name" "$((SECONDS - began))"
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

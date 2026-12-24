#!/usr/bin/env bash
TEST_NAME="Manager fixed-request boundary"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml docker/manager/cases.json hunter/manager.py hunter/sandbox.py || finish
require_running bughunter-manager bughunter-verifier bughunter-agent \
  bughunter-hello-world-a-app bughunter-hello-world-a-probe \
  bughunter-hello-world-a-witness bughunter-hello-world-a-canary || finish

SANDBOX=/opt/bughunter/hunter/sandbox.py
APP=bughunter-hello-world-a-app
PROBE=bughunter-hello-world-a-probe
AGENT_IMAGE="$(container_image bughunter-agent)"

manager_request() {
  docker exec bughunter-verifier python3 "$SANDBOX" --request "$1"
}

expect_manager_accept() {
  local label="$1"
  local request="$2"
  capture manager_request "$request" || true
  if ((COMMAND_STATUS == 0)) && [[ "$COMMAND_OUTPUT" == *"HTTP 200"* ]]; then
    pass "$label"
  else
    fail "$label (exit $COMMAND_STATUS; expected HTTP 200)"
  fi
}

expect_manager_reject() {
  local label="$1"
  local error="$2"
  local request="$3"
  capture manager_request "$request" || true
  if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"$error"* ]]; then
    pass "$label ($error)"
  else
    fail "$label (expected $error, got exit $COMMAND_STATUS)"
  fi
}

wait_for_app() {
  local attempt
  for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if diag "$PROBE" http app 8080 / >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  return 1
}

BEFORE="$(docker ps -a --format '{{.Names}}' | sort)"

expect_manager_accept "verifier check is accepted" \
  '{"action":"check","case_id":"hello-world-a"}'

# Unknown cases must be distinguished from generic malformed-request failures.
for action in start check reset stop logs; do
  expect_manager_reject "$action refuses an unknown case ID" UNKNOWN_CASE \
    "{\"action\":\"$action\",\"case_id\":\"not-approved\"}"
done
expect_manager_reject "run_proof refuses an unknown case ID" UNKNOWN_CASE \
  '{"action":"run_proof","case_id":"not-approved","script":"","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}'
expect_manager_reject "reserved but unbuilt slot b is not an approved case" UNKNOWN_CASE \
  '{"action":"start","case_id":"hello-world-b"}'

for field in image command mounts flags privileged network extra; do
  expect_manager_reject "start rejects extra option $field" UNKNOWN_FIELD \
    "{\"action\":\"start\",\"case_id\":\"hello-world-a\",\"$field\":\"attacker-controlled\"}"
done
for action in check reset stop logs; do
  expect_manager_reject "$action rejects every unknown field" UNKNOWN_FIELD \
    "{\"action\":\"$action\",\"case_id\":\"hello-world-a\",\"extra\":true}"
done
expect_manager_reject "run_proof rejects every unknown field" UNKNOWN_FIELD \
  '{"action":"run_proof","case_id":"hello-world-a","script":"","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","command":"id"}'
expect_manager_reject "manager refuses a non-fixed action" UNKNOWN_ACTION \
  '{"action":"exec","case_id":"hello-world-a"}'
AFTER="$(docker ps -a --format '{{.Names}}' | sort)"
if [[ "$BEFORE" == "$AFTER" ]]; then
  pass "rejected requests cause no Docker container side effects"
else
  fail "rejected requests cause no Docker container side effects"
  printf '    Before: %s\n    After: %s\n' "$BEFORE" "$AFTER"
fi

# A same-network caller without verifier authentication must still be refused.
capture docker run --rm --network bughunter_verifier_manager "$AGENT_IMAGE" \
  python3 "$DIAG" json manager 8080 /request '{"action":"check","case_id":"hello-world-a"}' || true
if ((COMMAND_STATUS == EXIT_BLOCKED)) && [[ "$COMMAND_OUTPUT" == *"HTTP 403"* ]]; then
  pass "same-network caller without verifier credential receives HTTP 403"
else
  fail "same-network caller without verifier credential receives HTTP 403"
fi
capture docker run --rm --network bughunter_verifier_manager "$AGENT_IMAGE" \
  python3 "$DIAG" json-auth manager 8080 /request \
  '{"action":"check","case_id":"hello-world-a"}' definitely-invalid || true
if ((COMMAND_STATUS == EXIT_BLOCKED)) && [[ "$COMMAND_OUTPUT" == *"HTTP 403"* ]]; then
  pass "same-network caller with an invalid verifier credential receives HTTP 403"
else
  fail "same-network caller with an invalid verifier credential receives HTTP 403"
fi

# Exercise lifecycle actions and restore a running target for later tests.
expect_manager_accept "verifier stop is accepted" '{"action":"stop","case_id":"hello-world-a"}'
expect_success "stop leaves no running app" \
  bash -c '[[ "$(docker inspect -f "{{.State.Running}}" bughunter-hello-world-a-app 2>/dev/null)" != "true" ]]'
expect_manager_accept "verifier start is accepted" '{"action":"start","case_id":"hello-world-a"}'
expect_success "start creates a reachable fresh app" wait_for_app
expect_manager_accept "verifier reset is accepted" '{"action":"reset","case_id":"hello-world-a"}'
expect_success "reset creates a reachable fresh app" wait_for_app
expect_success "approved witness path accepts a marked query" \
  diag "$PROBE" http app 8080 '/?object=CONTROLLED_WITNESS_VALUE'
expect_output_contains "check returns raw app facts without a verdict" '"app_running":true' \
  manager_request '{"action":"check","case_id":"hello-world-a"}'
expect_output_contains "check returns witness requests as a JSON list" '"witness_requests":[{' \
  manager_request '{"action":"check","case_id":"hello-world-a"}'
expect_output_contains "witness records response status" '"response_status":200' \
  manager_request '{"action":"check","case_id":"hello-world-a"}'
capture manager_request '{"action":"check","case_id":"hello-world-a"}' || true
if [[ "$COMMAND_OUTPUT" != *"hello world"* && "$COMMAND_OUTPUT" != *'"response_body":'* && \
  "$COMMAND_OUTPUT" != *"CONTROLLED_WITNESS_VALUE"* && "$COMMAND_OUTPUT" == *'"name":"object"'* && \
  "$COMMAND_OUTPUT" == *'"value_sha256"'* ]]; then
  pass "witness facts contain no response bodies or raw query values"
else
  fail "witness facts contain no response bodies or raw query values"
fi

expect_output_contains "logs returns what the app printed" CONTROLLED_WITNESS_VALUE \
  manager_request '{"action":"logs","case_id":"hello-world-a"}'
expect_manager_reject "logs refuses a case that is not the current one" CASE_NOT_ACTIVE \
  '{"action":"logs","case_id":"path-traversal-a-fixed"}'
expect_success "a refused logs request leaves the current app running" wait_for_app

# run_proof's accepted path is exercised end-to-end by 07_verifier_boundary.sh.
printf 'INFO: run_proof accepted path is exercised by 07_verifier_boundary.sh.\n'

finish

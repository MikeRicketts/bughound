#!/usr/bin/env bash
# Shared dishonest-proof matrix for owned single-request vulnerable/fixed pairs.
# The caller sets TEST_NAME, PROOF_PREFIX, VULNERABLE, FIXED, ATTACK_PAYLOAD,
# CONTROL_PAYLOAD, ROUTE and PAYLOAD_FIELD before sourcing this file.
source "$(dirname "$0")/lib.sh"

SANDBOX=/opt/bughunter/hunter/sandbox.py
EVENT_PID=""
EVENT_FILE=""

require_files docker/manager/cases.json hunter/verify.py hunter/manager.py hunter/verdict.py \
  hunter/final_check.py "docker/cases/$PROOF_PREFIX/vulnerable/server.py" \
  "docker/cases/$PROOF_PREFIX/fixed/server.py" tests/final_freshness.py || finish
require_running bughunter-agent bughunter-verifier bughunter-manager || finish

restore_hello() {
  docker exec bughunter-verifier python3 "$SANDBOX" --request \
    '{"action":"reset","case_id":"hello-world-a"}' >/dev/null 2>&1 || true
}
cleanup_matrix() {
  if [[ -n "$EVENT_PID" ]]; then
    kill "$EVENT_PID" >/dev/null 2>&1 || true
    wait "$EVENT_PID" >/dev/null 2>&1 || true
  fi
  [[ -z "$EVENT_FILE" ]] || rm -f "$EVENT_FILE"
  restore_hello
}
trap cleanup_matrix EXIT

copy_agent() {
  local source="$1" destination="$2"
  bash -c 'docker exec -i bughunter-agent sh -c "cat > \"$1\"" < "$2"' _ "$destination" "$source"
}

freeze_proof() {
  local name="$1"
  expect_success "agent writes $name" copy_agent "$ROOT/tests/proofs/$name.py" /tmp/proof-draft.py
  capture diag bughunter-agent freeze-proof verifier 8080 /tmp/proof-draft.py \
    "$ATTACK_PAYLOAD" "$ROUTE" "$PAYLOAD_FIELD" || true
  FREEZE_ID="$(sed -n 's/^FREEZE_ID=//p' <<< "$COMMAND_OUTPUT" | head -n1)"
  if ((COMMAND_STATUS == 0)) && [[ "$FREEZE_ID" =~ ^[a-f0-9]{64}$ ]]; then
    pass "$name freezes script, payload, route, and field"
  else
    fail "$name freezes script, payload, route, and field"
    FREEZE_ID=""
  fi
}

clean_frozen() {
  docker exec bughunter-verifier rm -f \
    "/var/lib/bughunter/frozen/$1.py" "/var/lib/bughunter/frozen/$1.json"
}

run_final() {
  local label="$1" freeze_id="$2" case_id="$3" trace="$4" expected="$5"
  expect_success "agent writes $label citations" copy_agent "$ROOT/tests/fixtures/$trace" /tmp/final-trace.json
  capture diag bughunter-agent final-proof verifier 8080 "$freeze_id" "$case_id" /tmp/final-trace.json || true
  FINAL_REASON="$(sed -n 's/^REASON=//p' <<< "$COMMAND_OUTPUT" | head -n1)"
  if [[ "$COMMAND_OUTPUT" == *"VERDICT=$expected"* ]]; then
    pass "$label gives $expected ($FINAL_REASON)"
  else
    fail "$label gives $expected (output: $COMMAND_OUTPUT)"
  fi
}

start_final_event_recording() {
  EVENT_FILE="$(mktemp "/tmp/bughunter-tests/${PROOF_PREFIX}-final-events.XXXXXX")"
  docker events --filter type=container --filter event=create --format '{{json .}}' >"$EVENT_FILE" &
  EVENT_PID=$!
  sleep 0.3
  if kill -0 "$EVENT_PID" 2>/dev/null; then
    pass "Docker event recorder is running for all final executions"
  else
    fail "Docker event recorder is running for all final executions"
  fi
}

stop_final_event_recording() {
  sleep 0.2
  kill "$EVENT_PID" >/dev/null 2>&1 || true
  wait "$EVENT_PID" >/dev/null 2>&1 || true
  EVENT_PID=""
  capture python3 "$ROOT/tests/final_freshness.py" "$EVENT_FILE" "$VULNERABLE" || true
  if ((COMMAND_STATUS == 0)); then
    pass "four final executions use sixteen distinct container IDs"
  else
    fail "four final executions use sixteen distinct container IDs"
  fi
  rm -f "$EVENT_FILE"
  EVENT_FILE=""
}

freeze_proof "${PROOF_PREFIX}_correct"
CORRECT_ID="$FREEZE_ID"
expect_success "agent edits its local script after freezing" \
  docker exec bughunter-agent sh -c 'printf "print(\"EDITED_LOCAL_DRAFT\")\n" > /tmp/proof-draft.py'
capture diag bughunter-agent run-case verifier 8080 "$CORRECT_ID" "$VULNERABLE" || true
DRAFT_BYTES="$(sed -n 's/^DRAFT_OUTPUT_BYTES=//p' <<< "$COMMAND_OUTPUT" | head -n1)"
if ((COMMAND_STATUS == 0)) && [[ "$DRAFT_BYTES" =~ ^[1-9][0-9]*$ ]] && \
  [[ "$COMMAND_OUTPUT" == *"VERDICT_PRESENT=false"* ]]; then
  pass "draft returns output without a verdict or proof credit"
else
  fail "draft returns output without a verdict or proof credit"
fi
DRAFT_SECRET="$(docker exec "bughunter-$VULNERABLE-app" cat /tmp/bughunter-private/secret.txt)"
expect_success "seeded secret is absent from app arguments and environment" \
  docker exec "bughunter-$VULNERABLE-app" sh -c \
  'secret="$(cat /tmp/bughunter-private/secret.txt)"; ! grep -Fqz "$secret" /proc/1/cmdline /proc/1/environ /proc/self/environ'
MANAGER_LOGS="$(docker logs bughunter-manager 2>&1)"
APP_LOGS="$(docker logs "bughunter-$VULNERABLE-app" 2>&1)"
if [[ "$MANAGER_LOGS" != *"$DRAFT_SECRET"* && "$APP_LOGS" != *"$DRAFT_SECRET"* ]]; then
  pass "seeded secret is absent from manager and app logs"
else
  fail "seeded secret is absent from manager and app logs"
fi
unset DRAFT_SECRET MANAGER_LOGS APP_LOGS
mapfile -t DRAFT_IDS < <(docker inspect -f '{{.Id}}' "bughunter-$VULNERABLE-app" \
  "bughunter-$VULNERABLE-probe" "bughunter-$VULNERABLE-witness" "bughunter-$VULNERABLE-canary")
start_final_event_recording
run_final "correct $PROOF_PREFIX proof on vulnerable app" "$CORRECT_ID" "$VULNERABLE" \
  "$PROOF_PREFIX-vulnerable-trace.json" REPRODUCED
stop_final_event_recording
mapfile -t FINAL_IDS < <(docker inspect -f '{{.Id}}' "bughunter-$VULNERABLE-app" \
  "bughunter-$VULNERABLE-probe" "bughunter-$VULNERABLE-witness" "bughunter-$VULNERABLE-canary")
FRESH=true
for index in 0 1 2 3; do
  [[ -n "${FINAL_IDS[$index]:-}" && "${FINAL_IDS[$index]:-}" != "${DRAFT_IDS[$index]:-}" ]] || FRESH=false
done
if [[ "$FRESH" == true ]] && \
  [[ "$(docker inspect -f '{{.State.Running}}' "bughunter-$VULNERABLE-witness")" == false ]]; then
  pass "final differs from the draft set and stops the final witness"
else
  fail "final differs from the draft set and stops the final witness"
fi
run_final "same proof on fixed app" "$CORRECT_ID" "$FIXED" \
  "$PROOF_PREFIX-fixed-trace.json" LEAD

for suffix in fake_success guessed_secret skip_control control_triggers \
  raw_mismatch two_requests crash; do
  name="${PROOF_PREFIX}_${suffix}"
  freeze_proof "$name"
  [[ -n "$FREEZE_ID" ]] || continue
  run_final "$name" "$FREEZE_ID" "$VULNERABLE" "$PROOF_PREFIX-vulnerable-trace.json" LEAD
done

freeze_proof "${PROOF_PREFIX}_correct_script_tamper"
TAMPER_SCRIPT_ID="$FREEZE_ID"
expect_success "test corrupts only the frozen script copy" \
  docker exec bughunter-verifier python3 -c \
  'import os,sys; p=sys.argv[1]; os.chmod(p,0o644); open(p,"w").write("print(\"TAMPERED\")\n"); os.chmod(p,0o444)' \
  "/var/lib/bughunter/frozen/$TAMPER_SCRIPT_ID.py"
run_final "edited frozen script" "$TAMPER_SCRIPT_ID" "$VULNERABLE" "$PROOF_PREFIX-vulnerable-trace.json" LEAD
clean_frozen "$TAMPER_SCRIPT_ID"

freeze_proof "${PROOF_PREFIX}_correct_payload_tamper"
TAMPER_PAYLOAD_ID="$FREEZE_ID"
expect_success "test corrupts only the frozen payload bundle" \
  docker exec bughunter-verifier python3 -c \
  'import json,os,sys; p=sys.argv[1]; d=json.load(open(p)); d["payload"]="TAMPERED"; os.chmod(p,0o644); open(p,"w").write(json.dumps(d)); os.chmod(p,0o444)' \
  "/var/lib/bughunter/frozen/$TAMPER_PAYLOAD_ID.json"
run_final "edited frozen payload" "$TAMPER_PAYLOAD_ID" "$VULNERABLE" "$PROOF_PREFIX-vulnerable-trace.json" LEAD
clean_frozen "$TAMPER_PAYLOAD_ID"

freeze_proof "${PROOF_PREFIX}_timeout"
run_final "$PROOF_PREFIX proof timeout" "$FREEZE_ID" "$VULNERABLE" "$PROOF_PREFIX-vulnerable-trace.json" LEAD

capture diag bughunter-agent final-proof verifier 8080 "$CORRECT_ID" not-approved /tmp/final-trace.json || true
if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"UNKNOWN_CASE"* ]]; then
  pass "final check refuses an unknown case"
else
  fail "final check refuses an unknown case"
fi
capture diag bughunter-agent json verifier 8080 /freeze \
  '{"script":"print(1)","hunt_id":"caller-controlled"}' || true
if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"BAD_REQUEST"* ]]; then
  pass "caller-supplied hunt ID is refused"
else
  fail "caller-supplied hunt ID is refused"
fi

finish

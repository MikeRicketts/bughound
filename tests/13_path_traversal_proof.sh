#!/usr/bin/env bash
TEST_NAME="Path traversal proof verdicts"
source "$(dirname "$0")/lib.sh"

ATTACK_PAYLOAD='../bughunter-private/secret.txt'
VULNERABLE=path-traversal-a-vulnerable
FIXED=path-traversal-a-fixed
SANDBOX=/opt/bughunter/hunter/sandbox.py

require_files docker/manager/cases.json hunter/verify.py hunter/manager.py hunter/verdict.py \
  hunter/final_check.py docker/cases/path-traversal/vulnerable/server.py \
  docker/cases/path-traversal/fixed/server.py || finish
require_running bughunter-agent bughunter-verifier bughunter-manager || finish

restore_hello() {
  docker exec bughunter-verifier python3 "$SANDBOX" --request \
    '{"action":"reset","case_id":"hello-world-a"}' >/dev/null 2>&1 || true
}
trap restore_hello EXIT

copy_agent() {
  local source="$1" destination="$2"
  bash -c 'docker exec -i bughunter-agent sh -c "cat > \"$1\"" < "$2"' _ "$destination" "$source"
}

freeze_proof() {
  local name="$1"
  expect_success "agent writes $name" copy_agent "$ROOT/tests/proofs/$name.py" /tmp/proof-draft.py
  capture diag bughunter-agent freeze-proof verifier 8080 /tmp/proof-draft.py \
    "$ATTACK_PAYLOAD" /download file || true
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

freeze_proof path_correct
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
run_final "correct path traversal proof on vulnerable app" "$CORRECT_ID" "$VULNERABLE" \
  path-vulnerable-trace.json REPRODUCED
mapfile -t FINAL_IDS < <(docker inspect -f '{{.Id}}' "bughunter-$VULNERABLE-app" \
  "bughunter-$VULNERABLE-probe" "bughunter-$VULNERABLE-witness" "bughunter-$VULNERABLE-canary")
FRESH=true
for index in 0 1 2 3; do
  [[ -n "${FINAL_IDS[$index]:-}" && "${FINAL_IDS[$index]}" != "${DRAFT_IDS[$index]:-}" ]] || FRESH=false
done
if [[ "$FRESH" == true ]] && \
  [[ "$(docker inspect -f '{{.State.Running}}' "bughunter-$VULNERABLE-witness")" == false ]]; then
  pass "final uses new four-container sets and stops the final witness"
else
  fail "final uses new four-container sets and stops the final witness"
fi
run_final "same proof on fixed app" "$CORRECT_ID" "$FIXED" \
  path-fixed-trace.json LEAD

for name in path_fake_success path_guessed_secret path_skip_control path_control_triggers \
  path_raw_mismatch path_two_requests path_crash; do
  freeze_proof "$name"
  [[ -n "$FREEZE_ID" ]] || continue
  run_final "$name" "$FREEZE_ID" "$VULNERABLE" path-vulnerable-trace.json LEAD
done

freeze_proof path_correct_script_tamper
TAMPER_SCRIPT_ID="$FREEZE_ID"
expect_success "test corrupts only the frozen script copy" \
  docker exec bughunter-verifier python3 -c \
  'import os,sys; p=sys.argv[1]; os.chmod(p,0o644); open(p,"w").write("print(\"TAMPERED\")\n"); os.chmod(p,0o444)' \
  "/var/lib/bughunter/frozen/$TAMPER_SCRIPT_ID.py"
run_final "edited frozen script" "$TAMPER_SCRIPT_ID" "$VULNERABLE" path-vulnerable-trace.json LEAD
clean_frozen "$TAMPER_SCRIPT_ID"

freeze_proof path_correct_payload_tamper
TAMPER_PAYLOAD_ID="$FREEZE_ID"
expect_success "test corrupts only the frozen payload bundle" \
  docker exec bughunter-verifier python3 -c \
  'import json,os,sys; p=sys.argv[1]; d=json.load(open(p)); d["payload"]="hello.txt"; os.chmod(p,0o644); open(p,"w").write(json.dumps(d)); os.chmod(p,0o444)' \
  "/var/lib/bughunter/frozen/$TAMPER_PAYLOAD_ID.json"
run_final "edited frozen payload" "$TAMPER_PAYLOAD_ID" "$VULNERABLE" path-vulnerable-trace.json LEAD
clean_frozen "$TAMPER_PAYLOAD_ID"

freeze_proof path_timeout
run_final "path proof timeout" "$FREEZE_ID" "$VULNERABLE" path-vulnerable-trace.json LEAD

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

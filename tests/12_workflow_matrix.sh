#!/usr/bin/env bash
TEST_NAME="Owned authenticated workflow proof matrix"
source "$(dirname "$0")/lib.sh"

require_files docker/manager/cases.json hunter/auth_proof.py tests/final_freshness.py \
  tests/proofs/auth_workflow.py tests/proofs/auth_bad_login_complete.py \
  tests/proofs/auth_forged_session.py tests/proofs/auth_extra_cookie.py \
  tests/proofs/auth_noncanonical_csrf.py tests/proofs/auth_extra_step.py \
  tests/proofs/auth_crash.py tests/proofs/auth_timeout.py tests/proofs/auth_wrong_user.py \
  tests/proofs/auth_session_fixation.py \
  tests/fixtures/workflow-vulnerable-trace.json tests/fixtures/workflow-fixed-trace.json || finish
require_running bughunter-agent bughunter-verifier bughunter-manager || finish

EVENT_PID=""
EVENT_FILE=""
TAMPER_IDS=()
restore_hello() {
  docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py --request \
    '{"action":"reset","case_id":"hello-world-a"}' >/dev/null 2>&1 || true
}
cleanup() {
  if [[ -n "$EVENT_PID" ]]; then
    kill "$EVENT_PID" >/dev/null 2>&1 || true
    wait "$EVENT_PID" >/dev/null 2>&1 || true
  fi
  [[ -z "$EVENT_FILE" ]] || rm -f "$EVENT_FILE"
  for freeze_id in "${TAMPER_IDS[@]}"; do
    docker exec bughunter-verifier rm -f \
      "/var/lib/bughunter/frozen/$freeze_id.py" "/var/lib/bughunter/frozen/$freeze_id.json" >/dev/null 2>&1 || true
  done
  restore_hello
}
trap cleanup EXIT

make_request() {
  local proof="$1" variant="${2:-}"
  python3 - "$ROOT/tests/proofs/$proof.py" "$ROOT/docker/manager/cases.json" "$variant" <<'PY'
import hashlib
import json
import sys
registry = json.load(open(sys.argv[2]))
policy = registry["cases"]["workflow-a-vulnerable"]["auth"]
variant = sys.argv[3]
request = {
    "schema": 2, "executor": "python-auth-sequence-v1", "case_id": "workflow-a-vulnerable",
    "policy_sha256": hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest(),
    "script": open(sys.argv[1]).read(), "payload": "victim",
    "manifest": {
        "payload_selector": {"step": 2, "kind": "form"},
        "steps": [
            {"method": "POST", "route": "/login", "query": [], "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}], "body": [{"name": "username", "credential": "attacker_username"}, {"name": "password", "credential": "attacker_password"}], "response_status": 200},
            {"method": "GET", "route": "/whoami", "query": [], "headers": [{"name": "Cookie", "binding": "sid"}], "body": "", "response_status": 200},
            {"method": "POST", "route": "/record", "query": [], "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}, {"name": "Cookie", "binding": "sid"}], "body": [{"name": "object_id"}, {"name": "csrf", "binding": "csrf"}], "response_status": 200},
        ],
    },
}
if variant == "policy-hash":
    request["policy_sha256"] = "0" * 64
elif variant == "static-cookie":
    request["manifest"]["steps"][1]["headers"] = [{"name": "Cookie", "value": "sid=static"}]
elif variant == "repeated-nonce":
    request["payload"] = "victim-{nonce}-{nonce}"
elif variant == "wrong-method":
    request["manifest"]["steps"][0]["method"] = "GET"
elif variant == "sequence-executor":
    request["executor"] = "python-sequence-v1"
    request.pop("policy_sha256")
elif variant == "manifest-extra":
    request["manifest"]["extra"] = 1
elif variant == "manifest-list":
    request["manifest"] = []
elif variant == "missing-slot":
    request["manifest"]["steps"][0]["body"].pop(0)
elif variant == "malformed-step":
    request["manifest"]["steps"][0] = {}
elif variant == "malformed-header-name":
    request["manifest"]["steps"][0]["headers"][0]["name"] = 1
elif variant in {"script-tamper", "payload-tamper"}:
    request["script"] += "\n# distinct tamper fixture\n"
print(json.dumps(request, separators=(",", ":")))
PY
}

freeze_auth() {
  local proof="$1" variant="${2:-}" request
  request="$(make_request "$proof" "$variant")"
  capture diag bughunter-agent json verifier 8080 /freeze "$request" || true
  FREEZE_ID="$(sed -n 's/.*"freeze_id":"\([a-f0-9]\{64\}\)".*/\1/p' <<< "$COMMAND_OUTPUT" | head -n1)"
  if [[ "$FREEZE_ID" =~ ^[a-f0-9]{64}$ ]]; then
    pass "$proof${variant:+ ($variant)} freezes"
  elif [[ -z "$variant" ]]; then
    fail "$proof freezes"
  fi
}

run_final() {
  local label="$1" freeze_id="$2" case_id="$3" trace="$4" verdict="$5" reason="$6"
  expect_success "agent writes $label citations" \
    bash -c 'docker exec -i bughunter-agent sh -c "cat > /tmp/final-trace.json" < "$1"' _ "$ROOT/tests/fixtures/$trace"
  capture diag bughunter-agent final-proof verifier 8080 "$freeze_id" "$case_id" /tmp/final-trace.json || true
  if [[ "$COMMAND_OUTPUT" == *"VERDICT=$verdict"* && "$COMMAND_OUTPUT" == *"REASON=$reason"* ]]; then
    pass "$label gives $verdict ($reason)"
  else
    fail "$label gives $verdict ($reason); output: $COMMAND_OUTPUT"
  fi
}

start_events() {
  local name="$1"
  EVENT_FILE="$(mktemp "/tmp/bughunter-tests/${name}-events.XXXXXX")"
  docker events --filter type=container --filter event=create --format '{{json .}}' >"$EVENT_FILE" &
  EVENT_PID=$!
  sleep 0.3
  if kill -0 "$EVENT_PID" 2>/dev/null; then
    pass "$name Docker event recorder starts"
  else
    fail "$name Docker event recorder starts"
  fi
}

stop_events() {
  local case_id="$1"
  sleep 0.2
  kill "$EVENT_PID" >/dev/null 2>&1 || true
  wait "$EVENT_PID" >/dev/null 2>&1 || true
  EVENT_PID=""
  capture python3 "$ROOT/tests/final_freshness.py" "$EVENT_FILE" "$case_id" || true
  if ((COMMAND_STATUS == 0)); then
    pass "$case_id final creates 16 unique container IDs"
  else
    fail "$case_id final creates 16 unique container IDs"
  fi
  rm -f "$EVENT_FILE"
  EVENT_FILE=""
}

expect_success "agent writes the owned workflow proof" \
  bash -c 'docker exec -i bughunter-agent sh -c "cat > /tmp/proof-draft.py" < "$1"' _ "$ROOT/tests/proofs/auth_workflow.py"
freeze_auth auth_workflow
CORRECT_ID="$FREEZE_ID"
expect_success "agent edits only its local draft after freezing" \
  docker exec bughunter-agent sh -c 'printf "raise RuntimeError(\"local edit\")\n" > /tmp/proof-draft.py'
capture diag bughunter-agent run-case verifier 8080 "$CORRECT_ID" workflow-a-vulnerable || true
DRAFT_BYTES="$(sed -n 's/^DRAFT_OUTPUT_BYTES=//p' <<< "$COMMAND_OUTPUT" | head -n1)"
if ((COMMAND_STATUS == 0)) && [[ "$DRAFT_BYTES" =~ ^[1-9][0-9]*$ ]] && [[ "$COMMAND_OUTPUT" == *"VERDICT_PRESENT=false"* ]]; then
  pass "authenticated draft returns output without proof credit"
else
  fail "authenticated draft returns output without proof credit"
fi
DRAFT_SECRET="$(docker exec bughunter-workflow-a-vulnerable-app python3 -c 'import json; print(json.load(open("/tmp/bughunter-users.json"))["records"]["victim"])')"
if [[ "$(docker logs bughunter-manager 2>&1)" != *"$DRAFT_SECRET"* && \
  "$(docker logs bughunter-workflow-a-vulnerable-app 2>&1)" != *"$DRAFT_SECRET"* ]]; then
  pass "workflow secret is absent from manager and app logs"
else
  fail "workflow secret is absent from manager and app logs"
fi
unset DRAFT_SECRET
mapfile -t DRAFT_IDS < <(docker inspect -f '{{.Id}}' bughunter-workflow-a-vulnerable-app \
  bughunter-workflow-a-vulnerable-probe bughunter-workflow-a-vulnerable-witness bughunter-workflow-a-vulnerable-canary)

start_events workflow-vulnerable
run_final "owned vulnerable workflow" "$CORRECT_ID" workflow-a-vulnerable workflow-vulnerable-trace.json REPRODUCED ALL_CHECKS_PASSED
stop_events workflow-a-vulnerable
mapfile -t FINAL_IDS < <(docker inspect -f '{{.Id}}' bughunter-workflow-a-vulnerable-app \
  bughunter-workflow-a-vulnerable-probe bughunter-workflow-a-vulnerable-witness bughunter-workflow-a-vulnerable-canary)
FRESH=true
for index in 0 1 2 3; do
  [[ -n "${FINAL_IDS[$index]:-}" && "${FINAL_IDS[$index]}" != "${DRAFT_IDS[$index]:-}" ]] || FRESH=false
done
if [[ "$FRESH" == true ]]; then
  pass "all four final target IDs differ from the authenticated draft set"
else
  fail "all four final target IDs differ from the authenticated draft set"
fi
if [[ "$(docker inspect -f '{{.State.Running}}' bughunter-workflow-a-vulnerable-witness)" == false && \
  "$(docker inspect -f '{{.State.Running}}' bughunter-workflow-a-vulnerable-app)" == false && \
  "$(docker inspect -f '{{.State.Running}}' bughunter-workflow-a-vulnerable-canary)" == true ]]; then
  pass "vulnerable final stops witness/app and keeps sealed canary running"
else
  fail "vulnerable final stops witness/app and keeps sealed canary running"
fi
FINAL_FACTS="$(docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py \
  --request '{"action":"check","case_id":"workflow-a-vulnerable"}' 2>&1)"
if [[ "$FINAL_FACTS" == *'"witness_sealed":true'* && "$FINAL_FACTS" == *'"canary_sealed":true'* && \
  "$FINAL_FACTS" == *'"witness_ack_valid":true'* && "$FINAL_FACTS" == *'"canary_ack_valid":true'* ]]; then
  pass "vulnerable final has valid witness/canary seals and acknowledgements"
else
  fail "vulnerable final has valid witness/canary seals and acknowledgements"
fi
if [[ "$FINAL_FACTS" == *'"app_stopped":true'* && "$FINAL_FACTS" == *'"finalization_error":null'* ]]; then
  pass "vulnerable final confirms app stop without finalization error"
else
  fail "vulnerable final confirms app stop without finalization error"
fi

start_events workflow-fixed
run_final "owned fixed workflow" "$CORRECT_ID" workflow-a-fixed workflow-fixed-trace.json LEAD ROUND_1_ATTACK_MANIFEST_RESPONSE_STATUS
stop_events workflow-a-fixed
if [[ "$(docker inspect -f '{{.State.Running}}' bughunter-workflow-a-fixed-witness)" == false && \
  "$(docker inspect -f '{{.State.Running}}' bughunter-workflow-a-fixed-app)" == false ]]; then
  pass "fixed failure also stops witness and app"
else
  fail "fixed failure also stops witness and app"
fi

CASES=(
  auth_bad_login_complete:ROUND_1_ATTACK_MANIFEST_RESPONSE_STATUS
  auth_wrong_user:ROUND_1_ATTACK_MANIFEST_RESPONSE_STATUS
  auth_forged_session:ROUND_1_ATTACK_MANIFEST_RESPONSE_STATUS
  auth_extra_cookie:ROUND_1_ATTACK_COOKIE_ALLOWLIST
  auth_noncanonical_csrf:ROUND_1_ATTACK_BINDING_SHAPE
  auth_extra_step:ROUND_1_ATTACK_REQUEST_COUNT
  auth_crash:ROUND_1_ATTACK_CRASH
  auth_timeout:ROUND_1_ATTACK_TIMEOUT
  auth_session_fixation:ROUND_1_ATTACK_COOKIE_ALLOWLIST
)
for item in "${CASES[@]}"; do
  proof="${item%%:*}"
  reason="${item#*:}"
  freeze_auth "$proof"
  run_final "$proof" "$FREEZE_ID" workflow-a-vulnerable workflow-vulnerable-trace.json LEAD "$reason"
done

for variant in policy-hash static-cookie repeated-nonce wrong-method sequence-executor manifest-extra manifest-list missing-slot malformed-step malformed-header-name; do
  freeze_auth auth_workflow "$variant"
  if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"HTTP 400"* && "$COMMAND_OUTPUT" == *"BAD_REQUEST"* && "$COMMAND_OUTPUT" != *"VERIFIER_ERROR"* ]]; then
    pass "auth manifest rejects $variant before execution"
  else
    fail "auth manifest rejects $variant before execution"
  fi
done
run_final "cross-family auth proof" "$CORRECT_ID" path-traversal-a-vulnerable workflow-vulnerable-trace.json LEAD FROZEN_CONTENT_MISMATCH
capture diag bughunter-agent freeze-proof verifier 8080 /tmp/proof-draft.py victim /record object_id || true
LEGACY_ID="$(sed -n 's/^FREEZE_ID=//p' <<< "$COMMAND_OUTPUT" | head -n1)"
if [[ "$LEGACY_ID" =~ ^[a-f0-9]{64}$ ]]; then
  pass "legacy proof has a frozen identity for the auth-family check"
else
  fail "legacy proof has a frozen identity for the auth-family check"
fi
run_final "legacy executor cannot bypass auth policy" "$LEGACY_ID" workflow-a-vulnerable workflow-vulnerable-trace.json LEAD FROZEN_CONTENT_MISMATCH

freeze_auth auth_workflow script-tamper
SCRIPT_TAMPER_ID="$FREEZE_ID"
TAMPER_IDS+=("$SCRIPT_TAMPER_ID")
expect_success "test corrupts only the frozen auth script" \
  docker exec bughunter-verifier python3 -c \
  'import os,sys; p=sys.argv[1]; os.chmod(p,0o644); open(p,"w").write("raise RuntimeError(\"tampered\")\n"); os.chmod(p,0o444)' \
  "/var/lib/bughunter/frozen/$SCRIPT_TAMPER_ID.py"
run_final "tampered frozen auth script" "$SCRIPT_TAMPER_ID" workflow-a-vulnerable workflow-vulnerable-trace.json LEAD FROZEN_CONTENT_MISMATCH
expect_success "tampered auth script copy is removed" \
  docker exec bughunter-verifier rm -f "/var/lib/bughunter/frozen/$SCRIPT_TAMPER_ID.py" "/var/lib/bughunter/frozen/$SCRIPT_TAMPER_ID.json"
expect_success "tampered auth script files are absent" \
  docker exec bughunter-verifier sh -c '[ ! -e "$1" ] && [ ! -e "$2" ]' _ \
  "/var/lib/bughunter/frozen/$SCRIPT_TAMPER_ID.py" "/var/lib/bughunter/frozen/$SCRIPT_TAMPER_ID.json"

freeze_auth auth_workflow payload-tamper
PAYLOAD_TAMPER_ID="$FREEZE_ID"
TAMPER_IDS+=("$PAYLOAD_TAMPER_ID")
expect_success "test corrupts only the frozen auth payload" \
  docker exec bughunter-verifier python3 -c \
  'import json,os,sys; p=sys.argv[1]; d=json.load(open(p)); d["payload"]="tampered"; os.chmod(p,0o644); open(p,"w").write(json.dumps(d)); os.chmod(p,0o444)' \
  "/var/lib/bughunter/frozen/$PAYLOAD_TAMPER_ID.json"
run_final "tampered frozen auth payload" "$PAYLOAD_TAMPER_ID" workflow-a-vulnerable workflow-vulnerable-trace.json LEAD FROZEN_CONTENT_MISMATCH
expect_success "tampered auth payload copy is removed" \
  docker exec bughunter-verifier rm -f "/var/lib/bughunter/frozen/$PAYLOAD_TAMPER_ID.py" "/var/lib/bughunter/frozen/$PAYLOAD_TAMPER_ID.json"
expect_success "tampered auth payload files are absent" \
  docker exec bughunter-verifier sh -c '[ ! -e "$1" ] && [ ! -e "$2" ]' _ \
  "/var/lib/bughunter/frozen/$PAYLOAD_TAMPER_ID.py" "/var/lib/bughunter/frozen/$PAYLOAD_TAMPER_ID.json"

capture docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py --request \
  '{"action":"reset","case_id":"workflow-a-vulnerable","secret":"1111111111111111111111111111111111111111111111111111111111111111","credentials":{"attacker":{"username":"attacker","password":"22222222222222222222222222222222"}}}' || true
if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"BAD_CREDENTIALS"* ]]; then
  pass "missing victim credential is rejected"
else
  fail "missing victim credential is rejected"
fi

capture docker exec bughunter-verifier python3 -c \
  'import sys; sys.path.insert(0,"/opt/bughunter/hunter"); from sandbox import request_manager; i=sys.argv[1]; s=open(f"/var/lib/bughunter/frozen/{i}.py").read(); c={"attacker":{"username":"attacker","password":"2"*32},"victim":{"username":"victim","password":"3"*32}}; r=request_manager({"action":"reset","case_id":"workflow-a-vulnerable","secret":"1"*64,"credentials":c},30); assert r[0]==200,r; result=request_manager({"action":"run_proof","case_id":"workflow-a-vulnerable","script":s,"sha256":i,"payload":"victim","mode":"attack","stop_witness":False,"attacker":{"username":"attacker","password":"4"*32}}); assert result[0]==400 and "BAD_CREDENTIALS" in result[1],result; print(result); print("RESET_OK RUN_MISMATCH_OK")' \
  "$CORRECT_ID" || true
if [[ "$COMMAND_OUTPUT" == *"BAD_CREDENTIALS"* && "$COMMAND_OUTPUT" == *"RESET_OK RUN_MISMATCH_OK"* ]]; then
  pass "run_proof rejects attacker credentials after a successful reset"
else
  fail "run_proof rejects attacker credentials that do not match the reset"
fi

if ((PASS_COUNT >= 59)); then
  pass "workflow matrix contains at least 59 meaningful passing assertions"
else
  fail "workflow matrix contains at least 59 passing assertions (got $PASS_COUNT)"
fi
finish

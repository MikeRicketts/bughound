#!/usr/bin/env bash
TEST_NAME="Authenticated binding and IDOR workflow"
source "$(dirname "$0")/lib.sh"

require_files hunter/auth_proof.py hunter/proof_manifest.py docker/manager/cases.json \
  docker/cases/workflow/vulnerable/server.py docker/cases/workflow/fixed/server.py \
  tests/proofs/auth_workflow.py tests/proofs/auth_wrong_user.py \
  tests/fixtures/workflow-vulnerable-trace.json tests/fixtures/workflow-fixed-trace.json || finish
require_running bughunter-agent bughunter-verifier bughunter-manager || finish

restore_hello() {
  docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py --request \
    '{"action":"reset","case_id":"hello-world-a"}' >/dev/null 2>&1 || true
}
trap restore_hello EXIT

make_request() {
  local proof="$1"
  python3 - "$ROOT/tests/proofs/$proof.py" "$ROOT/docker/manager/cases.json" <<'PY'
import hashlib
import json
import sys
registry = json.load(open(sys.argv[2]))
policy = registry["cases"]["workflow-a-vulnerable"]["auth"]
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
print(json.dumps(request, separators=(",", ":")))
PY
}

freeze_auth() {
  local proof="$1" request
  request="$(make_request "$proof")"
  capture diag bughunter-agent json verifier 8080 /freeze "$request" || true
  FREEZE_ID="$(sed -n 's/.*"freeze_id":"\([a-f0-9]\{64\}\)".*/\1/p' <<< "$COMMAND_OUTPUT" | head -n1)"
  if [[ "$FREEZE_ID" =~ ^[a-f0-9]{64}$ ]]; then
    pass "$proof auth manifest freezes"
  else
    fail "$proof auth manifest freezes"
  fi
}

run_final() {
  local label="$1" freeze_id="$2" case_id="$3" trace="$4" expected="$5"
  expect_success "agent writes $label citations" \
    bash -c 'docker exec -i bughunter-agent sh -c "cat > /tmp/final-trace.json" < "$1"' _ "$ROOT/tests/fixtures/$trace"
  capture diag bughunter-agent final-proof verifier 8080 "$freeze_id" "$case_id" /tmp/final-trace.json || true
  if [[ "$COMMAND_OUTPUT" == *"VERDICT=$expected"* ]]; then
    pass "$label gives $expected"
  else
    fail "$label gives $expected (output: $COMMAND_OUTPUT)"
  fi
}

freeze_auth auth_workflow
run_final "authenticated workflow on vulnerable app" "$FREEZE_ID" workflow-a-vulnerable \
  workflow-vulnerable-trace.json REPRODUCED
run_final "same authenticated workflow on fixed app" "$FREEZE_ID" workflow-a-fixed \
  workflow-fixed-trace.json LEAD
freeze_auth auth_wrong_user
run_final "wrong-user login" "$FREEZE_ID" workflow-a-vulnerable \
  workflow-vulnerable-trace.json LEAD

capture docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py --request \
  '{"action":"reset","case_id":"workflow-a-vulnerable","secret":"1111111111111111111111111111111111111111111111111111111111111111","credentials":{"attacker":{"username":"attacker","password":"22222222222222222222222222222222"}}}' || true
if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"BAD_CREDENTIALS"* ]]; then
  pass "reset rejects a missing victim credential"
else
  fail "reset rejects a missing victim credential"
fi

finish

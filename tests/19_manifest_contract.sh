#!/usr/bin/env bash
TEST_NAME="Versioned manifest contract and observed traffic"
source "$(dirname "$0")/lib.sh"

require_files hunter/proof_manifest.py hunter/verify.py hunter/manager.py hunter/verdict.py \
  tests/proofs/path_correct.py tests/proofs/path_two_requests.py \
  tests/proofs/manifest_hidden_query.py tests/proofs/manifest_hidden_header.py \
  tests/proofs/manifest_static_mismatch.py tests/manifest_manager_boundary.py \
  tests/fixtures/path-vulnerable-trace.json tests/fixtures/path-fixed-trace.json || finish
require_running bughunter-agent bughunter-verifier bughunter-manager || finish

restore_hello() {
  docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py --request \
    '{"action":"reset","case_id":"hello-world-a"}' >/dev/null 2>&1 || true
}
trap restore_hello EXIT

make_request() {
  local executor="${1:-python-single-get-query-v1}" extra="${2:-}" payload_suffix="${3:-}"
  local proof="${4:-path_correct}" variant="${5:-}"
  python3 - "$ROOT/tests/proofs/$proof.py" "$executor" "$extra" "$payload_suffix" "$variant" <<'PY'
import json
import sys
request = {
    "schema": 2,
    "executor": sys.argv[2],
    "case_id": "path-traversal-a-vulnerable",
    "script": open(sys.argv[1]).read(),
    "payload": "../bughunter-private/secret.txt" + sys.argv[4],
    "manifest": {
        "payload_selector": {"step": 0, "query": 0},
        "steps": [{
            "method": "GET", "route": "/download", "query": [{"name": "file"}],
            "headers": [], "body": "", "response_status": 200,
        }],
    },
}
variant = sys.argv[5]
if variant == "static":
    request["manifest"]["steps"][0]["query"].append({"name": "x", "value": "1"})
elif variant == "case-list":
    request["case_id"] = []
elif variant == "executor-list":
    request["executor"] = []
if sys.argv[3]:
    request[sys.argv[3]] = "agent-controlled"
print(json.dumps(request, separators=(",", ":")))
PY
}

freeze_manifest() {
  local executor="${1:-python-single-get-query-v1}" extra="${2:-}" payload_suffix="${3:-}"
  local proof="${4:-path_correct}" variant="${5:-}" request
  request="$(make_request "$executor" "$extra" "$payload_suffix" "$proof" "$variant")"
  capture diag bughunter-agent json verifier 8080 /freeze "$request" || true
  FREEZE_ID="$(sed -n 's/.*"freeze_id":"\([a-f0-9]\{64\}\)".*/\1/p' <<< "$COMMAND_OUTPUT" | head -n1)"
}

run_final() {
  local label="$1" freeze_id="$2" case_id="$3" trace="$4" expected="$5" reason="${6:-}"
  expect_success "agent writes $label citations" \
    bash -c 'docker exec -i bughunter-agent sh -c "cat > /tmp/final-trace.json" < "$1"' _ "$ROOT/tests/fixtures/$trace"
  capture diag bughunter-agent final-proof verifier 8080 "$freeze_id" "$case_id" /tmp/final-trace.json || true
  if [[ "$COMMAND_OUTPUT" == *"VERDICT=$expected"* ]] && \
    [[ -z "$reason" || "$COMMAND_OUTPUT" == *"REASON=$reason"* ]]; then
    pass "$label gives $expected${reason:+ ($reason)}"
  else
    fail "$label gives $expected${reason:+ ($reason)} (output: $COMMAND_OUTPUT)"
  fi
}

freeze_manifest
if ((COMMAND_STATUS == 0)) && [[ "$FREEZE_ID" =~ ^[a-f0-9]{64}$ ]]; then
  pass "verifier freezes a case-family-bound schema-two manifest"
else
  fail "verifier freezes a case-family-bound schema-two manifest"
  finish
fi
CORRECT_ID="$FREEZE_ID"
run_final "schema-two proof on vulnerable app" "$CORRECT_ID" path-traversal-a-vulnerable \
  path-vulnerable-trace.json REPRODUCED
run_final "same schema-two proof on fixed app" "$CORRECT_ID" path-traversal-a-fixed \
  path-fixed-trace.json LEAD
run_final "schema-two proof cannot use another family's control" "$CORRECT_ID" idor-a-vulnerable \
  path-vulnerable-trace.json LEAD

for extra in control_payload proof_family mode; do
  freeze_manifest python-single-get-query-v1 "$extra"
  if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"BAD_REQUEST"* ]]; then
    pass "schema-two freeze rejects agent-supplied $extra"
  else
    fail "schema-two freeze rejects agent-supplied $extra"
  fi
done
freeze_manifest python-future
if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"BAD_REQUEST"* ]]; then
  pass "schema-two freeze rejects an unsupported executor"
else
  fail "schema-two freeze rejects an unsupported executor"
fi

for variant in case-list executor-list; do
  freeze_manifest python-single-get-query-v1 "" "" path_correct "$variant"
  if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"BAD_REQUEST"* ]]; then
    pass "schema-two freeze rejects non-string $variant"
  else
    fail "schema-two freeze rejects non-string $variant"
  fi
done
for endpoint in run final; do
  if [[ "$endpoint" == final ]]; then
    request="{\"freeze_id\":\"$CORRECT_ID\",\"case_id\":[],\"trace\":[]}"
  else
    request="{\"freeze_id\":\"$CORRECT_ID\",\"case_id\":[]}"
  fi
  capture diag bughunter-agent json verifier 8080 "/$endpoint" "$request" || true
  if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"BAD_REQUEST"* ]]; then
    pass "verifier /$endpoint rejects a non-string case identifier"
  else
    fail "verifier /$endpoint rejects a non-string case identifier"
  fi
done
capture diag bughunter-agent json verifier 8080 /run '{"freeze_id":[],"case_id":"hello-world-a"}' || true
if [[ "$COMMAND_OUTPUT" == *"FROZEN_NOT_FOUND"* && "$COMMAND_OUTPUT" != *"VERIFIER_ERROR"* ]]; then
  pass "verifier /run rejects a non-string freeze identifier without an internal error"
else
  fail "verifier /run rejects a non-string freeze identifier without an internal error"
fi
capture diag bughunter-agent json verifier 8080 /final '{"freeze_id":[],"case_id":"hello-world-a","trace":[]}' || true
if [[ "$COMMAND_OUTPUT" == *"FROZEN_CONTENT_MISMATCH"* && "$COMMAND_OUTPUT" != *"VERIFIER_ERROR"* ]]; then
  pass "verifier /final rejects a non-string freeze identifier without an internal error"
else
  fail "verifier /final rejects a non-string freeze identifier without an internal error"
fi

freeze_manifest python-single-get-query-v1 "" "" manifest_hidden_query
run_final "hidden unselected query" "$FREEZE_ID" path-traversal-a-vulnerable \
  path-vulnerable-trace.json LEAD ROUND_1_ATTACK_MANIFEST_QUERY
freeze_manifest python-single-get-query-v1 "" "" manifest_hidden_header
run_final "hidden unselected header" "$FREEZE_ID" path-traversal-a-vulnerable \
  path-vulnerable-trace.json LEAD ROUND_1_ATTACK_MANIFEST_HEADERS
freeze_manifest python-single-get-query-v1 "" "" manifest_static_mismatch static
run_final "declared static query mismatch" "$FREEZE_ID" path-traversal-a-vulnerable \
  path-vulnerable-trace.json LEAD ROUND_1_ATTACK_MANIFEST_QUERY
freeze_manifest python-single-get-query-v1 "" "" path_two_requests
run_final "extra request outside manifest" "$FREEZE_ID" path-traversal-a-vulnerable \
  path-vulnerable-trace.json LEAD ROUND_1_ATTACK_REQUEST_COUNT

expect_success "test installs the direct-manager boundary client" \
  bash -c 'docker exec -i bughunter-verifier sh -c "cat > /tmp/manifest-manager-boundary.py" < "$1"' \
  _ "$ROOT/tests/manifest_manager_boundary.py"
expect_success "manager independently rejects tampered and unrelated-family schema-two pairs" \
  docker exec bughunter-verifier python3 /tmp/manifest-manager-boundary.py

freeze_manifest python-single-get-query-v1 "" -tamper
TAMPER_ID="$FREEZE_ID"
expect_success "test corrupts only the frozen schema-two manifest" \
  docker exec bughunter-verifier python3 -c \
  'import json,os,sys; p=sys.argv[1]; d=json.load(open(p)); d["manifest"]["steps"][0]["route"]="/tampered"; os.chmod(p,0o644); open(p,"w").write(json.dumps(d)); os.chmod(p,0o444)' \
  "/var/lib/bughunter/frozen/$TAMPER_ID.json"
run_final "tampered schema-two manifest" "$TAMPER_ID" path-traversal-a-vulnerable \
  path-vulnerable-trace.json LEAD
docker exec bughunter-verifier rm -f \
  "/var/lib/bughunter/frozen/$TAMPER_ID.py" "/var/lib/bughunter/frozen/$TAMPER_ID.json"

finish

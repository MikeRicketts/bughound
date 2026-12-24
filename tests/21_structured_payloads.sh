#!/usr/bin/env bash
TEST_NAME="Structured form JSON and path proof payloads"
source "$(dirname "$0")/lib.sh"

require_files hunter/proof_manifest.py hunter/verdict.py \
  tests/proofs/structured_form.py tests/proofs/structured_json.py tests/proofs/structured_path.py \
  tests/proofs/structured_form_static_mismatch.py tests/proofs/structured_form_duplicate.py \
  tests/proofs/structured_json_duplicate.py tests/fixtures/path-vulnerable-trace.json \
  tests/fixtures/path-fixed-trace.json || finish
require_running bughunter-agent bughunter-verifier bughunter-manager || finish

restore_hello() {
  docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py --request \
    '{"action":"reset","case_id":"hello-world-a"}' >/dev/null 2>&1 || true
}
trap restore_hello EXIT

make_request() {
  local kind="$1" proof="$2" payload_override="${3:-}" variant="${4:-}"
  python3 - "$kind" "$ROOT/tests/proofs/$proof.py" "$payload_override" "$variant" "$ROOT/hunter" <<'PY'
import json
import sys
if sys.argv[4] == "hunter":
    sys.path.insert(0, sys.argv[5])
    import prove
    request = prove.build("GET", "/download-path/{payload_path}", sys.argv[3])
    print(json.dumps({**request, "case_id": "path-traversal-a-vulnerable"}, separators=(",", ":"), ensure_ascii=False))
    raise SystemExit
kind = sys.argv[1]
payload = sys.argv[3] if sys.argv[3] else (".." if kind == "path" else "../bughunter-private/secret.txt")
step = {
    "method": "GET" if kind == "path" else "POST",
    "route": "/download-path/{payload}" if kind == "path" else "/download",
    "query": [], "headers": [], "body": "", "response_status": 200,
}
if kind == "form":
    step["headers"] = [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}]
    step["body"] = [{"name": "file"}, {"name": "x", "value": "1"}]
elif kind == "json":
    step["headers"] = [{"name": "Content-Type", "value": "application/json"}]
    step["body"] = {"file": {"$payload": True}, "nested": {"x": "static"}}
request = {
    "schema": 2, "executor": "python-single-request-v2", "case_id": "path-traversal-a-vulnerable",
    "script": open(sys.argv[2]).read(), "payload": payload,
    "manifest": {"payload_selector": {"step": 0, "kind": kind}, "steps": [step]},
}
if sys.argv[4] == "selector-kind":
    request["manifest"]["payload_selector"]["kind"] = []
print(json.dumps(request, separators=(",", ":"), ensure_ascii=False))
PY
}

freeze_structured() {
  local kind="$1" proof="$2" payload="${3:-}" variant="${4:-}" request
  request="$(make_request "$kind" "$proof" "$payload" "$variant")"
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

for kind in form json path; do
  freeze_structured "$kind" "structured_$kind"
  if [[ ! "$FREEZE_ID" =~ ^[a-f0-9]{64}$ ]]; then
    fail "$kind manifest freezes"
    continue
  fi
  pass "$kind manifest freezes"
  run_final "$kind proof on vulnerable app" "$FREEZE_ID" path-traversal-a-vulnerable \
    path-vulnerable-trace.json REPRODUCED ALL_CHECKS_PASSED
  run_final "$kind proof on fixed app" "$FREEZE_ID" path-traversal-a-fixed \
    path-fixed-trace.json LEAD
done

freeze_structured form structured_form_static_mismatch
run_final "form static mismatch" "$FREEZE_ID" path-traversal-a-vulnerable \
  path-vulnerable-trace.json LEAD ROUND_1_ATTACK_MANIFEST_FORM
freeze_structured form structured_form_duplicate
run_final "duplicate form payload field" "$FREEZE_ID" path-traversal-a-vulnerable \
  path-vulnerable-trace.json LEAD
freeze_structured json structured_json_duplicate
run_final "duplicate JSON payload key" "$FREEZE_ID" path-traversal-a-vulnerable \
  path-vulnerable-trace.json LEAD
freeze_structured path structured_path ../bughunter-private/secret.txt
run_final "path proof with encoded slashes on vulnerable app" "$FREEZE_ID" path-traversal-a-vulnerable \
  path-vulnerable-trace.json REPRODUCED ALL_CHECKS_PASSED
run_final "path proof with encoded slashes on fixed app" "$FREEZE_ID" path-traversal-a-fixed \
  path-fixed-trace.json LEAD
freeze_structured path structured_path ../bughunter-private/secret.txt hunter
run_final "hunter-written path proof with plain slashes on vulnerable app" "$FREEZE_ID" path-traversal-a-vulnerable \
  path-vulnerable-trace.json REPRODUCED ALL_CHECKS_PASSED
run_final "hunter-written path proof with plain slashes on fixed app" "$FREEZE_ID" path-traversal-a-fixed \
  path-fixed-trace.json LEAD
freeze_structured form structured_form "" selector-kind
if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"HTTP 400"* && "$COMMAND_OUTPUT" == *"BAD_REQUEST"* && "$COMMAND_OUTPUT" != *"VERIFIER_ERROR"* ]]; then
  pass "single-request selector rejects a non-string kind with HTTP 400"
else
  fail "single-request selector rejects a non-string kind with HTTP 400; output: $COMMAND_OUTPUT"
fi

finish

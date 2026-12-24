#!/usr/bin/env bash
TEST_NAME="Ordered multi-request proof sequences"
source "$(dirname "$0")/lib.sh"

require_files hunter/proof_manifest.py hunter/verdict.py docker/common/evidence.py \
  tests/proofs/sequence_form.py tests/proofs/sequence_ssrf.py tests/proofs/sequence_command.py \
  tests/proofs/sequence_static_setup.py tests/fixtures/path-vulnerable-trace.json \
  tests/fixtures/ssrf-vulnerable-trace.json tests/fixtures/command-vulnerable-trace.json || finish
require_running bughunter-agent bughunter-verifier bughunter-manager || finish

restore_hello() {
  docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py --request \
    '{"action":"reset","case_id":"hello-world-a"}' >/dev/null 2>&1 || true
}
trap restore_hello EXIT

make_request() {
  local family="$1" proof="$2" variant="${3:-}"
  python3 - "$family" "$ROOT/tests/proofs/$proof.py" "$variant" <<'PY'
import json
import sys
family = sys.argv[1]
if family == "path-traversal-a":
    case_id = "path-traversal-a-vulnerable"
    payload = "../bughunter-private/secret.txt"
    kind = "form"
    exploit = {"method": "POST", "route": "/download", "query": [], "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}], "body": [{"name": "file"}], "response_status": 200}
elif family == "ssrf-a":
    case_id = "ssrf-a-vulnerable"
    payload = "http://canary:8080/{nonce}"
    kind = "query"
    exploit = {"method": "GET", "route": "/fetch", "query": [{"name": "url"}], "headers": [], "body": "", "response_status": 200}
elif family == "command-injection-a":
    case_id = "command-injection-a-vulnerable"
    payload = "ok; touch /tmp/bughunter-proof-{nonce}; #"
    kind = "query"
    exploit = {"method": "GET", "route": "/convert", "query": [{"name": "text"}], "headers": [], "body": "", "response_status": 200}
else:
    case_id = "path-traversal-a-vulnerable"
    payload = "dummy"
    kind = "query"
    exploit = {"method": "GET", "route": "/health", "query": [{"name": "file"}], "headers": [], "body": "", "response_status": 200}
setup = {"method": "GET", "route": "/health", "query": [], "headers": [], "body": "", "response_status": 200}
if family == "static-setup":
    setup["route"] = "/download"
    setup["query"] = [{"name": "file", "value": "../bughunter-private/secret.txt"}]
request = {
    "schema": 2, "executor": "python-sequence-v1", "case_id": case_id,
    "script": open(sys.argv[2]).read(), "payload": payload,
    "manifest": {"payload_selector": {"step": 1, "kind": kind}, "steps": [setup, exploit]},
}
variant = sys.argv[3]
if variant == "missing-method":
    del request["manifest"]["steps"][0]["method"]
elif variant == "selector-kind":
    request["manifest"]["payload_selector"]["kind"] = []
elif variant == "header-name":
    request["manifest"]["steps"][0].update(method="POST", headers=[{"name": 1, "value": "x"}], body=[])
print(json.dumps(request, separators=(",", ":")))
PY
}

freeze_sequence() {
  local family="$1" proof="$2" request
  request="$(make_request "$family" "$proof")"
  capture diag bughunter-agent json verifier 8080 /freeze "$request" || true
  FREEZE_ID="$(sed -n 's/.*"freeze_id":"\([a-f0-9]\{64\}\)".*/\1/p' <<< "$COMMAND_OUTPUT" | head -n1)"
  if [[ ! "$FREEZE_ID" =~ ^[a-f0-9]{64}$ ]]; then
    fail "$family sequence freezes"
  else
    pass "$family sequence freezes"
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

for family in path-traversal-a ssrf-a command-injection-a; do
  case "$family" in
    path-traversal-a) proof=sequence_form; trace=path ;;
    ssrf-a) proof=sequence_ssrf; trace=ssrf ;;
    command-injection-a) proof=sequence_command; trace=command ;;
  esac
  freeze_sequence "$family" "$proof"
  run_final "$family sequence on vulnerable app" "$FREEZE_ID" "$family-vulnerable" \
    "$trace-vulnerable-trace.json" REPRODUCED
  run_final "$family sequence on fixed app" "$FREEZE_ID" "$family-fixed" \
    "$trace-fixed-trace.json" LEAD
done

freeze_sequence static-setup sequence_static_setup
run_final "static setup exploit with dummy selector" "$FREEZE_ID" path-traversal-a-vulnerable \
  path-vulnerable-trace.json LEAD

for variant in missing-method selector-kind header-name; do
  request="$(make_request path-traversal-a sequence_form "$variant")"
  capture diag bughunter-agent json verifier 8080 /freeze "$request" || true
  if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"HTTP 400"* && "$COMMAND_OUTPUT" == *"BAD_REQUEST"* && "$COMMAND_OUTPUT" != *"VERIFIER_ERROR"* ]]; then
    pass "sequence manifest rejects $variant with HTTP 400"
  else
    fail "sequence manifest rejects $variant with HTTP 400; output: $COMMAND_OUTPUT"
  fi
done

finish

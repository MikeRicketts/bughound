#!/usr/bin/env bash
# Runs before the draft-limit test. The hunter's own code writes these proofs, so this also tests its script.
TEST_NAME="Proofs with several requests, and proofs that change another user's data"
source "$(dirname "$0")/lib.sh"

require_files hunter/prove.py docker/cases/notes/seed.py docker/cases/notes/check.py \
  tests/fixtures/notes-vulnerable-trace.json tests/fixtures/notes-fixed-trace.json || finish
require_running bughunter-agent bughunter-verifier bughunter-manager || finish

restore_hello() {
  docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py --request \
    '{"action":"reset","case_id":"hello-world-a"}' >/dev/null 2>&1 || true
}
trap restore_hello EXIT

freeze() {
  local request
  request="$(python3 - "$ROOT/hunter" "$1" <<'PY'
import json
import sys
sys.path.insert(0, sys.argv[1])
import prove
read_back = [{"method": "GET", "route": "/bundle"}]
bundle = {
    "linked": lambda: prove.build("POST", "/bundle", "2", json_body={"note_id": "{payload_number}"}, status=201, after=read_back),
    "early": lambda: prove.build("GET", "/unknown", "2", query={"x": "{payload}"}, status=404, before=[
        {"method": "POST", "route": "/bundle", "json_body": {"note_id": 2}, "status": 201}], after=read_back),
    "change": lambda: prove.build("PUT", "/notes/{payload}", "2"),
    "change-steps": lambda: prove.build("PUT", "/notes/{payload}", "2", before=[{"method": "GET", "route": "/notes/1"}], after=read_back),
    "edit": lambda: prove.build("PUT", "/notes/{payload}", "2", json_body={"text": "new", "tags": [1, "b"]}),
    "edit-steps": lambda: prove.build("PUT", "/notes/{payload}", "2", json_body={"text": "new"}, before=[{"method": "GET", "route": "/notes/1"}], after=read_back),
    "always": lambda: prove.build("PUT", "/notes/{payload}", "2", before=[{"method": "PUT", "route": "/notes/02"}]),
}[sys.argv[2]]()
case = "linked-a-vulnerable" if sys.argv[2] in ("linked", "early") else "notes-a-vulnerable"
print(json.dumps({**bundle, "case_id": case}, separators=(",", ":")))
PY
)"
  capture diag bughunter-agent json verifier 8080 /freeze "$request" || true
  FREEZE_ID="$(sed -n 's/.*"freeze_id":"\([a-f0-9]\{64\}\)".*/\1/p' <<< "$COMMAND_OUTPUT" | head -n1)"
  if [[ "$FREEZE_ID" =~ ^[a-f0-9]{64}$ ]]; then pass "$1 proof freezes"; else fail "$1 proof freezes (output: $COMMAND_OUTPUT)"; finish; fi
}

final() {
  local label="$1" family="$2" kind="$3" verdict="$4" reason="$5"
  expect_success "agent writes the $kind app's citation" \
    bash -c 'docker exec -i bughunter-agent sh -c "cat > /tmp/final-trace.json" < "$1"' _ "$ROOT/tests/fixtures/notes-$kind-trace.json"
  capture diag bughunter-agent final-proof verifier 8080 "$FREEZE_ID" "$family-a-$kind" /tmp/final-trace.json || true
  if [[ "$COMMAND_OUTPUT" == *"VERDICT=$verdict"* && "$COMMAND_OUTPUT" == *"REASON=$reason"* ]]; then
    pass "$label on the $kind app gives $verdict ($reason)"
  else
    fail "$label on the $kind app gives $verdict ($reason) (output: $COMMAND_OUTPUT)"
  fi
}

draft_effect() {
  capture diag bughunter-agent json verifier 8080 /run \
    "{\"freeze_id\":\"$FREEZE_ID\",\"case_id\":\"notes-a-$1\",\"hypothesis_id\":\"effect-$1\"}" || true
  if [[ "$COMMAND_OUTPUT" == *"\"effect\":$2"* ]]; then
    pass "a draft on the $1 app reports effect=$2"
  else
    fail "a draft on the $1 app reports effect=$2 (output: $COMMAND_OUTPUT)"
  fi
}

freeze linked
final "saving the victim's ID and reading it back" linked vulnerable REPRODUCED ALL_CHECKS_PASSED
final "saving the victim's ID and reading it back" linked fixed LEAD ROUND_1_ATTACK_MANIFEST_RESPONSE_STATUS
freeze early
final "a leak that does not depend on the payload" linked vulnerable LEAD ROUND_1_CONTROL_NOT_SILENT

freeze change
draft_effect vulnerable true
draft_effect fixed false
final "changing the victim's note" notes vulnerable REPRODUCED ALL_CHECKS_PASSED
final "changing the victim's note" notes fixed LEAD ROUND_1_ATTACK_
freeze edit
draft_effect vulnerable true
final "editing the victim's note with a fixed body" notes vulnerable REPRODUCED ALL_CHECKS_PASSED
final "editing the victim's note with a fixed body" notes fixed LEAD ROUND_1_ATTACK_
freeze edit-steps
final "the same edit between other requests" notes vulnerable REPRODUCED ALL_CHECKS_PASSED
freeze change-steps
final "changing it between other requests" notes vulnerable REPRODUCED ALL_CHECKS_PASSED
freeze always
final "a change the harmless value makes too" notes vulnerable LEAD ROUND_1_CONTROL_NOT_SILENT
finish

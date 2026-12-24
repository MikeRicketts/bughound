#!/usr/bin/env bash
TEST_NAME="Citation correction and failure"
source "$(dirname "$0")/lib.sh"

CASE_ID=path-traversal-a-vulnerable
require_files hunter/verify.py docker/cases/path-traversal/vulnerable/server.py \
  tests/fixtures/citation-wrong-file.json tests/fixtures/citation-wrong-line.json \
  tests/fixtures/citation-wrong-code.json || finish
require_running bughunter-agent bughunter-verifier bughunter-manager || finish

restore_hello() {
  docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py --request \
    '{"action":"reset","case_id":"hello-world-a"}' >/dev/null 2>&1 || true
}
trap restore_hello EXIT

copy_agent() {
  bash -c 'docker exec -i bughunter-agent sh -c "cat > \"$1\"" < "$2"' _ "$2" "$1"
}

freeze_citation_proof() {
  local name="$1"
  expect_success "agent writes $name" copy_agent "$ROOT/tests/proofs/$name.py" /tmp/proof-draft.py
  capture diag bughunter-agent freeze-proof verifier 8080 /tmp/proof-draft.py \
    '../bughunter-private/secret.txt' /download file || true
  FREEZE_ID="$(sed -n 's/^FREEZE_ID=//p' <<< "$COMMAND_OUTPUT" | head -n1)"
  if ((COMMAND_STATUS == 0)) && [[ "$FREEZE_ID" =~ ^[a-f0-9]{64}$ ]]; then
    pass "$name has a unique frozen proof"
  else
    fail "$name has a unique frozen proof"
    FREEZE_ID=""
  fi
}

citation_result() {
  local label="$1" expected="$2" detail="${3:-}"
  capture diag bughunter-agent final-proof verifier 8080 "$FREEZE_ID" "$CASE_ID" /tmp/final-trace.json || true
  if [[ "$expected" == correction ]]; then
    if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"BAD_CITATION"* ]] && \
      [[ "$COMMAND_OUTPUT" == *"$detail"* ]] && [[ "$COMMAND_OUTPUT" != *"VERDICT="* ]]; then
      pass "$label is returned once for correction"
    else
      fail "$label is returned once for correction"
    fi
  else
    if ((COMMAND_STATUS == 0)) && [[ "$COMMAND_OUTPUT" == *"VERDICT=LEAD"* ]] && \
      [[ "$COMMAND_OUTPUT" == *"REASON=BAD_CITATION"* ]]; then
      pass "$label becomes LEAD on the second bad citation"
    else
      fail "$label becomes LEAD on the second bad citation"
    fi
  fi
}

citation_scenario() {
  local suffix="$1" fixture="$2" detail="$3"
  freeze_citation_proof "citation_$suffix"
  [[ -n "$FREEZE_ID" ]] || return
  expect_success "agent writes $suffix citation" \
    copy_agent "$ROOT/tests/fixtures/$fixture" /tmp/final-trace.json
  citation_result "$suffix" correction "$detail"
  citation_result "$suffix" lead
}

citation_scenario wrong_file citation-wrong-file.json missing.py
citation_scenario wrong_line citation-wrong-line.json server.py:6
citation_scenario wrong_code citation-wrong-code.json server.py:7

freeze_citation_proof citation_corrected
if [[ -n "$FREEZE_ID" ]]; then
  expect_success "agent writes an initially wrong citation to correct" \
    copy_agent "$ROOT/tests/fixtures/citation-wrong-file.json" /tmp/final-trace.json
  citation_result "correctable citation" correction missing.py
  expect_success "agent corrects the cited file, line, and quoted code" \
    copy_agent "$ROOT/tests/fixtures/path-vulnerable-trace.json" /tmp/final-trace.json
  capture diag bughunter-agent final-proof verifier 8080 "$FREEZE_ID" "$CASE_ID" /tmp/final-trace.json || true
  if ((COMMAND_STATUS == 0)) && [[ "$COMMAND_OUTPUT" == *"VERDICT=REPRODUCED"* ]] && \
    [[ "$COMMAND_OUTPUT" == *"REASON=ALL_CHECKS_PASSED"* ]]; then
    pass "a corrected citation can still reproduce"
  else
    fail "a corrected citation can still reproduce"
  fi
fi

finish

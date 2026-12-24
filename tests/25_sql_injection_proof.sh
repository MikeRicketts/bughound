#!/usr/bin/env bash
# The hunter's own code writes this proof, so this also tests its generated script.
TEST_NAME="SQL injection proof written by the hunter's tools"
source "$(dirname "$0")/lib.sh"

require_files hunter/prove.py docker/cases/sql/seed.py tests/fixtures/sql-vulnerable-trace.json \
  tests/fixtures/sql-fixed-trace.json || finish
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
bundle = prove.build("GET", "/products", sys.argv[2], query={"name": "{payload}"})
print(json.dumps({**bundle, "case_id": "sql-a-vulnerable"}, separators=(",", ":")))
PY
)"
  capture diag bughunter-agent json verifier 8080 /freeze "$request" || true
  FREEZE_ID="$(sed -n 's/.*"freeze_id":"\([a-f0-9]\{64\}\)".*/\1/p' <<< "$COMMAND_OUTPUT" | head -n1)"
  if [[ "$FREEZE_ID" =~ ^[a-f0-9]{64}$ ]]; then pass "$2 freezes"; else fail "$2 freezes (output: $COMMAND_OUTPUT)"; finish; fi
}

final() {
  local label="$1" kind="$2" verdict="$3" reason="$4"
  expect_success "agent writes the $kind app's citation" \
    bash -c 'docker exec -i bughunter-agent sh -c "cat > /tmp/final-trace.json" < "$1"' _ "$ROOT/tests/fixtures/sql-$kind-trace.json"
  capture diag bughunter-agent final-proof verifier 8080 "$FREEZE_ID" "sql-a-$kind" /tmp/final-trace.json || true
  if [[ "$COMMAND_OUTPUT" == *"VERDICT=$verdict"* && "$COMMAND_OUTPUT" == *"REASON=$reason"* ]]; then
    pass "$label on the $kind app gives $verdict ($reason)"
  else
    fail "$label on the $kind app gives $verdict ($reason) (output: $COMMAND_OUTPUT)"
  fi
}

freeze "x' UNION SELECT note FROM private_notes -- " "injection proof"
final "injection" vulnerable REPRODUCED ALL_CHECKS_PASSED
final "injection" fixed LEAD ROUND_1_ATTACK_SECRET_MISSING
freeze "pear" "ordinary search"
final "ordinary search" vulnerable LEAD ROUND_1_ATTACK_SECRET_MISSING
finish

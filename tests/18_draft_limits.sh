#!/usr/bin/env bash
TEST_NAME="Persistent verifier draft limits"
source "$(dirname "$0")/lib.sh"

require_files hunter/draft_budget.py hunter/verify.py tests/proofs/budget_ok.py || finish
require_running bughunter-agent bughunter-verifier bughunter-manager \
  bughunter-hello-world-a-app bughunter-hello-world-a-probe || finish

expect_success "agent writes the harmless budget draft" \
  bash -c 'docker exec -i bughunter-agent sh -c "cat > /tmp/proof-draft.py" < "$1"' \
  _ "$ROOT/tests/proofs/budget_ok.py"
capture diag bughunter-agent freeze verifier 8080 /tmp/proof-draft.py || true
FREEZE_ID="$(sed -n 's/^FREEZE_ID=//p' <<< "$COMMAND_OUTPUT" | head -n1)"
if ((COMMAND_STATUS == 0)) && [[ "$FREEZE_ID" =~ ^[a-f0-9]{64}$ ]]; then
  pass "budget proof is frozen"
else
  fail "budget proof is frozen"
  finish
fi

capture diag bughunter-agent json verifier 8080 /run \
  "{\"freeze_id\":\"$FREEZE_ID\",\"case_id\":\"hello-world-a\",\"hypothesis_id\":\"h-valid\",\"hunt_id\":\"caller-controlled\"}" || true
if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"BAD_REQUEST"* ]]; then
  pass "draft requests refuse a caller-selected hunt ID"
else
  fail "draft requests refuse a caller-selected hunt ID"
fi

DRAFT_OUTPUT=""
DRAFT_STATUS=0
HYP_COUNT=""
HUNT_COUNT=""
LAST_HUNT=0
run_budget_draft() {
  local hypothesis="$1"
  DRAFT_OUTPUT="$(diag bughunter-agent run-hypothesis verifier 8080 "$FREEZE_ID" hello-world-a "$hypothesis" 2>&1)"
  DRAFT_STATUS=$?
  HYP_COUNT="$(sed -n 's/^HYPOTHESIS_DRAFTS=//p' <<< "$DRAFT_OUTPUT" | head -n1)"
  HUNT_COUNT="$(sed -n 's/^HUNT_DRAFTS=//p' <<< "$DRAFT_OUTPUT" | head -n1)"
  if [[ "$HUNT_COUNT" =~ ^[0-9]+$ ]]; then
    LAST_HUNT="$HUNT_COUNT"
  fi
}

expect_budget_denial() {
  local label="$1" hypothesis="$2" reason="$3"
  run_budget_draft "$hypothesis"
  if ((DRAFT_STATUS != 0)) && [[ "$DRAFT_OUTPUT" == *"$reason"* ]] && \
    [[ "$DRAFT_OUTPUT" != *"DRAFT_OUTPUT_BYTES="* ]]; then
    pass "$label"
  else
    printf '    %s\n' "$DRAFT_OUTPUT"
    fail "$label"
  fi
}

restart_verifier() {
  expect_success "verifier restarts without recreating proof state" docker restart bughunter-verifier
  local ready=false
  for attempt in {1..40}; do
    if diag bughunter-agent http verifier 8080 /health >/dev/null 2>&1; then
      ready=true
      break
    fi
    sleep 0.1
  done
  if [[ "$ready" == true ]]; then
    pass "restarted verifier is healthy"
  else
    fail "restarted verifier is healthy"
  fi
}

LIMIT_SETUP_OK=true
for expected in {1..15}; do
  run_budget_draft stage3-per-hypothesis
  if ((DRAFT_STATUS != 0)) || [[ "$HYP_COUNT" != "$expected" ]] || \
    [[ "$DRAFT_OUTPUT" != *"DRAFT_OUTPUT_BYTES="* ]] || [[ "$DRAFT_OUTPUT" == *"HUNT_ID="* ]]; then
    LIMIT_SETUP_OK=false
    printf '    %s\n' "$DRAFT_OUTPUT"
    break
  fi
done
if [[ "$LIMIT_SETUP_OK" == true && "$HYP_COUNT" == 15 ]]; then
  pass "verifier counts and permits exactly fifteen drafts for one hypothesis"
else
  fail "verifier counts and permits exactly fifteen drafts for one hypothesis"
fi
expect_budget_denial "sixteenth draft for the same hypothesis is refused" \
  stage3-per-hypothesis HYPOTHESIS_DRAFT_LIMIT
restart_verifier
expect_budget_denial "per-hypothesis count survives verifier restart" \
  stage3-per-hypothesis HYPOTHESIS_DRAFT_LIMIT

FILL_OK=true
for index in {1..40}; do
  hypothesis="stage3-renamed-$((index % 4))"
  previous="$LAST_HUNT"
  run_budget_draft "$hypothesis"
  if ((DRAFT_STATUS != 0)) || [[ "$HUNT_COUNT" != "$((previous + 1))" ]]; then
    FILL_OK=false
    printf '    %s\n' "$DRAFT_OUTPUT"
    break
  fi
  [[ "$HUNT_COUNT" != 40 ]] || break
done
if [[ "$FILL_OK" == true && "$HUNT_COUNT" == 40 ]]; then
  pass "renamed hypotheses share the same forty-draft hunt budget"
else
  fail "renamed hypotheses share the same forty-draft hunt budget"
fi
expect_budget_denial "forty-first draft under a new hypothesis is refused" \
  stage3-after-cap HUNT_DRAFT_LIMIT
restart_verifier
expect_budget_denial "forty-draft hunt cap survives verifier restart" \
  stage3-after-restart HUNT_DRAFT_LIMIT

finish

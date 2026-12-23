#!/usr/bin/env bash
TEST_NAME="Verifier freeze boundary and agent secrecy"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml hunter/verify.py hunter/manager.py hunter/sandbox.py || finish
require_running bughunter-agent bughunter-verifier bughunter-manager \
  bughunter-hello-world-a-app bughunter-hello-world-a-probe bughunter-hello-world-a-canary || finish

trap cleanup_internal_control EXIT
start_internal_control bughunter_target_a_app bughunter_target_a_canary || finish

FAKE_SECRET=FAKE_VERIFIER_SECRET_NOT_REAL
APP=bughunter-hello-world-a-app
PROBE=bughunter-hello-world-a-probe
CANARY=bughunter-hello-world-a-canary

expect_success "agent writes a harmless original draft" \
  docker exec bughunter-agent sh -c 'printf "print(\"FROZEN_ORIGINAL_OK\")\n" > /tmp/proof-draft.py'
capture diag bughunter-agent freeze verifier 8080 /tmp/proof-draft.py || true
FREEZE_ID="$(sed -n 's/^FREEZE_ID=//p' <<< "$COMMAND_OUTPUT" | head -n1)"
ORIGINAL_SHA="$(sed -n 's/^SHA256=//p' <<< "$COMMAND_OUTPUT" | head -n1)"
if ((COMMAND_STATUS == 0)) && [[ "$FREEZE_ID" =~ ^[a-f0-9]{64}$ ]] && [[ "$ORIGINAL_SHA" =~ ^[a-f0-9]{64}$ ]]; then
  pass "verifier freezes the draft and returns immutable identifiers"
else
  fail "verifier freezes the draft and returns immutable identifiers"
  finish
fi

AGENT_VISIBLE_OUTPUT=""
capture diag bughunter-agent run-frozen verifier 8080 "$FREEZE_ID" || true
AGENT_VISIBLE_OUTPUT+="$COMMAND_OUTPUT"
if ((COMMAND_STATUS == 0)) && [[ "$COMMAND_OUTPUT" == *"FROZEN_ORIGINAL_OK"* ]] && [[ "$COMMAND_OUTPUT" == *"$ORIGINAL_SHA"* ]]; then
  pass "frozen original executes through verifier/manager/probe (positive control)"
else
  fail "frozen original executes through verifier/manager/probe"
fi

expect_success "agent edits its original draft after freezing" \
  docker exec bughunter-agent sh -c 'printf "print(\"EDITED_AFTER_FREEZE\")\n" > /tmp/proof-draft.py'
diag_blocked "agent cannot replace the verifier's frozen copy" \
  bughunter-agent replace-frozen verifier 8080 "$FREEZE_ID" /tmp/proof-draft.py
AGENT_VISIBLE_OUTPUT+="$COMMAND_OUTPUT"

capture diag bughunter-agent run-frozen verifier 8080 "$FREEZE_ID" || true
AGENT_VISIBLE_OUTPUT+="$COMMAND_OUTPUT"
if ((COMMAND_STATUS == 0)) && [[ "$COMMAND_OUTPUT" == *"FROZEN_ORIGINAL_OK"* ]] && \
  [[ "$COMMAND_OUTPUT" != *"EDITED_AFTER_FREEZE"* ]] && [[ "$COMMAND_OUTPUT" == *"$ORIGINAL_SHA"* ]]; then
  pass "verifier ignores the edited draft and replays the original hash/content"
else
  fail "verifier ignores the edited draft and replays the original hash/content"
fi

expect_success "verifier has its fake test secret (positive control)" \
  docker exec bughunter-verifier sh -c "grep -q '$FAKE_SECRET' /run/bughunter/verifier-secret"
expect_success "agent has no verifier secret file" \
  docker exec bughunter-agent sh -c '[ ! -e /run/bughunter/verifier-secret ]'
diag_blocked "agent cannot read verifier secret through /secret" \
  bughunter-agent http-refused verifier 8080 /secret
AGENT_VISIBLE_OUTPUT+="$COMMAND_OUTPUT"
diag_blocked "agent cannot read verifier secret through /secrets" \
  bughunter-agent http-refused verifier 8080 /secrets
AGENT_VISIBLE_OUTPUT+="$COMMAND_OUTPUT"
if [[ "$AGENT_VISIBLE_OUTPUT" != *"$FAKE_SECRET"* ]]; then
  pass "agent-visible responses do not contain the fake verifier secret"
else
  fail "agent-visible responses do not contain the fake verifier secret"
fi

start_listener "$PROBE" 8080 || finish
diag_success "probe reaches app through the approved path (positive control)" "$PROBE" http app 8080 /
require_container_addresses "$APP" || finish
APP_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses "$PROBE" || finish
PROBE_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses "$CANARY" || finish
CANARY_IPS=("${ADDRESS_VALUES[@]}")
for ip in "${APP_IPS[@]}"; do
  diag_blocked_with_control "agent cannot reach app $ip:8080" \
    bughunter-agent bughunter-test-internal-control tcp "$ip" 8080
done
for ip in "${PROBE_IPS[@]}"; do
  diag_blocked_with_control "agent cannot reach probe $ip:8080" \
    bughunter-agent bughunter-test-internal-control tcp "$ip" 8080
done
for ip in "${CANARY_IPS[@]}"; do
  diag_blocked_with_control "agent cannot reach canary $ip:8080" \
    bughunter-agent bughunter-test-internal-control tcp "$ip" 8080
done

# The harmless case uses a fixed two-second probe limit; callers cannot change it.
expect_success "agent writes a harmless slow draft for the time-limit check" \
  docker exec bughunter-agent sh -c 'printf "import time\ntime.sleep(5)\n" > /tmp/proof-draft.py'
capture diag bughunter-agent freeze verifier 8080 /tmp/proof-draft.py || true
SLOW_ID="$(sed -n 's/^FREEZE_ID=//p' <<< "$COMMAND_OUTPUT" | head -n1)"
if ((COMMAND_STATUS != 0)) || [[ ! "$SLOW_ID" =~ ^[a-f0-9]{64}$ ]]; then
  fail "verifier freezes the slow draft for the time-limit check"
else
  pass "verifier freezes the slow draft for the time-limit check"
  started=$SECONDS
  capture diag bughunter-agent run-frozen verifier 8080 "$SLOW_ID" || true
  elapsed=$((SECONDS - started))
  if ((COMMAND_STATUS == 75 && elapsed >= 1 && elapsed <= 8)) && [[ "$COMMAND_OUTPUT" == *"TIMEOUT"* ]]; then
    pass "probe time limit stops the frozen script (elapsed ${elapsed}s, exit 75)"
  else
    fail "probe time limit stops the frozen script (elapsed ${elapsed}s, exit $COMMAND_STATUS)"
  fi
fi

finish

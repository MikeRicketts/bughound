#!/usr/bin/env bash
TEST_NAME="Agent-only fake API key"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml || finish
require_running "${ALL_CONTAINERS[@]}" || finish

# This exact fake value is safe by construction. No host environment is read.
FAKE_OPENROUTER=FAKE_OPENROUTER_KEY_FOR_ISOLATION_ONLY

expect_success "agent holds the fake API key (positive control)" \
  docker exec bughunter-agent sh -c '[ "$OPENROUTER_API_KEY" = "FAKE_OPENROUTER_KEY_FOR_ISOLATION_ONLY" ]'
expect_success "agent has no second API key" \
  docker exec bughunter-agent sh -c '[ "$(env | grep -c "_API_KEY=")" = 1 ]'
diag_success "agent's fake-key scanner finds its controlled fixture" \
  bughunter-agent fake-key-present "$FAKE_OPENROUTER"

for name in "${ALL_CONTAINERS[@]}"; do
  if [[ "$name" == bughunter-agent ]]; then
    continue
  fi
  capture docker inspect -f '{{json .Config.Env}}' "$name"
  if ((COMMAND_STATUS == 0)) && [[ "$COMMAND_OUTPUT" != *"_API_KEY"* ]] && \
    [[ "$COMMAND_OUTPUT" != *"$FAKE_OPENROUTER"* ]]; then
    pass "$name has no model API key names or fake key material in its environment"
  else
    fail "$name has no model API key names or fake key material in its environment"
  fi

  diag_success "$name does not contain the controlled fake API key" \
    "$name" fake-key-absent "$FAKE_OPENROUTER"
done

finish

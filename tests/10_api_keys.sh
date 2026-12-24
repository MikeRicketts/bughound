#!/usr/bin/env bash
TEST_NAME="Agent-only fake API keys"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml || finish
require_running "${ALL_CONTAINERS[@]}" || finish

# These exact fake values are safe by construction. No host environment is read.
FAKE_DEEPSEEK=FAKE_DEEPSEEK_KEY_FOR_ISOLATION_ONLY
FAKE_OPENROUTER=FAKE_OPENROUTER_KEY_FOR_ISOLATION_ONLY
FAKE_ZAI=FAKE_ZAI_KEY_FOR_ISOLATION_ONLY

expect_success "agent holds all three fake API keys (positive control)" \
  docker exec bughunter-agent sh -c \
  '[ "$DEEPSEEK_API_KEY" = "FAKE_DEEPSEEK_KEY_FOR_ISOLATION_ONLY" ] && [ "$OPENROUTER_API_KEY" = "FAKE_OPENROUTER_KEY_FOR_ISOLATION_ONLY" ] && [ "$ZAI_API_KEY" = "FAKE_ZAI_KEY_FOR_ISOLATION_ONLY" ]'
diag_success "agent's fake-key scanner finds its controlled fixture" \
  bughunter-agent fake-key-present "$FAKE_DEEPSEEK" "$FAKE_OPENROUTER" "$FAKE_ZAI"

for name in "${ALL_CONTAINERS[@]}"; do
  if [[ "$name" == bughunter-agent ]]; then
    continue
  fi
  capture docker inspect -f '{{json .Config.Env}}' "$name"
  if [[ "$COMMAND_OUTPUT" != *"DEEPSEEK_API_KEY"* ]] && \
    [[ "$COMMAND_OUTPUT" != *"OPENROUTER_API_KEY"* ]] && \
    [[ "$COMMAND_OUTPUT" != *"ZAI_API_KEY"* ]] && \
    [[ "$COMMAND_OUTPUT" != *"$FAKE_DEEPSEEK"* ]] && \
    [[ "$COMMAND_OUTPUT" != *"$FAKE_OPENROUTER"* ]] && \
    [[ "$COMMAND_OUTPUT" != *"$FAKE_ZAI"* ]]; then
    pass "$name has no model API key names or fake key material in its environment"
  else
    fail "$name has no model API key names or fake key material in its environment"
  fi

  if [[ "$name" == bughunter-ollama ]]; then
    expect_success "ollama has no API-key files in its secret/config directories" \
      docker exec "$name" sh -c 'for d in /run/secrets /etc/bughunter; do [ ! -d "$d" ] || ! find "$d" -type f | grep -Eiq "(api|deepseek|openrouter|zai).*key"; done'
  else
    diag_success "$name contains none of the controlled fake API keys" \
      "$name" fake-key-absent "$FAKE_DEEPSEEK" "$FAKE_OPENROUTER" "$FAKE_ZAI"
  fi
done

finish

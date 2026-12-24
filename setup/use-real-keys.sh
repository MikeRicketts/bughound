#!/usr/bin/env bash
# Operator only. Gives the agent container your real model API keys, or takes them
# away again. The keys stay in a private file outside the project and are never printed.
#   ./setup/use-real-keys.sh        load the keys
#   ./setup/use-real-keys.sh off    go back to the fake keys (start.sh does this too)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KEY_FILE="$HOME/.config/bughunter/keys.env"

stop_with() { printf '%s\n' "$1" >&2; exit 1; }

recreate_agent() {
  docker compose --env-file "$ROOT/setup/versions.env" -f "$ROOT/docker/compose.yaml" \
    up -d --no-build --no-deps --force-recreate agent
}

main() {
  local deepseek="" openrouter="" line name value number=0
  unset BUGHUNTER_DEEPSEEK_KEY BUGHUNTER_OPENROUTER_KEY
  [[ $# -eq 0 || ( $# -eq 1 && "$1" == off ) ]] || stop_with "usage: use-real-keys.sh [off]"
  [[ "$(docker inspect -f '{{.State.Running}}' bughunter-egress 2>/dev/null)" == true ]] ||
    stop_with "The containers are not running. Run ./setup/start.sh first."

  if [[ "${1:-}" == off ]]; then
    recreate_agent
    printf 'The agent has fake keys again.\n'
    return
  fi

  [[ -f "$KEY_FILE" && ! -L "$KEY_FILE" && -O "$KEY_FILE" ]] ||
    stop_with "Put your keys in $KEY_FILE first. See setup/README.md."
  [[ "$(stat -c %a "$KEY_FILE")" == 600 ]] ||
    stop_with "Other users could read your keys. Run: chmod 600 $KEY_FILE"

  # Read as plain text, never run as a script. Errors give a line number, not the line.
  while IFS= read -r line || [[ -n "$line" ]]; do
    number=$((number + 1))
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" == \#* ]] && continue
    [[ "$line" =~ ^(DEEPSEEK_API_KEY|OPENROUTER_API_KEY)=([A-Za-z0-9_-]{20,200})$ ]] ||
      stop_with "Line $number of $KEY_FILE is not NAME=key, with a name listed in setup/README.md."
    name="${BASH_REMATCH[1]}" value="${BASH_REMATCH[2]}"
    if [[ "$name" == DEEPSEEK_API_KEY ]]; then
      [[ -z "$deepseek" ]] || stop_with "$name is in $KEY_FILE twice."
      deepseek="$value"
    else
      [[ -z "$openrouter" ]] || stop_with "$name is in $KEY_FILE twice."
      openrouter="$value"
    fi
  done < "$KEY_FILE"
  [[ -n "$deepseek$openrouter" ]] || stop_with "$KEY_FILE has no keys in it."

  # Only this one command sees the keys. An empty value leaves the fake key in place.
  BUGHUNTER_DEEPSEEK_KEY="$deepseek" BUGHUNTER_OPENROUTER_KEY="$openrouter" recreate_agent
  printf 'Loaded into the agent: DeepSeek %s, OpenRouter %s.\n' \
    "$([[ -n "$deepseek" ]] && echo yes || echo no)" "$([[ -n "$openrouter" ]] && echo yes || echo no)"
  printf 'Run ./setup/use-real-keys.sh off when you are done.\n'
}

main "$@"

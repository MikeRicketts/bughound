#!/usr/bin/env bash
# Operator only. Gives the agent container your real OpenRouter key, or takes it
# away again. The key stays in a private file outside the project and is never printed.
#   ./setup/use-real-keys.sh        load the key
#   ./setup/use-real-keys.sh off    go back to the fake key (start.sh does this too)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KEY_FILE="$HOME/.config/bughunter/keys.env"

stop_with() { printf '%s\n' "$1" >&2; exit 1; }

recreate_agent() {
  # From the same files that started the containers. Where only Docker is installed, simple.yaml is one of them.
  local files=(-f "$ROOT/docker/compose.yaml") started
  started="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' bughunter-egress)"
  if [[ "$started" == *simple.yaml ]]; then files+=(-f "$ROOT/docker/simple.yaml"); fi
  docker compose --env-file "$ROOT/setup/versions.env" "${files[@]}" \
    up -d --no-build --no-deps --force-recreate agent
}

main() {
  local openrouter="" line number=0
  unset BUGHUNTER_OPENROUTER_KEY
  [[ $# -eq 0 || ( $# -eq 1 && "$1" == off ) ]] || stop_with "usage: use-real-keys.sh [off]"
  [[ "$(docker inspect -f '{{.State.Running}}' bughunter-egress 2>/dev/null)" == true ]] ||
    stop_with "The containers are not running. Run ./setup/start.sh first."

  if [[ "${1:-}" == off ]]; then
    recreate_agent
    printf 'The agent has the fake key again.\n'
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
    # Older files may still have a key for DeepSeek itself. Nothing uses it, so it never leaves the file.
    [[ "${BASH_REMATCH[1]}" == OPENROUTER_API_KEY ]] || continue
    [[ -z "$openrouter" ]] || stop_with "OPENROUTER_API_KEY is in $KEY_FILE twice."
    openrouter="${BASH_REMATCH[2]}"
  done < "$KEY_FILE"
  [[ -n "$openrouter" ]] || stop_with "$KEY_FILE has no OpenRouter key in it."

  # Only this one command sees the key.
  BUGHUNTER_OPENROUTER_KEY="$openrouter" recreate_agent
  printf 'The agent has your OpenRouter key.\n'
  printf 'Run ./setup/use-real-keys.sh off when you are done.\n'
}

main "$@"

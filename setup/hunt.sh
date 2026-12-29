#!/usr/bin/env bash
# Run one hunt inside the agent container and copy the results out.
#   ./setup/hunt.sh SNAPSHOT NAME HUNT_CONFIG
# Run the same command again to continue a stopped hunt. Results: runs/hunts/NAME/
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AGENT=bughunter-agent
stop_with() { printf '%s\n' "$1" >&2; exit 1; }

[[ $# -eq 3 ]] || stop_with "usage: hunt.sh SNAPSHOT NAME HUNT_CONFIG"
SNAPSHOT="$1" NAME="$2" CONFIG="$3"
[[ "$NAME" =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] || stop_with "NAME may use lower-case letters, digits and -"
[[ -f "$SNAPSHOT/snapshot.json" && -d "$SNAPSHOT/source" ]] || stop_with "$SNAPSHOT is not a snapshot; see cli.py snapshot"
[[ -f "$CONFIG" ]] || stop_with "$CONFIG does not exist"
[[ "$(docker inspect -f '{{.State.Running}}' "$AGENT" 2>/dev/null)" == true ]] ||
  stop_with "The containers are not running. Run ./setup/start.sh first."
docker exec "$AGENT" sh -c 'case "$OPENROUTER_API_KEY" in FAKE_*) exit 1 ;; esac' ||
  stop_with "The agent has no real OpenRouter key. Run ./setup/use-real-keys.sh first."

OUT="$ROOT/runs/hunts/$NAME"
mkdir -p "$OUT"
# One hunt per name, so two runs can never spend at once.
exec 9>"$OUT/.lock"
flock -n 9 || stop_with "This hunt is already running."

if ! docker exec "$AGENT" test -e "/work/$NAME/ready"; then
  files=(snapshot.json source)
  if [[ -f "$SNAPSHOT/map.json" ]]; then files+=(map.json); fi
  tar -C "$SNAPSHOT" -cf - "${files[@]}" |
    docker exec -i "$AGENT" sh -c 'rm -rf "/work/$1/snapshot" && mkdir -p "/work/$1/snapshot" "/work/$1/run" && tar -C "/work/$1/snapshot" --no-same-owner -xf -' _ "$NAME"
  docker exec -i "$AGENT" sh -c 'cat > "/work/$1/hunt.json" && touch "/work/$1/ready"' _ "$NAME" < "$CONFIG"
fi

# Switch back to the harmless default app afterwards. stop.sh only knows that one.
# A hunt without cases only reads, so it never started one, and several can run side by side.
python3 -c 'import json, sys; sys.exit(not json.load(open(sys.argv[1]))["cases"])' "$CONFIG" &&
  trap 'docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py --request "{\"action\":\"reset\",\"case_id\":\"hello-world-a\"}" >/dev/null ||
  printf "The target app was not switched back. stop.sh may fail.\n" >&2' EXIT

status=0
docker exec "$AGENT" python3 /opt/bughunter/hunter/cli.py hunt "/work/$NAME/snapshot" "/work/$NAME/run" "/work/$NAME/hunt.json" || status=$?
[[ $status -ne 137 ]] || printf 'The hunt was stopped from outside. Most likely the agent container ran out of memory.\n' >&2

# Fixed names only: these files hold text from the app and the model.
for file in run.json findings.json transcript.jsonl cost.jsonl coverage.json compare.json; do
  if docker exec "$AGENT" test -f "/work/$NAME/run/$file"; then
    docker exec "$AGENT" cat "/work/$NAME/run/$file" > "$OUT/$file"
  fi
done
for part in fresh recheck; do
  if docker exec "$AGENT" test -f "/work/$NAME/run/$part/transcript.jsonl"; then
    docker exec "$AGENT" cat "/work/$NAME/run/$part/transcript.jsonl" > "$OUT/$part-transcript.jsonl"
  fi
done
# The app's code is in SNAPSHOT, so its copy only takes up space now. A hunt that is continued gets a new one.
docker exec "$AGENT" sh -c 'rm -f "$1/ready" && rm -rf "$1/snapshot"' _ "/work/$NAME" || printf 'The copy of the code could not be removed.\n' >&2
# Written here, not in the agent: about.json explains our copy to the developers and is never shown to the model.
if [[ -f "$OUT/findings.json" ]]; then
  about=()
  if [[ -f "$SNAPSHOT/about.json" ]]; then about=(--about "$SNAPSHOT/about.json"); fi
  python3 "$ROOT/hunter/cli.py" report "$OUT" "${about[@]}" || printf 'The reports could not be written.\n' >&2
fi
printf 'Results are in runs/hunts/%s/\n' "$NAME"
exit "$status"

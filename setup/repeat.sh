#!/usr/bin/env bash
# Clean-repeat only this project's containers, networks and volumes.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
: "${LAN_IP:?Set LAN_IP to the actual router/local-network address}"

hash_token() {
  local container="$1"
  docker exec "$container" python3 -c 'import hashlib, pathlib; print(hashlib.sha256(pathlib.Path("/run/bughunter-auth/token").read_bytes()).hexdigest())'
}

before_manager="$(hash_token bughunter-manager)"
before_verifier="$(hash_token bughunter-verifier)"
[[ "$before_manager" == "$before_verifier" ]]
printf 'PASS: manager and verifier shared the pre-repeat credential without printing it\n'

docker exec bughunter-ollama sh -c 'printf "preserve-ok\n" > /root/.ollama/bughunter-preserve-test'
"$ROOT/setup/stop.sh"
if docker ps -a --format '{{.Names}}' | grep -q '^bughunter-'; then
  echo 'Project containers remain after stop:' >&2
  docker ps -a --format '{{.Names}}' | grep '^bughunter-' >&2
  exit 1
fi
if docker network ls --format '{{.Name}}' | grep -q '^bughunter_'; then
  echo 'Project networks remain after stop.' >&2
  exit 1
fi
mapfile -t remaining_volumes < <(docker volume ls --format '{{.Name}}' | grep '^bughunter_' || true)
if [[ "${remaining_volumes[*]}" != bughunter_ollama_models ]]; then
  printf 'Unexpected project volume state after stop: %s\n' "${remaining_volumes[*]}" >&2
  exit 1
fi
printf 'PASS: stop removed containers/networks and auth/proof volumes; ollama_models was retained\n'

LAN_IP="$LAN_IP" "$ROOT/setup/preflight.sh"
docker compose --env-file "$ROOT/setup/versions.env" -f "$ROOT/docker/compose.yaml" --profile proof-cases build --no-cache
"$ROOT/setup/start.sh"

containers=(
  bughunter-agent bughunter-egress bughunter-manager bughunter-verifier
  bughunter-ollama bughunter-hello-world-a-app bughunter-hello-world-a-probe
  bughunter-hello-world-a-witness bughunter-hello-world-a-canary bughunter-fetch bughunter-builder
)
for name in "${containers[@]}"; do
  mounts="$(docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' "$name")"
  case "$name:$mounts" in
    bughunter-manager:*bughunter-auth*|bughunter-verifier:*bughunter-auth*) ;;
    *:*bughunter-auth*) echo "Unexpected auth mount on $name" >&2; exit 1 ;;
  esac
done
after_manager="$(hash_token bughunter-manager)"
after_verifier="$(hash_token bughunter-verifier)"
[[ "$after_manager" == "$after_verifier" ]]
[[ "$after_manager" != "$before_manager" ]]
printf 'PASS: startup generated a new shared credential; only manager/verifier have the auth mount\n'
docker exec bughunter-ollama grep -q '^preserve-ok$' /root/.ollama/bughunter-preserve-test
docker exec bughunter-ollama rm -f /root/.ollama/bughunter-preserve-test
printf 'PASS: the marker in ollama_models survived the complete stop/build/start cycle\n'
"$ROOT/tests/run.sh"

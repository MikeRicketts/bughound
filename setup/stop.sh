#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
for name in bughunter-hello-world-a-app bughunter-hello-world-a-probe \
  bughunter-hello-world-a-witness bughunter-hello-world-a-canary; do
  docker rm -f "$name" >/dev/null 2>&1 || true
done
# Keep downloaded models; only auth/proof state is disposable.
docker compose --env-file "$ROOT/setup/versions.env" -f "$ROOT/docker/compose.yaml" down
for volume in bughunter_manager_auth bughunter_proof_store; do
  if docker volume inspect "$volume" >/dev/null 2>&1; then
    docker volume rm "$volume"
  fi
done

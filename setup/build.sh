#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# The profile adds every practice app. The manager starts those, not Compose.
docker compose --env-file "$ROOT/setup/versions.env" \
  -f "$ROOT/docker/compose.yaml" --profile proof-cases build --pull

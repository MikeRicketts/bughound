#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
docker compose --env-file "$ROOT/setup/versions.env" \
  -f "$ROOT/docker/compose.yaml" build --pull

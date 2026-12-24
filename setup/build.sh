#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
docker compose --env-file "$ROOT/setup/versions.env" \
  -f "$ROOT/docker/compose.yaml" build --pull
# Proof-case images are manager-started and intentionally excluded from Compose up.
docker compose --env-file "$ROOT/setup/versions.env" \
  -f "$ROOT/docker/compose.yaml" build --pull \
  path-traversal-a-vulnerable-app path-traversal-a-fixed-app \
  idor-a-vulnerable-app idor-a-fixed-app \
  ssrf-a-vulnerable-app ssrf-a-fixed-app \
  command-injection-a-vulnerable-app command-injection-a-fixed-app

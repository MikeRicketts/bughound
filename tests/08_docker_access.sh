#!/usr/bin/env bash
TEST_NAME="Manager-only Docker access"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml hunter/manager.py hunter/sandbox.py || finish
require_running "${ALL_CONTAINERS[@]}" || finish

SANDBOX=/opt/bughunter/hunter/sandbox.py

expect_success "manager sees the Docker socket (positive control)" \
  docker exec bughunter-manager sh -c '[ -S /var/run/docker.sock ] || [ -S /run/docker.sock ]'
expect_output_contains "manager can obtain a raw Docker fact (positive control)" "HTTP 200" \
  docker exec bughunter-verifier python3 "$SANDBOX" --request '{"action":"check","case_id":"hello-world-a"}'
expect_success "operator can list TCP listeners for the daemon check" bash -c 'ss -ltn >/dev/null'
expect_success "Docker daemon has no TCP listener on 2375 or 2376" \
  bash -c '! ss -ltn | grep -Eq ":(2375|2376)[[:space:]]"'

for name in "${ALL_CONTAINERS[@]}"; do
  if [[ "$name" == bughunter-manager ]]; then
    continue
  fi
  expect_success "$name has no Docker socket mount" \
    docker exec "$name" sh -c '[ ! -S /var/run/docker.sock ] && [ ! -S /run/docker.sock ]'
  capture docker inspect -f '{{json .Mounts}} {{json .Config.Env}}' "$name"
  if [[ "$COMMAND_OUTPUT" != *"docker.sock"* ]] && [[ "$COMMAND_OUTPUT" != *"DOCKER_HOST="* ]]; then
    pass "$name has no Docker socket configuration"
  else
    fail "$name has no Docker socket configuration"
  fi
done

finish

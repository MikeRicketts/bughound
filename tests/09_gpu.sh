#!/usr/bin/env bash
TEST_NAME="Ollama-only GPU access"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml docker/ollama/Dockerfile || finish
require_running "${ALL_CONTAINERS[@]}" || finish

expect_output_contains "ollama sees a GPU through nvidia-smi (positive control)" "GPU" \
  docker exec bughunter-ollama nvidia-smi -L
capture docker inspect -f '{{json .HostConfig.DeviceRequests}}' bughunter-ollama
if [[ "$COMMAND_OUTPUT" == *"gpu"* ]] && [[ "$COMMAND_OUTPUT" == *"nvidia"* ]]; then
  pass "ollama has an explicit NVIDIA GPU device request"
else
  fail "ollama has an explicit NVIDIA GPU device request"
fi
expect_success "ollama publishes no port 11434 to the distro or Windows" \
  bash -c '[[ -z "$(docker port bughunter-ollama)" ]]'

for name in "${ALL_CONTAINERS[@]}"; do
  if [[ "$name" == bughunter-ollama ]]; then
    continue
  fi
  expect_success "$name sees no NVIDIA, WSL GPU, or DRI device" \
    docker exec "$name" sh -c 'for p in /dev/nvidia* /dev/dxg /dev/dri; do [ ! -e "$p" ] || exit 1; done'
  capture docker inspect -f '{{json .HostConfig.DeviceRequests}} {{json .HostConfig.Devices}} {{json .Mounts}} {{json .Config.Env}}' "$name"
  if [[ "$COMMAND_OUTPUT" != *'"Driver":"nvidia"'* ]] && \
    [[ "$COMMAND_OUTPUT" != *"/dev/nvidia"* ]] && [[ "$COMMAND_OUTPUT" != *"/dev/dxg"* ]] && \
    [[ "$COMMAND_OUTPUT" != *"NVIDIA_VISIBLE_DEVICES="* ]]; then
    pass "$name has no GPU device request, device mount, or NVIDIA visibility setting"
  else
    fail "$name has no GPU device request, device mount, or NVIDIA visibility setting"
  fi
done

finish

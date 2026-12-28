#!/usr/bin/env bash
TEST_NAME="No container gets a GPU"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml || finish
require_running "${ALL_CONTAINERS[@]}" || finish

for name in "${ALL_CONTAINERS[@]}"; do
  expect_exit "$name: the device check notices a device that is there (positive control)" 1 \
    docker exec "$name" sh -c 'for p in /dev/nul* /dev/dxg /dev/dri; do [ ! -e "$p" ] || exit 1; done'
  expect_success "$name sees no NVIDIA, WSL GPU, or DRI device" \
    docker exec "$name" sh -c 'for p in /dev/nvidia* /dev/dxg /dev/dri; do [ ! -e "$p" ] || exit 1; done'
  capture docker inspect -f '{{json .HostConfig.Runtime}} {{json .HostConfig.DeviceRequests}} {{json .HostConfig.Devices}} {{json .Mounts}} {{json .Config.Env}}' "$name"
  if ((COMMAND_STATUS == 0)) && [[ "$COMMAND_OUTPUT" != *'"nvidia"'* ]] && \
    [[ "$COMMAND_OUTPUT" != *'"gpu"'* ]] && \
    [[ "$COMMAND_OUTPUT" != *"/dev/nvidia"* ]] && [[ "$COMMAND_OUTPUT" != *"/dev/dxg"* ]] && \
    [[ "$COMMAND_OUTPUT" != *"NVIDIA_VISIBLE_DEVICES="* ]]; then
    pass "$name has no NVIDIA runtime, GPU device request, device mount, or NVIDIA visibility setting"
  else
    fail "$name has no NVIDIA runtime, GPU device request, device mount, or NVIDIA visibility setting"
  fi
done

finish

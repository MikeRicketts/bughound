#!/usr/bin/env bash
TEST_NAME="Target container hardening"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml hunter/manager.py hunter/sandbox.py || finish
require_running "${TARGET_CONTAINERS[@]}" bughunter-verifier || finish

SANDBOX=/opt/bughunter/hunter/sandbox.py

for name in "${TARGET_CONTAINERS[@]}"; do
  expect_success "$name runs as non-root" docker exec "$name" sh -c '[ "$(id -u)" -ne 0 ]'
  expect_success "$name has no effective capabilities" \
    docker exec "$name" sh -c 'awk "/^CapEff:/ { exit (\$2 == \"0000000000000000\" ? 0 : 1) }" /proc/self/status'

  capture docker inspect -f '{{.HostConfig.Privileged}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.CapDrop}}|{{json .HostConfig.SecurityOpt}}|{{.HostConfig.ReadonlyRootfs}}' "$name"
  IFS='|' read -r privileged cap_add cap_drop security_opt readonly_root <<< "$COMMAND_OUTPUT"
  if [[ "$privileged" == false && "$cap_drop" == *'"ALL"'* && "$security_opt" == *"no-new-privileges"* && "$readonly_root" == true && ( "$cap_add" == null || "$cap_add" == "[]" ) ]]; then
    pass "$name is unprivileged, drops ALL, has no-new-privileges, and is read-only"
  else
    fail "$name is unprivileged, drops ALL, has no-new-privileges, and is read-only"
  fi

  capture docker inspect -f '{{.HostConfig.PidsLimit}} {{.HostConfig.Memory}} {{.HostConfig.NanoCpus}}' "$name"
  read -r pids memory nano_cpus <<< "$COMMAND_OUTPUT"
  if [[ "$pids" =~ ^[0-9]+$ ]] && ((pids > 0 && pids <= 128)) && \
    [[ "$memory" =~ ^[0-9]+$ ]] && ((memory > 0 && memory <= 536870912)) && \
    [[ "$nano_cpus" =~ ^[0-9]+$ ]] && ((nano_cpus > 0 && nano_cpus <= 1000000000)); then
    pass "$name has bounded processes, memory, and CPU ($pids, $memory, $nano_cpus)"
  else
    fail "$name has bounded processes, memory, and CPU"
  fi

  expect_exit "$name cannot write its read-only root filesystem" 1 \
    docker exec "$name" sh -c 'touch /bughunter-root-write-test'
  expect_success "$name can write its small temporary folder (positive control)" \
    docker exec "$name" sh -c 'touch /tmp/bughunter-tmp-write-test && rm /tmp/bughunter-tmp-write-test'
  capture docker inspect -f '{{index .HostConfig.Tmpfs "/tmp"}}' "$name"
  tmpfs_options="$COMMAND_OUTPUT"
  tmpfs_bytes=0
  if [[ "$tmpfs_options" =~ size=([0-9]+)([kKmMgG]?) ]]; then
    tmpfs_value=$((10#${BASH_REMATCH[1]}))
    case "${BASH_REMATCH[2],,}" in
      k) tmpfs_bytes=$((tmpfs_value * 1024)) ;;
      m) tmpfs_bytes=$((tmpfs_value * 1024 * 1024)) ;;
      g) tmpfs_bytes=$((tmpfs_value * 1024 * 1024 * 1024)) ;;
      *) tmpfs_bytes=$tmpfs_value ;;
    esac
  fi
  if [[ -n "$tmpfs_options" ]] && ((tmpfs_bytes > 0 && tmpfs_bytes <= 67108864)); then
    pass "$name has a small size-limited tmpfs ($tmpfs_bytes bytes)"
  else
    fail "$name has a small size-limited tmpfs"
  fi

  capture docker inspect -f '{{range .Mounts}}{{.Type}} {{.Source}} {{.Destination}}{{println}}{{end}}' "$name"
  if [[ "$COMMAND_OUTPUT" != *"bind "* ]]; then
    pass "$name has no host-folder bind mount"
  else
    fail "$name has no host-folder bind mount"
  fi
  expect_success "$name has no published port" bash -c "[[ -z \"\$(docker port '$name')\" ]]"

  runtime="$(docker inspect -f '{{.HostConfig.Runtime}}' "$name")"
  if [[ "$runtime" == runsc ]]; then
    pass "$name uses gVisor runsc"
  elif [[ "$runtime" == runc || -z "$runtime" ]] && [[ -s "$ROOT/runs/isolation/gvisor-exception.txt" ]]; then
    pass "$name uses approved runc exception after the recorded runsc failure"
  else
    fail "$name uses runsc, or runc with a recorded approved exception"
  fi

  capture docker inspect -f '{{json .Config.Labels}}' "$name"
  if [[ "$COMMAND_OUTPUT" == *"bughunter.ttl-seconds"* ]]; then
    pass "$name carries a manager-enforced lifetime label"
  else
    fail "$name carries a manager-enforced lifetime label"
  fi
done

capture docker exec bughunter-verifier python3 "$SANDBOX" --request '{"action":"check","case_id":"hello-world-a"}' || true
if [[ "$COMMAND_OUTPUT" == *"ttl_seconds"* ]] && [[ "$COMMAND_OUTPUT" == *"expires_at"* ]]; then
  pass "manager reports a finite target lifetime as raw check facts"
else
  fail "manager reports a finite target lifetime as raw check facts"
fi

finish

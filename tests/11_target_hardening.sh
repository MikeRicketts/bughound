#!/usr/bin/env bash
TEST_NAME="Target container hardening"
CASE_ID="${CASE_ID:-hello-world-a}"
if [[ "$CASE_ID" != hello-world-a && "$CASE_ID" != real-a ]]; then
  printf 'Unsupported CASE_ID: %s\n' "$CASE_ID" >&2
  exit 1
fi
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml hunter/manager.py hunter/sandbox.py || finish
require_running "${TARGET_CONTAINERS[@]}" bughunter-verifier || finish

SANDBOX=/opt/bughunter/hunter/sandbox.py

assert_real_host_config() {
  local name="$1" expected_network="$2" file="$ROOT/runs/isolation/$name-host.json"
  docker inspect "$name" >"$file" || return 1
  python3 - "$file" "$expected_network" <<'PY'
import json
import sys
c = json.load(open(sys.argv[1]))[0]
h = c["HostConfig"]
assert c["Config"]["User"] == "10001:10001"
assert h["Runtime"] == "runsc" and h["ReadonlyRootfs"] is True
assert h["Privileged"] is False and h["CapDrop"] == ["ALL"] and h.get("CapAdd") in (None, [])
assert h.get("AmbientCapabilities") in (None, [])
assert "no-new-privileges:true" in h["SecurityOpt"]
assert h["PidsLimit"] == 64 and h["Memory"] == 268435456 and h["NanoCpus"] == 500000000
assert h["RestartPolicy"]["Name"] == "no" and not h.get("PidMode")
assert h["NetworkMode"] == sys.argv[2]
assert h.get("DeviceRequests") in (None, []) and h.get("Devices") in (None, [])
assert h.get("PortBindings") in (None, {}) and h.get("PublishAllPorts") is False
assert h["Tmpfs"].get("/tmp") == "rw,noexec,nosuid,size=67108864"
env_values = c["Config"].get("Env") or []
env = "\n".join(env_values)
assert "API_KEY" not in env and "DOCKER_HOST" not in env and "docker.sock" not in env
if c["Name"] == "/bughunter-real-a-app":
    assert {"HOME=/tmp", "NPM_CONFIG_CACHE=/tmp/npm", "NPM_CONFIG_UPDATE_NOTIFIER=false", "NODE_ENV=production"} <= set(env_values)
assert all(mount.get("Type") != "bind" and "docker.sock" not in mount.get("Destination", "") for mount in c["Mounts"])
PY
  local status=$?
  rm -f "$file"
  return "$status"
}

for name in "${TARGET_CONTAINERS[@]}"; do
  if [[ "$CASE_ID" == real-a ]]; then
    case "$name" in
      bughunter-real-a-app|bughunter-real-a-witness) expected_network=bughunter_target_a_app ;;
      bughunter-real-a-probe) expected_network=bughunter_target_a_probe ;;
      bughunter-real-a-canary) expected_network=bughunter_target_a_canary ;;
    esac
    if assert_real_host_config "$name" "$expected_network"; then
      pass "$name has exact host-verified practice isolation"
    else
      fail "$name exact host-verified practice isolation"
    fi
  fi
  if [[ "$CASE_ID" == real-a && "$name" == bughunter-real-a-app ]]; then
    capture docker inspect -f '{{.Config.User}}' "$name"
    if [[ "$COMMAND_OUTPUT" == 10001:10001 ]]; then
      pass "$name has a host-verified numeric non-root user"
    else
      fail "$name has a host-verified numeric non-root user"
    fi
  else
    expect_success "$name runs as non-root" docker exec "$name" sh -c '[ "$(id -u)" -ne 0 ]'
    expect_success "$name has no effective capabilities" \
      docker exec "$name" sh -c 'awk "/^CapEff:/ { exit (\$2 == \"0000000000000000\" ? 0 : 1) }" /proc/self/status'
  fi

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

  if [[ "$CASE_ID" != real-a || "$name" != bughunter-real-a-app ]]; then
    expect_exit "$name cannot write its read-only root filesystem" 1 \
      docker exec "$name" sh -c 'touch /bughunter-root-write-test'
    expect_success "$name can write its small temporary folder (positive control)" \
      docker exec "$name" sh -c 'touch /tmp/bughunter-tmp-write-test && rm /tmp/bughunter-tmp-write-test'
  fi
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

  if [[ "$CASE_ID" == real-a && "$name" == bughunter-real-a-app ]]; then
    capture docker inspect -f '{{json .Config.Volumes}}|{{json .HostConfig.Dns}}|{{json .HostConfig.ExtraHosts}}|{{json .Config.Env}}|{{json .HostConfig.DeviceRequests}}' "$name"
    IFS='|' read -r volumes dns extra_hosts env device_requests <<< "$COMMAND_OUTPUT"
    if [[ "$volumes" == null || "$volumes" == '{}' ]] && [[ "$dns" == '["127.0.0.1"]' ]] && \
      [[ "$extra_hosts" == '["canary:172.31.11.3"]' ]] && [[ "$env" != *API_KEY* ]] && \
      [[ "$env" != *docker.sock* ]] && [[ "$device_requests" == null || "$device_requests" == '[]' ]]; then
      pass "$name has no image volumes, outside resolver, API keys, socket or GPU request"
    else
      fail "$name host-only image/DNS/hosts/secrets/GPU configuration"
    fi
  fi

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

capture docker exec bughunter-verifier python3 "$SANDBOX" --request "{\"action\":\"check\",\"case_id\":\"$CASE_ID\"}" || true
if [[ "$COMMAND_OUTPUT" == *"ttl_seconds"* ]] && [[ "$COMMAND_OUTPUT" == *"expires_at"* ]]; then
  pass "manager reports a finite target lifetime as raw check facts"
else
  fail "manager reports a finite target lifetime as raw check facts"
fi

finish

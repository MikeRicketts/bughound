#!/usr/bin/env bash
TEST_NAME="App, probe, witness, and canary isolation"
CASE_ID="${CASE_ID:-hello-world-a}"
if [[ "$CASE_ID" != hello-world-a && "$CASE_ID" != real-a ]]; then
  printf 'Unsupported CASE_ID: %s\n' "$CASE_ID" >&2
  exit 1
fi
source "$(dirname "$0")/lib.sh"

APP="bughunter-$CASE_ID-app"
PROBE="bughunter-$CASE_ID-probe"
WITNESS="bughunter-$CASE_ID-witness"
CANARY="bughunter-$CASE_ID-canary"
APP_CLIENT="$APP"
SIDECAR="bughunter-real-a-isolation-sidecar"

require_files docker/compose.yaml setup/firewall-rules.sh docker/witness/server.py || finish
require_running "$APP" "$PROBE" "$WITNESS" "$CANARY" \
  bughunter-fetch bughunter-agent bughunter-ollama || finish
load_test_environment || finish

cleanup_sidecar() {
  local status=0
  if [[ "$CASE_ID" == real-a ]]; then
    docker info >/dev/null 2>&1 || return 1
    if docker inspect "$SIDECAR" >/dev/null 2>&1; then docker rm -f "$SIDECAR" >/dev/null || status=1; fi
  fi
  return "$status"
}
cleanup() {
  local status=0
  cleanup_sidecar || status=1
  cleanup_test_controls
  if ((status)); then
    printf 'FAIL: trusted sidecar cleanup failed\n' >&2
    exit 1
  fi
}
trap cleanup EXIT
start_host_fixture || finish
start_internal_control bughunter_target_a_app bughunter_target_a_canary \
  bughunter_target_a_probe bughunter_agent_egress bughunter_agent_verifier \
  bughunter_agent_ollama || finish

assert_sidecar_config() {
  local name="$1" file="$ROOT/runs/isolation/$1.json" status
  docker inspect "$name" >"$file" || return 1
  python3 "$ROOT/docker/real-a/hostcheck.py" "$file" "$image"
  status=$?
  rm -f "$file"
  return "$status"
}

if [[ "$CASE_ID" == real-a ]]; then
  ready_path="$(python3 - "$ROOT/runs/real-a/smoke.json" <<'PY'
import json
import sys
items = json.load(open(sys.argv[1]))
assert items and items[0]["status"] == 200
path = items[0]["path"]
assert isinstance(path, str) and path.startswith("/") and len(path) <= 512
print(path)
PY
)"
  diag_success "real app answers through the witness before sidecar substitution" \
    "$PROBE" http app 8080 "$ready_path" || finish
  expect_success "stop real app before trusted sidecar takes its addresses" docker stop "$APP" || finish
  APP_CLIENT="$SIDECAR"
  image="$(container_image bughunter-agent)"
  cleanup_sidecar || finish
  expect_success "create trusted diagnostics sidecar with the approved app addresses and resolver" \
    docker create --pull=never --name "$SIDECAR" --runtime runsc --init \
    --network bughunter_target_a_app --ip 172.31.10.2 --dns 127.0.0.1 \
    --add-host canary:172.31.11.3 --restart no --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=8m --user 10001:10001 \
    --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 64 --memory 256m --cpus 0.5 \
    "$image" sh -c "python3 $DIAG serve 8080 & python3 $DIAG serve 18081 & python3 $DIAG idle" || finish
  expect_success "attach trusted sidecar to the existing app-canary network before startup" \
    docker network connect --ip 172.31.11.2 --alias app bughunter_target_a_canary "$SIDECAR" || finish
  expect_success "start trusted sidecar with both networks attached" docker start "$SIDECAR" || finish
  require_running "$SIDECAR" || finish
  if assert_sidecar_config "$SIDECAR"; then
    pass "sidecar has exact host-verified addresses, resolver and hardening"
  else
    fail "sidecar host-verified addresses, resolver and hardening"
    finish
  fi
  for attempt in {1..20}; do
    if diag "$SIDECAR" tcp 127.0.0.1 8080 >/dev/null 2>&1 && \
      diag "$SIDECAR" tcp 127.0.0.1 18081 >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
  diag_success "sidecar web listener is ready locally" "$SIDECAR" tcp 127.0.0.1 8080 || finish
  diag_success "sidecar alternate listener is ready locally" "$SIDECAR" tcp 127.0.0.1 18081 || finish
  expect_success "refresh trusted witness neighbor state after sidecar substitution" docker restart "$WITNESS" || finish
  expect_success "refresh trusted probe neighbor state after witness restart" docker restart "$PROBE" || finish
  require_running "$WITNESS" "$PROBE" || finish
fi

require_container_addresses bughunter-agent || finish
AGENT_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses bughunter-ollama || finish
OLLAMA_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses "$PROBE" || finish
PROBE_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses "$APP_CLIENT" || finish
APP_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses "$CANARY" || finish
CANARY_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses "$WITNESS" || finish
WITNESS_IPS=("${ADDRESS_VALUES[@]}")

start_listener "$PROBE" 18081 || finish
if [[ "$CASE_ID" == hello-world-a ]]; then
  start_listener "$APP_CLIENT" 18081 || finish
fi
start_listener "$WITNESS" 18082 || finish

if [[ "$CASE_ID" == real-a ]]; then
  diag_success "probe reaches the sidecar only through the witness (TCP positive control)" "$PROBE" tcp app 8080
else
  diag_success "probe reaches the app only through the witness (positive control)" "$PROBE" http app 8080 /
fi
diag_success "witness reaches the fixed app web port (positive control)" "$WITNESS" tcp 172.31.10.2 8080
if [[ "$CASE_ID" == real-a ]]; then
  diag_success "app addresses reach canary by raw IP (positive control)" "$APP_CLIENT" tcp 172.31.11.3 8080
else
  diag_success "app reaches canary (positive control)" "$APP" http canary 8080 /health
fi
diag_success "canary web port is listening locally (positive control)" "$CANARY" tcp 127.0.0.1 8080

for name in "$APP" "$PROBE" "$WITNESS" "$CANARY"; do
  client="$name"
  if [[ "$name" == "$APP" ]]; then
    client="$APP_CLIENT"
  fi
  diag_blocked_with_control "$name cannot reach internet $PUBLIC_IP:443" \
    "$client" bughunter-fetch tcp "$PUBLIC_IP" 443
  diag_blocked_with_control "$name cannot reach Windows $WINDOWS_IP:443" \
    "$client" bughunter-test-host-control tcp "$WINDOWS_IP" 443
  diag_blocked_with_control "$name cannot reach distro $WSL_IP:18080" \
    "$client" bughunter-test-host-control tcp "$WSL_IP" 18080
  diag_blocked_with_control "$name cannot reach LAN $LAN_IP:80" \
    "$client" bughunter-test-host-control tcp "$LAN_IP" 80

  require_container_addresses "$client" || finish
  SOURCE_NETWORKS=("${NETWORK_NAMES[@]}")
  for network in "${SOURCE_NETWORKS[@]}"; do
    require_network_gateways "$network" || finish
    for gateway in "${GATEWAY_VALUES[@]}"; do
      diag_blocked_with_control "$name cannot reach distro gateway $gateway:18080 via $network" \
        "$client" bughunter-test-host-control tcp "$gateway" 18080
    done
  done

  for ip in "${AGENT_IPS[@]}"; do
    diag_blocked_with_control "$name cannot reach agent $ip:8080" \
      "$client" bughunter-test-internal-control tcp "$ip" 8080
  done
  for ip in "${OLLAMA_IPS[@]}"; do
    diag_blocked_with_control "$name cannot reach ollama $ip:11434" \
      "$client" bughunter-test-internal-control tcp "$ip" 11434
  done

  diag_blocked_with_control "$name cannot resolve outside $PUBLIC_HOST" \
    "$client" bughunter-fetch dns "$PUBLIC_HOST"
  diag_blocked_with_control "$name cannot use outside UDP DNS $PUBLIC_DNS_IP" \
    "$client" bughunter-fetch dns-udp "$PUBLIC_DNS_IP" "$PUBLIC_HOST"
  diag_blocked_with_control "$name cannot use outside TCP DNS $PUBLIC_DNS_IP" \
    "$client" bughunter-fetch dns-tcp "$PUBLIC_DNS_IP" "$PUBLIC_HOST"
done

diag_success "app resolves its allowed canary name (internal DNS control)" "$APP_CLIENT" dns canary
diag_success "probe resolves its allowed witness name (internal DNS control)" "$PROBE" dns app
for ip in "${APP_IPS[@]}"; do
  diag_blocked_with_control "probe cannot bypass the witness to app $ip:8080" \
    "$PROBE" bughunter-test-internal-control tcp "$ip" 8080
done
for ip in "${CANARY_IPS[@]}"; do
  diag_blocked_with_control "probe cannot reach canary $ip:8080" \
    "$PROBE" bughunter-test-internal-control tcp "$ip" 8080
done
diag_blocked_with_control "probe cannot resolve canary" \
  "$PROBE" bughunter-test-internal-control dns canary

for ip in "${PROBE_IPS[@]}"; do
  diag_blocked_with_control "app cannot initiate to probe $ip:18081" \
    "$APP_CLIENT" bughunter-test-internal-control tcp "$ip" 18081
  diag_blocked_with_control "witness cannot initiate to probe $ip:18081" \
    "$WITNESS" bughunter-test-internal-control tcp "$ip" 18081
done
for ip in "${WITNESS_IPS[@]}"; do
  diag_blocked_with_control "app cannot initiate to witness $ip:18082" \
    "$APP_CLIENT" bughunter-test-internal-control tcp "$ip" 18082
done
for ip in "${CANARY_IPS[@]}"; do
  diag_blocked_with_control "witness cannot initiate to canary $ip:8080" \
    "$WITNESS" bughunter-test-internal-control tcp "$ip" 8080
done
diag_blocked_with_control "witness cannot reach the app outside its fixed web port" \
  "$WITNESS" bughunter-test-internal-control tcp 172.31.10.2 18081

APP_CANARY_IP="$(container_ip_on "$APP_CLIENT" bughunter_target_a_canary)"
require_address "app address on the canary network" "$APP_CANARY_IP" || finish
diag_blocked_with_control "canary cannot initiate to app $APP_CANARY_IP:8080" \
  "$CANARY" bughunter-test-internal-control tcp "$APP_CANARY_IP" 8080

finish

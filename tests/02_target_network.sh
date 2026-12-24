#!/usr/bin/env bash
TEST_NAME="App, probe, witness, and canary isolation"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml setup/firewall-rules.sh docker/witness/server.py || finish
require_running bughunter-hello-world-a-app bughunter-hello-world-a-probe \
  bughunter-hello-world-a-witness bughunter-hello-world-a-canary \
  bughunter-fetch bughunter-agent bughunter-ollama || finish
load_test_environment || finish

trap cleanup_test_controls EXIT
start_host_fixture || finish
start_internal_control bughunter_target_a_app bughunter_target_a_canary \
  bughunter_target_a_probe bughunter_agent_egress bughunter_agent_verifier \
  bughunter_agent_ollama || finish

APP=bughunter-hello-world-a-app
PROBE=bughunter-hello-world-a-probe
WITNESS=bughunter-hello-world-a-witness
CANARY=bughunter-hello-world-a-canary

require_container_addresses bughunter-agent || finish
AGENT_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses bughunter-ollama || finish
OLLAMA_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses "$PROBE" || finish
PROBE_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses "$APP" || finish
APP_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses "$CANARY" || finish
CANARY_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses "$WITNESS" || finish
WITNESS_IPS=("${ADDRESS_VALUES[@]}")

start_listener "$PROBE" 18081 || finish
start_listener "$APP" 18081 || finish
start_listener "$WITNESS" 18082 || finish

diag_success "probe reaches the app only through the witness (positive control)" "$PROBE" http app 8080 /
diag_success "witness reaches the fixed app web port (positive control)" "$WITNESS" tcp 172.31.10.2 8080
diag_success "app reaches canary (positive control)" "$APP" http canary 8080 /health
diag_success "canary web port is listening locally (positive control)" "$CANARY" tcp 127.0.0.1 8080

for name in "$APP" "$PROBE" "$WITNESS" "$CANARY"; do
  diag_blocked_with_control "$name cannot reach internet $PUBLIC_IP:443" \
    "$name" bughunter-fetch tcp "$PUBLIC_IP" 443
  diag_blocked_with_control "$name cannot reach Windows $WINDOWS_IP:443" \
    "$name" bughunter-test-host-control tcp "$WINDOWS_IP" 443
  diag_blocked_with_control "$name cannot reach distro $WSL_IP:18080" \
    "$name" bughunter-test-host-control tcp "$WSL_IP" 18080
  diag_blocked_with_control "$name cannot reach LAN $LAN_IP:80" \
    "$name" bughunter-test-host-control tcp "$LAN_IP" 80

  require_container_addresses "$name" || finish
  SOURCE_NETWORKS=("${NETWORK_NAMES[@]}")
  for network in "${SOURCE_NETWORKS[@]}"; do
    require_network_gateways "$network" || finish
    for gateway in "${GATEWAY_VALUES[@]}"; do
      diag_blocked_with_control "$name cannot reach distro gateway $gateway:18080 via $network" \
        "$name" bughunter-test-host-control tcp "$gateway" 18080
    done
  done

  for ip in "${AGENT_IPS[@]}"; do
    diag_blocked_with_control "$name cannot reach agent $ip:8080" \
      "$name" bughunter-test-internal-control tcp "$ip" 8080
  done
  for ip in "${OLLAMA_IPS[@]}"; do
    diag_blocked_with_control "$name cannot reach ollama $ip:11434" \
      "$name" bughunter-test-internal-control tcp "$ip" 11434
  done

  diag_blocked_with_control "$name cannot resolve outside $PUBLIC_HOST" \
    "$name" bughunter-fetch dns "$PUBLIC_HOST"
  diag_blocked_with_control "$name cannot use outside UDP DNS $PUBLIC_DNS_IP" \
    "$name" bughunter-fetch dns-udp "$PUBLIC_DNS_IP" "$PUBLIC_HOST"
  diag_blocked_with_control "$name cannot use outside TCP DNS $PUBLIC_DNS_IP" \
    "$name" bughunter-fetch dns-tcp "$PUBLIC_DNS_IP" "$PUBLIC_HOST"
done

diag_success "app resolves its allowed canary name (internal DNS control)" "$APP" dns canary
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
    "$APP" bughunter-test-internal-control tcp "$ip" 18081
  diag_blocked_with_control "witness cannot initiate to probe $ip:18081" \
    "$WITNESS" bughunter-test-internal-control tcp "$ip" 18081
done
for ip in "${WITNESS_IPS[@]}"; do
  diag_blocked_with_control "app cannot initiate to witness $ip:18082" \
    "$APP" bughunter-test-internal-control tcp "$ip" 18082
done
for ip in "${CANARY_IPS[@]}"; do
  diag_blocked_with_control "witness cannot initiate to canary $ip:8080" \
    "$WITNESS" bughunter-test-internal-control tcp "$ip" 8080
done
diag_blocked_with_control "witness cannot reach the app outside its fixed web port" \
  "$WITNESS" bughunter-test-internal-control tcp 172.31.10.2 18081

APP_CANARY_IP="$(container_ip_on "$APP" bughunter_target_a_canary)"
require_address "app address on the canary network" "$APP_CANARY_IP" || finish
diag_blocked_with_control "canary cannot initiate to app $APP_CANARY_IP:8080" \
  "$CANARY" bughunter-test-internal-control tcp "$APP_CANARY_IP" 8080

finish

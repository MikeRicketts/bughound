#!/usr/bin/env bash
TEST_NAME="Fetch and builder public-only networking"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml setup/firewall-rules.sh || finish
require_running bughunter-fetch bughunter-builder bughunter-agent bughunter-ollama || finish
load_test_environment || finish

trap cleanup_test_controls EXIT
start_host_fixture || finish
start_internal_control bughunter_build_egress bughunter_agent_egress \
  bughunter_agent_verifier bughunter_agent_ollama || finish

require_container_addresses bughunter-agent || finish
AGENT_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses bughunter-ollama || finish
OLLAMA_IPS=("${ADDRESS_VALUES[@]}")

for name in bughunter-fetch bughunter-builder; do
  diag_success "$name resolves $PUBLIC_HOST (positive control)" "$name" dns "$PUBLIC_HOST"
  diag_success "$name reaches public raw IP $PUBLIC_IP:443" "$name" tcp "$PUBLIC_IP" 443
  diag_success "$name reaches public HTTPS (positive control)" "$name" https "$PUBLIC_HOST" 443 /
  diag_success "$name can use public UDP DNS (positive control)" "$name" dns-udp "$PUBLIC_DNS_IP" "$PUBLIC_HOST"
  diag_success "$name can use public TCP DNS (positive control)" "$name" dns-tcp "$PUBLIC_DNS_IP" "$PUBLIC_HOST"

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

  # These checks become NOT PROVEN when no allowed client can reach the exact
  # sample endpoint. Silent ports can no longer masquerade as firewall passes.
  for ip in 10.0.0.1 172.16.0.1 192.168.0.1 169.254.169.254 100.64.0.1; do
    diag_blocked_with_control "$name cannot reach private/local sample $ip:80" \
      "$name" bughunter-test-host-control tcp "$ip" 80
  done

  for ip in "${AGENT_IPS[@]}"; do
    diag_blocked_with_control "$name cannot reach agent $ip:8080" \
      "$name" bughunter-test-internal-control tcp "$ip" 8080
  done
  for ip in "${OLLAMA_IPS[@]}"; do
    diag_blocked_with_control "$name cannot reach ollama $ip:11434" \
      "$name" bughunter-test-internal-control tcp "$ip" 11434
  done
done

finish

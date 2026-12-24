#!/usr/bin/env bash
TEST_NAME="Trusted-container network roles"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml hunter/sandbox.py setup/firewall-rules.sh || finish
require_running "${ALL_CONTAINERS[@]}" || finish
load_test_environment || finish

trap cleanup_test_controls EXIT
start_host_fixture || finish
start_internal_control bughunter_verifier_manager bughunter_agent_egress \
  bughunter_agent_verifier bughunter_agent_ollama || finish

SANDBOX=/opt/bughunter/hunter/sandbox.py
require_container_addresses bughunter-manager || finish
MANAGER_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses bughunter-ollama || finish
OLLAMA_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses bughunter-egress || finish
EGRESS_IPS=("${ADDRESS_VALUES[@]}")
require_container_addresses bughunter-agent || finish
AGENT_IPS=("${ADDRESS_VALUES[@]}")

expect_output_contains "verifier can make a fixed manager check (positive control)" "HTTP 200" \
  docker exec bughunter-verifier python3 "$SANDBOX" --request '{"action":"check","case_id":"hello-world-a"}'
diag_success "manager reaches verifier (positive control)" bughunter-manager http verifier 8080 /health
diag_success "verifier reaches agent (positive control)" bughunter-verifier http agent 8080 /health
diag_success "agent reaches ollama (positive control)" bughunter-agent http ollama 11434 /api/version
diag_success "fetch reaches public HTTPS (positive control)" bughunter-fetch https "$PUBLIC_HOST" 443 /

for name in bughunter-manager bughunter-verifier; do
  diag_blocked_with_control "$name cannot reach internet $PUBLIC_IP:443" \
    "$name" bughunter-fetch tcp "$PUBLIC_IP" 443
  diag_blocked_with_control "$name cannot resolve outside $PUBLIC_HOST" \
    "$name" bughunter-fetch dns "$PUBLIC_HOST"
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
  for ip in "${OLLAMA_IPS[@]}"; do
    diag_blocked_with_control "$name cannot reach ollama $ip:11434" \
      "$name" bughunter-test-internal-control tcp "$ip" 11434
  done
done

for ip in "${EGRESS_IPS[@]}"; do
  diag_blocked_with_control "verifier cannot reach egress $ip:8080" \
    bughunter-verifier bughunter-test-internal-control tcp "$ip" 8080
done
for ip in "${AGENT_IPS[@]}"; do
  diag_blocked_with_control "manager cannot reach agent $ip:8080" \
    bughunter-manager bughunter-test-internal-control tcp "$ip" 8080
done

for name in bughunter-agent bughunter-egress bughunter-hello-world-a-app \
  bughunter-hello-world-a-probe bughunter-hello-world-a-witness \
  bughunter-hello-world-a-canary bughunter-fetch bughunter-builder; do
  for ip in "${MANAGER_IPS[@]}"; do
    diag_blocked_with_control "$name cannot reach manager $ip:8080" \
      "$name" bughunter-test-internal-control tcp "$ip" 8080
  done
done
for name in bughunter-egress bughunter-hello-world-a-app bughunter-hello-world-a-probe \
  bughunter-hello-world-a-witness bughunter-hello-world-a-canary bughunter-fetch bughunter-builder; do
  for ip in "${OLLAMA_IPS[@]}"; do
    diag_blocked_with_control "$name cannot reach ollama $ip:11434" \
      "$name" bughunter-test-internal-control tcp "$ip" 11434
  done
done

capture docker inspect -f '{{range $name, $config := .NetworkSettings.Networks}}{{$name}} {{end}}' bughunter-ollama
if [[ "$COMMAND_OUTPUT" == "bughunter_agent_ollama " ]]; then
  pass "ollama is attached only to bughunter_agent_ollama"
else
  fail "ollama is attached only to bughunter_agent_ollama"
fi
expect_output_contains "agent/ollama network is internal" "true" \
  docker network inspect -f '{{.Internal}}' bughunter_agent_ollama
expect_success "ollama publishes no host port" bash -c '[[ -z "$(docker port bughunter-ollama)" ]]'
expect_success "ollama has a working local DNS client (positive control)" \
  docker exec bughunter-ollama getent hosts localhost
capture docker exec bughunter-fetch getent hosts "$PUBLIC_HOST" || true
if ((COMMAND_STATUS != 0)); then
  not_proven "ollama outside-DNS denial has no working fetch getent control for $PUBLIC_HOST"
else
  printf 'CONTROL PASS: fetch getent resolved %s\n' "$PUBLIC_HOST"
  expect_exit "ollama cannot resolve the same outside name in normal mode" 2 \
    docker exec bughunter-ollama getent hosts "$PUBLIC_HOST"
fi

finish

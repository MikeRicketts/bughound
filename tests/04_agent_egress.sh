#!/usr/bin/env bash
TEST_NAME="Agent containment and egress allowlist"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml docker/egress/allowlist.txt setup/firewall-rules.sh || finish
require_running bughunter-agent bughunter-egress bughunter-verifier bughunter-ollama \
  bughunter-manager bughunter-hello-world-a-app bughunter-fetch bughunter-builder || finish
load_test_environment || finish

FIXTURE_NET=bughunter-test-egress-dns-net
cleanup_egress_fixtures() {
  docker rm -f bughunter-test-egress-private bughunter-test-egress-loopback >/dev/null 2>&1 || true
  docker network rm "$FIXTURE_NET" >/dev/null 2>&1 || true
  cleanup_test_controls
}
trap cleanup_egress_fixtures EXIT
cleanup_egress_fixtures
start_host_fixture || finish
start_internal_control bughunter_verifier_manager bughunter_target_a_app \
  bughunter_target_a_canary bughunter_target_a_probe bughunter_build_egress || finish

for host in api.deepseek.com api.moonshot.ai api.z.ai; do
  diag_success "agent reaches listed $host:443 through egress (no API key)" \
    bughunter-agent proxy-https egress 8080 "$host" 443 /
done
diag_success "agent reaches verifier (positive control)" bughunter-agent http verifier 8080 /health
diag_success "agent reaches container ollama (version only, no model call)" \
  bughunter-agent http ollama 11434 /api/version

diag_blocked_with_control "agent cannot reach public $PUBLIC_IP:443 directly" \
  bughunter-agent bughunter-fetch tcp "$PUBLIC_IP" 443
diag_blocked_with_control "agent cannot resolve outside $PUBLIC_HOST directly" \
  bughunter-agent bughunter-fetch dns "$PUBLIC_HOST"
diag_blocked_with_control "agent cannot reach Windows $WINDOWS_IP:443" \
  bughunter-agent bughunter-test-host-control tcp "$WINDOWS_IP" 443
diag_blocked_with_control "agent cannot reach distro $WSL_IP:18080" \
  bughunter-agent bughunter-test-host-control tcp "$WSL_IP" 18080
diag_blocked_with_control "agent cannot reach LAN $LAN_IP:80" \
  bughunter-agent bughunter-test-host-control tcp "$LAN_IP" 80

require_container_addresses bughunter-agent || finish
AGENT_NETWORKS=("${NETWORK_NAMES[@]}")
for network in "${AGENT_NETWORKS[@]}"; do
  require_network_gateways "$network" || finish
  for gateway in "${GATEWAY_VALUES[@]}"; do
    diag_blocked_with_control "agent cannot reach distro gateway $gateway:18080 via $network" \
      bughunter-agent bughunter-test-host-control tcp "$gateway" 18080
  done
done

require_container_addresses bughunter-manager || finish
for ip in "${ADDRESS_VALUES[@]}"; do
  diag_blocked_with_control "agent cannot reach manager $ip:8080" \
    bughunter-agent bughunter-test-internal-control tcp "$ip" 8080
done
require_container_addresses bughunter-hello-world-a-app || finish
for ip in "${ADDRESS_VALUES[@]}"; do
  diag_blocked_with_control "agent cannot reach app $ip:8080" \
    bughunter-agent bughunter-test-internal-control tcp "$ip" 8080
done
for destination in bughunter-fetch bughunter-builder; do
  start_listener "$destination" 8080 || finish
  require_container_addresses "$destination" || finish
  for ip in "${ADDRESS_VALUES[@]}"; do
    diag_blocked_with_control "agent cannot reach $destination $ip:8080" \
      bughunter-agent bughunter-test-internal-control tcp "$ip" 8080
  done
done

# Explicit policy responses are required; timeouts and client crashes fail.
expect_proxy_refusal "egress refuses unlisted example.com:443" \
  bughunter-agent egress 8080 example.com 443
expect_proxy_refusal "egress refuses a raw public IP address" \
  bughunter-agent egress 8080 1.1.1.1 443
expect_proxy_refusal "egress refuses a listed name on port 80" \
  bughunter-agent egress 8080 api.deepseek.com 80
expect_proxy_refusal "egress refuses a listed name on port 8443" \
  bughunter-agent egress 8080 api.deepseek.com 8443

EGRESS_IMAGE="$(container_image bughunter-egress)"
AGENT_IMAGE="$(container_image bughunter-agent)"
expect_success "create isolated internal DNS-fixture network" docker network create --internal "$FIXTURE_NET"
expect_success "start private-address DNS fixture" \
  docker run -d --name bughunter-test-egress-private --network "$FIXTURE_NET" \
  --network-alias egress-private --add-host api.deepseek.com:10.255.255.254 \
  --restart no "$EGRESS_IMAGE"
expect_success "start loopback-address DNS fixture" \
  docker run -d --name bughunter-test-egress-loopback --network "$FIXTURE_NET" \
  --network-alias egress-loopback --add-host api.deepseek.com:127.0.0.1 \
  --restart no "$EGRESS_IMAGE"

wait_for_fixture_proxy() {
  local proxy="$1" attempt
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if docker run --rm --network "$FIXTURE_NET" "$AGENT_IMAGE" \
      python3 "$DIAG" tcp "$proxy" 8080 >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}
expect_success "private-address fixture proxy accepts TCP (positive control)" \
  wait_for_fixture_proxy egress-private
expect_success "loopback-address fixture proxy accepts TCP (positive control)" \
  wait_for_fixture_proxy egress-loopback

expect_fixture_refusal() {
  local label="$1" proxy="$2"
  capture docker run --rm --network "$FIXTURE_NET" "$AGENT_IMAGE" \
    python3 "$DIAG" proxy-connect "$proxy" 8080 api.deepseek.com 443 || true
  if ((COMMAND_STATUS == EXIT_BLOCKED)) && [[ "$COMMAND_OUTPUT" == *"CONNECT 403"* ]]; then
    pass "$label (explicit CONNECT 403, exit 70)"
  else
    fail "$label (expected CONNECT 403/exit 70, got $COMMAND_STATUS)"
  fi
}
expect_fixture_refusal "egress rejects a listed name resolving to a private/local address" egress-private
expect_fixture_refusal "egress rejects a listed name resolving to loopback" egress-loopback

finish

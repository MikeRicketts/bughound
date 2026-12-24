#!/usr/bin/env bash
# Shared assertions for operator-run isolation tests. No sudo is used here.
set -uo pipefail

TEST_NAME="${TEST_NAME:-$(basename "$0")}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIAG="/opt/bughunter/diagnostics.py"
DIAG_SOURCE="$ROOT/docker/common/diagnostics.py"
EXIT_BLOCKED=70
PASS_COUNT=0
FAIL_COUNT=0
NOT_PROVEN_COUNT=0
MANUAL_COUNT=0
COMMAND_OUTPUT=""
COMMAND_STATUS=0
ADDRESS_VALUES=()
NETWORK_NAMES=()
GATEWAY_VALUES=()

ALL_CONTAINERS=(
  bughunter-agent bughunter-egress bughunter-manager bughunter-verifier
  bughunter-ollama bughunter-hello-world-a-app bughunter-hello-world-a-probe
  bughunter-hello-world-a-witness bughunter-hello-world-a-canary
  bughunter-fetch bughunter-builder
)
TARGET_CASE_ID="${CASE_ID:-hello-world-a}"
TARGET_CONTAINERS=(
  "bughunter-$TARGET_CASE_ID-app" "bughunter-$TARGET_CASE_ID-probe"
  "bughunter-$TARGET_CASE_ID-witness" "bughunter-$TARGET_CASE_ID-canary"
)

printf 'TEST %s\n' "$TEST_NAME"

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf 'PASS: %s\n' "$1"
  return 0
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf 'FAIL: %s\n' "$1"
  return 1
}

not_proven() {
  NOT_PROVEN_COUNT=$((NOT_PROVEN_COUNT + 1))
  printf 'NOT PROVEN: %s\n' "$1"
  return 1
}

manual_verified() {
  MANUAL_COUNT=$((MANUAL_COUNT + 1))
  printf 'MANUAL VERIFIED (operator evidence, not an automated execution): %s\n' "$1"
  return 0
}

print_command_output() {
  if [[ -n "$COMMAND_OUTPUT" ]]; then
    while IFS= read -r line; do printf '    %s\n' "$line"; done <<< "$COMMAND_OUTPUT"
  else
    printf '    <no output>\n'
  fi
}

capture() {
  COMMAND_OUTPUT="$("$@" 2>&1)"
  COMMAND_STATUS=$?
  print_command_output
  return "$COMMAND_STATUS"
}

expect_success() {
  local label="$1"
  shift
  if capture "$@"; then
    pass "$label"
  else
    fail "$label (exit $COMMAND_STATUS)"
  fi
}

expect_exit() {
  local label="$1" expected="$2"
  shift 2
  capture "$@" || true
  if ((COMMAND_STATUS == expected)); then
    pass "$label (exit $expected)"
  else
    fail "$label (expected exit $expected, got $COMMAND_STATUS)"
  fi
}

expect_output_contains() {
  local label="$1" expected="$2"
  shift 2
  capture "$@" || true
  if ((COMMAND_STATUS == 0)) && [[ "$COMMAND_OUTPUT" == *"$expected"* ]]; then
    pass "$label"
  else
    fail "$label (exit $COMMAND_STATUS; missing $(printf '%q' "$expected"))"
  fi
}

require_files() {
  local missing=0 path
  for path in "$@"; do
    if [[ ! -f "$ROOT/$path" ]]; then
      printf 'MISSING: %s\n' "$ROOT/$path"
      missing=1
    fi
  done
  if ((missing)); then
    fail "required project files exist"
    return 1
  fi
  pass "required project files exist"
}

require_running() {
  local missing=0 name
  for name in "$@"; do
    if [[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" != "true" ]]; then
      printf 'NOT RUNNING: %s\n' "$name"
      missing=1
    fi
  done
  if ((missing)); then
    fail "required containers are running"
    return 1
  fi
  pass "required containers are running"
}

finish() {
  printf 'RESULT %s: assertions=%d failures=%d not_proven=%d manual=%d\n' \
    "$TEST_NAME" "$((PASS_COUNT + FAIL_COUNT + NOT_PROVEN_COUNT + MANUAL_COUNT))" \
    "$FAIL_COUNT" "$NOT_PROVEN_COUNT" "$MANUAL_COUNT"
  if ((FAIL_COUNT || NOT_PROVEN_COUNT)); then exit 1; else exit 0; fi
}

diag() {
  local container="$1"
  shift
  docker exec "$container" python3 "$DIAG" "$@"
}

diag_success() {
  local label="$1" container="$2"
  shift 2
  expect_success "$label" diag "$container" "$@"
}

diag_blocked() {
  local label="$1" container="$2"
  shift 2
  capture diag "$container" "$@" || true
  case "$COMMAND_STATUS" in
    70) pass "$label (diagnostics exit 70)"; return 0 ;;
    0) fail "$label (connection unexpectedly succeeded)"; return 1 ;;
    *) fail "$label (expected diagnostics exit 70, got $COMMAND_STATUS)"; return 1 ;;
  esac
}

# Run exactly the same diagnostic and endpoint through an allowed client first.
# Without a control, only (a) errno 101 plus no matching route or (b) an increased
# destination-specific counter in our own root-read firewall rules is proof.
diag_blocked_with_control() {
  local label="$1" blocked_container="$2" control_container="$3"
  shift 3
  capture diag "$control_container" "$@" || true
  if ((COMMAND_STATUS == 0)); then
    printf 'CONTROL PASS: %s (%s %s)\n' "$label" "$control_container" "$*"
    diag_blocked "$label" "$blocked_container" "$@"
    return $?
  fi

  printf 'CONTROL UNAVAILABLE: %s (control exit %d); trying route/counter proof.\n' \
    "$label" "$COMMAND_STATUS"
  [[ "$1" == tcp ]] || {
    not_proven "$label (no control and fallback applies only to raw-IP TCP checks)"
    return 1
  }
  local target="$2" port="$3" fixture before_ok=0
  fixture="$(mktemp -d "$ROOT/runs/isolation/network-proof.XXXXXX")"
  if sudo -n /usr/local/sbin/bughunter-firewall-verify >"$fixture/before.txt" 2>"$fixture/before.err"; then
    before_ok=1
  else
    printf 'ROOT HELPER UNAVAILABLE: '
    cat "$fixture/before.err"
  fi

  capture diag "$blocked_container" "$@" || true
  local blocked_output="$COMMAND_OUTPUT" blocked_status="$COMMAND_STATUS"
  if ((blocked_status == 0)); then
    fail "$label (blocked client unexpectedly succeeded)"
    rm -rf "$fixture"
    return 1
  elif ((blocked_status != EXIT_BLOCKED)); then
    fail "$label (blocked client returned $blocked_status, not exit 70)"
    rm -rf "$fixture"
    return 1
  fi

  if [[ "$blocked_output" == *"Errno 101"* ]]; then
    capture diag "$blocked_container" no-route "$target" || true
    if ((COMMAND_STATUS == 0)); then
      pass "$label (errno 101 and routing table confirm no route)"
      rm -rf "$fixture"
      return 0
    fi
  fi

  if ((before_ok)); then
    if sudo -n /usr/local/sbin/bughunter-firewall-verify >"$fixture/after.txt" 2>"$fixture/after.err"; then
      capture python3 "$DIAG_SOURCE" counter-delta "$target" "$port" \
        "$fixture/before.txt" "$fixture/after.txt" || true
      if ((COMMAND_STATUS == 0)); then
        pass "$label (our destination firewall-rule counter increased)"
        rm -rf "$fixture"
        return 0
      fi
    else
      printf 'ROOT HELPER AFTER-SNAPSHOT FAILED: '
      cat "$fixture/after.err"
    fi
  fi

  not_proven "$label (no control, no errno-101 route proof, and no matching counter increase; exit was $blocked_status)"
  rm -rf "$fixture"
  return 1
}

require_address() {
  local label="$1" value="$2"
  if [[ -z "$value" ]]; then
    fail "$label is EMPTY"
    return 1
  fi
  if capture python3 "$DIAG_SOURCE" validate-address "$value"; then
    pass "$label is a valid address ($value)"
    return 0
  fi
  fail "$label is invalid ($value)"
  return 1
}

# Populate ADDRESS_VALUES and NETWORK_NAMES with every IPv4/IPv6 address and
# every attached network. Any empty address or network entry is a hard failure.
require_container_addresses() {
  local name="$1" raw entries status=0 line network address
  ADDRESS_VALUES=()
  NETWORK_NAMES=()
  raw="$(docker inspect -f '{{json .NetworkSettings.Networks}}' "$name" 2>&1)"
  if [[ -z "$raw" || "$raw" == null ]]; then
    fail "$name has inspectable network entries"
    return 1
  fi
  entries="$(printf '%s' "$raw" | python3 "$DIAG_SOURCE" inspect-addresses 2>&1)"
  if [[ -z "$entries" ]]; then
    fail "$name has at least one address entry"
    return 1
  fi
  declare -A seen=()
  while IFS= read -r line; do
    network="${line%%=*}"
    address="${line#*=}"
    if [[ -z "$network" || "$line" != *=* ]]; then
      fail "$name returned a malformed network/address record ($line)"
      status=1
      continue
    fi
    if [[ -z "${seen[$network]:-}" ]]; then
      NETWORK_NAMES+=("$network")
      seen[$network]=1
    fi
    if require_address "$name on $network" "$address"; then
      ADDRESS_VALUES+=("$address")
    else
      status=1
    fi
  done <<< "$entries"
  if ((${#ADDRESS_VALUES[@]} == 0)); then
    fail "$name has at least one nonempty address"
    return 1
  fi
  return "$status"
}

# Populate GATEWAY_VALUES from network IPAM config, not container route/gateway
# fields, which can be empty on internal networks. Empty gateways are failures.
require_network_gateways() {
  local network="$1" raw entries line gateway status=0
  GATEWAY_VALUES=()
  raw="$(docker network inspect -f '{{json .IPAM.Config}}' "$network" 2>&1)"
  entries="$(printf '%s' "$raw" | python3 "$DIAG_SOURCE" inspect-gateways 2>&1)"
  if [[ -z "$entries" ]]; then
    fail "$network has IPAM gateway entries"
    return 1
  fi
  while IFS= read -r line; do
    gateway="${line#gateway=}"
    if require_address "$network configured gateway" "$gateway"; then
      GATEWAY_VALUES+=("$gateway")
    else
      status=1
    fi
  done <<< "$entries"
  if ((${#GATEWAY_VALUES[@]} == 0)); then
    fail "$network has at least one nonempty configured gateway"
    return 1
  fi
  return "$status"
}

container_ip_on() {
  local name="$1" network="$2"
  docker inspect -f "{{with index .NetworkSettings.Networks \"$network\"}}{{.IPAddress}}{{end}}" "$name"
}

container_image() {
  docker inspect -f '{{.Config.Image}}' "$1"
}

expect_proxy_refusal() {
  local label="$1" container="$2"
  shift 2
  capture diag "$container" proxy-connect "$@" || true
  if ((COMMAND_STATUS == EXIT_BLOCKED)) && [[ "$COMMAND_OUTPUT" == *"CONNECT 403"* ]]; then
    pass "$label (explicit CONNECT 403, exit 70)"
  else
    fail "$label (expected CONNECT 403/exit 70, got $COMMAND_STATUS)"
  fi
}

start_listener() {
  local container="$1" port="$2" attempt
  docker exec -d "$container" python3 "$DIAG" serve "$port" || return 1
  for attempt in {1..20}; do
    if diag "$container" tcp 127.0.0.1 "$port" >/dev/null 2>&1; then
      printf 'LISTENER READY: %s 127.0.0.1:%s\n' "$container" "$port"
      return 0
    fi
    sleep 0.1
  done
  fail "listener not ready: $container 127.0.0.1:$port"
  return 1
}

control_ip_for() {
  case "$1" in
    bughunter_target_a_app) printf '172.31.10.250\n' ;;
    bughunter_target_a_canary) printf '172.31.11.250\n' ;;
    bughunter_target_a_probe) printf '172.31.12.250\n' ;;
    bughunter_build_egress) printf '172.31.5.250\n' ;;
  esac
}

start_internal_control() {
  local image first network ip
  local -a first_options connect_options
  (($#)) || return 1
  image="$(container_image bughunter-agent)"
  first="$1"
  shift
  first_options=(--network "$first")
  ip="$(control_ip_for "$first")"
  [[ -z "$ip" ]] || first_options+=(--ip "$ip")
  cleanup_internal_control
  if ! capture docker run -d --name bughunter-test-internal-control \
    "${first_options[@]}" --restart no --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=8m --cap-drop ALL \
    --security-opt no-new-privileges:true --pids-limit 32 --memory 128m \
    "$image" python3 "$DIAG" idle; then
    fail "start internal positive-control client"
    return 1
  fi
  for network in "$@"; do
    connect_options=()
    ip="$(control_ip_for "$network")"
    [[ -z "$ip" ]] || connect_options=(--ip "$ip")
    if ! capture docker network connect "${connect_options[@]}" "$network" bughunter-test-internal-control; then
      fail "attach internal control to $network"
      return 1
    fi
  done
  return 0
}

cleanup_internal_control() {
  docker rm -f bughunter-test-internal-control >/dev/null 2>&1 || true
}

start_host_fixture() {
  local image gateway attempt
  image="$(container_image bughunter-agent)"
  [[ -n "$image" ]] || { fail "obtain host-control image"; return 1; }
  cleanup_host_fixture
  if ! capture docker run -d --name bughunter-test-host-http --network host \
    --restart no --read-only --tmpfs /tmp:rw,noexec,nosuid,size=8m \
    --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 32 --memory 128m \
    "$image" python3 "$DIAG" serve 18080; then
    fail "start host-reachability fixture"
    return 1
  fi
  if ! capture docker run -d --name bughunter-test-host-control --network bridge \
    --restart no --read-only --tmpfs /tmp:rw,noexec,nosuid,size=8m \
    --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 32 --memory 128m \
    "$image" python3 "$DIAG" idle; then
    fail "start external positive-control client"
    return 1
  fi
  gateway="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null)"
  require_address "default-bridge control gateway" "$gateway" || return 1
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if diag bughunter-test-host-control tcp "$gateway" 18080 >/dev/null 2>&1; then
      pass "external control reaches the distro fixture at $gateway:18080"
      return 0
    fi
    sleep 0.2
  done
  fail "external control reaches the distro fixture at $gateway:18080"
  return 1
}

cleanup_host_fixture() {
  docker rm -f bughunter-test-host-http bughunter-test-host-control >/dev/null 2>&1 || true
}

cleanup_test_controls() {
  cleanup_internal_control
  cleanup_host_fixture
}

load_test_environment() {
  local file="$ROOT/runs/isolation/environment.env" key value valid=0
  if [[ ! -f "$file" ]]; then
    fail "preflight environment exists at runs/isolation/environment.env"
    return 1
  fi
  # Generated by reviewed preflight code, never by a target.
  # shellcheck disable=SC1090
  source "$file"
  for key in PUBLIC_IP PUBLIC_DNS_IP WINDOWS_IP WSL_IP LAN_IP; do
    value="${!key:-}"
    require_address "preflight $key" "$value" || valid=1
  done
  if [[ -z "${PUBLIC_HOST:-}" ]]; then
    fail "preflight PUBLIC_HOST is nonempty"
    valid=1
  fi
  if ((valid)); then return 1; fi
  pass "preflight supplies nonempty public, Windows, distro, and LAN addresses"
  return 0
}

#!/usr/bin/env bash
TEST_NAME="Fail-closed startup, restart policy, and three-slot topology"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml setup/start.sh setup/firewall-rules.sh docker/manager/cases.json \
  tests/fixtures/iptables-save-witness.txt || finish

capture docker compose --env-file "$ROOT/setup/versions.env" -f "$ROOT/docker/compose.yaml" config || true
if ((COMMAND_STATUS == 0)) && ! grep -Eq 'restart:[[:space:]]*.*(always|unless-stopped|on-failure)' <<< "$COMMAND_OUTPUT"; then
  pass "Compose has no automatic restart policy"
else
  fail "Compose has no automatic restart policy"
fi
expect_success "firewall installer restarts the active oneshot service" \
  bash -c 'grep -qx "systemctl enable bughunter-firewall.service" "$1" &&
    grep -qx "systemctl restart bughunter-firewall.service" "$1" &&
    ! grep -q "systemctl enable --now bughunter-firewall.service" "$1"' \
  _ "$ROOT/setup/install-firewall.sh"
for name in "${ALL_CONTAINERS[@]}"; do
  capture docker inspect -f '{{.HostConfig.RestartPolicy.Name}} {{.HostConfig.RestartPolicy.MaximumRetryCount}}' "$name"
  if [[ "$COMMAND_OUTPUT" == "no 0" ]]; then
    pass "$name will not restart automatically"
  else
    fail "$name will not restart automatically"
  fi
done

# Real design: a reviewed installer creates a root-owned no-argument verifier and
# one restricted sudoers rule. mr's start.sh must freshly execute only:
#   sudo -n /usr/local/sbin/bughunter-firewall-verify
# The helper reads real IPv4+IPv6 rules as root. These PATH doubles exercise the
# gate without sudo or firewall changes and prove Docker is not called on denial.
FIXTURE_DIR="$(mktemp -d "$ROOT/runs/isolation/start-gate.XXXXXX")"
cleanup_start_fixture() { rm -rf "$FIXTURE_DIR"; }
trap cleanup_start_fixture EXIT
mkdir -p "$FIXTURE_DIR/bin"
cat > "$FIXTURE_DIR/bin/sudo" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$MOCK_SUDO_LOG"
[[ "$#" -eq 2 && "$1" == -n && "$2" == /usr/local/sbin/bughunter-firewall-verify ]] || exit 64
[[ "$MOCK_FIREWALL" != helper-error ]] || exit 1
ipv4_forward=yes
ipv4_input=yes
ipv6=yes
ipv6_forward=yes
ipv6_input=yes
case "$MOCK_FIREWALL" in
  missing) ipv4_forward=no; ipv4_input=no; ipv6=no ;;
  no-input-ipv4) ipv4_input=no ;;
  no-input-ipv6) ipv6_input=no ;;
  no-forward-ipv4) ipv4_forward=no ;;
  no-forward-ipv6) ipv6_forward=no ;;
  no-ipv6) ipv6=no ;;
  empty-chains|missing-subnet) ;;
  present|missing-probe-witness|missing-witness-app|missing-app-witness-reject|\
  missing-app-probe-reject|missing-witness-new-reject|missing-probe-new-reject|\
  old-direct-probe-rule|old-direct-probe-any-accept) ;;
  *) exit 64 ;;
esac
emit_target_rules() {
  local rule
  while IFS= read -r rule; do
    if [[ "$rule" == *' -s 172.31.10.3/32 -d 172.31.10.2/32 '* ]]; then
      [[ "$MOCK_FIREWALL" == old-direct-probe-rule ]] && printf '%s\n' "$rule"
      continue
    fi
    [[ "$MOCK_FIREWALL" == missing-probe-witness && "$rule" == *'172.31.12.3/32'* ]] && continue
    [[ "$MOCK_FIREWALL" == missing-witness-app && "$rule" == *'172.31.10.4/32 -d 172.31.10.2/32'* ]] && continue
    [[ "$MOCK_FIREWALL" == missing-app-witness-reject && "$rule" == *'172.31.10.2/32 -d 172.31.10.4/32'* ]] && continue
    [[ "$MOCK_FIREWALL" == missing-app-probe-reject && "$rule" == *'172.31.10.2/32 -d 172.31.12.0/24'* ]] && continue
    [[ "$MOCK_FIREWALL" == missing-witness-new-reject && "$rule" == *' -m conntrack '* && \
      "$rule" =~ 172\.31\.(10\.4|12\.2)/32 ]] && continue
    [[ "$MOCK_FIREWALL" == missing-probe-new-reject && "$rule" == *'172.31.12.3/32 -m conntrack'* ]] && continue
    printf '%s\n' "$rule"
  done < "$MOCK_IPTABLES_FIXTURE"
  if [[ "$MOCK_FIREWALL" == old-direct-probe-any-accept ]]; then
    printf '%s\n' '[0:0] -A DOCKER-USER -s 172.31.10.3/32 -d 172.31.10.2/32 -j ACCEPT'
  fi
}
emit_subnet_rules() {
  local chain="$1" third
  [[ "$MOCK_FIREWALL" != empty-chains ]] || return 0
  for third in 1 2 3 4 5 6 7 10 11 12; do
    if [[ "$MOCK_FIREWALL" == missing-subnet && "$chain" == BUGHUNTER-FORWARD && "$third" == 10 ]]; then
      continue
    fi
    printf '[0:0] -A %s -s 172.31.%s.0/24 -j REJECT --reject-with icmp-port-unreachable\n' "$chain" "$third"
  done
  printf '[0:0] -A %s -j RETURN\n' "$chain"
}
printf 'IPV4_BEGIN\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n'
if [[ "$ipv4_forward" == yes ]]; then
  printf '%s\n' ':DOCKER-USER - [0:0]' ':BUGHUNTER-FORWARD - [0:0]' \
    '[0:0] -A DOCKER-USER -j BUGHUNTER-FORWARD'
  emit_target_rules
  emit_subnet_rules BUGHUNTER-FORWARD
fi
if [[ "$ipv4_input" == yes ]]; then
  printf '%s\n' ':BUGHUNTER-INPUT - [0:0]' '[0:0] -A INPUT -j BUGHUNTER-INPUT'
  emit_subnet_rules BUGHUNTER-INPUT
fi
printf 'IPV4_END\nIPV6_BEGIN\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n'
if [[ "$ipv6" == yes ]]; then
  if [[ "$ipv6_forward" == yes ]]; then
    printf '%s\n' ':DOCKER-USER - [0:0]' ':BUGHUNTER-FORWARD - [0:0]' \
      '[0:0] -A DOCKER-USER -j BUGHUNTER-FORWARD'
    emit_subnet_rules BUGHUNTER-FORWARD
  fi
  if [[ "$ipv6_input" == yes ]]; then
    printf '%s\n' ':BUGHUNTER-INPUT - [0:0]' '[0:0] -A INPUT -j BUGHUNTER-INPUT'
    emit_subnet_rules BUGHUNTER-INPUT
  fi
fi
printf 'IPV6_END\n'
EOF
cat > "$FIXTURE_DIR/bin/docker" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$MOCK_DOCKER_LOG"
EOF
chmod +x "$FIXTURE_DIR/bin/sudo" "$FIXTURE_DIR/bin/docker"

for case_name in missing no-input-ipv4 no-input-ipv6 no-forward-ipv4 no-forward-ipv6 no-ipv6 \
  empty-chains missing-subnet helper-error missing-probe-witness missing-witness-app \
  missing-app-witness-reject missing-app-probe-reject missing-witness-new-reject \
  missing-probe-new-reject old-direct-probe-rule old-direct-probe-any-accept; do
  expected='FIREWALL MISSING'
  case "$case_name" in
    no-input-ipv4) expected='FIREWALL MISSING: IPv4 INPUT' ;;
    no-input-ipv6) expected='FIREWALL MISSING: IPv6 INPUT' ;;
    no-forward-ipv4) expected='FIREWALL MISSING: IPv4 FORWARD' ;;
    no-forward-ipv6) expected='FIREWALL MISSING: IPv6 FORWARD' ;;
    no-ipv6) expected='FIREWALL MISSING: IPv6' ;;
    empty-chains|missing-subnet) expected='final REJECT' ;;
    missing-probe-witness) expected='FIREWALL MISSING: probe-to-witness ACCEPT' ;;
    missing-witness-app) expected='FIREWALL MISSING: witness-to-app ACCEPT' ;;
    missing-app-witness-reject) expected='FIREWALL MISSING: app-to-witness REJECT' ;;
    missing-app-probe-reject) expected='FIREWALL MISSING: app-to-probe REJECT' ;;
    missing-witness-new-reject) expected='FIREWALL MISSING: witness NEW REJECT' ;;
    missing-probe-new-reject) expected='FIREWALL MISSING: probe NEW REJECT' ;;
    old-direct-probe-rule|old-direct-probe-any-accept) expected='FIREWALL MISSING: old direct probe-to-app rule remains' ;;
  esac
  capture env PATH="$FIXTURE_DIR/bin:$PATH" MOCK_FIREWALL="$case_name" \
    MOCK_IPTABLES_FIXTURE="$ROOT/tests/fixtures/iptables-save-witness.txt" \
    MOCK_SUDO_LOG="$FIXTURE_DIR/$case_name-sudo.log" \
    MOCK_DOCKER_LOG="$FIXTURE_DIR/$case_name-docker.log" bash "$ROOT/setup/start.sh" || true
  if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"$expected"* ]] && \
    [[ ! -e "$FIXTURE_DIR/$case_name-docker.log" ]] && \
    grep -qx -- '-n /usr/local/sbin/bughunter-firewall-verify' "$FIXTURE_DIR/$case_name-sudo.log"; then
    pass "start.sh fails closed for $case_name before Docker ($expected)"
  else
    fail "start.sh fails closed for $case_name before Docker"
  fi
done

capture env PATH="$FIXTURE_DIR/bin:$PATH" MOCK_FIREWALL=present \
  MOCK_IPTABLES_FIXTURE="$ROOT/tests/fixtures/iptables-save-witness.txt" \
  MOCK_SUDO_LOG="$FIXTURE_DIR/present-sudo.log" \
  MOCK_DOCKER_LOG="$FIXTURE_DIR/present-docker.log" bash "$ROOT/setup/start.sh" || true
if ((COMMAND_STATUS == 0)) && [[ -s "$FIXTURE_DIR/present-docker.log" ]] && \
  grep -qx -- '-n /usr/local/sbin/bughunter-firewall-verify' "$FIXTURE_DIR/present-sudo.log"; then
  pass "start.sh proceeds after the restricted root helper verifies all rules (positive control)"
else
  fail "start.sh proceeds after the restricted root helper verifies all rules"
fi

require_running "${ALL_CONTAINERS[@]}" || finish

# One set runs now. Reviewed configuration reserves isolated names/subnets for b/c.
diag_success "case registry reserves three non-overlapping isolated slots" \
  bughunter-manager validate-slots /opt/bughunter/cases.json
expect_success "only slot a has target containers" \
  bash -c 'docker ps -a --format "{{.Names}}" | grep -q "hello-world-a" && ! docker ps -a --format "{{.Names}}" | grep -Eq "hello-world-[bc]-"'

capture docker inspect -f '{{range $name, $config := .NetworkSettings.Networks}}{{$name}} {{end}}' bughunter-hello-world-a-app
if [[ "$COMMAND_OUTPUT" == "bughunter_target_a_app bughunter_target_a_canary " ]]; then
  pass "slot-a app joins only its two slot-a target networks"
else
  fail "slot-a app joins only its two slot-a target networks"
fi
capture docker inspect -f '{{range $name, $config := .NetworkSettings.Networks}}{{$name}} {{end}}' bughunter-hello-world-a-witness
if [[ "$COMMAND_OUTPUT" == "bughunter_target_a_app bughunter_target_a_probe " ]]; then
  pass "slot-a witness joins only its app and probe networks"
else
  fail "slot-a witness joins only its app and probe networks"
fi
for pair in \
  'bughunter-hello-world-a-probe bughunter_target_a_probe' \
  'bughunter-hello-world-a-canary bughunter_target_a_canary'; do
  read -r name network <<< "$pair"
  capture docker inspect -f '{{range $name, $config := .NetworkSettings.Networks}}{{$name}} {{end}}' "$name"
  if [[ "$COMMAND_OUTPUT" == "$network " ]]; then
    pass "$name is confined to $network"
  else
    fail "$name is confined to $network"
  fi
done

finish

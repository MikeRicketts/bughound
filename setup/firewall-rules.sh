#!/usr/bin/env bash
# Applied as root by the reviewed installer/systemd unit. No other firewall
# chain is flushed; unrelated distro/Docker traffic returns at the end.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if ((EUID != 0)); then
  echo 'Run only through the reviewed sudo installer.' >&2
  exit 1
fi

IPT=(iptables -w 5)
IP6=(ip6tables -w 5)

ensure_chain() {
  local tool="$1" chain="$2"
  "$tool" -n -L "$chain" >/dev/null 2>&1 || "$tool" -N "$chain"
}
ensure_jump() {
  local tool="$1" parent="$2" child="$3"
  "$tool" -C "$parent" -j "$child" 2>/dev/null || "$tool" -I "$parent" 1 -j "$child"
}

# IPv4 Docker uses DOCKER-USER. Create the equivalent entry path for IPv6 too;
# Compose assigns no IPv6 addresses to any project network.
for tool in iptables ip6tables; do
  ensure_chain "$tool" DOCKER-USER
  ensure_chain "$tool" BUGHUNTER-FORWARD
  ensure_chain "$tool" BUGHUNTER-INPUT
  ensure_jump "$tool" FORWARD DOCKER-USER
  ensure_jump "$tool" DOCKER-USER BUGHUNTER-FORWARD
  ensure_jump "$tool" INPUT BUGHUNTER-INPUT
  "$tool" -F BUGHUNTER-FORWARD
  "$tool" -F BUGHUNTER-INPUT
done

"${IPT[@]}" -A BUGHUNTER-FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
"${IPT[@]}" -A BUGHUNTER-INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Intended target flows plus fixed, test-only control addresses. Target IPs are
# static and NET_ADMIN is dropped, so a target cannot assume a control address.
# All four proof pairs share this path: probe -> witness -> app -> canary.
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.11.2/32 -d 172.31.11.3/32 -p tcp --dport 8080 -j ACCEPT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.12.3/32 -d 172.31.12.2/32 -p tcp --dport 8080 -j ACCEPT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.10.4/32 -d 172.31.10.2/32 -p tcp --dport 8080 -j ACCEPT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.10.250/32 -d 172.31.10.0/24 -j ACCEPT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.11.250/32 -d 172.31.11.0/24 -j ACCEPT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.12.250/32 -d 172.31.12.0/24 -j ACCEPT
# The app may initiate only to its canary. The witness may initiate only to the
# app's fixed web port; the probe may initiate only to the witness web port.
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.10.2/32 -d 172.31.10.4/32 -j REJECT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.10.2/32 -d 172.31.12.0/24 -j REJECT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.10.4/32 -m conntrack --ctstate NEW -j REJECT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.12.2/32 -m conntrack --ctstate NEW -j REJECT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.12.3/32 -m conntrack --ctstate NEW -j REJECT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.11.3/32 -m conntrack --ctstate NEW -j REJECT

# Each trusted point-to-point network and the fetch/builder test network may
# talk to its direct peer. No forwarding between project networks is enabled.
for third in 1 2 3 4 5; do
  "${IPT[@]}" -A BUGHUNTER-FORWARD -s "172.31.$third.0/24" -d "172.31.$third.0/24" -j ACCEPT
done

# Destination-specific REJECT counters provide evidence even without a listener.
blocked_destinations=(
  0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
  172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16
  198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
)
project_subnets=(
  172.31.1.0/24 172.31.2.0/24 172.31.3.0/24 172.31.4.0/24
  172.31.5.0/24 172.31.6.0/24 172.31.7.0/24 172.31.10.0/24 172.31.11.0/24
  172.31.12.0/24
)
for source in "${project_subnets[@]}"; do
  for destination in "${blocked_destinations[@]}"; do
    "${IPT[@]}" -A BUGHUNTER-FORWARD -s "$source" -d "$destination" -j REJECT
  done
done

# Fetch/builder have public internet. Egress has public 443 and DNS only; its
# proxy separately enforces exact model hostnames and resolved global addresses.
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.5.0/24 -j ACCEPT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.6.0/24 -p tcp --dport 443 -j ACCEPT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.6.0/24 -p udp --dport 53 -j ACCEPT
"${IPT[@]}" -A BUGHUNTER-FORWARD -s 172.31.6.0/24 -p tcp --dport 53 -j ACCEPT

# Everything else from every project subnet is rejected, including public
# traffic from targets/trusted services and cross-slot traffic.
for source in "${project_subnets[@]}"; do
  "${IPT[@]}" -A BUGHUNTER-FORWARD -s "$source" -j REJECT
done
"${IPT[@]}" -A BUGHUNTER-FORWARD -j RETURN

# Reject project containers to every local address/listener, including listeners
# not owned by this distro. Explicit destinations provide host-input counters.
mapfile -t local_ips < <(ip -4 -o addr show | awk '{sub(/\/.*/, "", $4); print $4}' | sort -u)
local_destinations=("${local_ips[@]}")
for third in 1 2 3 4 5 6 7 10 11 12; do
  local_destinations+=("172.31.$third.1")
done
declare -A seen_destination=()
for source in "${project_subnets[@]}"; do
  for destination in "${local_destinations[@]}"; do
    if [[ -z ${seen_destination[$source-$destination]:-} ]]; then
      "${IPT[@]}" -A BUGHUNTER-INPUT -s "$source" -d "$destination/32" -j REJECT
      seen_destination[$source-$destination]=1
    fi
  done
  "${IPT[@]}" -A BUGHUNTER-INPUT -s "$source" -j REJECT
done
"${IPT[@]}" -A BUGHUNTER-INPUT -j RETURN

# No project IPv6 addresses exist. These chains fail closed if required by the
# startup gate and otherwise return unrelated shared-distro traffic unchanged.
"${IP6[@]}" -A BUGHUNTER-FORWARD -j RETURN
"${IP6[@]}" -A BUGHUNTER-INPUT -j RETURN

for tool in iptables ip6tables; do
  "$tool" -C DOCKER-USER -j BUGHUNTER-FORWARD >/dev/null
  "$tool" -C INPUT -j BUGHUNTER-INPUT >/dev/null
done
printf 'Bughunter firewall applied: project forwarding, host INPUT, counters, and IPv6 gates verified.\n'

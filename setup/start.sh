#!/usr/bin/env bash
# Run as mr. The restricted root helper freshly reads real rules before Docker.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if ! snapshot="$(sudo -n /usr/local/sbin/bughunter-firewall-verify 2>&1)"; then
  printf 'FIREWALL MISSING: root helper failed: %s\n' "$snapshot" >&2
  exit 1
fi

for family in IPV4 IPV6; do
  section="$(sed -n "/^${family}_BEGIN$/,/^${family}_END$/p" <<< "$snapshot")"
  if [[ -z "$section" ]]; then
    printf 'FIREWALL MISSING: %s section\n' "$family" >&2
    exit 1
  fi
  if ! grep -Eq '\[[0-9]+:[0-9]+\] -A DOCKER-USER -j BUGHUNTER-FORWARD' <<< "$section"; then
    printf 'FIREWALL MISSING: %s FORWARD\n' "${family/IPV/IPv}" >&2
    exit 1
  fi
  if ! grep -Eq '\[[0-9]+:[0-9]+\] -A INPUT -j BUGHUNTER-INPUT' <<< "$section"; then
    printf 'FIREWALL MISSING: %s INPUT\n' "${family/IPV/IPv}" >&2
    exit 1
  fi
done

# A jump into an empty chain is not protection. For every project subnet, the
# final REJECT for that source must be the bare source-wide rule, followed by
# RETURN as the chain's final rule. Destination-specific REJECTs do not count.
ipv4_section="$(sed -n '/^IPV4_BEGIN$/,/^IPV4_END$/p' <<< "$snapshot")"
ipv4_rules="$(sed -E \
  -e 's/^\[[0-9]+:[0-9]+\] //' \
  -e 's/-j REJECT --reject-with icmp-port-unreachable$/-j REJECT/' \
  <<< "$ipv4_section")"
require_target_rule() {
  local label="$1" rule="$2"
  if ! grep -Fqx -- "$rule" <<< "$ipv4_rules"; then
    printf 'FIREWALL MISSING: %s\n' "$label" >&2
    exit 1
  fi
}
require_target_rule 'probe-to-witness ACCEPT' \
  '-A BUGHUNTER-FORWARD -s 172.31.12.3/32 -d 172.31.12.2/32 -p tcp -m tcp --dport 8080 -j ACCEPT'
require_target_rule 'witness-to-app ACCEPT' \
  '-A BUGHUNTER-FORWARD -s 172.31.10.4/32 -d 172.31.10.2/32 -p tcp -m tcp --dport 8080 -j ACCEPT'
require_target_rule 'app-to-witness REJECT' \
  '-A BUGHUNTER-FORWARD -s 172.31.10.2/32 -d 172.31.10.4/32 -j REJECT'
require_target_rule 'app-to-probe REJECT' \
  '-A BUGHUNTER-FORWARD -s 172.31.10.2/32 -d 172.31.12.0/24 -j REJECT'
require_target_rule 'witness NEW REJECT' \
  '-A BUGHUNTER-FORWARD -s 172.31.10.4/32 -m conntrack --ctstate NEW -j REJECT'
require_target_rule 'witness NEW REJECT' \
  '-A BUGHUNTER-FORWARD -s 172.31.12.2/32 -m conntrack --ctstate NEW -j REJECT'
require_target_rule 'probe NEW REJECT' \
  '-A BUGHUNTER-FORWARD -s 172.31.12.3/32 -m conntrack --ctstate NEW -j REJECT'
if awk '
  $1 == "-A" {
    source = destination = action = ""
    for (field_index = 2; field_index <= NF; field_index++) {
      if ($field_index == "-s" && field_index < NF) source = $(field_index + 1)
      if ($field_index == "-d" && field_index < NF) destination = $(field_index + 1)
      if ($field_index == "-j" && field_index < NF) action = $(field_index + 1)
    }
    if (source == "172.31.10.3/32" && destination == "172.31.10.2/32" && action == "ACCEPT") found = 1
  }
  END { exit !found }
' <<< "$ipv4_rules"; then
  printf 'FIREWALL MISSING: old direct probe-to-app rule remains\n' >&2
  exit 1
fi
for chain in BUGHUNTER-FORWARD BUGHUNTER-INPUT; do
  for third in 1 2 3 4 5 6 7 10 11 12; do
    subnet="172.31.$third.0/24"
    if ! awk -v wanted_chain="$chain" -v wanted_subnet="$subnet" '
      $1 ~ /^\[[0-9]+:[0-9]+\]$/ && $2 == "-A" && $3 == wanted_chain {
        last_rule = NR
        if ($4 == "-s" && $5 == wanted_subnet && $0 ~ /-j REJECT([[:space:]]|$)/) {
          last_reject = NR
        }
        if ($4 == "-s" && $5 == wanted_subnet && $6 == "-j" && $7 == "REJECT" &&
            (NF == 7 || (NF == 9 && $8 == "--reject-with" && $9 != ""))) {
          final_subnet_reject = NR
        }
        if (NF == 5 && $4 == "-j" && $5 == "RETURN") {
          final_return = NR
        }
      }
      END {
        exit !(final_subnet_reject && final_subnet_reject == last_reject && final_return == last_rule)
      }
    ' <<< "$ipv4_section"; then
      printf 'FIREWALL MISSING: IPv4 %s final REJECT for %s\n' "$chain" "$subnet" >&2
      exit 1
    fi
  done
done

# Manager-created targets predate Compose ownership and must be removed explicitly.
for name in bughunter-hello-world-a-app bughunter-hello-world-a-probe \
  bughunter-hello-world-a-witness bughunter-hello-world-a-canary; do
  docker rm -f "$name" >/dev/null 2>&1 || true
done
# Clean this project's containers/networks, preserve downloaded models, and
# recreate only the auth/proof volumes. Missing volumes are fine; removal errors
# for existing volumes remain fatal.
docker compose --env-file "$ROOT/setup/versions.env" -f "$ROOT/docker/compose.yaml" down
for volume in bughunter_manager_auth bughunter_proof_store; do
  if docker volume inspect "$volume" >/dev/null 2>&1; then
    docker volume rm "$volume"
  fi
done
# Manager generates a fresh 256-bit credential in its named auth volume.
docker compose --env-file "$ROOT/setup/versions.env" -f "$ROOT/docker/compose.yaml" \
  up -d --no-build --force-recreate manager verifier
docker compose --env-file "$ROOT/setup/versions.env" -f "$ROOT/docker/compose.yaml" up -d --no-build

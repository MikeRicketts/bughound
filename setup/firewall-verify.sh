#!/usr/bin/env bash
# Proposal only. Install later as root-owned /usr/local/sbin/bughunter-firewall-verify.
# iptables-save(8): -c includes packet/byte counters; -t filter selects filter rules.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

if ((EUID != 0)) || (($# != 0)); then
  echo 'This read-only helper must run as root with no arguments.' >&2
  exit 1
fi

printf 'IPV4_BEGIN\n'
/usr/sbin/iptables-save -c -t filter
printf 'IPV4_END\nIPV6_BEGIN\n'
/usr/sbin/ip6tables-save -c -t filter
printf 'IPV6_END\n'

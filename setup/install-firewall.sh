#!/usr/bin/env bash
# Show this complete file to the operator before every changed version is run.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if ((EUID != 0)); then
  echo 'Run this reviewed script with sudo.' >&2
  exit 1
fi

# Validate the no-argument sudoers rule before installing any root-owned files.
visudo -cf "$ROOT/setup/bughunter-firewall-check.sudoers"
install -m 0755 "$ROOT/setup/firewall-verify.sh" /usr/local/sbin/bughunter-firewall-verify
install -m 0440 "$ROOT/setup/bughunter-firewall-check.sudoers" /etc/sudoers.d/bughunter-firewall-check
install -m 0755 "$ROOT/setup/firewall-rules.sh" /usr/local/sbin/bughunter-firewall-rules
install -m 0644 "$ROOT/setup/bughunter-firewall.service" /etc/systemd/system/bughunter-firewall.service

systemctl daemon-reload
systemctl enable bughunter-firewall.service
# RemainAfterExit=yes means enable --now would leave an active service's old
# rules loaded. Restart always executes the newly installed root-owned rules.
systemctl restart bughunter-firewall.service
snapshot="$(/usr/local/sbin/bughunter-firewall-verify)"
for family in IPV4 IPV6; do
  section="$(sed -n "/^${family}_BEGIN$/,/^${family}_END$/p" <<< "$snapshot")"
  grep -Eq '\[[0-9]+:[0-9]+\] -A DOCKER-USER -j BUGHUNTER-FORWARD' <<< "$section"
  grep -Eq '\[[0-9]+:[0-9]+\] -A INPUT -j BUGHUNTER-INPUT' <<< "$section"
done
printf 'Firewall installed and verified. Other distros/Docker Desktop must remain closed during tests.\n'

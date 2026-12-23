#!/usr/bin/env bash
# Official source: https://gvisor.dev/docs/user_guide/install/
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if ((EUID != 0)); then
  echo 'Run this reviewed script with sudo.' >&2
  exit 1
fi
source /etc/os-release
if [[ ${UBUNTU_CODENAME:-} != noble || $(dpkg --print-architecture) != amd64 ]]; then
  echo 'These exact pins are only for Ubuntu 24.04 Noble amd64.' >&2
  exit 1
fi

readonly RUNSC_VERSION='20261223.0'
readonly APT_TRANSPORT_VERSION='2.8.4ubuntu0.1'
readonly CA_CERTIFICATES_VERSION='20261130ubuntu0.24.04.1'
readonly CURL_VERSION='8.5.0-2ubuntu10.17'
readonly GNUPG_VERSION='2.4.4-2ubuntu17.7'
readonly GVISOR_KEY_SHA256='757d2ebdf00cdc5661f88443e2bea848d3e2ded0780cbcd2d811be05e0c1d5dd'

apt-get update
apt-get install -y --no-install-recommends \
  "apt-transport-https=$APT_TRANSPORT_VERSION" \
  "ca-certificates=$CA_CERTIFICATES_VERSION" \
  "curl=$CURL_VERSION" \
  "gnupg=$GNUPG_VERSION"

install -m 0755 -d /usr/share/keyrings
tmp_key="$(mktemp /usr/share/keyrings/gvisor-key.XXXXXX)"
trap 'rm -f "$tmp_key" "$tmp_key.gpg"' EXIT
curl -fsSL https://gvisor.dev/archive.key -o "$tmp_key"
printf '%s  %s\n' "$GVISOR_KEY_SHA256" "$tmp_key" | sha256sum -c -
gpg --batch --dearmor -o "$tmp_key.gpg" "$tmp_key"
install -m 0644 "$tmp_key.gpg" /usr/share/keyrings/gvisor-archive-keyring.gpg

cat > /etc/apt/sources.list.d/gvisor.list <<'EOF'
deb [arch=amd64 signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main
EOF
apt-get update
apt-get install -y "runsc=$RUNSC_VERSION"

if [[ -f /etc/docker/daemon.json ]]; then
  cp -a /etc/docker/daemon.json /etc/docker/daemon.json.before-bughunter-gvisor
fi
runsc install
systemctl restart docker.service
docker info --format 'Runtimes: {{json .Runtimes}}; default: {{.DefaultRuntime}}'

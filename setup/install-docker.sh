#!/usr/bin/env bash
# Official source: https://docs.docker.com/engine/install/ubuntu/
# Versions verified in Docker's noble/stable amd64 Packages index 2026-12-23.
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

readonly DOCKER_VERSION='5:29.10.2-1~ubuntu.24.04~noble'
readonly CONTAINERD_VERSION='2.4.3-1~ubuntu.24.04~noble'
readonly BUILDX_VERSION='0.39.1-1~ubuntu.24.04~noble'
readonly COMPOSE_VERSION='5.8.1-1~ubuntu.24.04~noble'
readonly CA_CERTIFICATES_VERSION='20261130ubuntu0.24.04.1'
readonly CURL_VERSION='8.5.0-2ubuntu10.17'
readonly DOCKER_KEY_SHA256='1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570'

conflicts=()
for package in docker.io docker-compose docker-compose-v2 docker-doc docker-buildx podman-docker containerd runc; do
  if dpkg-query -W -f='${db:Status-Abbrev}' "$package" 2>/dev/null | grep -q '^ii'; then
    conflicts+=("$package")
  fi
done
if ((${#conflicts[@]})); then
  printf 'Removing conflicting packages: %s\n' "${conflicts[*]}"
  apt-get remove -y "${conflicts[@]}"
fi

apt-get update
apt-get install -y --no-install-recommends \
  "ca-certificates=$CA_CERTIFICATES_VERSION" "curl=$CURL_VERSION"

install -m 0755 -d /etc/apt/keyrings
tmp_key="$(mktemp /etc/apt/keyrings/docker.asc.XXXXXX)"
trap 'rm -f "$tmp_key"' EXIT
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o "$tmp_key"
printf '%s  %s\n' "$DOCKER_KEY_SHA256" "$tmp_key" | sha256sum -c -
install -m 0644 "$tmp_key" /etc/apt/keyrings/docker.asc

cat > /etc/apt/sources.list.d/docker.sources <<'EOF'
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: noble
Components: stable
Architectures: amd64
Signed-By: /etc/apt/keyrings/docker.asc
EOF

apt-get update
apt-get install -y \
  "docker-ce=$DOCKER_VERSION" \
  "docker-ce-cli=$DOCKER_VERSION" \
  "containerd.io=$CONTAINERD_VERSION" \
  "docker-buildx-plugin=$BUILDX_VERSION" \
  "docker-compose-plugin=$COMPOSE_VERSION"

systemctl enable --now containerd.service docker.service
docker version
docker compose version

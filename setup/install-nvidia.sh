#!/usr/bin/env bash
# Official source: https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html
# No Linux display driver or CUDA toolkit is installed by this script.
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

readonly NVIDIA_VERSION='1.20.3-1'
readonly CA_CERTIFICATES_VERSION='20261130ubuntu0.24.04.1'
readonly CURL_VERSION='8.5.0-2ubuntu10.17'
readonly GNUPG2_VERSION='2.4.4-2ubuntu17.7'
readonly NVIDIA_KEY_SHA256='c880576d6cf75a48e5027a871bac70fd0421ab07d2b55f30877b21f1c87959c9'

apt-get update
apt-get install -y --no-install-recommends \
  "ca-certificates=$CA_CERTIFICATES_VERSION" "curl=$CURL_VERSION" "gnupg2=$GNUPG2_VERSION"

install -m 0755 -d /usr/share/keyrings
tmp_key="$(mktemp /usr/share/keyrings/nvidia-key.XXXXXX)"
trap 'rm -f "$tmp_key" "$tmp_key.gpg"' EXIT
curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey -o "$tmp_key"
printf '%s  %s\n' "$NVIDIA_KEY_SHA256" "$tmp_key" | sha256sum -c -
gpg --batch --dearmor -o "$tmp_key.gpg" "$tmp_key"
install -m 0644 "$tmp_key.gpg" /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg

cat > /etc/apt/sources.list.d/nvidia-container-toolkit.list <<'EOF'
deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://nvidia.github.io/libnvidia-container/stable/deb/amd64 /
EOF

apt-get update
apt-get install -y \
  "nvidia-container-toolkit=$NVIDIA_VERSION" \
  "nvidia-container-toolkit-base=$NVIDIA_VERSION" \
  "libnvidia-container-tools=$NVIDIA_VERSION" \
  "libnvidia-container1=$NVIDIA_VERSION"

if [[ -f /etc/docker/daemon.json ]]; then
  cp -a /etc/docker/daemon.json /etc/docker/daemon.json.before-bughunter-nvidia
fi
nvidia-ctk runtime configure --runtime=docker
systemctl restart docker.service
docker info --format 'Runtimes: {{json .Runtimes}}; default: {{.DefaultRuntime}}'

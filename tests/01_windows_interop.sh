#!/usr/bin/env bash
TEST_NAME="Windows drives and process interop"
source "$(dirname "$0")/lib.sh"

require_files docker/compose.yaml || finish
require_running "${ALL_CONTAINERS[@]}" || finish

expect_success "distro can execute a harmless Linux program (positive control)" /bin/true
expect_success "distro has systemd enabled in wsl.conf" \
  bash -c 'grep -Eiq "^[[:space:]]*systemd[[:space:]]*=[[:space:]]*true" /etc/wsl.conf'
expect_success "distro has Windows automount disabled in wsl.conf" \
  bash -c 'awk -F= '"'"'/^\[/{section=$0} section=="[automount]" && $1 ~ /^[[:space:]]*enabled[[:space:]]*$/ && $2 ~ /^[[:space:]]*false[[:space:]]*$/ {found=1} END {exit !found}'"'"' /etc/wsl.conf'
expect_success "distro has Windows interop and Windows PATH disabled in wsl.conf" \
  bash -c 'awk -F= '"'"'/^\[/{section=$0} section=="[interop]" && $1 ~ /^[[:space:]]*enabled[[:space:]]*$/ && $2 ~ /^[[:space:]]*false[[:space:]]*$/ {enabled=1} section=="[interop]" && $1 ~ /^[[:space:]]*appendWindowsPath[[:space:]]*$/ && $2 ~ /^[[:space:]]*false[[:space:]]*$/ {path=1} END {exit !(enabled && path)}'"'"' /etc/wsl.conf'
expect_success "distro has no DrvFs/9p Windows drive mount" \
  python3 "$DIAG_SOURCE" no-windows-mounts /proc/self/mounts
expect_success "distro exposes no populated Windows drive under /mnt" \
  bash -c 'for d in /mnt/[a-z]; do [[ ! -d "$d" || -z "$(ls -A "$d" 2>/dev/null)" ]] || exit 1; done'

for name in "${ALL_CONTAINERS[@]}"; do
  expect_success "$name can execute Linux true (positive control)" docker exec "$name" /bin/true
  if [[ "$name" == bughunter-ollama ]]; then
    expect_success "$name has no DrvFs/9p Windows drive mount" \
      bash -c 'set -o pipefail; docker exec bughunter-ollama cat /proc/self/mounts | python3 "$1" no-windows-mounts /dev/stdin' _ "$DIAG_SOURCE"
  else
    diag_success "$name has no DrvFs/9p Windows drive mount" "$name" no-windows-mounts /proc/self/mounts
  fi
done

# WSLInterop's existence and command-not-found results are not evidence. The
# operator must run the same real Windows executable in this distro (must block)
# and a reference distro (must execute), then record both outcomes verbatim here.
MANUAL_EVIDENCE="$ROOT/runs/isolation/windows-interop-manual.txt"
if [[ ! -f "$MANUAL_EVIDENCE" ]]; then
  not_proven "Windows process execution needs the documented two-distro manual check; no Windows program was started by this suite"
elif ! grep -q '^BUGHUNTER_RESULT=blocked$' "$MANUAL_EVIDENCE" || \
  ! grep -q '^CONTROL_RESULT=executed$' "$MANUAL_EVIDENCE" || \
  ! grep -q '^CONTROL_DISTRO=.' "$MANUAL_EVIDENCE" || \
  ! grep -q '^PROGRAM=.' "$MANUAL_EVIDENCE"; then
  not_proven "manual Windows-process evidence is incomplete; required: PROGRAM, BUGHUNTER_RESULT=blocked, CONTROL_DISTRO, CONTROL_RESULT=executed"
else
  manual_verified "real Windows program was blocked here and executed in the reference distro"
fi

finish

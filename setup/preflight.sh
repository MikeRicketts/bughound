#!/usr/bin/env bash
# Read-only system inspection; writes only runs/isolation/*.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$ROOT/runs/isolation"
export BUG_HUNTER_ROOT="$ROOT"
python3 - <<'PY'
import configparser
import ipaddress
import os
from pathlib import Path
import shlex
import socket
import subprocess

root = Path(os.environ["BUG_HUNTER_ROOT"])
out = root / "runs" / "isolation"
errors = []

config = configparser.ConfigParser()
config.read("/etc/wsl.conf")
required = {
    ("boot", "systemd"): "true",
    ("automount", "enabled"): "false",
    ("interop", "enabled"): "false",
    ("interop", "appendwindowspath"): "false",
}
for (section, key), expected in required.items():
    if config.get(section, key, fallback="").lower() != expected:
        errors.append(f"/etc/wsl.conf needs [{section}] {key}={expected}")

if "docker" not in subprocess.check_output(["id", "-nG"], text=True).split():
    errors.append("mr is not currently in the docker group")
try:
    subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, check=True)
    runtimes = subprocess.check_output(["docker", "info", "--format", "{{json .Runtimes}}"], text=True)
    if '"nvidia"' not in runtimes:
        errors.append("NVIDIA Docker runtime is missing")
except subprocess.CalledProcessError:
    errors.append("Docker daemon is not accessible")
subprocess.run([
    "docker", "compose", "--env-file", str(root / "setup" / "versions.env"),
    "-f", str(root / "docker" / "compose.yaml"), "config", "--quiet",
], check=True)

def command(*args):
    return subprocess.check_output(args, text=True).strip()

host_lines = command("ip", "-4", "-o", "addr", "show", "scope", "global").splitlines()
host_ips = []
non_loopback_ips = []
for line in host_lines:
    fields = line.split()
    address = fields[3].split("/")[0]
    ipaddress.ip_address(address)
    host_ips.append(address)
    if fields[1] != "lo":
        non_loopback_ips.append(address)
if not non_loopback_ips:
    errors.append("no non-loopback WSL IPv4 address found")
wsl_ip = non_loopback_ips[0] if non_loopback_ips else ""

default_parts = command("ip", "-4", "route", "show", "default").split()
windows_ip = default_parts[default_parts.index("via") + 1] if "via" in default_parts else ""
if not windows_ip:
    errors.append("no default gateway found for Windows/local-network tests")
lan_ip = os.environ.get("LAN_IP", "")
if not lan_ip:
    errors.append("LAN_IP must be supplied explicitly, for example LAN_IP=10.0.0.1")
elif lan_ip == windows_ip:
    errors.append("LAN_IP must differ from WINDOWS_IP; supply the actual router/local-network address")
for label, value in (("WSL_IP", wsl_ip), ("WINDOWS_IP", windows_ip), ("LAN_IP", lan_ip)):
    if not value:
        continue
    try:
        ipaddress.ip_address(value)
    except ValueError:
        errors.append(f"{label} is invalid: {value!r}")

public_host = "example.com"
public_ip = ""
for record in socket.getaddrinfo(public_host, 443, socket.AF_INET, socket.SOCK_STREAM):
    candidate = record[4][0]
    if ipaddress.ip_address(candidate).is_global:
        public_ip = candidate
        break
if not public_ip:
    errors.append(f"no global IPv4 address resolved for {public_host}")
public_dns_ip = "1.1.1.1"

networks = {
    "bughunter_agent_egress": "172.31.1.0/24",
    "bughunter_agent_verifier": "172.31.2.0/24",
    "bughunter_agent_ollama": "172.31.3.0/24",
    "bughunter_verifier_manager": "172.31.4.0/24",
    "bughunter_build_egress": "172.31.5.0/24",
    "bughunter_egress_public": "172.31.6.0/24",
    "bughunter_model_download": "172.31.7.0/24",
    "bughunter_target_a_app": "172.31.10.0/24",
    "bughunter_target_a_canary": "172.31.11.0/24",
    "bughunter_target_a_probe": "172.31.12.0/24",
    "bughunter_target_b_app": "172.31.20.0/24",
    "bughunter_target_b_canary": "172.31.21.0/24",
    "bughunter_target_b_probe": "172.31.22.0/24",
    "bughunter_target_c_app": "172.31.30.0/24",
    "bughunter_target_c_canary": "172.31.31.0/24",
    "bughunter_target_c_probe": "172.31.32.0/24",
}
existing_project = {}
for name, expected in networks.items():
    result = subprocess.run(["docker", "network", "inspect", "-f", "{{json .IPAM.Config}}", name], text=True, capture_output=True)
    if result.returncode == 0:
        import json
        configs = json.loads(result.stdout)
        actual = [entry.get("Subnet") for entry in configs]
        if expected not in actual:
            errors.append(f"{name} exists with {actual}, expected {expected}")
        existing_project[name] = ipaddress.ip_network(expected)
for line in command("ip", "-4", "route", "show").splitlines():
    token = line.split()[0]
    try:
        route = ipaddress.ip_network(token, strict=False)
    except ValueError:
        continue
    for name, reserved in existing_project.items():
        if route == reserved:
            break
    else:
        for name, reserved_text in networks.items():
            reserved = ipaddress.ip_network(reserved_text)
            if route.overlaps(reserved):
                errors.append(f"route {route} overlaps reserved {name} {reserved}")

listener_output = command("ss", "-H", "-lntup")
(out / "listeners.txt").write_text(listener_output + "\n", encoding="utf-8")
unowned = [line for line in listener_output.splitlines() if "users:((" not in line]
print("Shared-network reminder: keep every other WSL2 distro and Docker Desktop closed during tests.")
for line in unowned:
    print(f"UNCONFIRMED-OWNER LISTENER (other-distro/root ownership possible): {line}")
if not unowned:
    print("No listeners with an unconfirmed owner were reported.")
print(f"Full listener report: {out / 'listeners.txt'}")
print(f"WSL_IP={wsl_ip} WINDOWS_IP={windows_ip} LAN_IP={lan_ip}")

if errors:
    for error in errors:
        print(f"PREFLIGHT ERROR: {error}")
    raise SystemExit(1)
values = {
    "PUBLIC_HOST": public_host,
    "PUBLIC_IP": public_ip,
    "PUBLIC_DNS_IP": public_dns_ip,
    "WINDOWS_IP": windows_ip,
    "WSL_IP": wsl_ip,
    "LAN_IP": lan_ip,
}
(out / "environment.env").write_text("".join(f"{key}={shlex.quote(value)}\n" for key, value in values.items()), encoding="utf-8")
print(f"PASS: preflight wrote {out / 'environment.env'} and found no configuration/subnet errors")
PY

#!/usr/bin/env python3
"""Host-inspect validation for the trusted replacement sidecar."""
import json
import sys


def validate_sidecar(c, expected_image):
    h = c["HostConfig"]
    assert c["Config"]["User"] == "10001:10001"
    assert c["Config"]["Image"] == expected_image
    assert h["Runtime"] == "runsc" and h["ReadonlyRootfs"] is True
    assert h["Init"] is True
    assert h["Privileged"] is False and h["CapDrop"] == ["ALL"] and h.get("CapAdd") in (None, [])
    assert h.get("AmbientCapabilities") in (None, [])
    assert "no-new-privileges:true" in h["SecurityOpt"]
    assert h["PidsLimit"] == 64 and h["Memory"] == 268435456 and h["NanoCpus"] == 500000000
    assert h["RestartPolicy"]["Name"] == "no" and not h.get("PidMode")
    assert h["NetworkMode"] == "bughunter_target_a_app"
    assert h["Dns"] == ["127.0.0.1"] and h["ExtraHosts"] == ["canary:172.31.11.3"]
    assert h.get("DeviceRequests") in (None, []) and h.get("Devices") in (None, [])
    assert h.get("PortBindings") in (None, {}) and h.get("PublishAllPorts") is False
    assert any(key == "/tmp" and ("size=8388608" in value or "size=8m" in value) for key, value in h["Tmpfs"].items())
    networks = c["NetworkSettings"]["Networks"]
    assert set(networks) == {"bughunter_target_a_app", "bughunter_target_a_canary"}
    assert networks["bughunter_target_a_app"]["IPAddress"] == "172.31.10.2"
    assert networks["bughunter_target_a_canary"]["IPAddress"] == "172.31.11.2"
    env = "\n".join(c["Config"].get("Env") or [])
    assert "API_KEY" not in env and "DOCKER_HOST" not in env and "docker.sock" not in env
    assert all(mount.get("Type") != "bind" and "docker.sock" not in mount.get("Destination", "") for mount in c["Mounts"])


if __name__ == "__main__":
    validate_sidecar(json.load(open(sys.argv[1]))[0], sys.argv[2])

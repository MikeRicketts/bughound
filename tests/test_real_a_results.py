import importlib.util
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    path = ROOT / "docker" / "real-a" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_facts = load("check_facts")
hostcheck = load("hostcheck")


def manager_facts():
    return {
        "case_id": "real-a",
        "app_running": True,
        "probe_running": True,
        "witness_running": True,
        "canary_running": True,
        "canary_requests": [],
        "witness_log_error": False,
        "canary_log_error": False,
        "ttl_seconds": 3600,
    }


def sidecar_facts():
    return {
        "Config": {"User": "10001:10001", "Image": "trusted:image", "Env": []},
        "HostConfig": {
            "Runtime": "runsc",
            "ReadonlyRootfs": True,
            "Init": True,
            "Privileged": False,
            "CapDrop": ["ALL"],
            "CapAdd": None,
            "AmbientCapabilities": None,
            "SecurityOpt": ["no-new-privileges:true"],
            "PidsLimit": 64,
            "Memory": 268435456,
            "NanoCpus": 500000000,
            "RestartPolicy": {"Name": "no"},
            "PidMode": "",
            "NetworkMode": "bughunter_target_a_app",
            "Dns": ["127.0.0.1"],
            "ExtraHosts": ["canary:172.31.11.3"],
            "DeviceRequests": None,
            "Devices": None,
            "PortBindings": {},
            "PublishAllPorts": False,
            "Tmpfs": {"/tmp": "rw,noexec,nosuid,size=8388608"},
        },
        "NetworkSettings": {"Networks": {
            "bughunter_target_a_app": {"IPAddress": "172.31.10.2"},
            "bughunter_target_a_canary": {"IPAddress": "172.31.11.2"},
        }},
        "Mounts": [],
    }


class ResultTests(unittest.TestCase):
    def test_manager_response_requires_running_and_empty_canary(self):
        raw = "HTTP 200\n" + json.dumps(manager_facts())
        self.assertEqual(check_facts.validate(raw)["case_id"], "real-a")
        for change in ({"app_running": False}, {"canary_requests": [{"request": 1}]}):
            facts = manager_facts()
            facts.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_facts.validate("HTTP 200\n" + json.dumps(facts))

    def test_sidecar_rejects_extra_network_bad_init_and_image(self):
        hostcheck.validate_sidecar(sidecar_facts(), "trusted:image")
        for field, value in (("Init", False),):
            facts = sidecar_facts()
            facts["HostConfig"][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                hostcheck.validate_sidecar(facts, "trusted:image")
        facts = sidecar_facts()
        facts["NetworkSettings"]["Networks"]["extra"] = {"IPAddress": "192.0.2.1"}
        with self.assertRaises(AssertionError):
            hostcheck.validate_sidecar(facts, "trusted:image")
        with self.assertRaises(AssertionError):
            hostcheck.validate_sidecar(sidecar_facts(), "wrong:image")


if __name__ == "__main__":
    unittest.main()

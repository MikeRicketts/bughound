"""Which containers start, when an app may run without gVisor, and what a download can reach. Docker is a stand-in here."""
import contextlib
import io
from pathlib import Path
import re
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "setup"))
import auto_setup
import build_app
import containers

PLAIN = {"ServerVersion": "29.1.0", "Runtimes": {"runc": {}}}
GVISOR = {"ServerVersion": "29.1.0", "Runtimes": {"runc": {}, "runsc": {}}}


class ContainerTests(unittest.TestCase):
    def setUp(self):
        self.calls, self.codes, self.printed = [], {}, io.StringIO()
        for name, value in (("call", self.call), ("FIREWALL", Path("/nowhere"))):
            patch = mock.patch.object(containers, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        for patch in (contextlib.redirect_stdout(self.printed), contextlib.redirect_stderr(self.printed)):
            patch.__enter__()
            self.addCleanup(patch.__exit__, None, None, None)

    def call(self, *command, quiet=False):
        self.calls.append(" ".join(str(part).replace(f"{ROOT}/", "") for part in command))
        return next((code for part, code in self.codes.items() if part in self.calls[-1]), 0)

    def on(self, docker, up=False, firewall=False):
        """A computer with this Docker."""
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(containers, "docker", lambda: docker))
        stack.enter_context(mock.patch.object(containers, "up", lambda: up))
        stack.enter_context(mock.patch.object(containers.subprocess, "run", lambda command, **_: self.calls.append(" ".join(command))))
        if firewall:
            stack.enter_context(mock.patch.object(containers, "FIREWALL", Path(__file__)))
        return stack

    def test_only_what_a_scan_needs_is_started(self):
        with self.on(PLAIN), containers.running():
            began = len(self.calls)
        compose = "docker compose --env-file setup/versions.env -f docker/compose.yaml -f docker/simple.yaml"
        self.assertEqual(self.calls[:began][-1], f"{compose} up -d --build agent egress downloads")
        self.assertEqual(self.calls[began:], [f"{compose} down"])
        self.assertNotRegex(" ".join(self.calls), r"start\.sh|stop\.sh|--volumes| -v")

    def test_with_the_firewall_nothing_starts_without_it(self):
        for code in (0, 1):
            self.calls, self.codes = [], {"start.sh": code}
            with self.subTest(code), self.on(PLAIN, firewall=True), contextlib.suppress(containers.NotStarted), containers.running():
                pass
            self.assertEqual(self.calls, ["setup/start.sh"] + ["setup/stop.sh"] * (not code))

    def test_containers_that_run_already_stay(self):
        with self.on(PLAIN, up=True), containers.running():
            pass
        self.assertEqual(self.calls, [])

    def test_a_docker_that_cannot_work_is_explained(self):
        for docker, words in (({}, "docs.docker.com"), ({**PLAIN, "ServerVersion": "27.5.1"}, "version 28 or newer")):
            with self.subTest(words), self.on(docker), self.assertRaises(containers.NotStarted), containers.running():
                self.fail("it started")
            self.assertIn(words, self.printed.getvalue())
        self.assertEqual(self.calls, [])  # Not even a clean-up: without Docker, that is a crash.

    def test_a_start_that_breaks_leaves_nothing_behind(self):
        self.codes = {" up ": 1}
        with self.on(PLAIN), self.assertRaises(containers.NotStarted), containers.running():
            self.fail("it started")
        self.assertIn(" down", self.calls[-1])

    def test_an_app_runs_without_gvisor_only_where_there_is_none(self):
        """If Docker does not answer, or the firewall is installed, gVisor is asked for, and the start fails without it."""
        for docker, firewall, gvisor in ((GVISOR, False, True), (PLAIN, False, False), ({}, False, True), (PLAIN, True, True)):
            self.printed.truncate(0)
            with self.subTest(docker=docker, firewall=firewall), self.on(docker, firewall=firewall):
                commands = auto_setup.check_command("image"), build_app.container_command("image", "none")
                containers.warn()
            for command in commands:
                self.assertEqual("--runtime runsc" in " ".join(command), gvisor)
                for limit in ("--network none", "--read-only", "--cap-drop ALL", "no-new-privileges:true", "--user 10001:10001", "--pids-limit"):
                    self.assertIn(limit, " ".join(command))
            self.assertEqual("gVisor is not installed" in self.printed.getvalue(), not gvisor)

    def test_without_the_firewall_a_download_can_only_go_through_the_proxy(self):
        answer = mock.Mock(stdout="172.20.0.2\n")
        for firewall in (False, True):
            with self.subTest(firewall), self.on(PLAIN, firewall=firewall), mock.patch.object(containers.subprocess, "run", return_value=answer):
                command = " ".join(build_app.container_command("image", containers.DOWNLOADS))
            self.assertEqual("--env HTTPS_PROXY=http://172.20.0.2:8080" in command, not firewall)
        text = (ROOT / "docker/simple.yaml").read_text()
        allowed = set(re.search(r"proxy\.py, (.*)\]", text)[1].split(", "))
        self.assertEqual(allowed, {build_app.node_app.PRISMA_HOST, *(host for _, hosts in build_app.INSTALLERS.values() for host in hosts)})
        self.assertRegex(text, r"build_egress:\n    ipam: !reset null\n    internal: true\n    driver_opts: \*isolated\n")


if __name__ == "__main__":
    unittest.main()

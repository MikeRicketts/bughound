"""setup/use-real-keys.sh with made-up keys, a temporary home and a stand-in docker."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "setup/use-real-keys.sh"
DEEPSEEK = "sk-made-up-deepseek-0123456789"
OPENROUTER = "sk-made-up-openrouter-0123456789"
FAKE_DOCKER = """#!/usr/bin/env bash
if [[ "$1" == inspect && "$*" == *config_files* ]]; then echo "${FILES:-/x/docker/compose.yaml}"; exit 0; fi
if [[ "$1" == inspect ]]; then echo "${STACK:-true}"; exit 0; fi
printf 'args %s\\nopenrouter=%s\\n' "$*" "${BUGHUNTER_OPENROUTER_KEY-}" >> "$CALLS"
"""


class RealKeyTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        (self.home / "bin").mkdir()
        docker = self.home / "bin/docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        self.calls = self.home / "calls"
        self.keys = self.home / ".config/bughunter/keys.env"
        self.keys.parent.mkdir(parents=True)

    def write(self, text, mode=0o600):
        self.keys.write_text(text)
        self.keys.chmod(mode)

    def run_script(self, *args, **extra):
        env = {"HOME": str(self.home), "PATH": f"{self.home}/bin:{os.environ['PATH']}",
               "CALLS": str(self.calls), **extra}
        result = subprocess.run([str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=20)
        for key in (DEEPSEEK, OPENROUTER):
            self.assertNotIn(key, result.stdout + result.stderr)
        return result

    def called(self):
        return self.calls.read_text() if self.calls.exists() else ""

    def refused(self, text):
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertIn(text, result.stderr)
        self.assertEqual(self.called(), "")

    def test_only_the_openrouter_key_leaves_the_file_and_only_for_the_agent(self):
        self.write(f"# mine\n\nDEEPSEEK_API_KEY={DEEPSEEK}\r\nOPENROUTER_API_KEY={OPENROUTER}")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"openrouter={OPENROUTER}\n", self.called())
        self.assertIn("up -d --no-build --no-deps --force-recreate agent\n", self.called())
        self.assertNotIn(DEEPSEEK, self.called())
        self.assertNotIn(OPENROUTER, self.called().splitlines()[0])

    def test_the_agent_comes_back_the_way_it_was_started(self):
        for files, simple in (("/x/docker/compose.yaml", False), ("/x/docker/compose.yaml,/x/docker/simple.yaml", True)):
            self.calls.unlink(missing_ok=True)
            self.assertEqual(self.run_script("off", FILES=files).returncode, 0)
            self.assertEqual("docker/simple.yaml up -d" in self.called(), simple)
            self.assertIn("docker/compose.yaml", self.called())

    def test_a_file_without_an_openrouter_key_is_refused(self):
        self.write(f"DEEPSEEK_API_KEY={DEEPSEEK}\n")
        self.refused("no OpenRouter key")

    def test_off_ignores_keys_already_in_the_shell(self):
        self.assertEqual(self.run_script("off", BUGHUNTER_OPENROUTER_KEY=OPENROUTER).returncode, 0)
        self.assertIn("openrouter=\n", self.called())

    def test_unsafe_or_missing_files_are_refused(self):
        self.refused("Put your keys in")
        self.write(f"OPENROUTER_API_KEY={OPENROUTER}\n", 0o644)
        self.refused("chmod 600")
        real = self.home / "elsewhere"
        self.keys.rename(real)
        real.chmod(0o600)
        self.keys.symlink_to(real)
        self.refused("Put your keys in")

    def test_bad_contents_are_refused_and_never_run(self):
        for text, message in (
            (f"OPENROUTER_API_KEY={OPENROUTER}\nPATH=/tmp/aaaaaaaaaaaaaaaaaaaaaaaa\n", "Line 2"),
            (f"OPENROUTER_API_KEY=$(touch {self.home}/ran)\n", "Line 1"),
            (f"export OPENROUTER_API_KEY={OPENROUTER}\n", "Line 1"),
            (f"OPENROUTER_API_KEY={OPENROUTER}\nOPENROUTER_API_KEY={OPENROUTER}\n", "twice"),
            ("# nothing yet\n", "no OpenRouter key"),
        ):
            with self.subTest(message=message, text=text[:20]):
                self.write(text)
                self.refused(message)
        self.assertFalse((self.home / "ran").exists())

    def test_stopped_containers_and_bad_arguments_are_refused(self):
        self.write(f"OPENROUTER_API_KEY={OPENROUTER}\n")
        self.assertIn("start.sh", self.run_script(STACK="false").stderr)
        self.assertIn("usage", self.run_script(DEEPSEEK[:5]).stderr)
        self.assertEqual(self.called(), "")


if __name__ == "__main__":
    unittest.main()

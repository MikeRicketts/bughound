"""setup/hunt.sh with a stand-in docker: the agent's /work is a temporary folder."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "setup/hunt.sh"
FAKE_DOCKER = """#!/usr/bin/env bash
if [[ "$1" == inspect ]]; then echo true; exit 0; fi
shift
[[ "$1" == -i ]] && shift
shift
if [[ "$1" == python3 ]]; then
  cat "$WORK/one/snapshot/source/app.py" >> "$WORK/one/run/transcript.jsonl"
  exit "$ANSWER"
fi
exec "${@//\\/work\\//$WORK/}"
"""


class HuntScriptTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name in ("bin", "setup", "work", "copy/source"):
            (self.root / name).mkdir(parents=True)
        shutil.copy(SCRIPT, self.root / "setup")
        (self.root / "bin/docker").write_text(FAKE_DOCKER)
        (self.root / "bin/docker").chmod(0o755)
        (self.root / "copy/snapshot.json").write_text("{}")
        (self.root / "copy/source/app.py").write_text("code\n")
        (self.root / "hunt.json").write_text('{"cases": {}, "notes": ""}')

    def hunt(self, answer):
        env = {"PATH": f"{self.root}/bin:{os.environ['PATH']}", "WORK": str(self.root / "work"), "ANSWER": str(answer), "OPENROUTER_API_KEY": "made-up"}
        return subprocess.run([str(self.root / "setup/hunt.sh"), str(self.root / "copy"), "one", str(self.root / "hunt.json")], env=env, capture_output=True, text=True, timeout=30)

    def test_the_copy_of_the_code_goes_and_a_continued_hunt_gets_a_new_one(self):
        for count, answer in ((1, 3), (2, 0)):  # The first one runs into its limit.
            done = self.hunt(answer)
            self.assertEqual((done.returncode, done.stderr), (answer, ""))
            self.assertEqual((self.root / "runs/hunts/one/transcript.jsonl").read_text(), "code\n" * count)
            self.assertEqual(sorted(path.name for path in (self.root / "work/one").iterdir()), ["hunt.json", "run"])


if __name__ == "__main__":
    unittest.main()

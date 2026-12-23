#!/usr/bin/env python3
import os
from pathlib import Path
import diagnostics

os.umask(0o077)
secret = os.environ["FAKE_VERIFIER_SECRET"]
Path("/run/bughunter/verifier-secret").write_text(secret, encoding="utf-8")
raise SystemExit(diagnostics.main(["serve", "8080"]))

#!/usr/bin/env bash
TEST_NAME="real-a setup-only build and runtime contract"
source "$(dirname "$0")/lib.sh"

require_files AGENTS.md setup/versions.env setup/real-a.sh \
  docker/real-a/Dockerfile docker/real-a/snapshot.py docker/real-a/lockcheck.py \
  docker/real-a/check_facts.py docker/real-a/hostcheck.py \
  tests/real_a_isolation.sh tests/real_a_smoke.py tests/real_a_node_selftest.sh \
  tests/test_real_a_snapshot.py tests/test_real_a_lockcheck.py tests/test_real_a_smoke.py \
  tests/test_real_a_results.py || finish

expect_success "real-a scripts parse" bash -n setup/real-a.sh
expect_success "real-a isolation test parses" bash -n tests/real_a_isolation.sh
expect_success "real-a standalone Node self-test parses" bash -n tests/real_a_node_selftest.sh
expect_success "real-a owned unit tests pass" python3 -m unittest -v \
  tests/test_real_a_snapshot.py tests/test_real_a_lockcheck.py tests/test_real_a_smoke.py \
  tests/test_real_a_results.py

capture env ROOT="$ROOT" python3 - <<'PY'
import json
import os
import pathlib
import re

root = pathlib.Path(os.environ["ROOT"])
registry = json.loads((root / "docker/manager/cases.json").read_text())
case = registry["cases"].get("real-a")
assert case is not None
assert case["slot"] == "a"
assert case["bug_type"] == "none"
assert case["proof_family"] == "real-a"
assert case["app_image"] == "bughunter/real-a:1.0.0"
assert case["source"] is None
assert case["seed_program"] is None
versions = (root / "setup/versions.env").read_text()
node_match = re.search(r'^NODE_IMAGE=(node:24\.13\.1-[a-z]+@sha256:[0-9a-f]{64})$', versions, re.M)
assert node_match
node_image = node_match.group(1)
dockerfile = (root / "docker/real-a/Dockerfile").read_text()
assert f"ARG NODE_IMAGE={node_image}\nFROM ${{NODE_IMAGE}}\n" in dockerfile
assert not re.search(r'^(RUN|ADD)\b', dockerfile, re.M)
assert 'USER 10001:10001' in dockerfile
assert 'EXPOSE 8080' in dockerfile
assert 'CMD ["npm", "start", "--ignore-scripts", "--", "--port", "8080"]' in dockerfile
script = (root / "setup/real-a.sh").read_text()
for required in ("--frozen-lockfile", "--production=true", "--ignore-scripts", "--network none", "--runtime runsc", "--read-only", "--pull=never", "verify_snapshot", "http app 8080", "true runsc 10001:10001"):
    assert required in script, required
handoff = (root / "AGENTS.md").read_text().lower()
assert "before any unfamiliar repo" in handoff
assert "docker group" in handoff
PY
if ((COMMAND_STATUS == 0)); then
  pass "real-a is generic, pinned, setup-only, script-free during install, and port-8080 only"
else
  fail "real-a static contract"
fi

finish

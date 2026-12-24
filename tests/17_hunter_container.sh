#!/usr/bin/env bash
# Runs before the draft-limit test, which uses up every remaining draft.
TEST_NAME="Hunter in its container, with a scripted model and the real verifier"
source "$(dirname "$0")/lib.sh"

require_files hunter/hunt.py hunter/prove.py prompts/hunt.md setup/hunt.sh tests/hunter_container.py || finish
require_running bughunter-agent bughunter-verifier bughunter-manager || finish

LOCAL="$(mktemp -d)"
cleanup() {
  rm -rf "$LOCAL"
  docker exec bughunter-agent rm -rf /tmp/hunter-test >/dev/null 2>&1 || true
  docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py --request \
    '{"action":"reset","case_id":"hello-world-a"}' >/dev/null 2>&1 || true
}
trap cleanup EXIT

mkdir "$LOCAL/repo"
cp "$ROOT/docker/cases/sql/vulnerable/server.py" "$LOCAL/repo/"
expect_success "snapshot of the practice app" python3 "$ROOT/hunter/cli.py" snapshot "$LOCAL/repo" "$LOCAL/snapshot"
expect_success "snapshot reaches the agent container" bash -c \
  'tar -C "$1" -cf - snapshot | docker exec -i bughunter-agent sh -c "rm -rf /tmp/hunter-test && mkdir /tmp/hunter-test && tar -C /tmp/hunter-test --no-same-owner -xf -"' _ "$LOCAL"

capture bash -c 'docker exec -i bughunter-agent python3 - < "$1"' _ "$ROOT/tests/hunter_container.py" || true
for line in "HUNT finished=True" "STATE REPRODUCED ALL_CHECKS_PASSED" "DRAFT showed the planted value" \
  "LOGS after draft=ok" "LOGS after final=refused"; do
  if [[ "$COMMAND_OUTPUT" == *"$line"* ]]; then pass "$line"; else fail "$line (output: $COMMAND_OUTPUT)"; fi
done

expect_success "the agent image has no verifier or manager code" docker exec bughunter-agent sh -c \
  '! ls /opt/bughunter/hunter | grep -E "verify|verdict|final_check|manager|cases"'
expect_success "the work folder is writable and is a volume" docker exec bughunter-agent sh -c \
  'touch /work/.check && rm /work/.check && grep -q " /work " /proc/mounts'
capture "$ROOT/setup/hunt.sh" "$LOCAL/snapshot" container-test "$ROOT/hunter/config.json" || true
if ((COMMAND_STATUS != 0)) && [[ "$COMMAND_OUTPUT" == *"no real OpenRouter key"* ]]; then
  pass "a real hunt is refused while the keys are fake"
else
  fail "a real hunt is refused while the keys are fake (output: $COMMAND_OUTPUT)"
fi
finish

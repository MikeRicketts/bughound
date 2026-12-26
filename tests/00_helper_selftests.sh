#!/usr/bin/env bash
TEST_NAME="Docker-independent diagnostic helper self-tests"
source "$(dirname "$0")/lib.sh"

expect_success "diagnostics.py internal self-tests" python3 "$DIAG_SOURCE" self-test
expect_success "witness and witness-log unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_witness.py' _ "$ROOT"
expect_success "verdict unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_verdict.py' _ "$ROOT"
expect_success "four-execution final-check unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_final_check.py' _ "$ROOT"
expect_success "final container freshness audit unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_final_freshness.py' _ "$ROOT"
expect_success "persistent draft-budget unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_draft_budget.py' _ "$ROOT"
expect_success "versioned proof-manifest and observed-traffic unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_proof_manifest.py' _ "$ROOT"
expect_success "sealed schema-two evidence and structured-value unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_evidence.py' _ "$ROOT"
expect_success "structured form JSON and path payload unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_structured_payloads.py' _ "$ROOT"
expect_success "ordered sequence and occurrence-evidence unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_sequences.py' _ "$ROOT"
expect_success "authenticated policy and exact-binding unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_auth.py' _ "$ROOT"
expect_success "snapshot, entry-point, report and score unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_tools.py' _ "$ROOT"
expect_success "app-log trimming, redaction and request unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_app_log.py tests/test_manager_logs.py' _ "$ROOT"
expect_success "app-builder unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_build_app.py' _ "$ROOT"
expect_success "real-key loading unit tests, with made-up keys" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_use_real_keys.py' _ "$ROOT"
expect_success "hunter and proof-tool unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_hunt.py' _ "$ROOT"
expect_success "file-tool and conversation-loop unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_loop.py' _ "$ROOT"
expect_success "model-client spending-cap unit tests" \
  bash -c 'cd "$1" && python3 -m unittest -v tests/test_llm.py' _ "$ROOT"
# Every test file that is not named above, so that a new one cannot be forgotten.
for file in "$ROOT"/tests/test_*.py; do
  name="$(basename "$file")"
  if ! grep -qF "tests/$name" "${BASH_SOURCE[0]}"; then
    expect_success "unit tests in $name" \
      bash -c 'cd "$1" && python3 -m unittest -v "tests/$2"' _ "$ROOT" "$name"
  fi
done
expect_exit "an unknown diagnostics subcommand is usage error 64, never blocked" 64 \
  python3 "$DIAG_SOURCE" not-implemented

# Replace Docker execution with a controlled status source for helper tests.
diag() {
  printf 'mock diagnostic status=%s\n' "$MOCK_STATUS"
  return "$MOCK_STATUS"
}
MOCK_STATUS=70
expect_success "diag_blocked accepts only the designated blocked status 70" \
  diag_blocked "mock blocked connection" mock-container tcp 192.0.2.1 443
for MOCK_STATUS in 0 1 2 64 69 71 75 126 127; do
  if (diag_blocked "must reject" mock-container tcp 192.0.2.1 443) >/dev/null 2>&1; then
    fail "diag_blocked rejects status $MOCK_STATUS"
  else
    pass "diag_blocked rejects status $MOCK_STATUS"
  fi
done
unset -f diag

expect_success "address helper accepts a valid nonempty address" \
  require_address "self-test address" 192.0.2.1
if (require_address "empty self-test address" "") >/dev/null 2>&1; then
  fail "address helper rejects an empty address"
else
  pass "address helper rejects an empty address"
fi
if (require_address "invalid self-test address" not-an-ip) >/dev/null 2>&1; then
  fail "address helper rejects an invalid address"
else
  pass "address helper rejects an invalid address"
fi

capture bash -c 'printf "%s" "$2" | python3 "$1" inspect-addresses' _ "$DIAG_SOURCE" \
  '{"net-a":{"IPAddress":"10.0.0.2","GlobalIPv6Address":""},"net-b":{"IPAddress":"10.0.1.2","GlobalIPv6Address":""}}' || true
if ((COMMAND_STATUS == 0)) && [[ "$COMMAND_OUTPUT" == *$'net-a=10.0.0.2\nnet-b=10.0.1.2'* ]]; then
  pass "address parser preserves every network's address"
else
  fail "address parser preserves every network's address"
fi

DRVFS_SAMPLE='C:\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\;other=option 0 0'
expect_exit "the documented real DrvFs sample is detected" 1 \
  bash -c 'printf "%s\n" "$2" | python3 "$1" no-windows-mounts /dev/stdin' _ "$DIAG_SOURCE" "$DRVFS_SAMPLE"
expect_success "an ordinary Linux mount is not flagged as DrvFs" \
  bash -c 'printf "%s\n" "$2" | python3 "$1" no-windows-mounts /dev/stdin' _ "$DIAG_SOURCE" '/dev/sda / ext4 rw 0 0'

finish

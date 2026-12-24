#!/usr/bin/env bash
TEST_NAME="Command injection proof verdicts"
PROOF_PREFIX=command
VULNERABLE=command-injection-a-vulnerable
FIXED=command-injection-a-fixed
ATTACK_PAYLOAD='ok; touch /tmp/bughunter-proof-{nonce}; #'
CONTROL_PAYLOAD='hello-{nonce}'
ROUTE=/convert
PAYLOAD_FIELD=text
source "$(dirname "$0")/proof_case_matrix.sh"

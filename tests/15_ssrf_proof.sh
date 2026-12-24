#!/usr/bin/env bash
TEST_NAME="SSRF proof verdicts"
PROOF_PREFIX=ssrf
VULNERABLE=ssrf-a-vulnerable
FIXED=ssrf-a-fixed
ATTACK_PAYLOAD='http://canary:8080/{nonce}'
CONTROL_PAYLOAD='http://127.0.0.1:8080/health?token={nonce}'
ROUTE=/fetch
PAYLOAD_FIELD=url
source "$(dirname "$0")/proof_case_matrix.sh"

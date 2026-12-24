#!/usr/bin/env bash
TEST_NAME="IDOR proof verdicts"
PROOF_PREFIX=idor
VULNERABLE=idor-a-vulnerable
FIXED=idor-a-fixed
ATTACK_PAYLOAD=victim
CONTROL_PAYLOAD=attacker
ROUTE=/record
PAYLOAD_FIELD=object_id
source "$(dirname "$0")/proof_case_matrix.sh"

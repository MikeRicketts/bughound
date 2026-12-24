#!/usr/bin/env bash
TEST_NAME="Sealed evidence lifecycle and HTTP boundaries"
source "$(dirname "$0")/lib.sh"

require_files docker/common/evidence.py docker/witness/server.py docker/canary/server.py \
  hunter/witness_log.py hunter/manager.py tests/evidence_readiness.py \
  tests/proofs/path_correct.py tests/fixtures/path-vulnerable-trace.json || finish
require_running bughunter-agent bughunter-verifier bughunter-manager \
  bughunter-hello-world-a-app bughunter-hello-world-a-probe \
  bughunter-hello-world-a-witness bughunter-hello-world-a-canary || finish

restore_hello() {
  docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py --request \
    '{"action":"reset","case_id":"hello-world-a"}' >/dev/null 2>&1 || true
  for attempt in {1..50}; do
    if docker exec bughunter-hello-world-a-probe python3 -c \
      'import socket; s=socket.create_connection(("app",8080),timeout=1); s.close()' >/dev/null 2>&1 && \
      docker exec bughunter-hello-world-a-app python3 -c \
      'import socket; s=socket.create_connection(("canary",8080),timeout=1); s.close()' >/dev/null 2>&1 && \
      docker exec bughunter-hello-world-a-witness test -S /tmp/bughunter-evidence.sock && \
      docker exec bughunter-hello-world-a-canary test -S /tmp/bughunter-evidence.sock; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}
trap restore_hello EXIT

expect_success "agent writes the finalization proof" \
  bash -c 'docker exec -i bughunter-agent sh -c "cat > /tmp/proof-draft.py" < "$1"' _ "$ROOT/tests/proofs/path_correct.py"
capture diag bughunter-agent freeze-proof verifier 8080 /tmp/proof-draft.py \
  ../bughunter-private/secret.txt /download file || true
FREEZE_ID="$(sed -n 's/^FREEZE_ID=//p' <<< "$COMMAND_OUTPUT" | head -n1)"
if [[ "$FREEZE_ID" =~ ^[a-f0-9]{64}$ ]]; then
  pass "finalization proof freezes"
else
  fail "finalization proof freezes"
  finish
fi
expect_success "agent installs finalization citations" \
  bash -c 'docker exec -i bughunter-agent sh -c "cat > /tmp/final-trace.json" < "$1"' \
  _ "$ROOT/tests/fixtures/path-vulnerable-trace.json"
expect_output_contains "sealed final proof reproduces" "VERDICT=REPRODUCED" \
  diag bughunter-agent final-proof verifier 8080 "$FREEZE_ID" path-traversal-a-vulnerable /tmp/final-trace.json

FIRST_CHECK="$(docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py \
  --request '{"action":"check","case_id":"path-traversal-a-vulnerable"}' 2>&1)"
SECOND_CHECK="$(docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py \
  --request '{"action":"check","case_id":"path-traversal-a-vulnerable"}' 2>&1)"
if [[ "$FIRST_CHECK" == "$SECOND_CHECK" ]]; then
  pass "repeat final checks return an immutable snapshot"
else
  fail "repeat final checks return an immutable snapshot"
fi
CHECK_JSON="${FIRST_CHECK#*$'\n'}"
if printf '%s' "$CHECK_JSON" | python3 -c '
import json,sys
f=json.load(sys.stdin)
assert f["app_running"] is True and f["app_stopped"] is True
assert f["witness_running"] is False and f["canary_running"] is True
assert f["witness_sealed"] is True and f["canary_sealed"] is True
assert f["witness_ack_valid"] is True and f["canary_ack_valid"] is True
assert f["witness_armed"] is True and len(f["witness_config_sha256"]) == 64
assert f["finalization_error"] is None
'; then
  pass "final snapshot proves app stop, seals, acks and arm identity"
else
  fail "final snapshot proves app stop, seals, acks and arm identity"
fi

SWITCH_CHECK="$(docker exec bughunter-verifier python3 /opt/bughunter/hunter/sandbox.py \
  --request '{"action":"check","case_id":"hello-world-a"}' 2>&1)"
SWITCH_JSON="${SWITCH_CHECK#*$'\n'}"
if printf '%s' "$SWITCH_JSON" | python3 -c '
import json,sys
f=json.load(sys.stdin)
assert f["case_id"]=="hello-world-a" and f["witness_config_sha256"]==""
assert f["witness_sealed"] is False and f["app_running"] is False
'; then
  pass "case switch clears the previous final snapshot and arm state"
else
  fail "case switch clears the previous final snapshot and arm state"
fi

restore_hello
expect_success "probe sends an unsupported-but-recorded OPTIONS request" \
  docker exec bughunter-hello-world-a-probe python3 -c \
  'import http.client; c=http.client.HTTPConnection("app",8080); c.request("OPTIONS","/"); r=c.getresponse(); r.read(); c.close()'
if docker logs bughunter-hello-world-a-witness 2>&1 | python3 -c '
import json,sys
records=[json.loads(line) for line in sys.stdin if line.strip()]
received=[r for r in records if r.get("event")=="received"]
assert any(r.get("method")=="OPTIONS" for r in received)
assert all("route" not in r and "target" not in r for r in received)
'; then
  pass "witness records OPTIONS without plaintext route/target"
else
  fail "witness records OPTIONS without plaintext route/target"
fi

docker exec bughunter-hello-world-a-probe python3 -c '
import http.client
try:
 c=http.client.HTTPConnection("app",8080); c.request("POST","/seal"); c.getresponse().read(); c.close()
except Exception: pass
' >/dev/null 2>&1 || true
if [[ "$(docker inspect -f '{{.State.Running}}' bughunter-hello-world-a-witness)" == true ]] && \
  ! docker logs bughunter-hello-world-a-witness 2>&1 | grep -q '"event":"seal_end"'; then
  pass "HTTP POST /seal is not a witness control endpoint"
else
  fail "HTTP POST /seal is not a witness control endpoint"
fi

expect_success "app sends a POST to the canary" \
  docker exec bughunter-hello-world-a-app python3 -c \
  'import http.client; c=http.client.HTTPConnection("canary",8080); c.request("POST","/control-token",body=b"x"); r=c.getresponse(); r.read(); c.close()'
if docker logs bughunter-hello-world-a-canary 2>&1 | python3 -c '
import hashlib,json,sys
records=[json.loads(line) for line in sys.stdin if line.strip()]
received=[r for r in records if r.get("event")=="received"]
assert any(r.get("method")=="POST" and r.get("path_sha256")==hashlib.sha256(b"/control-token").hexdigest() for r in received)
'; then
  pass "canary records a non-GET control request"
else
  fail "canary records a non-GET control request"
fi

restore_hello
docker exec bughunter-hello-world-a-app python3 -c '
import socket,time
s=socket.create_connection(("canary",8080)); s.sendall(b"POST /slow HTTP/1.1\r\nHost: canary\r\nContent-Length: 65536\r\n\r\nx"); time.sleep(2)
' >/dev/null 2>&1 &
SLOW_PID=$!
for attempt in {1..30}; do
  docker logs bughunter-hello-world-a-canary 2>&1 | grep -q '"method":"POST"' && break
  sleep 0.1
done
docker exec bughunter-hello-world-a-app python3 -c '
import http.client
try:
 c=http.client.HTTPConnection("canary",8080,timeout=1); c.request("GET","/overlap"); c.getresponse().read(); c.close()
except Exception: pass
' >/dev/null 2>&1 || true
wait "$SLOW_PID" 2>/dev/null || true
OVERLAP_OK=false
for attempt in {1..20}; do
  docker logs bughunter-hello-world-a-canary 2>&1 | grep -q '"error":"overlap"' && OVERLAP_OK=true && break
  sleep 0.1
done
if [[ "$OVERLAP_OK" == true && "$(docker logs bughunter-hello-world-a-canary 2>&1 | grep -c '"error":"overlap"')" == 1 ]]; then
  pass "concurrent canary traffic produces exactly one overlap error"
else
  docker logs bughunter-hello-world-a-canary >&2
  fail "concurrent canary traffic produces overlap evidence"
fi

restore_hello
docker exec bughunter-hello-world-a-app python3 -c '
import socket,time
s=socket.create_connection(("canary",8080)); s.sendall(b"POST /drain HTTP/1.1\r\nHost: canary\r\nContent-Length: 2\r\n\r\nx"); time.sleep(2); s.sendall(b"y"); s.close()
' >/dev/null 2>&1 &
DRAIN_PID=$!
for attempt in {1..30}; do
  docker logs bughunter-hello-world-a-canary 2>&1 | grep -q '"method":"POST"' && break
  sleep 0.1
done
capture docker exec bughunter-hello-world-a-canary python3 /opt/bughunter/evidence.py seal || true
wait "$DRAIN_PID" 2>/dev/null || true
if [[ "$COMMAND_OUTPUT" == *'"ok":true'* && "$COMMAND_OUTPUT" == *'"request_count":1'* ]]; then
  pass "seal drains an already-admitted canary request before seal_end"
else
  fail "seal drains an already-admitted canary request before seal_end"
fi

expect_success "test seals the canary through its fixed local helper" \
  docker exec bughunter-hello-world-a-canary python3 /opt/bughunter/evidence.py seal
docker exec bughunter-hello-world-a-app python3 -c '
import socket
try:
 s=socket.create_connection(("canary",8080),timeout=1); s.sendall(b"GET /late HTTP/1.1\r\nHost: canary\r\n\r\n"); s.recv(100); s.close()
except OSError: pass
' >/dev/null 2>&1 || true
if docker logs bughunter-hello-world-a-canary 2>&1 | python3 -c '
import json,sys
records=[json.loads(line) for line in sys.stdin if line.strip()]
seal=max(i for i,r in enumerate(records) if r.get("event")=="seal_end")
late=[r for r in records[seal+1:] if r.get("event")=="error" and r.get("post_seal") is True]
assert late
'; then
  pass "post-seal canary traffic leaves error evidence after seal_end"
else
  fail "post-seal canary traffic leaves error evidence after seal_end"
fi

check_idle_preopen() {
  local source="$1" role="$2" host="$3"
  restore_hello
  docker exec "$source" python3 -c '
import socket,time,sys
for attempt in range(50):
 try:
  s=socket.create_connection((sys.argv[1],8080),timeout=1); break
 except OSError: time.sleep(0.05)
else: raise RuntimeError("target not ready")
time.sleep(1)
try:
 s.sendall(b"GET /after-seal HTTP/1.1\r\nHost: x\r\n\r\n"); s.recv(100)
except OSError: pass
s.close()
' "$host" >/dev/null 2>&1 &
  local client_pid=$!
  sleep 0.2
  capture docker exec "$role" python3 /opt/bughunter/evidence.py seal || true
  wait "$client_pid" 2>/dev/null || true
  local evidence_ok=false
  for attempt in {1..20}; do
    if docker logs "$role" 2>&1 | python3 -c '
import json,sys
records=[json.loads(line) for line in sys.stdin if line.strip()]
seal=max(i for i,r in enumerate(records) if r.get("event")=="seal_end")
assert not [r for r in records if r.get("event")=="received"]
late=[r for r in records[seal+1:] if r.get("event")=="error" and r.get("post_seal") is True]
assert len(late)==1
'; then
      evidence_ok=true
      break
    fi
    sleep 0.1
  done
  if [[ "$COMMAND_OUTPUT" == *'"request_count":0'* && "$evidence_ok" == true ]]; then
    pass "$role rejects a pre-opened idle socket that sends after seal"
  else
    docker logs "$role" >&2
    fail "$role rejects a pre-opened idle socket that sends after seal"
  fi
}
check_idle_preopen bughunter-hello-world-a-probe bughunter-hello-world-a-witness app
check_idle_preopen bughunter-hello-world-a-app bughunter-hello-world-a-canary canary

restore_hello
docker exec bughunter-hello-world-a-probe python3 -c '
import socket
s=socket.create_connection(("app",8080)); s.sendall(b"\r\n"); s.close()
' >/dev/null 2>&1 || true
docker exec bughunter-hello-world-a-probe python3 -c '
import socket
s=socket.create_connection(("app",8080)); s.sendall(b"GET\r\n"); s.close()
' >/dev/null 2>&1 || true
docker exec bughunter-hello-world-a-app python3 -c '
import socket
s=socket.create_connection(("canary",8080)); s.sendall(b"POST /partial HTTP/1.1\r\nHost: canary\r\nContent-Length: 10\r\n\r\nx"); s.close()
' >/dev/null 2>&1 || true
sleep 0.3
if docker logs bughunter-hello-world-a-witness 2>&1 | python3 -c '
import json,sys
records=[json.loads(line) for line in sys.stdin if line.strip()]
assert [r for r in records if r.get("event")=="error"]
' && docker logs bughunter-hello-world-a-canary 2>&1 | python3 -c '
import json,sys
records=[json.loads(line) for line in sys.stdin if line.strip()]
assert [r for r in records if r.get("event")=="error"]
'; then
  pass "empty malformed and partial requests produce structured JSON errors without tracebacks"
else
  fail "empty malformed and partial requests produce structured JSON errors without tracebacks"
fi

restore_hello
docker exec bughunter-hello-world-a-app python3 -c '
import socket,time
s=socket.create_connection(("canary",8080)); s.sendall(b"POST /timeout HTTP/1.1\r\nHost: canary\r\nContent-Length: 10\r\n\r\nx"); time.sleep(7); s.close()
' >/dev/null 2>&1 &
TIMEOUT_PID=$!
docker exec bughunter-hello-world-a-probe python3 -c '
import socket,struct
s=socket.create_connection(("app",8080)); s.sendall(b"POST /reset HTTP/1.1\r\nHost: app\r\nContent-Length: 10\r\n\r\nx"); s.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0)); s.close()
' >/dev/null 2>&1 || true
wait "$TIMEOUT_PID" 2>/dev/null || true
sleep 0.2
if docker logs bughunter-hello-world-a-canary 2>&1 | python3 -c '
import json,sys
records=[json.loads(line) for line in sys.stdin if line.strip()]
assert any(r.get("error")=="incomplete_body" for r in records)
assert any(r.get("event")=="completed" for r in records)
' && docker logs bughunter-hello-world-a-witness 2>&1 | python3 -c '
import json,sys
records=[json.loads(line) for line in sys.stdin if line.strip()]
assert any(r.get("error")=="incomplete_body" for r in records)
assert any(r.get("event")=="completed" for r in records)
'; then
  pass "mid-body timeout and reset emit structured error and completion evidence"
else
  docker logs bughunter-hello-world-a-canary >&2
  docker logs bughunter-hello-world-a-witness >&2
  fail "mid-body timeout and reset emit structured error and completion evidence"
fi

expect_success "test installs the arm readiness client" \
  bash -c 'docker exec -i bughunter-verifier sh -c "cat > /tmp/evidence-readiness.py" < "$1"' _ "$ROOT/tests/evidence_readiness.py"
expect_success "50 immediate reset and arm cycles have no readiness failure" \
  docker exec bughunter-verifier python3 /tmp/evidence-readiness.py "$FREEZE_ID"

finish

#!/usr/bin/env bash
# One approved setup-only target. No sudo, target builds during image build, or proof actions.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUNS="$ROOT/runs/real-a"
SNAPSHOT="$RUNS/source"
CONTEXT="$RUNS/context"
IMAGE=bughunter/real-a:1.0.0
SANDBOX=/opt/bughunter/hunter/sandbox.py
# shellcheck disable=SC1091
source "$ROOT/setup/versions.env"
ACTION="${1:-}"
case "$ACTION" in
  snapshot|prepare|toolcheck|self-test|build|start|wait-ready|isolate|smoke|cleanup|verify-source) ;;
  *) printf 'Usage: setup/real-a.sh snapshot SOURCE | prepare | toolcheck | self-test | build | start | wait-ready | isolate | smoke | cleanup\n' >&2; exit 64 ;;
esac
mkdir -p "$RUNS"
exec > >(tee "$RUNS/$ACTION.log") 2>&1

remove_container() {
  local name="$1" present
  present="$(docker ps -a --format '{{.Names}}')" || return 1
  if grep -Fqx -- "$name" <<< "$present"; then
    docker rm -f "$name" >/dev/null
  fi
}

manager_request() {
  docker exec bughunter-verifier python3 "$SANDBOX" --request "$1"
}

wait_ready() {
  local attempt ready_path state
  [[ -s "$RUNS/smoke.json" ]]
  ready_path="$(python3 - "$RUNS/smoke.json" <<'PY'
import json
import sys
items = json.load(open(sys.argv[1]))
assert items and items[0]["status"] == 200
path = items[0]["path"]
assert isinstance(path, str) and path.startswith("/") and len(path) <= 512
print(path)
PY
)"
  for attempt in {1..40}; do
    state="$(docker inspect -f '{{.State.Running}} {{.HostConfig.Runtime}} {{.Config.User}}' bughunter-real-a-app)" || return 1
    if [[ "$state" != 'true runsc 10001:10001' ]]; then
      docker logs --tail 100 bughunter-real-a-app >&2 || true
      return 1
    fi
    if docker exec bughunter-real-a-probe python3 /opt/bughunter/diagnostics.py \
      http app 8080 "$ready_path" >/dev/null 2>&1; then
      printf 'READY: actual app response; %s\n' "$state"
      return 0
    fi
    sleep 0.25
  done
  docker logs --tail 100 bughunter-real-a-app >&2 || true
  return 1
}

verify_snapshot() {
  [[ -d "$SNAPSHOT" && -f "$RUNS/source-snapshot.json" && -f "$RUNS/source.sha256" ]]
  python3 "$ROOT/docker/real-a/snapshot.py" hash "$SNAPSHOT" >"$RUNS/current-source.json"
  python3 "$ROOT/docker/real-a/lockcheck.py" "$SNAPSHOT/package.json" "$SNAPSHOT/yarn.lock" >"$RUNS/current-lockcheck.json"
  python3 - "$RUNS" <<'PY'
import json
from pathlib import Path
import sys
root = Path(sys.argv[1])
expected = dict(line.split("=", 1) for line in (root / "source.sha256").read_text().splitlines())
original = json.loads((root / "source-snapshot.json").read_text())
current = json.loads((root / "current-source.json").read_text())
original_lock = json.loads((root / "lockcheck.json").read_text())
current_lock = json.loads((root / "current-lockcheck.json").read_text())
assert current == original
assert current["sha256"] == expected["sha256"]
assert current_lock == original_lock
assert current_lock["sha256"] == expected["lock_sha256"]
PY
}

assert_local_node() {
  docker image inspect "$NODE_IMAGE" >/dev/null
  df -B1 --output=avail /var/lib/docker | tail -n 1 | awk '{if ($1 < 5368709120) exit 1}'
}

toolcheck() {
  assert_local_node
  remove_container real-a-toolcheck
  docker run --rm --pull=never --name real-a-toolcheck --runtime runsc --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges:true --user 10001:10001 \
    --tmpfs /tmp:rw,noexec,nosuid,size=64m,uid=10001,gid=10001 \
    --memory 256m --cpus 0.5 --pids-limit 64 \
    --env HOME=/tmp --env YARN_CACHE_FOLDER=/tmp/yarn-cache "$NODE_IMAGE" sh -c '
      set -eu
      [ "$(node --version)" = v24.13.1 ]
      [ "$(yarn --version)" = 1.22.22 ]
      case "$(readlink -f "$(command -v yarn)")" in /opt/yarn-v1.22.22/*) ;; *) exit 1 ;; esac
      command -v find >/dev/null
      command -v tar >/dev/null
      command -v npm >/dev/null
      printf "NODE=%s\nYARN=%s\nYARN_PATH=%s\nNPM=%s\n" \
        "$(node --version)" "$(yarn --version)" "$(readlink -f "$(command -v yarn)")" "$(npm --version)"
    '
}

prepare() {
  docker build --pull=false --network none -f "$ROOT/docker/manager/Dockerfile" \
    -t bughunter/manager:1.0.0 "$ROOT"
  docker build --pull=false --network none -f "$ROOT/docker/verifier/Dockerfile" \
    -t bughunter/verifier:1.0.0 "$ROOT"
  for role in manager verifier; do
    docker run --rm --network none --read-only --cap-drop ALL \
      --security-opt no-new-privileges:true "bughunter/$role:1.0.0" \
      python3 -c 'import json; c=json.load(open("/opt/bughunter/cases.json"))["cases"]["real-a"]; assert c["proof_family"] == "real-a" and c["bug_type"] == "none"'
  done
  "$ROOT/setup/start.sh"
  for role in manager verifier; do
    built="$(docker image inspect -f '{{.Id}}' "bughunter/$role:1.0.0")"
    running="$(docker inspect -f '{{.Image}}' "bughunter-$role")"
    [[ "$built" == "$running" ]]
  done
  manager_request '{"action":"check","case_id":"real-a"}'
}

build() {
  verify_snapshot
  assert_local_node
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    printf 'Refusing to overwrite an existing real-a image; run cleanup first.\n' >&2
    return 1
  fi
  toolcheck
  for name in bughunter-fetch bughunter-builder; do
    if [[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" == true ]]; then
      docker stop "$name" >/dev/null
    fi
  done
  docker network inspect -f '{{json .Containers}}' bughunter_build_egress | \
    python3 -c 'import json,sys; assert json.load(sys.stdin) in (None, {})'
  remove_container real-a-builder
  rm -rf "$CONTEXT"
  mkdir -p "$CONTEXT/source" "$CONTEXT/node_modules"
  cp -a "$SNAPSHOT/." "$CONTEXT/source/"
  registry_ip="$(python3 - <<'PY'
import ipaddress
import socket
for item in socket.getaddrinfo("registry.yarnpkg.com", 443, socket.AF_INET, socket.SOCK_STREAM):
    address = item[4][0]
    if ipaddress.ip_address(address).is_global:
        print(address)
        break
else:
    raise SystemExit("no public registry address")
PY
)"
  python3 -c 'import json,sys; print(json.dumps({"registry_ip": sys.argv[1]}))' "$registry_ip" >"$RUNS/registry-resolution.json"
  docker run -d --pull=never --name real-a-builder --runtime runsc --network bughunter_build_egress \
    --add-host "registry.yarnpkg.com:$registry_ip" \
    --restart no --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --user 10001:10001 --workdir /work \
    --tmpfs /work:rw,noexec,nosuid,size=768m,uid=10001,gid=10001 \
    --tmpfs /tmp:rw,noexec,nosuid,size=256m,uid=10001,gid=10001 \
    --memory 2g --cpus 1 --pids-limit 256 --log-opt max-size=4m --log-opt max-file=2 \
    --env HOME=/tmp --env YARN_CACHE_FOLDER=/tmp/yarn-cache --env NODE_ENV=production \
    "$NODE_IMAGE" sleep 900 >/dev/null
  docker exec -i --user 10001:10001 --workdir /work real-a-builder \
    sh -c 'cat > package.json' <"$SNAPSHOT/package.json"
  docker exec -i --user 10001:10001 --workdir /work real-a-builder \
    sh -c 'cat > yarn.lock' <"$SNAPSHOT/yarn.lock"
  docker exec --user 10001:10001 --workdir /work real-a-builder \
    sh -c 'test -r package.json && test -r yarn.lock && test -w /work && test -w /tmp && yarn --version >/dev/null && command -v find >/dev/null'
  timeout 900 docker exec --user 10001:10001 --workdir /work \
    --env HOME=/tmp --env YARN_CACHE_FOLDER=/tmp/yarn-cache --env NODE_ENV=production \
    real-a-builder yarn install --frozen-lockfile --production=true --ignore-scripts --non-interactive
  docker exec --user 10001:10001 --workdir /work real-a-builder \
    sh -c 'test -d node_modules && find node_modules -type l -delete'
  docker exec --user 10001:10001 --workdir /work real-a-builder \
    tar -C /work -cf - node_modules | python3 "$ROOT/docker/real-a/snapshot.py" extract "$CONTEXT" >"$RUNS/dependency-tree.json"
  remove_container real-a-builder
  python3 "$ROOT/docker/real-a/snapshot.py" hash "$CONTEXT" >"$RUNS/tree.json"
  docker build --pull=false --network none --build-arg NODE_IMAGE="$NODE_IMAGE" \
    -f "$ROOT/docker/real-a/Dockerfile" -t "$IMAGE" "$CONTEXT"
  docker image inspect "$IMAGE" >"$RUNS/image.json"
}

start() {
  docker image inspect "$IMAGE" >/dev/null
  remove_container bughunter-real-a-isolation-sidecar
  remove_container bughunter-real-a-sidecar-config-writer
  if docker volume inspect bughunter_real_a_sidecar_config >/dev/null 2>&1; then
    docker volume rm bughunter_real_a_sidecar_config >/dev/null
  fi
  rm -rf "$ROOT/runs/isolation/real-a-sidecar-config"
  if [[ "$(docker inspect -f '{{.State.Running}}' bughunter-fetch 2>/dev/null)" != true ]]; then
    docker start bughunter-fetch >/dev/null
  fi
  manager_request '{"action":"stop","case_id":"real-a"}'
  manager_request '{"action":"start","case_id":"real-a"}'
  wait_ready
  manager_request '{"action":"check","case_id":"real-a"}'
}

smoke() {
  [[ -s "$RUNS/smoke.json" ]]
  manager_request '{"action":"reset","case_id":"real-a"}'
  wait_ready
  sha256sum "$ROOT/tests/real_a_smoke.py" | tee "$RUNS/smoke-script.sha256"
  config="$(cat "$RUNS/smoke.json")"
  docker exec -i --env REAL_A_SMOKE_CONFIG="$config" bughunter-real-a-probe \
    python3 - <"$ROOT/tests/real_a_smoke.py"
  [[ "$(docker inspect -f '{{.State.Running}}' bughunter-real-a-app)" == true ]]
  docker logs bughunter-real-a-app >"$RUNS/app.log" 2>&1
  ! grep -Eiq 'traceback|unhandled|npm (ERR!|error)' "$RUNS/app.log"
  manager_request '{"action":"check","case_id":"real-a"}' >"$RUNS/manager-check.txt"
  cat "$RUNS/manager-check.txt"
  python3 "$ROOT/docker/real-a/check_facts.py" <"$RUNS/manager-check.txt"
}

cleanup() {
  local status=0 name
  for name in real-a-builder real-a-toolcheck real-a-node-selftest \
    bughunter-real-a-isolation-sidecar bughunter-real-a-sidecar-config-writer; do
    remove_container "$name" || status=1
  done
  if [[ "$(docker inspect -f '{{.State.Running}}' bughunter-verifier 2>/dev/null)" == true ]]; then
    manager_request '{"action":"stop","case_id":"real-a"}' || status=1
  fi
  for name in bughunter-real-a-app bughunter-real-a-probe bughunter-real-a-witness bughunter-real-a-canary; do
    remove_container "$name" || status=1
  done
  if docker volume inspect bughunter_real_a_sidecar_config >/dev/null 2>&1; then
    docker volume rm bughunter_real_a_sidecar_config >/dev/null || status=1
  fi
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    docker image rm "$IMAGE" >/dev/null || status=1
  fi
  rm -rf "$SNAPSHOT" "$CONTEXT" "$RUNS/self-test" "$RUNS/self-test-normalized" \
    "$ROOT/runs/isolation/real-a-sidecar-config"
  return "$status"
}

case "$ACTION" in
  snapshot)
    [[ $# == 2 && -n "$2" ]]
    rm -rf "$SNAPSHOT"
    python3 "$ROOT/docker/real-a/snapshot.py" copy "$2" "$SNAPSHOT" >"$RUNS/source-snapshot.json"
    python3 "$ROOT/docker/real-a/lockcheck.py" "$SNAPSHOT/package.json" "$SNAPSHOT/yarn.lock" >"$RUNS/lockcheck.json"
    expected="$(sed -n 's/^sha256=//p' "$RUNS/source.sha256")"
    expected_lock="$(sed -n 's/^lock_sha256=//p' "$RUNS/source.sha256")"
    actual="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sha256"])' "$RUNS/source-snapshot.json")"
    actual_lock="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sha256"])' "$RUNS/lockcheck.json")"
    [[ -n "$expected" && "$actual" == "$expected" ]]
    [[ -n "$expected_lock" && "$actual_lock" == "$expected_lock" ]]
    ;;
  prepare) prepare ;;
  toolcheck) toolcheck | tee "$RUNS/toolcheck.log" ;;
  self-test) bash "$ROOT/tests/real_a_node_selftest.sh" ;;
  verify-source) verify_snapshot ;;
  build) trap 'remove_container real-a-builder >/dev/null 2>&1 || true' EXIT; build ;;
  start) start ;;
  wait-ready) wait_ready ;;
  isolate) bash "$ROOT/tests/real_a_isolation.sh" ;;
  smoke) smoke ;;
  cleanup) cleanup ;;
  *) printf 'Usage: setup/real-a.sh snapshot SOURCE | prepare | toolcheck | self-test | build | start | isolate | smoke | cleanup\n' >&2; exit 64 ;;
esac

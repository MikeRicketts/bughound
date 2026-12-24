#!/usr/bin/env bash
# Standalone owned-node checks; never runs in the ordinary suite.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUNS="$ROOT/runs/real-a"
FIXTURE="$RUNS/self-test"
NORMALIZED="$RUNS/self-test-normalized"
NAME=real-a-node-selftest
# shellcheck disable=SC1091
source "$ROOT/setup/versions.env"
docker image inspect "$NODE_IMAGE" >/dev/null
cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$FIXTURE" "$NORMALIZED"
}
trap cleanup EXIT
rm -rf "$FIXTURE" "$NORMALIZED"
mkdir -p "$FIXTURE"
cat >"$FIXTURE/package.json" <<'JSON'
{
  "scripts": {
    "prestart": "node -e \"require('fs').writeFileSync('/tmp/prestart','bad')\"",
    "start": "node server.js",
    "poststart": "node -e \"require('fs').writeFileSync('/tmp/poststart','bad')\""
  }
}
JSON
cat >"$FIXTURE/server.js" <<'JS'
const fs = require("fs");
const http = require("http");
const index = process.argv.indexOf("--port");
const port = index >= 0 ? Number(process.argv[index + 1]) : 3000;
fs.writeFileSync("/tmp/start.pid", String(process.pid));
http.createServer((request, response) => response.end("OK")).listen(port, "127.0.0.1");
JS
printf '# owned offline fixture\n' >"$FIXTURE/yarn.lock"
chmod 0600 "$FIXTURE/package.json" "$FIXTURE/yarn.lock"
python3 "$ROOT/docker/real-a/snapshot.py" copy "$FIXTURE" "$NORMALIZED"
[[ "$(stat -c '%a' "$NORMALIZED/package.json")" == 644 ]]
docker run -d --pull=never --name "$NAME" --runtime runsc --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges:true --user 10001:10001 --workdir /work \
  --tmpfs /work:rw,noexec,nosuid,size=64m,uid=10001,gid=10001 \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m,uid=10001,gid=10001 \
  --memory 256m --cpus 0.5 --pids-limit 64 \
  --env HOME=/tmp --env NPM_CONFIG_CACHE=/tmp/npm --env NPM_CONFIG_UPDATE_NOTIFIER=false \
  "$NODE_IMAGE" sleep 300 >/dev/null
for file in package.json yarn.lock server.js; do
  docker exec -i --user 10001:10001 --workdir /work "$NAME" \
    sh -c "cat > $file" <"$NORMALIZED/$file"
done
docker exec --user 10001:10001 --workdir /work "$NAME" \
  sh -c 'test -r package.json && test -r yarn.lock && test -w /work && test -w /tmp && yarn --version >/dev/null && command -v find >/dev/null'
docker exec -d --user 10001:10001 --workdir /work --env HOME=/tmp \
  --env NPM_CONFIG_CACHE=/tmp/npm --env NPM_CONFIG_UPDATE_NOTIFIER=false "$NAME" \
  sh -c 'npm start --ignore-scripts -- --port 8080 >/tmp/npm.log 2>&1'
for attempt in {1..40}; do
  if docker exec "$NAME" node -e '
    require("http").get("http://127.0.0.1:8080/health", (response) => {
      if (response.statusCode !== 200) process.exit(1);
      response.resume();
      response.on("end", () => process.exit(0));
    }).on("error", () => process.exit(1));
  ' >/dev/null 2>&1; then
    break
  fi
  [[ $attempt != 40 ]]
  sleep 0.25
done
docker exec "$NAME" sh -c 'test -s /tmp/start.pid && test ! -e /tmp/prestart && test ! -e /tmp/poststart'
docker exec "$NAME" sh -c 'kill "$(cat /tmp/start.pid)"'
sleep 1
docker exec "$NAME" sh -c 'test ! -e /tmp/prestart && test ! -e /tmp/poststart'
docker exec "$NAME" cat /tmp/npm.log
printf 'PASS: UID10001 read-only npm start used port 8080; prestart/poststart stayed silent; 0600 inputs were normalized and readable\n'

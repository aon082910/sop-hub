#!/bin/sh
# Starts a built SOP-Hub image and checks that it comes up healthy on this
# runner's CPU: embedded Postgres, the API, argon2 (native module), sharp and Typst.
# Usage: smoke-test.sh <image>
set -eu
IMAGE="$1"
NAME="${SMOKE_NAME:-sop-hub-smoke}"

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# The setup code in the log belongs to this throwaway container; hide it anyway.
show_log() { docker logs "$NAME" 2>&1 | sed -E 's/setup code [^ ]+/setup code <hidden>/'; }

docker run -d --name "$NAME" -p 127.0.0.1:18080:8080 "$IMAGE" >/dev/null
echo "Platform: $(docker exec "$NAME" uname -m)"

status=starting
for _ in $(seq 1 60); do
  status=$(docker inspect -f '{{.State.Health.Status}}' "$NAME")
  [ "$status" = healthy ] && break
  [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" = true ] || break
  sleep 5
done
show_log
if [ "$status" != healthy ]; then
  echo "Container did not become healthy (status: $status)"
  exit 1
fi

curl -fsS http://127.0.0.1:18080/auth/status; echo
show_log | grep -q "first login setup code" || { echo "No setup code in the log"; exit 1; }
docker exec "$NAME" node -e "require('@node-rs/argon2').hash('smoke-test').then(h => console.log('argon2 ok:', h.slice(0, 9)))"
docker exec "$NAME" node -e "require('sharp'); console.log('sharp ok')"
docker exec "$NAME" typst --version
docker exec "$NAME" sh -c 'postgres --version'
echo "Smoke test passed"

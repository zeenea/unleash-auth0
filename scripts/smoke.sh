#!/usr/bin/env bash
#
# End-to-end check of the Auth0 login on the pinned Unleash image: a database, a fake IdP and the
# wrapper, then the three access scenarios this repository must hold. Needs Docker; ~1 minute.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
NET="unleash-auth0-smoke"
PG="unleash-auth0-smoke-pg"
IDP="unleash-auth0-smoke-idp"
APP="unleash-auth0-smoke-app"
IMAGE="unleash-auth0:smoke"
PORT="${APP_PORT:-14243}"
BASE="http://127.0.0.1:${PORT}"
JAR=$(mktemp)

cleanup() {
  docker rm -f "$APP" "$IDP" "$PG" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -f "$JAR"
}
trap cleanup EXIT
cleanup

expect() { # expected, actual, what
  if [ "$1" != "$2" ]; then
    echo "FAIL: $3: expected '$1', got '$2'" >&2
    exit 1
  fi
  echo "ok: $3"
}

start_idp() { # email, group (may be empty)
  docker rm -f "$IDP" >/dev/null 2>&1 || true
  docker run -d --name "$IDP" --network "$NET" -e EMAIL="$1" -e GROUP="$2" \
    -v "$ROOT/scripts/fake-idp.mjs:/app/fake-idp.mjs:ro" \
    --entrypoint node node:22-alpine /app/fake-idp.mjs >/dev/null
  sleep 1
}

login() { # jar
  local loc state
  rm -f "$1"
  loc=$(curl -s -c "$1" -D - -o /dev/null "$BASE/api/admin/login" \
    | awk 'tolower($1) == "location:" {print $2}' | tr -d '\r')
  state=$(printf '%s' "$loc" | sed -E 's/.*[?&]state=([^&]*).*/\1/')
  curl -s -b "$1" -c "$1" -o /dev/null "$BASE/api/auth/callback?code=fakecode&state=$state"
}

permissions() { # jar
  curl -s -b "$1" "$BASE/api/admin/user" \
    | python3 -c 'import json,sys; print(",".join(p["permission"] for p in json.load(sys.stdin)["permissions"]))'
}

status() { # jar, method, path, [body]
  curl -s -b "$1" -o /dev/null -w '%{http_code}' -X "$2" \
    -H 'Content-Type: application/json' ${4:+-d "$4"} "$BASE$3"
}

docker network create "$NET" >/dev/null
docker build -q -t "$IMAGE" "$ROOT" >/dev/null

docker run -d --name "$PG" --network "$NET" -e POSTGRES_PASSWORD=smoke -e POSTGRES_DB=unleash \
  postgres:16 >/dev/null
for _ in $(seq 1 60); do docker exec "$PG" pg_isready -U postgres -q 2>/dev/null && break; sleep 1; done

start_idp alice@example.com feature-toggle-dev

docker run -d --name "$APP" --network "$NET" \
  -e DATABASE_URL="postgres://postgres:smoke@$PG:5432/unleash" -e DATABASE_SSL=false \
  -e AUTH0_DOMAIN="$IDP:8080" -e AUTH0_ISSUER="http://$IDP:8080" \
  -e AUTH0_CLIENT_ID=smoke -e AUTH0_CLIENT_SECRET=smoke \
  -e AUTH0_CALLBACK_URL="$BASE/api/auth/callback" \
  -e SECRET=smoke-secret -e ENVIRONMENT=dev -e LOG_LEVEL=warn \
  -p "$PORT:4242" "$IMAGE" >/dev/null

for _ in $(seq 1 90); do
  curl -sf -o /dev/null --max-time 2 "$BASE/health" 2>/dev/null && break
  sleep 1
done
curl -sf -o /dev/null "$BASE/health"

echo "--- unauthenticated admin API ---"
expect 401 "$(status "$JAR" GET /api/admin/user)" "no session is refused"

echo "--- a member of the group ---"
login "$JAR"
expect ADMIN "$(permissions "$JAR")" "the group member is Admin"
expect 201 "$(status "$JAR" POST /api/admin/projects/default/features '{"name":"smoke-admin"}')" "the Admin may create a flag"

echo "--- the same account once it leaves the group ---"
start_idp alice@example.com ''
login "$JAR"
expect "" "$(permissions "$JAR")" "the non-member is Viewer (no ADMIN permission)"
expect 200 "$(status "$JAR" GET /api/admin/projects/default/features)" "the Viewer may read the flags"
expect 403 "$(status "$JAR" POST /api/admin/projects/default/features '{"name":"smoke-viewer"}')" "the Viewer may not create a flag"

echo "--- a new account with no group ---"
start_idp bob@example.com ''
login "$JAR"
expect "" "$(permissions "$JAR")" "a new non-member is created as Viewer"

echo "all scenarios passed"
